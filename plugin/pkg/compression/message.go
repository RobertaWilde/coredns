package compression

import (
	"encoding/binary"

	"github.com/miekg/dns"
)

const dnsHeaderSize = 12

// MessageReport summarizes validation of every DNS name reachable through a
// standard wire message structure.
type MessageReport struct {
	Result

	// Bytes is the checked wire length.
	Bytes int

	// QuestionsChecked is the number of question names inspected.
	QuestionsChecked int

	// RecordsChecked is the number of resource records walked.
	RecordsChecked int

	// NamesChecked includes question names, owner names, and known RDATA
	// domain names.
	NamesChecked int

	// PointersChecked is the total number of compression pointers followed.
	PointersChecked int
}

// CheckMessage validates the DNS header, question names, RR owner names, and
// domain-name fields in the common RDATA types. Unknown RDATA is skipped after
// its bounded RDLENGTH framing; the underlying DNS decoder still handles it.
func (g *Guard) CheckMessage(wire []byte) MessageReport {
	scanner := messageScanner{guard: g, wire: wire, limit: len(wire)}
	report := MessageReport{Bytes: len(wire)}
	scanner.report = &report

	if len(wire) < dnsHeaderSize {
		report.Result = failure(KindOutOfBounds, ReasonMessageTooShort, 0).
			withDetail("DNS header requires %d bytes, got %d", dnsHeaderSize, len(wire))
		return report
	}

	questionCount := int(binary.BigEndian.Uint16(wire[4:6]))
	answerCount := int(binary.BigEndian.Uint16(wire[6:8]))
	authorityCount := int(binary.BigEndian.Uint16(wire[8:10]))
	additionalCount := int(binary.BigEndian.Uint16(wire[10:12]))

	scanner.pos = dnsHeaderSize

	for range questionCount {
		if !scanner.checkName() {
			return report
		}
		if !scanner.skip(4) {
			report.Result = failure(KindMalformed, ReasonTruncatedQuestion, scanner.pos).
				withDetail("question fixed fields are truncated")
			return report
		}
		report.QuestionsChecked++
	}

	sections := []int{answerCount, authorityCount, additionalCount}
	for _, recordCount := range sections {
		for range recordCount {
			if !scanner.checkName() {
				return report
			}

			if !scanner.skip(10) {
				report.Result = failure(KindMalformed, ReasonTruncatedRRHeader, scanner.pos).
					withDetail("RR fixed header is truncated")
				return report
			}

			recordType := binary.BigEndian.Uint16(scanner.wire[scanner.pos-10 : scanner.pos-8])
			rdLength := int(binary.BigEndian.Uint16(scanner.wire[scanner.pos-2 : scanner.pos]))
			rdataStart := scanner.pos
			rdataEnd := rdataStart + rdLength
			if rdLength < 0 || rdataEnd > len(scanner.wire) {
				report.Result = failure(KindOutOfBounds, ReasonRDATAOutOfBounds, rdataStart).
					withDetail("RDATA length %d ends at %d but message length is %d", rdLength, rdataEnd, len(scanner.wire))
				return report
			}

			scanner.limit = rdataEnd
			if !scanner.checkRDataNames(recordType, rdataStart) {
				return report
			}
			scanner.limit = len(scanner.wire)

			scanner.pos = rdataEnd
			report.RecordsChecked++
		}
	}

	report.Result = Result{
		Kind:         KindValid,
		Offset:       0,
		NextOffset:   scanner.pos,
		PointerCount: report.PointersChecked,
		Visited:      report.NamesChecked,
	}
	return report
}

// CheckMessage uses the default secure guard.
func CheckMessage(wire []byte) MessageReport { return Default().CheckMessage(wire) }

type messageScanner struct {
	guard          *Guard
	wire           []byte
	report         *MessageReport
	pos            int
	limit          int
	lastNextOffset int
}

func (s *messageScanner) checkNameAt(offset int) bool {
	result := s.guard.CheckName(s.wire, offset)
	s.report.NamesChecked++
	s.report.PointersChecked += result.PointerCount
	s.lastNextOffset = result.NextOffset
	if !result.Valid() {
		s.report.Result = result
		return false
	}
	if result.NextOffset <= offset {
		s.report.Result = failure(KindMalformed, ReasonInvalidNameAdvance, offset).
			withDetail("name validator did not advance from offset %d", offset)
		return false
	}
	return true
}

func (s *messageScanner) checkName() bool {
	if !s.checkNameAt(s.pos) {
		return false
	}
	s.pos = s.lastNextOffset
	return true
}

func (s *messageScanner) skip(length int) bool {
	if length < 0 || s.pos+length > s.limit {
		return false
	}
	s.pos += length
	return true
}

func (s *messageScanner) u8() (uint8, bool) {
	if s.pos >= s.limit {
		return 0, false
	}
	value := s.wire[s.pos]
	s.pos++
	return value, true
}

func (s *messageScanner) u16() (uint16, bool) {
	if s.pos+2 > s.limit {
		return 0, false
	}
	value := binary.BigEndian.Uint16(s.wire[s.pos : s.pos+2])
	s.pos += 2
	return value, true
}

func (s *messageScanner) charString() bool {
	length, ok := s.u8()
	if !ok {
		return false
	}
	return s.skip(int(length))
}

func (s *messageScanner) checkRDataNames(recordType uint16, start int) bool {
	s.pos = start

	switch recordType {
	case dns.TypeNS, dns.TypeMD, dns.TypeMF, dns.TypeCNAME, dns.TypeMB, dns.TypeMG,
		dns.TypeMR, dns.TypePTR, dns.TypeDNAME, dns.TypeNXT, dns.TypeTSIG, dns.TypeTKEY:
		return s.checkName()

	case dns.TypeSOA, dns.TypeMINFO, dns.TypeRP:
		if !s.checkName() {
			return false
		}
		return s.checkName()

	case dns.TypeMX, dns.TypeKX, dns.TypeAFSDB, dns.TypeRT:
		if !s.skip(2) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case dns.TypeSRV:
		if !s.skip(6) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case dns.TypePX:
		if !s.skip(2) {
			return s.rdataTruncated(recordType)
		}
		if !s.checkName() {
			return false
		}
		return s.checkName()

	case dns.TypeNAPTR:
		if !s.skip(4) || !s.charString() || !s.charString() || !s.charString() {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case dns.TypeSIG, dns.TypeRRSIG:
		if !s.skip(18) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case 38: // A6 is deprecated and not exported by miekg/dns.
		if !s.skip(1) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case dns.TypeIPSECKEY:
		if _, ok := s.u8(); !ok { // precedence
			return s.rdataTruncated(recordType)
		}
		gatewayType, ok := s.u8()
		if !ok {
			return s.rdataTruncated(recordType)
		}
		if _, ok := s.u8(); !ok { // algorithm
			return s.rdataTruncated(recordType)
		}
		switch gatewayType {
		case 0:
			return true
		case 1:
			if !s.skip(4) {
				return s.rdataTruncated(recordType)
			}
			return true
		case 2:
			if !s.skip(16) {
				return s.rdataTruncated(recordType)
			}
			return true
		case 3:
			return s.checkName()
		default:
			s.report.Result = failure(KindMalformed, ReasonUnknownIPSecGateway, start).
				withDetail("IPSECKEY gateway type %d is unsupported", gatewayType)
			return false
		}

	case dns.TypeHIP:
		hitLength, ok := s.u8()
		if !ok || !s.skip(int(hitLength)) {
			return s.rdataTruncated(recordType)
		}
		if _, ok := s.u8(); !ok { // public key algorithm
			return s.rdataTruncated(recordType)
		}
		keyLength, ok := s.u16()
		if !ok || !s.skip(int(keyLength)) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	case dns.TypeSVCB, dns.TypeHTTPS:
		if !s.skip(2) {
			return s.rdataTruncated(recordType)
		}
		return s.checkName()

	default:
		return true
	}
}

func (s *messageScanner) rdataTruncated(recordType uint16) bool {
	s.report.Result = failure(KindMalformed, ReasonRDataTruncated, s.pos).
		withDetail("RDATA for record type %d contains a truncated name or field", recordType)
	return false
}
