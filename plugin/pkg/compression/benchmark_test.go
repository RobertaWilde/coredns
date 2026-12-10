package compression_test

import (
	"testing"

	"github.com/coredns/coredns/plugin/pkg/compression"
	"github.com/miekg/dns"
)

func BenchmarkGuardCheckNameLegal(b *testing.B) {
	wire := legalCompressedName()
	guard := compression.Default()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		result := guard.CheckName(wire, 13)
		if !result.Valid() {
			b.Fatalf("legal fixture rejected: %+v", result)
		}
	}
}

func BenchmarkDNSUnpackDomainNameLegal(b *testing.B) {
	wire := legalCompressedName()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		name, next, err := dns.UnpackDomainName(wire, 13)
		if err != nil {
			b.Fatalf("UnpackDomainName: %v", err)
		}
		if name == "" || next != len(wire) {
			b.Fatalf("unexpected name=%q next=%d", name, next)
		}
	}
}

func BenchmarkGuardCheckMessageCompressedResponse(b *testing.B) {
	wire := benchmarkCompressedResponse(b)
	guard := compression.Default()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		report := guard.CheckMessage(wire)
		if !report.Valid() {
			b.Fatalf("valid response rejected: %+v", report.Result)
		}
	}
}

func BenchmarkDNSMsgUnpackCompressedResponse(b *testing.B) {
	wire := benchmarkCompressedResponse(b)
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		message := new(dns.Msg)
		if err := message.Unpack(wire); err != nil {
			b.Fatalf("Msg.Unpack: %v", err)
		}
	}
}

func benchmarkCompressedResponse(tb testing.TB) []byte {
	tb.Helper()
	request := new(dns.Msg)
	request.SetQuestion("example.com.", dns.TypeA)
	response := new(dns.Msg)
	response.SetReply(request)
	response.Compress = true
	response.Answer = []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "example.com.",
	}}
	wire, err := response.Pack()
	if err != nil {
		tb.Fatal(err)
	}
	return wire
}
