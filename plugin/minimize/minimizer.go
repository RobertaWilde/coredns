package minimize

import (
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// pluginName is the CoreDNS directive and metrics subsystem name.
const pluginName = "minimize"

// Config configures a Minimizer.
type Config struct {
	// InternalSuffixes are additional label-aware domain suffixes treated as
	// internal/secret (e.g. "internal.example.com"). The built-in
	// DefaultInternalSuffixes are always included unless
	// DisableDefaultInternal is set.
	InternalSuffixes []string
	// DisableDefaultInternal turns off the built-in internal suffix list, so
	// only InternalSuffixes are used for leak detection.
	DisableDefaultInternal bool
	// Auditor receives every AuditRecord produced by Minimize. Nil means the
	// records are only returned to the caller.
	Auditor Auditor
	// CompactAudit omits the full RR text (RecordInfo.Data) from trimmed
	// items, reducing allocation and encoding cost at very high query rates.
	// The query/allowed-set/trimmed-item structure is always produced.
	CompactAudit bool
	// Now overrides the timestamp clock. It is intended for tests.
	Now func() time.Time
}

// Minimizer performs response minimization, leak detection and audit-record
// construction. A Minimizer is safe for concurrent use.
type Minimizer struct {
	matcher *suffixMatcher
	auditor Auditor
	compact bool
	now     func() time.Time
	seq     atomic.Uint64
}

// New returns a Minimizer built from cfg.
func New(cfg Config) *Minimizer {
	suffixes := DefaultInternalSuffixes
	if cfg.DisableDefaultInternal {
		suffixes = nil
	}
	suffixes = append(suffixes, cfg.InternalSuffixes...)
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Minimizer{
		matcher: newSuffixMatcher(suffixes),
		auditor: cfg.Auditor,
		compact: cfg.CompactAudit,
		now:     now,
	}
}

// Minimize trims msg in place and returns the AuditRecord describing the
// query, the allowed record set and every trimmed item.
//
// Semantics preservation is guaranteed by construction:
//
//   - The Question and the entire Answer section are never modified. The
//     answer RRset, CNAME/DNAME chains (including chains crossing zones) and
//     wildcard-derived answers are therefore preserved verbatim.
//   - EDNS(0) OPT, TSIG and SIG(0) meta records in Additional are retained.
//   - Authority/Additional records are retained only when their owner name is
//     in the dependency closure of the answer chain, or of the Authority
//     skeleton for negative/referral responses. This keeps required glue
//     (e.g. A/AAAA for delegation NS targets) intact.
//   - Every other record is outside the allowed set and is trimmed and audited.
//
// clientIP is recorded in the audit entry and may be empty.
func (m *Minimizer) Minimize(q dns.Question, msg *dns.Msg, clientIP string) *AuditRecord {
	rec := &AuditRecord{
		Seq:       m.seq.Add(1),
		Timestamp: m.now().UTC(),
		Query:     QueryInfo{Name: normalizeName(q.Name), Type: q.Qtype, Class: q.Qclass},
		ClientIP:  clientIP,
	}
	if msg == nil {
		return rec
	}
	rec.Rcode = msg.Rcode
	requestsTotal.Inc()

	closure := m.buildClosure(q, msg)

	totalRRs := len(msg.Answer) + len(msg.Ns) + len(msg.Extra)
	allowed := make([]RecordInfo, 0, totalRRs)
	trimmed := make([]TrimmedItem, 0, totalRRs)
	leaks := make([]LeakEvent, 0, totalRRs)
	trimmedBySection := [3]int{}
	var leaksTrimmed, leaksRetained int

	// The Answer section is the answer itself: keep every record unchanged and
	// only describe it in the allowed set. This is what makes cross-zone CNAME
	// chains and wildcard answers immune to trimming.
	for _, rr := range msg.Answer {
		allowed = append(allowed, m.recordInfo(SectionAnswer, rr))
		n, _ := m.appendLeaks(&leaks, rr, SectionAnswer, LeakActionRetained)
		leaksRetained += n
	}

	var trimmedN, leakTrimmedN, leakRetainedN int
	msg.Ns, trimmedN, leakTrimmedN, leakRetainedN = m.processSection(
		msg.Ns, SectionAuthority, closure, &allowed, &trimmed, &leaks)
	trimmedBySection[sectionIndex(SectionAuthority)] = trimmedN
	leaksTrimmed += leakTrimmedN
	leaksRetained += leakRetainedN

	msg.Extra, trimmedN, leakTrimmedN, leakRetainedN = m.processSection(
		msg.Extra, SectionAdditional, closure, &allowed, &trimmed, &leaks)
	trimmedBySection[sectionIndex(SectionAdditional)] = trimmedN
	leaksTrimmed += leakTrimmedN
	leaksRetained += leakRetainedN

	rec.Allowed = allowed
	rec.Trimmed = trimmed
	rec.Leaks = leaks
	rec.Changed = len(trimmed) > 0

	for i, section := range []string{SectionAnswer, SectionAuthority, SectionAdditional} {
		if trimmedBySection[i] > 0 {
			trimmedRecordsTotal.WithLabelValues(section).Add(float64(trimmedBySection[i]))
		}
	}
	if leaksTrimmed > 0 {
		leaksDetectedTotal.WithLabelValues(LeakActionTrimmed).Add(float64(leaksTrimmed))
	}
	if leaksRetained > 0 {
		leaksDetectedTotal.WithLabelValues(LeakActionRetained).Add(float64(leaksRetained))
	}

	if m.auditor != nil {
		m.auditor.AuditRecord(rec)
	}
	return rec
}

// buildClosure computes the set of owner names that must remain reachable for
// the response to keep its semantics.
func (m *Minimizer) buildClosure(q dns.Question, msg *dns.Msg) map[string]struct{} {
	closure := make(map[string]struct{}, len(msg.Answer)+len(msg.Ns)+8)
	add := func(name string) {
		if n := normalizeName(name); n != "" && n != "." {
			closure[n] = struct{}{}
		}
	}
	add(q.Name)

	// Every Answer record contributes its owner and all RDATA target names.
	// Scanning the whole Answer (not just following CNAMEs) covers CNAME and
	// DNAME chains as well as MX/SRV/PTR/HTTPS indirections and their terminal
	// address records.
	for _, rr := range msg.Answer {
		forEachRRName(rr, add)
	}

	// When there is no Answer the message is a negative response (NXDOMAIN /
	// NODATA with SOA) or a referral (NS in Authority). The Authority name
	// graph is the authoritative proof, so its owners and targets (notably NS
	// names needing glue) join the closure.
	if len(msg.Answer) == 0 {
		for _, rr := range msg.Ns {
			forEachRRName(rr, add)
		}
	}
	return closure
}

// processSection filters one section into a fresh kept slice and appends audit
// entries for kept and trimmed records. It returns the kept records, the
// number of trimmed records and the numbers of leak events in each action
// class.
func (m *Minimizer) processSection(rrs []dns.RR, section string, closure map[string]struct{},
	allowed *[]RecordInfo, trimmed *[]TrimmedItem, leaks *[]LeakEvent,
) (kept []dns.RR, trimmedN int, leakTrimmedN int, leakRetainedN int) {
	kept = make([]dns.RR, 0, len(rrs))
	for _, rr := range rrs {
		if m.keep(rr, closure) {
			*allowed = append(*allowed, m.recordInfo(section, rr))
			n, _ := m.appendLeaks(leaks, rr, section, LeakActionRetained)
			leakRetainedN += n
			kept = append(kept, rr)
			continue
		}

		item := TrimmedItem{
			RecordInfo: m.recordInfo(section, rr),
			Reason:     ReasonOutsideAllowed,
		}
		if !m.compact {
			item.Data = rr.String()
		}
		n, firstMatch := m.appendLeaks(leaks, rr, section, LeakActionTrimmed)
		if n > 0 {
			item.Leak = true
			item.Match = firstMatch
			leakTrimmedN += n
		}
		*trimmed = append(*trimmed, item)
		trimmedN++
	}
	return kept, trimmedN, leakTrimmedN, leakRetainedN
}

// keep decides whether a non-Answer record belongs to the allowed set.
func (m *Minimizer) keep(rr dns.RR, closure map[string]struct{}) bool {
	if isMetaRR(rr) {
		return true
	}
	owner := normalizeName(rr.Header().Name)
	if owner == "" || owner == "." {
		return false
	}
	_, ok := closure[owner]
	return ok
}

// recordInfo builds the compact identity audit description of rr. Full RR text
// is attached separately to trimmed items.
func (m *Minimizer) recordInfo(section string, rr dns.RR) RecordInfo {
	return RecordInfo{
		Section: section,
		Name:    normalizeName(rr.Header().Name),
		Type:    rr.Header().Rrtype,
		TTL:     rr.Header().Ttl,
	}
}

// appendLeaks appends one LeakEvent per internal-domain name found in rr to
// dst and returns the number of events and the first matched suffix (a
// canonical bare suffix such as "internal.corp").
func (m *Minimizer) appendLeaks(dst *[]LeakEvent, rr dns.RR, section, action string) (int, string) {
	count := 0
	firstMatch := ""
	forEachRRName(rr, func(name string) {
		match := m.matcher.match(name)
		if match == "" {
			return
		}
		if firstMatch == "" {
			firstMatch = match
		}
		*dst = append(*dst, LeakEvent{
			Name:    normalizeName(name),
			Section: section,
			Type:    rr.Header().Rrtype,
			Match:   match,
			Action:  action,
		})
		count++
	})
	return count, firstMatch
}

func sectionIndex(section string) int {
	switch section {
	case SectionAnswer:
		return 0
	case SectionAuthority:
		return 1
	}
	return 2
}
