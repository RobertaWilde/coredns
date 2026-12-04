package minimize

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

var fixedNow = time.Date(2026, time.December, 5, 1, 2, 3, 0, time.UTC)

func newTestMinimizer(t *testing.T, suffixes []string, auditor Auditor) *Minimizer {
	t.Helper()
	return New(Config{
		InternalSuffixes: suffixes,
		Auditor:          auditor,
		Now:              func() time.Time { return fixedNow },
	})
}

func newQueryMsg(qname string, qtype uint16, rcode int) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetQuestion(qname, qtype)
	msg.Rcode = rcode
	return msg
}

func rrStrings(rrs []dns.RR) []string {
	out := make([]string, 0, len(rrs))
	for _, rr := range rrs {
		out = append(out, rr.String())
	}
	return out
}

func assertAnswerUnchanged(t *testing.T, before []string, msg *dns.Msg) {
	t.Helper()
	after := rrStrings(msg.Answer)
	if len(after) != len(before) {
		t.Fatalf("answer length changed: before=%d after=%d", len(before), len(after))
	}
	for i := range before {
		if before[i] != after[i] {
			t.Fatalf("answer record %d changed:\nbefore: %s\nafter:  %s", i, before[i], after[i])
		}
	}
}

// outputInternalNames returns every domain name carried by the message that
// matches the given suffix matcher.
func outputInternalNames(t *testing.T, msg *dns.Msg, matcher *suffixMatcher) []string {
	t.Helper()
	var found []string
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			for _, name := range rrDomainNames(rr) {
				if match := matcher.match(name); match != "" {
					found = append(found, name+" ("+match+")")
				}
			}
		}
	}
	return found
}

func auditRecordJSON(t *testing.T, rec *AuditRecord) map[string]any {
	t.Helper()
	line, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal audit record: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(line, &decoded); err != nil {
		t.Fatalf("unmarshal audit record: %v", err)
	}
	return decoded
}

// TestBoundaryAdditionalInternalLeak covers boundary 1: unsolicited records in
// the Additional section carrying internal domain names are detected, trimmed
// and audited, while the answer and EDNS OPT survive.
func TestBoundaryAdditionalInternalLeak(t *testing.T) {
	ring := NewRingAuditor(16)
	m := newTestMinimizer(t, []string{"internal.corp"}, ring)
	matcher := newSuffixMatcher([]string{"internal.corp"})

	msg := newQueryMsg("app.example.com.", dns.TypeA, dns.RcodeSuccess)
	msg.Answer = []dns.RR{
		test.A("app.example.com. 30 IN A 203.0.113.10"),
	}
	msg.Extra = []dns.RR{
		test.A("db.internal.corp. 60 IN A 10.1.2.3"),
		test.A("cache.internal.corp. 60 IN A 10.1.2.4"),
		test.A("ns1.example.com. 300 IN A 198.51.100.1"),
		test.OPT(4096, true),
	}
	beforeAnswer := rrStrings(msg.Answer)

	rec := m.Minimize(msg.Question[0], msg, "10.0.0.5")

	// The answer is untouched.
	assertAnswerUnchanged(t, beforeAnswer, msg)

	// Only the EDNS OPT meta record remains in Additional.
	if len(msg.Extra) != 1 {
		t.Fatalf("expected exactly OPT in Additional, got %d: %v", len(msg.Extra), msg.Extra)
	}
	if _, ok := msg.Extra[0].(*dns.OPT); !ok {
		t.Fatalf("expected OPT to be retained, got %T", msg.Extra[0])
	}
	if len(msg.Ns) != 0 {
		t.Fatalf("expected empty Authority, got %d records", len(msg.Ns))
	}

	// No internal domain survives anywhere in the response.
	if leaked := outputInternalNames(t, msg, matcher); len(leaked) != 0 {
		t.Fatalf("internal names still present after minimization: %v", leaked)
	}

	// Structural record: query / allowed set / trimmed items.
	if rec.Query.Name != "app.example.com." || rec.Query.Type != dns.TypeA || rec.Query.Class != dns.ClassINET {
		t.Fatalf("unexpected query part: %+v", rec.Query)
	}
	if rec.ClientIP != "10.0.0.5" {
		t.Fatalf("client IP not recorded: %q", rec.ClientIP)
	}
	if !rec.Changed || rec.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected changed=true and NOERROR, got changed=%v rcode=%d", rec.Changed, rec.Rcode)
	}

	// Allowed set contains the answer A and the OPT.
	if len(rec.Allowed) != 2 {
		t.Fatalf("expected 2 allowed records, got %d: %+v", len(rec.Allowed), rec.Allowed)
	}
	allowedKeys := map[string]bool{}
	for _, info := range rec.Allowed {
		allowedKeys[info.Section+":"+info.Name+":"+dns.TypeToString[info.Type]] = true
	}
	if !allowedKeys["answer:app.example.com.:A"] {
		t.Errorf("allowed set missing answer A: %+v", rec.Allowed)
	}
	if !allowedKeys["additional:.:OPT"] {
		t.Errorf("allowed set missing OPT: %+v", rec.Allowed)
	}

	// Three trimmed items: two internal leaks and one unrelated stuffed A.
	if len(rec.Trimmed) != 3 {
		t.Fatalf("expected 3 trimmed items, got %d: %+v", len(rec.Trimmed), rec.Trimmed)
	}
	leakItems := 0
	trimmedNames := map[string]TrimmedItem{}
	for _, item := range rec.Trimmed {
		if item.Reason != ReasonOutsideAllowed {
			t.Errorf("unexpected trim reason %q", item.Reason)
		}
		trimmedNames[item.Name] = item
		if !strings.Contains(item.Data, "10.") && item.Name != "ns1.example.com." {
			t.Errorf("trimmed audit data should carry the RR text, got %q", item.Data)
		}
		if item.Leak {
			leakItems++
			if item.Match != "internal.corp" {
				t.Errorf("expected match suffix internal.corp, got %q", item.Match)
			}
			if item.Section != SectionAdditional {
				t.Errorf("leak item should be in additional, got %q", item.Section)
			}
		}
	}
	if leakItems != 2 {
		t.Fatalf("expected 2 flagged leak items, got %d", leakItems)
	}
	for _, name := range []string{"db.internal.corp.", "cache.internal.corp."} {
		item, ok := trimmedNames[name]
		if !ok {
			t.Errorf("expected trimmed audit entry for %s", name)
			continue
		}
		if !item.Leak {
			t.Errorf("expected %s to be flagged as leak", name)
		}
	}
	if _, ok := trimmedNames["ns1.example.com."]; !ok {
		t.Errorf("expected unrelated stuffed record to be trimmed and audited")
	}

	// Leak events give the detection view with action=trimmed.
	if len(rec.Leaks) != 2 {
		t.Fatalf("expected 2 leak events, got %d: %+v", len(rec.Leaks), rec.Leaks)
	}
	for _, event := range rec.Leaks {
		if event.Action != LeakActionTrimmed || event.Match != "internal.corp" {
			t.Errorf("unexpected leak event: %+v", event)
		}
	}

	// The audit record was delivered to the ring sink.
	if ring.Len() != 1 {
		t.Fatalf("expected ring to hold 1 record, got %d", ring.Len())
	}
	snapshot := ring.Snapshot()
	if len(snapshot) != 1 || snapshot[0].Seq != rec.Seq {
		t.Fatalf("ring snapshot mismatch: %+v", snapshot)
	}

	// The JSON shape exposes the required three-part structure with stable keys.
	decoded := auditRecordJSON(t, rec)
	for _, key := range []string{"query", "allowed", "trimmed"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("audit JSON missing required key %q", key)
		}
	}
	queryJSON := decoded["query"].(map[string]any)
	if queryJSON["name"] != "app.example.com." || queryJSON["type"].(float64) != float64(dns.TypeA) {
		t.Errorf("unexpected query JSON: %+v", queryJSON)
	}
}

// TestBoundaryCNAMEChainCrossZone covers boundary 2: a CNAME chain crossing
// zone boundaries lives in the Answer and must be preserved in full; relevant
// closure records in Additional are kept while unrelated/internal extras go.
func TestBoundaryCNAMEChainCrossZone(t *testing.T) {
	m := newTestMinimizer(t, []string{"internal.corp"}, NewRingAuditor(8))

	msg := newQueryMsg("www.example.com.", dns.TypeA, dns.RcodeSuccess)
	msg.Answer = []dns.RR{
		test.CNAME("www.example.com. 60 IN CNAME cdn.provider-net."),
		test.CNAME("cdn.provider-net. 60 IN CNAME edge.cdn-provider.com."),
		test.A("edge.cdn-provider.com. 60 IN A 203.0.113.20"),
		test.A("edge.cdn-provider.com. 60 IN A 203.0.113.21"),
	}
	msg.Ns = []dns.RR{
		test.NS("example.com. 3600 IN NS ns1.example.com."),
	}
	msg.Extra = []dns.RR{
		// Address record for a chain target: inside the closure, retained.
		test.A("edge.cdn-provider.com. 60 IN A 203.0.113.20"),
		// Glue for the Authority NS whose owner is not part of the answer chain:
		// the Authority NS itself is outside the positive-answer closure and is
		// trimmed together with this glue.
		test.A("ns1.example.com. 3600 IN A 198.51.100.1"),
		// Internal leak, unreferenced: trimmed.
		test.A("leak.internal.corp. 60 IN A 10.9.9.9"),
		test.OPT(4096, true),
	}
	beforeAnswer := rrStrings(msg.Answer)

	rec := m.Minimize(msg.Question[0], msg, "")

	// The entire cross-zone chain (4 Answer RRs) is byte-for-byte preserved.
	assertAnswerUnchanged(t, beforeAnswer, msg)
	if len(msg.Answer) != 4 {
		t.Fatalf("cross-zone CNAME chain must keep 4 answer records, got %d", len(msg.Answer))
	}

	// The closure-referenced Additional address and OPT survive.
	if len(msg.Extra) != 2 {
		t.Fatalf("expected closure A + OPT in Additional, got %d: %v", len(msg.Extra), msg.Extra)
	}
	extraOwners := map[string]bool{}
	for _, rr := range msg.Extra {
		extraOwners[rr.Header().Name] = true
	}
	if !extraOwners["edge.cdn-provider.com."] || !extraOwners["."] {
		t.Fatalf("expected chain-target A and OPT retained, got %v", extraOwners)
	}

	// The audit allowed set names every link of the cross-zone chain.
	allowedNames := map[string]bool{}
	for _, info := range rec.Allowed {
		allowedNames[info.Name] = true
	}
	for _, name := range []string{"www.example.com.", "cdn.provider-net.", "edge.cdn-provider.com."} {
		if !allowedNames[name] {
			t.Errorf("cross-zone chain name %q missing from allowed set", name)
		}
	}

	// Trimmed items cover the Authority NS, its glue and the internal leak.
	trimmedNames := map[string]bool{}
	var trimmedLeaks int
	for _, item := range rec.Trimmed {
		trimmedNames[item.Name] = true
		if item.Leak {
			trimmedLeaks++
		}
	}
	for _, name := range []string{"example.com.", "ns1.example.com.", "leak.internal.corp."} {
		if !trimmedNames[name] {
			t.Errorf("expected %s in trimmed items, got %v", name, trimmedNames)
		}
	}
	if trimmedLeaks != 1 {
		t.Fatalf("expected 1 trimmed leak, got %d", trimmedLeaks)
	}
}

// TestBoundaryCNAMEChainToInternal verifies that an answer chain which itself
// reaches an internal name is preserved (answer semantics win) but the internal
// name is still reported by leak detection with action=retained.
func TestBoundaryCNAMEChainToInternal(t *testing.T) {
	m := newTestMinimizer(t, []string{"internal.corp"}, nil)

	msg := newQueryMsg("www.public.example.", dns.TypeA, dns.RcodeSuccess)
	msg.Answer = []dns.RR{
		test.CNAME("www.public.example. 60 IN CNAME web.internal.corp."),
		test.A("web.internal.corp. 60 IN A 10.0.0.9"),
	}
	msg.Extra = []dns.RR{
		test.A("db.internal.corp. 60 IN A 10.0.0.10"),
		test.OPT(4096, false),
	}
	beforeAnswer := rrStrings(msg.Answer)

	rec := m.Minimize(msg.Question[0], msg, "")

	// Answer semantics are unchanged even though the chain crosses into the
	// internal namespace.
	assertAnswerUnchanged(t, beforeAnswer, msg)
	if len(msg.Answer) != 2 {
		t.Fatalf("answer chain must be preserved, got %d records", len(msg.Answer))
	}

	// The unsolicited internal Extra record is still trimmed.
	if len(msg.Extra) != 1 {
		t.Fatalf("expected only OPT in Extra, got %d", len(msg.Extra))
	}

	// Leak detection reports both the retained answer-chain internal name and
	// the trimmed additional leak.
	var retainedAnswerLeak, trimmedExtraLeak bool
	for _, event := range rec.Leaks {
		switch {
		case event.Name == "web.internal.corp." && event.Action == LeakActionRetained && event.Section == SectionAnswer:
			retainedAnswerLeak = true
		case event.Name == "db.internal.corp." && event.Action == LeakActionTrimmed:
			trimmedExtraLeak = true
		}
	}
	if !retainedAnswerLeak {
		t.Errorf("expected retained answer-chain internal leak event, got %+v", rec.Leaks)
	}
	if !trimmedExtraLeak {
		t.Errorf("expected trimmed additional internal leak event, got %+v", rec.Leaks)
	}
}

// TestBoundaryWildcardAnswer covers boundary 3: wildcard answers, both as a
// literal wildcard owner and as a synthesized qname owner, are preserved.
func TestBoundaryWildcardAnswer(t *testing.T) {
	cases := []struct {
		name    string
		qname   string
		answer  []dns.RR
		keepOwn string
	}{
		{
			name:  "literal wildcard owner",
			qname: "foo.wild.example.",
			answer: []dns.RR{
				test.A("*.wild.example. 300 IN A 192.0.2.77"),
			},
			keepOwn: "*.wild.example.",
		},
		{
			name:  "synthesized qname owner from wildcard",
			qname: "bar.wild.example.",
			answer: []dns.RR{
				test.A("bar.wild.example. 300 IN A 192.0.2.78"),
			},
			keepOwn: "bar.wild.example.",
		},
		{
			name:  "wildcard CNAME chain",
			qname: "baz.wild.example.",
			answer: []dns.RR{
				test.CNAME("*.wild.example. 300 IN CNAME target.wild.example."),
				test.A("target.wild.example. 300 IN A 192.0.2.79"),
			},
			keepOwn: "*.wild.example.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newTestMinimizer(t, []string{"internal.corp"}, nil)
			msg := newQueryMsg(tc.qname, dns.TypeA, dns.RcodeSuccess)
			msg.Answer = tc.answer
			msg.Extra = []dns.RR{
				test.A("secret.internal.corp. 60 IN A 10.6.6.6"),
				test.OPT(4096, true),
			}
			beforeAnswer := rrStrings(msg.Answer)

			rec := m.Minimize(msg.Question[0], msg, "")

			assertAnswerUnchanged(t, beforeAnswer, msg)
			if len(msg.Answer) != len(tc.answer) {
				t.Fatalf("wildcard answer length changed: %d -> %d", len(tc.answer), len(msg.Answer))
			}
			if len(msg.Extra) != 1 {
				t.Fatalf("expected only OPT after trimming, got %v", msg.Extra)
			}

			allowedOwners := map[string]bool{}
			for _, info := range rec.Allowed {
				allowedOwners[info.Name] = true
			}
			if !allowedOwners[tc.keepOwn] {
				t.Errorf("wildcard answer owner %q missing from allowed set: %v", tc.keepOwn, allowedOwners)
			}
			if len(rec.Trimmed) != 1 || !rec.Trimmed[0].Leak {
				t.Fatalf("expected the internal extra to be the single trimmed leak, got %+v", rec.Trimmed)
			}
		})
	}
}

// TestBoundaryEmptyAnswerAfterTrim covers boundary 4: a response whose Answer
// is already empty (NODATA and NXDOMAIN with authoritative SOA/NS) must stay
// well-formed and semantics-preserving after trimming; the plugin must never
// fabricate an answer or panic.
func TestBoundaryEmptyAnswerAfterTrim(t *testing.T) {
	t.Run("nodata keeps SOA and strips stuffed extras", func(t *testing.T) {
		m := newTestMinimizer(t, []string{"internal.corp"}, NewRingAuditor(4))
		msg := newQueryMsg("missing.example.com.", dns.TypeA, dns.RcodeSuccess)
		msg.Ns = []dns.RR{
			test.SOA("example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600"),
		}
		msg.Extra = []dns.RR{
			test.A("db.internal.corp. 60 IN A 10.1.2.3"),
			test.A("warehouse.internal.corp. 60 IN A 10.1.2.4"),
			test.OPT(4096, true),
		}

		rec := m.Minimize(msg.Question[0], msg, "")

		if len(msg.Answer) != 0 {
			t.Fatalf("empty answer must stay empty, got %d records", len(msg.Answer))
		}
		if msg.Rcode != dns.RcodeSuccess {
			t.Fatalf("NODATA rcode must be preserved, got %d", msg.Rcode)
		}
		if len(msg.Ns) != 1 || msg.Ns[0].Header().Rrtype != dns.TypeSOA {
			t.Fatalf("SOA in Authority must be retained for NODATA semantics, got %v", msg.Ns)
		}
		if len(msg.Extra) != 1 || msg.Extra[0].Header().Rrtype != dns.TypeOPT {
			t.Fatalf("expected only OPT in Additional, got %v", msg.Extra)
		}
		if len(rec.Trimmed) != 2 {
			t.Fatalf("expected 2 trimmed internal records, got %+v", rec.Trimmed)
		}
		if len(rec.Allowed) != 2 { // SOA + OPT
			t.Fatalf("expected SOA+OPT allowed, got %+v", rec.Allowed)
		}
		for _, event := range rec.Leaks {
			if event.Action != LeakActionTrimmed {
				t.Errorf("expected all leaks trimmed in NODATA case, got %+v", event)
			}
		}
	})

	t.Run("nxdomain keeps referral skeleton and required glue", func(t *testing.T) {
		m := newTestMinimizer(t, []string{"internal.corp"}, nil)
		msg := newQueryMsg("nope.example.com.", dns.TypeA, dns.RcodeNameError)
		msg.Ns = []dns.RR{
			test.SOA("example.com. 3600 IN SOA ns1.example.com. admin.example.com. 1 7200 3600 1209600 3600"),
			test.NS("example.com. 3600 IN NS ns1.example.com."),
		}
		msg.Extra = []dns.RR{
			// Glue for the authoritative NS target: closure-retained.
			test.A("ns1.example.com. 3600 IN A 198.51.100.1"),
			// Internal stuffed record: trimmed.
			test.A("leak.internal.corp. 60 IN A 10.0.0.1"),
			test.OPT(4096, true),
		}

		rec := m.Minimize(msg.Question[0], msg, "")

		if len(msg.Answer) != 0 {
			t.Fatalf("NXDOMAIN answer must remain empty")
		}
		if msg.Rcode != dns.RcodeNameError {
			t.Fatalf("NXDOMAIN rcode must be preserved, got %d", msg.Rcode)
		}
		if len(msg.Ns) != 2 {
			t.Fatalf("SOA+NS authority skeleton must be retained, got %v", msg.Ns)
		}
		extraOwners := map[string]dns.RR{}
		for _, rr := range msg.Extra {
			extraOwners[rr.Header().Name] = rr
		}
		if _, ok := extraOwners["ns1.example.com."]; !ok {
			t.Errorf("required NS glue A must be retained, got %v", msg.Extra)
		}
		if _, ok := extraOwners["leak.internal.corp."]; ok {
			t.Errorf("internal leak must be trimmed, got %v", msg.Extra)
		}
		if _, ok := extraOwners["."]; !ok {
			t.Errorf("OPT must be retained, got %v", msg.Extra)
		}
		if len(rec.Trimmed) != 1 || !rec.Trimmed[0].Leak {
			t.Fatalf("expected exactly the internal leak trimmed, got %+v", rec.Trimmed)
		}
	})
}

// TestMinimizeNilMessage ensures a nil response does not panic and yields a
// minimal audit record.
func TestMinimizeNilMessage(t *testing.T) {
	m := New(Config{})
	rec := m.Minimize(dns.Question{Name: "example.com.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, nil, "")
	if rec == nil || rec.Query.Name != "example.com." {
		t.Fatalf("unexpected record for nil message: %+v", rec)
	}
}

// TestSuffixMatcher verifies label-boundary-aware internal domain matching.
func TestSuffixMatcher(t *testing.T) {
	m := newSuffixMatcher([]string{".internal.corp", "LAN", "home.arpa."})
	cases := []struct {
		name   string
		match  bool
		suffix string
	}{
		{"db.internal.corp.", true, "internal.corp"},
		{"internal.corp.", true, "internal.corp"},
		{"evilinternal.corp.", false, ""},
		{"notinternal.corp.com.", false, ""},
		{"host.lan.", true, "lan"},
		{"lan.", true, "lan"},
		{"mylar.net.", false, ""},
		{"printer.home.arpa.", true, "home.arpa"},
		{"*.wild.internal.corp.", true, "internal.corp"},
		{"", false, ""},
		{".", false, ""},
	}
	for _, tc := range cases {
		got := m.match(tc.name)
		if (got != "") != tc.match {
			t.Errorf("match(%q) = %q, want match=%v", tc.name, got, tc.match)
			continue
		}
		if tc.match && got != tc.suffix {
			t.Errorf("match(%q) = %q, want suffix %q", tc.name, got, tc.suffix)
		}
	}

	// Longest (most specific) match wins when default TLD suffixes and
	// operator sub-domain suffixes overlap.
	longest := newSuffixMatcher(append(append([]string{}, DefaultInternalSuffixes...), "internal.corp"))
	if got := longest.match("db.internal.corp."); got != "internal.corp" {
		t.Fatalf("expected most specific suffix internal.corp, got %q", got)
	}
	if got := longest.match("db.corp."); got != "corp" {
		t.Fatalf("expected corp suffix, got %q", got)
	}
}

// TestRingAuditorBounds checks the bounded ring evicts oldest records.
func TestRingAuditorBounds(t *testing.T) {
	ring := NewRingAuditor(3)
	for i := uint64(1); i <= 5; i++ {
		ring.AuditRecord(&AuditRecord{Seq: i})
	}
	if ring.Len() != 3 {
		t.Fatalf("ring len = %d, want 3", ring.Len())
	}
	snap := ring.Snapshot()
	want := []uint64{3, 4, 5}
	for i, rec := range snap {
		if rec.Seq != want[i] {
			t.Fatalf("ring order/eviction wrong at %d: got seq %d want %d", i, rec.Seq, want[i])
		}
	}

	discarding := NewRingAuditor(0)
	discarding.AuditRecord(&AuditRecord{Seq: 1})
	if discarding.Len() != 0 {
		t.Fatalf("zero-capacity ring must discard, len=%d", discarding.Len())
	}
}

// TestJSONAuditorLines verifies JSONL output is one parseable record per line.
func TestJSONAuditorLines(t *testing.T) {
	var buf strings.Builder
	auditor := NewJSONAuditor(&buf)
	m := New(Config{Auditor: AuditorFunc(auditor.AuditRecord), Now: func() time.Time { return fixedNow }})
	msg := newQueryMsg("a.example.", dns.TypeA, dns.RcodeSuccess)
	msg.Answer = []dns.RR{test.A("a.example. 10 IN A 192.0.2.1")}
	msg.Extra = []dns.RR{test.A("x.internal. 10 IN A 10.0.0.1")}
	m.Minimize(msg.Question[0], msg, "")

	lines := strings.Split(strings.TrimRight(buf.String(), "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 JSONL line, got %d: %s", len(lines), buf.String())
	}
	var decoded AuditRecord
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("JSONL line not parseable: %v", err)
	}
	if decoded.Query.Name != "a.example." || len(decoded.Trimmed) != 1 || !decoded.Trimmed[0].Leak {
		t.Fatalf("unexpected decoded audit record: %+v", decoded)
	}
}
