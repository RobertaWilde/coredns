package cache

import (
	"context"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

func mustParseCustomerCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, network, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatalf("parse CIDR %q: %v", s, err)
	}
	return network
}

func firstAnswerA(t *testing.T, rec *dnstest.Recorder) string {
	t.Helper()
	if rec.Msg == nil {
		t.Fatalf("no response recorded (rcode=%d)", rec.Rcode)
	}
	if len(rec.Msg.Answer) == 0 {
		t.Fatalf("response for %s has no answer: rcode=%s", rec.Msg.Question[0].Name, dns.RcodeToString[rec.Msg.Rcode])
	}
	a, ok := rec.Msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("first answer is %T, want *dns.A: %s", rec.Msg.Answer[0], rec.Msg.Answer[0])
	}
	return a.A.String()
}

func customerQuery(t *testing.T, c *Cache, ctx context.Context, remoteIP, qname string, qtype uint16, forge func(*dns.Msg)) *dnstest.Recorder {
	t.Helper()
	req := new(dns.Msg)
	req.SetQuestion(qname, qtype)
	if forge != nil {
		forge(req)
	}
	rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: remoteIP})
	rcode, err := c.ServeDNS(ctx, rec, req)
	if err != nil {
		t.Fatalf("ServeDNS(%s): %v", qname, err)
	}
	if rcode != dns.RcodeSuccess {
		t.Fatalf("ServeDNS(%s) chain rcode=%d", qname, rcode)
	}
	return rec
}

// forgeCustomerOption appends an EDNS0 local option that claims a customer
// identity. A client can put arbitrary bytes here; the cache must ignore it.
func forgeCustomerOption(customer string) func(*dns.Msg) {
	return func(m *dns.Msg) {
		opt := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 4096}}
		opt.Option = append(opt.Option, &dns.EDNS0_LOCAL{Code: 65001, Data: []byte("customer=" + customer)})
		m.Extra = append(m.Extra, opt)
	}
}

type queryCounter struct {
	mu    sync.Mutex
	byQ   map[string]int
	total atomic.Int64
}

func newQueryCounter() *queryCounter { return &queryCounter{byQ: map[string]int{}} }

func (q *queryCounter) count(qname string) {
	q.total.Add(1)
	q.mu.Lock()
	q.byQ[qname]++
	q.mu.Unlock()
}

func (q *queryCounter) countFor(qname string) int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.byQ[qname]
}

// TestNormalizeCustomerID pins the identifier alphabet and length bounds.
func TestNormalizeCustomerID(t *testing.T) {
	valid := map[string]string{
		"acme":        "acme",
		"Acme-Corp_1": "acme-corp_1",
		" partner.a ": "partner.a",
		"a.b-c_d":     "a.b-c_d",
	}
	for in, want := range valid {
		if got := NormalizeCustomerID(in); got != want {
			t.Errorf("NormalizeCustomerID(%q)=%q want %q", in, got, want)
		}
	}
	invalid := []string{
		"",
		"   ",
		"bad id",
		"acme/root",
		"acme..corp",
		".acme",
		"acme.",
		"acme\x00",
		string(make([]byte, maxCustomerIDLen+1)),
	}
	for _, in := range invalid {
		if got := NormalizeCustomerID(in); got != "" {
			t.Errorf("NormalizeCustomerID(%q)=%q want empty", in, got)
		}
	}
}

// TestCustomerKeyNamespace ensures tenant-scoped keys never alias the legacy
// key space or each other, including length-prefix edge cases.
func TestCustomerKeyNamespace(t *testing.T) {
	qname := "app.example."
	base := hash(qname, dns.TypeA, dns.ClassINET, false)
	if got := cacheKey("", qname, dns.TypeA, dns.ClassINET, false); got != base {
		t.Fatalf("empty tenant key=%d must equal legacy hash=%d", got, base)
	}
	keys := map[uint64]string{}
	for _, tenant := range []string{"acme", "beta", "default", "a", "ab", "a.b"} {
		k := cacheKey(tenant, qname, dns.TypeA, dns.ClassINET, false)
		if owner, dup := keys[k]; dup {
			t.Fatalf("tenant %q aliases tenant %q under key %d", tenant, owner, k)
		}
		keys[k] = tenant
		if k == base {
			t.Fatalf("tenant %q key equals legacy global key", tenant)
		}
	}
	// Different qtypes and CD bits stay separated within a tenant.
	if cacheKey("acme", qname, dns.TypeA, dns.ClassINET, false) ==
		cacheKey("acme", qname, dns.TypeAAAA, dns.ClassINET, false) {
		t.Fatal("qtype did not participate in tenant key")
	}
	if cacheKey("acme", qname, dns.TypeA, dns.ClassINET, false) ==
		cacheKey("acme", qname, dns.TypeA, dns.ClassINET, true) {
		t.Fatal("CD bit did not participate in tenant key")
	}
}

// TestCustomerResolveTrustedSources checks resolution order and that values
// from untrusted-looking or invalid sources fall through safely.
func TestCustomerResolveTrustedSources(t *testing.T) {
	cc := &customerConfig{
		defaultID:     defaultCustomerID,
		metadataLabel: "customer/id",
		ipRules: []customerIPRule{
			{network: mustParseCustomerCIDR(t, "10.0.0.0/8"), id: "acme"},
			{network: mustParseCustomerCIDR(t, "10.1.0.0/16"), id: "beta"},
		},
	}

	// Valid metadata wins over IP mapping and is canonicalized.
	ctx := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctx, "customer/id", func() string { return "Acme" })
	state := request.Request{W: &test.ResponseWriter{RemoteIP: "10.1.0.7"}}
	if got := cc.resolve(ctx, state); got != "acme" {
		t.Fatalf("metadata precedence resolve=%q want acme", got)
	}

	// Invalid metadata is ignored; longest-prefix IP mapping then applies.
	ctxBad := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctxBad, "customer/id", func() string { return "bad id!" })
	stateBeta := request.Request{W: &test.ResponseWriter{RemoteIP: "10.1.0.7"}}
	if got := cc.resolve(ctxBad, stateBeta); got != "beta" {
		t.Fatalf("fallback resolve=%q want beta", got)
	}

	// No metadata and an unmapped address lands in the default partition.
	stateOut := request.Request{W: &test.ResponseWriter{RemoteIP: "203.0.113.9"}}
	if got := cc.resolve(context.Background(), stateOut); got != defaultCustomerID {
		t.Fatalf("unmapped resolve=%q want %q", got, defaultCustomerID)
	}

	// A nil config disables partitioning entirely.
	var disabled *customerConfig
	if got := disabled.resolve(context.Background(), stateOut); got != "" {
		t.Fatalf("nil config resolve=%q want empty", got)
	}
	c := New()
	if id := c.CustomerID(context.Background(), stateOut); id != "" {
		t.Fatalf("Cache without customer config CustomerID=%q want empty", id)
	}
}

// isolationHandler returns customer-specific answers based on the trusted
// transport peer address and records upstream invocations per qname.
func isolationHandler(counter *queryCounter) plugin.Handler {
	return plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		q := r.Question[0]
		counter.count(q.Name)
		state := &request.Request{W: w}
		clientIP := state.IP()
		m := new(dns.Msg)
		m.SetReply(r)
		switch q.Name {
		case "app.example.":
			answerIP := "198.51.100.99"
			switch clientIP {
			case "10.0.0.7":
				answerIP = "198.51.100.11" // acme
			case "10.1.0.7":
				answerIP = "198.51.100.22" // beta
			}
			m.Answer = []dns.RR{test.A("app.example. 300 IN A " + answerIP)}
		case "missing.example.":
			if clientIP == "10.0.0.7" {
				m.Rcode = dns.RcodeNameError
				m.Ns = []dns.RR{test.SOA("missing.example. 60 IN SOA ns.example. hostmaster.example. 1 60 60 600 300")}
			} else {
				m.Answer = []dns.RR{test.A("missing.example. 300 IN A 198.51.100.22")}
			}
		default:
			m.Answer = []dns.RR{test.A(q.Name + " 300 IN A 198.51.100.1")}
		}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
}

// TestCustomerPartitionIsolation proves that customers sharing one cache
// instance never read each other's positive or negative entries.
func TestCustomerPartitionIsolation(t *testing.T) {
	cc := &customerConfig{
		defaultID: defaultCustomerID,
		ipRules: []customerIPRule{
			{network: mustParseCustomerCIDR(t, "10.0.0.0/8"), id: "acme"},
			{network: mustParseCustomerCIDR(t, "10.1.0.0/16"), id: "beta"},
		},
	}
	counter := newQueryCounter()
	c := New()
	c.customer = cc
	c.Next = isolationHandler(counter)
	ctx := context.Background()

	acmeFirst := customerQuery(t, c, ctx, "10.0.0.7", "app.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acmeFirst); got != "198.51.100.11" {
		t.Fatalf("acme first answer=%s want 198.51.100.11", got)
	}
	betaFirst := customerQuery(t, c, ctx, "10.1.0.7", "app.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, betaFirst); got != "198.51.100.22" {
		t.Fatalf("beta first answer=%s want 198.51.100.22", got)
	}

	// Repeat queries must be answered from each tenant's own partition.
	acmeSecond := customerQuery(t, c, ctx, "10.0.0.7", "app.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acmeSecond); got != "198.51.100.11" {
		t.Errorf("acme repeat answer=%s want 198.51.100.11", got)
	}
	betaSecond := customerQuery(t, c, ctx, "10.1.0.7", "app.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, betaSecond); got != "198.51.100.22" {
		t.Errorf("beta repeat answer=%s want 198.51.100.22", got)
	}
	if calls := counter.countFor("app.example."); calls != 2 {
		t.Errorf("upstream calls for app.example.=%d want 2 (one per customer); repeats must hit", calls)
	}

	// Negative entries are partitioned too: acme's NXDOMAIN must not be
	// served to beta, whose same-name query resolves positively.
	acmeMissing := customerQuery(t, c, ctx, "10.0.0.7", "missing.example.", dns.TypeA, nil)
	if acmeMissing.Msg.Rcode != dns.RcodeNameError {
		t.Fatalf("acme missing rcode=%s want NXDOMAIN", dns.RcodeToString[acmeMissing.Msg.Rcode])
	}
	betaMissing := customerQuery(t, c, ctx, "10.1.0.7", "missing.example.", dns.TypeA, nil)
	if betaMissing.Msg.Rcode != dns.RcodeSuccess || len(betaMissing.Msg.Answer) == 0 {
		t.Fatalf("beta missing rcode=%s answer=%v want success with A", dns.RcodeToString[betaMissing.Msg.Rcode], betaMissing.Msg.Answer)
	}
	if got := firstAnswerA(t, betaMissing); got != "198.51.100.22" {
		t.Fatalf("beta missing answer=%s want 198.51.100.22 (must not see acme NXDOMAIN)", got)
	}
	acmeMissingAgain := customerQuery(t, c, ctx, "10.0.0.7", "missing.example.", dns.TypeA, nil)
	if acmeMissingAgain.Msg.Rcode != dns.RcodeNameError {
		t.Errorf("acme repeat missing rcode=%s want cached NXDOMAIN", dns.RcodeToString[acmeMissingAgain.Msg.Rcode])
	}
	if calls := counter.countFor("missing.example."); calls != 2 {
		t.Errorf("upstream calls for missing.example.=%d want 2 (acme NX + beta positive)", calls)
	}
}

// TestCustomerForgedIdentityCannotReadCache is the privacy-audit case: a
// client that claims another customer in attacker-controlled DNS data (an
// EDNS option) must be confined to its trusted partition.
func TestCustomerForgedIdentityCannotReadCache(t *testing.T) {
	cc := &customerConfig{
		defaultID: defaultCustomerID,
		ipRules:   []customerIPRule{{network: mustParseCustomerCIDR(t, "10.0.0.0/8"), id: "acme"}},
	}
	counter := newQueryCounter()
	c := New()
	c.customer = cc
	c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		counter.count(r.Question[0].Name)
		state := &request.Request{W: w}
		clientIP := state.IP()
		answerIP := "198.51.100.99" // default partition
		if clientIP == "10.0.0.7" {
			answerIP = "198.51.100.11" // trusted acme
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{test.A("secret.example. 300 IN A " + answerIP)}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
	ctx := context.Background()

	// Populate acme's private entry via the trusted source address.
	acme := customerQuery(t, c, ctx, "10.0.0.7", "secret.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acme); got != "198.51.100.11" {
		t.Fatalf("acme setup answer=%s want 198.51.100.11", got)
	}

	// Attacker from an unmapped address forges customer=acme in EDNS data.
	attack := customerQuery(t, c, ctx, "203.0.113.9", "secret.example.", dns.TypeA, forgeCustomerOption("acme"))
	if got := firstAnswerA(t, attack); got != "198.51.100.99" {
		t.Fatalf("forged customer claim read cross-tenant cache: answer=%s want default 198.51.100.99", got)
	}
	// The forged query populates (and is served from) the default partition.
	attackRepeat := customerQuery(t, c, ctx, "203.0.113.9", "secret.example.", dns.TypeA, forgeCustomerOption("acme"))
	if got := firstAnswerA(t, attackRepeat); got != "198.51.100.99" {
		t.Fatalf("spoof repeat answer=%s want default 198.51.100.99", got)
	}
	// Acme's partition is untouched and still serves its own record.
	acmeAgain := customerQuery(t, c, ctx, "10.0.0.7", "secret.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acmeAgain); got != "198.51.100.11" {
		t.Fatalf("acme after spoof answer=%s want 198.51.100.11", got)
	}
	if calls := counter.countFor("secret.example."); calls != 2 {
		t.Errorf("upstream calls=%d want 2 (acme + default attacker); spoof must not enter acme partition", calls)
	}

	// The resolver itself never derives identity from the message.
	state := request.Request{W: &test.ResponseWriter{RemoteIP: "203.0.113.9"}, Req: new(dns.Msg)}
	if id := c.CustomerID(ctx, state); id != defaultCustomerID {
		t.Fatalf("CustomerID for forged request=%q want %q", id, defaultCustomerID)
	}
}

// TestCustomerMetadataIdentity verifies the trusted-extension path: a metadata
// label published by an authenticated plugin selects the partition, while a
// wire-only forged claim with no metadata stays in the default partition.
func TestCustomerMetadataIdentity(t *testing.T) {
	cc := &customerConfig{defaultID: defaultCustomerID, metadataLabel: "customer/id"}
	counter := newQueryCounter()
	c := New()
	c.customer = cc
	c.Next = plugin.HandlerFunc(func(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		counter.count(r.Question[0].Name)
		tenant := ""
		if f := metadata.ValueFunc(ctx, "customer/id"); f != nil {
			tenant = f()
		}
		answerIP := "198.51.100.9"
		switch tenant {
		case "acme":
			answerIP = "198.51.100.1"
		case "beta":
			answerIP = "198.51.100.2"
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{test.A("meta.example. 300 IN A " + answerIP)}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})

	ctxAcme := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctxAcme, "customer/id", func() string { return "acme" })
	ctxBeta := metadata.ContextWithMetadata(context.Background())
	metadata.SetValueFunc(ctxBeta, "customer/id", func() string { return "beta" })

	recAcme := customerQuery(t, c, ctxAcme, "203.0.113.1", "meta.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, recAcme); got != "198.51.100.1" {
		t.Fatalf("metadata acme answer=%s want 198.51.100.1", got)
	}
	recBeta := customerQuery(t, c, ctxBeta, "203.0.113.1", "meta.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, recBeta); got != "198.51.100.2" {
		t.Fatalf("metadata beta answer=%s want 198.51.100.2", got)
	}
	// No trusted metadata, but an EDNS claim of acme: default partition.
	recForged := customerQuery(t, c, context.Background(), "203.0.113.1", "meta.example.", dns.TypeA, forgeCustomerOption("acme"))
	if got := firstAnswerA(t, recForged); got != "198.51.100.9" {
		t.Fatalf("wire forge via metadata path answer=%s want default 198.51.100.9", got)
	}
	// Warm repeats stay in their partitions and add no upstream calls.
	customerQuery(t, c, ctxAcme, "203.0.113.1", "meta.example.", dns.TypeA, nil)
	customerQuery(t, c, ctxBeta, "203.0.113.1", "meta.example.", dns.TypeA, nil)
	customerQuery(t, c, context.Background(), "203.0.113.1", "meta.example.", dns.TypeA, forgeCustomerOption("acme"))
	if calls := counter.countFor("meta.example."); calls != 3 {
		t.Fatalf("upstream calls=%d want 3 (acme, beta, default); repeats must hit", calls)
	}
}

// TestCustomerHitRateWithinAcceptableRange measures the warm hit rate of the
// tenant-partitioned cache against the legacy shared cache on the same
// workload and capacity. Partitioning duplicates one entry per customer/name,
// but because tenants share the configured cache budget (keys are namespaced
// inside the same sharded store rather than N fixed-size caches), the hit-rate
// loss stays small.
func TestCustomerHitRateWithinAcceptableRange(t *testing.T) {
	const tenants = 4
	const names = 60
	const rounds = 30
	remoteIPs := []string{"10.0.0.1", "10.1.0.1", "10.2.0.1", "10.3.0.1"}
	rules := []customerIPRule{
		{network: mustParseCustomerCIDR(t, "10.0.0.0/16"), id: "cust0"},
		{network: mustParseCustomerCIDR(t, "10.1.0.0/16"), id: "cust1"},
		{network: mustParseCustomerCIDR(t, "10.2.0.0/16"), id: "cust2"},
		{network: mustParseCustomerCIDR(t, "10.3.0.0/16"), id: "cust3"},
	}

	measure := func(isolated bool) (hitRate float64, upstreamMisses int64) {
		c := New()
		var misses atomic.Int64
		c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
			misses.Add(1)
			q := r.Question[0]
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{test.A(q.Name + " 300 IN A 192.0.2.1")}
			_ = w.WriteMsg(m)
			return dns.RcodeSuccess, nil
		})
		if isolated {
			c.customer = &customerConfig{defaultID: defaultCustomerID, ipRules: rules}
		}
		total := int64(rounds * tenants * names)
		for round := 0; round < rounds; round++ {
			for ti := 0; ti < tenants; ti++ {
				for ni := 0; ni < names; ni++ {
					qname := fmt.Sprintf("name%03d.example.", ni)
					req := new(dns.Msg)
					req.SetQuestion(qname, dns.TypeA)
					rec := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: remoteIPs[ti]})
					if _, err := c.ServeDNS(context.Background(), rec, req); err != nil {
						t.Fatalf("ServeDNS %s: %v", qname, err)
					}
				}
			}
		}
		upstreamMisses = misses.Load()
		return float64(total-upstreamMisses) / float64(total), upstreamMisses
	}

	isolatedRate, isolatedMisses := measure(true)
	sharedRate, sharedMisses := measure(false)
	t.Logf("customer-partitioned hit rate=%.4f (upstream misses=%d); shared baseline hit rate=%.4f (misses=%d)",
		isolatedRate, isolatedMisses, sharedRate, sharedMisses)

	if want := int64(tenants * names); isolatedMisses != want {
		t.Errorf("partitioned upstream misses=%d want %d: one warmup fetch per customer/name pair", isolatedMisses, want)
	}
	if want := int64(names); sharedMisses != want {
		t.Errorf("shared upstream misses=%d want %d", sharedMisses, want)
	}
	if isolatedRate < 0.95 {
		t.Errorf("partitioned hit rate %.4f is below the 0.95 acceptability floor", isolatedRate)
	}
	if drop := sharedRate - isolatedRate; drop > 0.10 {
		t.Errorf("hit-rate drop %.4f versus shared cache exceeds the 0.10 acceptable bound", drop)
	}
}

// TestCustomerSetupParse covers the Corefile syntax and validation.
func TestCustomerSetupParse(t *testing.T) {
	input := `cache example.org {
		customer {
			default partner-a
			metadata customer/id
			ip 10.0.0.0/8 acme
			ip 172.16.0.0/12 beta
		}
	}`
	ca, err := cacheParse(caddy.NewTestController("dns", input))
	if err != nil {
		t.Fatalf("cacheParse: %v", err)
	}
	if ca.customer == nil {
		t.Fatal("customer block not parsed")
	}
	cc := ca.customer
	if cc.defaultID != "partner-a" {
		t.Errorf("default=%q want partner-a", cc.defaultID)
	}
	if cc.metadataLabel != "customer/id" {
		t.Errorf("metadata=%q want customer/id", cc.metadataLabel)
	}
	if len(cc.ipRules) != 2 {
		t.Fatalf("ip rules=%d want 2", len(cc.ipRules))
	}
	// Rules are sorted most-specific first.
	if cc.ipRules[0].id != "beta" || cc.ipRules[1].id != "acme" {
		t.Errorf("rules order=%q,%q want beta,acme (longest prefix first)", cc.ipRules[0].id, cc.ipRules[1].id)
	}
	if got, ok := cc.matchIP(mustParseCustomerCIDR(t, "10.1.2.3/32").IP); !ok || got != "acme" {
		t.Errorf("matchIP(10.1.2.3)=%q,%v want acme,true", got, ok)
	}
	if got, ok := cc.matchIP(mustParseCustomerCIDR(t, "172.16.5.5/32").IP); !ok || got != "beta" {
		t.Errorf("matchIP(172.16.5.5)=%q,%v want beta,true", got, ok)
	}

	// A bare cache block leaves isolation disabled.
	caDefault, err := cacheParse(caddy.NewTestController("dns", `cache {}`))
	if err != nil {
		t.Fatalf("cacheParse(cache {}): %v", err)
	}
	if caDefault.customer != nil {
		t.Errorf("customer config should be nil for bare cache, got %+v", caDefault.customer)
	}

	// An empty customer block is valid and uses the default partition id.
	caEmpty, err := cacheParse(caddy.NewTestController("dns", "cache {\n\tcustomer {\n\t}\n}"))
	if err != nil {
		t.Fatalf("cacheParse(empty customer): %v", err)
	}
	if caEmpty.customer == nil || caEmpty.customer.defaultID != defaultCustomerID {
		t.Fatalf("empty customer block config=%+v want default %q", caEmpty.customer, defaultCustomerID)
	}

	badInputs := []string{
		`cache { customer { ip not-a-cidr acme } }`,
		`cache { customer { ip 10.0.0.0/8 bad/id } }`,
		`cache { customer { default bad! } }`,
		`cache { customer { metadata badlabel } }`,
		`cache { customer { unknown directive } }`,
		`cache { customer { ip 10.0.0.0/8 } }`,
	}
	for i, in := range badInputs {
		if _, err := cacheParse(caddy.NewTestController("dns", in)); err == nil {
			t.Errorf("bad input case %d expected parse error:\n%s", i, in)
		}
	}
}

// TestCustomerParsedConfigEndToEnd drives a Cache built from a Corefile snippet
// through ServeDNS, proving the parsed customer block is wired into lookup
// and storage rather than only being parsed.
func TestCustomerParsedConfigEndToEnd(t *testing.T) {
	input := `cache {
		customer {
			default anonymous
			ip 10.0.0.0/8 acme
			ip 10.1.0.0/16 beta
		}
	}`
	c, err := cacheParse(caddy.NewTestController("dns", input))
	if err != nil {
		t.Fatalf("cacheParse: %v", err)
	}
	c.Next = plugin.HandlerFunc(func(_ context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
		clientIP := (&request.Request{W: w}).IP()
		answerIP := "198.51.100.99"
		switch clientIP {
		case "10.0.0.5":
			answerIP = "198.51.100.5"
		case "10.1.0.5":
			answerIP = "198.51.100.6"
		}
		m := new(dns.Msg)
		m.SetReply(r)
		m.Answer = []dns.RR{test.A("cfg.example. 300 IN A " + answerIP)}
		_ = w.WriteMsg(m)
		return dns.RcodeSuccess, nil
	})
	ctx := context.Background()

	acme := customerQuery(t, c, ctx, "10.0.0.5", "cfg.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acme); got != "198.51.100.5" {
		t.Fatalf("acme via Corefile config answer=%s want 198.51.100.5", got)
	}
	beta := customerQuery(t, c, ctx, "10.1.0.5", "cfg.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, beta); got != "198.51.100.6" {
		t.Fatalf("beta via Corefile config answer=%s want 198.51.100.6", got)
	}
	anonymous := customerQuery(t, c, ctx, "198.51.100.5", "cfg.example.", dns.TypeA, forgeCustomerOption("acme"))
	if got := firstAnswerA(t, anonymous); got != "198.51.100.99" {
		t.Fatalf("anonymous spoof via Corefile config answer=%s want 198.51.100.99", got)
	}
	// Warm repeats stay isolated.
	acmeRepeat := customerQuery(t, c, ctx, "10.0.0.5", "cfg.example.", dns.TypeA, nil)
	if got := firstAnswerA(t, acmeRepeat); got != "198.51.100.5" {
		t.Errorf("acme repeat answer=%s want 198.51.100.5", got)
	}
}
