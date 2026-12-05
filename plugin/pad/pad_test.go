package pad

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

// staticHandler returns a fixed message. The transport (UDP/TCP) is determined
// by the dns.ResponseWriter supplied to ServeDNS.
type staticHandler struct {
	msg *dns.Msg
}

func (h staticHandler) Name() string { return "static" }

func (h staticHandler) ServeDNS(_ context.Context, w dns.ResponseWriter, _ *dns.Msg) (int, error) {
	if err := w.WriteMsg(h.msg); err != nil {
		return dns.RcodeServerFailure, err
	}
	return dns.RcodeSuccess, nil
}

func newRequest(udpSize uint16) *dns.Msg {
	req := new(dns.Msg)
	req.SetQuestion("example.org.", dns.TypeA)
	if udpSize > 0 {
		req.SetEdns0(udpSize, false)
	}
	return req
}

func newResponse() *dns.Msg {
	res := new(dns.Msg)
	res.SetQuestion("example.org.", dns.TypeA)
	res.Response = true
	res.Answer = append(res.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
		A:   []byte{10, 0, 0, 1},
	})
	return res
}

func newTestPad(t *testing.T, boundaries []int) Pad {
	t.Helper()
	strategy, err := NewStrategy(boundaries)
	if err != nil {
		t.Fatalf("unexpected strategy error: %v", err)
	}
	return Pad{Strategy: strategy, Stats: &Stats{}}
}

func findPadding(t *testing.T, msg *dns.Msg) *dns.EDNS0_PADDING {
	t.Helper()
	opt := msg.IsEdns0()
	if opt == nil {
		t.Fatal("response has no OPT RR")
	}
	for _, option := range opt.Option {
		if padding, ok := option.(*dns.EDNS0_PADDING); ok {
			return padding
		}
	}
	t.Fatal("response has no PADDING option")
	return nil
}

func TestServeDNSPadsToBucket(t *testing.T) {
	p := newTestPad(t, []int{128, 256, 512})
	p.Next = staticHandler{msg: newResponse()}

	req := newRequest(512)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := p.ServeDNS(context.Background(), rec, req)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("ServeDNS failed: code=%d err=%v", code, err)
	}

	padded := rec.Msg
	length := padded.Len()
	if length != 128 && length != 256 {
		t.Fatalf("padded length %d is not a fixed bucket", length)
	}

	padding := findPadding(t, padded)
	// The response gains an OPT RR (11 bytes), the option header (4 bytes) and
	// the padding payload.
	expectedPayload := length - newResponse().Len() - optRRHeaderSize - optionHeaderSize
	if len(padding.Padding) != expectedPayload {
		t.Fatalf("padding bytes %d do not match length delta", len(padding.Padding))
	}

	stats := p.Stats.Snapshot()
	if stats.Requests != 1 || stats.Padded != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if int(stats.PaddingBytes) != len(padding.Padding) {
		t.Fatalf("padding byte counter %d != %d", stats.PaddingBytes, len(padding.Padding))
	}
}

func TestServeDNSExactBoundary(t *testing.T) {
	res := newResponse()
	req := newRequest(512)
	res.SetEdns0(512, false)

	// Grow the response in fixed wire steps until its OPT-bearing length is
	// itself a usable bucket boundary: then the correct decision is padding
	// zero and no PADDING option may be emitted.
	target := 0
	for res.Len() < 100 {
		res.Answer = append(res.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
			A:   []byte{10, 0, 0, byte(len(res.Answer) + 1)},
		})
		if l := res.Len(); l >= minBoundary && l <= maxBoundary {
			target = l
		}
	}
	if target == 0 {
		t.Fatal("failed to construct a response exactly on a bucket boundary")
	}
	if res.Len() != target {
		// Trim back to the answer count that produced the exact boundary.
		for res.Len() > target {
			res.Answer = res.Answer[:len(res.Answer)-1]
		}
	}
	if res.Len() != target {
		t.Fatalf("setup failed: length %d != target %d", res.Len(), target)
	}

	p := newTestPad(t, []int{target, 256})
	p.Next = staticHandler{msg: res}

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, req); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	if rec.Msg.Len() != target {
		t.Fatalf("expected unchanged length %d, got %d", target, rec.Msg.Len())
	}
	if opt := rec.Msg.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if _, ok := option.(*dns.EDNS0_PADDING); ok {
				t.Fatal("no PADDING option expected when already on the boundary")
			}
		}
	}

	stats := p.Stats.Snapshot()
	if stats.OnBoundary != 1 || stats.Padded != 0 || stats.PaddingBytes != 0 {
		t.Fatalf("expected on-boundary accounting, got %+v", stats)
	}
}

func TestServeDNSAboveLargestBucket(t *testing.T) {
	res := newResponse()
	// Inflate the answer so the response exceeds the only configured bucket.
	for i := 0; i < 40; i++ {
		res.Answer = append(res.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
			A:   []byte{10, 0, 0, byte(i + 1)},
		})
	}

	p := newTestPad(t, []int{128})
	p.Next = staticHandler{msg: res}

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(4096)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	if rec.Msg.Len() != res.Len() {
		t.Fatalf("oversized response was modified: %d != %d", rec.Msg.Len(), res.Len())
	}
	if opt := rec.Msg.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			if _, ok := option.(*dns.EDNS0_PADDING); ok {
				t.Fatal("oversized response must not be padded")
			}
		}
	}

	stats := p.Stats.Snapshot()
	if stats.NoBucket != 1 || stats.Padded != 0 {
		t.Fatalf("expected no_bucket accounting, got %+v", stats)
	}
}

func TestServeDNSUDPLimit(t *testing.T) {
	// A small client buffer means the next bucket exceeds the transport limit.
	p := newTestPad(t, []int{128, 256, 512})
	p.Next = staticHandler{msg: newResponse()}

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(64)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	if rec.Msg.Len() > 64 {
		t.Fatalf("response %d exceeds client UDP buffer 64", rec.Msg.Len())
	}
	stats := p.Stats.Snapshot()
	if stats.NoBucket != 1 {
		t.Fatalf("expected no_bucket due to UDP limit, got %+v", stats)
	}
}

func TestServeDNSTCPUsesMaxMessageSize(t *testing.T) {
	res := newResponse()
	for i := 0; i < 30; i++ {
		res.Answer = append(res.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: "example.org.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
			A:   []byte{10, 0, 0, byte(i + 1)},
		})
	}
	// Production enables name compression for every TCP response in Scrub.
	res.Compress = true

	p := newTestPad(t, []int{256, 512, 1024})
	p.Next = staticHandler{msg: res}

	rec := dnstest.NewRecorder(&test.ResponseWriter{TCP: true})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	length := rec.Msg.Len()
	if length != 512 && length != 1024 {
		t.Fatalf("TCP response %d not on a bucket", length)
	}
	findPadding(t, rec.Msg)
}

func TestServeDNSEmptyResponse(t *testing.T) {
	p := newTestPad(t, []int{128})
	empty := new(dns.Msg)
	empty.SetQuestion("example.org.", dns.TypeA)
	empty.Response = true
	p.Next = staticHandler{msg: empty}

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	if rec.Msg.IsEdns0() != nil {
		t.Fatal("empty response must not gain an OPT/PADDING RR")
	}
	stats := p.Stats.Snapshot()
	if stats.Empty != 1 || stats.Requests != 1 {
		t.Fatalf("expected empty accounting, got %+v", stats)
	}
}

func TestServeDNSNilResponse(t *testing.T) {
	p := newTestPad(t, []int{128})
	p.Next = staticHandler{msg: nil}

	if _, err := p.ServeDNS(context.Background(), nilWriter{}, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	stats := p.Stats.Snapshot()
	if stats.Empty != 1 {
		t.Fatalf("expected empty accounting for nil message, got %+v", stats)
	}
}

// nilWriter accepts a nil message without dereferencing it, unlike the
// dnstest.Recorder which records res.Rcode.
type nilWriter struct{}

func (nilWriter) WriteMsg(*dns.Msg) error     { return nil }
func (nilWriter) Write(b []byte) (int, error) { return len(b), nil }
func (nilWriter) Close() error                { return nil }
func (nilWriter) TsigStatus() error           { return nil }
func (nilWriter) TsigTimersOnly(bool)         {}
func (nilWriter) Hijack()                     {}
func (nilWriter) LocalAddr() net.Addr         { return &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 53} }
func (nilWriter) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.ParseIP("10.240.0.1"), Port: 40212}
}
func (nilWriter) Network() string { return "udp" }

func TestServeDNSAddsEDNS0WhenMissing(t *testing.T) {
	p := newTestPad(t, []int{128, 256})
	p.Next = staticHandler{msg: newResponse()}

	// Request without an OPT RR: the plugin must still create the OPT RR
	// required to carry PADDING.
	req := newRequest(0)
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, req); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	padding := findPadding(t, rec.Msg)
	if len(padding.Padding) == 0 {
		t.Fatal("expected padding bytes on an OPT-less request")
	}
}

func TestServeDNSReplacesExistingPadding(t *testing.T) {
	res := newResponse()
	res.SetEdns0(512, false)
	opt := res.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, 7)})

	p := newTestPad(t, []int{128, 256})
	p.Next = staticHandler{msg: res}

	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	count := 0
	for _, option := range rec.Msg.IsEdns0().Option {
		if padding, ok := option.(*dns.EDNS0_PADDING); ok {
			count++
			if len(padding.Padding) == 7 {
				t.Fatal("existing padding was not replaced")
			}
		}
	}
	if count != 1 {
		t.Fatalf("expected exactly one PADDING option, got %d", count)
	}
}

func TestVerifyPaddingDecision(t *testing.T) {
	// The post-padding verification is the structural guarantee that the
	// length -> bucket -> padding mapping holds on the wire.
	strategy, _ := NewStrategy([]int{128, 256, 512})

	res := newResponse()
	res.SetEdns0(512, false)
	decision, err := strategy.Compute(res.Len(), dns.MaxMsgSize)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	res.IsEdns0().Option = append(res.IsEdns0().Option,
		&dns.EDNS0_PADDING{Padding: make([]byte, decision.Padding-optionHeaderSize)})

	if res.Len() != decision.Bucket {
		t.Fatalf("verification failed: wire length %d != bucket %d", res.Len(), decision.Bucket)
	}
}

func TestStatsAggregation(t *testing.T) {
	p := newTestPad(t, []int{128, 256})

	// First response: normal padding into the 128 byte bucket.
	p.Next = staticHandler{msg: newResponse()}
	rec := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}
	firstPadding := len(findPadding(t, rec.Msg).Padding)

	// Second response: empty, must be classified separately.
	empty := new(dns.Msg)
	empty.SetQuestion("example.org.", dns.TypeA)
	empty.Response = true
	p.Next = staticHandler{msg: empty}
	rec2 := dnstest.NewRecorder(&test.ResponseWriter{})
	if _, err := p.ServeDNS(context.Background(), rec2, newRequest(512)); err != nil {
		t.Fatalf("ServeDNS failed: %v", err)
	}

	stats := p.Stats.Snapshot()
	if stats.Requests != 2 {
		t.Fatalf("expected 2 requests, got %d", stats.Requests)
	}
	if stats.Padded != 1 || stats.Empty != 1 {
		t.Fatalf("unexpected classification: %+v", stats)
	}
	if int(stats.PaddingBytes) != firstPadding {
		t.Fatalf("padding bytes %d != %d", stats.PaddingBytes, firstPadding)
	}

	// Counters are monotonically non-decreasing across repeated snapshots.
	again := p.Stats.Snapshot()
	if again.PaddingBytes < stats.PaddingBytes || again.Requests < stats.Requests {
		t.Fatalf("stats moved backwards: %+v -> %+v", stats, again)
	}
}

// TestPerformance100k enforces the 100k padding computations under 300 ms
// performance gate.
func TestPerformance100k(t *testing.T) {
	strategy, err := NewStrategy(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	const iterations = 100000
	begin := time.Now()
	for i := 0; i < iterations; i++ {
		length := i % 1300
		if _, err := strategy.Compute(length, dns.MaxMsgSize); err != nil && length <= 1232 {
			t.Fatalf("unexpected error at length %d: %v", length, err)
		}
	}
	elapsed := time.Since(begin)

	const budget = 300 * time.Millisecond
	if elapsed > budget {
		t.Fatalf("100k computations took %s, budget is %s", elapsed, budget)
	}
	t.Logf("100k padding computations took %s (%.2f ns/op)", elapsed, float64(elapsed.Nanoseconds())/iterations)
}

func BenchmarkCompute(b *testing.B) {
	strategy, err := NewStrategy(nil)
	if err != nil {
		b.Fatalf("unexpected error: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := strategy.Compute(i%1300, dns.MaxMsgSize); err != nil {
			b.Fatalf("unexpected error: %v", err)
		}
	}
}

var _ plugin.Handler = Pad{}
