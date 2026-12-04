package minimize

import (
	"context"
	"errors"
	"testing"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

// stubHandler is a downstream plugin that writes a canned response.
type stubHandler struct {
	response *dns.Msg
	rcode    int
	err      error
}

func (s *stubHandler) Name() string { return "stub" }

func (s *stubHandler) ServeDNS(_ context.Context, w dns.ResponseWriter, _ *dns.Msg) (int, error) {
	if s.response != nil {
		_ = w.WriteMsg(s.response)
	}
	return s.rcode, s.err
}

func cannedResponse() *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(new(dns.Msg))
	resp.Rcode = dns.RcodeSuccess
	resp.Answer = []dns.RR{
		test.A("app.example.com. 30 IN A 203.0.113.10"),
	}
	resp.Extra = []dns.RR{
		test.A("db.internal.corp. 60 IN A 10.1.2.3"),
		test.OPT(4096, true),
	}
	return resp
}

func TestHandlerServeDNSMinimizes(t *testing.T) {
	ring := NewRingAuditor(8)
	minimizer := New(Config{InternalSuffixes: []string{"internal.corp"}, Auditor: ring})
	h := &minimizeHandler{Next: &stubHandler{response: cannedResponse()}, min: minimizer}

	req := new(dns.Msg)
	req.SetQuestion("app.example.com.", dns.TypeA)
	recorder := dnstest.NewRecorder(&test.ResponseWriter{RemoteIP: "198.51.100.7"})

	rcode, err := h.ServeDNS(context.Background(), recorder, req)
	if err != nil {
		t.Fatalf("ServeDNS returned error: %v", err)
	}
	if rcode != 0 {
		t.Fatalf("expected rcode 0 after writing, got %d", rcode)
	}
	if recorder.Msg == nil {
		t.Fatal("expected the minimized message to be written to the recorder")
	}
	if len(recorder.Msg.Answer) != 1 || recorder.Msg.Answer[0].String() != cannedResponse().Answer[0].String() {
		t.Fatalf("answer must be preserved: %v", recorder.Msg.Answer)
	}
	if len(recorder.Msg.Extra) != 1 {
		t.Fatalf("expected only OPT in written response, got %v", recorder.Msg.Extra)
	}
	if _, ok := recorder.Msg.Extra[0].(*dns.OPT); !ok {
		t.Fatalf("expected OPT retained, got %T", recorder.Msg.Extra[0])
	}
	if ring.Len() != 1 {
		t.Fatalf("expected one audit record, ring len=%d", ring.Len())
	}
	audit := ring.Snapshot()[0]
	if audit.ClientIP != "198.51.100.7" {
		t.Fatalf("expected client IP from writer, got %q", audit.ClientIP)
	}
	if len(audit.Trimmed) != 1 || !audit.Trimmed[0].Leak {
		t.Fatalf("expected one trimmed leak, got %+v", audit.Trimmed)
	}
}

func TestHandlerNilDownstreamMessage(t *testing.T) {
	h := &minimizeHandler{
		Next: &stubHandler{response: nil},
		min:  New(Config{}),
	}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	recorder := dnstest.NewRecorder(&test.ResponseWriter{})

	rcode, err := h.ServeDNS(context.Background(), recorder, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rcode != 0 {
		t.Fatalf("expected rcode 0, got %d", rcode)
	}
	if recorder.Msg != nil {
		t.Fatalf("no message should be written when downstream wrote none, got %v", recorder.Msg)
	}
}

func TestHandlerDownstreamErrorPropagated(t *testing.T) {
	wantErr := errors.New("backend failure")
	next := plugin.HandlerFunc(func(context.Context, dns.ResponseWriter, *dns.Msg) (int, error) {
		return dns.RcodeServerFailure, wantErr
	})
	h := &minimizeHandler{Next: next, min: New(Config{})}

	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	recorder := dnstest.NewRecorder(&test.ResponseWriter{})

	rcode, err := h.ServeDNS(context.Background(), recorder, req)
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected downstream error to propagate, got %v", err)
	}
	if rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL rcode, got %d", rcode)
	}
}

func TestHandlerEmptyQuestionPassesThrough(t *testing.T) {
	called := false
	next := plugin.HandlerFunc(func(_ context.Context, _ dns.ResponseWriter, _ *dns.Msg) (int, error) {
		called = true
		return dns.RcodeSuccess, nil
	})
	h := &minimizeHandler{Next: next, min: New(Config{})}

	rcode, err := h.ServeDNS(context.Background(), dnstest.NewRecorder(&test.ResponseWriter{}), new(dns.Msg))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rcode != dns.RcodeSuccess || !called {
		t.Fatalf("expected passthrough to next, rcode=%d called=%v", rcode, called)
	}
}

func TestHandlerName(t *testing.T) {
	h := &minimizeHandler{min: New(Config{})}
	if h.Name() != "minimize" {
		t.Fatalf("unexpected plugin name %q", h.Name())
	}
}
