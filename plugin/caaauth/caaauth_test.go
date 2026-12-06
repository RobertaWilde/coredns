package caaauth

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

type captureWriter struct {
	test.ResponseWriter
	msg *dns.Msg
}

func (w *captureWriter) WriteMsg(m *dns.Msg) error {
	w.msg = m
	return nil
}

type stubNext struct {
	called bool
	resp   *dns.Msg
}

func (s *stubNext) Name() string { return "stub" }

func (s *stubNext) ServeDNS(_ context.Context, w dns.ResponseWriter, _ *dns.Msg) (int, error) {
	s.called = true
	if s.resp != nil {
		return dns.RcodeSuccess, w.WriteMsg(s.resp)
	}
	return dns.RcodeSuccess, nil
}

func newCheckQuery(t *testing.T, code uint16, payload any) *dns.Msg {
	t.Helper()
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	m := new(dns.Msg)
	m.SetQuestion("caa-check.example.", dns.TypeTXT)
	m.SetEdns0(4096, false)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{Code: code, Data: data})
	return m
}

func newTestHandler(t *testing.T, code uint16) (*caaauthHandler, *RingAlerter, *stubNext) {
	t.Helper()
	table := NewTable()
	table.AddIssueCA("example.com", "letsencrypt.org", "test")
	guard, _, alerts := testGuard(table, DefaultActionDeny)
	next := &stubNext{}
	return &caaauthHandler{Next: next, guard: guard, checkCode: code}, alerts, next
}

func txtVerdict(t *testing.T, msg *dns.Msg) string {
	t.Helper()
	if len(msg.Answer) != 1 {
		t.Fatalf("expected exactly 1 answer RR, got %d: %+v", len(msg.Answer), msg.Answer)
	}
	txt, ok := msg.Answer[0].(*dns.TXT)
	if !ok {
		t.Fatalf("answer is %T, want *dns.TXT", msg.Answer[0])
	}
	return strings.Join(txt.Txt, "")
}

func TestHandlerCheckAllowed(t *testing.T) {
	handler, alerts, next := newTestHandler(t, DefaultCheckOptionCode)
	cw := &captureWriter{}
	req := newCheckQuery(t, DefaultCheckOptionCode, checkRequestPayload{
		Domain: "www.example.com",
		CA:     "letsencrypt.org",
	})

	rcode, err := handler.ServeDNS(context.Background(), cw, req)
	if err != nil || rcode != dns.RcodeSuccess {
		t.Fatalf("ServeDNS = (%d, %v)", rcode, err)
	}
	if next.called {
		t.Error("check query must be terminated by caaauth, not passed to Next")
	}
	if cw.msg == nil {
		t.Fatal("no response written")
	}
	if cw.msg.Rcode != dns.RcodeSuccess {
		t.Errorf("allow rcode = %d, want NOERROR", cw.msg.Rcode)
	}
	verdict := txtVerdict(t, cw.msg)
	if !strings.Contains(verdict, "verdict=allow") || !strings.Contains(verdict, "reason=allow") {
		t.Errorf("unexpected verdict TXT: %q", verdict)
	}
	if alerts.Len() != 0 {
		t.Errorf("allowed check must not alert, got %d", alerts.Len())
	}
}

func TestHandlerCheckDeniedAlerts(t *testing.T) {
	handler, alerts, next := newTestHandler(t, DefaultCheckOptionCode)
	cw := &captureWriter{}
	req := newCheckQuery(t, DefaultCheckOptionCode, checkRequestPayload{
		Domain: "unknown.example",
		CA:     "rogue-ca.example",
	})

	if _, err := handler.ServeDNS(context.Background(), cw, req); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if next.called {
		t.Error("denied check must be terminated by caaauth")
	}
	if cw.msg.Rcode != dns.RcodeRefused {
		t.Errorf("deny rcode = %d, want REFUSED", cw.msg.Rcode)
	}
	verdict := txtVerdict(t, cw.msg)
	if !strings.Contains(verdict, "verdict=deny") || !strings.Contains(verdict, "reason=record-missing") {
		t.Errorf("unexpected denial verdict: %q", verdict)
	}
	if alerts.Len() != 1 {
		t.Fatalf("expected one violation alert, got %d", alerts.Len())
	}
	event := alerts.Snapshot()[0]
	if event.Domain != "unknown.example" || event.RequestedCA != "rogue-ca.example" ||
		event.Reason != ReasonRecordMissing {
		t.Errorf("alert event wrong: %+v", event)
	}
}

func TestHandlerPassesThroughNonCheckQueries(t *testing.T) {
	handler, _, next := newTestHandler(t, DefaultCheckOptionCode)
	next.resp = new(dns.Msg)
	next.resp.SetRcode(new(dns.Msg), dns.RcodeSuccess)

	plain := new(dns.Msg)
	plain.SetQuestion("example.org.", dns.TypeA)
	cw := &captureWriter{}
	if _, err := handler.ServeDNS(context.Background(), cw, plain); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if !next.called {
		t.Error("plain query must be passed to Next")
	}
}

func TestHandlerCustomCheckCode(t *testing.T) {
	handler, _, next := newTestHandler(t, 65010)

	// Option on the default code is not ours: pass through.
	cw := &captureWriter{}
	req := newCheckQuery(t, DefaultCheckOptionCode, checkRequestPayload{Domain: "example.com", CA: "letsencrypt.org"})
	if _, err := handler.ServeDNS(context.Background(), cw, req); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if !next.called {
		t.Error("option with non-configured code must pass through")
	}

	// Option on the configured code is handled.
	next.called = false
	cw2 := &captureWriter{}
	req2 := newCheckQuery(t, 65010, checkRequestPayload{Domain: "example.com", CA: "letsencrypt.org"})
	if _, err := handler.ServeDNS(context.Background(), cw2, req2); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if next.called {
		t.Error("configured-code check must be terminated")
	}
	if cw2.msg == nil || cw2.msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected allow response, got %+v", cw2.msg)
	}
}

func TestHandlerMalformedPayload(t *testing.T) {
	handler, _, _ := newTestHandler(t, DefaultCheckOptionCode)
	m := new(dns.Msg)
	m.SetQuestion("caa-check.example.", dns.TypeTXT)
	m.SetEdns0(4096, false)
	m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_LOCAL{
		Code: DefaultCheckOptionCode,
		Data: []byte("{not-json"),
	})
	cw := &captureWriter{}
	if _, err := handler.ServeDNS(context.Background(), cw, m); err != nil {
		t.Fatalf("ServeDNS: %v", err)
	}
	if cw.msg == nil || cw.msg.Rcode != dns.RcodeRefused {
		t.Fatalf("malformed payload should produce a refusal response, got %+v", cw.msg)
	}
	verdict := txtVerdict(t, cw.msg)
	if !strings.Contains(verdict, "malformed-check-payload") {
		t.Errorf("expected malformed reason in TXT, got %q", verdict)
	}
}

func TestCheckOptionDataAbsent(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	if _, ok := checkOptionData(m, DefaultCheckOptionCode); ok {
		t.Error("query without OPT must not contain check data")
	}
	m.SetEdns0(4096, false)
	if _, ok := checkOptionData(m, DefaultCheckOptionCode); ok {
		t.Error("OPT without LOCAL option must not contain check data")
	}
}
