package ratelimit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/plugin/pkg/dnstest"
	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

type countingHandler struct {
	calls int
}

func (h *countingHandler) Name() string { return "next" }

func (h *countingHandler) ServeDNS(_ context.Context, _ dns.ResponseWriter, _ *dns.Msg) (int, error) {
	h.calls++
	return dns.RcodeSuccess, nil
}

func TestHandlerAdmitsThenRefuses(t *testing.T) {
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:  1,
		Window: time.Second,
		Clock:  func() time.Time { return testStart },
	})
	next := &countingHandler{}
	rl := &RateLimit{Next: next, limiter: limiter, keyMode: keyClientIP}

	msg := new(dns.Msg)
	msg.SetQuestion("example.org.", dns.TypeA)
	writer := dnstest.NewRecorder(&test.ResponseWriter{})

	code, err := rl.ServeDNS(context.Background(), writer, msg)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("first request: code=%d err=%v", code, err)
	}
	if next.calls != 1 {
		t.Fatalf("next calls = %d, want 1", next.calls)
	}

	code, err = rl.ServeDNS(context.Background(), writer, msg)
	if err != nil || code != dns.RcodeSuccess {
		t.Fatalf("limited request: code=%d err=%v", code, err)
	}
	if next.calls != 1 {
		t.Fatalf("limited request reached next plugin")
	}
	if writer.Msg == nil || writer.Msg.Rcode != dns.RcodeRefused {
		t.Fatalf("limited response rcode = %v, want REFUSED", writer.Msg)
	}
}

func TestRequestKeyModes(t *testing.T) {
	msg := new(dns.Msg)
	msg.SetQuestion("WWW.Example.ORG.", dns.TypeA)

	client := &RateLimit{keyMode: keyClientIP}
	if got := client.requestKey(context.Background(), &test.ResponseWriter{RemoteIP: "192.0.2.55"}, msg); got != "192.0.2.55" {
		t.Fatalf("client key = %q", got)
	}

	qname := &RateLimit{keyMode: keyQName}
	if got := qname.requestKey(context.Background(), &test.ResponseWriter{}, msg); got != "www.example.org." {
		t.Fatalf("qname key = %q", got)
	}

	global := &RateLimit{keyMode: keyGlobal}
	if got := global.requestKey(context.Background(), &test.ResponseWriter{RemoteIP: "192.0.2.55"}, msg); got != keyGlobal {
		t.Fatalf("global key = %q", got)
	}
}

func TestSetupParse(t *testing.T) {
	rl, err := parse(caddy.NewTestController("dns", `ratelimit 120 {
		window 2s
		cluster-size 3
		node-index 2
		key qname
		max-keys 99
		safe-start off
	}`))
	if err != nil {
		t.Fatalf("parse() error = %v", err)
	}
	if rl.keyMode != keyQName {
		t.Fatalf("keyMode = %q, want %q", rl.keyMode, keyQName)
	}
	if rl.limiter.share != 40 {
		t.Fatalf("share = %d, want 40", rl.limiter.share)
	}
	if rl.limiter.maxKeys != 99 {
		t.Fatalf("maxKeys = %d, want 99", rl.limiter.maxKeys)
	}
	if rl.limiter.safe {
		t.Fatal("safe-start off was ignored")
	}
}

func TestSetupParseDefaults(t *testing.T) {
	rl, err := parse(caddy.NewTestController("dns", `ratelimit 10`))
	if err != nil {
		t.Fatalf("parse() error = %v", err)
	}
	if rl.keyMode != keyClientIP {
		t.Fatalf("keyMode = %q, want %q", rl.keyMode, keyClientIP)
	}
	if rl.limiter.share != 10 {
		t.Fatalf("share = %d, want 10", rl.limiter.share)
	}
	if rl.limiter.windowNS != int64(time.Second) {
		t.Fatalf("window = %d, want %d", rl.limiter.windowNS, int64(time.Second))
	}
	if !rl.limiter.safe {
		t.Fatal("safe-start should default to on")
	}
}

func TestSetupParseErrors(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"missing limit", `ratelimit`, "argument count"},
		{"zero limit", `ratelimit 0`, "positive integer"},
		{"negative limit", `ratelimit -1`, "positive integer"},
		{"bad window", "ratelimit 1 {\nwindow nope\n}", "positive duration"},
		{"zero window", "ratelimit 1 {\nwindow 0s\n}", "positive duration"},
		{"zero cluster", "ratelimit 1 {\ncluster-size 0\n}", "positive integer"},
		{"bad node", "ratelimit 1 {\nnode-index nope\n}", "non-negative integer"},
		{"node out of range", "ratelimit 1 {\ncluster-size 2\nnode-index 2\n}", "less than cluster size"},
		{"bad key", "ratelimit 1 {\nkey tenant\n}", "unknown key mode"},
		{"bad max keys", "ratelimit 1 {\nmax-keys 0\n}", "positive integer"},
		{"bad safe start", "ratelimit 1 {\nsafe-start maybe\n}", "safe-start"},
		{"unknown option", "ratelimit 1 {\nmystery on\n}", "unknown option"},
		{"duplicate directive", "ratelimit 1\nratelimit 2", "plugin"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parse(caddy.NewTestController("dns", tc.input))
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %q, want substring %q", err, tc.want)
			}
		})
	}
}
