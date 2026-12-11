package ratelimit

import (
	"context"
	"strings"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

const (
	pluginName  = "ratelimit"
	keyClientIP = "client-ip"
	keyQName    = "qname"
	keyGlobal   = "global"
)

// RateLimit applies a globally partitioned quota before handing a request to
// the next plugin.
type RateLimit struct {
	Next    plugin.Handler
	limiter *Limiter
	keyMode string
}

// ServeDNS implements plugin.Handler.
func (r *RateLimit) ServeDNS(ctx context.Context, w dns.ResponseWriter, msg *dns.Msg) (int, error) {
	key := r.requestKey(ctx, w, msg)
	if !r.limiter.Allow(key) {
		response := new(dns.Msg).SetRcode(msg, dns.RcodeRefused)
		if err := w.WriteMsg(response); err != nil {
			return dns.RcodeServerFailure, err
		}
		return dns.RcodeSuccess, nil
	}
	return plugin.NextOrFailure(r.Name(), r.Next, ctx, w, msg)
}

func (r *RateLimit) requestKey(_ context.Context, w dns.ResponseWriter, msg *dns.Msg) string {
	switch r.keyMode {
	case keyQName:
		state := request.Request{W: w, Req: msg}
		return state.Name()
	case keyGlobal:
		return keyGlobal
	default:
		state := request.Request{W: w, Req: msg}
		if ip := state.IP(); ip != "" {
			return strings.ToLower(ip)
		}
		return "unknown"
	}
}

// Name implements plugin.Handler.
func (r *RateLimit) Name() string { return pluginName }
