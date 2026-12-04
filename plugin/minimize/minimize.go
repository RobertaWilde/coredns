// Package minimize implements response minimization with internal-domain leak
// detection and auditable trimming.
//
// The plugin sits in the chain like the built-in minimal plugin: it captures
// the response produced by the plugins below it, computes the allowed record
// set from the query and the answer dependency closure, trims records outside
// that set (notably unsolicited Additional records carrying internal domain
// names), records a "query - allowed set - trimmed items" audit entry and then
// writes the minimized message to the client. The Answer section is preserved
// verbatim, so CNAME chains (including cross-zone chains) and wildcard answers
// keep their semantics.
package minimize

import (
	"context"
	"strings"

	"github.com/coredns/coredns/plugin"
	"github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/plugin/pkg/nonwriter"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

// minimizeHandler implements plugin.Handler.
type minimizeHandler struct {
	Next plugin.Handler
	min  *Minimizer
}

// Name implements plugin.Handler.
func (h *minimizeHandler) Name() string { return pluginName }

// ServeDNS captures the downstream response, minimizes it and writes the
// result through w.
func (h *minimizeHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if r == nil || len(r.Question) == 0 {
		return plugin.NextOrFailure(h.Name(), h.Next, ctx, w, r)
	}

	req := request.Request{Req: r, W: w}
	clientIP := req.IP()

	// Capture the downstream response instead of letting it write directly to
	// the client, mirroring plugin/minimal and other response-rewriting
	// plugins. The captured message is owned by this call and safe to mutate.
	nw := nonwriter.New(w)
	rcode, err := plugin.NextOrFailure(h.Name(), h.Next, ctx, nw, r)
	if err != nil {
		return rcode, err
	}
	if nw.Msg == nil {
		// The next plugin did not produce a message (it may have written to w
		// itself or handled the request out of band); nothing to minimize.
		return rcode, nil
	}

	rec := h.min.Minimize(r.Question[0], nw.Msg, clientIP)

	// Surface active leak removal in the CoreDNS log by default. The full
	// per-record detail is in the audit record/sink; this one-line warning is
	// the operational signal that internal domains were stuffed into a reply.
	trimmedLeaks := 0
	leakedNames := make([]string, 0, len(rec.Leaks))
	for _, event := range rec.Leaks {
		if event.Action == LeakActionTrimmed {
			trimmedLeaks++
			leakedNames = append(leakedNames, event.Name)
		}
	}
	if trimmedLeaks > 0 {
		log.Warningf("minimize: trimmed %d internal-domain leak record(s) from %s %s response: %s",
			trimmedLeaks, dns.TypeToString[r.Question[0].Qtype], r.Question[0].Name, strings.Join(leakedNames, ", "))
	}

	if err := w.WriteMsg(nw.Msg); err != nil {
		return dns.RcodeServerFailure, plugin.Error(h.Name(), err)
	}
	return 0, nil
}
