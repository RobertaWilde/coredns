package pad

import (
	"context"

	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"github.com/coredns/coredns/request"

	"github.com/miekg/dns"
)

var log = clog.NewWithPlugin("pad")

// Pad is the response padding plugin handler.
type Pad struct {
	Next     plugin.Handler
	Strategy *Strategy
	Stats    *Stats
}

// Name implements the plugin.Handler interface.
func (p Pad) Name() string { return "pad" }

// ServeDNS implements the plugin.Handler interface.
func (p Pad) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	nw := &ResponseWriter{
		ResponseWriter: w,
		request:        r,
		strategy:       p.Strategy,
		stats:          p.Stats,
		server:         w.LocalAddr().String(),
	}
	return plugin.NextOrFailure(p.Name(), p.Next, ctx, nw, r)
}

// ResponseWriter adds an EDNS(0) PADDING option to responses so that their wire
// length matches a fixed bucket boundary.
type ResponseWriter struct {
	dns.ResponseWriter
	request  *dns.Msg
	strategy *Strategy
	stats    *Stats
	server   string
}

// WriteMsg implements the dns.ResponseWriter interface.
func (w *ResponseWriter) WriteMsg(res *dns.Msg) error {
	// A nil message or an empty response (no answer, authority or extra
	// sections) carries no query content to hide, so it passes through
	// unchanged.
	if res == nil || isEmpty(res) {
		w.stats.recordUnpadded(w.server, "empty", &w.stats.Empty)
		return w.ResponseWriter.WriteMsg(res)
	}

	state := request.Request{W: w.ResponseWriter, Req: w.request}
	limit := dns.MaxMsgSize
	if state.Proto() != "tcp" {
		limit = int(w.requestEDNSBufferSize())
	}

	// Ensure the OPT RR exists and strip any pre-existing padding, then
	// remeasure: the OPT RR itself is part of the message now and compression
	// (used for TCP and large UDP responses) makes its cost content dependent.
	hadEDNS0 := res.IsEdns0() != nil
	w.ensureEDNS0(res)
	opt := res.IsEdns0()
	removePadding(opt)

	length := res.Len()

	// The measured length includes the OPT RR but not the PADDING option.
	// Adding that option costs its 4 byte header plus one byte per padding
	// byte, so the payload is bucket minus length minus that header.
	decision, err := w.strategy.Compute(length, limit)
	if err != nil {
		// Response longer than the largest usable bucket: send it unchanged.
		w.stats.recordUnpadded(w.server, "no_bucket", &w.stats.NoBucket)
		if !hadEDNS0 {
			res.Extra = removeOPT(res)
		}
		return w.ResponseWriter.WriteMsg(res)
	}

	if decision.Padding == 0 {
		// Already exactly on a bucket boundary: no PADDING option is needed.
		w.stats.recordOnBoundary(w.server, decision)
		if !hadEDNS0 {
			res.Extra = removeOPT(res)
		}
		return w.ResponseWriter.WriteMsg(res)
	}
	if decision.Padding < optionHeaderSize {
		// A padding option always costs its 4 byte header, so a bucket less
		// than 4 bytes away cannot be reached; skip rather than overshoot it.
		w.stats.recordUnpadded(w.server, "no_bucket", &w.stats.NoBucket)
		if !hadEDNS0 {
			res.Extra = removeOPT(res)
		}
		return w.ResponseWriter.WriteMsg(res)
	}
	payloadBytes := decision.Padding - optionHeaderSize
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, payloadBytes)})

	// Verify the actual wire length after padding matches the bucket. A
	// mismatch means the computed mapping does not hold and the response must
	// not be sent with misleading padding.
	paddedLength := res.Len()
	if paddedLength != decision.Bucket {
		log.Warningf("padding verification failed: want bucket %d, got wire length %d", decision.Bucket, paddedLength)
		w.stats.recordUnpadded(w.server, "verify_failed", &w.stats.VerifyFailed)
		removePadding(opt)
		if !hadEDNS0 {
			res.Extra = removeOPT(res)
		}
		return w.ResponseWriter.WriteMsg(res)
	}

	decision.Padding = payloadBytes
	w.stats.recordPadded(w.server, decision)
	return w.ResponseWriter.WriteMsg(res)
}

// removeOPT returns the extra section without the OPT RR the plugin created,
// restoring a response that originally had no EDNS(0).
func removeOPT(res *dns.Msg) []dns.RR {
	extra := res.Extra[:0]
	for _, rr := range res.Extra {
		if _, ok := rr.(*dns.OPT); !ok {
			extra = append(extra, rr)
		}
	}
	return extra
}

// isEmpty reports whether the message has no resource records in any of its
// sections.
func isEmpty(res *dns.Msg) bool {
	return len(res.Answer) == 0 && len(res.Ns) == 0 && len(res.Extra) == 0
}

// requestEDNSBufferSize returns the requester's EDNS(0) UDP payload size,
// falling back to the 512 byte classical DNS limit when the request has no OPT
// RR.
func (w *ResponseWriter) requestEDNSBufferSize() uint16 {
	if option := w.request.IsEdns0(); option != nil {
		return option.UDPSize()
	}
	return dns.MinMsgSize
}

// ensureEDNS0 attaches an OPT RR to the response when the backend did not add
// one, reusing the requester's UDP payload size.
func (w *ResponseWriter) ensureEDNS0(res *dns.Msg) {
	if res.IsEdns0() == nil {
		size := uint16(dns.MinMsgSize)
		if option := w.request.IsEdns0(); option != nil {
			size = option.UDPSize()
		}
		res.SetEdns0(size, false)
	}
}

// removePadding drops any pre-existing PADDING option so the plugin fully
// controls the response padding.
func removePadding(opt *dns.OPT) {
	options := opt.Option[:0]
	for _, option := range opt.Option {
		if _, ok := option.(*dns.EDNS0_PADDING); !ok {
			options = append(options, option)
		}
	}
	opt.Option = options
}
