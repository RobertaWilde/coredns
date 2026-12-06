package caaauth

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/coredns/coredns/plugin"

	"github.com/miekg/dns"
)

// pluginName is the CoreDNS directive and Prometheus subsystem name.
const pluginName = "caaauth"

// DefaultCheckOptionCode is the private-use EDNS(0) option code (RFC 6891
// reserves 65001-65534 for local use) carrying the JSON authorization
// request on a check query.
const DefaultCheckOptionCode = 65001

// checkRequestPayload is the JSON body carried in the check EDNS option.
type checkRequestPayload struct {
	Domain   string `json:"domain"`
	CA       string `json:"ca"`
	Issuer   string `json:"issuer,omitempty"`
	Wildcard bool   `json:"wildcard,omitempty"`
}

// caaauthHandler implements plugin.Handler for the caaauth directive.
type caaauthHandler struct {
	Next      plugin.Handler
	guard     *Guard
	checkCode uint16
}

// Name implements plugin.Handler.
func (h *caaauthHandler) Name() string { return pluginName }

// ServeDNS evaluates authorization-check queries BEFORE writing a response
// and passes every other query through the chain unchanged.
//
// A check query carries an EDNS(0) LOCAL option with the configured code and
// a JSON Request payload. The plugin runs the mandatory table check, writes
// a TXT verdict record and returns REFUSED for denied checks (the enforcement
// point); the violation alert path has already fired inside the Guard.
func (h *caaauthHandler) ServeDNS(ctx context.Context, w dns.ResponseWriter, r *dns.Msg) (int, error) {
	if r == nil || len(r.Question) == 0 {
		return plugin.NextOrFailure(h.Name(), h.Next, ctx, w, r)
	}

	payload, isCheck := checkOptionData(r, h.checkCode)
	if !isCheck {
		return plugin.NextOrFailure(h.Name(), h.Next, ctx, w, r)
	}

	var parsed checkRequestPayload
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return h.writeVerdictResponse(w, r, &CheckRecord{
			Decision: Decision{Allowed: false, Reason: fmt.Sprintf("malformed-check-payload: %v", err)},
		})
	}

	request := Request{
		Domain:   parsed.Domain,
		CA:       parsed.CA,
		Issuer:   parsed.Issuer,
		Wildcard: parsed.Wildcard,
	}
	record := h.guard.Check(request)
	return h.writeVerdictResponse(w, r, record)
}

// writeVerdictResponse builds and writes the DNS verdict for a check. The
// decision is already final in record.Decision; this is the single response
// write point, i.e. the verdict is decided before the answer reaches the
// client.
func (h *caaauthHandler) writeVerdictResponse(w dns.ResponseWriter, r *dns.Msg, record *CheckRecord) (int, error) {
	response := new(dns.Msg)
	response.SetReply(r)

	allowed := record.Decision.Allowed
	status := "deny"
	rcode := dns.RcodeRefused
	if allowed {
		status = "allow"
		rcode = dns.RcodeSuccess
	}
	response.Rcode = rcode

	qname := r.Question[0].Name
	verdict := fmt.Sprintf("caaauth verdict=%s reason=%s domain=%s ca=%s",
		status, record.Decision.Reason, record.Domain, record.Request.CA)
	response.Answer = append(response.Answer, &dns.TXT{
		Hdr: dns.RR_Header{Name: qname, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{verdict},
	})

	if err := w.WriteMsg(response); err != nil {
		return dns.RcodeServerFailure, plugin.Error(h.Name(), err)
	}
	return dns.RcodeSuccess, nil
}

// checkOptionData extracts the raw payload of the EDNS(0) LOCAL option with
// the given code from r.
func checkOptionData(r *dns.Msg, code uint16) ([]byte, bool) {
	opt := r.IsEdns0()
	if opt == nil {
		return nil, false
	}
	for _, option := range opt.Option {
		local, ok := option.(*dns.EDNS0_LOCAL)
		if !ok || local.Code != code {
			continue
		}
		return local.Data, true
	}
	return nil, false
}
