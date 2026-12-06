package caaauth

import (
	"sync/atomic"
	"time"
)

// Default actions applied when the request domain has no authorization row
// anywhere on the CAA tree walk (the record does not exist).
const (
	// DefaultActionDeny is fail-closed mandatory enforcement: a domain with
	// no CAA authorization record may not be issued for. This is the plugin
	// default and matches the security posture of the feature.
	DefaultActionDeny = "deny"
	// DefaultActionAllow selects RFC 8659 opt-in semantics: the absence of
	// any CAA record means no CA restriction, so every requested CA passes.
	DefaultActionAllow = "allow"
)

// Machine-readable decision reasons.
const (
	ReasonAllow                 = "allow"
	ReasonRecordMissing         = "record-missing"
	ReasonEmptyAuthorization    = "empty-authorization"
	ReasonEmptyWildcardAuth     = "empty-wildcard-authorization"
	ReasonNoAuthorizingTag      = "no-authorizing-caa-tag"
	ReasonCANotAuthorized       = "ca-not-authorized"
	ReasonWildcardNotAuthorized = "wildcard-ca-not-authorized"
	ReasonConflict              = "conflicting-authorization"
)

// Request is the 「实际请求」 evaluated against the table: one certificate
// issuance authorization check for a domain and the CA/issuer asking.
type Request struct {
	// Domain is the certificate subject domain, e.g. "www.example.com" or
	// the wildcard owner "*.example.com".
	Domain string `json:"domain"`
	// CA is the requested CA identity (typically the CAA issue domain,
	// e.g. "letsencrypt.org").
	CA string `json:"ca"`
	// Issuer is an optional issuer identity or chain issuer domain/DN used
	// as an additional matching candidate.
	Issuer string `json:"issuer,omitempty"`
	// Wildcard marks a wildcard certificate request. It is derived from a
	// leading "*." label when unset.
	Wildcard bool `json:"wildcard,omitempty"`
	// ClientIP is the caller address, carried into alerts/audit records.
	ClientIP string `json:"client_ip,omitempty"`
}

// normalized returns a canonical copy of the request.
func (req Request) normalized() Request {
	out := req
	out.Domain = normalizeDomain(req.Domain)
	out.CA = normalizeCA(req.CA)
	out.Issuer = normalizeCA(req.Issuer)
	if !out.Wildcard && isWildcardDomain(out.Domain) {
		out.Wildcard = true
	}
	return out
}

// Decision is the verdict produced for a request BEFORE any response is
// written.
type Decision struct {
	// Allowed is the enforcement verdict.
	Allowed bool `json:"allowed"`
	// Reason is the machine-readable reason code.
	Reason string `json:"reason"`
	// Match is the table match kind: exact, ancestor or none.
	Match string `json:"match,omitempty"`
	// GoverningDomain is the table row that governed the decision.
	GoverningDomain string `json:"governing_domain,omitempty"`
	// MatchedCA is the allowed identity that matched the request.
	MatchedCA string `json:"matched_ca,omitempty"`
	// EffectiveCAs is the allowed-CA set applied to this request (the
	// relevant issue or issuewild set, resolved with RFC fallback).
	EffectiveCAs []string `json:"effective_cas,omitempty"`
	// Conflict reports that the governing row contained contradictory
	// authorization statements.
	Conflict bool `json:"conflict,omitempty"`
	// ConflictReasons lists the detected conflicts.
	ConflictReasons []string `json:"conflict_reasons,omitempty"`
}

// CheckRecord is one evaluation row tying the three required elements
// together: the requested domain, the allowed CA set found in the table and
// the actual request, plus the pre-response decision.
type CheckRecord struct {
	// Seq is the monotonic sequence within the Guard.
	Seq uint64 `json:"seq"`
	// Timestamp is when the check ran (UTC).
	Timestamp time.Time `json:"timestamp"`
	// Domain is the canonical requested domain.
	Domain string `json:"domain"`
	// AllowedCAs is the 「允许 CA 集」 applied by the table.
	AllowedCAs []string `json:"allowed_cas"`
	// Request is the 「实际请求」.
	Request Request `json:"request"`
	// Decision is the verdict reached before answering.
	Decision Decision `json:"decision"`
}

// Config configures a Guard.
type Config struct {
	// Table is the domain -> allowed-CA table. A nil table starts empty.
	Table *AuthorizationTable
	// DefaultAction is applied when no record exists: "deny" (default when
	// empty) or "allow".
	DefaultAction string
	// Checks receives every CheckRecord.
	Checks CheckSink
	// Alerts receives violation events for denied checks.
	Alerts Alerter
}

// Guard is the mandatory validation engine: it evaluates actual requests
// against the authorization table and drives audit records and violation
// alerts. It is safe for concurrent use.
type Guard struct {
	Table         *AuthorizationTable
	DefaultAction string
	Checks        CheckSink
	Alerts        Alerter

	seq atomic.Uint64
}

// NewGuard builds a Guard from cfg, applying safe defaults.
func NewGuard(cfg Config) *Guard {
	table := cfg.Table
	if table == nil {
		table = NewTable()
	}
	defaultAction := cfg.DefaultAction
	if defaultAction != DefaultActionAllow {
		defaultAction = DefaultActionDeny
	}
	return &Guard{
		Table:         table,
		DefaultAction: defaultAction,
		Checks:        cfg.Checks,
		Alerts:        cfg.Alerts,
	}
}

// Evaluate runs the mandatory table check for req and returns the decision
// without recording or alerting. It is the allocation-conscious hot path
// used by the performance gate.
func (g *Guard) Evaluate(req Request) Decision {
	r := req.normalized()
	row, kind := g.Table.Lookup(r.Domain)
	decision := Decision{Match: string(kind)}

	if row == nil {
		if g.DefaultAction == DefaultActionAllow {
			decision.Allowed = true
			decision.Reason = ReasonAllow
			return decision
		}
		decision.Reason = ReasonRecordMissing
		return decision
	}

	decision.GoverningDomain = row.Domain
	decision.Conflict = row.Conflict
	decision.ConflictReasons = append([]string(nil), row.ConflictReasons...)

	var effective AllowedCAs
	if r.Wildcard {
		effective, decision.Reason = wildcardSet(row)
	} else {
		effective, decision.Reason = issueSet(row)
	}
	decision.EffectiveCAs = effective.List()

	// Contradictory statements (empty deny marker alongside explicit allow
	// entries) fail closed regardless of set membership.
	if row.Conflict {
		decision.Allowed = false
		decision.Reason = ReasonConflict
		return decision
	}
	if effective.Len() == 0 {
		decision.Allowed = false
		return decision
	}

	matched, ok := matchRequestCA(effective, r)
	if !ok {
		decision.Allowed = false
		if r.Wildcard {
			decision.Reason = ReasonWildcardNotAuthorized
		} else {
			decision.Reason = ReasonCANotAuthorized
		}
		return decision
	}
	decision.Allowed = true
	decision.Reason = ReasonAllow
	decision.MatchedCA = matched
	return decision
}

// Check evaluates req, builds the structural CheckRecord (domain + allowed
// CA set + actual request + decision), updates metrics, dispatches the
// violation alert path on denial and fans the record out to check sinks.
// The returned record is the decision artifact the caller must act on
// BEFORE writing its response.
func (g *Guard) Check(req Request) *CheckRecord {
	r := req.normalized()
	decision := g.Evaluate(req)
	record := &CheckRecord{
		Seq:        g.seq.Add(1),
		Timestamp:  time.Now().UTC(),
		Domain:     r.Domain,
		AllowedCAs: append([]string(nil), decision.EffectiveCAs...),
		Request:    r,
		Decision:   decision,
	}

	checksTotal.WithLabelValues(resultLabel(decision.Allowed)).Inc()
	if !decision.Allowed {
		violationsTotal.WithLabelValues(decision.Reason).Inc()
		if g.Alerts != nil {
			g.Alerts.AlertViolation(&ViolationEvent{
				Seq:             record.Seq,
				Timestamp:       record.Timestamp,
				Domain:          r.Domain,
				RequestedCA:     r.CA,
				Issuer:          r.Issuer,
				Wildcard:        r.Wildcard,
				ClientIP:        r.ClientIP,
				Reason:          decision.Reason,
				GoverningDomain: decision.GoverningDomain,
				AllowedCAs:      append([]string(nil), decision.EffectiveCAs...),
				Conflict:        decision.Conflict,
			})
		}
	}
	if g.Checks != nil {
		g.Checks.ObserveCheck(record)
	}
	return record
}

// issueSet resolves the effective allowed set for an ordinary (non-wildcard)
// request. An empty "issue" marker is an explicit deny-all and wins over
// inherited/co-located entries; a row with only issuewild/reporting tags
// authorizes no ordinary CA.
func issueSet(row *DomainRow) (AllowedCAs, string) {
	if row.IssueEmpty {
		if row.Issue.Len() > 0 {
			return row.Issue, ReasonConflict
		}
		return nil, ReasonEmptyAuthorization
	}
	if row.Issue.Len() > 0 {
		return row.Issue, ReasonAllow
	}
	return nil, ReasonNoAuthorizingTag
}

// wildcardSet resolves the effective set for a wildcard certificate request.
// When "issuewild" statements exist they govern exclusively; otherwise the
// ordinary "issue" set is used as the RFC 8659 fallback.
func wildcardSet(row *DomainRow) (AllowedCAs, string) {
	if row.IssueWildEmpty {
		if row.IssueWild.Len() > 0 {
			return row.IssueWild, ReasonConflict
		}
		return nil, ReasonEmptyWildcardAuth
	}
	if row.IssueWild.Len() > 0 {
		return row.IssueWild, ReasonAllow
	}
	if row.IssueEmpty {
		if row.Issue.Len() > 0 {
			return row.Issue, ReasonConflict
		}
		return nil, ReasonEmptyAuthorization
	}
	if row.Issue.Len() > 0 {
		return row.Issue, ReasonAllow
	}
	return nil, ReasonNoAuthorizingTag
}

// matchRequestCA matches the request's CA and issuer identities against the
// effective allowed set. Either identity may authorize the request.
func matchRequestCA(set AllowedCAs, req Request) (string, bool) {
	for _, candidate := range []string{req.CA, req.Issuer} {
		if candidate == "" {
			continue
		}
		if set.Contains(candidate) {
			return candidate, true
		}
	}
	return "", false
}
