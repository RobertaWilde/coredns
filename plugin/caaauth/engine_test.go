package caaauth

import (
	"bytes"
	"encoding/json"
	"sync"
	"testing"
)

// TestBoundaryRecordMissing covers the "record does not exist" boundary:
// with the fail-closed default a request for a domain with no CAA row is
// denied with record-missing; the optional RFC opt-in mode allows it.
func TestBoundaryRecordMissing(t *testing.T) {
	table := NewTable()
	table.AddIssueCA("existing.example", "letsencrypt.org", "test")

	strict, _, alerts := testGuard(table, DefaultActionDeny)
	rec := strict.Check(Request{Domain: "unknown.example", CA: "letsencrypt.org"})
	if rec.Decision.Allowed {
		t.Fatal("missing record must be denied under default deny policy")
	}
	if rec.Decision.Reason != ReasonRecordMissing {
		t.Errorf("reason = %q, want %q", rec.Decision.Reason, ReasonRecordMissing)
	}
	if rec.Decision.Match != string(MatchNone) || rec.Decision.GoverningDomain != "" {
		t.Errorf("unexpected match metadata: %+v", rec.Decision)
	}
	if alerts.Len() != 1 {
		t.Fatalf("expected one violation alert, got %d", alerts.Len())
	}
	if alerts.Snapshot()[0].Reason != ReasonRecordMissing {
		t.Errorf("alert reason = %q", alerts.Snapshot()[0].Reason)
	}

	// Uppercase/trailing-dot normalization must reach the same missing row.
	rec = strict.Check(Request{Domain: "UNKNOWN.EXAMPLE.", CA: "letsencrypt.org"})
	if rec.Decision.Allowed || rec.Domain != "unknown.example" {
		t.Errorf("normalization failed: rec.Domain=%q decision=%+v", rec.Domain, rec.Decision)
	}

	// A subdomain inherits the ancestor row instead of being "missing".
	rec = strict.Check(Request{Domain: "api.existing.example", CA: "letsencrypt.org"})
	if !rec.Decision.Allowed || rec.Decision.Match != string(MatchAncestor) ||
		rec.Decision.GoverningDomain != "existing.example" {
		t.Errorf("ancestor inheritance broken: %+v", rec.Decision)
	}

	// RFC 8659 opt-in semantics: no CAA record means no restriction.
	permissive, _, permAlerts := testGuard(table, DefaultActionAllow)
	rec = permissive.Check(Request{Domain: "unknown.example", CA: "any-ca.example"})
	if !rec.Decision.Allowed || rec.Decision.Reason != ReasonAllow {
		t.Errorf("allow-default should permit missing record: %+v", rec.Decision)
	}
	if permAlerts.Len() != 0 {
		t.Errorf("allow-default must not alert, got %d", permAlerts.Len())
	}
}

// TestBoundaryEmptyRecord covers the "empty record" boundary: a CAA
// "issue ;" marker is an explicit empty allow set that denies every CA, and
// a row with no authorizing tag behaves the same way.
func TestBoundaryEmptyRecord(t *testing.T) {
	table := NewTable()
	table.MarkEmptyIssue("empty-issue.example", "zone")
	table.MarkEmptyIssueWild("empty-wild.example", "zone")
	table.UpsertRow(&DomainRow{Domain: "bare.example"}) // row exists, zero CA sets

	guard, _, alerts := testGuard(table, DefaultActionDeny)

	rec := guard.Check(Request{Domain: "empty-issue.example", CA: "letsencrypt.org"})
	if rec.Decision.Allowed {
		t.Fatal("empty issue record must deny all CAs")
	}
	if rec.Decision.Reason != ReasonEmptyAuthorization {
		t.Errorf("reason = %q, want %q", rec.Decision.Reason, ReasonEmptyAuthorization)
	}
	if len(rec.AllowedCAs) != 0 {
		t.Errorf("empty record must expose an empty allowed set, got %v", rec.AllowedCAs)
	}

	rec = guard.Check(Request{Domain: "*.empty-wild.example", CA: "letsencrypt.org", Wildcard: true})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonEmptyWildcardAuth {
		t.Errorf("empty issuewild must deny wildcard: %+v", rec.Decision)
	}

	rec = guard.Check(Request{Domain: "bare.example", CA: "letsencrypt.org"})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonNoAuthorizingTag {
		t.Errorf("row without authorizing tags must deny: %+v", rec.Decision)
	}

	// Even the operator/configured CA cannot pass an explicit empty marker.
	table.AddIssueCA("empty-issue.example", "letsencrypt.org", "later")
	rec = guard.Check(Request{Domain: "empty-issue.example", CA: "letsencrypt.org"})
	// Adding an explicit allow alongside the empty marker creates a conflict.
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonConflict || !rec.Decision.Conflict {
		t.Errorf("empty marker plus allow entries must fail closed as conflict: %+v", rec.Decision)
	}
	if alerts.Len() < 4 {
		t.Errorf("expected violation alerts for every denial, got %d", alerts.Len())
	}
}

// TestBoundaryWildcardRecord covers wildcard authorization: issuewild at an
// apex governs wildcard requests, issue is the RFC fallback, wildcard
// owner records match the wildcard name exactly and never apply to concrete
// siblings.
func TestBoundaryWildcardRecord(t *testing.T) {
	table := NewTable()
	table.AddIssueWildCA("wc-apex.example", "wild-ca.example", "corefile")
	table.AddIssueCA("fallback.example", "fallback-ca.example", "corefile")
	table.AddIssueCA("*.star-owner.example", "star-ca.example", "zone")
	table.AddIssueWildCA("only-wild.example", "wild-only-ca.example", "corefile")

	guard, _, alerts := testGuard(table, DefaultActionDeny)

	// issuewild set authorizes the wildcard request at the apex.
	rec := guard.Check(Request{Domain: "*.wc-apex.example", CA: "wild-ca.example"})
	if !rec.Decision.Allowed {
		t.Fatalf("issuewild CA should be allowed: %+v", rec.Decision)
	}
	if rec.Decision.MatchedCA != "wild-ca.example" || rec.Decision.Match != string(MatchAncestor) {
		t.Errorf("unexpected match: %+v", rec.Decision)
	}

	// A different CA is rejected for the wildcard path.
	rec = guard.Check(Request{Domain: "*.wc-apex.example", CA: "other-ca.example"})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonWildcardNotAuthorized {
		t.Errorf("unauthorized wildcard CA must be denied: %+v", rec.Decision)
	}

	// Without issuewild, the ordinary issue set is the wildcard fallback.
	rec = guard.Check(Request{Domain: "*.fallback.example", CA: "fallback-ca.example"})
	if !rec.Decision.Allowed || rec.Decision.Reason != ReasonAllow {
		t.Errorf("issue fallback for wildcard should allow: %+v", rec.Decision)
	}

	// A CAA row at the literal wildcard owner name matches that wildcard.
	rec = guard.Check(Request{Domain: "*.star-owner.example", CA: "star-ca.example"})
	if !rec.Decision.Allowed || rec.Decision.Match != string(MatchExact) {
		t.Errorf("wildcard owner row should match exactly: %+v", rec.Decision)
	}

	// The same wildcard-owner row must not authorize a concrete sibling.
	rec = guard.Check(Request{Domain: "www.star-owner.example", CA: "star-ca.example"})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonRecordMissing {
		t.Errorf("concrete sibling must not use wildcard owner row: %+v", rec.Decision)
	}

	// issuewild-only row does not authorize ordinary (non-wildcard) requests.
	rec = guard.Check(Request{Domain: "www.only-wild.example", CA: "wild-only-ca.example"})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonNoAuthorizingTag {
		t.Errorf("issuewild must not authorize concrete requests: %+v", rec.Decision)
	}

	// Explicit Wildcard flag with a concrete-looking domain still follows the
	// wildcard resolution path (callers may set the flag directly).
	rec = guard.Check(Request{Domain: "wc-apex.example", CA: "wild-ca.example", Wildcard: true})
	if !rec.Decision.Allowed {
		t.Errorf("explicit wildcard flag should use issuewild set: %+v", rec.Decision)
	}

	if alerts.Len() != 3 {
		t.Errorf("expected denials to alert, got %d alerts", alerts.Len())
	}
}

// TestBoundaryMultipleCAConflict covers multiple CAs on one domain: the
// allowed set is a union, every listed CA (and issuer identity / subdomain
// identity) passes, unlisted CAs fail, and contradictory statements are
// detected and fail closed with an alert.
func TestBoundaryMultipleCAConflict(t *testing.T) {
	table := NewTable()
	for _, ca := range []string{"letsencrypt.org", "pki.goog", "ssl.com"} {
		table.AddIssueCA("multi.example", ca, "corefile")
	}
	// Contradictory row: one explicit allow plus an empty deny marker.
	table.AddIssueCA("conflict.example", "ca-a.example", "zone")
	table.MarkEmptyIssue("conflict.example", "zone")

	guard, checks, alerts := testGuard(table, DefaultActionDeny)

	for _, ca := range []string{"letsencrypt.org", "pki.goog", "ssl.com"} {
		rec := guard.Check(Request{Domain: "multi.example", CA: ca})
		if !rec.Decision.Allowed {
			t.Errorf("listed CA %q should be allowed: %+v", ca, rec.Decision)
		}
		if rec.Decision.MatchedCA != ca {
			t.Errorf("MatchedCA = %q, want %q", rec.Decision.MatchedCA, ca)
		}
	}

	// Issuer identity is an alternative matching candidate.
	rec := guard.Check(Request{Domain: "multi.example", Issuer: "pki.goog"})
	if !rec.Decision.Allowed || rec.Decision.MatchedCA != "pki.goog" {
		t.Errorf("issuer identity should authorize: %+v", rec.Decision)
	}

	// Label-boundary subdomain of a listed CA matches.
	rec = guard.Check(Request{Domain: "multi.example", CA: "e5.letsencrypt.org"})
	if !rec.Decision.Allowed {
		t.Errorf("CA subdomain identity should match: %+v", rec.Decision)
	}

	// A fourth, unlisted CA is the conflict/unauthorized case.
	rec = guard.Check(Request{Domain: "multi.example", CA: "rogue-ca.example"})
	if rec.Decision.Allowed || rec.Decision.Reason != ReasonCANotAuthorized {
		t.Errorf("unlisted CA must be denied: %+v", rec.Decision)
	}
	if len(rec.AllowedCAs) != 3 {
		t.Errorf("effective allowed set should list 3 CAs, got %v", rec.AllowedCAs)
	}

	// Contradictory records are flagged, fail closed and raise an alert.
	rec = guard.Check(Request{Domain: "conflict.example", CA: "ca-a.example"})
	if rec.Decision.Allowed {
		t.Fatal("conflicting authorization must fail closed")
	}
	if rec.Decision.Reason != ReasonConflict || !rec.Decision.Conflict {
		t.Errorf("expected conflict decision, got %+v", rec.Decision)
	}
	var conflictAlert *ViolationEvent
	for _, event := range alerts.Snapshot() {
		if event.Reason == ReasonConflict {
			conflictAlert = event
		}
	}
	if conflictAlert == nil || !conflictAlert.Conflict {
		t.Fatalf("conflict violation alert missing: %+v", alerts.Snapshot())
	}

	// The structural record carries domain + allowed set + actual request.
	var found *CheckRecord
	for _, record := range checks.Snapshot() {
		if record.Domain == "multi.example" && record.Request.CA == "rogue-ca.example" {
			found = record
		}
	}
	if found == nil {
		t.Fatal("check ring missing the rogue-CA record")
	}
	if found.Seq == 0 || found.Timestamp.IsZero() {
		t.Error("record must carry sequence and timestamp")
	}
	if found.Request.Domain != "multi.example" || found.Decision.Reason != ReasonCANotAuthorized {
		t.Errorf("record structure wrong: %+v", found)
	}
}

// TestCheckRecordJSONShape verifies the stable JSON schema of the required
// table/request/decision record and the violation alert event.
func TestCheckRecordJSONShape(t *testing.T) {
	table := NewTable()
	table.AddIssueCA("json.example", "ca.example", "test")

	var recordBuf, alertBuf bytes.Buffer
	guard := NewGuard(Config{
		Table:         table,
		DefaultAction: DefaultActionDeny,
		Checks:        NewJSONLCheckSink(&recordBuf),
		Alerts:        NewJSONLAlerter(&alertBuf),
	})
	guard.Check(Request{Domain: "json.example", CA: "other.example", ClientIP: "127.0.0.9"})

	var record CheckRecord
	if err := json.Unmarshal(bytes.TrimSpace(recordBuf.Bytes()), &record); err != nil {
		t.Fatalf("check record JSON invalid: %v\n%s", err, recordBuf.String())
	}
	if record.Domain != "json.example" || len(record.AllowedCAs) != 1 || record.AllowedCAs[0] != "ca.example" {
		t.Errorf("record table fields wrong: %+v", record)
	}
	if record.Request.CA != "other.example" || record.Request.ClientIP != "127.0.0.9" {
		t.Errorf("record request fields wrong: %+v", record.Request)
	}
	if record.Decision.Allowed || record.Decision.Reason != ReasonCANotAuthorized {
		t.Errorf("record decision wrong: %+v", record.Decision)
	}

	var event ViolationEvent
	if err := json.Unmarshal(bytes.TrimSpace(alertBuf.Bytes()), &event); err != nil {
		t.Fatalf("alert JSON invalid: %v\n%s", err, alertBuf.String())
	}
	if event.Domain != "json.example" || event.RequestedCA != "other.example" || event.Reason != ReasonCANotAuthorized {
		t.Errorf("alert event wrong: %+v", event)
	}
}

// TestGuardConcurrentChecks exercises the engine under parallel use.
func TestGuardConcurrentChecks(t *testing.T) {
	table := NewTable()
	for i := 0; i < 50; i++ {
		table.AddIssueCA("d.example", []string{"a.example", "b.example"}[i%2], "test")
	}
	guard, checks, alerts := testGuard(table, DefaultActionDeny)

	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 2000; i++ {
				ca := "a.example"
				if (g+i)%3 == 0 {
					ca = "rogue.example"
				}
				guard.Check(Request{Domain: "d.example", CA: ca})
			}
		}(g)
	}
	wg.Wait()

	if checks.Len() != 1024 { // ring capacity
		t.Errorf("check ring len = %d, want capped at 1024", checks.Len())
	}
	if alerts.Len() != 1024 {
		t.Errorf("alert ring len = %d, want capped at 1024", alerts.Len())
	}
}
