// Package caaauth implements mandatory CAA (DNS Certification Authority
// Authorization, RFC 8659) enforcement for certificate issuance requests.
//
// The plugin maintains the structural authorization table
//
//	domain  ->  allowed CA set
//
// built from Corefile configuration and/or real CAA resource records, and
// evaluates every actual issuance request (domain + requested CA + issuer)
// against that table before a DNS verdict is written. Denied checks are
// reported through the violation alert path (CoreDNS log, Prometheus
// counters and optional JSONL sink).
package caaauth

import (
	"sort"
	"strings"
	"sync"
)

// MatchKind describes how a table row governs a request domain.
type MatchKind string

const (
	// MatchExact means a row exists at the requested owner name.
	MatchExact MatchKind = "exact"
	// MatchAncestor means the governing row sits at a parent domain after the
	// CAA tree walk; CAA records are inherited by subdomains.
	MatchAncestor MatchKind = "ancestor"
	// MatchNone means no authorization row exists anywhere on the walk path.
	MatchNone MatchKind = "none"
)

// normalizeDomain canonicalizes a domain/owner name used as a table key:
// lower-case and without a trailing root dot. The wildcard label "*" is
// preserved.
func normalizeDomain(name string) string {
	name = strings.TrimSpace(name)
	name = strings.ToLower(name)
	name = strings.TrimSuffix(name, ".")
	if name == "." {
		return ""
	}
	return name
}

// normalizeCA canonicalizes a CA/issuer identity. CAA issue values are DNS
// domain names (for example "letsencrypt.org"); display names are accepted
// and compared case-insensitively.
func normalizeCA(ca string) string {
	ca = strings.TrimSpace(ca)
	ca = strings.ToLower(ca)
	ca = strings.TrimSuffix(ca, ".")
	return ca
}

// isWildcardDomain reports whether d is a wildcard certificate owner such as
// "*.example.com".
func isWildcardDomain(d string) bool {
	return strings.HasPrefix(d, "*.")
}

// parentDomain returns the parent domain of d, or "" when d is a top-level
// label (for example "com"). For "*.example.com" the parent is
// "example.com", matching the CAA walk after the wildcard label.
func parentDomain(d string) string {
	idx := strings.IndexByte(d, '.')
	if idx < 0 {
		return ""
	}
	return d[idx+1:]
}

// identityMatches reports whether candidate is equal to allowed or is a
// label-boundary subdomain of it. Both arguments must be normalized.
func identityMatches(candidate, allowed string) bool {
	if candidate == allowed {
		return true
	}
	return strings.HasSuffix(candidate, "."+allowed)
}

func appendUnique(list []string, value string) []string {
	for _, existing := range list {
		if existing == value {
			return list
		}
	}
	return append(list, value)
}

// AllowedCAs is the 「允许 CA 集」 of one authorization row: the set of
// canonical CA/issuer identities authorized to issue certificates.
type AllowedCAs map[string]struct{}

// NewAllowedCAs builds an allowed-CA set from identities.
func NewAllowedCAs(cas ...string) AllowedCAs {
	set := make(AllowedCAs, len(cas))
	for _, ca := range cas {
		set.Add(ca)
	}
	return set
}

// Add inserts a CA identity. Empty identities are ignored.
func (s AllowedCAs) Add(ca string) {
	if s == nil {
		return
	}
	if canonical := normalizeCA(ca); canonical != "" {
		s[canonical] = struct{}{}
	}
}

// Contains reports whether candidate is authorized by the set. Exact
// identities match; a candidate that is a label-boundary subdomain of a
// listed identity also matches (for example "ca.letsencrypt.org" matches
// "letsencrypt.org").
func (s AllowedCAs) Contains(candidate string) bool {
	canonical := normalizeCA(candidate)
	if canonical == "" {
		return false
	}
	if _, ok := s[canonical]; ok {
		return true
	}
	for allowed := range s {
		if identityMatches(canonical, allowed) {
			return true
		}
	}
	return false
}

// List returns the identities sorted for stable JSON output and tests.
func (s AllowedCAs) List() []string {
	out := make([]string, 0, len(s))
	for ca := range s {
		out = append(out, ca)
	}
	sort.Strings(out)
	return out
}

// Len returns the number of distinct authorized identities.
func (s AllowedCAs) Len() int { return len(s) }

// DomainRow is one row of the authorization table: an owner domain together
// with the CA sets authorized by its CAA records, split by the CAA tag that
// granted them.
type DomainRow struct {
	// Domain is the canonical owner name the row is keyed by.
	Domain string `json:"domain"`
	// Issue holds CAs authorized by "issue" records (ordinary certificates).
	Issue AllowedCAs `json:"issue,omitempty"`
	// IssueWild holds CAs authorized by "issuewild" records (wildcard certs).
	IssueWild AllowedCAs `json:"issuewild,omitempty"`
	// IssueEmpty is true when an "issue" record carries the empty issuer
	// value (";" in zone syntax), which authorizes no CA at all.
	IssueEmpty bool `json:"issue_empty,omitempty"`
	// IssueWildEmpty is the wildcard counterpart of IssueEmpty.
	IssueWildEmpty bool `json:"issuewild_empty,omitempty"`
	// Conflict marks contradictory statements on this row (an explicit
	// allow set coexisting with an empty deny marker). The engine fails
	// closed on a conflicting row.
	Conflict bool `json:"conflict,omitempty"`
	// ConflictReasons lists machine-readable conflict descriptions.
	ConflictReasons []string `json:"conflict_reasons,omitempty"`
	// Sources records where the row was loaded from (Corefile/zone file).
	Sources []string `json:"sources,omitempty"`
}

func (r *DomainRow) ensureSets() {
	if r.Issue == nil {
		r.Issue = NewAllowedCAs()
	}
	if r.IssueWild == nil {
		r.IssueWild = NewAllowedCAs()
	}
}

func (r *DomainRow) addConflict(reason string) {
	r.Conflict = true
	r.ConflictReasons = appendUnique(r.ConflictReasons, reason)
}

// clone returns a deep-enough copy safe to hand to a caller after the table
// lock has been released.
func (r *DomainRow) clone() *DomainRow {
	if r == nil {
		return nil
	}
	cp := &DomainRow{
		Domain:          r.Domain,
		IssueEmpty:      r.IssueEmpty,
		IssueWildEmpty:  r.IssueWildEmpty,
		Conflict:        r.Conflict,
		ConflictReasons: append([]string(nil), r.ConflictReasons...),
		Sources:         append([]string(nil), r.Sources...),
		Issue:           NewAllowedCAs(r.Issue.List()...),
		IssueWild:       NewAllowedCAs(r.IssueWild.List()...),
	}
	return cp
}

// AuthorizationTable is the required 「域名 -> 允许 CA 集」 table. It is safe
// for concurrent use. Rows are merged while loading; evaluations read
// copies so a reload cannot race an in-flight decision.
type AuthorizationTable struct {
	mu   sync.RWMutex
	rows map[string]*DomainRow
}

// NewTable creates an empty authorization table.
func NewTable() *AuthorizationTable {
	return &AuthorizationTable{rows: make(map[string]*DomainRow)}
}

// rowLocked returns the row for domain, creating it. The caller must hold
// the write lock.
func (t *AuthorizationTable) rowLocked(domain string) *DomainRow {
	key := normalizeDomain(domain)
	row, ok := t.rows[key]
	if !ok {
		row = &DomainRow{Domain: key}
		t.rows[key] = row
	}
	row.ensureSets()
	return row
}

// recomputeConflictLocked derives conflict flags from the merged statements.
// The caller must hold the write lock.
func (t *AuthorizationTable) recomputeConflictLocked(row *DomainRow) {
	row.Conflict = false
	row.ConflictReasons = nil
	if row.IssueEmpty && row.Issue.Len() > 0 {
		row.addConflict("empty-issue-with-allowed-cas")
	}
	if row.IssueWildEmpty && row.IssueWild.Len() > 0 {
		row.addConflict("empty-issuewild-with-allowed-cas")
	}
}

// AddIssueCA adds CA to the ordinary ("issue") allowed set of domain.
func (t *AuthorizationTable) AddIssueCA(domain, ca, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(domain)
	row.Issue.Add(ca)
	if source != "" {
		row.Sources = appendUnique(row.Sources, source)
	}
	t.recomputeConflictLocked(row)
}

// AddIssueWildCA adds CA to the wildcard ("issuewild") allowed set of domain.
func (t *AuthorizationTable) AddIssueWildCA(domain, ca, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(domain)
	row.IssueWild.Add(ca)
	if source != "" {
		row.Sources = appendUnique(row.Sources, source)
	}
	t.recomputeConflictLocked(row)
}

// MarkEmptyIssue records an empty "issue" marker (CAA issue ";") for domain.
func (t *AuthorizationTable) MarkEmptyIssue(domain, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(domain)
	row.IssueEmpty = true
	if source != "" {
		row.Sources = appendUnique(row.Sources, source)
	}
	t.recomputeConflictLocked(row)
}

// MarkEmptyIssueWild records an empty "issuewild" marker for domain.
func (t *AuthorizationTable) MarkEmptyIssueWild(domain, source string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(domain)
	row.IssueWildEmpty = true
	if source != "" {
		row.Sources = appendUnique(row.Sources, source)
	}
	t.recomputeConflictLocked(row)
}

// UpsertRow merges an externally built row into the table.
func (t *AuthorizationTable) UpsertRow(incoming *DomainRow) {
	if incoming == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(incoming.Domain)
	for _, ca := range incoming.Issue.List() {
		row.Issue.Add(ca)
	}
	for _, ca := range incoming.IssueWild.List() {
		row.IssueWild.Add(ca)
	}
	row.IssueEmpty = row.IssueEmpty || incoming.IssueEmpty
	row.IssueWildEmpty = row.IssueWildEmpty || incoming.IssueWildEmpty
	row.Sources = append(row.Sources, incoming.Sources...)
	row.Sources = dedupeStrings(row.Sources)
	t.recomputeConflictLocked(row)
}

// Lookup implements the CAA tree walk for a request domain. It returns the
// nearest row on the path from the requested name toward the root and the
// match kind. A wildcard owner key ("*.example.com") is the exact requested
// name for wildcard requests; concrete subdomains never walk through a
// sibling wildcard owner.
func (t *AuthorizationTable) Lookup(domain string) (*DomainRow, MatchKind) {
	key := normalizeDomain(domain)
	t.mu.RLock()
	defer t.mu.RUnlock()

	if row, ok := t.rows[key]; ok {
		return row.clone(), MatchExact
	}
	for parent := parentDomain(key); parent != ""; parent = parentDomain(parent) {
		if row, ok := t.rows[parent]; ok {
			return row.clone(), MatchAncestor
		}
	}
	if row, ok := t.rows[""]; ok {
		return row.clone(), MatchAncestor
	}
	return nil, MatchNone
}

// Len returns the number of domain rows currently in the table.
func (t *AuthorizationTable) Len() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.rows)
}

// Domains returns the sorted table keys.
func (t *AuthorizationTable) Domains() []string {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]string, 0, len(t.rows))
	for domain := range t.rows {
		out = append(out, domain)
	}
	sort.Strings(out)
	return out
}

// Snapshot returns clones of all rows keyed by domain.
func (t *AuthorizationTable) Snapshot() map[string]*DomainRow {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make(map[string]*DomainRow, len(t.rows))
	for domain, row := range t.rows {
		out[domain] = row.clone()
	}
	return out
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := in[:0]
	for _, value := range in {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		out = append(out, value)
	}
	return out
}
