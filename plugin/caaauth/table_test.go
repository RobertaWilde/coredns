package caaauth

import (
	"fmt"
	"sync"
	"testing"
)

func TestNormalizationAndIdentityMatch(t *testing.T) {
	cases := []struct {
		got, want string
	}{
		{"  Example.COM. ", "example.com"},
		{"LETSENCRYPT.ORG", "letsencrypt.org"},
		{"*.Wild.Example.", "*.wild.example"},
		{".", ""},
	}
	for _, tc := range cases {
		if got := normalizeDomain(tc.got); got != tc.want {
			t.Errorf("normalizeDomain(%q) = %q, want %q", tc.got, got, tc.want)
		}
		if got := normalizeCA(tc.got); got != tc.want {
			t.Errorf("normalizeCA(%q) = %q, want %q", tc.got, got, tc.want)
		}
	}

	if !identityMatches("ca.letsencrypt.org", "letsencrypt.org") {
		t.Error("expected label-boundary subdomain match")
	}
	if identityMatches("notletsencrypt.org", "letsencrypt.org") {
		t.Error("must not match without a label boundary")
	}
	if !identityMatches("letsencrypt.org", "letsencrypt.org") {
		t.Error("expected exact match")
	}
}

func TestAllowedCAsSet(t *testing.T) {
	set := NewAllowedCAs("LetsEncrypt.ORG", "pki.goog", " ", "")
	if set.Len() != 2 {
		t.Fatalf("Len = %d, want 2: %v", set.Len(), set.List())
	}
	if !set.Contains("letsencrypt.org") {
		t.Error("normalized exact identity should match")
	}
	if !set.Contains("r3.letsencrypt.org") {
		t.Error("subdomain issuer identity should match")
	}
	if set.Contains("evil.org") {
		t.Error("unlisted CA must not match")
	}
	got := set.List()
	if len(got) != 2 || got[0] != "letsencrypt.org" || got[1] != "pki.goog" {
		t.Errorf("List not sorted/stable: %v", got)
	}
	var nilSet AllowedCAs
	if nilSet.Contains("anything") {
		t.Error("nil set must not contain anything")
	}
	nilSet.Add("x.example") // must not panic
}

func TestTableLookupWalkAndWildcardOwner(t *testing.T) {
	table := NewTable()
	table.AddIssueCA("example.com", "letsencrypt.org", "test")
	table.AddIssueCA("www.example.com", "www-ca.example", "test")
	table.AddIssueWildCA("apex-wild.example", "wild-ca.example", "test")
	table.AddIssueCA("*.star.example", "star-ca.example", "test")

	row, kind := table.Lookup("www.example.com.")
	if kind != MatchExact || row == nil || row.Domain != "www.example.com" {
		t.Fatalf("exact lookup failed: kind=%s row=%+v", kind, row)
	}
	if !row.Issue.Contains("www-ca.example") {
		t.Error("exact row should carry www-ca.example")
	}

	// A name without its own row inherits the nearest ancestor row.
	row, kind = table.Lookup("api.example.com")
	if kind != MatchAncestor || row == nil || row.Domain != "example.com" {
		t.Fatalf("ancestor lookup failed: kind=%s row=%+v", kind, row)
	}

	// The wildcard owner key is the exact requested wildcard name.
	row, kind = table.Lookup("*.star.example")
	if kind != MatchExact || row == nil || row.Domain != "*.star.example" {
		t.Fatalf("wildcard owner lookup failed: kind=%s row=%+v", kind, row)
	}

	// A concrete sibling must not walk through a wildcard owner key.
	row, kind = table.Lookup("www.star.example")
	if kind != MatchNone || row != nil {
		t.Fatalf("concrete name must not match wildcard owner row: kind=%s row=%+v", kind, row)
	}

	// Ancestor issuewild row is reachable from a wildcard request under it.
	row, kind = table.Lookup("*.apex-wild.example")
	if kind != MatchAncestor || row == nil || row.Domain != "apex-wild.example" {
		t.Fatalf("wildcard request should resolve apex row: kind=%s row=%+v", kind, row)
	}

	if row, kind = table.Lookup("missing.test"); kind != MatchNone || row != nil {
		t.Fatalf("missing domain should be MatchNone: kind=%s row=%+v", kind, row)
	}

	if table.Len() != 4 {
		t.Errorf("Len = %d, want 4", table.Len())
	}
}

func TestTableSnapshotIsIndependent(t *testing.T) {
	table := NewTable()
	table.AddIssueCA("example.com", "a.example", "test")
	snapshot := table.Snapshot()
	snapshot["example.com"].Issue.Add("mutated.example")

	row, _ := table.Lookup("example.com")
	if row.Issue.Contains("mutated.example") {
		t.Fatal("mutating a snapshot must not affect the table")
	}
}

func TestTableConcurrentAccess(t *testing.T) {
	table := NewTable()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				domain := fmt.Sprintf("d%d.example", (g+i)%20)
				table.AddIssueCA(domain, fmt.Sprintf("ca%d.example", i%5), "concurrent")
				_, _ = table.Lookup(fmt.Sprintf("sub.%s", domain))
				_ = table.Len()
			}
		}(g)
	}
	wg.Wait()
	if table.Len() != 20 {
		t.Errorf("Len = %d, want 20", table.Len())
	}
}
