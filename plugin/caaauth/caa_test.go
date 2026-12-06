package caaauth

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

const testZone = `$ORIGIN example.com.
$TTL 3600
@   IN CAA 0 issue "letsencrypt.org"
@   IN CAA 0 issue "pki.goog;accounturi=https://acme.goog/acct/1"
@   IN CAA 0 iodef "mailto:security@example.com"
www IN CAA 0 issue "www-ca.example"
*.wild IN CAA 0 issuewild "wild-ca.example"
empty IN CAA 0 issue ";"
emptywild IN CAA 0 issuewild ";"
conflict IN CAA 0 issue "ca-a.example"
conflict IN CAA 0 issue ";"
`

func TestParseCAAReader(t *testing.T) {
	records, err := ParseCAAReader(strings.NewReader(testZone), "example.com.", "test.zone")
	if err != nil {
		t.Fatalf("ParseCAAReader: %v", err)
	}
	if len(records) != 9 {
		t.Fatalf("expected 9 CAA records (7 issue-ish + 1 iodef? got %d): %+v", len(records), records)
	}

	table := NewTable()
	if n := table.LoadCAA(toRRs(records), "test.zone"); n != 9 {
		t.Fatalf("LoadCAA processed %d records, want 9", n)
	}

	apex, kind := table.Lookup("example.com")
	if kind != MatchExact {
		t.Fatalf("apex lookup kind = %s", kind)
	}
	if !apex.Issue.Contains("letsencrypt.org") || !apex.Issue.Contains("pki.goog") {
		t.Errorf("apex issue set wrong: %v", apex.Issue.List())
	}
	if apex.Issue.Len() != 2 {
		t.Errorf("accounturi parameter must be stripped; issue set = %v", apex.Issue.List())
	}

	www, _ := table.Lookup("www.example.com")
	if !www.Issue.Contains("www-ca.example") {
		t.Errorf("www row wrong: %+v", www)
	}

	wild, _ := table.Lookup("*.wild.example.com")
	if wild.Domain != "*.wild.example.com" || !wild.IssueWild.Contains("wild-ca.example") {
		t.Errorf("wildcard row wrong: %+v", wild)
	}

	empty, _ := table.Lookup("empty.example.com")
	if !empty.IssueEmpty || empty.Issue.Len() != 0 {
		t.Errorf("empty issue marker wrong: %+v", empty)
	}

	emptyWild, _ := table.Lookup("emptywild.example.com")
	if !emptyWild.IssueWildEmpty {
		t.Errorf("empty issuewild marker wrong: %+v", emptyWild)
	}

	conflict, _ := table.Lookup("conflict.example.com")
	if !conflict.Conflict {
		t.Errorf("expected conflict flag, row=%+v", conflict)
	}
	found := false
	for _, reason := range conflict.ConflictReasons {
		if reason == "empty-issue-with-allowed-cas" {
			found = true
		}
	}
	if !found {
		t.Errorf("conflict reasons = %v", conflict.ConflictReasons)
	}
}

func TestCAaIssuerDomainParsing(t *testing.T) {
	cases := map[string]string{
		`letsencrypt.org`:               "letsencrypt.org",
		`pki.goog;accounturi=https://x`: "pki.goog",
		`;`:                             "",
		`  CA.EXAMPLE.ORG  ; foo=bar`:   "ca.example.org",
	}
	for value, want := range cases {
		got := caaIssuerDomain(value)
		if got != want {
			t.Errorf("caaIssuerDomain(%q) = %q, want %q", value, got, want)
		}
	}
}

func TestLoadCAZoneFile(t *testing.T) {
	path := writeTempZone(t, testZone)
	table := NewTable()
	n, err := table.LoadCAZoneFile(path, "example.com.")
	if err != nil {
		t.Fatalf("LoadCAZoneFile: %v", err)
	}
	if n != 9 {
		t.Fatalf("loaded %d CAA records, want 9", n)
	}
	if table.Len() < 6 {
		t.Errorf("expected at least 6 domain rows, got %d: %v", table.Len(), table.Domains())
	}
	if _, err := table.LoadCAZoneFile("/nonexistent/caa-zone.zone", "."); err == nil {
		t.Fatal("expected error for missing zone file")
	}
}

func toRRs(caas []*dns.CAA) []dns.RR {
	rrs := make([]dns.RR, 0, len(caas))
	for _, caa := range caas {
		rrs = append(rrs, caa)
	}
	return rrs
}
