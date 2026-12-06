package caaauth

import (
	"io"
	"os"
	"strings"

	"github.com/miekg/dns"
)

// CAA property tags understood for authorization. Other tags (iodef,
// contactemail, contactphone and unknown tags) carry reporting/contact data
// and never grant CA authorization.
const (
	TagIssue     = "issue"
	TagIssueWild = "issuewild"
)

// caaIssuerDomain extracts the issuer domain from a CAA value of the form
// "letsencrypt.org;accounturi=https://..." or the empty-issuer marker ";"
// (or an empty string). The parameter part after the first semicolon is
// ignored for authorization matching.
func caaIssuerDomain(value string) string {
	if idx := strings.IndexByte(value, ';'); idx >= 0 {
		value = value[:idx]
	}
	return normalizeCA(strings.TrimSpace(value))
}

// LoadCAA applies all *dns.CAA records in rrs to the table and returns the
// number of CAA records processed. Non-CAA records are ignored.
func (t *AuthorizationTable) LoadCAA(rrs []dns.RR, source string) int {
	processed := 0
	for _, rr := range rrs {
		caa, ok := rr.(*dns.CAA)
		if !ok || caa == nil {
			continue
		}
		t.LoadCAARecord(caa, source)
		processed++
	}
	return processed
}

// LoadCAARecord applies one CAA resource record to the table, interpreting
// its tag per RFC 8659.
func (t *AuthorizationTable) LoadCAARecord(caa *dns.CAA, source string) {
	if caa == nil {
		return
	}
	owner := normalizeDomain(caa.Header().Name)
	t.mu.Lock()
	defer t.mu.Unlock()
	row := t.rowLocked(owner)
	row.ensureSets()
	if source != "" {
		row.Sources = appendUnique(row.Sources, source)
	}
	applyCAATag(row, caa)
	t.recomputeConflictLocked(row)
}

// applyCAATag interprets a single CAA RR on an already locked row.
func applyCAATag(row *DomainRow, caa *dns.CAA) {
	tag := strings.ToLower(strings.TrimSpace(caa.Tag))
	issuer := caaIssuerDomain(caa.Value)
	switch tag {
	case TagIssue:
		if issuer == "" {
			// CAA issue ";" is the explicit "no CA may issue" marker.
			row.IssueEmpty = true
		} else {
			row.Issue.Add(issuer)
		}
	case TagIssueWild:
		if issuer == "" {
			row.IssueWildEmpty = true
		} else {
			row.IssueWild.Add(issuer)
		}
	default:
		// iodef / contact* / unknown tags do not authorize any CA.
	}
}

// ParseCAAReader parses RFC 1035-style zone content from r and returns all
// CAA records found. origin is used to qualify relative owner names.
func ParseCAAReader(r io.Reader, origin, source string) ([]*dns.CAA, error) {
	parser := dns.NewZoneParser(r, origin, source)
	var records []*dns.CAA
	for {
		rr, ok := parser.Next()
		if !ok {
			break
		}
		if caa, ok := rr.(*dns.CAA); ok && caa != nil {
			records = append(records, caa)
		}
	}
	if err := parser.Err(); err != nil {
		return nil, err
	}
	return records, nil
}

// LoadCAZoneFile reads a zone file from path and loads its CAA records into
// the table. origin is passed to the zone parser for relative names.
func (t *AuthorizationTable) LoadCAZoneFile(path, origin string) (int, error) {
	file, err := os.Open(path) //nolint:gosec // G304: path is trusted server configuration.
	if err != nil {
		return 0, err
	}
	defer file.Close()

	records, err := ParseCAAReader(file, origin, path)
	if err != nil {
		return 0, err
	}
	rrs := make([]dns.RR, 0, len(records))
	for _, caa := range records {
		rrs = append(rrs, caa)
	}
	return t.LoadCAA(rrs, path), nil
}
