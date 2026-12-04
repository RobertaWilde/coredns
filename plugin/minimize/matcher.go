package minimize

import (
	"strings"

	"github.com/miekg/dns"
)

// DefaultInternalSuffixes are the label-aware domain suffixes that are treated
// as internal/secret by default. They cover the common private namespace TLDs
// and the IANA-reserved home network suffix. Operators can extend the list
// with the "internal" Corefile option or the Config.InternalSuffixes field.
// Entries are given without a trailing dot.
var DefaultInternalSuffixes = []string{
	"internal",
	"intranet",
	"corp",
	"lan",
	"local",
	"home.arpa",
}

// normalizeName lowercases name and makes it an absolute (FQDN) name with a
// trailing dot. Empty names and the root zone ("." ) are returned unchanged.
func normalizeName(name string) string {
	// Fast path for the common case: names produced by miekg/dns and parsed
	// zone RRs are already lower-case, absolute and free of whitespace or
	// uppercase letters. The byte-wise scan allocates nothing and avoids the
	// much slower strings.ContainsAny set construction on the hot path.
	if isLowerAbsolute(name) {
		return name
	}
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" || name == "." {
		return name
	}
	// A leading dot in a configured suffix (e.g. ".internal.corp") is
	// equivalent to the bare suffix "internal.corp".
	name = strings.TrimPrefix(name, ".")
	if !strings.HasSuffix(name, ".") {
		name += "."
	}
	return name
}

// isLowerAbsolute reports whether s is a non-root, lower-case, trailing-dot
// DNS name containing no uppercase ASCII letters or whitespace/control bytes.
func isLowerAbsolute(s string) bool {
	if s == "" || s == "." || !strings.HasSuffix(s, ".") || strings.HasPrefix(s, ".") {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || c <= ' ' {
			return false
		}
	}
	return true
}

// domainSuffix is a precomputed label-aware suffix matcher entry.
type domainSuffix struct {
	// value is the canonical suffix without trailing dot, e.g. "internal.corp".
	value string
	// apex is the exact apex form, e.g. "internal.corp.".
	apex string
	// child is the label-boundary suffix form, e.g. ".internal.corp.".
	child string
}

// suffixMatcher performs label-boundary-aware suffix matching. A name matches
// a suffix when it is exactly the suffix apex or ends with "." plus the
// suffix, so "notinternal." does not match "internal.".
type suffixMatcher struct {
	suffixes []domainSuffix
}

func newSuffixMatcher(suffixes []string) *suffixMatcher {
	seen := make(map[string]struct{}, len(suffixes))
	normalized := make([]domainSuffix, 0, len(suffixes))
	for _, suffix := range suffixes {
		canonical := strings.TrimSuffix(normalizeName(suffix), ".")
		if canonical == "" || canonical == "." {
			continue
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		normalized = append(normalized, domainSuffix{
			value: canonical,
			apex:  canonical + ".",
			child: "." + canonical + ".",
		})
	}
	return &suffixMatcher{suffixes: normalized}
}

// match returns the most specific (longest) configured suffix value matched by
// name (without trailing dot, e.g. "internal.corp"), or an empty string when
// no suffix matches. Longest-match keeps audit classification precise when
// both a default TLD suffix ("corp") and a configured sub-domain suffix
// ("internal.corp") apply.
func (m *suffixMatcher) match(name string) string {
	if m == nil || len(m.suffixes) == 0 {
		return ""
	}
	n := normalizeName(name)
	if n == "" || n == "." {
		return ""
	}
	best := ""
	bestLen := 0
	for _, suffix := range m.suffixes {
		if n == suffix.apex || strings.HasSuffix(n, suffix.child) {
			if len(suffix.value) > bestLen {
				best = suffix.value
				bestLen = len(suffix.value)
			}
		}
	}
	return best
}

// forEachRRName invokes fn with the owner name and every domain name embedded
// in the RDATA of rr. It allocates no slice and is used on the hot path.
func forEachRRName(rr dns.RR, fn func(name string)) {
	if rr == nil {
		return
	}
	if owner := rr.Header().Name; owner != "" {
		fn(owner)
	}
	switch r := rr.(type) {
	case *dns.CNAME:
		fn(r.Target)
	case *dns.DNAME:
		fn(r.Target)
	case *dns.NS:
		fn(r.Ns)
	case *dns.MX:
		fn(r.Mx)
	case *dns.PTR:
		fn(r.Ptr)
	case *dns.SRV:
		fn(r.Target)
	case *dns.NAPTR:
		fn(r.Replacement)
	case *dns.SVCB:
		fn(r.Target)
	case *dns.HTTPS:
		fn(r.Target)
	case *dns.RP:
		fn(r.Mbox)
		fn(r.Txt)
	}
}

// rrDomainNames returns the owner name and every domain name embedded in the
// RDATA of rr. It is used for closure construction and tests.
func rrDomainNames(rr dns.RR) []string {
	var names []string
	forEachRRName(rr, func(name string) { names = append(names, name) })
	return names
}

// isMetaRR reports whether rr is a DNS meta record that must never be trimmed:
// the EDNS(0) OPT pseudo-record, a TSIG transaction signature or a SIG(0)
// signature. These live in the Additional section and are not answer data.
func isMetaRR(rr dns.RR) bool {
	switch rr.(type) {
	case *dns.OPT, *dns.TSIG, *dns.SIG:
		return true
	default:
		return false
	}
}
