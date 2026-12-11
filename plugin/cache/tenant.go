package cache

import (
	"context"
	"encoding/binary"
	"hash/fnv"
	"net"
	"strings"

	"github.com/coredns/coredns/plugin/metadata"
	"github.com/coredns/coredns/request"
)

// defaultCustomerID is the partition every request lands in when customer
// isolation is enabled but no trusted identity source recognizes the client.
// It is a fixed non-empty ID so the tenant-scoped key space is always used once
// the feature is turned on; unmatched clients share only this default partition
// and can never reach a named customer's entries.
const defaultCustomerID = "default"

// maxCustomerIDLen bounds a customer identifier. IDs come from operator
// configuration or trusted plugins, never from wire data; the bound keeps key
// material and log lines bounded.
const maxCustomerIDLen = 64

// customerConfig holds the trusted identity sources for per-customer cache
// partitioning. The customer ID is never read from the DNS message itself
// (no query-label prefix, EDNS option or question field), so a client cannot
// choose the partition its query is served from.
type customerConfig struct {
	defaultID     string
	metadataLabel string
	ipRules       []customerIPRule
}

type customerIPRule struct {
	network *net.IPNet
	id      string
}

// CustomerID resolves the cache partition for a request. It returns "" when
// customer isolation is disabled, in which case the legacy global key space
// is used and behavior is unchanged.
func (c *Cache) CustomerID(ctx context.Context, state request.Request) string {
	if c.customer == nil {
		return ""
	}
	return c.customer.resolve(ctx, state)
}

// resolve implements the trusted identity resolution order:
//  1. a metadata value published by a trusted plugin earlier in the chain, for
//     example an authentication gateway that verified TSIG, mTLS or a token;
//  2. the longest-prefix match of the transport peer address against
//     operator-configured customer networks (the address comes from the
//     socket, or from the proxy protocol layer when a proxy is used);
//  3. the configured default partition.
//
// A value that fails validation is ignored and resolution continues with the
// next source rather than trusting it.
func (cc *customerConfig) resolve(ctx context.Context, state request.Request) string {
	if cc == nil {
		return ""
	}
	if cc.metadataLabel != "" {
		if valueFunc := metadata.ValueFunc(ctx, cc.metadataLabel); valueFunc != nil {
			if id := NormalizeCustomerID(valueFunc()); id != "" {
				return id
			}
		}
	}
	if len(cc.ipRules) > 0 {
		if ip := net.ParseIP(state.IP()); ip != nil {
			if id, ok := cc.matchIP(ip); ok {
				return id
			}
		}
	}
	return cc.defaultID
}

// matchIP returns the customer ID of the most specific configured network
// containing ip. The parser stores rules sorted by prefix length descending.
func (cc *customerConfig) matchIP(ip net.IP) (string, bool) {
	best := -1
	bestBits := -1
	for i, rule := range cc.ipRules {
		if !rule.network.Contains(ip) {
			continue
		}
		if ones, _ := rule.network.Mask.Size(); ones > bestBits {
			best, bestBits = i, ones
		}
	}
	if best < 0 {
		return "", false
	}
	return cc.ipRules[best].id, true
}

// NormalizeCustomerID validates and canonicalizes a customer identifier. It
// trims and lowercases the value and permits only a conservative identifier
// alphabet so an ID cannot inject key separators, wildcards or path-like
// traversal. An empty or invalid identifier yields "".
func NormalizeCustomerID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	if id == "" || len(id) > maxCustomerIDLen {
		return ""
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z':
		case r >= '0' && r <= '9':
		case r == '-' || r == '_' || r == '.':
		default:
			return ""
		}
	}
	if strings.Contains(id, "..") || strings.HasPrefix(id, ".") || strings.HasSuffix(id, ".") {
		return ""
	}
	return id
}

// cacheKey returns the shard key for a query in the given customer partition.
// An empty tenant produces the legacy hash exactly, so code and tests that
// seed the cache with hash(...) keep working when isolation is disabled.
func cacheKey(tenant, qname string, qtype, qclass uint16, cd bool) uint64 {
	if tenant == "" {
		return hash(qname, qtype, qclass, cd)
	}
	return hashTenant(tenant, qname, qtype, qclass, cd)
}

// hashTenant mixes the tenant identifier into the key with an explicit length
// prefix, so tenant strings can never alias each other through concatenation.
// The remaining fields are hashed exactly as in hash.
func hashTenant(tenant, qname string, qtype, qclass uint16, cd bool) uint64 {
	h := fnv.New64()

	var tenantLen [2]byte
	binary.BigEndian.PutUint16(tenantLen[:], uint16(len(tenant))) // #nosec G115 -- tenant length is bounded by maxCustomerIDLen.
	h.Write(tenantLen[:])
	h.Write([]byte(tenant))

	if cd {
		h.Write(one)
	} else {
		h.Write(zero)
	}

	var qtypeBytes [2]byte
	binary.BigEndian.PutUint16(qtypeBytes[:], qtype)
	h.Write(qtypeBytes[:])
	var qclassBytes [2]byte
	binary.BigEndian.PutUint16(qclassBytes[:], qclass)
	h.Write(qclassBytes[:])
	h.Write([]byte(qname))
	return h.Sum64()
}
