// Package pad implements a response padding plugin that pads encrypted DNS
// responses to fixed size buckets. Without padding the wire length of a DNS
// response leaks information about the queried name and the answer, allowing a
// network observer to guess the visited site from traffic analysis.
//
// The padding strategy maps every response length to the next fixed bucket
// boundary and adds an EDNS(0) PADDING option (RFC 7830) so that responses fall
// into a small set of indistinguishable lengths.
package pad

import (
	"errors"

	"github.com/miekg/dns"
)

// defaultBoundaries are the fixed response length buckets used when the
// Corefile does not list explicit boundaries. They grow in 128 byte blocks up
// to 1232 bytes, the recommended EDNS(0) UDP payload size that avoids IP
// fragmentation, and then cover larger TCP/DoT/DoH responses.
var defaultBoundaries = []int{
	128, 256, 384, 512, 640, 768, 896, 1024, 1152, 1232, 1536, 2048, 4096,
}

// minBoundary is the smallest configurable bucket boundary. A bucket has to
// hold the EDNS(0) OPT RR and the 4 byte PADDING option header in addition to
// an empty response, so tiny boundaries can never be used.
const minBoundary = 16

// maxBoundary is the largest configurable bucket boundary and matches the
// maximum DNS message size accepted over TCP.
const maxBoundary = dns.MaxMsgSize

// optionHeaderSize is the 2 byte option code plus 2 byte option length that
// prefix every EDNS(0) option, including the PADDING option (RFC 7830).
const optionHeaderSize = 4

// optRRHeaderSize is the wire cost of an OPT RR without options: root label
// (1), TYPE (2), CLASS/UDPSize (2), TTL/ext-rcode/version/flags (4) and
// RDLENGTH (2).
const optRRHeaderSize = 11

// ErrNoBucket is returned when a response length does not fit into any
// configured bucket, either because it is longer than the largest boundary or
// because no boundary can hold it given the transport limit.
var ErrNoBucket = errors.New("pad: no bucket can hold the response")

// errNegativeLength is returned for an impossible negative wire length.
var errNegativeLength = errors.New("pad: negative response length")

// Decision is the explicit "response length -> bucket -> padding bytes"
// mapping produced for a single response.
type Decision struct {
	// Length is the unpadded response wire length.
	Length int
	// Bucket is the fixed boundary the response is padded to. It is zero when
	// no bucket applies.
	Bucket int
	// Padding is the number of PADDING option payload bytes that must be added.
	Padding int
}

// Strategy computes fixed bucket padding decisions. Its boundaries are sorted,
// strictly increasing and therefore describe monotonic, non-overlapping
// buckets: bucket i covers (boundaries[i-1], boundaries[i]].
type Strategy struct {
	boundaries []int
}

// NewStrategy validates the given boundaries and builds a Strategy. An empty
// list selects the default boundaries. Boundaries must be strictly increasing
// (monotonic and non-overlapping) and within [minBoundary, maxBoundary].
func NewStrategy(boundaries []int) (*Strategy, error) {
	if len(boundaries) == 0 {
		return &Strategy{boundaries: append([]int(nil), defaultBoundaries...)}, nil
	}

	previous := 0
	for _, boundary := range boundaries {
		if boundary < minBoundary || boundary > maxBoundary {
			return nil, errors.New("pad: bucket boundaries must be within [16, 65535]")
		}
		if boundary <= previous {
			return nil, errors.New("pad: bucket boundaries must be strictly increasing and non-overlapping")
		}
		previous = boundary
	}

	return &Strategy{boundaries: append([]int(nil), boundaries...)}, nil
}

// Boundaries returns a copy of the configured, monotonic bucket boundaries.
func (s *Strategy) Boundaries() []int {
	return append([]int(nil), s.boundaries...)
}

// Compute maps an unpadded response wire length to its bucket and the number
// of padding bytes required. limit is the maximum wire length the transport
// accepts (the EDNS(0) UDP buffer size for UDP, dns.MaxMsgSize for TCP).
//
// A length that is exactly on a bucket boundary maps to that bucket with zero
// padding. A length above the largest usable bucket, or above limit, returns
// ErrNoBucket so the caller can send the response unpadded instead.
func (s *Strategy) Compute(length, limit int) (Decision, error) {
	decision := Decision{Length: length}

	if length < 0 {
		return decision, errNegativeLength
	}

	// Binary search returns the first boundary greater than or equal to
	// length, so a length equal to a boundary lands exactly on that bucket.
	lo, hi := 0, len(s.boundaries)
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if s.boundaries[mid] < length {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	index := lo
	if index == len(s.boundaries) {
		return decision, ErrNoBucket
	}

	bucket := s.boundaries[index]
	if bucket > limit {
		return decision, ErrNoBucket
	}

	decision.Bucket = bucket
	decision.Padding = bucket - length
	return decision, nil
}
