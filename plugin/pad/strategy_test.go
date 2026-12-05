package pad

import (
	"testing"

	"github.com/miekg/dns"
)

func TestNewStrategyDefaults(t *testing.T) {
	strategy, err := NewStrategy(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	boundaries := strategy.Boundaries()
	if len(boundaries) != len(defaultBoundaries) {
		t.Fatalf("expected %d default boundaries, got %d", len(defaultBoundaries), len(boundaries))
	}

	// Boundaries must be monotonic and non-overlapping.
	for i := 1; i < len(boundaries); i++ {
		if boundaries[i] <= boundaries[i-1] {
			t.Fatalf("boundaries not strictly increasing at %d: %v", i, boundaries)
		}
	}
}

func TestNewStrategyValidation(t *testing.T) {
	tests := []struct {
		name       string
		boundaries []int
	}{
		{"below minimum", []int{8, 128}},
		{"above maximum", []int{128, dns.MaxMsgSize + 1}},
		{"duplicate boundaries", []int{128, 128, 256}},
		{"unsorted boundaries", []int{256, 128}},
		{"zero boundary", []int{0}},
		{"negative boundary", []int{-128}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewStrategy(tc.boundaries); err == nil {
				t.Fatalf("expected error for boundaries %v", tc.boundaries)
			}
		})
	}

	// Strictly increasing boundaries in the given order are accepted.
	if _, err := NewStrategy([]int{128, 256, 512}); err != nil {
		t.Fatalf("strictly increasing boundaries should be accepted: %v", err)
	}
}

func TestComputeMapping(t *testing.T) {
	strategy, err := NewStrategy([]int{64, 128, 256})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name    string
		length  int
		limit   int
		bucket  int
		padding int
		wantErr error
	}{
		// Boundary condition: length exactly equal to a bucket boundary. The
		// response must map to that same bucket with zero padding instead of
		// advancing to the next bucket.
		{name: "exact first boundary", length: 64, limit: dns.MaxMsgSize, bucket: 64, padding: 0},
		{name: "exact middle boundary", length: 128, limit: dns.MaxMsgSize, bucket: 128, padding: 0},
		{name: "exact last boundary", length: 256, limit: dns.MaxMsgSize, bucket: 256, padding: 0},

		// One byte off the boundary lands in the next bucket.
		{name: "one above boundary", length: 129, limit: dns.MaxMsgSize, bucket: 256, padding: 127},
		{name: "one below boundary", length: 63, limit: dns.MaxMsgSize, bucket: 64, padding: 1},

		// Boundary condition: length above the largest bucket.
		{name: "above largest bucket", length: 257, limit: dns.MaxMsgSize, wantErr: ErrNoBucket},
		{name: "far above largest bucket", length: 4096, limit: dns.MaxMsgSize, wantErr: ErrNoBucket},

		// Boundary condition: the bucket itself exceeds the transport limit.
		{name: "bucket over transport limit", length: 200, limit: 200, wantErr: ErrNoBucket},
		{name: "bucket exactly transport limit", length: 129, limit: 256, bucket: 256, padding: 127},

		// Boundary condition: empty response length zero.
		{name: "zero length", length: 0, limit: dns.MaxMsgSize, bucket: 64, padding: 64},

		// Negative length is invalid rather than mapped to a bucket.
		{name: "negative length", length: -1, limit: dns.MaxMsgSize, wantErr: errNegativeLength},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			decision, err := strategy.Compute(tc.length, tc.limit)
			if err != tc.wantErr {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
			if err != nil {
				return
			}

			if decision.Length != tc.length {
				t.Errorf("Length: expected %d, got %d", tc.length, decision.Length)
			}
			if decision.Bucket != tc.bucket {
				t.Errorf("Bucket: expected %d, got %d", tc.bucket, decision.Bucket)
			}
			if decision.Padding != tc.padding {
				t.Errorf("Padding: expected %d, got %d", tc.padding, decision.Padding)
			}
			if decision.Bucket != decision.Length+decision.Padding {
				t.Errorf("invariant broken: bucket %d != length %d + padding %d",
					decision.Bucket, decision.Length, decision.Padding)
			}
		})
	}
}

func TestComputeCoversEveryLength(t *testing.T) {
	const max = 512
	strategy, err := NewStrategy(nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	// Every in-range length must map to a bucket it fits into, and no two
	// adjacent lengths may map to overlapping buckets.
	previousBucket := -1
	for length := 0; length <= max; length++ {
		decision, err := strategy.Compute(length, dns.MaxMsgSize)
		if err != nil {
			t.Fatalf("length %d unexpectedly unmapped: %v", length, err)
		}
		if decision.Bucket < length {
			t.Fatalf("bucket %d smaller than length %d", decision.Bucket, length)
		}
		if decision.Bucket < previousBucket {
			t.Fatalf("buckets not monotonic at length %d", length)
		}
		previousBucket = decision.Bucket
	}
}

func TestBoundariesImmutable(t *testing.T) {
	original := []int{64, 128}
	strategy, err := NewStrategy(original)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	original[0] = 1
	got := strategy.Boundaries()
	got[0] = 2

	again := strategy.Boundaries()
	if again[0] != 64 || again[1] != 128 {
		t.Fatalf("strategy mutated through returned slice: %v", again)
	}
}
