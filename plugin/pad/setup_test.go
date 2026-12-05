package pad

import (
	"testing"

	"github.com/coredns/caddy"
)

func TestParsePad(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		boundaries []int
		shouldErr  bool
	}{
		{
			name:       "default boundaries",
			input:      `pad`,
			boundaries: defaultBoundaries,
		},
		{
			name:       "custom boundaries",
			input:      `pad 128 256 512`,
			boundaries: []int{128, 256, 512},
		},
		{
			name:      "non numeric boundary",
			input:     `pad 128 abc`,
			shouldErr: true,
		},
		{
			name:      "boundaries not increasing",
			input:     `pad 256 128`,
			shouldErr: true,
		},
		{
			name:      "duplicate boundary",
			input:     `pad 128 128`,
			shouldErr: true,
		},
		{
			name:      "boundary too small",
			input:     `pad 8`,
			shouldErr: true,
		},
		{
			name:      "boundary too large",
			input:     `pad 70000`,
			shouldErr: true,
		},
		{
			name:      "block directive not allowed",
			input:     "pad 128 {\n foo\n}",
			shouldErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			controller := caddy.NewTestController("dns", tc.input)
			strategy, err := parsePad(controller)
			if tc.shouldErr {
				if err == nil {
					t.Fatal("expected parsing error")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			got := strategy.Boundaries()
			if len(got) != len(tc.boundaries) {
				t.Fatalf("expected %d boundaries, got %d (%v)", len(tc.boundaries), len(got), got)
			}
			for i := range got {
				if got[i] != tc.boundaries[i] {
					t.Fatalf("boundary %d: expected %d, got %d", i, tc.boundaries[i], got[i])
				}
			}
		})
	}
}
