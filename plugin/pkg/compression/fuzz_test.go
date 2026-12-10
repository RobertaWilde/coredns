package compression_test

import (
	"testing"

	"github.com/coredns/coredns/plugin/pkg/compression"
)

func FuzzCheckName(f *testing.F) {
	f.Add(legalCompressedName(), 13)
	f.Add([]byte{0xC0, 0x05, 0, 0, 0, 0}, 0)
	f.Add([]byte{0xC0, 0x00}, 0)
	f.Add([]byte{0xC0, 0xFF}, 0)
	f.Add(buildMalformedResponse(f, compression.KindOutOfBounds), 0)

	guard := compression.New(compression.Options{})
	f.Fuzz(func(t *testing.T, wire []byte, offset int) {
		result := guard.CheckName(wire, offset)
		if result.Kind == "" {
			t.Fatal("empty verdict")
		}
		if result.Valid() && result.NextOffset <= offset && offset >= 0 && offset < len(wire) {
			t.Fatalf("valid result did not advance: offset=%d next=%d", offset, result.NextOffset)
		}
	})
}

func FuzzCheckMessage(f *testing.F) {
	f.Add(benchmarkCompressedResponse(f))
	f.Add(buildMalformedResponse(f, compression.KindCycle))

	guard := compression.New(compression.Options{})
	f.Fuzz(func(t *testing.T, wire []byte) {
		report := guard.CheckMessage(wire)
		if report.Kind == "" {
			t.Fatal("empty message report")
		}
	})
}
