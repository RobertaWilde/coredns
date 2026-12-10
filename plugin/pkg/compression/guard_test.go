package compression_test

import (
	"encoding/binary"
	"math/rand"
	"sync"
	"testing"

	"github.com/coredns/coredns/plugin/pkg/compression"
	"github.com/miekg/dns"
)

func legalCompressedName() []byte {
	return []byte{
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // offset 0: example label
		3, 'c', 'o', 'm', // offset 8: com label
		0,                                    // offset 12: root
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', // offset 13: second example label
		0xC0, 0x08, // offset 21: backward pointer to com
	}
}

func TestCheckNameFourRequiredClasses(t *testing.T) {
	legal := legalCompressedName()
	forward := []byte{0xC0, 0x05, 0x00, 0x00, 0x00, 0x00}
	cycleSelf := []byte{0xC0, 0x00}
	cycleChain := []byte{0xC0, 0x03, 0x00, 0xC0, 0x00}
	outOfBounds := []byte{0x02, 0xC0, 0xFF, 0xC0, 0x01}

	tests := []struct {
		name         string
		wire         []byte
		offset       int
		wantKind     compression.Kind
		wantReason   string
		wantPointers int
		wantNext     int
	}{
		{
			name:         "legal backward compression",
			wire:         legal,
			offset:       13,
			wantKind:     compression.KindValid,
			wantPointers: 1,
			wantNext:     len(legal),
		},
		{
			name:         "forward pointer to later root",
			wire:         forward,
			offset:       0,
			wantKind:     compression.KindForwardPointer,
			wantReason:   compression.ReasonForwardPointer,
			wantPointers: 1,
		},
		{
			name:         "self cycle",
			wire:         cycleSelf,
			offset:       0,
			wantKind:     compression.KindCycle,
			wantReason:   compression.ReasonCycle,
			wantPointers: 1,
		},
		{
			name:         "two pointer cycle",
			wire:         cycleChain,
			offset:       0,
			wantKind:     compression.KindCycle,
			wantReason:   compression.ReasonCycle,
			wantPointers: 2,
		},
		{
			name:         "pointer offset beyond packet",
			wire:         outOfBounds,
			offset:       0,
			wantKind:     compression.KindOutOfBounds,
			wantReason:   compression.ReasonPointerOutOfBounds,
			wantPointers: 2,
		},
		{
			name:       "name start beyond packet",
			wire:       legal,
			offset:     len(legal) + 1,
			wantKind:   compression.KindOutOfBounds,
			wantReason: compression.ReasonNameOffsetOutOfBounds,
		},
	}

	guard := compression.New(compression.Options{})
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			result := guard.CheckName(tc.wire, tc.offset)
			if result.Kind != tc.wantKind {
				t.Fatalf("Kind = %q, want %q; result=%+v", result.Kind, tc.wantKind, result)
			}
			if result.Reason != tc.wantReason {
				t.Fatalf("Reason = %q, want %q", result.Reason, tc.wantReason)
			}
			if result.PointerCount != tc.wantPointers {
				t.Fatalf("PointerCount = %d, want %d", result.PointerCount, tc.wantPointers)
			}
			if tc.wantNext != 0 && result.NextOffset != tc.wantNext {
				t.Fatalf("NextOffset = %d, want %d", result.NextOffset, tc.wantNext)
			}
			_, err := guard.Check(tc.wire, tc.offset)
			if tc.wantKind == compression.KindValid && err != nil {
				t.Fatalf("Check returned unexpected error: %v", err)
			}
			if tc.wantKind != compression.KindValid && err == nil {
				t.Fatal("Check returned nil error for rejected name")
			}
		})
	}
}

func TestForwardPointerPolicyCanBeTolerant(t *testing.T) {
	forward := []byte{0xC0, 0x05, 0x00, 0x00, 0x00, 0x00}

	strict := compression.Default()
	if result := strict.CheckName(forward, 0); result.Valid() {
		t.Fatalf("strict guard accepted forward pointer: %+v", result)
	}

	tolerant := compression.New(compression.Options{AllowForwardPointers: true})
	result := tolerant.CheckName(forward, 0)
	if !result.Valid() {
		t.Fatalf("tolerant guard rejected forward pointer: %+v", result)
	}
}

func TestPointerChainHardCap(t *testing.T) {
	const chainLength = 6
	wire := make([]byte, 2*chainLength+1)
	for index := range chainLength {
		offset := 2 * index
		wire[offset] = 0xC0
		binary.BigEndian.PutUint16(wire[offset:offset+2], uint16(0xC000|(2*(index+1))))
	}
	wire[2*chainLength] = 0

	guard := compression.New(compression.Options{
		MaxPointerChain:      4,
		AllowForwardPointers: true,
	})
	result := guard.CheckName(wire, 0)
	if result.Kind != compression.KindMalformed || result.Reason != compression.ReasonTooManyPointers {
		t.Fatalf("expected hard chain cap, got %+v", result)
	}
	if result.PointerCount != 5 {
		t.Fatalf("PointerCount = %d, want 5", result.PointerCount)
	}

	clamped := compression.New(compression.Options{
		MaxPointerChain:      10_000,
		AllowForwardPointers: true,
	})
	longWire := make([]byte, 2*300+1)
	for index := range 300 {
		offset := 2 * index
		longWire[offset] = 0xC0
		binary.BigEndian.PutUint16(longWire[offset:offset+2], uint16(0xC000|(2*(index+1))))
	}
	longWire[600] = 0
	result = clamped.CheckName(longWire, 0)
	if result.Reason != compression.ReasonTooManyPointers || result.PointerCount != compression.HardMaxPointerChain+1 {
		t.Fatalf("expected clamped hard cap at %d pointers, got %+v", compression.HardMaxPointerChain+1, result)
	}
}

func TestMetricsRecordOnlyRejections(t *testing.T) {
	metrics := compression.NewMetrics()
	rejections := make(chan compression.Result, 8)
	guard := compression.New(compression.Options{Metrics: metrics, OnReject: func(result compression.Result) {
		rejections <- result
	}})

	valid := legalCompressedName()
	if result := guard.CheckName(valid, 13); !result.Valid() {
		t.Fatalf("valid fixture rejected: %+v", result)
	}

	malicious := [][]byte{
		{0xC0, 0x05, 0, 0, 0, 0},
		{0xC0, 0x00},
		{0xC0, 0xFF},
		{0xC0},
		{0x05, 'a', 'b'},
		{0x80},
	}
	for _, packet := range malicious {
		_ = guard.CheckName(packet, 0)
	}

	snapshot := metrics.Snapshot()
	if snapshot.Rejections != uint64(len(malicious)) {
		t.Fatalf("Rejections = %d, want %d; snapshot=%+v", snapshot.Rejections, len(malicious), snapshot.ByReason)
	}
	for range malicious {
		select {
		case result := <-rejections:
			if result.Valid() {
				t.Fatal("OnReject received valid result")
			}
		default:
			t.Fatal("OnReject was not called for a rejection")
		}
	}
	if metrics.Rejections() != uint64(len(malicious)) {
		t.Fatalf("Metrics.Rejections = %d", metrics.Rejections())
	}
}

func TestCheckNameNeverPanicsOnForgedAndOversizedInput(t *testing.T) {
	seeded := rand.New(rand.NewSource(76718))
	cases := make([][]byte, 0, 20)

	cases = append(cases,
		nil,
		[]byte{},
		[]byte{0xC0},
		[]byte{0xC0, 0x00},
		[]byte{0xC0, 0xFF},
		make([]byte, dns.MaxMsgSize),
		make([]byte, 1<<20),
	)

	hugePointers := make([]byte, 65535)
	for index := 0; index+1 < len(hugePointers); index += 2 {
		hugePointers[index] = 0xC0
		hugePointers[index+1] = byte(index >> 8)
	}
	cases = append(cases, hugePointers)

	randomPacket := make([]byte, 4096)
	for range 500 {
		seeded.Read(randomPacket)
		copyPacket := append([]byte(nil), randomPacket...)
		cases = append(cases, copyPacket)
	}

	guard := compression.New(compression.Options{})
	for caseIndex, packet := range cases {
		for _, offset := range []int{0, 1, len(packet) / 2, len(packet), len(packet) + 1, -1} {
			func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						t.Fatalf("case %d offset %d panicked: %v", caseIndex, offset, recovered)
					}
				}()
				result := guard.CheckName(packet, offset)
				if result.Kind == "" {
					t.Fatalf("case %d offset %d returned empty kind", caseIndex, offset)
				}
			}()
		}
	}
}

func TestGuardConcurrent1000Queries(t *testing.T) {
	metrics := compression.NewMetrics()
	guard := compression.New(compression.Options{Metrics: metrics})
	packets := []struct {
		wire   []byte
		offset int
	}{
		{legalCompressedName(), 13},
		{[]byte{0xC0, 0x05, 0, 0, 0, 0}, 0},
		{[]byte{0xC0, 0x00}, 0},
		{[]byte{0xC0, 0xFF}, 0},
		{buildMalformedResponse(t, compression.KindOutOfBounds), 0},
	}

	const goroutines = 1000
	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for worker := range goroutines {
		go func(worker int) {
			defer wg.Done()
			<-start
			packet := packets[worker%len(packets)]
			result := guard.CheckName(packet.wire, packet.offset)
			if result.Kind == "" {
				t.Errorf("worker %d returned empty verdict", worker)
				return
			}
			report := guard.CheckMessage(packet.wire)
			if report.Kind == "" {
				t.Errorf("worker %d returned empty message report", worker)
			}
		}(worker)
	}
	close(start)
	wg.Wait()

	snapshot := metrics.Snapshot()
	if snapshot.Rejections == 0 {
		t.Fatal("expected concurrent rejections to be counted")
	}
}

func buildMalformedResponse(tb testing.TB, kind compression.Kind) []byte {
	tb.Helper()
	wire := make([]byte, 41)
	binary.BigEndian.PutUint16(wire[0:2], 0x1234)
	binary.BigEndian.PutUint16(wire[2:4], 0x8180)
	binary.BigEndian.PutUint16(wire[4:6], 1)
	binary.BigEndian.PutUint16(wire[6:8], 1)
	copy(wire[12:21], []byte{7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0})
	binary.BigEndian.PutUint16(wire[21:23], dns.TypeA)
	binary.BigEndian.PutUint16(wire[23:25], dns.ClassINET)

	switch kind {
	case compression.KindCycle:
		wire[25] = 0xC0
		wire[26] = 25 // self target at answer owner offset 25
	case compression.KindOutOfBounds:
		wire[25] = 0xC0
		wire[26] = 0xFF
	default:
		wire[25] = 0xC0
		wire[26] = 0x0C
	}
	binary.BigEndian.PutUint16(wire[27:29], dns.TypeA)
	binary.BigEndian.PutUint16(wire[29:31], dns.ClassINET)
	binary.BigEndian.PutUint32(wire[31:35], 60)
	binary.BigEndian.PutUint16(wire[35:37], 4)
	copy(wire[37:41], netIPv4(192, 0, 2, 1))
	return wire
}

func netIPv4(values ...byte) []byte { return values }
