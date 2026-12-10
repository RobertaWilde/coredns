package compression

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const (
	// DefaultMaxPointerChain matches the conservative pointer budget used by
	// common DNS name decoders and the 255-octet name wire limit.
	DefaultMaxPointerChain = 126

	// HardMaxPointerChain is the fixed scratch-storage and traversal cap.
	// It cannot be raised by Options.
	HardMaxPointerChain = 256

	// DefaultMaxNameWireOctets is RFC 1035's maximum encoded name length.
	DefaultMaxNameWireOctets = 255

	pointerMask     = 0xC0
	pointerBitsMask = 0x3F
	labelTypeMask   = 0xC0
	reservedTypeOne = 0x80
	reservedTypeTwo = 0x40
)

var rejectionCounters = promauto.NewCounterVec(prometheus.CounterOpts{
	Namespace: "coredns",
	Subsystem: "dns_compression",
	Name:      "rejections_total",
	Help:      "Number of DNS compression pointer checks rejected by the bounded validator.",
}, []string{"kind", "reason"})

// Options configures a Guard. Zero values use secure defaults.
type Options struct {
	// MaxPointerChain limits followed pointers in one name. Values above
	// HardMaxPointerChain are clamped to that hard cap.
	MaxPointerChain int

	// MaxNameWireOctets limits accumulated encoded label bytes. It is
	// clamped to [1, DefaultMaxNameWireOctets].
	MaxNameWireOctets int

	// AllowForwardPointers accepts RFC-invalid pointers to later offsets.
	// The default is false for parser services facing untrusted responses.
	AllowForwardPointers bool

	// Metrics receives rejection counts. A nil value uses a private metrics
	// instance. The package-level Default guard also updates Prometheus.
	Metrics *Metrics

	// OnReject, when non-nil, is called after metrics are recorded. It must
	// not retain the Result or mutate the Guard.
	OnReject func(Result)
}

// Guard is a stateless validator configuration. All mutable observability
// state is in Metrics, so one Guard may be used by 1000 concurrent queries.
type Guard struct {
	maxPointers       int
	maxNameWireOctets int
	allowForward      bool
	metrics           *Metrics
	onReject          func(Result)
}

// New returns a Guard with normalized bounded options.
func New(options Options) *Guard {
	maxPointers := options.MaxPointerChain
	if maxPointers <= 0 {
		maxPointers = DefaultMaxPointerChain
	}
	if maxPointers > HardMaxPointerChain {
		maxPointers = HardMaxPointerChain
	}

	maxNameOctets := options.MaxNameWireOctets
	if maxNameOctets <= 0 {
		maxNameOctets = DefaultMaxNameWireOctets
	}
	if maxNameOctets > DefaultMaxNameWireOctets {
		maxNameOctets = DefaultMaxNameWireOctets
	}

	metrics := options.Metrics
	if metrics == nil {
		metrics = NewMetrics()
	}

	return &Guard{
		maxPointers:       maxPointers,
		maxNameWireOctets: maxNameOctets,
		allowForward:      options.AllowForwardPointers,
		metrics:           metrics,
		onReject:          options.OnReject,
	}
}

// Default is the secure process-wide guard.
func Default() *Guard { return defaultGuard }

var defaultGuard = New(Options{})

// Metrics returns the guard's lock-free counters.
func (g *Guard) Metrics() *Metrics { return g.metrics }

// CheckName validates the compressed or uncompressed DNS name beginning at
// offset. It never panics on malformed or oversized input.
func (g *Guard) CheckName(message []byte, offset int) Result {
	if g == nil {
		g = Default()
	}
	result := g.checkName(message, offset)
	if !result.Valid() {
		g.metrics.Record(result)
		rejectionCounters.WithLabelValues(string(result.Kind), result.Reason).Inc()
		if g.onReject != nil {
			g.onReject(result)
		}
	}
	return result
}

// Check validates a name and returns the result together with an error for
// rejected names. The returned Result also implements error.
func (g *Guard) Check(message []byte, offset int) (Result, error) {
	result := g.CheckName(message, offset)
	if result.Valid() {
		return result, nil
	}
	return result, result
}

// CheckName uses the default secure guard.
func CheckName(message []byte, offset int) Result { return Default().CheckName(message, offset) }

// ValidateName uses the default secure guard and returns an error for a
// rejected name.
func ValidateName(message []byte, offset int) (Result, error) {
	return Default().Check(message, offset)
}

// Validate returns nil when the name at offset is accepted.
func Validate(message []byte, offset int) error {
	_, err := ValidateName(message, offset)
	return err
}

func (g *Guard) checkName(message []byte, start int) Result {
	length := len(message)
	if start < 0 || start >= length {
		return failure(KindOutOfBounds, ReasonNameOffsetOutOfBounds, start).
			withDetail("name offset %d is outside message length %d", start, length)
	}

	var visited [HardMaxPointerChain + 1]int
	visited[0] = start
	visitedCount := 1

	pos := start
	nextOffset := 0
	pointerCount := 0
	nameBudget := g.maxNameWireOctets
	var forward *Result

	for {
		if pos < 0 || pos >= length {
			result := failure(KindOutOfBounds, ReasonNameOffsetOutOfBounds, start).
				withDetail("next name byte offset %d is outside message length %d", pos, length)
			result.PointerCount = pointerCount
			result.Visited = visitedCount
			return result
		}

		lengthByte := int(message[pos])
		labelStart := pos
		pos++

		switch lengthByte & labelTypeMask {
		case 0x00:
			if lengthByte == 0 {
				if pointerCount == 0 {
					nextOffset = pos
				}
				if forward != nil && !g.allowForward {
					forward.PointerCount = pointerCount
					forward.Visited = visitedCount
					return *forward
				}
				return validResult(start, nextOffset, pointerCount, visitedCount)
			}

			labelLength := lengthByte
			if labelLength > length-pos {
				result := failure(KindMalformed, ReasonTruncatedLabel, start).
					withDetail("label at %d declares %d bytes but %d remain", labelStart, labelLength, length-pos)
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}
			if nameBudget <= labelLength+1 {
				result := failure(KindMalformed, ReasonNameTooLong, start).
					withDetail("encoded name exceeds %d octets", g.maxNameWireOctets)
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}
			nameBudget -= labelLength + 1
			pos += labelLength

		case pointerMask:
			if pos >= length {
				result := failure(KindMalformed, ReasonTruncatedPointer, start).
					withDetail("pointer at %d has no target high byte", labelStart)
				result.PointerOffset = labelStart
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}

			target := (lengthByte&pointerBitsMask)<<8 | int(message[pos])
			pos++

			if pointerCount == 0 {
				nextOffset = pos
			}
			pointerCount++

			if pointerCount > g.maxPointers {
				result := failure(KindMalformed, ReasonTooManyPointers, start).
					withDetail("name follows more than %d compression pointers", g.maxPointers)
				result.PointerOffset = labelStart
				result.Target = target
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}

			if target < 0 || target >= length {
				result := failure(KindOutOfBounds, ReasonPointerOutOfBounds, start).
					withDetail("pointer at %d targets offset %d but message length is %d", labelStart, target, length)
				result.PointerOffset = labelStart
				result.Target = target
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}

			for index := range visitedCount {
				if visited[index] == target {
					result := failure(KindCycle, ReasonCycle, start).
						withDetail("pointer at %d returns to visited offset %d", labelStart, target)
					result.PointerOffset = labelStart
					result.Target = target
					result.PointerCount = pointerCount
					result.Visited = visitedCount
					return result
				}
			}

			if target >= labelStart && forward == nil {
				candidate := failure(KindForwardPointer, ReasonForwardPointer, start).
					withDetail("pointer at %d targets later or equal offset %d", labelStart, target)
				candidate.PointerOffset = labelStart
				candidate.Target = target
				candidate.PointerCount = pointerCount
				candidate.Visited = visitedCount
				forward = &candidate
			}

			if visitedCount >= len(visited) {
				result := failure(KindMalformed, ReasonTooManyPointers, start).
					withDetail("pointer traversal scratch capacity %d exhausted", len(visited))
				result.PointerOffset = labelStart
				result.Target = target
				result.PointerCount = pointerCount
				result.Visited = visitedCount
				return result
			}
			visited[visitedCount] = target
			visitedCount++
			pos = target

		case reservedTypeOne, reservedTypeTwo:
			result := failure(KindMalformed, ReasonReservedLabelType, start).
				withDetail("length byte 0x%02x at %d uses reserved top-two bits", lengthByte, labelStart)
			result.PointerOffset = labelStart
			result.PointerCount = pointerCount
			result.Visited = visitedCount
			return result

		default:
			result := failure(KindMalformed, ReasonReservedLabelType, start).
				withDetail("length byte 0x%02x at %d is not a valid label or pointer", lengthByte, labelStart)
			result.PointerOffset = labelStart
			result.PointerCount = pointerCount
			result.Visited = visitedCount
			return result
		}
	}
}
