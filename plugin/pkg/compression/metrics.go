package compression

import "sync/atomic"

var reasonCodes = [...]string{
	ReasonNameOffsetOutOfBounds,
	ReasonMessageTooShort,
	ReasonTruncatedQuestion,
	ReasonTruncatedRRHeader,
	ReasonRDATAOutOfBounds,
	ReasonRDataTruncated,
	ReasonInvalidNameAdvance,
	ReasonUnknownIPSecGateway,
	ReasonTruncatedLabel,
	ReasonTruncatedPointer,
	ReasonPointerOutOfBounds,
	ReasonForwardPointer,
	ReasonCycle,
	ReasonTooManyPointers,
	ReasonReservedLabelType,
	ReasonNameTooLong,
}

// Metrics contains lock-free rejection counters. A Metrics value must be
// created with NewMetrics and used through its pointer.
type Metrics struct {
	rejections atomic.Uint64
	reasons    [len(reasonCodes)]atomic.Uint64
}

// NewMetrics returns a zeroed Metrics value safe for concurrent use.
func NewMetrics() *Metrics { return &Metrics{} }

// Record increments the rejection counters for a non-valid result.
func (m *Metrics) Record(result Result) {
	if m == nil || result.Valid() {
		return
	}
	m.rejections.Add(1)
	for index, reason := range reasonCodes {
		if reason == result.Reason {
			m.reasons[index].Add(1)
			return
		}
	}
}

// Snapshot is a point-in-time copy of the counters.
type Snapshot struct {
	Rejections uint64
	ByReason   map[string]uint64
}

// Snapshot returns current counter values.
func (m *Metrics) Snapshot() Snapshot {
	if m == nil {
		return Snapshot{ByReason: map[string]uint64{}}
	}
	snapshot := Snapshot{Rejections: m.rejections.Load(), ByReason: make(map[string]uint64, len(reasonCodes))}
	for index, reason := range reasonCodes {
		if value := m.reasons[index].Load(); value != 0 {
			snapshot.ByReason[reason] = value
		}
	}
	return snapshot
}

// Rejections returns the total number of recorded rejections.
func (m *Metrics) Rejections() uint64 {
	if m == nil {
		return 0
	}
	return m.rejections.Load()
}
