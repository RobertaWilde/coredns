package caaauth

import (
	"encoding/json"
	"io"
	"os"
	"sync"
)

// CheckSink receives every CheckRecord produced by the engine, including
// allowed checks. It is the audit trail for the required
// 「domain - allowed CA set - actual request」 evaluation rows.
type CheckSink interface {
	ObserveCheck(*CheckRecord)
}

// CheckSinkFunc adapts a function to a CheckSink.
type CheckSinkFunc func(*CheckRecord)

// ObserveCheck implements CheckSink.
func (f CheckSinkFunc) ObserveCheck(record *CheckRecord) { f(record) }

// MultiCheckSink fans a check record out to several sinks.
type MultiCheckSink []CheckSink

// ObserveCheck implements CheckSink.
func (m MultiCheckSink) ObserveCheck(record *CheckRecord) {
	for _, sink := range m {
		if sink != nil {
			sink.ObserveCheck(record)
		}
	}
}

// RingCheckSink is a bounded, thread-safe in-memory ring of CheckRecords. A
// capacity <= 0 discards everything.
type RingCheckSink struct {
	mu       sync.Mutex
	capacity int
	records  []*CheckRecord
}

// NewRingCheckSink creates a ring retaining at most capacity records.
func NewRingCheckSink(capacity int) *RingCheckSink {
	if capacity < 0 {
		capacity = 0
	}
	return &RingCheckSink{capacity: capacity, records: make([]*CheckRecord, 0, min(capacity, 64))}
}

// ObserveCheck appends record, dropping the oldest when full.
func (r *RingCheckSink) ObserveCheck(record *CheckRecord) {
	if r == nil || r.capacity == 0 || record == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.records) >= r.capacity {
		drop := len(r.records) - r.capacity + 1
		if drop > len(r.records) {
			drop = len(r.records)
		}
		copy(r.records, r.records[drop:])
		r.records = r.records[:len(r.records)-drop]
	}
	r.records = append(r.records, record)
}

// Snapshot returns a copy of retained records in insertion order.
func (r *RingCheckSink) Snapshot() []*CheckRecord {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*CheckRecord, len(r.records))
	copy(out, r.records)
	return out
}

// Len returns the number of retained records.
func (r *RingCheckSink) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.records)
}

// JSONLCheckSink writes one JSON-encoded CheckRecord per line to W.
type JSONLCheckSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONLCheckSink returns a JSONL audit sink writing to w.
func NewJSONLCheckSink(w io.Writer) *JSONLCheckSink { return &JSONLCheckSink{w: w} }

// ObserveCheck encodes and writes the record as one JSON line. Encoding or
// write errors are swallowed: audit delivery must never break DNS serving.
func (s *JSONLCheckSink) ObserveCheck(record *CheckRecord) {
	if s == nil || s.w == nil || record == nil {
		return
	}
	line, err := json.Marshal(record)
	if err != nil {
		return
	}
	line = append(line, '\n')
	s.mu.Lock()
	_, _ = s.w.Write(line)
	s.mu.Unlock()
}

// FileCheckSink appends JSONL check records to an open file.
type FileCheckSink struct {
	*JSONLCheckSink
	file *os.File
}

// NewFileCheckSink opens path for append-only JSONL audit output.
func NewFileCheckSink(path string) (*FileCheckSink, error) {
	// The path is operator-supplied via the Corefile "audit" option.
	//nolint:gosec // G304: audit output path is trusted server configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &FileCheckSink{JSONLCheckSink: NewJSONLCheckSink(file), file: file}, nil
}

// Close closes the underlying audit file.
func (s *FileCheckSink) Close() error {
	if s == nil || s.file == nil {
		return nil
	}
	return s.file.Close()
}
