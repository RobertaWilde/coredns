package caaauth

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"

	"github.com/coredns/coredns/plugin/pkg/log"
)

// ViolationEvent is the alert emitted whenever an actual issuance request is
// denied by the table: this is the 「违规签发路径」 signal.
type ViolationEvent struct {
	// Seq is the CheckRecord sequence that produced the violation.
	Seq uint64 `json:"seq"`
	// Timestamp is when the check ran (UTC).
	Timestamp time.Time `json:"timestamp"`
	// Domain is the certificate subject domain that was requested.
	Domain string `json:"domain"`
	// RequestedCA is the CA identity the issuance path asked for.
	RequestedCA string `json:"requested_ca,omitempty"`
	// Issuer is the optional issuer identity/DN carried by the request.
	Issuer string `json:"issuer,omitempty"`
	// Wildcard reports whether the request was for a wildcard certificate.
	Wildcard bool `json:"wildcard,omitempty"`
	// ClientIP is the remote address of the caller, when available.
	ClientIP string `json:"client_ip,omitempty"`
	// Reason is the machine-readable denial reason.
	Reason string `json:"reason"`
	// GoverningDomain is the table row that made the decision.
	GoverningDomain string `json:"governing_domain,omitempty"`
	// AllowedCAs is the effective allowed-CA set the request was checked
	// against.
	AllowedCAs []string `json:"allowed_cas,omitempty"`
	// Conflict marks a contradictory authorization row.
	Conflict bool `json:"conflict,omitempty"`
}

// Alerter receives violation events. Implementations must be safe for
// concurrent use because CoreDNS serves queries concurrently.
type Alerter interface {
	AlertViolation(*ViolationEvent)
}

// AlerterFunc adapts a function to an Alerter.
type AlerterFunc func(*ViolationEvent)

// AlertViolation implements Alerter.
func (f AlerterFunc) AlertViolation(event *ViolationEvent) { f(event) }

// MultiAlerter fans a violation out to several alerters.
type MultiAlerter []Alerter

// AlertViolation implements Alerter.
func (m MultiAlerter) AlertViolation(event *ViolationEvent) {
	for _, alerter := range m {
		if alerter != nil {
			alerter.AlertViolation(event)
		}
	}
}

// LogAlerter emits one WARNING log line per violation. It is the default
// operational alert path and never returns an error.
type LogAlerter struct{}

// AlertViolation implements Alerter.
func (LogAlerter) AlertViolation(event *ViolationEvent) {
	if event == nil {
		return
	}
	log.Warningf("caaauth: blocked unauthorized issuance request for %s (ca=%q issuer=%q wildcard=%t): reason=%s governing=%s allowed=%v",
		event.Domain, event.RequestedCA, event.Issuer, event.Wildcard, event.Reason, event.GoverningDomain, event.AllowedCAs)
}

// RingAlerter is a bounded, thread-safe in-memory ring of violation events.
// A capacity <= 0 discards every event while remaining safe to use.
type RingAlerter struct {
	mu       sync.Mutex
	capacity int
	events   []*ViolationEvent
}

// NewRingAlerter creates a ring retaining at most capacity violations.
func NewRingAlerter(capacity int) *RingAlerter {
	if capacity < 0 {
		capacity = 0
	}
	return &RingAlerter{capacity: capacity, events: make([]*ViolationEvent, 0, min(capacity, 64))}
}

// AlertViolation appends event, dropping the oldest when full.
func (r *RingAlerter) AlertViolation(event *ViolationEvent) {
	if r == nil || r.capacity == 0 || event == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) >= r.capacity {
		drop := len(r.events) - r.capacity + 1
		if drop > len(r.events) {
			drop = len(r.events)
		}
		copy(r.events, r.events[drop:])
		r.events = r.events[:len(r.events)-drop]
	}
	r.events = append(r.events, event)
}

// Snapshot returns a copy of retained violation events in insertion order.
func (r *RingAlerter) Snapshot() []*ViolationEvent {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*ViolationEvent, len(r.events))
	copy(out, r.events)
	return out
}

// Len returns the number of retained violation events.
func (r *RingAlerter) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.events)
}

// JSONLAlerter writes one JSON-encoded ViolationEvent per line to W. Writes
// are serialized by an internal mutex; delivery errors are swallowed so
// alerting can never break DNS serving.
type JSONLAlerter struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONLAlerter returns a JSONL violation alerter writing to w.
func NewJSONLAlerter(w io.Writer) *JSONLAlerter { return &JSONLAlerter{w: w} }

// AlertViolation encodes and writes the event as one JSON line.
func (a *JSONLAlerter) AlertViolation(event *ViolationEvent) {
	if a == nil || a.w == nil || event == nil {
		return
	}
	line, err := json.Marshal(event)
	if err != nil {
		return
	}
	line = append(line, '\n')
	a.mu.Lock()
	_, _ = a.w.Write(line)
	a.mu.Unlock()
}

// FileAlerter appends JSONL violation events to an open file.
type FileAlerter struct {
	*JSONLAlerter
	file *os.File
}

// NewFileAlerter opens path for append-only JSONL violation output (created if
// missing, permissions 0644).
func NewFileAlerter(path string) (*FileAlerter, error) {
	// The path is operator-supplied via the Corefile "alert" option; the
	// plugin intentionally writes an append-only alert trail there.
	//nolint:gosec // G304: alert output path is trusted server configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &FileAlerter{JSONLAlerter: NewJSONLAlerter(file), file: file}, nil
}

// Close closes the underlying alert file.
func (a *FileAlerter) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	return a.file.Close()
}
