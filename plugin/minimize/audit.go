package minimize

import (
	"encoding/json"
	"io"
	"os"
	"sync"
	"time"
)

// Section names used in audit records and metrics labels.
const (
	SectionAnswer     = "answer"
	SectionAuthority  = "authority"
	SectionAdditional = "additional"
)

// Trim reasons recorded on trimmed items.
const (
	// ReasonOutsideAllowed marks a record that is not part of the query's
	// authoritative answer chain or its required glue closure.
	ReasonOutsideAllowed = "outside-allowed-set"
)

// Leak actions describe what happened to a record carrying an internal name.
const (
	// LeakActionTrimmed means the leaking record was removed.
	LeakActionTrimmed = "trimmed"
	// LeakActionRetained means the leaking record survived because it is part
	// of the preserved answer or a required closure/glue record.
	LeakActionRetained = "retained"
)

// QueryInfo identifies the DNS question a minimization decision was made for.
type QueryInfo struct {
	// Name is the lower-cased absolute query name.
	Name string `json:"name"`
	// Type is the query RR type (e.g. dns.TypeA).
	Type uint16 `json:"type"`
	// Class is the query class (usually dns.ClassINET).
	Class uint16 `json:"class"`
}

// RecordInfo is a compact, stable description of one resource record.
type RecordInfo struct {
	// Section is one of SectionAnswer, SectionAuthority or SectionAdditional.
	Section string `json:"section"`
	// Name is the lower-cased absolute owner name.
	Name string `json:"name"`
	// Type is the RR type code.
	Type uint16 `json:"type"`
	// TTL is the record TTL in seconds.
	TTL uint32 `json:"ttl"`
	// Data is the canonical RR text (including RDATA). It is populated for
	// trimmed items (the audited removed content) unless CompactAudit is set;
	// allowed records keep their identity fields only because the records
	// themselves remain in the minimized response.
	Data string `json:"data,omitempty"`
}

// TrimmedItem describes one resource record removed by minimization and why.
type TrimmedItem struct {
	RecordInfo
	// Reason is the machine-readable trimming reason.
	Reason string `json:"reason"`
	// Leak is true when the record (owner or RDATA name) matches a configured
	// internal-domain suffix.
	Leak bool `json:"leak"`
	// Match is the normalized internal suffix that triggered the leak flag.
	Match string `json:"match,omitempty"`
}

// LeakEvent describes an internal-domain name found in a response.
type LeakEvent struct {
	// Name is the internal domain name that matched.
	Name string `json:"name"`
	// Section is the section the carrying record belonged to.
	Section string `json:"section"`
	// Type is the carrying RR type code.
	Type uint16 `json:"type"`
	// Match is the configured suffix that matched.
	Match string `json:"match"`
	// Action is either LeakActionTrimmed or LeakActionRetained.
	Action string `json:"action"`
}

// AuditRecord is the structural audit entry produced for every processed query:
// it pairs the query with the allowed record set and the trimmed items.
//
// The JSON shape is stable so external audit pipelines can consume it:
//
//	{"seq":1,"query":{"name":"...","type":1,"class":1},
//	 "allowed":[{...}],"trimmed":[{...}],"leaks":[{...}]}
type AuditRecord struct {
	// Seq is the monotonically increasing record sequence within the Minimizer.
	Seq uint64 `json:"seq"`
	// Timestamp is when the minimization ran (UTC).
	Timestamp time.Time `json:"timestamp"`
	// Query is the 「查询」 part.
	Query QueryInfo `json:"query"`
	// Allowed is the 「允许记录集」: the records that survive minimization,
	// in their original section/order.
	Allowed []RecordInfo `json:"allowed"`
	// Trimmed is the 「裁剪项」: every removed record with its reason and any
	// leak classification.
	Trimmed []TrimmedItem `json:"trimmed"`
	// Leaks is the leak-detection view over internal-domain names in the
	// original response.
	Leaks []LeakEvent `json:"leaks,omitempty"`
	// ClientIP is the remote address of the client, when available.
	ClientIP string `json:"client_ip,omitempty"`
	// Rcode is the response rcode.
	Rcode int `json:"rcode"`
	// Changed reports whether at least one record was trimmed.
	Changed bool `json:"changed"`
}

// Auditor receives AuditRecord values. Implementations must be safe for
// concurrent use because CoreDNS serves queries concurrently.
type Auditor interface {
	AuditRecord(*AuditRecord)
}

// AuditorFunc adapts a function to an Auditor.
type AuditorFunc func(*AuditRecord)

// AuditRecord implements Auditor.
func (f AuditorFunc) AuditRecord(rec *AuditRecord) { f(rec) }

// MultiAuditor fans an audit record out to several auditors.
type MultiAuditor []Auditor

// AuditRecord implements Auditor.
func (m MultiAuditor) AuditRecord(rec *AuditRecord) {
	for _, a := range m {
		if a != nil {
			a.AuditRecord(rec)
		}
	}
}

// RingAuditor is a bounded, thread-safe in-memory audit ring. It keeps the most
// recent capacity records and is useful for tests, diagnostics and in-process
// inspection.
type RingAuditor struct {
	mu       sync.Mutex
	capacity int
	records  []*AuditRecord
}

// NewRingAuditor creates a ring that retains at most capacity records. A
// capacity <= 0 yields a ring that discards everything (still safe to use).
func NewRingAuditor(capacity int) *RingAuditor {
	if capacity < 0 {
		capacity = 0
	}
	return &RingAuditor{capacity: capacity, records: make([]*AuditRecord, 0, min(capacity, 64))}
}

// AuditRecord appends rec, dropping the oldest record when the ring is full.
func (r *RingAuditor) AuditRecord(rec *AuditRecord) {
	if r == nil || r.capacity == 0 {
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
	r.records = append(r.records, rec)
}

// Snapshot returns a copy of the retained records in insertion order.
func (r *RingAuditor) Snapshot() []*AuditRecord {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*AuditRecord, len(r.records))
	copy(out, r.records)
	return out
}

// Len returns the number of currently retained records.
func (r *RingAuditor) Len() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.records)
}

// JSONAuditor writes one JSON-encoded AuditRecord per line (JSONL) to W.
// Writes are serialized by an internal mutex.
type JSONAuditor struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONAuditor returns a JSONL auditor writing to w.
func NewJSONAuditor(w io.Writer) *JSONAuditor { return &JSONAuditor{w: w} }

// AuditRecord encodes rec as a single JSON line and writes it to the sink.
// Encoding or write errors are intentionally swallowed: audit delivery must
// never break DNS serving.
func (a *JSONAuditor) AuditRecord(rec *AuditRecord) {
	if a == nil || a.w == nil || rec == nil {
		return
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	a.mu.Lock()
	_, _ = a.w.Write(line)
	a.mu.Unlock()
}

// FileAuditor appends JSONL audit records to an open file. It is safe for
// concurrent use through its embedded JSONAuditor mutex.
type FileAuditor struct {
	*JSONAuditor
	file *os.File
}

// NewFileAuditor opens path for append-only JSONL output (created if missing,
// permissions 0644).
func NewFileAuditor(path string) (*FileAuditor, error) {
	// The path is operator-supplied via the Corefile "audit" option; the
	// plugin intentionally writes an append-only JSONL audit trail there.
	//nolint:gosec // G304: audit output path is trusted server configuration.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, err
	}
	return &FileAuditor{JSONAuditor: NewJSONAuditor(file), file: file}, nil
}

// Close closes the underlying audit file.
func (a *FileAuditor) Close() error {
	if a == nil || a.file == nil {
		return nil
	}
	return a.file.Close()
}
