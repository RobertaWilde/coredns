package caaauth

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRingAlerterEviction(t *testing.T) {
	ring := NewRingAlerter(3)
	for i := 0; i < 5; i++ {
		ring.AlertViolation(&ViolationEvent{Seq: uint64(i + 1), Reason: ReasonCANotAuthorized})
	}
	if ring.Len() != 3 {
		t.Fatalf("Len = %d, want 3", ring.Len())
	}
	snapshot := ring.Snapshot()
	if snapshot[0].Seq != 3 || snapshot[2].Seq != 5 {
		t.Errorf("ring kept wrong events: %d %d %d", snapshot[0].Seq, snapshot[1].Seq, snapshot[2].Seq)
	}

	discard := NewRingAlerter(0)
	discard.AlertViolation(&ViolationEvent{Seq: 1})
	if discard.Len() != 0 || len(discard.Snapshot()) != 0 {
		t.Fatal("capacity-zero ring must discard")
	}
	var nilRing *RingAlerter
	nilRing.AlertViolation(&ViolationEvent{}) // must not panic
}

func TestJSONLAlerterAndFileAlerter(t *testing.T) {
	var buf bytes.Buffer
	alerter := NewJSONLAlerter(&buf)
	alerter.AlertViolation(&ViolationEvent{Domain: "a.example", RequestedCA: "ca.example", Reason: ReasonRecordMissing})
	alerter.AlertViolation(nil)

	lines := bytes.Split(bytes.TrimSpace(buf.Bytes()), []byte("\n"))
	if len(lines) != 1 {
		t.Fatalf("expected one JSON line, got %d: %s", len(lines), buf.String())
	}
	var event ViolationEvent
	if err := json.Unmarshal(lines[0], &event); err != nil {
		t.Fatalf("invalid JSONL: %v", err)
	}
	if event.Domain != "a.example" || event.Reason != ReasonRecordMissing {
		t.Errorf("event round trip wrong: %+v", event)
	}

	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	fileAlerter, err := NewFileAlerter(path)
	if err != nil {
		t.Fatalf("NewFileAlerter: %v", err)
	}
	fileAlerter.AlertViolation(&ViolationEvent{Domain: "file.example", Reason: ReasonEmptyAuthorization})
	if err := fileAlerter.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read alert file: %v", err)
	}
	if !bytes.Contains(content, []byte(`"domain":"file.example"`)) {
		t.Errorf("alert file missing event: %s", content)
	}
	if _, err := NewFileAlerter(filepath.Join(t.TempDir(), "missing-dir", "alerts.jsonl")); err == nil {
		t.Fatal("expected error for unwritable alert path")
	}
}

func TestMultiAlerterFanout(t *testing.T) {
	first := NewRingAlerter(10)
	second := NewRingAlerter(10)
	multi := MultiAlerter{first, second, nil}
	multi.AlertViolation(&ViolationEvent{Reason: ReasonConflict})
	if first.Len() != 1 || second.Len() != 1 {
		t.Fatalf("fanout failed: first=%d second=%d", first.Len(), second.Len())
	}
}

func TestRingCheckSinkEvictionAndJSONL(t *testing.T) {
	ring := NewRingCheckSink(2)
	for i := 0; i < 4; i++ {
		ring.ObserveCheck(&CheckRecord{Seq: uint64(i + 1)})
	}
	snapshot := ring.Snapshot()
	if len(snapshot) != 2 || snapshot[0].Seq != 3 || snapshot[1].Seq != 4 {
		t.Fatalf("check ring eviction wrong: %+v", snapshot)
	}

	var buf bytes.Buffer
	sink := NewJSONLCheckSink(&buf)
	sink.ObserveCheck(&CheckRecord{Domain: "x.example", Decision: Decision{Allowed: true, Reason: ReasonAllow}})
	if !bytes.Contains(buf.Bytes(), []byte(`"domain":"x.example"`)) {
		t.Errorf("JSONL check sink output wrong: %s", buf.String())
	}
}
