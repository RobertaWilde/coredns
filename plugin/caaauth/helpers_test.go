package caaauth

import (
	"os"
	"path/filepath"
	"testing"
)

// writeTempZone writes content to a temporary zone file and returns its path.
func writeTempZone(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "caa.zone")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write temp zone: %v", err)
	}
	return path
}

// testGuard builds a Guard with an in-memory check ring and violation ring.
func testGuard(table *AuthorizationTable, defaultAction string) (*Guard, *RingCheckSink, *RingAlerter) {
	checks := NewRingCheckSink(1024)
	alerts := NewRingAlerter(1024)
	guard := NewGuard(Config{
		Table:         table,
		DefaultAction: defaultAction,
		Checks:        checks,
		Alerts:        alerts,
	})
	return guard, checks, alerts
}
