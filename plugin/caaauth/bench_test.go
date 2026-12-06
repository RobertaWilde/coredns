package caaauth

import (
	"fmt"
	"testing"
	"time"
)

// budgetGuard builds a representative table: thousands of domains each with
// a three-CA allow set plus wildcard entries, and ancestor rows used by
// subdomain requests. The measured path runs the full Check (validation +
// structural record + metrics + discard alert/sink dispatch).
func budgetGuard() *Guard {
	table := NewTable()
	for i := 0; i < 2000; i++ {
		domain := fmt.Sprintf("domain%04d.example", i)
		table.AddIssueCA(domain, "letsencrypt.org", "bench")
		table.AddIssueCA(domain, "pki.goog", "bench")
		table.AddIssueCA(domain, fmt.Sprintf("ca%04d.example", i), "bench")
		table.AddIssueWildCA(domain, "letsencrypt.org", "bench")
	}
	for i := 0; i < 500; i++ {
		table.AddIssueCA(fmt.Sprintf("parent%03d.example", i), "parent-ca.example", "bench")
	}
	return NewGuard(Config{
		Table:         table,
		DefaultAction: DefaultActionDeny,
		Checks:        NewRingCheckSink(0), // discard ring keeps record construction in path without retention
		Alerts:        NewRingAlerter(0),
	})
}

// budgetRequests is a fixed mixed workload covering exact allows, ancestor
// inheritance, wildcard allows, unauthorized-CA denials and missing records.
func budgetRequests() []Request {
	requests := make([]Request, 0, 1000)
	for i := 0; i < 200; i++ {
		domain := fmt.Sprintf("domain%04d.example", i)
		requests = append(requests,
			Request{Domain: domain, CA: "letsencrypt.org"},
			Request{Domain: domain, CA: "pki.goog"},
			Request{Domain: domain, CA: fmt.Sprintf("ca%04d.example", i)},
			Request{Domain: domain, CA: "rogue-ca.example"},
			Request{Domain: fmt.Sprintf("*.domain%04d.example", i), CA: "letsencrypt.org"},
		)
	}
	for i := 0; i < 100; i++ {
		requests = append(requests,
			Request{Domain: fmt.Sprintf("www.child.parent%03d.example", i%500), CA: "parent-ca.example"},
			Request{Domain: fmt.Sprintf("missing%04d.test", i), CA: "any-ca.example"},
		)
	}
	return requests
}

// TestPerformanceBudget100k enforces the stated performance gate: 100,000
// authorization checks must complete within 500 ms.
func TestPerformanceBudget100k(t *testing.T) {
	const checks = 100000

	if raceDetectorEnabled {
		t.Skip("performance gate measured without the race detector")
	}

	guard := budgetGuard()
	requests := budgetRequests()

	// Warm up lazy state (maps, counters).
	for i := 0; i < 1000; i++ {
		guard.Check(requests[i%len(requests)])
	}

	const attempts = 3
	var best time.Duration
	var allowed, denied int
	for attempt := 1; attempt <= attempts; attempt++ {
		allowed, denied = 0, 0
		start := time.Now()
		for i := 0; i < checks; i++ {
			record := guard.Check(requests[i%len(requests)])
			if record.Decision.Allowed {
				allowed++
			} else {
				denied++
			}
		}
		elapsed := time.Since(start)
		t.Logf("attempt %d/%d: %d checks in %s (avg %dns/check, allowed=%d denied=%d)",
			attempt, attempts, checks, elapsed, elapsed.Nanoseconds()/checks, allowed, denied)
		if best == 0 || elapsed < best {
			best = elapsed
		}
		if best <= 500*time.Millisecond {
			break
		}
	}

	if allowed == 0 || denied == 0 {
		t.Fatalf("workload must exercise both verdicts, got allowed=%d denied=%d", allowed, denied)
	}
	t.Logf("best 100k check time: %s (budget 500ms)", best)
	if best > 500*time.Millisecond {
		t.Fatalf("performance gate failed: best of %d runs was %s, budget is 500ms", attempts, best)
	}
}

// BenchmarkEvaluate measures the pure table validation hot path.
func BenchmarkEvaluate(b *testing.B) {
	guard := budgetGuard()
	req := Request{Domain: "domain0001.example", CA: "letsencrypt.org"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		decision := guard.Evaluate(req)
		if !decision.Allowed {
			b.Fatalf("expected allow, got %+v", decision)
		}
	}
}

// BenchmarkCheck measures the full check path including record, metrics and
// alert/sink dispatch.
func BenchmarkCheck(b *testing.B) {
	guard := budgetGuard()
	req := Request{Domain: "domain0001.example", CA: "letsencrypt.org"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		record := guard.Check(req)
		if record == nil || !record.Decision.Allowed {
			b.Fatalf("unexpected record: %+v", record)
		}
	}
}

// BenchmarkEvaluateDenied measures the denial path (lookup miss + alert-free
// Evaluate only).
func BenchmarkEvaluateDenied(b *testing.B) {
	guard := budgetGuard()
	req := Request{Domain: "missing.example.test", CA: "rogue-ca.example"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		decision := guard.Evaluate(req)
		if decision.Allowed || decision.Reason != ReasonRecordMissing {
			b.Fatalf("expected record-missing denial, got %+v", decision)
		}
	}
}
