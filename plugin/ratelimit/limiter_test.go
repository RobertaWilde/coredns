package ratelimit

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coredns/coredns/plugin/test"

	"github.com/miekg/dns"
)

var testStart = time.Unix(1_700_000_000, 0)

func newTestLimiter(t *testing.T, cfg LimiterConfig) *Limiter {
	t.Helper()
	if cfg.Window == 0 {
		cfg.Window = time.Second
	}
	if cfg.ClusterSize == 0 {
		cfg.ClusterSize = 1
	}
	if cfg.MaxKeys == 0 {
		cfg.MaxKeys = defaultMaxKeys
	}
	limiter, err := NewLimiter(cfg)
	if err != nil {
		t.Fatalf("NewLimiter() error = %v", err)
	}
	return limiter
}

func TestSharePartitionIsExact(t *testing.T) {
	for clusterSize := uint32(1); clusterSize <= 16; clusterSize++ {
		for limit := uint64(1); limit <= 100; limit++ {
			var total uint64
			for node := uint32(0); node < clusterSize; node++ {
				limiter := newTestLimiter(t, LimiterConfig{
					Limit:       limit,
					Window:      time.Second,
					ClusterSize: clusterSize,
					NodeIndex:   node,
					Clock:       func() time.Time { return testStart },
				})
				total += limiter.Share()
			}
			if total != limit {
				t.Fatalf("cluster=%d limit=%d: shares sum to %d", clusterSize, limit, total)
			}
		}
	}
}

func TestRotatingAttackCannotExceedGlobalQuota(t *testing.T) {
	const (
		limit       = uint64(12)
		clusterSize = uint32(3)
	)
	limiters := make([]*Limiter, clusterSize)
	for node := range limiters {
		limiters[node] = newTestLimiter(t, LimiterConfig{
			Limit:       limit,
			Window:      time.Second,
			ClusterSize: clusterSize,
			NodeIndex:   uint32(node),
			Clock:       func() time.Time { return testStart },
		})
	}

	for window := 0; window < 4; window++ {
		now := testStart.Add(time.Duration(window) * time.Second)
		var admitted uint64
		for round := 0; round < 6; round++ {
			for node := range limiters {
				selected := (node + round + window) % len(limiters)
				if limiters[selected].AllowAt("192.0.2.10", now) {
					admitted++
				}
			}
		}
		if admitted != limit {
			t.Fatalf("window %d: admitted %d, want exactly %d", window, admitted, limit)
		}
	}
}

func TestRemainderSharesAreUsableAndBounded(t *testing.T) {
	const (
		limit       = uint64(10)
		clusterSize = uint32(4)
	)
	limiters := make([]*Limiter, clusterSize)
	for node := range limiters {
		limiters[node] = newTestLimiter(t, LimiterConfig{
			Limit:       limit,
			Window:      time.Second,
			ClusterSize: clusterSize,
			NodeIndex:   uint32(node),
			Clock:       func() time.Time { return testStart },
		})
	}

	var admitted uint64
	for _, limiter := range limiters {
		for limiter.AllowAt("attacker", testStart) {
			admitted++
		}
	}
	if admitted != limit {
		t.Fatalf("admitted = %d, want %d", admitted, limit)
	}
}

func TestNodeLossDegradesWithoutFailOpen(t *testing.T) {
	const (
		limit       = uint64(9)
		clusterSize = uint32(3)
	)
	limiters := make([]*Limiter, clusterSize)
	for node := range limiters {
		limiters[node] = newTestLimiter(t, LimiterConfig{
			Limit:       limit,
			Window:      time.Second,
			ClusterSize: clusterSize,
			NodeIndex:   uint32(node),
			Clock:       func() time.Time { return testStart },
		})
	}

	var admitted uint64
	for _, limiter := range limiters {
		for limiter.AllowAt("attacker", testStart) {
			admitted++
		}
	}
	if admitted != limit {
		t.Fatalf("healthy cluster admitted %d, want %d", admitted, limit)
	}

	// Node 2 is gone. The survivors must not borrow its slice.
	now := testStart.Add(time.Second)
	admitted = 0
	for node := 0; node < 2; node++ {
		for limiters[node].AllowAt("attacker", now) {
			admitted++
		}
	}
	if admitted != 6 {
		t.Fatalf("degraded cluster admitted %d, want 6", admitted)
	}
	if admitted >= limit {
		t.Fatalf("degraded cluster must not consume the lost node's quota")
	}
}

func TestConcurrentAccountingIsExact(t *testing.T) {
	const (
		limit      = uint64(4096)
		goroutines = 64
		attempts   = 200
	)
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:  limit,
		Window: time.Second,
		Clock:  func() time.Time { return testStart },
	})

	var (
		admitted atomic.Uint64
		start    = make(chan struct{})
		wg       sync.WaitGroup
	)
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			<-start
			for range attempts {
				if limiter.AllowAt("shared-key", testStart) {
					admitted.Add(1)
				}
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := admitted.Load(); got != limit {
		t.Fatalf("admitted = %d, want %d", got, limit)
	}
}

func TestClockRollbackDoesNotReopenWindow(t *testing.T) {
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:  3,
		Window: time.Second,
		Clock:  func() time.Time { return testStart },
	})
	for range 3 {
		if !limiter.AllowAt("key", testStart) {
			t.Fatal("expected admission before quota is exhausted")
		}
	}
	if limiter.AllowAt("key", testStart) {
		t.Fatal("fourth admission must be denied")
	}
	if limiter.AllowAt("key", testStart.Add(-10*time.Second)) {
		t.Fatal("clock rollback must not reset the current window")
	}
	if !limiter.AllowAt("key", testStart.Add(time.Second)) {
		t.Fatal("next window should reopen the quota")
	}
}

func TestStaleEpochCannotReopenWindow(t *testing.T) {
	bucket := &keyBucket{}
	if !bucket.take(2, 1) {
		t.Fatal("new window should admit")
	}
	if bucket.take(1, 1) {
		t.Fatal("a stale in-flight request must not reopen the previous window")
	}
	if bucket.take(2, 1) {
		t.Fatal("stale request must not reset the current window's counter")
	}
}

func TestSafeStartClosesRestartWindow(t *testing.T) {
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:     3,
		Window:    time.Second,
		Clock:     func() time.Time { return testStart },
		SafeStart: true,
	})
	if limiter.AllowAt("key", testStart) {
		t.Fatal("safe start must close the process start window")
	}
	if !limiter.AllowAt("key", testStart.Add(time.Second)) {
		t.Fatal("safe start should reopen at the next window")
	}
}

func TestWeekLongSimulationNeverOvershoots(t *testing.T) {
	const (
		limit       = uint64(3)
		clusterSize = uint32(3)
		windows     = 7 * 24 * 60 // one week of minute windows
	)
	limiters := make([]*Limiter, clusterSize)
	for node := range limiters {
		limiters[node] = newTestLimiter(t, LimiterConfig{
			Limit:       limit,
			Window:      time.Minute,
			ClusterSize: clusterSize,
			NodeIndex:   uint32(node),
			Clock:       func() time.Time { return testStart },
		})
	}

	var admitted uint64
	for window := 0; window < windows; window++ {
		now := testStart.Add(time.Duration(window) * time.Minute)
		for node := range limiters {
			if limiters[node].AllowAt("rotating-attacker", now) {
				admitted++
			}
			if limiters[node].AllowAt("rotating-attacker", now) {
				t.Fatalf("window %d node %d admitted more than its share", window, node)
			}
		}
	}
	if want := uint64(windows) * limit; admitted != want {
		t.Fatalf("week admitted %d, want %d", admitted, want)
	}
}

func TestKeyTableIsFailClosed(t *testing.T) {
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:   10,
		Window:  time.Second,
		MaxKeys: 2,
		Clock:   func() time.Time { return testStart },
	})
	if !limiter.AllowAt("a", testStart) || !limiter.AllowAt("b", testStart) {
		t.Fatal("expected first two keys to be admitted")
	}
	if limiter.AllowAt("c", testStart) {
		t.Fatal("new key must be denied when the bounded key table is full")
	}
}

func TestDecisionP99UnderOneMillisecond(t *testing.T) {
	const iterations = 100_000
	limiter := newTestLimiter(t, LimiterConfig{
		Limit:   iterations,
		Window:  time.Hour,
		MaxKeys: iterations,
		Clock:   func() time.Time { return testStart },
	})
	rl := &RateLimit{limiter: limiter, keyMode: keyClientIP}
	writer := &test.ResponseWriter{}
	msg := new(dns.Msg)
	msg.SetQuestion("example.org.", dns.TypeA)

	for range 1000 {
		key := rl.requestKey(context.Background(), writer, msg)
		limiter.AllowAt(key, testStart)
	}

	durations := make([]time.Duration, iterations)
	var admitted int
	for i := range iterations {
		start := time.Now()
		key := rl.requestKey(context.Background(), writer, msg)
		if limiter.AllowAt(key, testStart) {
			admitted++
		}
		durations[i] = time.Since(start)
	}
	sort.Slice(durations, func(i, j int) bool { return durations[i] < durations[j] })
	p99 := durations[len(durations)*99/100]
	t.Logf("decision P99 over %d samples: %s", iterations, p99)
	if p99 > time.Millisecond {
		t.Fatalf("decision P99 = %s, want <= 1ms (admitted=%d)", p99, admitted)
	}
}

func BenchmarkAllowParallel(b *testing.B) {
	limiter, err := NewLimiter(LimiterConfig{
		Limit:  ^uint64(0),
		Window: time.Hour,
		Clock:  func() time.Time { return testStart },
	})
	if err != nil {
		b.Fatal(err)
	}
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			limiter.AllowAt("hot-key", testStart)
		}
	})
}

func ExampleLimiter_AllowAt() {
	now := time.Unix(1_700_000_000, 0)
	limiter, _ := NewLimiter(LimiterConfig{
		Limit:  2,
		Window: time.Second,
		Clock:  func() time.Time { return now },
	})
	fmt.Println(limiter.AllowAt("client", now))
	fmt.Println(limiter.AllowAt("client", now))
	fmt.Println(limiter.AllowAt("client", now))
	// Output:
	// true
	// true
	// false
}
