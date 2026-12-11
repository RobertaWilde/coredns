package ratelimit

import (
	"errors"
	"sync"
	"sync/atomic"
	"time"
)

const (
	shardCount     = 256
	defaultMaxKeys = 65536
)

// LimiterConfig configures one node's deterministic slice of a global quota.
//
// Every node in the cluster must use the same Limit, Window and ClusterSize.
// NodeIndex must be unique and in [0, ClusterSize).
type LimiterConfig struct {
	Limit       uint64
	Window      time.Duration
	ClusterSize uint32
	NodeIndex   uint32
	MaxKeys     int
	Clock       func() time.Time
	// SafeStart closes the window in which the process starts. A restarted
	// process therefore cannot spend the same window's quota twice after
	// losing its in-memory counter. The cost is at most one window of
	// fail-closed behavior after startup.
	SafeStart bool
}

// Limiter is a fixed-window, per-key limiter. The global quota is divided
// deterministically among cluster members, so a request never needs a remote
// call. Each member can spend only its own slice; a failed member therefore
// reduces capacity instead of allowing the survivors to exceed the total.
type Limiter struct {
	share    uint64
	windowNS int64
	maxKeys  int64
	clock    func() time.Time
	safe     bool
	readyAt  int64

	lastEpoch atomic.Int64
	keyCount  atomic.Int64
	shards    [shardCount]limiterShard
}

type limiterShard struct {
	mu      sync.RWMutex
	buckets map[string]*keyBucket
}

type keyBucket struct {
	current atomic.Pointer[bucketWindow]
}

type bucketWindow struct {
	epoch int64
	used  atomic.Uint64
}

// NewLimiter validates cfg and computes this node's quota slice. The sum of
// all slices is exactly cfg.Limit, including the remainder.
func NewLimiter(cfg LimiterConfig) (*Limiter, error) {
	if cfg.Limit == 0 {
		return nil, errors.New("limit must be greater than zero")
	}
	if cfg.Window <= 0 {
		return nil, errors.New("window must be greater than zero")
	}
	if cfg.ClusterSize == 0 {
		cfg.ClusterSize = 1
	}
	if cfg.NodeIndex >= cfg.ClusterSize {
		return nil, errors.New("node index must be less than cluster size")
	}
	if cfg.MaxKeys == 0 {
		cfg.MaxKeys = defaultMaxKeys
	}
	if cfg.MaxKeys < 0 {
		return nil, errors.New("max keys must be greater than zero")
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	shardLimit := uint64(cfg.ClusterSize)
	share := cfg.Limit / shardLimit
	if uint64(cfg.NodeIndex) < cfg.Limit%shardLimit {
		share++
	}

	l := &Limiter{
		share:    share,
		windowNS: int64(cfg.Window),
		maxKeys:  int64(cfg.MaxKeys),
		clock:    cfg.Clock,
		safe:     cfg.SafeStart,
		readyAt:  cfg.Clock().UnixNano()/int64(cfg.Window) + 1,
	}
	for i := range l.shards {
		l.shards[i].buckets = make(map[string]*keyBucket)
	}
	return l, nil
}

// Share returns the maximum number of admissions this node may make for one
// key in one window.
func (l *Limiter) Share() uint64 { return l.share }

// Allow records a request for key at the limiter's current time.
func (l *Limiter) Allow(key string) bool {
	return l.AllowAt(key, l.clock())
}

// AllowAt is Allow with an explicit time. It is useful for deterministic
// simulations and for integrating a shared clock.
func (l *Limiter) AllowAt(key string, now time.Time) bool {
	if l.share == 0 {
		return false
	}
	epoch := l.epoch(now)
	if l.safe && epoch < l.readyAt {
		return false
	}

	bucket, ok := l.bucket(key)
	if !ok {
		// The key table is full. Rejecting a new key is fail-closed: evicting
		// an existing bucket would reset its counter and could over-admit.
		return false
	}
	return bucket.take(epoch, l.share)
}

// epoch advances monotonically even if the wall clock moves backwards. A
// backwards jump must never reopen an old window and reset its counters.
func (l *Limiter) epoch(now time.Time) int64 {
	epoch := now.UnixNano() / l.windowNS
	for {
		last := l.lastEpoch.Load()
		if epoch <= last {
			return last
		}
		if l.lastEpoch.CompareAndSwap(last, epoch) {
			return epoch
		}
	}
}

func (l *Limiter) bucket(key string) (*keyBucket, bool) {
	shard := &l.shards[hashKey(key)&(shardCount-1)]

	shard.mu.RLock()
	bucket := shard.buckets[key]
	shard.mu.RUnlock()
	if bucket != nil {
		return bucket, true
	}

	shard.mu.Lock()
	defer shard.mu.Unlock()

	if bucket = shard.buckets[key]; bucket != nil {
		return bucket, true
	}
	if !l.reserveKey() {
		return nil, false
	}
	bucket = &keyBucket{}
	shard.buckets[key] = bucket
	return bucket, true
}

func (l *Limiter) reserveKey() bool {
	for {
		count := l.keyCount.Load()
		if count >= l.maxKeys {
			return false
		}
		if l.keyCount.CompareAndSwap(count, count+1) {
			return true
		}
	}
}

func (b *keyBucket) take(epoch int64, limit uint64) bool {
	for {
		window := b.current.Load()
		if window != nil && window.epoch > epoch {
			// The request began before a window boundary and lost the race
			// with a newer request. Its window is already closed; admitting
			// it here or replacing the newer state could reopen old quota.
			return false
		}
		if window == nil || window.epoch < epoch {
			next := &bucketWindow{epoch: epoch}
			if b.current.CompareAndSwap(window, next) {
				// Another goroutine may already have counted against the
				// newly published window. Retry instead of assuming zero.
				continue
			}
			continue
		}

		used := window.used.Load()
		if used >= limit {
			return false
		}
		if window.used.CompareAndSwap(used, used+1) {
			return true
		}
	}
}

// hashKey is an allocation-free FNV-1a hash. Shards only distribute lock
// contention; quota accounting remains per key.
func hashKey(key string) uint64 {
	const (
		offset = uint64(14695981039346656037)
		prime  = uint64(1099511628211)
	)
	hash := offset
	for i := 0; i < len(key); i++ {
		hash ^= uint64(key[i])
		hash *= prime
	}
	return hash
}
