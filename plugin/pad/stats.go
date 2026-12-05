package pad

import (
	"strconv"
	"sync/atomic"

	"github.com/coredns/coredns/plugin"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	padRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "pad",
		Name:      "requests_total",
		Help:      "The number of responses processed by the pad plugin.",
	}, []string{"server"})

	padPaddingBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "pad",
		Name:      "padding_bytes_total",
		Help:      "The total number of EDNS(0) padding bytes added to responses.",
	}, []string{"server"})

	padBuckets = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "pad",
		Name:      "bucket_total",
		Help:      "The number of responses padded into each fixed length bucket.",
	}, []string{"server", "bucket"})

	padSkipped = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: "pad",
		Name:      "skipped_total",
		Help:      "The number of responses sent without padding, partitioned by reason (no_bucket, empty, verify_failed).",
	}, []string{"server", "reason"})
)

// Stats keeps plain, test-friendly counters in addition to the Prometheus
// metrics. The counters record the padding volume and the outcomes required to
// observe the padding strategy without scraping the metrics endpoint.
type Stats struct {
	// Requests counts every response handed to the plugin.
	Requests uint64
	// Padded counts responses that received at least one padding byte.
	Padded uint64
	// OnBoundary counts responses already exactly on a bucket boundary, so no
	// PADDING option was needed.
	OnBoundary uint64
	// PaddingBytes is the cumulative number of PADDING option payload bytes.
	PaddingBytes uint64
	// NoBucket counts responses longer than the largest usable bucket.
	NoBucket uint64
	// Empty counts empty responses that were passed through unchanged.
	Empty uint64
	// VerifyFailed counts responses whose post-padding length did not match
	// the target bucket.
	VerifyFailed uint64
}

// recordOnBoundary accounts for a response already exactly on a bucket.
func (st *Stats) recordOnBoundary(server string, decision Decision) {
	atomic.AddUint64(&st.Requests, 1)
	atomic.AddUint64(&st.OnBoundary, 1)

	padRequests.WithLabelValues(server).Inc()
	padBuckets.WithLabelValues(server, strconv.Itoa(decision.Bucket)).Inc()
}

// recordPadded accounts for one successfully padded response.
func (st *Stats) recordPadded(server string, decision Decision) {
	atomic.AddUint64(&st.Requests, 1)
	atomic.AddUint64(&st.Padded, 1)
	atomic.AddUint64(&st.PaddingBytes, uint64(decision.Padding)) // #nosec G115 -- padding is non-negative

	padRequests.WithLabelValues(server).Inc()
	padPaddingBytes.WithLabelValues(server).Add(float64(decision.Padding))
	padBuckets.WithLabelValues(server, strconv.Itoa(decision.Bucket)).Inc()
}

// recordUnpadded accounts for one response left unpadded, classified by reason.
func (st *Stats) recordUnpadded(server, reason string, counter *uint64) {
	atomic.AddUint64(&st.Requests, 1)
	atomic.AddUint64(counter, 1)

	padRequests.WithLabelValues(server).Inc()
	padSkipped.WithLabelValues(server, reason).Inc()
}

// Snapshot returns the current counter values without exposing atomics to
// callers.
func (st *Stats) Snapshot() Stats {
	return Stats{
		Requests:     atomic.LoadUint64(&st.Requests),
		Padded:       atomic.LoadUint64(&st.Padded),
		OnBoundary:   atomic.LoadUint64(&st.OnBoundary),
		PaddingBytes: atomic.LoadUint64(&st.PaddingBytes),
		NoBucket:     atomic.LoadUint64(&st.NoBucket),
		Empty:        atomic.LoadUint64(&st.Empty),
		VerifyFailed: atomic.LoadUint64(&st.VerifyFailed),
	}
}
