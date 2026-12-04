package minimize

import (
	"github.com/coredns/coredns/plugin"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// requestsTotal counts DNS responses processed by the minimize plugin.
	requestsTotal = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "requests_total",
		Help:      "Counter of DNS responses processed by the minimize plugin.",
	})

	// trimmedRecordsTotal counts RRs removed by minimization, labeled by the
	// section they were removed from.
	trimmedRecordsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "trimmed_records_total",
		Help:      "Counter of resource records trimmed from responses by the minimize plugin.",
	}, []string{"section"})

	// leaksDetectedTotal counts internal-domain names detected in responses,
	// labeled by whether the carrying record was trimmed or retained.
	leaksDetectedTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "leaks_detected_total",
		Help:      "Counter of internal-domain names detected by the minimize plugin.",
	}, []string{"action"})
)
