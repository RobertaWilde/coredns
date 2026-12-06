package caaauth

import (
	"github.com/coredns/coredns/plugin"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	// checksTotal counts authorization checks evaluated by the engine,
	// labeled by the verdict ("allow" or "deny").
	checksTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "checks_total",
		Help:      "Counter of CAA authorization checks evaluated by the caaauth plugin.",
	}, []string{"result"})

	// violationsTotal counts denied (violating) issuance paths, labeled by
	// the machine-readable denial reason.
	violationsTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "violations_total",
		Help:      "Counter of unauthorized certificate issuance requests blocked by the caaauth plugin.",
	}, []string{"reason"})

	// tableDomains is the number of domain rows currently held in the
	// authorization table after configuration load.
	tableDomains = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: plugin.Namespace,
		Subsystem: pluginName,
		Name:      "table_domains",
		Help:      "Number of domain rows in the caaauth domain-to-allowed-CA table.",
	})
)

func resultLabel(allowed bool) string {
	if allowed {
		return "allow"
	}
	return "deny"
}
