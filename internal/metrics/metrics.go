// Package metrics defines every metric logbook exposes (observability/3). No
// label names a repository or a job: the security event does.
package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/depthmark/ci-logbook/internal/scan"
)

// The results of a check run logbook meant to write.
const (
	CheckRunWritten = "written"
	CheckRunFailed  = "failed"
)

// Metrics is logbook's metrics, in a registry of their own.
type Metrics struct {
	registry *prometheus.Registry
	// Scans counts scans by scanner and scan.Status.
	Scans *prometheus.CounterVec
	// Findings counts the secrets found, by scanner.
	Findings *prometheus.CounterVec
	// CheckRuns counts check runs by result.
	CheckRuns *prometheus.CounterVec
}

// New returns the metrics of a logbook with these scanners. Every counter
// starts at 0, so that the first finding after a start is an increase.
func New(scanners []string) *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		Scans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_scans_total",
			Help: "Scans of a job log, by scanner and status: ok, failed or timeout.",
		}, []string{"scanner", "status"}),
		Findings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_scan_findings_total",
			Help: "Possible secrets found in job logs, by scanner.",
		}, []string{"scanner"}),
		CheckRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_check_runs_total",
			Help: "Check runs about a secret found in a job log, by result: written or failed.",
		}, []string{"result"}),
	}
	m.registry.MustRegister(m.Scans, m.Findings, m.CheckRuns)
	for _, s := range scanners {
		m.Findings.WithLabelValues(s)
		for _, status := range []scan.Status{scan.StatusOK, scan.StatusFailed, scan.StatusTimeout} {
			m.Scans.WithLabelValues(s, string(status))
		}
	}
	for _, result := range []string{CheckRunWritten, CheckRunFailed} {
		m.CheckRuns.WithLabelValues(result)
	}
	return m
}

// Handler serves the metrics in the Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
