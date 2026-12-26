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
	// CheckRuns counts check runs by result.
	CheckRuns *prometheus.CounterVec

	scans, findings, failures *prometheus.CounterVec
	scanTook                  *prometheus.HistogramVec
	scanWait, scanBytes       prometheus.Histogram
}

// seconds are the buckets of a wait or a scan, up to the longest scan.timeout.
var seconds = []float64{0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300, 600, 1800, 3600}

// New returns the metrics of a logbook with these scanners, whose backlog says
// how many logs wait for a scan and how many are being scanned. Every counter
// starts at 0, so that the first finding after a start is an increase.
func New(scanners []string, backlog func() (waiting, scanning int)) *Metrics {
	m := &Metrics{
		registry: prometheus.NewRegistry(),
		CheckRuns: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_check_runs_total",
			Help: "Check runs about a secret found in a job log, by result: written or failed.",
		}, []string{"result"}),
		scans: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_scans_total",
			Help: "Scans of a job log, by scanner and status: ok, failed or timeout.",
		}, []string{"scanner", "status"}),
		findings: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_scan_findings_total",
			Help: "Possible secrets found in job logs, by scanner.",
		}, []string{"scanner"}),
		failures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "logbook_scan_failures_total",
			Help: "Job logs a scanner did not scan, by reason. No scanner got the log for backlog, stopped and copy_failed.",
		}, []string{"scanner", "reason"}),
		scanTook: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "logbook_scan_duration_seconds",
			Help:    "Time a scanner took to answer about a job log, or was given before it was cut short.",
			Buckets: seconds,
		}, []string{"scanner"}),
		scanWait: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "logbook_scan_wait_seconds",
			Help:    "Time a stored job log waited for its scan to start.",
			Buckets: seconds,
		}),
		scanBytes: prometheus.NewHistogram(prometheus.HistogramOpts{
			Name:    "logbook_scan_log_bytes",
			Help:    "Size of the job logs given to the scanners.",
			Buckets: prometheus.ExponentialBuckets(16<<10, 4, 10), // 16 KiB to 4 GiB
		}),
	}
	m.registry.MustRegister(m.CheckRuns, m.scans, m.findings, m.failures, m.scanTook, m.scanWait, m.scanBytes)
	for stage, count := range map[string]func() int{
		"scan_waiting": func() int { waiting, _ := backlog(); return waiting },
		"scanning":     func() int { _, scanning := backlog(); return scanning },
	} {
		m.registry.MustRegister(prometheus.NewGaugeFunc(prometheus.GaugeOpts{
			Name:        "logbook_jobs",
			Help:        "Jobs in each stage now: scan_waiting or scanning.",
			ConstLabels: prometheus.Labels{"stage": stage},
		}, func() float64 { return float64(count()) }))
	}
	for _, s := range scanners {
		m.findings.WithLabelValues(s)
		m.scanTook.WithLabelValues(s)
		for _, status := range []scan.Status{scan.StatusOK, scan.StatusFailed, scan.StatusTimeout} {
			m.scans.WithLabelValues(s, string(status))
		}
		for _, reason := range scan.Reasons() {
			m.failures.WithLabelValues(s, string(reason))
		}
	}
	for _, result := range []string{CheckRunWritten, CheckRunFailed} {
		m.CheckRuns.WithLabelValues(result)
	}
	return m
}

// Scanned records what every scanner said of one log.
func (m *Metrics) Scanned(report scan.Report) {
	for _, r := range report.Results {
		if r.Status == scan.StatusNone {
			return
		}
		m.scans.WithLabelValues(r.Scanner, string(r.Status)).Inc()
		m.findings.WithLabelValues(r.Scanner).Add(float64(len(r.Findings)))
		if r.Reason != "" {
			m.failures.WithLabelValues(r.Scanner, string(r.Reason)).Inc()
		}
		if r.Took > 0 {
			m.scanTook.WithLabelValues(r.Scanner).Observe(r.Took.Seconds())
		}
	}
	// A log dropped before its turn has no wait to report: a 0 would make the
	// waits look shorter just when they are too long.
	if report.Took > 0 {
		m.scanWait.Observe(report.Waited.Seconds())
	}
	if report.Bytes > 0 {
		m.scanBytes.Observe(float64(report.Bytes))
	}
}

// Handler serves the metrics in the Prometheus text format.
func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}
