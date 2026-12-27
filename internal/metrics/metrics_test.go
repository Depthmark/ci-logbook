package metrics

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/depthmark/ci-logbook/internal/scan"
)

func scrape(t *testing.T, m *Metrics) string {
	t.Helper()
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics: got %d: %s", rec.Code, rec.Body)
	}
	return rec.Body.String()
}

func requireLines(t *testing.T, m *Metrics, want ...string) {
	t.Helper()
	got := scrape(t, m)
	for _, w := range want {
		if !strings.Contains("\n"+got, "\n"+w+"\n") {
			t.Errorf("the metrics lack %q:\n%s", w, got)
		}
	}
}

func TestNew_EveryCounterStartsAtZero(t *testing.T) {
	m := New([]string{"a"}, func() (int, int) { return 0, 0 })
	want := []string{`logbook_scan_findings_total{scanner="a"} 0`, `logbook_scan_duration_seconds_count{scanner="a"} 0`, `logbook_scan_wait_seconds_count 0`}
	for _, reason := range scan.Reasons() {
		want = append(want, `logbook_scan_failures_total{reason="`+string(reason)+`",scanner="a"} 0`)
	}
	requireLines(t, m, want...)
}

func TestNew_BacklogIsReadAtEachScrape(t *testing.T) {
	waiting, scanning := 0, 0
	m := New(nil, func() (int, int) { return waiting, scanning })
	requireLines(t, m, `logbook_jobs{stage="scan_waiting"} 0`, `logbook_jobs{stage="scanning"} 0`)
	waiting, scanning = 7, 1
	requireLines(t, m, `logbook_jobs{stage="scan_waiting"} 7`, `logbook_jobs{stage="scanning"} 1`)
}

func TestScanned(t *testing.T) {
	m := New([]string{"a", "b"}, func() (int, int) { return 0, 0 })
	m.Scanned(scan.Report{Waited: 20 * time.Second, Took: 9 * time.Second, Bytes: 1 << 20, Results: []scan.Result{
		{Scanner: "a", Status: scan.StatusOK, Findings: make([]scan.Finding, 3), Took: 2 * time.Second},
		{Scanner: "b", Status: scan.StatusTimeout, Reason: scan.ReasonTimeout, Took: 9 * time.Second},
	}})
	// Dropped before its turn: a failure for each scanner, and no time or size.
	dropped := scan.Result{Status: scan.StatusFailed, Reason: scan.ReasonBacklog}
	a, b := dropped, dropped
	a.Scanner, b.Scanner = "a", "b"
	m.Scanned(scan.Report{Results: []scan.Result{a, b}})
	// No scanner is configured.
	m.Scanned(scan.Report{Results: []scan.Result{{Status: scan.StatusNone}}})

	requireLines(t, m,
		`logbook_scans_total{scanner="a",status="ok"} 1`,
		`logbook_scans_total{scanner="a",status="failed"} 1`,
		`logbook_scans_total{scanner="b",status="timeout"} 1`,
		`logbook_scan_findings_total{scanner="a"} 3`,
		`logbook_scan_failures_total{reason="backlog",scanner="a"} 1`,
		`logbook_scan_failures_total{reason="backlog",scanner="b"} 1`,
		`logbook_scan_failures_total{reason="timeout",scanner="a"} 0`,
		`logbook_scan_failures_total{reason="timeout",scanner="b"} 1`,
		`logbook_scan_duration_seconds_sum{scanner="a"} 2`,
		`logbook_scan_duration_seconds_count{scanner="a"} 1`,
		`logbook_scan_wait_seconds_sum 20`,
		`logbook_scan_wait_seconds_count 1`,
		`logbook_scan_log_bytes_sum 1.048576e+06`,
		`logbook_scan_log_bytes_count 1`,
	)
}

// A metric or a reason that gets another name would leave a panel of the
// chart's dashboards empty, and nobody would be told.
func TestDashboards_ReadMetricsLogbookHas(t *testing.T) {
	files, err := filepath.Glob("../../deploy/helm/ci-logbook/dashboards/*.json")
	if err != nil {
		t.Fatal(err)
	}
	has := scrape(t, New([]string{"a"}, func() (int, int) { return 0, 0 }))
	found := 0
	for _, file := range files {
		dashboard, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range regexp.MustCompile(`\blogbook_[a-z_]+`).FindAllString(string(dashboard), -1) {
			found++
			if !regexp.MustCompile(`(?m)^` + name + `[{ ]`).MatchString(has) {
				t.Errorf("%s reads %s, which logbook does not have", file, name)
			}
		}
		for _, m := range regexp.MustCompile(`\b(reason|stage)=~?\\"([a-z_|]+)\\"`).FindAllStringSubmatch(string(dashboard), -1) {
			for value := range strings.SplitSeq(m[2], "|") {
				if !strings.Contains(has, m[1]+`="`+value+`"`) {
					t.Errorf("%s asks for the %s %q, which no metric has", file, m[1], value)
				}
			}
		}
	}
	if found == 0 {
		t.Error("no dashboard reads a metric of logbook: this test reads the files wrongly")
	}
}
