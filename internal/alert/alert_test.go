package alert

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/depthmark/go-ghkit/checkrun"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/depthmark/ci-logbook/internal/metrics"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/telemetry/telemetrytest"
	"github.com/depthmark/ci-logbook/internal/token"
)

const sha = "3484a3fb816e0859fd6e1cea078d76385ff50625"

func job(id int64) queue.Job {
	return queue.Job{
		DeliveryID: "delivery-1", TraceID: "trace-1", InstallationID: 7, OwnerID: 11, RepoID: 22, Owner: "octo-org", Repo: "octo-repo",
		RunID: 33, RunAttempt: 2, JobID: id, HeadSHA: sha, JobName: "build",
		JobURL: "https://github.com/octo-org/octo-repo/actions/runs/33/job/44", Visibility: "private",
	}
}

func found(findings ...scan.Finding) scan.Report {
	return scan.Report{Object: "ops/v1/key", Results: []scan.Result{
		{Scanner: "gitleaks", Status: scan.StatusOK, Findings: findings},
		{Scanner: "slow", Status: scan.StatusTimeout, Err: errors.New("no answer")},
	}}
}

// checksAPI is GitHub's check runs, kept as they are created.
type checksAPI struct {
	mu     sync.Mutex
	runs   []map[string]any
	status int // the answer to a creation, when it is not 0
	calls  int
}

func (g *checksAPI) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/octo-org/octo-repo/commits/{ref}/check-runs", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.calls++
		var match []map[string]any
		for _, run := range g.runs {
			if run["head_sha"] == r.PathValue("ref") && run["name"] == r.URL.Query().Get("check_name") {
				match = append(match, run)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(match), "check_runs": match})
	})
	mux.HandleFunc("POST /repos/octo-org/octo-repo/check-runs", func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.calls++
		if g.status != 0 {
			w.WriteHeader(g.status)
			_, _ = io.WriteString(w, `{"message":"Resource not accessible by integration"}`)
			return
		}
		var run map[string]any
		_ = json.NewDecoder(r.Body).Decode(&run)
		g.runs = append(g.runs, run)
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(run)
	})
	return mux
}

// transports records the targets it is asked for.
type transports struct {
	mu      sync.Mutex
	targets []token.Target
	err     error
}

func (s *transports) Transport(t token.Target) (http.RoundTripper, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.targets = append(s.targets, t)
	return http.DefaultTransport, s.err
}

type fixture struct {
	alerter *Alerter
	metrics *metrics.Metrics
	github  *checksAPI
	tokens  *transports
	logs    *bytes.Buffer
	spans   *tracetest.InMemoryExporter
}

// idle is a scanner pool with nothing to do.
func idle() (waiting, scanning int) { return 0, 0 }

func newFixture(t *testing.T, checkRuns bool) *fixture {
	t.Helper()
	f := &fixture{metrics: metrics.New([]string{"gitleaks", "slow"}, idle), github: &checksAPI{}, tokens: &transports{}, logs: &bytes.Buffer{}}
	srv := httptest.NewServer(f.github.handler())
	t.Cleanup(srv.Close)
	tracer, spans := telemetrytest.NewTracer(t)
	f.spans = spans
	cfg := Config{Tracer: tracer, Metrics: f.metrics, Logger: slog.New(slog.NewJSONHandler(f.logs, nil)), APIURL: srv.URL}
	if checkRuns {
		cfg.CheckRuns = f.tokens
	}
	var err error
	if f.alerter, err = New(cfg); err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		telemetrytest.CheckLines(t, f.logs.String())
		telemetrytest.CheckSpans(t, f.spans.GetSpans())
	})
	return f
}

// scrape returns the metrics as Prometheus reads them.
func (f *fixture) scrape(t *testing.T) string {
	t.Helper()
	rec := httptest.NewRecorder()
	f.metrics.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	return rec.Body.String()
}

func (f *fixture) requireMetrics(t *testing.T, want ...string) {
	t.Helper()
	got := f.scrape(t)
	for _, w := range want {
		if !strings.Contains(got, w+"\n") {
			t.Errorf("the metrics lack %q:\n%s", w, got)
		}
	}
}

// events returns the security events logged.
func (f *fixture) events(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(f.logs.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m["msg"] == "secret found in a job log" {
			out = append(out, m)
		}
	}
	return out
}

func TestAlert_CheckRunOnThePrivateRepository(t *testing.T) {
	f := newFixture(t, true)
	report := found(scan.Finding{Rule: "github-pat", Line: 12}, scan.Finding{Rule: "github-pat", Line: 12}, scan.Finding{Rule: "aws-key"})
	f.alerter.Alert(t.Context(), job(44), report)

	if len(f.github.runs) != 1 {
		t.Fatalf("got %d check runs, want 1; logs:\n%s", len(f.github.runs), f.logs)
	}
	run := f.github.runs[0]
	for field, want := range map[string]any{
		"name": "logbook / secrets in logs (build)", "head_sha": sha, "status": "completed", "conclusion": "neutral",
		"external_id": "job-44", "details_url": job(44).JobURL,
	} {
		if run[field] != want {
			t.Errorf("%s: got %v, want %v", field, run[field], want)
		}
	}
	output := run["output"].(map[string]any)
	if output["title"] != "3 possible secrets in this job's log" {
		t.Errorf("got title %v", output["title"])
	}
	summary := output["summary"].(string)
	for _, want := range []string{"revoke it", "(" + job(44).JobURL + ")", "| `gitleaks` | `github-pat` | 12 |\n", "| `gitleaks` | `aws-key` | not given |\n"} {
		if strings.Count(summary, want) != 1 {
			t.Errorf("the summary must say %q once:\n%s", want, summary)
		}
	}
	if want := (token.Target{InstallationID: 7, Owner: "octo-org", Repo: "octo-repo"}); len(f.tokens.targets) != 1 || f.tokens.targets[0] != want {
		t.Errorf("got tokens for %v, want one for %v", f.tokens.targets, want)
	}
	f.requireMetrics(t, `logbook_scan_findings_total{scanner="gitleaks"} 3`, `logbook_scans_total{scanner="gitleaks",status="ok"} 1`, `logbook_scans_total{scanner="slow",status="timeout"} 1`, `logbook_check_runs_total{result="written"} 1`)

	// The same delivery again adds none; another job of the commit, with the
	// same name, gets its own.
	f.alerter.Alert(t.Context(), job(44), report)
	f.alerter.Alert(t.Context(), job(45), report)
	if len(f.github.runs) != 2 || f.github.runs[1]["external_id"] != "job-45" {
		t.Errorf("got check runs %v, want one more, for job 45", f.github.runs)
	}
	f.requireMetrics(t, `logbook_check_runs_total{result="written"} 2`, `logbook_check_runs_total{result="failed"} 0`)
}

func TestAlert_EventNamesTheJobAndTheFindings(t *testing.T) {
	f := newFixture(t, false)
	f.alerter.Alert(t.Context(), job(44), found(scan.Finding{Rule: "github-pat", Line: 12}, scan.Finding{Rule: "aws-key"}))
	events := f.events(t)
	if len(events) != 1 {
		t.Fatalf("got %d events, want 1", len(events))
	}
	for field, want := range map[string]any{
		"event": "depthmark.logbook.security", "level": "WARN", "trace_id": "trace-1", "delivery_id": "delivery-1", "owner": "octo-org", "repo": "octo-repo", "repo_id": 22.0,
		"run_id": 33.0, "run_attempt": 2.0, "job_id": 44.0, "job_name": "build", "visibility": "private", "key": "ops/v1/key", "count": 2.0,
	} {
		if events[0][field] != want {
			t.Errorf("%s: got %v, want %v", field, events[0][field], want)
		}
	}
	got, _ := json.Marshal(events[0]["findings"])
	if want := `[{"line":12,"rule":"github-pat","scanner":"gitleaks"},{"rule":"aws-key","scanner":"gitleaks"}]`; string(got) != want {
		t.Errorf("got findings %s, want %s", got, want)
	}
	if len(f.tokens.targets) != 0 || f.github.calls != 0 {
		t.Errorf("with the user side off, got tokens for %v and %d calls to GitHub", f.tokens.targets, f.github.calls)
	}
}

func TestAlert_NoCheckRun(t *testing.T) {
	secret := scan.Finding{Rule: "github-pat", Line: 1}
	tests := []struct {
		name   string
		change func(*queue.Job)
		report scan.Report
		events int
	}{
		{name: "a public repository", change: func(j *queue.Job) { j.Visibility = "public" }, report: found(secret), events: 1},
		{name: "a missing visibility", change: func(j *queue.Job) { j.Visibility = "" }, report: found(secret), events: 1},
		{name: "no finding", report: found()},
		{name: "no scanner", report: scan.Report{Results: []scan.Result{{Status: scan.StatusNone}}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, true)
			j := job(44)
			if tt.change != nil {
				tt.change(&j)
			}
			f.alerter.Alert(t.Context(), j, tt.report)
			if len(f.tokens.targets) != 0 || f.github.calls != 0 {
				t.Errorf("got tokens for %v and %d calls to GitHub, want none", f.tokens.targets, f.github.calls)
			}
			if got := len(f.events(t)); got != tt.events {
				t.Errorf("got %d events, want %d", got, tt.events)
			}
		})
	}
}

func TestAlert_AFailedCheckRunIsLoggedAndCounted(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*fixture, *queue.Job)
		want  string
	}{
		{name: "GitHub refuses", setup: func(f *fixture, _ *queue.Job) { f.github.status = http.StatusForbidden }, want: "403"},
		{name: "no token", setup: func(f *fixture, _ *queue.Job) { f.tokens.err = errors.New("policy_denied") }, want: "policy_denied"},
		{name: "no commit", setup: func(_ *fixture, j *queue.Job) { j.HeadSHA = "" }, want: "no commit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f, j := newFixture(t, true), job(44)
			tt.setup(f, &j)
			f.alerter.Alert(t.Context(), j, found(scan.Finding{Rule: "github-pat", Line: 1}))
			if !strings.Contains(f.logs.String(), `"msg":"check run not written"`) || !strings.Contains(f.logs.String(), tt.want) {
				t.Errorf("got logs %s, want the refusal with %q", f.logs, tt.want)
			}
			if len(f.events(t)) != 1 {
				t.Error("the event is missing")
			}
			if spans := f.spans.GetSpans(); len(spans) != 1 || spans[0].Name != "check run" || spans[0].Status.Code != codes.Error {
				t.Errorf("got spans %v, want one failed check run", spans)
			}
			f.requireMetrics(t, `logbook_scan_findings_total{scanner="gitleaks"} 1`, `logbook_check_runs_total{result="failed"} 1`, `logbook_check_runs_total{result="written"} 0`)
		})
	}
}

func TestAlert_AJobNameHidesNothing(t *testing.T) {
	f, j := newFixture(t, true), job(44)
	j.JobName = "a\nb\u202ec\x00"
	f.alerter.Alert(t.Context(), j, found(scan.Finding{Rule: "r"}))
	if got := f.github.runs[0]["name"]; got != "logbook / secrets in logs (a b c )" {
		t.Errorf("got name %q", got)
	}
	if got := f.events(t)[0]["job_name"]; got != "a b c " {
		t.Errorf("got job_name %q", got)
	}

	j = job(45)
	j.JobName, j.JobURL = "", ""
	f.alerter.Alert(t.Context(), j, found(scan.Finding{Rule: "r"}))
	run := f.github.runs[1]
	if _, linked := run["details_url"]; run["name"] != "logbook / secrets in logs (45)" || linked {
		t.Errorf("got %v, want the job's ID for its name, and no link", run)
	}
}

func TestAlert_ManyFindingsFit(t *testing.T) {
	f := newFixture(t, true)
	var many []scan.Finding
	for i := range int64(20_000) {
		many = append(many, scan.Finding{Rule: "rule", Line: i + 1})
	}
	f.alerter.Alert(t.Context(), job(44), found(many...))
	event := f.events(t)[0]
	if n := len(event["findings"].([]any)); n != maxEventFindings || event["count"] != 20_000.0 {
		t.Errorf("the event lists %d findings of %v, want %d of 20000", n, event["count"], maxEventFindings)
	}
	summary := f.github.runs[0]["output"].(map[string]any)["summary"].(string)
	if len(summary) > checkrun.MaxSummaryBytes || !strings.HasSuffix(summary, "longer than GitHub allows here.") {
		t.Errorf("got a summary of %d bytes that ends %q", len(summary), summary[len(summary)-60:])
	}
}

func TestMetrics_StartAtZero(t *testing.T) {
	f := newFixture(t, false)
	want := []string{`logbook_check_runs_total{result="failed"} 0`, `logbook_check_runs_total{result="written"} 0`}
	for _, s := range []string{"gitleaks", "slow"} {
		want = append(want, fmt.Sprintf(`logbook_scan_findings_total{scanner=%q} 0`, s))
		for _, status := range []string{"ok", "failed", "timeout"} {
			want = append(want, fmt.Sprintf(`logbook_scans_total{scanner=%q,status=%q} 0`, s, status))
		}
	}
	f.requireMetrics(t, want...)
}

func TestNew_Rejected(t *testing.T) {
	good := Config{Tracer: telemetry.NoTracer(), Metrics: metrics.New(nil, idle), Logger: slog.New(slog.DiscardHandler), CheckRuns: &transports{}, APIURL: "https://api.github.com"}
	if _, err := New(good); err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"metrics": func(c *Config) { c.Metrics = nil },
		"logger":  func(c *Config) { c.Logger = nil },
		"tracer":  func(c *Config) { c.Tracer = nil },
		"API URL": func(c *Config) { c.APIURL = "" },
	} {
		cfg := good
		change(&cfg)
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("without %s: got %v, want ErrInvalidConfig", name, err)
		}
	}
}
