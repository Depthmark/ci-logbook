package capture

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	sinkfs "github.com/depthmark/ci-logbook/internal/sink/fs"
	"github.com/depthmark/ci-logbook/internal/telemetry/telemetrytest"
	"github.com/depthmark/ci-logbook/internal/token"
)

const (
	apiToken  = "Bearer ghs_test"
	signature = "sig=do-not-log-me"
	rawText   = "\ufeff2026-12-25T16:40:50.5969936Z Current runner version\n2026-12-25T16:40:50.9945577Z done\n"
)

func job(id int64) queue.Job {
	return queue.Job{
		DeliveryID: fmt.Sprintf("delivery-%d", id), TraceID: fmt.Sprintf("trace-%d", id), ReceivedAt: time.Now(), InstallationID: 7,
		OwnerID: 11, RepoID: 22, Owner: "octo-org", Repo: "octo-repo",
		RunID: 33, RunAttempt: 2, JobID: id,
		Mode: "raw", Class: "ops",
	}
}

func keyFor(id int64) string {
	return fmt.Sprintf("ops/v1/github.com/11/22/2026/11/run-33.2/job-%d/log.raw.gz", id)
}

// tokens hands out transports that add the installation's token.
type tokens struct{ base http.RoundTripper }

func (s tokens) Transport(token.Target) (http.RoundTripper, error) {
	return roundTripper(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.Header.Set("Authorization", apiToken)
		return s.base.RoundTrip(r)
	}), nil
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// logBuffer collects the worker's JSON log lines.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// lines returns the log lines with message msg.
func (b *logBuffer) lines(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for line := range strings.Lines(b.String()) {
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// fakeGitHub is the API and the log host. Each hook replaces one answer; jobID is
// the job asked about, and n counts the calls about it, from 1.
type fakeGitHub struct {
	run     func(w http.ResponseWriter, n int)
	address func(w http.ResponseWriter, jobID string, n int)
	log     func(w http.ResponseWriter, r *http.Request, jobID string)

	mu    sync.Mutex
	calls map[string]int
	seen  []*http.Request
}

func (g *fakeGitHub) count(call string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.calls == nil {
		g.calls = map[string]int{}
	}
	g.calls[call]++
	return g.calls[call]
}

func (g *fakeGitHub) called(call string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls[call]
}

// handler serves both hosts. logHost is where the addresses it gives point.
func (g *fakeGitHub) handler(logHost func() string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /repos/octo-org/octo-repo/actions/runs/33", func(w http.ResponseWriter, r *http.Request) {
		n := g.count("run")
		if r.Header.Get("Authorization") != apiToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if g.run != nil {
			g.run(w, n)
			return
		}
		_, _ = io.WriteString(w, `{"id":33,"created_at":"2026-11-30T23:59:59Z"}`)
	})
	mux.HandleFunc("GET /repos/octo-org/octo-repo/actions/jobs/{id}/logs", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		n := g.count("address/" + id)
		if g.address != nil {
			g.address(w, id, n)
			return
		}
		w.Header().Set("Location", fmt.Sprintf("%s/logs/%s?%s&n=%d", logHost(), id, signature, n))
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("GET /logs/{id}", func(w http.ResponseWriter, r *http.Request) {
		g.count("log/" + r.PathValue("id"))
		g.mu.Lock()
		g.seen = append(g.seen, r)
		g.mu.Unlock()
		if g.log != nil {
			g.log(w, r, r.PathValue("id"))
			return
		}
		_, _ = io.WriteString(w, rawText)
	})
	return mux
}

// fakeScans answers for the scanners. A nil fake is no scanner.
type fakeScans func(wait, ctx context.Context, key string) (scan.Report, error)

func (f fakeScans) Scan(wait, ctx context.Context, key string) (scan.Report, error) {
	if f == nil {
		return scan.Report{Object: key, Results: []scan.Result{{Status: scan.StatusNone}}}, nil
	}
	return f(wait, ctx, key)
}

// noAlert is an alerter nobody listens to.
type noAlert struct{}

func (noAlert) Alert(context.Context, queue.Job, scan.Report) {}

type fixture struct {
	worker *Worker
	queue  *queue.Memory
	logs   *logBuffer
	spans  *tracetest.InMemoryExporter
	dir    string
}

// newFixture returns a worker that stores under a new folder. Both transports
// receive every request, whatever its host.
func newFixture(t *testing.T, api, logHost http.RoundTripper) *fixture {
	t.Helper()
	f := &fixture{logs: &logBuffer{}, dir: t.TempDir()}
	var err error
	if f.queue, err = queue.NewMemory(100); err != nil {
		t.Fatal(err)
	}
	store, err := sinkfs.New(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	tracer, spans := telemetrytest.NewTracer(t)
	f.spans = spans
	f.worker, err = New(Config{
		Queue: f.queue, Tokens: tokens{api}, Sink: store, Scans: fakeScans(nil), Alerts: noAlert{},
		APIURL: "https://api.github.com", StopTimeout: 10 * time.Second,
		Logger:       slog.New(slog.NewJSONHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Tracer:       tracer,
		LogTransport: logHost,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() {
		logs := f.logs.String()
		telemetrytest.CheckLines(t, logs)
		secrets := []string{"ghs_test", "do-not-log-me", "Current runner version"}
		telemetrytest.CheckSpans(t, f.spans.GetSpans(), secrets...)
		for _, secret := range secrets {
			if strings.Contains(logs, secret) {
				t.Errorf("the log lines hold %q", secret)
			}
		}
	})
	return f
}

// overHTTP is a fixture whose GitHub answers over real connections: the API,
// and the log host over TLS.
func overHTTP(t *testing.T, g *fakeGitHub) *fixture {
	t.Helper()
	var logHost *httptest.Server
	h := g.handler(func() string { return logHost.URL })
	api := httptest.NewServer(h)
	t.Cleanup(api.Close)
	logHost = httptest.NewTLSServer(h)
	t.Cleanup(logHost.Close)
	apiURL, err := url.Parse(api.URL)
	if err != nil {
		t.Fatal(err)
	}
	// The worker believes it talks to api.github.com.
	toAPI := roundTripper(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		r.URL.Scheme, r.URL.Host = apiURL.Scheme, apiURL.Host
		return http.DefaultTransport.RoundTrip(r)
	})
	return newFixture(t, toAPI, logHost.Client().Transport)
}

// inMemory is a fixture whose GitHub answers without a connection, for tests
// on a fake clock.
func inMemory(t *testing.T, g *fakeGitHub) *fixture {
	t.Helper()
	h := g.handler(func() string { return "https://logs.example.com" })
	rt := roundTripper(func(r *http.Request) (*http.Response, error) {
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if err := r.Context().Err(); err != nil {
			return nil, err
		}
		resp := rec.Result()
		resp.Request = r
		return resp, nil
	})
	return newFixture(t, rt, rt)
}

// objects lists the files in the storage folder, unfinished ones included.
func (f *fixture) objects(t *testing.T) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(f.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(f.dir, p)
		out = append(out, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func (f *fixture) enqueue(t *testing.T, jobs ...queue.Job) {
	t.Helper()
	for _, j := range jobs {
		if err := f.queue.Enqueue(t.Context(), j); err != nil {
			t.Fatal(err)
		}
	}
}
