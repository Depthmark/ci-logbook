package capture

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"go.opentelemetry.io/otel/trace"

	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/sink"
)

func TestAttempt_StoresTheLogOnce(t *testing.T) {
	g := &fakeGitHub{}
	f := overHTTP(t, g)
	attempt := func() {
		t.Helper()
		if err := f.worker.attempt(t.Context(), &task{Job: job(44), log: f.worker.logger}); err != nil {
			t.Fatalf("attempt: %v", err)
		}
	}
	attempt()

	stored, err := os.Open(filepath.Join(f.dir, filepath.FromSlash(keyFor(44))))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = stored.Close() }()
	unzipped, err := gzip.NewReader(stored)
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(unzipped)
	if err != nil || string(content) != rawText {
		t.Fatalf("got %q, %v, want GitHub's bytes", content, err)
	}
	digest := sha256.Sum256(content)
	lines := f.logs.lines(t, "log stored")
	if len(lines) != 1 || lines[0]["key"] != keyFor(44) || lines[0]["content_sha256"] != hex.EncodeToString(digest[:]) || lines[0]["content_bytes"] != float64(len(rawText)) {
		t.Fatalf("got log lines %v", lines)
	}
	if got := g.seen[0].Header.Get("Authorization"); got != "" {
		t.Errorf("the log host received Authorization %q", got)
	}

	// The same delivery again, or another pod's.
	attempt()
	if got := len(f.logs.lines(t, "log already stored")); got != 1 {
		t.Errorf("got %d lines that the log was already stored, want 1", got)
	}
	if got := g.called("log/44"); got != 1 {
		t.Errorf("the log was downloaded %d times, want 1", got)
	}
	if got := f.objects(t); !slices.Equal(got, []string{keyFor(44)}) {
		t.Errorf("got files %v", got)
	}
}

func TestAttempt_LosingToAnotherPodIsStored(t *testing.T) {
	g := &fakeGitHub{}
	f := overHTTP(t, g)
	// The other pod stores the log while this one downloads it.
	g.log = func(w http.ResponseWriter, r *http.Request, _ string) {
		if _, err := f.worker.sink.Create(r.Context(), keyFor(44), strings.NewReader("theirs")); err != nil {
			t.Errorf("the other pod: %v", err)
		}
		_, _ = io.WriteString(w, rawText)
	}
	if err := f.worker.attempt(t.Context(), &task{Job: job(44), log: f.worker.logger}); err != nil {
		t.Fatalf("got %v, want no error", err)
	}
	if got := f.objects(t); !slices.Equal(got, []string{keyFor(44)}) {
		t.Errorf("got files %v", got)
	}
}

// fullSink is a sink whose disk is full halfway through a log.
type fullSink struct{ sink.Sink }

func (fullSink) Create(_ context.Context, _ string, body io.Reader) (sink.Receipt, error) {
	_, _ = io.CopyN(io.Discard, body, 1)
	return sink.Receipt{}, syscall.ENOSPC
}

func TestAttempt_FailureStoresNothing(t *testing.T) {
	status := func(code int) func(http.ResponseWriter, string, int) {
		return func(w http.ResponseWriter, _ string, _ int) { w.WriteHeader(code) }
	}
	location := func(to string) func(http.ResponseWriter, string, int) {
		return func(w http.ResponseWriter, _ string, _ int) {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
	}
	tests := []struct {
		name   string
		github *fakeGitHub
		setup  func(*Worker)
		is     error
		want   string
	}{
		{name: "no such run", github: &fakeGitHub{run: func(w http.ResponseWriter, _ int) { w.WriteHeader(http.StatusNotFound) }}, is: errNotFound},
		{name: "another run", github: &fakeGitHub{run: func(w http.ResponseWriter, _ int) {
			_, _ = io.WriteString(w, `{"id":34,"created_at":"2026-11-30T23:59:59Z"}`)
		}}, want: "not this run"},
		{name: "a run without a date", github: &fakeGitHub{run: func(w http.ResponseWriter, _ int) { _, _ = io.WriteString(w, `{"id":33}`) }}, want: "not this run"},
		{name: "no log yet", github: &fakeGitHub{address: status(http.StatusNotFound)}, is: errNotFound},
		{name: "an expired log", github: &fakeGitHub{address: status(http.StatusGone)}, is: errNotFound},
		{name: "GitHub is down", github: &fakeGitHub{address: status(http.StatusBadGateway)}, want: "502"},
		{name: "an address that is not https", github: &fakeGitHub{address: location("http://logs.example.com/1?" + signature)}, want: "not https"},
		{name: "an address that is not a URL", github: &fakeGitHub{address: location("https://logs.example.com:port/1?" + signature)}, want: "not a URL"},
		{name: "a log host nobody answers at", github: &fakeGitHub{address: location("https://127.0.0.1:1/1?" + signature)}, want: "downloading the log"},
		{name: "a log host that refuses", github: &fakeGitHub{log: func(w http.ResponseWriter, _ *http.Request, _ string) { w.WriteHeader(http.StatusForbidden) }}, want: "answered 403"},
		{name: "a log host that redirects", github: &fakeGitHub{log: func(w http.ResponseWriter, r *http.Request, _ string) {
			http.Redirect(w, r, "https://elsewhere.example.com/", http.StatusFound)
		}}, want: "answered 302"},
		{name: "a cut stream", github: &fakeGitHub{log: func(w http.ResponseWriter, _ *http.Request, _ string) {
			w.Header().Set("Content-Length", "1000000")
			_, _ = io.WriteString(w, rawText)
		}}, is: io.ErrUnexpectedEOF},
		{name: "a log over the limit", github: &fakeGitHub{}, setup: func(w *Worker) { w.maxLogBytes = int64(len(rawText)) - 1 }, is: errTooLarge},
		{name: "a full disk", setup: func(w *Worker) { w.sink = fullSink{w.sink} }, github: &fakeGitHub{log: func(w http.ResponseWriter, _ *http.Request, _ string) {
			_, _ = io.WriteString(w, strings.Repeat(rawText, 10_000))
		}}, is: syscall.ENOSPC},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := overHTTP(t, tt.github)
			if tt.setup != nil {
				tt.setup(f.worker)
			}
			err := f.worker.attempt(t.Context(), &task{Job: job(44), log: f.worker.logger})
			if err == nil {
				t.Fatal("got no error")
			}
			if tt.is != nil && !errors.Is(err, tt.is) {
				t.Errorf("got %v, want %v", err, tt.is)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want it to say %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "sig=") {
				t.Errorf("the error holds the signed address: %v", err)
			}
			if got := f.objects(t); len(got) != 0 {
				t.Errorf("got files %v, want none", got)
			}
		})
	}
}

func TestAttempt_ALogAtTheLimitIsStored(t *testing.T) {
	f := overHTTP(t, &fakeGitHub{})
	f.worker.maxLogBytes = int64(len(rawText))
	if err := f.worker.attempt(t.Context(), &task{Job: job(44), log: f.worker.logger}); err != nil {
		t.Fatalf("got %v, want no error", err)
	}
}

// start runs f's worker and returns what stops it and waits for it.
func (f *fixture) start(t *testing.T) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); f.worker.Run(ctx) }()
	return func() { cancel(); <-done }
}

func TestRun_RetriesUntilGitHubHasTheLog(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		g.address = func(w http.ResponseWriter, _ string, n int) {
			if n <= 3 {
				w.WriteHeader([]int{http.StatusNotFound, http.StatusBadGateway, http.StatusNotFound}[n-1])
				return
			}
			w.Header().Set("Location", "https://logs.example.com/logs/44?"+signature)
			w.WriteHeader(http.StatusFound)
		}
		f := inMemory(t, g)
		f.enqueue(t, job(44))
		defer f.start(t)()

		time.Sleep(69 * time.Second) // attempts at 0, 10 and 30 seconds
		synctest.Wait()
		if got := g.called("address/44"); got != 3 {
			t.Fatalf("got %d attempts in 69 seconds, want 3", got)
		}
		time.Sleep(2 * time.Second) // and at 70
		synctest.Wait()
		if got := f.logs.lines(t, "log stored"); len(got) != 1 {
			t.Fatalf("got %v, want the log stored on the fourth attempt", got)
		}
		if got := g.called("run"); got != 1 {
			t.Errorf("the run was read %d times, want 1", got)
		}
	})
}

func TestRun_GivesUpAfterThirtyMinutes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		level  string // of each failed attempt before the last
		code   string
	}{
		{name: "a log that never comes", status: http.StatusNotFound, level: "DEBUG", code: CodeMissing},
		{name: "a GitHub that stays down", status: http.StatusBadGateway, level: "WARN", code: CodeFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeGitHub{address: func(w http.ResponseWriter, _ string, _ int) { w.WriteHeader(tt.status) }}
				f := inMemory(t, g)
				f.enqueue(t, job(44))
				defer f.start(t)()

				synctest.Wait() // no time passes
				if got := f.logs.lines(t, "log not stored yet"); len(got) != 1 || got[0]["level"] != tt.level || got[0]["error"] == nil {
					t.Fatalf("got %v, want the first failure said at once as %s, with its error", got, tt.level)
				}
				time.Sleep(retryFor - time.Second)
				synctest.Wait()
				if got := f.logs.lines(t, "log not stored"); len(got) != 0 {
					t.Fatalf("gave up before 30 minutes: %v", got)
				}
				time.Sleep(2 * time.Second)
				synctest.Wait()
				got := f.logs.lines(t, "log not stored")
				if len(got) != 1 || got[0]["code"] != tt.code || got[0]["job_id"] != float64(44) || got[0]["delivery_id"] != "delivery-44" {
					t.Fatalf("got %v, want one line with code %s", got, tt.code)
				}
			})
		})
	}
}

func TestRun_AWaitingJobHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		g.address = func(w http.ResponseWriter, id string, _ int) {
			if id != "99" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Location", "https://logs.example.com/logs/99?"+signature)
			w.WriteHeader(http.StatusFound)
		}
		f := inMemory(t, g)
		for id := range int64(3 * maxDownloads) {
			f.enqueue(t, job(id+1))
		}
		excluded := job(98)
		excluded.Mode, excluded.Class = "metadata", ""
		f.enqueue(t, excluded, job(99))
		defer f.start(t)()

		synctest.Wait() // no time passes
		if got := f.logs.lines(t, "log stored"); len(got) != 1 || got[0]["job_id"] != float64(99) {
			t.Fatalf("got %v, want job 99 stored at once", got)
		}
		if strings.Contains(f.logs.String(), `"job_id":98`) {
			t.Errorf("a metadata-only job was worked on:\n%s", f.logs)
		}
	})
}

func TestRun_WaitsAsLongAsGitHubSays(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		g.run = func(w http.ResponseWriter, n int) {
			if n == 1 {
				w.Header().Set("Retry-After", "3000")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = io.WriteString(w, `{"id":33,"created_at":"2026-11-30T23:59:59Z"}`)
		}
		f := inMemory(t, g)
		f.enqueue(t, job(44))
		defer f.start(t)()

		time.Sleep(49 * time.Minute) // longer than a job is retried for
		synctest.Wait()
		if got := g.called("run"); got != 1 {
			t.Fatalf("GitHub was called %d times during the pause it asked for, want 1", got)
		}
		time.Sleep(2 * time.Minute)
		synctest.Wait()
		if got := f.logs.lines(t, "log stored"); len(got) != 1 {
			t.Fatalf("got %v, want the log stored after the pause; logs:\n%s", got, f.logs)
		}
		if got := f.logs.lines(t, "GitHub paused the installation"); len(got) != 1 {
			t.Errorf("got %v, want the pause logged once", got)
		}
	})
}

func TestRun_TooLargeIsNotRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		f := inMemory(t, g)
		f.worker.maxLogBytes = 1
		f.enqueue(t, job(44))
		defer f.start(t)()

		time.Sleep(time.Hour)
		synctest.Wait()
		if got := f.logs.lines(t, "log not stored"); len(got) != 1 || got[0]["code"] != CodeTooLarge || g.called("log/44") != 1 {
			t.Fatalf("got %v and %d downloads, want one line with code %s and 1 download", got, g.called("log/44"), CodeTooLarge)
		}
	})
}

func TestRun_StopFinishesADownloadOrNamesTheJob(t *testing.T) {
	for _, tt := range []struct {
		name string
		// takes is how long the download needs after the stop.
		takes time.Duration
		msg   string
	}{
		{name: "within the stop timeout", takes: 5 * time.Second, msg: "log stored"},
		{name: "past the stop timeout", takes: time.Hour, msg: "log not stored"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				g := &fakeGitHub{}
				g.log = func(w http.ResponseWriter, r *http.Request, id string) {
					select {
					case <-time.After(tt.takes):
						_, _ = io.WriteString(w, rawText)
					case <-r.Context().Done():
					}
				}
				g.address = func(w http.ResponseWriter, id string, _ int) {
					if id == "45" { // waits to be retried when the stop comes
						w.WriteHeader(http.StatusNotFound)
						return
					}
					w.Header().Set("Location", "https://logs.example.com/logs/"+id+"?"+signature)
					w.WriteHeader(http.StatusFound)
				}
				f := inMemory(t, g)
				f.enqueue(t, job(44), job(45))
				stop := f.start(t)
				synctest.Wait()

				began := time.Now()
				stop()
				if took := time.Since(began); took != min(tt.takes, f.worker.stopTimeout) {
					t.Errorf("the stop took %s, want %s", took, min(tt.takes, f.worker.stopTimeout))
				}
				byJob := map[float64]map[string]any{}
				for _, l := range slices.Concat(f.logs.lines(t, "log stored"), f.logs.lines(t, "log not stored")) {
					byJob[l["job_id"].(float64)] = l
				}
				if byJob[44]["msg"] != tt.msg {
					t.Errorf("job 44: got %v, want %q", byJob[44], tt.msg)
				}
				if byJob[45]["msg"] != "log not stored" || byJob[45]["code"] != CodeStopped {
					t.Errorf("job 45: got %v, want code %s", byJob[45], CodeStopped)
				}
				if stored := len(f.objects(t)); (tt.msg == "log stored") != (stored == 1) {
					t.Errorf("got %d files", stored)
				}
			})
		})
	}
}

// alertLog records what it is told.
type alertLog struct{ got []string }

func (a *alertLog) Alert(_ context.Context, j queue.Job, report scan.Report) {
	a.got = append(a.got, fmt.Sprintf("%d %s", j.JobID, report.Object))
}

func TestRun_EachStoredLogIsScannedAndEachScannerLogged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		g.address = func(w http.ResponseWriter, id string, _ int) {
			if id == "45" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Location", "https://logs.example.com/logs/"+id+"?"+signature)
			w.WriteHeader(http.StatusFound)
		}
		f := inMemory(t, g)
		var mu sync.Mutex
		var scanned []string
		f.worker.scans = fakeScans(func(_, _ context.Context, key string) (scan.Report, error) {
			mu.Lock()
			defer mu.Unlock()
			scanned = append(scanned, key)
			return scan.Report{Object: key, Results: []scan.Result{
				{Scanner: "good", Version: "1.0", Image: "good@sha256:1", Status: scan.StatusOK, Findings: []scan.Finding{{Rule: "a", Line: 1}, {Rule: "b"}}},
				{Scanner: "slow", Version: "2.0", Image: "slow@sha256:2", Status: scan.StatusTimeout, Reason: scan.ReasonTimeout, Err: errors.New("no answer")},
			}}, errors.New("a file is left")
		})
		alerts := &alertLog{}
		f.worker.alerts = alerts
		defer f.start(t)()
		f.enqueue(t, job(44), job(45))
		synctest.Wait()
		f.enqueue(t, job(44)) // redelivered: already stored, and scanned again
		synctest.Wait()

		if want := []string{keyFor(44), keyFor(44)}; !slices.Equal(scanned, want) {
			t.Fatalf("got scans of %v, want %v: a log that is not stored is not scanned", scanned, want)
		}
		ok, bad := f.logs.lines(t, "log scanned"), f.logs.lines(t, "log not scanned")
		if len(ok) != 2 || ok[0]["scanner"] != "good" || ok[0]["version"] != "1.0" || ok[0]["image"] != "good@sha256:1" || ok[0]["findings"] != 2.0 || ok[0]["job_id"] != 44.0 || ok[0]["key"] != keyFor(44) {
			t.Errorf("got %v", ok)
		}
		if len(bad) != 2 || bad[0]["scanner"] != "slow" || bad[0]["status"] != "timeout" || bad[0]["code"] != "timeout" || bad[0]["error"] != "no answer" {
			t.Errorf("got %v", bad)
		}
		if got := f.logs.lines(t, "scan files not removed"); len(got) != 2 {
			t.Errorf("got %v, want each cleanup failure logged", got)
		}
		if got := f.objects(t); !slices.Equal(got, []string{keyFor(44)}) {
			t.Errorf("got files %v, want the raw log whatever the scan said", got)
		}
		if want := []string{"44 " + keyFor(44), "44 " + keyFor(44)}; !slices.Equal(alerts.got, want) {
			t.Errorf("got alerts about %v, want %v", alerts.got, want)
		}
	})
}

func TestRun_EachJobEndsWithOneLine(t *testing.T) {
	logOf := func(g *fakeGitHub, last int64) *fakeGitHub {
		g.log = func(w http.ResponseWriter, _ *http.Request, id string) {
			time.Sleep(2 * time.Second)
			if id == strconv.FormatInt(last, 10) {
				_, _ = io.WriteString(w, strings.Repeat(rawText, 100))
				return
			}
			_, _ = io.WriteString(w, rawText)
		}
		return g
	}
	scans := fakeScans(func(_, _ context.Context, key string) (scan.Report, error) {
		time.Sleep(4 * time.Second)
		return scan.Report{Object: key, Waited: 3 * time.Second, Took: time.Second, Results: []scan.Result{
			{Scanner: "a", Status: scan.StatusOK, Findings: []scan.Finding{{Rule: "r"}, {Rule: "s"}}},
			{Scanner: "b", Status: scan.StatusTimeout, Err: errors.New("no answer")},
			{Scanner: "c", Status: scan.StatusOK, Findings: []scan.Finding{{Rule: "r"}}},
		}}, nil
	})
	scanned := map[string]any{"scan_status": "timeout", "findings": 3.0, "scan_wait_ms": 3000.0, "scanned_ms": 1000.0}
	unscanned := map[string]any{"scan_status": "none", "findings": 0.0, "scan_wait_ms": 0.0, "scanned_ms": 0.0}
	missing := func(w http.ResponseWriter, _ string, _ int) { w.WriteHeader(http.StatusNotFound) }
	tests := []struct {
		name   string
		github *fakeGitHub
		setup  func(*fixture)
		jobs   []int64
		stop   bool // while the last job is under way
		want   map[string]any
		scan   map[string]any
	}{
		{name: "stored and scanned", github: logOf(&fakeGitHub{}, 0), setup: func(f *fixture) { f.worker.scans = scans }, jobs: []int64{44}, scan: scanned,
			want: map[string]any{"level": "INFO", "result": "stored", "attempts": 1.0, "queued_ms": 5000.0, "captured_ms": 2000.0, "content_bytes": float64(len(rawText))}},
		{name: "stored, with no scanner", github: logOf(&fakeGitHub{}, 0), jobs: []int64{44}, scan: unscanned,
			want: map[string]any{"level": "INFO", "result": "stored", "attempts": 1.0, "content_bytes": float64(len(rawText))}},
		{name: "already stored", github: logOf(&fakeGitHub{}, 0), jobs: []int64{44, 44}, scan: unscanned,
			want: map[string]any{"level": "INFO", "result": "already_stored", "attempts": 1.0, "captured_ms": 0.0, "content_bytes": nil}},
		{name: "never published", github: &fakeGitHub{address: missing}, jobs: []int64{44},
			want: map[string]any{"level": "WARN", "result": "log_missing", "captured_ms": 1_800_000.0, "scan_status": nil, "content_bytes": nil}},
		{name: "too large", github: logOf(&fakeGitHub{}, 44), setup: func(f *fixture) { f.worker.maxLogBytes = int64(len(rawText)) }, jobs: []int64{44},
			want: map[string]any{"level": "WARN", "result": "log_too_large", "attempts": 1.0, "scan_status": nil}},
		{name: "stopped", github: &fakeGitHub{address: missing}, jobs: []int64{44}, stop: true,
			want: map[string]any{"level": "WARN", "result": "stopped", "attempts": 1.0, "scan_status": nil}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := inMemory(t, tt.github)
				if tt.setup != nil {
					tt.setup(f)
				}
				for i, id := range tt.jobs {
					f.enqueue(t, job(id))
					time.Sleep(5 * time.Second) // queued
					stop := f.start(t)
					synctest.Wait()
					if !tt.stop {
						time.Sleep(time.Hour)
					}
					stop()
					if got := len(f.logs.lines(t, "job finished")); got != i+1 {
						t.Fatalf("got %d closing lines after %d jobs:\n%s", got, i+1, f.logs)
					}
				}
				line := f.logs.lines(t, "job finished")[len(tt.jobs)-1]
				if line["delivery_id"] != "delivery-44" || line["trace_id"] != "trace-44" {
					t.Errorf("got %v, want the job named", line)
				}
				maps.Copy(tt.want, tt.scan)
				for key, want := range tt.want {
					if line[key] != want {
						t.Errorf("%s: got %v, want %v", key, line[key], want)
					}
				}
			})
		})
	}
}

// steps describes the spans of one trace as "parent/name status start+length",
// in seconds since the delivery, sorted, and fails t for a span outside the trace.
func steps(t *testing.T, spans tracetest.SpanStubs, traceID string, delivered time.Time) []string {
	t.Helper()
	names := map[trace.SpanID]string{}
	for _, s := range spans {
		names[s.SpanContext.SpanID()] = s.Name
	}
	var out []string
	for _, s := range spans {
		if got := s.SpanContext.TraceID().String(); got != traceID {
			t.Errorf("the span %q is in trace %s, want %s", s.Name, got, traceID)
		}
		out = append(out, fmt.Sprintf("%s/%s %s %.0f+%.0f", names[s.Parent.SpanID()], s.Name, s.Status.Code, s.StartTime.Sub(delivered).Seconds(), s.EndTime.Sub(s.StartTime).Seconds()))
	}
	slices.Sort(out)
	return out
}

func TestRun_EachJobIsOneTrace(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	synctest.Test(t, func(t *testing.T) {
		g := &fakeGitHub{}
		g.address = func(w http.ResponseWriter, id string, n int) {
			if n == 1 {
				w.WriteHeader(http.StatusNotFound) // not published yet
				return
			}
			w.Header().Set("Location", "https://logs.example.com/logs/"+id+"?"+signature)
			w.WriteHeader(http.StatusFound)
		}
		g.log = func(w http.ResponseWriter, _ *http.Request, _ string) {
			time.Sleep(2 * time.Second)
			_, _ = io.WriteString(w, rawText)
		}
		f := inMemory(t, g)
		f.worker.scans = fakeScans(func(_, _ context.Context, key string) (scan.Report, error) {
			time.Sleep(9 * time.Second)
			return scan.Report{Object: key, Waited: 3 * time.Second, Took: 6 * time.Second, Results: []scan.Result{
				{Scanner: "fast", Status: scan.StatusOK, Took: time.Second},
				{Scanner: "slow", Status: scan.StatusTimeout, Took: 6 * time.Second, Err: errors.New("no answer")},
			}}, nil
		})
		j := job(44)
		j.TraceID = traceID
		f.enqueue(t, j)
		time.Sleep(5 * time.Second) // queued
		stop := f.start(t)
		time.Sleep(time.Minute)
		stop()

		got := steps(t, f.spans.GetSpans(), traceID, j.ReceivedAt)
		want := []string{
			"/job Ok 0+26",
			"job/queue Ok 0+5",
			"job/attempt Error 5+0",
			"attempt/github run Ok 5+0",
			"attempt/github log address Error 5+0",
			"job/retry wait Ok 5+10",
			"job/attempt Ok 15+2",
			"attempt/github log address Ok 15+0",
			"attempt/download Ok 15+2",
			"job/scan wait Ok 17+3",
			"job/scan Ok 20+1",
			"job/scan Error 20+6",
		}
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("got spans\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		for _, s := range f.spans.GetSpans() {
			if s.Name != "job" {
				continue
			}
			said := map[string]string{}
			for _, a := range s.Attributes {
				said[string(a.Key)] = a.Value.String()
			}
			if said["job_id"] != "44" || said["delivery_id"] != "delivery-44" || said["result"] != "stored" || said["attempts"] != "2" || said["scan_status"] != "timeout" {
				t.Errorf("got attributes %v, want those of the closing line", said)
			}
		}
	})
}

func TestRun_AJobWithNoLogIsAFailedTrace(t *testing.T) {
	const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"
	f := inMemory(t, &fakeGitHub{})
	j := job(44)
	j.TraceID = traceID
	f.worker.Drop(t.Context(), j)
	if got, want := steps(t, f.spans.GetSpans(), traceID, j.ReceivedAt), []string{"/job Error 0+0", "job/queue Ok 0+0"}; !slices.Equal(got, want) {
		t.Errorf("got spans %q, want %q", got, want)
	}
}

func TestDrop_NamesAJobWhoseLogIsLost(t *testing.T) {
	f := inMemory(t, &fakeGitHub{})
	metadata := job(45)
	metadata.Mode = "metadata"
	if !f.worker.Drop(t.Context(), job(44)) || f.worker.Drop(t.Context(), metadata) {
		t.Error("only the job whose log was to be kept is lost")
	}
	got := f.logs.lines(t, "job finished")
	if len(got) != 1 || got[0]["delivery_id"] != "delivery-44" || got[0]["result"] != "stopped" || got[0]["attempts"] != 0.0 || got[0]["level"] != "WARN" {
		t.Errorf("got %v, want job 44 stopped", got)
	}
}

func TestRun_StopFreesTheScansThatWaitAndGivesTheOthersTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := inMemory(t, &fakeGitHub{})
		var waited, ran time.Duration
		var began time.Time
		f.worker.scans = fakeScans(func(wait, ctx context.Context, key string) (scan.Report, error) {
			<-wait.Done()
			waited = time.Since(began)
			<-ctx.Done()
			ran = time.Since(began)
			return scan.Report{Object: key}, nil
		})
		stop := f.start(t)
		f.enqueue(t, job(44))
		synctest.Wait()
		began = time.Now()
		stop()
		if waited != 0 || ran != f.worker.stopTimeout {
			t.Errorf("a waiting scan had %s and one under way %s, want 0s and %s", waited, ran, f.worker.stopTimeout)
		}
	})
}

// noDisk is a sink that stores nothing and has no object.
type noDisk struct{}

func (noDisk) Create(_ context.Context, _ string, body io.Reader) (sink.Receipt, error) {
	_, err := io.Copy(io.Discard, body)
	return sink.Receipt{}, err
}

func (noDisk) Open(context.Context, string) (io.ReadCloser, error) { return nil, sink.ErrNotExist }

func TestRun_ScansHoldUpNoStorage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := inMemory(t, &fakeGitHub{})
		f.worker.sink = noDisk{}
		f.worker.scans = fakeScans(func(wait, ctx context.Context, key string) (scan.Report, error) {
			select { // a scanner that never answers
			case <-wait.Done():
			case <-ctx.Done():
			}
			return scan.Report{Object: key}, nil
		})
		defer f.start(t)()
		for id := range int64(maxJobs + maxDownloads + 1) {
			f.enqueue(t, job(id+1))
			synctest.Wait()
		}
		time.Sleep(10 * time.Minute) // the pace of an installation's API calls
		synctest.Wait()
		if got := len(f.logs.lines(t, "log stored")); got != maxJobs+maxDownloads+1 {
			t.Fatalf("got %d logs stored, want all %d", got, maxJobs+maxDownloads+1)
		}
		if !slices.ContainsFunc(f.spans.GetSpans(), func(s tracetest.SpanStub) bool {
			return s.Name == "github wait" && s.EndTime.Sub(s.StartTime) > apiTimeout
		}) {
			t.Error("no span says that jobs waited for the pace of the API calls")
		}
	})
}

func TestLimiter_ACallThatWaitsHasASpan(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := inMemory(t, &fakeGitHub{})
		limiter, err := f.worker.limiter(7)
		if err != nil {
			t.Fatal(err)
		}
		rt := limiter.Transport(roundTripper(func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}, nil
		}))
		call := func() {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://api.github.com/x", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			_ = resp.Body.Close()
		}
		for range pointsPerMinute {
			call()
		}
		time.Sleep(40 * time.Second)
		call()
		spans := f.spans.GetSpans()
		if len(spans) != 1 || spans[0].Name != "github wait" || spans[0].EndTime.Sub(spans[0].StartTime).Round(time.Second) != 20*time.Second {
			t.Errorf("got spans %v, want one wait of 20s", spans)
		}
	})
}

func TestSourceOf(t *testing.T) {
	for api, want := range map[string]string{
		"https://api.github.com":            "github.com",
		"https://api.Octo.ghe.com/":         "octo.ghe.com",
		"https://github.example.com/api/v3": "github.example.com",
		"https://api.example.com/api/v3":    "api.example.com",
	} {
		if got, err := sourceOf(api); err != nil || got != want {
			t.Errorf("sourceOf(%q): got %q, %v, want %q", api, got, err, want)
		}
	}
	for _, api := range []string{"", "api.github.com", "https://[::1]:8443", "https://%zz"} {
		if got, err := sourceOf(api); err == nil {
			t.Errorf("sourceOf(%q): got %q, want an error", api, got)
		}
	}
}

func TestNew_RefusesAnIncompleteConfig(t *testing.T) {
	f := inMemory(t, &fakeGitHub{})
	good := Config{Queue: f.queue, Tokens: tokens{}, Sink: f.worker.sink, Scans: fakeScans(nil), Alerts: noAlert{}, APIURL: "https://api.github.com", StopTimeout: time.Second, Logger: f.worker.logger, Tracer: f.worker.tracer}
	if _, err := New(good); err != nil {
		t.Fatalf("New: %v", err)
	}
	for name, change := range map[string]func(*Config){
		"queue":        func(c *Config) { c.Queue = nil },
		"tokens":       func(c *Config) { c.Tokens = nil },
		"sink":         func(c *Config) { c.Sink = nil },
		"scanners":     func(c *Config) { c.Scans = nil },
		"alerter":      func(c *Config) { c.Alerts = nil },
		"tracer":       func(c *Config) { c.Tracer = nil },
		"logger":       func(c *Config) { c.Logger = nil },
		"API URL":      func(c *Config) { c.APIURL = "" },
		"stop timeout": func(c *Config) { c.StopTimeout = 0 },
	} {
		cfg := good
		change(&cfg)
		if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("without %s: got %v, want ErrInvalidConfig", name, err)
		}
	}
}
