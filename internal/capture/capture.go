// Package capture stores the log of each job the policy selected, then has the
// secret scanners read it. A Worker takes jobs from the queue, asks GitHub for
// the log's address, and streams the log, compressed, to a sink.Sink, under a
// key made of the run's and the job's own numbers. A key that exists is a
// stored log, so a job delivered twice is stored once.
//
// Every job it takes ends in one log line: "log stored", "log already
// stored", or "log not stored" with a code. Each scanner then adds one: "log
// scanned", or "log not scanned" with a status, and an alert.Alerter tells who
// must know. No scan or alert delays or undoes the storage of a log. Whatever
// became of it, each job ends with one line, "job finished".
package capture

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/depthmark/go-ghkit/ratelimit"

	"github.com/depthmark/ci-logbook/internal/policy"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/sink"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/token"
)

const (
	// maxDownloads is how many jobs are worked on at once. Each costs about
	// 1 MB of memory, whatever the size of its log.
	maxDownloads = 8
	// maxJobs is how many jobs are taken from the queue and not stored yet,
	// those waiting to be retried included (concurrency/5). Past it, jobs
	// stay in the queue. Jobs waiting for their scan do not count.
	maxJobs = 1000

	// GitHub publishes a log shortly after its job ends, so a missing one
	// is asked for again after firstRetry, then ever later, for retryFor.
	firstRetry = 10 * time.Second
	maxRetry   = 5 * time.Minute
	retryFor   = 30 * time.Minute
)

// The codes of "log not stored".
const (
	// CodeMissing is a log GitHub still answers 404 for after retryFor.
	CodeMissing = "log_missing"
	// CodeFailed is any other error that lasted for retryFor.
	CodeFailed = "capture_failed"
	// CodeTooLarge is a log over 5 GiB.
	CodeTooLarge = "log_too_large"
	// CodeStopped is a job logbook had not finished when it stopped. Its
	// delivery must be redelivered from GitHub.
	CodeStopped = "stopped"
)

// The results of "job finished" for a stored log. Any other is a code above.
const (
	ResultStored        = "stored"
	ResultAlreadyStored = "already_stored"
)

// ErrInvalidConfig marks a Config New refuses.
var ErrInvalidConfig = errors.New("invalid capture configuration")

// Dequeuer is the part of queue.Queue a Worker uses.
type Dequeuer interface {
	Dequeue(ctx context.Context) (queue.Job, error)
}

// Transporter is the part of token.Source a Worker uses.
type Transporter interface {
	Transport(target token.Target) (http.RoundTripper, error)
}

// Scanner is the part of scan.Pool a Worker uses.
type Scanner interface {
	Scan(wait, ctx context.Context, key string) (scan.Report, error)
}

// Alerter is the part of alert.Alerter a Worker uses.
type Alerter interface {
	Alert(ctx context.Context, j queue.Job, report scan.Report)
}

// Config is what New needs. LogTransport alone is optional.
type Config struct {
	Queue  Dequeuer
	Tokens Transporter
	Sink   sink.Sink
	Scans  Scanner
	Alerts Alerter
	// APIURL is the GitHub REST API. Its host names the source in each key.
	APIURL string
	// StopTimeout is how long Run lets the downloads and the scan under way
	// finish once its context ends.
	StopTimeout time.Duration
	Logger      *slog.Logger
	// Tracer gets one trace per job.
	Tracer *telemetry.Tracer
	// LogTransport fetches logs from the addresses GitHub gives; nil is a
	// transport of its own.
	LogTransport http.RoundTripper
}

// Worker stores job logs. Run it once.
type Worker struct {
	queue       Dequeuer
	tokens      Transporter
	sink        sink.Sink
	scans       Scanner
	alerts      Alerter
	apiURL      string
	source      string
	stopTimeout time.Duration
	logger      *slog.Logger
	tracer      *telemetry.Tracer
	logs        *http.Client
	maxLogBytes int64
	downloads   chan struct{}

	mu       sync.Mutex
	limiters map[int64]*ratelimit.Limiter // by installation, guarded by mu
}

// New returns the Worker cfg describes.
func New(cfg Config) (*Worker, error) {
	switch {
	case cfg.Queue == nil:
		return nil, fmt.Errorf("%w: the queue is nil", ErrInvalidConfig)
	case cfg.Tokens == nil:
		return nil, fmt.Errorf("%w: the token source is nil", ErrInvalidConfig)
	case cfg.Sink == nil:
		return nil, fmt.Errorf("%w: the sink is nil", ErrInvalidConfig)
	case cfg.Scans == nil:
		return nil, fmt.Errorf("%w: the scanner pool is nil", ErrInvalidConfig)
	case cfg.Alerts == nil:
		return nil, fmt.Errorf("%w: the alerter is nil", ErrInvalidConfig)
	case cfg.Logger == nil:
		return nil, fmt.Errorf("%w: the logger is nil", ErrInvalidConfig)
	case cfg.Tracer == nil:
		return nil, fmt.Errorf("%w: the tracer is nil", ErrInvalidConfig)
	case cfg.StopTimeout <= 0:
		return nil, fmt.Errorf("%w: the stop timeout must be positive (got %s)", ErrInvalidConfig, cfg.StopTimeout)
	}
	source, err := sourceOf(cfg.APIURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	return &Worker{
		queue:       cfg.Queue,
		tokens:      cfg.Tokens,
		sink:        cfg.Sink,
		scans:       cfg.Scans,
		alerts:      cfg.Alerts,
		apiURL:      cfg.APIURL,
		source:      source,
		stopTimeout: cfg.StopTimeout,
		logger:      cfg.Logger,
		tracer:      cfg.Tracer,
		logs:        newLogClient(cfg.LogTransport),
		maxLogBytes: maxLogBytes,
		downloads:   make(chan struct{}, maxDownloads),
		limiters:    make(map[int64]*ratelimit.Limiter),
	}, nil
}

// Run stores the logs of the jobs in the queue until ctx ends. It then takes
// no more, gives the downloads and the scan under way the stop timeout to
// finish, and returns once all have ended.
func (w *Worker) Run(ctx context.Context) {
	// A download or a scan outlives ctx by the stop timeout.
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	defer context.AfterFunc(ctx, func() { time.AfterFunc(w.stopTimeout, cancel) })()

	var jobs sync.WaitGroup
	defer jobs.Wait()
	taken := make(chan struct{}, maxJobs)
	for {
		select {
		case taken <- struct{}{}:
		case <-ctx.Done():
			return
		}
		j, err := w.queue.Dequeue(ctx)
		if err != nil {
			if ctx.Err() == nil {
				w.logger.Error("capture queue failed", "error", err)
			}
			return
		}
		if j.Mode != string(policy.ModeRaw) {
			<-taken
			continue
		}
		jobs.Go(func() {
			work, t := w.newTask(work, j)
			stored := w.capture(ctx, work, t)
			t.captured = time.Since(t.started)
			<-taken
			if stored {
				w.scan(ctx, work, t)
			}
			t.finish(work)
		})
	}
}

// Drop logs that j, still in the queue when logbook stopped, is lost until its
// delivery is redelivered. It reports false for a job whose log was not to be
// kept, which loses nothing.
func (w *Worker) Drop(ctx context.Context, j queue.Job) bool {
	if j.Mode != string(policy.ModeRaw) {
		return false
	}
	ctx, t := w.newTask(ctx, j)
	t.result = CodeStopped
	t.finish(ctx)
	return true
}

// newTask returns the task of a job that left the queue, and the context its
// spans start from. finish must end it.
func (w *Worker) newTask(ctx context.Context, j queue.Job) (context.Context, *task) {
	t := &task{Job: j, log: w.logger.With(telemetry.Job(j)...), started: time.Now()}
	ctx, t.span = w.tracer.StartJob(ctx, j)
	w.tracer.Record(ctx, "queue", j.ReceivedAt, t.started, nil)
	return ctx, t
}

// finish logs the one line that says how t's job ended and where its time
// went, and ends its trace with the same words. The line is a warning, and the
// trace an error, when there is no log to read.
func (t *task) finish(ctx context.Context) {
	level, failure := slog.LevelWarn, errNoLog
	args := []any{"result", t.result, "attempts", t.attempts, "queued_ms", t.started.Sub(t.ReceivedAt).Milliseconds(), "captured_ms", t.captured.Milliseconds()}
	if t.result == ResultStored || t.result == ResultAlreadyStored {
		level, failure = slog.LevelInfo, nil
		args = append(args, "scan_status", string(t.scanStatus), "findings", t.findings, "scan_wait_ms", t.scanWait.Milliseconds(), "scanned_ms", t.scanned.Milliseconds())
	}
	if t.result == ResultStored {
		args = append(args, "content_bytes", t.size)
	}
	t.log.Log(ctx, level, "job finished", args...)
	t.span.End(failure, args...)
}

// capture stores t's log, trying again until it is stored, retryFor has
// passed or ctx ends. The attempts run on work. It reports whether the log is
// stored, by it or before it, and sets t's result.
func (w *Worker) capture(ctx, work context.Context, t *task) bool {
	log := t.log
	failed := func(code string, args ...any) bool {
		t.result = code
		log.Error("log not stored", append([]any{"code", code, "attempts", t.attempts}, args...)...)
		return false
	}
	deadline := time.Now().Add(retryFor)
	delay := firstRetry
	for {
		select {
		case w.downloads <- struct{}{}:
		case <-ctx.Done():
			return failed(CodeStopped)
		}
		t.attempts++
		err := w.tracer.Do(work, "attempt", func(ctx context.Context) error { return w.attempt(ctx, t) })
		<-w.downloads

		switch {
		case err == nil:
			return true
		case errors.Is(err, errTooLarge):
			return failed(CodeTooLarge, "error", err)
		case ctx.Err() != nil:
			return failed(CodeStopped, "error", err)
		}

		wait, why := delay, "retry wait"
		if paused, ok := errors.AsType[*ratelimit.WaitError](err); ok {
			// GitHub said when to come back: that time is not the job's.
			wait, why = max(time.Until(paused.Until), 0), "github wait"
			deadline = deadline.Add(wait)
		} else {
			delay = min(2*delay, maxRetry)
		}
		left := time.Until(deadline)
		if left <= 0 {
			code := CodeFailed
			if errors.Is(err, errNotFound) {
				code = CodeMissing
			}
			return failed(code, "error", err)
		}
		wait = min(wait, left)
		// A log GitHub has not published yet, or a pause it asked for, is no
		// fault. Anything else is, and is said now rather than after retryFor.
		level := slog.LevelWarn
		if errors.Is(err, errNotFound) || why == "github wait" {
			level = slog.LevelDebug
		}
		log.Log(work, level, "log not stored yet", "attempts", t.attempts, "retry_in", wait.String(), "error", err)
		waiting := time.Now()
		select {
		case <-time.After(wait):
			w.tracer.Record(work, why, waiting, time.Now(), nil)
		case <-ctx.Done():
			return failed(CodeStopped, "error", err)
		}
	}
}

// traceScan adds the spans of a scan asked for at asked: the wait for its turn,
// then each scanner.
func (w *Worker) traceScan(ctx context.Context, asked time.Time, report scan.Report) {
	began := asked.Add(report.Waited)
	for i, r := range report.Results {
		if r.Status == scan.StatusNone {
			return
		}
		if i == 0 {
			w.tracer.Record(ctx, "scan wait", asked, began, nil)
		}
		args := []any{"scanner", r.Scanner, "version", r.Version, "status", string(r.Status), "findings", len(r.Findings), "content_bytes", report.Bytes}
		if r.Reason != "" {
			args = append(args, "code", string(r.Reason))
		}
		w.tracer.Record(ctx, "scan", began, began.Add(r.Took), r.Err, args...)
	}
}

// scan has the scanners read t's stored log, logs what each said, and passes it
// on to the alerter. A log already stored is scanned again: its delivery came
// back, perhaps because logbook stopped before the first scan.
func (w *Worker) scan(ctx, work context.Context, t *task) {
	asked := time.Now()
	report, err := w.scans.Scan(ctx, work, t.key)
	t.scanWait, t.scanned = report.Waited, report.Took
	w.traceScan(work, asked, report)
	for _, r := range report.Results {
		t.findings += len(r.Findings)
		// One scanner that failed is what the closing line says of them all.
		if t.scanStatus == "" || t.scanStatus == scan.StatusOK {
			t.scanStatus = r.Status
		}
		log := t.log.With("key", report.Object, "scanner", r.Scanner, "version", r.Version, "image", r.Image, "status", string(r.Status))
		switch r.Status {
		case scan.StatusOK:
			log.Info("log scanned", "findings", len(r.Findings), "scanned_ms", r.Took.Milliseconds())
		case scan.StatusNone:
			log.Debug("log not scanned")
		default:
			log.Error("log not scanned", "code", string(r.Reason), "error", r.Err, "scanned_ms", r.Took.Milliseconds())
		}
	}
	if err != nil {
		t.log.Error("scan files not removed", "error", err)
	}
	w.alerts.Alert(work, t.Job, report)
}
