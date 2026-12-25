// Package capture stores the log of each job the policy selected. A Worker
// takes jobs from the queue, asks GitHub for the log's address, and streams
// the log, compressed, to a sink.Sink, under a key made of the run's and the
// job's own numbers. A key that exists is a stored log, so a job delivered
// twice is stored once.
//
// Every job it takes ends in one log line: "log stored", "log already
// stored", or "log not stored" with a code.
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
	"github.com/depthmark/ci-logbook/internal/sink"
	"github.com/depthmark/ci-logbook/internal/token"
)

const (
	// maxDownloads is how many jobs are worked on at once. Each costs about
	// 1 MB of memory, whatever the size of its log.
	maxDownloads = 8
	// maxJobs is how many jobs are taken from the queue and not finished,
	// those waiting to be retried included (concurrency/5). Past it, jobs
	// stay in the queue.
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

// Config is what New needs. LogTransport alone is optional.
type Config struct {
	Queue  Dequeuer
	Tokens Transporter
	Sink   sink.Sink
	// APIURL is the GitHub REST API. Its host names the source in each key.
	APIURL string
	// StopTimeout is how long Run lets the downloads under way finish once
	// its context ends.
	StopTimeout time.Duration
	Logger      *slog.Logger
	// LogTransport fetches logs from the addresses GitHub gives; nil is a
	// transport of its own.
	LogTransport http.RoundTripper
}

// Worker stores job logs. Run it once.
type Worker struct {
	queue       Dequeuer
	tokens      Transporter
	sink        sink.Sink
	apiURL      string
	source      string
	stopTimeout time.Duration
	logger      *slog.Logger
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
	case cfg.Logger == nil:
		return nil, fmt.Errorf("%w: the logger is nil", ErrInvalidConfig)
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
		apiURL:      cfg.APIURL,
		source:      source,
		stopTimeout: cfg.StopTimeout,
		logger:      cfg.Logger,
		logs:        newLogClient(cfg.LogTransport),
		maxLogBytes: maxLogBytes,
		downloads:   make(chan struct{}, maxDownloads),
		limiters:    make(map[int64]*ratelimit.Limiter),
	}, nil
}

// Run stores the logs of the jobs in the queue until ctx ends. It then takes
// no more, gives the downloads under way the stop timeout to finish, and
// returns once all have ended.
func (w *Worker) Run(ctx context.Context) {
	// A download outlives ctx by the stop timeout.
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
			defer func() { <-taken }()
			w.capture(ctx, work, j)
		})
	}
}

// capture stores j's log, trying again until it is stored, retryFor has
// passed or ctx ends. The attempts run on work.
func (w *Worker) capture(ctx, work context.Context, j queue.Job) {
	log := w.logger.With("delivery_id", j.DeliveryID, "repo_id", j.RepoID, "run_id", j.RunID, "run_attempt", j.RunAttempt, "job_id", j.JobID)
	t := &task{Job: j, log: log}
	deadline := time.Now().Add(retryFor)
	delay := firstRetry
	for attempt := 1; ; attempt++ {
		select {
		case w.downloads <- struct{}{}:
		case <-ctx.Done():
			log.Error("log not stored", "code", CodeStopped, "attempts", attempt-1)
			return
		}
		err := w.attempt(work, t)
		<-w.downloads

		switch {
		case err == nil:
			return
		case errors.Is(err, errTooLarge):
			log.Error("log not stored", "code", CodeTooLarge, "attempts", attempt, "error", err)
			return
		case ctx.Err() != nil:
			log.Error("log not stored", "code", CodeStopped, "attempts", attempt, "error", err)
			return
		}

		wait := delay
		if paused, ok := errors.AsType[*ratelimit.WaitError](err); ok {
			// GitHub said when to come back: that time is not the job's.
			wait = max(time.Until(paused.Until), 0)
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
			log.Error("log not stored", "code", code, "attempts", attempt, "error", err)
			return
		}
		wait = min(wait, left)
		log.Debug("log not stored yet", "attempts", attempt, "retry_in", wait.String(), "error", err)
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			log.Error("log not stored", "code", CodeStopped, "attempts", attempt, "error", err)
			return
		}
	}
}
