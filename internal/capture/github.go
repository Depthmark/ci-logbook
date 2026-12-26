package capture

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/depthmark/go-ghkit/ratelimit"
	"github.com/google/go-github/v93/github"

	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/sink"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/token"
)

const (
	// maxLogBytes caps a log (http/3).
	maxLogBytes = 5 << 30
	// apiTimeout bounds each GitHub API call.
	apiTimeout = 30 * time.Second
	// downloadTimeout bounds one download: 5 GiB in 30 minutes is 3 MB/s.
	downloadTimeout = 30 * time.Minute

	// pointsPerMinute is half of what GitHub allows an installation, so the
	// two pods of a rollout stay within it together.
	pointsPerMinute = 450
	// maxLimiters bounds the limiters kept, one per installation.
	maxLimiters = 10_000
)

var (
	errNotFound = errors.New("GitHub has no such run or log")
	errTooLarge = errors.New("the log is over the size limit")
	// errNoLog marks the trace of a job that ended with no stored log.
	errNoLog = errors.New("no log stored")
)

// task is a job being stored.
type task struct {
	queue.Job
	log *slog.Logger
	// span is the root of the job's trace.
	span telemetry.Span
	// key is where its log goes, once its run was read.
	key string

	// What "job finished" says. captured runs from started, when the job left
	// the queue, until its log was stored or given up.
	result            string
	attempts          int
	size              int64
	started           time.Time
	captured          time.Duration
	scanStatus        scan.Status
	findings          int
	scanWait, scanned time.Duration
}

// attempt stores t's log, or returns why it could not.
func (w *Worker) attempt(ctx context.Context, t *task) error {
	client, err := w.client(t.Job)
	if err != nil {
		return err
	}
	if t.key == "" {
		var created time.Time
		if err := w.tracer.Do(ctx, "github run", func(ctx context.Context) (err error) {
			created, err = runCreatedAt(ctx, client, t.Job)
			return err
		}); err != nil {
			return err
		}
		t.key = keyOf(w.source, t.Job, created)
	}
	if object, err := w.sink.Open(ctx, t.key); err == nil {
		_ = object.Close()
		t.result = ResultAlreadyStored
		t.log.Info("log already stored", "key", t.key)
		return nil
	} else if !errors.Is(err, sink.ErrNotExist) {
		return fmt.Errorf("looking for a stored log: %w", err)
	}
	var address *url.URL
	if err := w.tracer.Do(ctx, "github log address", func(ctx context.Context) (err error) {
		address, err = logAddress(ctx, client, t.Job)
		return err
	}); err != nil {
		return err
	}
	return w.tracer.Do(ctx, "download", func(ctx context.Context) error { return w.store(ctx, t, address) })
}

// client returns a go-github client that reads j's repository, paced with
// every other call to its installation.
func (w *Worker) client(j queue.Job) (*github.Client, error) {
	rt, err := w.tokens.Transport(token.Target{InstallationID: j.InstallationID, Owner: j.Owner, Repo: j.Repo})
	if err != nil {
		return nil, fmt.Errorf("getting a transport: %w", err)
	}
	limiter, err := w.limiter(j.InstallationID)
	if err != nil {
		return nil, err
	}
	base := strings.TrimSuffix(w.apiURL, "/") + "/"
	client, err := github.NewClient(github.WithTransport(limiter.Transport(rt)), github.WithURLs(&base, &base))
	if err != nil {
		return nil, fmt.Errorf("building the GitHub client: %w", err)
	}
	return client, nil
}

func (w *Worker) limiter(installationID int64) (*ratelimit.Limiter, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if l, ok := w.limiters[installationID]; ok {
		return l, nil
	}
	hooks := &ratelimit.Trace{Pause: func(until time.Time, reason ratelimit.Reason) {
		w.logger.Warn("GitHub paused the installation", "installation_id", installationID, "until", until, "reason", string(reason))
	}}
	w.tracer.TraceWaits(hooks)
	l, err := ratelimit.New(ratelimit.Config{
		PointsPerMinute: pointsPerMinute,
		// As many as there can be: no request waits for a slot, only for
		// budget.
		MaxInFlight: maxDownloads,
		Trace:       hooks,
	})
	if err != nil {
		return nil, fmt.Errorf("building the rate limiter: %w", err)
	}
	if len(w.limiters) < maxLimiters {
		w.limiters[installationID] = l
	}
	return l, nil
}

// runCreatedAt returns when j's run was created, which every attempt of the
// run shares and no webhook says.
func runCreatedAt(ctx context.Context, client *github.Client, j queue.Job) (time.Time, error) {
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	run, resp, err := client.Actions.GetWorkflowRunByID(ctx, j.Owner, j.Repo, j.RunID)
	if err != nil {
		return time.Time{}, fmt.Errorf("reading the run: %w", notFound(resp, err))
	}
	if run.GetID() != j.RunID || run.GetCreatedAt().IsZero() {
		return time.Time{}, errors.New("reading the run: GitHub's answer is not this run")
	}
	return run.GetCreatedAt().Time, nil
}

// logAddress returns the address GitHub serves j's log from for a minute. It
// is signed: whoever holds it can read the log, so it goes in no error.
func logAddress(ctx context.Context, client *github.Client, j queue.Job) (*url.URL, error) {
	// go-github sends this call past its client's timeout.
	ctx, cancel := context.WithTimeout(ctx, apiTimeout)
	defer cancel()
	// One redirect, for a repository renamed since. The log's own is
	// returned, not followed.
	address, resp, err := client.Actions.GetWorkflowJobLogs(ctx, j.Owner, j.Repo, j.JobID, 1)
	switch {
	case resp != nil && resp.StatusCode == http.StatusFound && err != nil:
		return nil, errors.New("asking for the log: GitHub's address is not a URL")
	case err != nil:
		return nil, fmt.Errorf("asking for the log: %w", notFound(resp, err))
	case address.Scheme != "https" || address.Host == "":
		return nil, errors.New("asking for the log: GitHub's address is not https")
	}
	return address, nil
}

// notFound marks err when GitHub answered 404, or 410 for an expired log.
func notFound(resp *github.Response, err error) error {
	if resp != nil && (resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone) {
		return fmt.Errorf("%w: %d", errNotFound, resp.StatusCode)
	}
	return err
}

// newLogClient returns the client that downloads logs. It follows no redirect
// and takes the bytes as they are sent, compressed or not.
func newLogClient(rt http.RoundTripper) *http.Client {
	if rt == nil {
		own := http.DefaultTransport.(*http.Transport).Clone()
		own.DisableCompression = true
		own.ResponseHeaderTimeout = apiTimeout
		rt = own
	}
	return &http.Client{
		Transport:     rt,
		Timeout:       downloadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// store streams the log at address to t's key. The request carries no token:
// the address is all it needs.
func (w *Worker) store(ctx context.Context, t *task, address *url.URL) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return errors.New("downloading the log: GitHub's address is not a URL")
	}
	resp, err := w.logs.Do(req)
	if err != nil {
		if withURL, ok := errors.AsType[*url.Error](err); ok {
			err = withURL.Err
		}
		return fmt.Errorf("downloading the log: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("downloading the log: %s answered %d", address.Hostname(), resp.StatusCode)
	}

	raw := &rawLog{max: w.maxLogBytes}
	pr, pw := io.Pipe()
	compressed := make(chan struct{})
	go func() {
		defer close(compressed)
		// CloseWithError(nil) is the end of a whole log; anything else
		// makes the sink drop what it has.
		_ = pw.CloseWithError(raw.compress(pw, resp.Body))
	}()
	receipt, err := w.sink.Create(ctx, t.key, pr)
	// When the sink gave up first, this ends the goroutine, wherever it is.
	cancel()
	_ = pr.Close()
	<-compressed
	switch {
	case errors.Is(err, sink.ErrExists):
		t.result = ResultAlreadyStored
		t.log.Info("log already stored", "key", t.key)
		return nil
	case err != nil:
		return fmt.Errorf("storing the log: %w", err)
	}
	t.result, t.size = ResultStored, raw.size
	t.log.Info("log stored",
		"key", t.key,
		"content_sha256", raw.sha256,
		"content_bytes", raw.size,
		"stored_sha256", receipt.SHA256,
		"stored_bytes", receipt.Size,
	)
	return nil
}

// rawLog describes the bytes GitHub served, before they are compressed.
type rawLog struct {
	max    int64
	size   int64
	sha256 string
}

// compress writes body to out as gzip, whose header holds no time or name, so
// one log always gives the same bytes.
func (r *rawLog) compress(out io.Writer, body io.Reader) error {
	digest, zip := sha256.New(), gzip.NewWriter(out)
	size, err := io.Copy(io.MultiWriter(zip, digest), io.LimitReader(body, r.max+1))
	if err != nil {
		return err
	}
	if size > r.max {
		return fmt.Errorf("%w of %d bytes", errTooLarge, r.max)
	}
	r.size, r.sha256 = size, hex.EncodeToString(digest.Sum(nil))
	return zip.Close()
}

// keyOf returns the key of j's raw log, <class>/v1/<source>/<org_id>/
// <repo_id>/<yyyy>/<mm>/run-<run_id>.<attempt>/job-<job_id>/log.raw.gz
// (ADR 0002). The month is the run's, so a run attempted again next month
// stays beside its first attempt.
func keyOf(source string, j queue.Job, runCreated time.Time) string {
	return fmt.Sprintf("%s/v1/%s/%d/%d/%s/run-%d.%d/job-%d/log.raw.gz",
		j.Class, source, j.OwnerID, j.RepoID, runCreated.UTC().Format("2006/01"), j.RunID, j.RunAttempt, j.JobID)
}

// sourceOf returns the GitHub host an API URL belongs to: github.com for
// api.github.com, OCTO.ghe.com for api.OCTO.ghe.com, and a GitHub Enterprise
// Server's own host.
func sourceOf(apiURL string) (string, error) {
	u, err := url.Parse(apiURL)
	if err != nil {
		return "", fmt.Errorf("the API URL: %w", err)
	}
	host := strings.ToLower(u.Hostname())
	if host == "api.github.com" || strings.HasSuffix(host, ".ghe.com") {
		host = strings.TrimPrefix(host, "api.")
	}
	if err := sink.CheckKey(host); err != nil {
		return "", fmt.Errorf("the API URL %q names no host a key can hold: %w", apiURL, err)
	}
	return host, nil
}
