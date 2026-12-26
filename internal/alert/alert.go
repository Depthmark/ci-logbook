// Package alert tells the people concerned that a secret was found in a job
// log (ADR 0005). The platform side is always on: metrics, and one security
// event in logbook's own log. The user side is on when the operator says so:
// one check run on the job's commit, which ends neutral and so blocks nothing,
// and never on a public repository, where it would point everyone at the
// secret. An alert names the scanner, the rule and the line, never the secret.
package alert

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/depthmark/go-ghkit/checkrun"
	"github.com/google/go-github/v93/github"

	"github.com/depthmark/ci-logbook/internal/metrics"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/token"
)

const (
	// Event names the security event. Alert rules match on it, so it never
	// changes.
	Event = "depthmark.logbook.security"

	// maxEventFindings bounds the findings an event lists: a longer log line
	// is cut in two by the container runtime.
	maxEventFindings = 50

	// checkRunTimeout bounds the calls that write one check run.
	checkRunTimeout = 30 * time.Second
)

// ErrInvalidConfig marks a Config New refuses.
var ErrInvalidConfig = errors.New("invalid alert configuration")

// Transporter is the part of token.Source an Alerter uses.
type Transporter interface {
	Transport(target token.Target) (http.RoundTripper, error)
}

// Config is what New needs. CheckRuns alone is optional.
type Config struct {
	Metrics *metrics.Metrics
	Logger  *slog.Logger
	// CheckRuns gets the tokens that write check runs, which can do nothing
	// else; nil turns the user side off.
	CheckRuns Transporter
	// APIURL is the GitHub REST API.
	APIURL string
	// Tracer gets a span for each check run.
	Tracer *telemetry.Tracer
}

// Alerter sends alerts. It is safe for concurrent use.
type Alerter struct {
	metrics   *metrics.Metrics
	logger    *slog.Logger
	checkRuns Transporter
	apiURL    string
	tracer    *telemetry.Tracer
}

// New returns the Alerter cfg describes.
func New(cfg Config) (*Alerter, error) {
	switch {
	case cfg.Metrics == nil:
		return nil, fmt.Errorf("%w: the metrics are nil", ErrInvalidConfig)
	case cfg.Logger == nil:
		return nil, fmt.Errorf("%w: the logger is nil", ErrInvalidConfig)
	case cfg.Tracer == nil:
		return nil, fmt.Errorf("%w: the tracer is nil", ErrInvalidConfig)
	case cfg.CheckRuns != nil && cfg.APIURL == "":
		return nil, fmt.Errorf("%w: the API URL is empty", ErrInvalidConfig)
	}
	return &Alerter{metrics: cfg.Metrics, logger: cfg.Logger, checkRuns: cfg.CheckRuns, apiURL: cfg.APIURL, tracer: cfg.Tracer}, nil
}

// finding is one line of an alert.
type finding struct {
	Scanner string `json:"scanner"`
	Rule    string `json:"rule"`
	// Line is absent when the scanner gave none.
	Line int64 `json:"line,omitempty"`
}

// Alert counts report's scans and, when a scanner found a secret in j's log,
// writes the event, then the check run. It returns nothing: an alert that
// fails is logged and counted, and changes nothing about the log.
func (a *Alerter) Alert(ctx context.Context, j queue.Job, report scan.Report) {
	total := 0
	var found []finding
	seen := make(map[finding]bool)
	for _, r := range report.Results {
		if r.Status == scan.StatusNone {
			continue
		}
		a.metrics.Scans.WithLabelValues(r.Scanner, string(r.Status)).Inc()
		a.metrics.Findings.WithLabelValues(r.Scanner).Add(float64(len(r.Findings)))
		total += len(r.Findings)
		for _, f := range r.Findings {
			// A scanner can report one secret several times.
			line := finding{Scanner: r.Scanner, Rule: f.Rule, Line: f.Line}
			if !seen[line] {
				seen[line] = true
				found = append(found, line)
			}
		}
	}
	if total == 0 {
		return
	}

	if j.JobName = printable(j.JobName); j.JobName == "" {
		j.JobName = strconv.FormatInt(j.JobID, 10)
	}
	log := a.logger.With(telemetry.Job(j)...).With("event", Event, "owner", j.Owner, "repo", j.Repo)
	log.Warn("secret found in a job log",
		"job_name", j.JobName,
		"job_url", j.JobURL,
		"visibility", j.Visibility,
		"key", report.Object,
		"count", total,
		"findings", found[:min(len(found), maxEventFindings)],
	)

	if a.checkRuns == nil {
		return
	}
	// Anything but a visibility known to be closed gets no check run.
	if j.Visibility != "private" && j.Visibility != "internal" {
		log.Info("check run not written: the repository may be public", "visibility", j.Visibility)
		return
	}
	var written bool
	err := a.tracer.Do(ctx, "check run", func(ctx context.Context) (err error) {
		written, err = a.writeCheckRun(ctx, j, total, found)
		return err
	})
	switch {
	case err != nil:
		a.metrics.CheckRuns.WithLabelValues(metrics.CheckRunFailed).Inc()
		log.Error("check run not written", "error", err)
	case written:
		a.metrics.CheckRuns.WithLabelValues(metrics.CheckRunWritten).Inc()
		log.Info("check run written")
	default:
		log.Info("check run already written")
	}
}

// writeCheckRun gives j's commit its check run, and reports false when it has
// it already.
//
// shortcut: its two calls are not paced with the ones that read logs, and a
// refusal is not retried, since few jobs leak a secret; share capture's rate
// limiter if they ever slow it down.
func (a *Alerter) writeCheckRun(ctx context.Context, j queue.Job, total int, found []finding) (bool, error) {
	if j.HeadSHA == "" {
		return false, errors.New("the delivery named no commit")
	}
	rt, err := a.checkRuns.Transport(token.Target{InstallationID: j.InstallationID, Owner: j.Owner, Repo: j.Repo})
	if err != nil {
		return false, fmt.Errorf("getting a transport: %w", err)
	}
	base := strings.TrimSuffix(a.apiURL, "/") + "/"
	client, err := github.NewClient(github.WithTransport(rt), github.WithURLs(&base, &base))
	if err != nil {
		return false, fmt.Errorf("building the GitHub client: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, checkRunTimeout)
	defer cancel()

	name := "logbook / secrets in logs (" + j.JobName + ")"
	// Two jobs can share a name and a commit: the job's ID tells them apart.
	id := "job-" + strconv.FormatInt(j.JobID, 10)
	existing, _, err := client.Checks.ListCheckRunsForRef(ctx, j.Owner, j.Repo, j.HeadSHA, &github.ListCheckRunsOptions{
		CheckName: new(name), Filter: new("all"), ListOptions: github.ListOptions{PerPage: 100},
	})
	if err != nil {
		return false, fmt.Errorf("listing the commit's check runs: %w", err)
	}
	for _, run := range existing.CheckRuns {
		if run.GetExternalID() == id {
			return false, nil
		}
	}

	title, summary, err := describe(j, total, found)
	if err != nil {
		return false, err
	}
	opts := github.CreateCheckRunOptions{
		Name: name, HeadSHA: j.HeadSHA, ExternalID: &id,
		Status: new("completed"), Conclusion: new("neutral"),
		Output: &github.CheckRunOutput{Title: &title, Summary: &summary},
	}
	if j.JobURL != "" {
		opts.DetailsURL = &j.JobURL
	}
	if _, _, err := client.Checks.CreateCheckRun(ctx, j.Owner, j.Repo, opts); err != nil {
		return false, fmt.Errorf("creating the check run: %w", err)
	}
	return true, nil
}

// describe returns the title and the Markdown summary of j's check run. The
// texts in it that logbook did not write, a rule and a scanner's name, hold no
// character that ends a code span or a table cell.
func describe(j queue.Job, total int, found []finding) (title, summary string, err error) {
	title = "1 possible secret in this job's log"
	if total > 1 {
		title = strconv.Itoa(total) + " possible secrets in this job's log"
	}
	var b strings.Builder
	b.WriteString("This check blocks nothing. It says that the log of this job, which everyone who can read the repository can open, may show a secret.\n\n" +
		"1. Find the line")
	if j.JobURL != "" {
		b.WriteString(": open [the job](" + j.JobURL + "), then **View raw logs**")
	}
	b.WriteString(".\n2. If the secret is real, revoke it where it was issued, and replace it. Deleting the log is not enough: someone may have read it.\n" +
		"3. Stop the workflow from printing it.\n\n" +
		"| Scanner | Rule | Line of the raw log |\n| --- | --- | --- |\n")
	for _, f := range found {
		line := "not given"
		if f.Line > 0 {
			line = strconv.FormatInt(f.Line, 10)
		}
		fmt.Fprintf(&b, "| `%s` | `%s` | %s |\n", f.Scanner, f.Rule, line)
		if b.Len() > checkrun.MaxSummaryBytes {
			break
		}
	}
	summary, _, err = checkrun.Cut(b.String(), checkrun.MaxSummaryBytes, "\n\nThe list is longer than GitHub allows here.")
	if err != nil {
		return "", "", fmt.Errorf("describing the findings: %w", err)
	}
	return title, summary, nil
}

// printable replaces what a job's name can hide, such as a line break or a
// character that reverses the text after it.
func printable(name string) string {
	return strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return ' '
		}
		return r
	}, name)
}
