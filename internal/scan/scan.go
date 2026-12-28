// Package scan hands each stored log to the secret scanners the operator
// configured, and keeps from their answers the rule and the line of each
// finding, never a secret. A scanner is a container that shares two folders
// with logbook and nothing else: spec/scanner-v1.md is the contract. This
// package starts no process and imports no scanner.
package scan

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

const (
	// pollEvery is how often the results folders are looked at.
	pollEvery = 200 * time.Millisecond
	// maxWaiting is how many logs wait for their scan. Past it, a log is not
	// scanned, so that slow scanners never hold up storage (concurrency/5).
	maxWaiting = 1000

	minTimeout = time.Second
	maxTimeout = time.Hour
)

// Status is how a scan ended. Its values are part of the evidence, so they
// never change meaning.
type Status string

// The statuses of a scan.
const (
	// StatusOK is a log the scanner read whole, with or without findings.
	StatusOK Status = "ok"
	// StatusFailed is a log that was not scanned, or an answer that cannot be
	// read.
	StatusFailed Status = "failed"
	// StatusTimeout is a scanner that gave no answer in time.
	StatusTimeout Status = "timeout"
	// StatusNone is a log stored while no scanner is configured.
	StatusNone Status = "none"
)

// Reason is why a log was not scanned. Its values label a metric, so there are
// no others than these.
type Reason string

// The reasons. No scanner got the log in the first three.
const (
	// ReasonBacklog is a log that came while maxWaiting others waited.
	ReasonBacklog Reason = "backlog"
	// ReasonStopped is a scan that logbook's own stop cut short.
	ReasonStopped Reason = "stopped"
	// ReasonCopy is a log that could not be copied for the scanners.
	ReasonCopy Reason = "copy_failed"
	// ReasonTimeout is a scan that ran out of time.
	ReasonTimeout Reason = "timeout"
	// ReasonScanner is a scanner that said it failed.
	ReasonScanner Reason = "scanner_failed"
	// ReasonAnswer is an answer that cannot be read.
	ReasonAnswer Reason = "bad_answer"
)

// Reasons returns every Reason.
func Reasons() []Reason {
	return []Reason{ReasonBacklog, ReasonStopped, ReasonCopy, ReasonTimeout, ReasonScanner, ReasonAnswer}
}

var (
	// ErrInvalidConfig marks a Config New refuses.
	ErrInvalidConfig = errors.New("invalid scan configuration")

	errStopped = errors.New("logbook stopped before the scan ended")
	errBacklog = fmt.Errorf("over %d logs wait for a scan", maxWaiting)
	errScanner = errors.New("the scanner could not scan the log: its container's log says why")
	errNoReply = errors.New("the scanner gave no answer in time")
	errTooSlow = errors.New("the scanner ran out of time")
)

// Scanner is one configured scanner.
type Scanner struct {
	// Name is the operator's name for it.
	Name string
	// Version is written by the operator, since scanners misreport theirs.
	Version string
	// Image is the reference its container runs, with its @sha256: digest.
	Image string
	// ResultsDir is the folder this scanner alone writes its answers to.
	ResultsDir string
}

// Config is the scanners and the folder they read logs from. No scanner is a
// valid Config, whose other fields then mean nothing.
type Config struct {
	SpoolDir string
	// Timeout bounds one log's scan, by all scanners at once.
	Timeout time.Duration
	// Decode has the scanners read what a log hides as hex or as numbers.
	Decode   bool
	Scanners []Scanner
}

var (
	namePattern    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	versionPattern = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	imagePattern   = regexp.MustCompile(`^[^\s@]{1,512}@sha256:[0-9a-f]{64}$`)
)

// Validate checks everything but the folders themselves. Its errors start
// with the name of the setting, for the caller to complete.
func (c Config) Validate() error {
	if len(c.Scanners) == 0 {
		return nil
	}
	switch {
	case !filepath.IsAbs(c.SpoolDir):
		return fmt.Errorf("spool_dir is required with a scanner: the absolute path of the folder scanners read logs from (got %q)", c.SpoolDir)
	case c.Timeout < minTimeout || c.Timeout > maxTimeout:
		return fmt.Errorf("timeout must be between %s and %s (got %s)", minTimeout, maxTimeout, c.Timeout)
	}
	names := make(map[string]bool)
	folders := map[string]string{filepath.Clean(c.SpoolDir): "spool_dir"}
	for i, s := range c.Scanners {
		at := fmt.Sprintf("scanners[%d]", i)
		switch {
		case !namePattern.MatchString(s.Name):
			return fmt.Errorf("%s.name must match %s (got %q)", at, namePattern, s.Name)
		case names[s.Name]:
			return fmt.Errorf("%s.name %q is taken by another scanner", at, s.Name)
		case !versionPattern.MatchString(s.Version):
			return fmt.Errorf("%s.version is required and must match %s (got %q)", at, versionPattern, s.Version)
		case !imagePattern.MatchString(s.Image):
			return fmt.Errorf("%s.image must end with an @sha256: digest (got %q)", at, s.Image)
		case !filepath.IsAbs(s.ResultsDir):
			return fmt.Errorf("%s.results_dir is required: an absolute path (got %q)", at, s.ResultsDir)
		case folders[filepath.Clean(s.ResultsDir)] != "":
			return fmt.Errorf("%s.results_dir %q is also %s: each scanner needs its own", at, s.ResultsDir, folders[filepath.Clean(s.ResultsDir)])
		}
		names[s.Name] = true
		folders[filepath.Clean(s.ResultsDir)] = at + ".results_dir"
	}
	return nil
}

// Opener is the part of sink.Sink a Pool uses.
type Opener interface {
	Open(ctx context.Context, key string) (io.ReadCloser, error)
}

// Report is what every scanner said of one stored log. It holds no part of
// the log.
type Report struct {
	// Object is the key of the log.
	Object string
	// Results has one entry per scanner, in the order of the configuration,
	// or one entry with StatusNone.
	Results []Result
	// Waited is how long the log waited for its turn, and Took how long its
	// scan then lasted.
	Waited, Took time.Duration
	// Bytes is the size of the log the scanners got, without its decoded text,
	// or 0 when they got none.
	Bytes int64
}

// Result is one scanner's answer.
type Result struct {
	Scanner  string
	Version  string
	Image    string
	Status   Status
	Findings []Finding
	// Took is how long after the start of the scan it came.
	Took time.Duration
	// Reason and Err are why Status is not StatusOK or StatusNone.
	Reason Reason
	Err    error
}

func (r *Result) fail(reason Reason, err error) {
	r.Status, r.Reason, r.Err = StatusFailed, reason, err
	if reason == ReasonTimeout {
		r.Status = StatusTimeout
	}
}

// Finding is one secret a scanner found.
type Finding struct {
	// Rule is the scanner's name for the kind of secret.
	Rule string
	// Line is where it is in the log, from 1, or 0 when the scanner did not
	// say.
	Line int64
}

// Pool passes logs to the scanners, one log at a time: a scanner reads one
// after the other, so a log's timeout starts when its turn comes, and one
// decompressed log is on disk at most. It is safe for concurrent use, and no
// other process may use its folders.
type Pool struct {
	store    Opener
	spool    *os.Root
	timeout  time.Duration
	decode   bool
	scanners []scanner
	waiting  chan struct{}
	turn     chan struct{}
}

type scanner struct {
	Scanner
	results *os.Root
}

// New returns the Pool cfg describes, which reads logs from store. It removes
// what an earlier process left in the folders, and refuses a folder it cannot
// write to, naming the setting.
func New(cfg Config, store Opener) (*Pool, error) {
	if store == nil {
		return nil, fmt.Errorf("%w: the store is nil", ErrInvalidConfig)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	p := &Pool{store: store, timeout: cfg.Timeout, decode: cfg.Decode, waiting: make(chan struct{}, maxWaiting), turn: make(chan struct{}, 1)}
	if len(cfg.Scanners) == 0 {
		return p, nil
	}
	var err error
	if p.spool, err = openFolder(cfg.SpoolDir); err != nil {
		return nil, fmt.Errorf("spool_dir: %w", err)
	}
	for i, s := range cfg.Scanners {
		results, err := openFolder(s.ResultsDir)
		if err != nil {
			return nil, fmt.Errorf("scanners[%d].results_dir: %w", i, err)
		}
		p.scanners = append(p.scanners, scanner{Scanner: s, results: results})
	}
	return p, nil
}

func openFolder(dir string) (*os.Root, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	probe := rand.Text() + ".tmp"
	if err := root.WriteFile(probe, nil, 0o600); err != nil {
		return nil, err
	}
	return root, sweep(root)
}

// ownFile matches the names of the contract, whose id is a rand.Text, so that
// a folder set by mistake loses nothing else.
var ownFile = regexp.MustCompile(`^[A-Z2-7]{26}\.(log|tmp|sarif|failed)$`)

// sweep removes every log and answer in root.
func sweep(root *os.Root) error {
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range entries {
		if !ownFile.MatchString(e.Name()) {
			continue
		}
		if err := root.Remove(e.Name()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Backlog returns how many logs wait for their turn, and how many are being
// scanned: 0 or 1.
func (p *Pool) Backlog() (waiting, scanning int) {
	scanning = len(p.turn)
	// The two are read one after the other, while logs come and go.
	return max(len(p.waiting)-scanning, 0), scanning
}

// Scan has every scanner read the log stored under key. It waits for its turn
// until wait ends, then for the answers until ctx ends or the timeout has
// passed. A scan that fails says so in the Report; the error is for a folder
// that still holds a log or an answer.
func (p *Pool) Scan(wait, ctx context.Context, key string) (Report, error) {
	report := Report{Object: key}
	asked := time.Now()
	if len(p.scanners) == 0 {
		report.Results = []Result{{Status: StatusNone}}
		return report, nil
	}
	for _, s := range p.scanners {
		report.Results = append(report.Results, Result{Scanner: s.Name, Version: s.Version, Image: s.Image})
	}
	select {
	case p.waiting <- struct{}{}:
		defer func() { <-p.waiting }()
	default:
		report.end(ReasonBacklog, errBacklog)
		return report, nil
	}
	select {
	case p.turn <- struct{}{}:
		defer func() { <-p.turn }()
		report.Waited = time.Since(asked)
	case <-wait.Done():
		report.Waited = time.Since(asked)
		report.end(ReasonStopped, errStopped)
		return report, nil
	}
	started := time.Now()

	id := rand.Text()
	size, err := p.put(ctx, id, key)
	switch {
	case err == nil:
		report.Bytes = size
		p.collect(ctx, id, &report)
	case ctx.Err() != nil:
		report.end(ReasonStopped, errStopped)
	default:
		report.end(ReasonCopy, fmt.Errorf("copying the log for the scanners: %w", err))
	}
	report.Took = time.Since(started)
	// The log goes first: a scanner that is still reading then drops its
	// answer. One that answers in between is swept by the next scan.
	errs := []error{sweep(p.spool)}
	for _, s := range p.scanners {
		errs = append(errs, sweep(s.results))
	}
	return report, errors.Join(errs...)
}

// end says why every scanner that has no status yet did not scan the log.
func (r *Report) end(reason Reason, err error) {
	for i := range r.Results {
		if r.Results[i].Status == "" {
			r.Results[i].fail(reason, err)
		}
	}
}

// put writes the decompressed log to the spool, decoded when p says so. It
// appears there whole. put returns the size of the log.
func (p *Pool) put(ctx context.Context, id, key string) (int64, error) {
	stored, err := p.store.Open(ctx, key)
	if err != nil {
		return 0, err
	}
	defer func() { _ = stored.Close() }()
	log, err := gzip.NewReader(stored)
	if err != nil {
		return 0, err
	}
	f, err := p.spool.OpenFile(id+".tmp", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, err
	}
	write := io.Copy
	if p.decode {
		write = decode
	}
	size, err := write(f, untilDone{ctx, log})
	if err != nil {
		_ = f.Close()
		return 0, err
	}
	if err := f.Close(); err != nil {
		return 0, err
	}
	return size, p.spool.Rename(id+".tmp", id+".log")
}

// untilDone is a reader that stops when ctx ends.
type untilDone struct {
	ctx context.Context
	io.Reader
}

func (r untilDone) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}

// collect waits for each scanner's answer about id.
func (p *Pool) collect(ctx context.Context, id string, report *Report) {
	ctx, cancel := context.WithTimeoutCause(ctx, p.timeout, errNoReply)
	defer cancel()
	started := time.Now()
	poll := time.NewTicker(pollEvery)
	defer poll.Stop()
	for {
		left := 0
		for i, s := range p.scanners {
			r := &report.Results[i]
			if r.Status != "" {
				continue
			}
			if r.Took = time.Since(started); !r.read(s.results, id) {
				left++
			}
		}
		if left == 0 {
			return
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
			if errors.Is(context.Cause(ctx), errNoReply) {
				report.end(ReasonTimeout, errNoReply)
			}
			report.end(ReasonStopped, errStopped)
			return
		}
	}
}

// read completes r with the answer about id, if it is in results.
func (r *Result) read(results *os.Root, id string) bool {
	if info, err := results.Lstat(id + ".failed"); err == nil {
		if saysTimeout(results, info) {
			r.fail(ReasonTimeout, errTooSlow)
		} else {
			r.fail(ReasonScanner, errScanner)
		}
		return true
	}
	name := id + ".sarif"
	info, err := results.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false
	}
	if err == nil && !info.Mode().IsRegular() {
		err = fmt.Errorf("%s is not a file", name)
	}
	if err == nil {
		r.Findings, err = readSARIF(results, name)
	}
	if err != nil {
		r.fail(ReasonAnswer, fmt.Errorf("reading the answer: %w", err))
		return true
	}
	r.Status = StatusOK
	return true
}

// saysTimeout reports whether a .failed file holds the one word the contract
// gives a meaning. Any other content is ignored: it can be the secret.
func saysTimeout(results *os.Root, info fs.FileInfo) bool {
	if !info.Mode().IsRegular() || info.Size() > 16 {
		return false
	}
	said, err := results.ReadFile(info.Name())
	return err == nil && string(bytes.TrimSpace(said)) == string(ReasonTimeout)
}
