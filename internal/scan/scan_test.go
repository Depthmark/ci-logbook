package scan

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"
)

const (
	secret  = "ghp_doNotKeepMe0123456789012345678901234"
	key     = "ops/v1/github.com/11/22/2026/12/run-33.1/job-44/log.raw.gz"
	digest  = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	logText = "one\ntwo token=" + secret + "\nthree\n"
)

// oneFinding is a scanner that leaks the secret in every field it can.
const oneFinding = `{"$schema":"x","version":"2.1.0","runs":[{"tool":{"driver":{"name":"fake","version":"v8.0.0"}},"results":[{
	"ruleId":"github-pat","message":{"text":"found ` + secret + `"},
	"locations":[{"physicalLocation":{"artifactLocation":{"uri":"/spool/x.log"},"region":{"startLine":2,"snippet":{"text":"` + secret + `"}}}}],
	"partialFingerprints":{"f":"` + secret + `"}}]}]}`

func sarifOf(results string) string {
	return `{"version":"2.1.0","runs":[{"results":` + results + `}]}`
}

// store holds one log, logText unless log is set, compressed as a sink does.
type store struct {
	err error
	log string
}

func (s store) Open(_ context.Context, k string) (io.ReadCloser, error) {
	if s.err != nil {
		return nil, s.err
	}
	if k != key {
		return nil, fmt.Errorf("no object %s", k)
	}
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	_, _ = io.WriteString(z, cmp.Or(s.log, logText))
	_ = z.Close()
	return io.NopCloser(&b), nil
}

type fixture struct {
	pool  *Pool
	spool string
	// results is each scanner's folder.
	results []string
}

func newConfig(t *testing.T, names ...string) Config {
	t.Helper()
	cfg := Config{SpoolDir: t.TempDir(), Timeout: time.Minute}
	for _, n := range names {
		cfg.Scanners = append(cfg.Scanners, Scanner{Name: n, Version: "1.2.3", Image: "example.com/" + n + digest, ResultsDir: t.TempDir()})
	}
	return cfg
}

func newFixture(t *testing.T, names ...string) *fixture {
	t.Helper()
	cfg := newConfig(t, names...)
	f := &fixture{spool: cfg.SpoolDir}
	for _, s := range cfg.Scanners {
		f.results = append(f.results, s.ResultsDir)
	}
	var err error
	if f.pool, err = New(cfg, store{}); err != nil {
		t.Fatalf("New: %v", err)
	}
	return f
}

// answer plays scanner i for the test's length, as the loop of the contract:
// for each new log it calls reply, which returns the extension and content of
// the answer, or no extension for none.
func (f *fixture) answer(t *testing.T, i int, reply func(log []byte) (ext, content string)) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		seen := map[string]bool{}
		for {
			logs, _ := filepath.Glob(filepath.Join(f.spool, "*.log"))
			for _, p := range logs {
				id := strings.TrimSuffix(filepath.Base(p), ".log")
				if seen[id] {
					continue
				}
				seen[id] = true
				content, err := os.ReadFile(p)
				if err != nil {
					t.Errorf("the scanner cannot read the log: %v", err)
				}
				ext, answer := reply(content)
				if ext == "" {
					continue
				}
				tmp := filepath.Join(f.results[i], id+".tmp")
				if err := errors.Join(os.WriteFile(tmp, []byte(answer), 0o600), os.Rename(tmp, filepath.Join(f.results[i], id+ext))); err != nil {
					t.Errorf("the scanner cannot answer: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
}

// requireEmpty fails when a folder still holds a file.
func (f *fixture) requireEmpty(t *testing.T) {
	t.Helper()
	for _, dir := range append([]string{f.spool}, f.results...) {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Errorf("%s still holds %v", dir, entries)
		}
	}
}

func TestScan_Statuses(t *testing.T) {
	tests := []struct {
		name     string
		ext      string
		answer   string
		status   Status
		reason   Reason
		findings []Finding
		err      string
	}{
		{name: "a finding, and only its rule and line", ext: ".sarif", answer: oneFinding, status: StatusOK, findings: []Finding{{Rule: "github-pat", Line: 2}}},
		{name: "no finding", ext: ".sarif", answer: sarifOf(`[]`), status: StatusOK},
		{name: "findings without a line", ext: ".sarif", status: StatusOK,
			answer:   sarifOf(`[{"ruleId":"a"},{"ruleId":"b","locations":[]},{"ruleId":"c","locations":[{"physicalLocation":{"region":{"startLine":0}}}]},{"ruleId":"d","locations":[{"physicalLocation":{"region":{"startLine":-3}}}]}]`),
			findings: []Finding{{Rule: "a"}, {Rule: "b"}, {Rule: "c"}, {Rule: "d"}}},
		{name: "rule IDs that are none", ext: ".sarif", status: StatusOK,
			answer:   sarifOf(`[{"ruleId":"` + strings.Repeat("a", 129) + `"},{"ruleId":"a|b\n"},{}]`),
			findings: []Finding{{Rule: "unknown"}, {Rule: "unknown"}, {Rule: "unknown"}}},
		{name: "two runs", ext: ".sarif", status: StatusOK,
			answer:   `{"version":"2.1.0","runs":[{"results":[{"ruleId":"a"}]},{"results":[{"ruleId":"b"}]}]}`,
			findings: []Finding{{Rule: "a"}, {Rule: "b"}}},
		{name: "the scanner failed", ext: ".failed", answer: secret, status: StatusFailed, reason: ReasonScanner, err: "could not scan"},
		{name: "the scanner failed without a word", ext: ".failed", status: StatusFailed, reason: ReasonScanner, err: "could not scan"},
		{name: "the scanner ran out of time", ext: ".failed", answer: "timeout\n", status: StatusTimeout, reason: ReasonTimeout, err: "ran out of time"},
		{name: "a long story that starts with timeout", ext: ".failed", answer: "timeout" + strings.Repeat(" ", 20), status: StatusFailed, reason: ReasonScanner, err: "could not scan"},
		{name: "no answer", status: StatusTimeout, reason: ReasonTimeout, err: "in time"},
		{name: "not JSON", ext: ".sarif", answer: secret, status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "an empty file", ext: ".sarif", status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "a line that is a secret", ext: ".sarif", answer: sarifOf(`[{"ruleId":"a","locations":[{"physicalLocation":{"region":{"startLine":"` + secret + `"}}}]}]`), status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "another version", ext: ".sarif", answer: `{"version":"1.0.0","runs":[{"results":[]}]}`, status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "no run", ext: ".sarif", answer: `{"version":"2.1.0","runs":[]}`, status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "a run that scanned nothing", ext: ".sarif", answer: sarifOf(`null`), status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "a run without results", ext: ".sarif", answer: `{"version":"2.1.0","runs":[{}]}`, status: StatusFailed, reason: ReasonAnswer, err: "not a SARIF"},
		{name: "an answer over the limit", ext: ".sarif", answer: sarifOf(`[]`) + strings.Repeat(" ", maxSARIFBytes), status: StatusFailed, reason: ReasonAnswer, err: "over 16777216 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t, "fake")
				f.answer(t, 0, func(log []byte) (string, string) {
					if string(log) != logText {
						t.Errorf("the scanner read %q, want the decompressed log", log)
					}
					return tt.ext, tt.answer
				})
				report, err := f.pool.Scan(t.Context(), t.Context(), key)
				if err != nil {
					t.Fatalf("Scan: %v", err)
				}
				if report.Object != key || len(report.Results) != 1 {
					t.Fatalf("got %+v, want one result about %s", report, key)
				}
				got := report.Results[0]
				if got.Scanner != "fake" || got.Version != "1.2.3" || got.Image != "example.com/fake"+digest {
					t.Errorf("got scanner %q %q %q, want what the settings say", got.Scanner, got.Version, got.Image)
				}
				if got.Status != tt.status || got.Reason != tt.reason || !slices.Equal(got.Findings, tt.findings) {
					t.Errorf("got %s %q %v, want %s %q %v", got.Status, got.Reason, got.Findings, tt.status, tt.reason, tt.findings)
				}
				if report.Bytes != int64(len(logText)) {
					t.Errorf("got a log of %d bytes, want %d", report.Bytes, len(logText))
				}
				if (got.Err == nil) != (tt.err == "") || got.Err != nil && !strings.Contains(got.Err.Error(), tt.err) {
					t.Errorf("got error %v, want %q", got.Err, tt.err)
				}
				if strings.Contains(fmt.Sprintf("%+v %v", report, got.Err), "doNotKeepMe") {
					t.Errorf("the report holds the secret: %+v", report)
				}
				f.requireEmpty(t)
			})
		})
	}
}

func TestScan_NoScannerIsNone(t *testing.T) {
	p, err := New(Config{}, store{err: errors.New("read")})
	if err != nil {
		t.Fatal(err)
	}
	report, err := p.Scan(t.Context(), t.Context(), key)
	if err != nil || len(report.Results) != 1 || report.Results[0].Status != StatusNone || report.Results[0].Err != nil {
		t.Fatalf("got %+v, %v, want one result with status none", report, err)
	}
}

func TestScan_EachScannerHasItsOwnStatus(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "good", "broken", "silent")
		f.answer(t, 0, func([]byte) (string, string) { return ".sarif", oneFinding })
		f.answer(t, 1, func([]byte) (string, string) { return ".failed", "" })
		began := time.Now()
		report, err := f.pool.Scan(t.Context(), t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		var got []Status
		for _, r := range report.Results {
			got = append(got, r.Status)
		}
		if want := []Status{StatusOK, StatusFailed, StatusTimeout}; !slices.Equal(got, want) {
			t.Errorf("got %v, want %v", got, want)
		}
		if took := time.Since(began); took != time.Minute {
			t.Errorf("took %s, want the timeout of 1m", took)
		}
		f.requireEmpty(t)
	})
}

func TestScan_TheLogIsPrivateAndAppearsWhole(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "fake")
		f.answer(t, 0, func([]byte) (string, string) {
			logs, _ := filepath.Glob(filepath.Join(f.spool, "*"))
			if len(logs) != 1 {
				t.Errorf("the spool holds %v, want the log alone", logs)
			}
			info, err := os.Stat(logs[0])
			if err != nil || info.Mode().Perm() != 0o600 {
				t.Errorf("got mode %v, %v, want 0600", info.Mode(), err)
			}
			return ".sarif", sarifOf(`[]`)
		})
		if _, err := f.pool.Scan(t.Context(), t.Context(), key); err != nil {
			t.Fatal(err)
		}
	})
}

func TestScan_OneLogAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "fake")
		f.answer(t, 0, func([]byte) (string, string) {
			if logs, _ := filepath.Glob(filepath.Join(f.spool, "*.log")); len(logs) != 1 {
				t.Errorf("the spool holds %d logs, want 1", len(logs))
			}
			time.Sleep(40 * time.Second) // under the timeout, twice that is over
			return ".sarif", sarifOf(`[]`)
		})
		var wg sync.WaitGroup
		var mu sync.Mutex
		var waited []time.Duration
		for range 5 {
			wg.Go(func() {
				report, err := f.pool.Scan(t.Context(), t.Context(), key)
				if err != nil || report.Results[0].Status != StatusOK {
					t.Errorf("got %+v, %v: waiting for a turn must not count", report, err)
				}
				mu.Lock()
				defer mu.Unlock()
				waited = append(waited, report.Waited)
				if took := report.Results[0].Took; took < 40*time.Second || took > report.Took {
					t.Errorf("the scanner took %s of %s, want its 40s", took, report.Took)
				}
				if report.Took < 40*time.Second || report.Took > 41*time.Second {
					t.Errorf("the scan took %s, want the scanner's 40s", report.Took)
				}
			})
		}
		wg.Wait()
		slices.Sort(waited)
		for i, got := range waited {
			if turn := time.Duration(i) * 40 * time.Second; got < turn || got > turn+5*time.Second {
				t.Errorf("log %d waited %s, want about %s", i, got, turn)
			}
		}
		f.requireEmpty(t)
	})
}

func TestScan_FullBacklogScansNothingAtOnce(t *testing.T) {
	f := newFixture(t, "fake")
	for range maxWaiting {
		f.pool.waiting <- struct{}{}
	}
	report, err := f.pool.Scan(t.Context(), t.Context(), key)
	if err != nil || report.Results[0].Status != StatusFailed || !errors.Is(report.Results[0].Err, errBacklog) || report.Results[0].Reason != ReasonBacklog || report.Bytes != 0 {
		t.Fatalf("got %+v, %v, want failed for the backlog", report, err)
	}
}

func TestScan_Stop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "silent")
		wait, stopWaiting := context.WithCancel(t.Context())
		ctx, stop := context.WithCancel(t.Context())
		var wg sync.WaitGroup
		for range 2 { // one has its turn, one waits for it
			wg.Go(func() {
				report, err := f.pool.Scan(wait, ctx, key)
				if err != nil || report.Results[0].Status != StatusFailed || !errors.Is(report.Results[0].Err, errStopped) || report.Results[0].Reason != ReasonStopped {
					t.Errorf("got %+v, %v, want failed for the stop", report, err)
				}
			})
		}
		synctest.Wait()
		if waiting, scanning := f.pool.Backlog(); waiting != 1 || scanning != 1 {
			t.Errorf("got %d waiting and %d being scanned, want 1 and 1", waiting, scanning)
		}
		began := time.Now()
		stopWaiting()
		synctest.Wait()
		if len(f.pool.waiting) != 1 {
			t.Errorf("%d scans are left after the stop, want the one under way", len(f.pool.waiting))
		}
		stop()
		wg.Wait()
		if took := time.Since(began); took != 0 {
			t.Errorf("the stop took %s", took)
		}
		f.requireEmpty(t)
	})
}

func TestScan_StoredLogThatCannotBeRead(t *testing.T) {
	f := newFixture(t, "fake")
	f.pool.store = store{err: os.ErrPermission}
	report, err := f.pool.Scan(t.Context(), t.Context(), key)
	if err != nil || report.Results[0].Status != StatusFailed || !errors.Is(report.Results[0].Err, os.ErrPermission) || report.Results[0].Reason != ReasonCopy {
		t.Fatalf("got %+v, %v, want failed", report, err)
	}
	f.requireEmpty(t)
}

func TestScan_AnAnswerThatIsNoFile(t *testing.T) {
	for name, place := range map[string]func(t *testing.T, at string) error{
		"a link out of the folder": func(t *testing.T, at string) error {
			outside := filepath.Join(t.TempDir(), "private-key.pem")
			return errors.Join(os.WriteFile(outside, []byte(sarifOf(`[]`)), 0o600), os.Symlink(outside, at))
		},
		// Opening a pipe nobody writes to never returns.
		"a pipe": func(_ *testing.T, at string) error { return syscall.Mkfifo(at, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				f := newFixture(t, "fake")
				f.answer(t, 0, func([]byte) (string, string) {
					logs, _ := filepath.Glob(filepath.Join(f.spool, "*.log"))
					id := strings.TrimSuffix(filepath.Base(logs[0]), ".log")
					if err := place(t, filepath.Join(f.results[0], id+".sarif")); err != nil {
						t.Error(err)
					}
					return "", ""
				})
				report, err := f.pool.Scan(t.Context(), t.Context(), key)
				if err != nil || report.Results[0].Status != StatusFailed {
					t.Fatalf("got %+v, %v, want failed", report, err)
				}
				f.requireEmpty(t)
			})
		})
	}
}

func TestNew_RemovesWhatAnEarlierProcessLeftAndNothingElse(t *testing.T) {
	cfg := newConfig(t, "fake")
	id := "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for _, p := range []string{
		filepath.Join(cfg.SpoolDir, id+".log"), filepath.Join(cfg.SpoolDir, id+".tmp"),
		filepath.Join(cfg.Scanners[0].ResultsDir, id+".sarif"), filepath.Join(cfg.Scanners[0].ResultsDir, id+".failed"), filepath.Join(cfg.Scanners[0].ResultsDir, id+".tmp"),
		filepath.Join(cfg.SpoolDir, "notes.log"),
	} {
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := New(cfg, store{}); err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, dir := range []string{cfg.SpoolDir, cfg.Scanners[0].ResultsDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			left = append(left, e.Name())
		}
	}
	if !slices.Equal(left, []string{"notes.log"}) {
		t.Errorf("got %v, want only the file that is not logbook's", left)
	}
}

func TestNew_Rejected(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Config)
		want   string
	}{
		{name: "no spool", change: func(c *Config) { c.SpoolDir = "" }, want: "spool_dir is required"},
		{name: "relative spool", change: func(c *Config) { c.SpoolDir = "spool" }, want: `(got "spool")`},
		{name: "missing spool", change: func(c *Config) { c.SpoolDir = filepath.Join(c.SpoolDir, "none") }, want: "spool_dir: "},
		{name: "no timeout", change: func(c *Config) { c.Timeout = 0 }, want: "timeout must be between 1s and 1h0m0s"},
		{name: "long timeout", change: func(c *Config) { c.Timeout = 2 * time.Hour }, want: "timeout must be"},
		{name: "no name", change: func(c *Config) { c.Scanners[1].Name = "" }, want: "scanners[1].name must match"},
		{name: "one name twice", change: func(c *Config) { c.Scanners[1].Name = "a" }, want: `scanners[1].name "a" is taken`},
		{name: "no version", change: func(c *Config) { c.Scanners[0].Version = "" }, want: "scanners[0].version is required"},
		{name: "image by tag", change: func(c *Config) { c.Scanners[0].Image = "example.com/a:1.2.3" }, want: "scanners[0].image must end with an @sha256: digest"},
		{name: "short digest", change: func(c *Config) { c.Scanners[0].Image = "example.com/a@sha256:0123" }, want: "scanners[0].image"},
		{name: "no results folder", change: func(c *Config) { c.Scanners[0].ResultsDir = "" }, want: "scanners[0].results_dir is required"},
		{name: "missing results folder", change: func(c *Config) { c.Scanners[1].ResultsDir = filepath.Join(c.SpoolDir, "none") }, want: "scanners[1].results_dir: "},
		{name: "one results folder twice", change: func(c *Config) { c.Scanners[1].ResultsDir = c.Scanners[0].ResultsDir + "/" }, want: "is also scanners[0].results_dir"},
		{name: "results in the spool", change: func(c *Config) { c.Scanners[0].ResultsDir = c.SpoolDir }, want: "is also spool_dir"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newConfig(t, "a", "b")
			tt.change(&cfg)
			if _, err := New(cfg, store{}); err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want it to say %q", err, tt.want)
			}
		})
	}
	if _, err := New(Config{}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("without a store: got %v, want ErrInvalidConfig", err)
	}
}

func TestNew_ReadOnlyFolder(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes anywhere: run as another user")
	}
	cfg := newConfig(t, "fake")
	if err := os.Chmod(cfg.Scanners[0].ResultsDir, 0o500); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, store{}); !errors.Is(err, os.ErrPermission) || !strings.Contains(err.Error(), "scanners[0].results_dir") {
		t.Fatalf("got %v, want the folder's setting named", err)
	}
}
