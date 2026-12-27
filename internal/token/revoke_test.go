package token

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// refuseAll is a GitHub that cannot be reached.
type refuseAll struct{}

func (refuseAll) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("no route to host")
}

// broker is github-sts and GitHub in memory, so a test can run on a clock of
// its own. It accepts each ServiceAccount token once, as github-sts does, and
// each GitHub token until it is revoked.
type broker struct {
	// answer, when set, takes the place of github-sts's own for the nth
	// exchange, from 1.
	answer func(n int) (status int, body string, err error)
	delay  time.Duration // before each answer
	grant  string

	mu      sync.Mutex
	shown   []string             // guarded by mu: ServiceAccount tokens, in order
	seen    map[string]bool      // guarded by mu: those used up
	live    map[string]bool      // guarded by mu: GitHub tokens
	revoked map[string]time.Time // guarded by mu
	replays int                  // guarded by mu
}

func newBroker() *broker {
	return &broker{grant: `{"actions":"read","metadata":"read"}`, seen: map[string]bool{}, live: map[string]bool{}, revoked: map[string]time.Time{}}
}

func (b *broker) RoundTrip(r *http.Request) (*http.Response, error) {
	time.Sleep(b.delay)
	b.mu.Lock()
	defer b.mu.Unlock()
	reply := func(status int, body string) (*http.Response, error) {
		return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
	}
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	switch {
	case r.URL.Path == "/sts/exchange":
		b.shown = append(b.shown, bearer)
		if b.answer != nil {
			if status, body, err := b.answer(len(b.shown)); err != nil {
				return nil, err
			} else if status != 0 {
				return reply(status, body)
			}
		}
		if b.seen[bearer] {
			b.replays++
			return reply(http.StatusConflict, `{"code":"replay_detected"}`)
		}
		b.seen[bearer] = true
		tok := fmt.Sprintf("ghs_secret_%d", len(b.shown))
		b.live[tok] = true
		return reply(http.StatusOK, fmt.Sprintf(`{"token":%q,"scope":%q,"expires_in":3600,"permissions":%s}`, tok, r.URL.Query().Get("scope"), b.grant))
	case !b.live[bearer]:
		return reply(http.StatusUnauthorized, `{"message":"Bad credentials"}`)
	case r.Method == http.MethodDelete && r.URL.Path == "/installation/token":
		delete(b.live, bearer)
		b.revoked[bearer] = time.Now()
		return reply(http.StatusNoContent, "")
	default:
		return reply(http.StatusOK, `{}`)
	}
}

// open returns how many GitHub tokens still work.
func (b *broker) open() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.live)
}

func (b *broker) source(t *testing.T, subjects *SubjectTokens, base http.RoundTripper, logs io.Writer) *STSSource {
	t.Helper()
	src, err := NewSTSSource(STSConfig{URL: "https://sts.example.com", Identity: "capture", Permission: ReadLogs, Subjects: subjects,
		APIURL: "https://api.github.com", Client: &http.Client{Transport: b, Timeout: 5 * time.Second}, Base: base, Logger: slog.New(slog.NewJSONHandler(logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// read sends one request for repo to GitHub, as reading a log does.
func read(ctx context.Context, src *STSSource, repo string) error {
	rt, err := src.Transport(Target{InstallationID: 42, Owner: "octo-org", Repo: repo})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/octo-org/"+repo, nil)
	if err != nil {
		return err
	}
	resp, err := rt.RoundTrip(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub answered %d", resp.StatusCode)
	}
	return nil
}

func TestSTSSource_ManyRepositoriesAtOnce(t *testing.T) {
	b := newBroker()
	src := b.source(t, writeSubjects(t, subjectNames(0, 20)...), b, io.Discard)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() {
			if err := read(t.Context(), src, fmt.Sprintf("repo-%d", i)); err != nil {
				t.Errorf("repository %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if b.replays != 0 {
		t.Errorf("github-sts saw %d tokens twice, want none", b.replays)
	}
	if err := read(t.Context(), src, "one-too-many"); !errors.Is(err, ErrNoUnusedToken) {
		t.Errorf("past the last unused token: got %v, want ErrNoUnusedToken", err)
	}
	src.Close(t.Context())
}

// A restarted container finds the files the one before it used.
func TestSTSSource_PassesOverATokenAlreadySeen(t *testing.T) {
	b := newBroker()
	names := subjectNames(0, 5)
	for _, name := range names[:3] {
		b.seen[name] = true
	}
	src := b.source(t, writeSubjects(t, names...), b, io.Discard)
	defer src.Close(t.Context())
	for _, repo := range []string{"a", "b"} {
		if err := read(t.Context(), src, repo); err != nil {
			t.Fatalf("repository %s: %v", repo, err)
		}
	}
	if !slices.Equal(b.shown, names) {
		t.Errorf("github-sts was shown %q, want each of %q once", b.shown, names)
	}
}

func TestSTSSource_ShowsATokenAgainOnlyWhenItWasNotUsed(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   string
		err    error
		again  bool
	}{
		{name: "no answer", err: errors.New("connection refused"), again: true},
		{name: "a 502", status: http.StatusBadGateway, body: `{"code":"upstream_error"}`, again: true},
		{name: "a proxy's 403", status: http.StatusForbidden, body: "Access denied", again: true},
		{name: "a policy's 403", status: http.StatusForbidden, body: `{"code":"policy_denied"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := newBroker()
			b.answer = func(n int) (int, string, error) {
				if n == 1 {
					return tt.status, tt.body, tt.err
				}
				return 0, "", nil
			}
			src := b.source(t, writeSubjects(t, subjectNames(0, 2)...), b, io.Discard)
			defer src.Close(t.Context())
			if err := read(t.Context(), src, "a"); err == nil || errors.Is(err, ErrNoUnusedToken) {
				t.Fatalf("got %v, want the refusal", err)
			}
			if err := read(t.Context(), src, "a"); err != nil {
				t.Fatalf("the second try: %v", err)
			}
			if again := b.shown[0] == b.shown[1]; again != tt.again {
				t.Errorf("github-sts was shown %q; the same token twice: %t, want %t", b.shown, again, tt.again)
			}
		})
	}
}

func TestSubjectTokens_RenewedFilesAreUnused(t *testing.T) {
	subjects := writeSubjects(t, subjectNames(0, 2)...)
	for gen := range 3 {
		renew(t, subjects, subjectNames(gen, 2))
		for range 2 {
			if tok, err := subjects.take(); err != nil || !strings.HasPrefix(tok, fmt.Sprintf("subject-%d-", gen)) {
				t.Fatalf("generation %d: got %q, %v", gen, tok, err)
			}
		}
		if _, err := subjects.take(); !errors.Is(err, ErrNoUnusedToken) {
			t.Fatalf("generation %d: got %v, want ErrNoUnusedToken", gen, err)
		}
	}
	if n := len(subjects.used); n != 2 {
		t.Errorf("%d used tokens are remembered, want only the 2 still in the folder", n)
	}
}

func renew(t *testing.T, subjects *SubjectTokens, contents []string) {
	t.Helper()
	for i, content := range contents {
		if err := os.WriteFile(filepath.Join(subjects.dir, fmt.Sprintf("token-%d", i)), []byte(content), 0o600); err != nil {
			t.Error(err)
		}
	}
}

func TestSTSSource_RevokesAMinuteAfterTheLastUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, logs := newBroker(), &bytes.Buffer{}
		src := b.source(t, writeSubjects(t, subjectNames(0, 5)...), b, logs)
		for range 5 {
			if err := read(t.Context(), src, "a"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(idleAfter - time.Second)
			if b.open() != 1 {
				t.Fatal("the token was revoked while it was in use")
			}
		}
		used := time.Now().Add(time.Second - idleAfter)
		time.Sleep(time.Second)
		synctest.Wait()
		if b.open() != 0 || len(b.shown) != 1 {
			t.Fatalf("got %d live tokens after %d exchanges, want 0 after 1", b.open(), len(b.shown))
		}
		if got := b.revoked["ghs_secret_1"].Sub(used); got != idleAfter {
			t.Errorf("revoked %s after the last use, want %s", got, idleAfter)
		}
		// The next log gets a token of its own, and a stop revokes it at once.
		if err := read(t.Context(), src, "a"); err != nil {
			t.Fatal(err)
		}
		src.Close(t.Context())
		if b.open() != 0 || len(b.revoked) != 2 {
			t.Errorf("after Close: %d live tokens and %d revoked, want 0 and 2", b.open(), len(b.revoked))
		}
		time.Sleep(time.Hour)
		if n := strings.Count(logs.String(), `"msg":"installation token revoked"`); n != 2 || strings.Contains(logs.String(), "ghs_secret") {
			t.Errorf("got %d revocation lines, want 2 and no token:\n%s", n, logs)
		}
	})
}

// The job that asked for a token stops waiting for it at a stop; the exchange
// does not.
func TestSTSSource_CloseWaitsForAnExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBroker()
		b.delay = 2 * time.Second
		src := b.source(t, writeSubjects(t, subjectNames(0, 1)...), b, io.Discard)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		if err := read(ctx, src, "a"); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want the end of the wait", err)
		}
		src.Close(t.Context())
		if b.open() != 0 || len(b.revoked) != 1 {
			t.Errorf("after Close: %d live tokens and %d revoked, want 0 and 1", b.open(), len(b.revoked))
		}
	})
}

func TestSTSSource_KeepsATokenItCouldNotReplace(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBroker()
		subjects := writeSubjects(t, subjectNames(0, 1)...)
		src := b.source(t, subjects, b, io.Discard)
		for range 3 {
			if err := read(t.Context(), src, "a"); err != nil {
				t.Fatal(err)
			}
			time.Sleep(5 * time.Minute)
		}
		if b.open() != 1 || len(b.shown) != 1 {
			t.Fatalf("got %d live tokens after %d exchanges, want 1 after 1", b.open(), len(b.shown))
		}
		renew(t, subjects, subjectNames(1, 1))
		time.Sleep(idleAfter)
		synctest.Wait()
		if b.open() != 0 {
			t.Error("the token outlived the renewal of the file that can replace it")
		}
		// And never past refreshBefore its expiry.
		if err := read(t.Context(), src, "a"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Hour - refreshBefore + idleAfter)
		synctest.Wait()
		if b.open() != 0 {
			t.Error("a token was kept to its expiry")
		}
	})
}

func TestSTSSource_AFailedRevocationIsOneWarning(t *testing.T) {
	b, logs := newBroker(), &bytes.Buffer{}
	b.grant = `{"actions":"read","contents":"write"}`
	src := b.source(t, writeSubjects(t, subjectNames(0, 2)...), refuseAll{}, logs)
	if _, err := src.Token(t.Context(), target); !errors.Is(err, ErrWiderGrant) || strings.Contains(err.Error(), "ghs_secret") {
		t.Fatalf("got %v, want ErrWiderGrant without the token", err)
	}
	var line map[string]any
	if err := json.Unmarshal(logs.Bytes(), &line); err != nil {
		t.Fatalf("got %q, want one line: %v", logs, err)
	}
	if line["level"] != "WARN" || line["repository"] != "octo-org/octo-repo" || strings.Contains(logs.String(), "ghs_secret") {
		t.Errorf("got %s, want a warning that names the repository and no token", logs)
	}
	// The same grant with GitHub in reach: the token is gone.
	src = b.source(t, writeSubjects(t, subjectNames(1, 1)...), b, io.Discard)
	if _, err := src.Token(t.Context(), target); !errors.Is(err, ErrWiderGrant) {
		t.Fatalf("got %v, want ErrWiderGrant", err)
	}
	if len(b.revoked) != 1 {
		t.Errorf("%d tokens granted too much were revoked, want 1", len(b.revoked))
	}
}

// Revoking must cost no log, and no wait when there is a file for each
// repository: 1,800 logs in an hour, with files renewed every 9 minutes.
func TestSTSSource_AnHourOfLoad(t *testing.T) {
	for _, tt := range []struct {
		files, repositories int
		wait                time.Duration // the longest a log may wait for a token
	}{
		{files: 20, repositories: 60, wait: 30*time.Minute - 1}, // capture then gives up
		{files: 60, repositories: 60},
	} {
		t.Run(fmt.Sprintf("%d files for %d repositories", tt.files, tt.repositories), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBroker()
				subjects := writeSubjects(t, subjectNames(0, tt.files)...)
				src := b.source(t, subjects, b, io.Discard)
				done := make(chan struct{})
				go func() {
					for gen := 1; ; gen++ {
						select {
						case <-time.After(9 * time.Minute):
							renew(t, subjects, subjectNames(gen, tt.files))
						case <-done:
							return
						}
					}
				}()
				rng := rand.New(rand.NewPCG(1, 2))
				var wg sync.WaitGroup
				var mu sync.Mutex
				var longest time.Duration
				for range 1800 {
					time.Sleep(time.Duration(rng.Float64() * float64(4*time.Second)))
					repo := fmt.Sprintf("repo-%d", rng.IntN(tt.repositories))
					wg.Go(func() {
						// As capture tries again.
						asked, delay := time.Now(), 10*time.Second
						for read(t.Context(), src, repo) != nil {
							time.Sleep(delay)
							delay = min(2*delay, 5*time.Minute)
						}
						mu.Lock()
						defer mu.Unlock()
						longest = max(longest, time.Since(asked))
					})
				}
				wg.Wait()
				close(done)
				t.Logf("%d exchanges, %d tokens revoked, longest wait %s", len(b.shown), len(b.revoked), longest)
				if longest > tt.wait || b.replays != 0 {
					t.Errorf("a log waited %s for a token, and %d tokens were shown twice; want at most %s and 0", longest, b.replays, tt.wait)
				}
				src.Close(t.Context())
				if b.open() != 0 {
					t.Errorf("%d GitHub tokens outlive the stop", b.open())
				}
			})
		})
	}
}
