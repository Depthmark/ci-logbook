package token

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
)

const (
	subjectToken = "eyJhbGciOiJSUzI1NiJ9.k8s-service-account.sig"
	stsToken     = "ghs_sts_token_for_tests"
)

// fakeSTS answers GET /sts/exchange as github-sts does.
type fakeSTS struct {
	server    *httptest.Server
	exchanges atomic.Int32

	mu      sync.Mutex
	queries []string // guarded by mu
	auth    []string // guarded by mu
	answer  func(w http.ResponseWriter, r *http.Request)
}

func newFakeSTS(t *testing.T, answer func(w http.ResponseWriter, r *http.Request)) *fakeSTS {
	t.Helper()
	f := &fakeSTS{answer: answer}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /sts/exchange", func(w http.ResponseWriter, r *http.Request) {
		f.exchanges.Add(1)
		f.mu.Lock()
		f.queries = append(f.queries, r.URL.RawQuery)
		f.auth = append(f.auth, r.Header.Get("Authorization"))
		answer := f.answer
		f.mu.Unlock()
		answer(w, r)
	})
	mux.HandleFunc("GET /elsewhere", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/sts/exchange?"+r.URL.RawQuery, http.StatusFound)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func granted(perms map[string]string, expiresIn int) func(http.ResponseWriter, *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		body := map[string]any{"token": stsToken, "scope": r.URL.Query().Get("scope"), "app": "logbook", "identity": "capture", "permissions": perms}
		if expiresIn > 0 {
			body["expires_in"] = expiresIn
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(body)
	}
}

var readGrant = map[string]string{"actions": "read", "metadata": "read"}

// writeSubjects returns the SubjectTokens of a folder that holds contents, one
// file each, beside the folder Kubernetes keeps in a projected volume.
func writeSubjects(t *testing.T, contents ...string) *SubjectTokens {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "..data"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i, content := range contents {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("token-%d", i)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	subjects, err := NewSubjectTokens(dir)
	if err != nil {
		t.Fatal(err)
	}
	return subjects
}

// subjectNames returns n ServiceAccount tokens for tests, of generation gen.
func subjectNames(gen, n int) []string {
	names := make([]string, n)
	for i := range names {
		names[i] = fmt.Sprintf("subject-%d-%d", gen, i)
	}
	return names
}

func newSTS(t *testing.T, stsURL, apiURL string, now func() time.Time) *STSSource {
	t.Helper()
	src, err := NewSTSSource(STSConfig{
		URL:        stsURL,
		Identity:   "capture",
		Permission: ReadLogs,
		App:        "logbook",
		Subjects:   writeSubjects(t, subjectToken+"\n", subjectToken+"-2\n", subjectToken+"-3\n"),
		APIURL:     apiURL,
		Client:     &http.Client{Timeout: 5 * time.Second},
		Now:        now,
		Logger:     slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatalf("NewSTSSource: %v", err)
	}
	return src
}

var target = Target{InstallationID: 42, Owner: "octo-org", Repo: "octo-repo"}

func TestSTSSource_Exchange(t *testing.T) {
	sts := newFakeSTS(t, granted(readGrant, 3600))
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	src := newSTS(t, sts.server.URL, "https://api.github.com", func() time.Time { return now })
	tok, err := src.Token(t.Context(), target)
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if tok.Value != stsToken || !tok.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("got %v, want the github-sts token expiring in an hour", tok)
	}
	if got := sts.auth[0]; got != "Bearer "+subjectToken {
		t.Fatalf("got Authorization %q, want the projected token", got)
	}
	if got, want := sts.queries[0], "app=logbook&identity=capture&permission=actions%3Aread&scope=octo-org%2Focto-repo"; got != want {
		t.Fatalf("got query %q, want %q", got, want)
	}
}

func TestSTSSource_AWritingTokenAsksForChecksOnly(t *testing.T) {
	sts := newFakeSTS(t, granted(map[string]string{"checks": "write", "metadata": "read"}, 3600))
	src, err := NewSTSSource(STSConfig{URL: sts.server.URL, Identity: "alert", Permission: WriteChecks, Subjects: writeSubjects(t, "one", "two"),
		APIURL: "https://api.github.com", Client: &http.Client{Timeout: 5 * time.Second}, Logger: slog.New(slog.DiscardHandler), Base: refuseAll{}})
	if err != nil {
		t.Fatalf("NewSTSSource: %v", err)
	}
	if _, err := src.Token(t.Context(), target); err != nil {
		t.Fatalf("Token: %v", err)
	}
	if got, want := sts.queries[0], "identity=alert&permission=checks%3Awrite&scope=octo-org%2Focto-repo"; got != want {
		t.Errorf("got query %q, want %q", got, want)
	}
	// A policy that also lets it read logs is refused.
	sts.answer = granted(map[string]string{"checks": "write", "actions": "read"}, 3600)
	if _, err := src.Token(t.Context(), Target{InstallationID: 42, Owner: "octo-org", Repo: "other"}); !errors.Is(err, ErrWiderGrant) {
		t.Errorf("a wider grant: got %v, want ErrWiderGrant", err)
	}
}

func TestSTSSource_TransportCarriesToken(t *testing.T) {
	gh := newFakeGitHub(t)
	sts := newFakeSTS(t, granted(readGrant, 3600))
	src := newSTS(t, sts.server.URL, gh.server.URL, nil)
	rt, err := src.Transport(target)
	if err != nil {
		t.Fatalf("Transport: %v", err)
	}
	if _, _, err := githubClient(t, gh.server.URL, rt).Actions.GetWorkflowJobByID(t.Context(), "octo-org", "octo-repo", 30001); err != nil {
		t.Fatalf("GetWorkflowJobByID: %v", err)
	}
	if got := gh.lastAuthorization(); got != "Bearer "+stsToken {
		t.Fatalf("got Authorization %q, want the github-sts token", got)
	}
}

func TestSTSSource_TransportRefuses(t *testing.T) {
	gh := newFakeGitHub(t)
	sts := newFakeSTS(t, granted(readGrant, 3600))
	src := newSTS(t, sts.server.URL, gh.server.URL, nil)
	rt, err := src.Transport(target)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		url   string
		value string
	}{
		{name: "another host", url: "https://blob.core.windows.net/logs"},
		{name: "its own Authorization", url: gh.server.URL + "/repos/o/r/actions/jobs/1", value: "Bearer mine"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tt.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tt.value != "" {
				req.Header.Set("Authorization", tt.value)
			}
			if _, err := rt.RoundTrip(req); !errors.Is(err, ErrInvalidRequest) {
				t.Fatalf("got %v, want ErrInvalidRequest", err)
			}
		})
	}
	if sts.exchanges.Load() != 0 {
		t.Fatal("a refused request asked github-sts for a token")
	}
}

func TestSTSSource_401DropsToken(t *testing.T) {
	sts := newFakeSTS(t, granted(readGrant, 3600))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }))
	t.Cleanup(api.Close)
	src := newSTS(t, sts.server.URL, api.URL, nil)
	rt, err := src.Transport(target)
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, api.URL+"/repos/o/r", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			t.Fatalf("RoundTrip: %v", err)
		}
		_ = resp.Body.Close()
	}
	if n := sts.exchanges.Load(); n != 2 {
		t.Fatalf("got %d exchanges, want 2: a 401 must drop the token", n)
	}
}

func TestSTSSource_RefusalsReturnNoToken(t *testing.T) {
	jsonAnswer := func(status int, header map[string]string, body string) func(http.ResponseWriter, *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			for k, v := range header {
				w.Header().Set(k, v)
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
		}
	}
	tests := []struct {
		name   string
		answer func(http.ResponseWriter, *http.Request)
		check  func(*testing.T, error)
	}{
		{
			name:   "policy denied",
			answer: jsonAnswer(403, nil, `{"error":"forbidden","code":"policy_denied","trace_id":"abc-123"}`),
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.StatusCode != 403 || e.Code != "policy_denied" || e.TraceID != "abc-123" || e.RetryAfter != 0 {
					t.Fatalf("got %v, want an STSError 403 policy_denied", err)
				}
			},
		},
		{
			name: "refused before github-sts, as Cilium does",
			answer: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, "Access denied\r\n")
			},
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.StatusCode != 403 || e.Code != "" || !strings.Contains(err.Error(), "network policy") {
					t.Fatalf("got %v, want a 403 that says github-sts may not have answered", err)
				}
			},
		},
		{
			name:   "upstream error with Retry-After",
			answer: jsonAnswer(502, map[string]string{"Retry-After": "10"}, `{"error":"bad gateway","code":"upstream_error","trace_id":"t1"}`),
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.Code != "upstream_error" || e.RetryAfter != 10*time.Second {
					t.Fatalf("got %v, want an STSError retrying after 10s", err)
				}
			},
		},
		{
			name:   "upstream error without Retry-After",
			answer: jsonAnswer(502, nil, `{"code":"upstream_error"}`),
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.RetryAfter != 0 {
					t.Fatalf("got %v, want no retry", err)
				}
			},
		},
		{
			name:   "code outside its pattern",
			answer: jsonAnswer(403, nil, `{"code":"Bearer ghs_leaked\n","trace_id":"has space"}`),
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.Code != "" || e.TraceID != "" || strings.Contains(err.Error(), "ghs_leaked") {
					t.Fatalf("got %v, want the code and trace_id dropped", err)
				}
			},
		},
		{name: "wider grant", answer: granted(map[string]string{"actions": "read", "contents": "write", "metadata": "read"}, 3600), check: is(ErrWiderGrant)},
		{name: "actions written", answer: granted(map[string]string{"actions": "write"}, 3600), check: is(ErrWiderGrant)},
		{name: "grant lacks actions", answer: granted(map[string]string{"metadata": "read"}, 3600), check: is(ErrUnexpectedResponse)},
		{name: "another repository", answer: jsonAnswer(200, nil, `{"token":"ghs_x","scope":"octo-org/other","permissions":{"actions":"read"}}`), check: is(ErrUnexpectedResponse)},
		{name: "no token", answer: jsonAnswer(200, nil, `{"scope":"octo-org/octo-repo","permissions":{"actions":"read"}}`), check: is(ErrUnexpectedResponse)},
		{name: "not JSON", answer: jsonAnswer(200, nil, `<html>`), check: is(ErrUnexpectedResponse)},
		{name: "oversize answer", answer: jsonAnswer(200, nil, `{"token":"`+strings.Repeat("x", maxResponseBytes)+`"}`), check: is(ErrUnexpectedResponse)},
		{
			name: "redirect",
			answer: func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://evil.example/sts", http.StatusFound)
			},
			check: func(t *testing.T, err error) {
				var e *STSError
				if !errors.As(err, &e) || e.StatusCode != http.StatusFound {
					t.Fatalf("got %v, want the redirect refused", err)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sts := newFakeSTS(t, tt.answer)
			src := newSTS(t, sts.server.URL, "https://api.github.com", nil)
			tok, err := src.Token(t.Context(), target)
			tt.check(t, err)
			if tok.Value != "" {
				t.Fatal("got a token value with the error")
			}
			if strings.Contains(err.Error(), stsToken) || strings.Contains(err.Error(), subjectToken) {
				t.Fatalf("the error holds a token: %v", err)
			}
		})
	}
}

func is(want error) func(*testing.T, error) {
	return func(t *testing.T, err error) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("got %v, want %v", err, want)
		}
	}
}

func TestSTSSource_SubjectTokenRefused(t *testing.T) {
	sts := newFakeSTS(t, granted(readGrant, 3600))
	for name, subjects := range map[string]*SubjectTokens{
		"no folder": {dir: filepath.Join(t.TempDir(), "none")},
		"no file":   writeSubjects(t),
		"empty":     writeSubjects(t, "\n"),
		"too big":   writeSubjects(t, strings.Repeat("x", maxSubjectTokenBytes+1)),
	} {
		t.Run(name, func(t *testing.T) {
			src, err := NewSTSSource(STSConfig{URL: sts.server.URL, Identity: "capture", Permission: ReadLogs, Subjects: subjects,
				APIURL: "https://api.github.com", Client: &http.Client{Timeout: time.Second}, Logger: slog.New(slog.DiscardHandler)})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := src.Token(t.Context(), target); err == nil {
				t.Fatal("got no error, want one")
			}
		})
	}
	if sts.exchanges.Load() != 0 {
		t.Fatal("an exchange went out without a subject token")
	}
}

func TestNewSTSSource_Rejected(t *testing.T) {
	good := STSConfig{URL: "https://sts.example.com", Identity: "capture", Permission: ReadLogs, Subjects: &SubjectTokens{dir: "/t"}, APIURL: "https://api.github.com", Client: &http.Client{Timeout: time.Second}, Logger: slog.New(slog.DiscardHandler)}
	tests := []struct {
		name string
		edit func(*STSConfig)
	}{
		{name: "plain http on a network host", edit: func(c *STSConfig) { c.URL = "http://sts.example.com" }},
		{name: "URL with a query", edit: func(c *STSConfig) { c.URL = "https://sts.example.com/?x=1" }},
		{name: "URL with user info", edit: func(c *STSConfig) { c.URL = "https://u:p@sts.example.com" }},
		{name: "no permission", edit: func(c *STSConfig) { c.Permission = Permission{} }},
		{name: "no URL", edit: func(c *STSConfig) { c.URL = "" }},
		{name: "API over http", edit: func(c *STSConfig) { c.APIURL = "http://api.github.com" }},
		{name: "identity with a slash", edit: func(c *STSConfig) { c.Identity = "a/b" }},
		{name: "app with a space", edit: func(c *STSConfig) { c.App = "my app" }},
		{name: "no subject tokens", edit: func(c *STSConfig) { c.Subjects = nil }},
		{name: "no logger", edit: func(c *STSConfig) { c.Logger = nil }},
		{name: "client without timeout", edit: func(c *STSConfig) { c.Client = &http.Client{} }},
		{name: "no client", edit: func(c *STSConfig) { c.Client = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := good
			tt.edit(&cfg)
			if _, err := NewSTSSource(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
	if _, err := NewSTSSource(good); err != nil {
		t.Fatalf("the good configuration: %v", err)
	}
}

// newTestCache returns a cache that revokes nothing and can always fetch.
func newTestCache(now func() time.Time, fetch func(context.Context, string) (ghkit.Token, error)) *cache {
	return newCache(now, fetch, func(context.Context, string, ghkit.Token) {}, func() (left, total int) { return 1 << 10, 1 << 10 })
}

func TestCache_ReusesUntil10MinutesBeforeExpiry(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	var fetches int
	c := newTestCache(func() time.Time { return now }, func(context.Context, string) (ghkit.Token, error) {
		fetches++
		return ghkit.Token{Value: fmt.Sprintf("ghs_%d", fetches), ExpiresAt: now.Add(time.Hour)}, nil
	})
	steps := []struct {
		at          time.Duration
		wantFetches int
	}{
		{at: 0, wantFetches: 1},
		{at: 49*time.Minute + 59*time.Second, wantFetches: 1},
		{at: 50 * time.Minute, wantFetches: 2},
		{at: 50*time.Minute + time.Second, wantFetches: 2},
	}
	start := now
	for _, s := range steps {
		now = start.Add(s.at)
		if _, err := c.get(t.Context(), "octo-org/octo-repo"); err != nil {
			t.Fatal(err)
		}
		if fetches != s.wantFetches {
			t.Fatalf("at +%s: got %d fetches, want %d", s.at, fetches, s.wantFetches)
		}
	}
}

func TestCache_NoExpiryIsNeverKept(t *testing.T) {
	var fetches int
	c := newTestCache(time.Now, func(context.Context, string) (ghkit.Token, error) {
		fetches++
		return ghkit.Token{Value: "ghs_x"}, nil
	})
	for range 3 {
		if _, err := c.get(t.Context(), "k"); err != nil {
			t.Fatal(err)
		}
	}
	if fetches != 3 {
		t.Fatalf("got %d fetches, want 3", fetches)
	}
}

func TestCache_FiftyCallersOneExchange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		release := make(chan struct{})
		c := newTestCache(time.Now, func(ctx context.Context, _ string) (ghkit.Token, error) {
			fetches.Add(1)
			<-release
			return ghkit.Token{Value: "ghs_shared", ExpiresAt: time.Now().Add(time.Hour)}, nil
		})
		var wg sync.WaitGroup
		values := make([]string, 50)
		for i := range 50 {
			wg.Go(func() {
				tok, err := c.get(t.Context(), "octo-org/octo-repo")
				if err != nil {
					t.Errorf("caller %d: %v", i, err)
				}
				values[i] = tok.Value
			})
		}
		synctest.Wait()
		close(release)
		wg.Wait()
		if n := fetches.Load(); n != 1 {
			t.Fatalf("got %d exchanges for 50 callers, want 1", n)
		}
		for i, v := range values {
			if v != "ghs_shared" {
				t.Fatalf("caller %d got %q", i, v)
			}
		}
	})
}

func TestCache_CallerGivesUpOthersStillServed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		c := newTestCache(time.Now, func(ctx context.Context, _ string) (ghkit.Token, error) {
			<-release
			return ghkit.Token{Value: "ghs_x", ExpiresAt: time.Now().Add(time.Hour)}, nil
		})
		ctx, cancel := context.WithCancel(t.Context())
		var first error
		var wg sync.WaitGroup
		wg.Go(func() { _, first = c.get(ctx, "k") })
		synctest.Wait()
		cancel()
		wg.Wait()
		if !errors.Is(first, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", first)
		}
		var second ghkit.Token
		wg.Go(func() { second, _ = c.get(t.Context(), "k") })
		synctest.Wait()
		close(release)
		wg.Wait()
		if second.Value != "ghs_x" {
			t.Fatalf("got %q, want the token of the flight the first caller left", second.Value)
		}
	})
}

// The cache holds tokens in unexported fields, where fmt calls no method, so
// a source must not reach them when it is printed or logged.
func TestSTSSource_PrintingHidesCachedTokens(t *testing.T) {
	sts := newFakeSTS(t, granted(readGrant, 3600))
	src := newSTS(t, sts.server.URL, "https://api.github.com", nil)
	if tok, err := src.Token(t.Context(), target); err != nil || tok.Value != stsToken {
		t.Fatalf("got %v, %v, want a cached token", tok, err)
	}
	rt, err := src.Transport(target)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	for _, v := range []any{src, rt, struct{ Source Source }{src}} {
		fmt.Fprintf(&out, "%v %+v %#v\n", v, v, v)
		slog.New(slog.NewTextHandler(&out, nil)).Info("source", "source", v)
		slog.New(slog.NewJSONHandler(&out, nil)).Info("source", "source", v)
	}
	if strings.Contains(out.String(), stsToken) {
		t.Fatalf("the token value leaked:\n%s", out.String())
	}
}
