package token

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-github/v93/github"
)

// testKey is one RSA key for the whole package: generating one per test
// would cost more than the tests.
var testKey = sync.OnceValue(func() []byte {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
})

// fakeGitHub answers the token exchange and one job lookup, as GitHub does.
type fakeGitHub struct {
	server    *httptest.Server
	exchanges atomic.Int32
	revokes   atomic.Int32

	mu         sync.Mutex
	bodies     []map[string]any  // guarded by mu
	status     int               // guarded by mu
	granted    map[string]string // guarded by mu
	authorized []string          // guarded by mu: Authorization of each job lookup
}

const appToken = "ghs_app_token_for_tests"

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{status: http.StatusCreated, granted: map[string]string{"actions": "read", "metadata": "read"}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, r *http.Request) {
		f.exchanges.Add(1)
		var body map[string]any
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body)
		f.mu.Lock()
		f.bodies = append(f.bodies, body)
		status, granted := f.status, f.granted
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusCreated {
			_, _ = io.WriteString(w, `{"message":"There is at least one permission the installation lacks"}`)
			return
		}
		answer := map[string]any{
			"token":                appToken,
			"expires_at":           time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"permissions":          granted,
			"repository_selection": "all",
		}
		if names, ok := body["repositories"].([]any); ok {
			repos := make([]map[string]any, 0, len(names))
			for i, name := range names {
				repos = append(repos, map[string]any{"id": i + 1, "name": name})
			}
			answer["repository_selection"], answer["repositories"] = "selected", repos
		}
		_ = json.NewEncoder(w).Encode(answer)
	})
	mux.HandleFunc("DELETE /installation/token", func(w http.ResponseWriter, _ *http.Request) {
		f.revokes.Add(1)
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/actions/jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.authorized = append(f.authorized, r.Header.Get("Authorization"))
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":30001,"status":"completed"}`)
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHub) lastAuthorization() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.authorized) == 0 {
		return ""
	}
	return f.authorized[len(f.authorized)-1]
}

// githubClient returns a go-github client for the fake through rt.
func githubClient(t *testing.T, baseURL string, rt http.RoundTripper) *github.Client {
	t.Helper()
	base := strings.TrimSuffix(baseURL, "/") + "/"
	c, err := github.NewClient(
		github.WithHTTPClient(&http.Client{Transport: rt, Timeout: 5 * time.Second}),
		github.WithURLs(&base, &base),
	)
	if err != nil {
		t.Fatalf("github.NewClient: %v", err)
	}
	return c
}
