package token

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
)

func newApp(t *testing.T, baseURL string, signer ghkit.Signer) *ghkit.App {
	t.Helper()
	if signer == nil {
		s, err := ghkit.NewPEMSigner(testKey())
		if err != nil {
			t.Fatalf("NewPEMSigner: %v", err)
		}
		signer = s
	}
	app, err := ghkit.New(ghkit.AppID(12345), signer,
		ghkit.WithBaseURL(baseURL),
		ghkit.WithHTTPClient(&http.Client{Timeout: 5 * time.Second}))
	if err != nil {
		t.Fatalf("ghkit.New: %v", err)
	}
	return app
}

func TestAppSource_OneTokenPerInstallation(t *testing.T) {
	gh := newFakeGitHub(t)
	src, err := NewAppSource(newApp(t, gh.server.URL, nil), ReadLogs, nil)
	if err != nil {
		t.Fatalf("NewAppSource: %v", err)
	}
	for _, repo := range []string{"octo-repo", "other-repo", "octo-repo"} {
		tok, err := src.Token(t.Context(), Target{InstallationID: 42, Owner: "octo-org", Repo: repo})
		if err != nil {
			t.Fatalf("Token(%s): %v", repo, err)
		}
		if tok.Value != appToken || tok.ExpiresAt.IsZero() {
			t.Fatalf("got %v, want the App's token with its expiry", tok)
		}
		if !reflect.DeepEqual(tok.Permissions, map[string]string{"actions": "read", "metadata": "read"}) {
			t.Fatalf("got permissions %v", tok.Permissions)
		}
	}
	if n := gh.exchanges.Load(); n != 1 {
		t.Fatalf("got %d exchanges for one installation, want 1", n)
	}
	// Only actions: read, and no repository list: one token per installation.
	want := map[string]any{"permissions": map[string]any{"actions": "read"}}
	if got := gh.bodies[0]; !reflect.DeepEqual(got, want) {
		t.Fatalf("got request %v, want %v", got, want)
	}
}

func TestAppSource_AWritingTokenIsForOneRepository(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.granted = map[string]string{"checks": "write", "metadata": "read"}
	src, err := NewAppSource(newApp(t, gh.server.URL, nil), WriteChecks, nil)
	if err != nil {
		t.Fatalf("NewAppSource: %v", err)
	}
	for _, repo := range []string{"octo-repo", "other-repo", "octo-repo"} {
		rt, err := src.Transport(Target{InstallationID: 42, Owner: "octo-org", Repo: repo})
		if err != nil {
			t.Fatalf("Transport(%s): %v", repo, err)
		}
		resp, err := (&http.Client{Transport: rt}).Get(gh.server.URL + "/anything")
		if err != nil {
			t.Fatalf("GET for %s: %v", repo, err)
		}
		_ = resp.Body.Close()
	}
	if len(gh.bodies) != 2 {
		t.Fatalf("got %d exchanges for two repositories, want 2", len(gh.bodies))
	}
	for i, repo := range []string{"octo-repo", "other-repo"} {
		want := map[string]any{"permissions": map[string]any{"checks": "write"}, "repositories": []any{repo}}
		if !reflect.DeepEqual(gh.bodies[i], want) {
			t.Errorf("got request %v, want %v", gh.bodies[i], want)
		}
	}
}

func TestAppSource_TransportCarriesToken(t *testing.T) {
	gh := newFakeGitHub(t)
	src, err := NewAppSource(newApp(t, gh.server.URL, nil), ReadLogs, nil)
	if err != nil {
		t.Fatal(err)
	}
	target := Target{InstallationID: 42, Owner: "octo-org", Repo: "octo-repo"}
	rt, err := src.Transport(target)
	if err != nil {
		t.Fatalf("Transport: %v", err)
	}
	if again, _ := src.Transport(target); again != rt {
		t.Fatal("got a new transport for the same installation, want the shared one")
	}
	job, _, err := githubClient(t, gh.server.URL, rt).Actions.GetWorkflowJobByID(t.Context(), "octo-org", "octo-repo", 30001)
	if err != nil {
		t.Fatalf("GetWorkflowJobByID: %v", err)
	}
	if job.GetID() != 30001 {
		t.Fatalf("got job %d", job.GetID())
	}
	if got := gh.lastAuthorization(); got != "Bearer "+appToken {
		t.Fatalf("got Authorization %q, want the installation token", got)
	}
}

type failingSigner struct{}

func (failingSigner) SignRS256(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("vault unreachable")
}

func TestAppSource_RefusalsReturnNoToken(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		granted map[string]string
		signer  ghkit.Signer
		check   func(error) bool
	}{
		{
			name:   "GitHub refuses",
			status: http.StatusUnprocessableEntity,
			check: func(err error) bool {
				var apiErr *ghkit.APIError
				return errors.As(err, &apiErr) && apiErr.StatusCode == 422
			},
		},
		{
			name:    "wider grant",
			status:  http.StatusCreated,
			granted: map[string]string{"actions": "read", "contents": "write", "metadata": "read"},
			check:   func(err error) bool { return errors.Is(err, ghkit.ErrWiderGrant) },
		},
		{
			name:   "signer fails",
			status: http.StatusCreated,
			signer: failingSigner{},
			check:  func(err error) bool { return errors.Is(err, ghkit.ErrSign) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gh := newFakeGitHub(t)
			gh.mu.Lock()
			gh.status = tt.status
			if tt.granted != nil {
				gh.granted = tt.granted
			}
			gh.mu.Unlock()
			src, err := NewAppSource(newApp(t, gh.server.URL, tt.signer), ReadLogs, nil)
			if err != nil {
				t.Fatal(err)
			}
			tok, err := src.Token(t.Context(), Target{InstallationID: 42, Owner: "octo-org", Repo: "octo-repo"})
			if !tt.check(err) {
				t.Fatalf("got %v, want the go-ghkit refusal", err)
			}
			if tok.Value != "" {
				t.Fatal("got a token value with the error")
			}
		})
	}
}

func TestAppSource_InvalidTarget(t *testing.T) {
	gh := newFakeGitHub(t)
	src, err := NewAppSource(newApp(t, gh.server.URL, nil), ReadLogs, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []Target{
		{InstallationID: 0, Owner: "o", Repo: "r"},
		{InstallationID: 1, Owner: "o/x", Repo: "r"},
		{InstallationID: 1, Owner: "o", Repo: ".."},
	} {
		if _, err := src.Token(t.Context(), target); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("Token(%+v): got %v, want ErrInvalidTarget", target, err)
		}
		if _, err := src.Transport(target); !errors.Is(err, ErrInvalidTarget) {
			t.Fatalf("Transport(%+v): got %v, want ErrInvalidTarget", target, err)
		}
	}
	if gh.exchanges.Load() != 0 {
		t.Fatal("an invalid target reached GitHub")
	}
	if _, err := NewAppSource(nil, ReadLogs, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("NewAppSource(nil): got %v, want ErrInvalidConfig", err)
	}
	if _, err := NewAppSource(newApp(t, "https://api.github.com", nil), Permission{}, nil); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("without a permission: got %v, want ErrInvalidConfig", err)
	}
}
