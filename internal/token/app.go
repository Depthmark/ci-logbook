package token

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	ghkit "github.com/depthmark/go-ghkit"
)

// maxTransports bounds the transports AppSource keeps, one per token. Past it, a transport is built per call and not kept.
const maxTransports = 10_000

// AppSource gets tokens as logbook's own GitHub App, through go-ghkit, which
// signs the App JWT, caches one token per installation until 10 minutes
// before it expires, collapses concurrent requests, and refuses a grant wider
// than the request. It is safe for concurrent use.
type AppSource struct {
	app        *ghkit.App
	permission Permission
	base       http.RoundTripper

	mu         sync.Mutex
	transports map[transportKey]http.RoundTripper // guarded by mu
}

// transportKey is what one token covers: an installation, or one repository
// of it.
type transportKey struct {
	installationID int64
	repo           string
}

var _ Source = (*AppSource)(nil)

// NewAppSource returns an AppSource that gets tokens with permission from app
// and sends GitHub requests through base; nil base is http.DefaultTransport.
func NewAppSource(app *ghkit.App, permission Permission, base http.RoundTripper) (*AppSource, error) {
	if app == nil {
		return nil, fmt.Errorf("%w: the App is nil", ErrInvalidConfig)
	}
	if err := permission.validate(); err != nil {
		return nil, err
	}
	return &AppSource{app: app, permission: permission, base: base, transports: make(map[transportKey]http.RoundTripper)}, nil
}

// request is what the token for target asks for. One that reads logs serves
// every repository of the installation: the API budget pays one exchange per
// installation, not one per job (design doc, GitHub credentials, "Cache, don't
// exchange per job"). One that writes is for target's repository alone.
func (s *AppSource) request(target Target) (transportKey, ghkit.TokenRequest) {
	key := transportKey{installationID: target.InstallationID}
	req := ghkit.TokenRequest{Permissions: map[string]string{s.permission.name: s.permission.level}}
	if s.permission != ReadLogs {
		key.repo, req.Repositories = target.Repo, []string{target.Repo}
	}
	return key, req
}

// Token implements Source. It returns go-ghkit's error, such as an
// *ghkit.APIError, ghkit.ErrSign or ghkit.ErrWiderGrant, and no token.
func (s *AppSource) Token(ctx context.Context, target Target) (ghkit.Token, error) {
	if err := target.validate(); err != nil {
		return ghkit.Token{}, err
	}
	_, req := s.request(target)
	tok, err := s.app.InstallationToken(ctx, target.InstallationID, req)
	if err != nil {
		return ghkit.Token{}, fmt.Errorf("getting a token for installation %d: %w", target.InstallationID, err)
	}
	if err := s.permission.checkGrant(tok.Permissions); err != nil {
		return ghkit.Token{}, fmt.Errorf("token for installation %d: %w", target.InstallationID, err)
	}
	return tok, nil
}

// Close implements Source. It revokes nothing: a token serves every job of an
// installation until it expires.
func (s *AppSource) Close(context.Context) {}

// Transport implements Source with go-ghkit's InstallationTransport, which
// sends the token to the App's API host only, drops it on a 401, and never
// hands it to the caller.
func (s *AppSource) Transport(target Target) (http.RoundTripper, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	key, req := s.request(target)
	s.mu.Lock()
	rt, ok := s.transports[key]
	s.mu.Unlock()
	if ok {
		return rt, nil
	}
	rt, err := s.app.InstallationTransport(s.base, target.InstallationID, req)
	if err != nil {
		return nil, fmt.Errorf("building the transport of installation %d: %w", target.InstallationID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.transports[key]; ok {
		return existing, nil
	}
	if len(s.transports) < maxTransports {
		s.transports[key] = rt
	}
	return rt, nil
}
