package token

import (
	"context"
	"fmt"
	"net/http"
	"sync"

	ghkit "github.com/depthmark/go-ghkit"
)

// maxTransports bounds the transports AppSource keeps, one per
// installation. Past it, a transport is built per call and not kept.
const maxTransports = 10_000

// AppSource gets tokens as logbook's own GitHub App, through go-ghkit, which
// signs the App JWT, caches one token per installation until 10 minutes
// before it expires, collapses concurrent requests, and refuses a grant wider
// than the request. It is safe for concurrent use.
type AppSource struct {
	app  *ghkit.App
	base http.RoundTripper

	mu         sync.Mutex
	transports map[int64]http.RoundTripper // guarded by mu
}

var _ Source = (*AppSource)(nil)

// NewAppSource returns an AppSource that gets tokens from app and sends
// GitHub requests through base; nil base is http.DefaultTransport.
func NewAppSource(app *ghkit.App, base http.RoundTripper) (*AppSource, error) {
	if app == nil {
		return nil, fmt.Errorf("%w: the App is nil", ErrInvalidConfig)
	}
	return &AppSource{app: app, base: base, transports: make(map[int64]http.RoundTripper)}, nil
}

// request is what every App token asks for. Repositories stays nil, so one
// token per installation serves every repository it covers: the API budget
// pays one exchange per installation, not one per job (design doc, GitHub
// credentials, "Cache, don't exchange per job").
func request() ghkit.TokenRequest {
	return ghkit.TokenRequest{Permissions: readLogs()}
}

// Token implements Source. It returns go-ghkit's error, such as an
// *ghkit.APIError, ghkit.ErrSign or ghkit.ErrWiderGrant, and no token.
func (s *AppSource) Token(ctx context.Context, target Target) (Token, error) {
	if err := target.validate(); err != nil {
		return Token{}, err
	}
	tok, err := s.app.InstallationToken(ctx, target.InstallationID, request())
	if err != nil {
		return Token{}, fmt.Errorf("getting a token for installation %d: %w", target.InstallationID, err)
	}
	if err := checkGrant(tok.Permissions); err != nil {
		return Token{}, fmt.Errorf("token for installation %d: %w", target.InstallationID, err)
	}
	return Token{
		Value:        tok.Value,
		ExpiresAt:    tok.ExpiresAt,
		Permissions:  tok.Permissions,
		Repositories: tok.Repositories,
		IssuedBy:     IssuerApp,
	}, nil
}

// Transport implements Source with go-ghkit's InstallationTransport, which
// sends the token to the App's API host only, drops it on a 401, and never
// hands it to the caller.
func (s *AppSource) Transport(target Target) (http.RoundTripper, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	rt, ok := s.transports[target.InstallationID]
	s.mu.Unlock()
	if ok {
		return rt, nil
	}
	rt, err := s.app.InstallationTransport(s.base, target.InstallationID, request())
	if err != nil {
		return nil, fmt.Errorf("building the transport of installation %d: %w", target.InstallationID, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.transports[target.InstallationID]; ok {
		return existing, nil
	}
	if len(s.transports) < maxTransports {
		s.transports[target.InstallationID] = rt
	}
	return rt, nil
}
