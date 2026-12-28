package token

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
	"github.com/google/go-github/v93/github"
)

const (
	// exchangeTimeout bounds one exchange, detached from the callers that
	// wait on it, so one caller giving up does not fail the others.
	exchangeTimeout = 30 * time.Second
	// maxResponseBytes caps a github-sts answer: a token and its grant fit
	// in a few KB.
	maxResponseBytes = 64 << 10
	// maxRetryAfter caps a Retry-After github-sts sends, as it caps its own.
	maxRetryAfter = time.Hour
	// revokeTimeout bounds one revocation.
	revokeTimeout = 5 * time.Second
	// codeReplay is github-sts's code for a ServiceAccount token it has seen.
	codeReplay = "replay_detected"
)

var (
	// identityPattern is the form github-sts gives a policy identity.
	identityPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	// codePattern and traceIDPattern bound what an error from github-sts
	// may put into logbook's errors and logs.
	codePattern    = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	traceIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)
)

// STSError is an exchange github-sts refused.
type STSError struct {
	// StatusCode is the HTTP status github-sts answered.
	StatusCode int
	// Code is github-sts's error code, such as policy_denied; empty when
	// the answer named none.
	Code string
	// TraceID is the ID a github-sts operator looks the reason up with.
	TraceID string
	// RetryAfter is set on a 502 github-sts says may succeed later.
	RetryAfter time.Duration
}

func (e *STSError) Error() string {
	var b strings.Builder
	fmt.Fprintf(&b, "github-sts refused the exchange: %d", e.StatusCode)
	if e.Code != "" {
		b.WriteString(" " + e.Code)
	} else {
		b.WriteString(" without an error code, so a proxy or a network policy may have answered in its place")
	}
	if e.TraceID != "" {
		b.WriteString(" (trace_id " + e.TraceID + ")")
	}
	if e.RetryAfter > 0 {
		b.WriteString(", retry after " + e.RetryAfter.String())
	}
	return b.String()
}

// STSConfig is what NewSTSSource needs.
type STSConfig struct {
	// URL is github-sts's base URL. It must be https, or http on a
	// loopback host.
	URL string
	// Identity selects the trust policy, {app}/{identity}.sts.yaml.
	Identity string
	// Permission is what each token asks for. The policy must allow it.
	Permission Permission
	// App names github-sts's App; empty for its only one.
	App string
	// Subjects holds the ServiceAccount tokens logbook shows github-sts. The
	// sources of one pod must share it.
	Subjects *SubjectTokens
	// APIURL is the GitHub API the tokens are for, the only host
	// Transport sends one to.
	APIURL string
	// Client calls github-sts. It needs a Timeout; NewSTSSource refuses
	// to let it follow a redirect.
	Client *http.Client
	// Base sends the GitHub requests of Transport; nil is
	// http.DefaultTransport.
	Base http.RoundTripper
	// Now is the clock; nil is time.Now.
	Now func() time.Time
	// Logger gets a line for each token revoked.
	Logger *slog.Logger
}

// STSSource gets tokens from github-sts, one per repository, and caches each
// until 10 minutes before it expires. It revokes a token a minute after its
// last use. Concurrent callers for one repository share one exchange. It is
// safe for concurrent use; Close ends it.
type STSSource struct {
	exchangeURL *url.URL
	identity    string
	permission  Permission
	app         string
	subjects    *SubjectTokens
	api         *url.URL
	client      *http.Client
	base        http.RoundTripper
	logger      *slog.Logger
	cache       *cache
}

var _ Source = (*STSSource)(nil)

// NewSTSSource returns the STSSource cfg describes. It refuses, with
// ErrInvalidConfig, a URL that is not https or loopback http, an identity
// outside ^[A-Za-z0-9._-]{1,100}$, no subject tokens, no logger and a client
// without a Timeout. It contacts nothing.
func NewSTSSource(cfg STSConfig) (*STSSource, error) {
	stsURL, err := parseServiceURL(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("%w: url: %w", ErrInvalidConfig, err)
	}
	api, err := parseServiceURL(cfg.APIURL)
	if err != nil {
		return nil, fmt.Errorf("%w: GitHub API URL: %w", ErrInvalidConfig, err)
	}
	switch {
	case !identityPattern.MatchString(cfg.Identity):
		return nil, fmt.Errorf("%w: identity must match %s (got %q)", ErrInvalidConfig, identityPattern, cfg.Identity)
	case cfg.App != "" && !identityPattern.MatchString(cfg.App):
		return nil, fmt.Errorf("%w: app must match %s (got %q)", ErrInvalidConfig, identityPattern, cfg.App)
	case cfg.Subjects == nil:
		return nil, fmt.Errorf("%w: the subject tokens are nil", ErrInvalidConfig)
	case cfg.Logger == nil:
		return nil, fmt.Errorf("%w: the logger is nil", ErrInvalidConfig)
	case cfg.Client == nil || cfg.Client.Timeout <= 0:
		return nil, fmt.Errorf("%w: the github-sts client needs a Timeout", ErrInvalidConfig)
	}
	if err := cfg.Permission.validate(); err != nil {
		return nil, err
	}
	client := *cfg.Client
	// The token must come from the host configured, never one a redirect
	// names (http/4).
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	s := &STSSource{
		exchangeURL: stsURL.JoinPath("sts", "exchange"),
		identity:    cfg.Identity,
		permission:  cfg.Permission,
		app:         cfg.App,
		subjects:    cfg.Subjects,
		api:         api,
		client:      &client,
		base:        cfg.Base,
		logger:      cfg.Logger,
	}
	if s.base == nil {
		s.base = http.DefaultTransport
	}
	s.cache = newCache(now, s.exchange, s.revoke, s.subjects.left)
	return s, nil
}

// parseServiceURL accepts https, and http on a loopback host only, so a
// credential never crosses a network in clear text.
func parseServiceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	switch {
	case err != nil:
		return nil, fmt.Errorf("parsing %q: %w", raw, err)
	case u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return nil, fmt.Errorf("%q must be a scheme and a host, with an optional path", raw)
	case u.Scheme == "https":
		return u, nil
	case u.Scheme == "http" && isLoopback(u.Hostname()):
		return u, nil
	default:
		return nil, fmt.Errorf("%q must be https, or http on a loopback host", raw)
	}
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Token implements Source.
func (s *STSSource) Token(ctx context.Context, target Target) (ghkit.Token, error) {
	if err := target.validate(); err != nil {
		return ghkit.Token{}, err
	}
	return s.cache.get(ctx, target.scope())
}

// Transport implements Source.
func (s *STSSource) Transport(target Target) (http.RoundTripper, error) {
	if err := target.validate(); err != nil {
		return nil, err
	}
	return &stsTransport{source: s, scope: target.scope()}, nil
}

// Close implements Source: it revokes the tokens in the cache.
func (s *STSSource) Close(ctx context.Context) { s.cache.close(ctx) }

type exchangeResponse struct {
	Token       string            `json:"token"`
	ExpiresIn   *int64            `json:"expires_in"`
	Scope       string            `json:"scope"`
	Permissions map[string]string `json:"permissions"`
}

type exchangeError struct {
	Code    string `json:"code"`
	TraceID string `json:"trace_id"`
}

// exchange asks github-sts for a token for scope, owner/repo, with a
// ServiceAccount token it has not seen.
func (s *STSSource) exchange(ctx context.Context, scope string) (ghkit.Token, error) {
	for {
		subject, err := s.subjects.take()
		if err != nil {
			return ghkit.Token{}, err
		}
		tok, err := s.exchangeOnce(ctx, scope, subject)
		refused, ok := errors.AsType[*STSError](err)
		switch {
		case ok && refused.Code == codeReplay:
			// Shown before logbook restarted. take returns another one, or
			// the error that ends this.
			continue
		case err != nil && (!ok || refused.Code == "" || refused.StatusCode >= http.StatusInternalServerError):
			// github-sts did not see it, or keeps no record of it after a
			// 5xx. Should it have one, the next exchange passes it over.
			s.subjects.giveBack(subject)
		}
		return tok, err
	}
}

func (s *STSSource) exchangeOnce(ctx context.Context, scope, subject string) (ghkit.Token, error) {
	u := *s.exchangeURL
	q := url.Values{"scope": {scope}, "identity": {s.identity}, "permission": {s.permission.String()}}
	if s.app != "" {
		q.Set("app", s.app)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return ghkit.Token{}, fmt.Errorf("building the github-sts request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+subject)
	req.Header.Set("Accept", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return ghkit.Token{}, fmt.Errorf("calling github-sts: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return ghkit.Token{}, fmt.Errorf("reading the github-sts answer: %w", err)
	}
	if len(body) > maxResponseBytes {
		return ghkit.Token{}, fmt.Errorf("%w: the github-sts answer is over %d bytes", ErrUnexpectedResponse, maxResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return ghkit.Token{}, refusal(resp, body)
	}

	var out exchangeResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return ghkit.Token{}, fmt.Errorf("%w: the github-sts answer is not JSON", ErrUnexpectedResponse)
	}
	switch {
	case out.Token == "":
		return ghkit.Token{}, fmt.Errorf("%w: the github-sts answer has no token", ErrUnexpectedResponse)
	case !strings.EqualFold(out.Scope, scope):
		return ghkit.Token{}, fmt.Errorf("%w: github-sts answered for another repository", ErrUnexpectedResponse)
	}
	tok := ghkit.Token{Value: out.Token, Permissions: out.Permissions, Repositories: []string{scope}}
	if err := s.permission.checkGrant(out.Permissions); err != nil {
		s.revoke(ctx, scope, tok)
		return ghkit.Token{}, fmt.Errorf("github-sts token for %s: %w", scope, err)
	}
	if out.ExpiresIn != nil && *out.ExpiresIn > 0 {
		tok.ExpiresAt = s.cache.now().Add(time.Duration(*out.ExpiresIn) * time.Second)
	}
	return tok, nil
}

// revoke ends tok, for scope, at GitHub. A failure changes nothing but the
// log: the token then ends by itself, an hour after github-sts issued it.
func (s *STSSource) revoke(ctx context.Context, scope string, tok ghkit.Token) {
	ctx, cancel := context.WithTimeout(ctx, revokeTimeout)
	defer cancel()
	// GitHub's audit log names a token by this hash.
	sum := sha256.Sum256([]byte(tok.Value))
	log := s.logger.With("repository", scope, "hashed_token", base64.StdEncoding.EncodeToString(sum[:]))
	base := strings.TrimSuffix(s.api.String(), "/") + "/"
	client, err := github.NewClient(github.WithTransport(s.base), github.WithAuthToken(tok.Value), github.WithURLs(&base, &base))
	if err == nil {
		var resp *github.Response
		// A 401 is a token that has ended already.
		if resp, err = client.Apps.RevokeInstallationToken(ctx); resp != nil && resp.StatusCode == http.StatusUnauthorized {
			err = nil
		}
	}
	if err != nil {
		log.Warn("installation token not revoked", "error", err)
		return
	}
	log.Info("installation token revoked")
}

// refusal builds the error of an answer other than 200, keeping only the
// code and trace ID github-sts sent, and only in their documented form.
func refusal(resp *http.Response, body []byte) error {
	e := &STSError{StatusCode: resp.StatusCode}
	var payload exchangeError
	if json.Unmarshal(body, &payload) == nil {
		if codePattern.MatchString(payload.Code) {
			e.Code = payload.Code
		}
		if traceIDPattern.MatchString(payload.TraceID) {
			e.TraceID = payload.TraceID
		}
	}
	if resp.StatusCode == http.StatusBadGateway {
		if secs, err := strconv.Atoi(resp.Header.Get("Retry-After")); err == nil && secs > 0 {
			e.RetryAfter = min(time.Duration(secs)*time.Second, maxRetryAfter)
		}
	}
	return e
}

// stsTransport sends requests to the GitHub API with the cached token of one
// repository.
type stsTransport struct {
	source *STSSource
	scope  string
}

// RoundTrip implements http.RoundTripper. It refuses a request for another
// scheme or host, and one that carries its own Authorization, before a token
// is asked for; it drops the token on a 401 so the next request gets a new
// one, and retries nothing.
func (t *stsTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	refuse := func(err error) (*http.Response, error) {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	api := t.source.api
	switch {
	case req.URL.Scheme != api.Scheme || !strings.EqualFold(req.URL.Host, api.Host):
		return refuse(fmt.Errorf("%w: the token goes to %s only, not %s", ErrInvalidRequest, api.Host, req.URL.Host))
	case req.Header.Get("Authorization") != "":
		return refuse(fmt.Errorf("%w: the request already carries an Authorization header", ErrInvalidRequest))
	}
	tok, err := t.source.cache.get(req.Context(), t.scope)
	if err != nil {
		return refuse(err)
	}
	out := req.Clone(req.Context())
	out.Header.Set("Authorization", "Bearer "+tok.Value)
	resp, err := t.source.base.RoundTrip(out)
	if err == nil && resp.StatusCode == http.StatusUnauthorized {
		t.source.cache.drop(t.scope, tok.Value)
	}
	return resp, err
}

var _ http.RoundTripper = (*stsTransport)(nil)
