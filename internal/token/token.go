// Package token gets the installation tokens logbook reads job logs with,
// behind one Source with two implementations: AppSource, as logbook's own
// GitHub App through go-ghkit, and STSSource, from the github-sts broker.
//
// Every token asks for actions: read and nothing else. A grant wider than
// that, GitHub's metadata: read aside, is refused and no token is returned
// (security/1). No error, string or log form of a Token holds its value, only
// its base64 SHA-256, the form GitHub's audit log uses.
package token

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"time"
)

// Issuers, as Token.IssuedBy names them.
const (
	IssuerApp = "app"
	IssuerSTS = "sts"
)

// refreshBefore is how long before its expiry a cached token is replaced:
// 10 minutes, as go-ghkit does, so a log download that starts on a cached
// token never runs into its expiry.
const refreshBefore = 10 * time.Minute

var (
	// ErrInvalidTarget marks a Target refused before anything is sent.
	ErrInvalidTarget = errors.New("invalid token target")
	// ErrInvalidConfig marks a source configuration refused at startup.
	ErrInvalidConfig = errors.New("invalid token source configuration")
	// ErrWiderGrant marks a token granted more than actions: read and
	// metadata: read. It is dropped, never returned.
	ErrWiderGrant = errors.New("the token grants more than actions: read")
	// ErrUnexpectedResponse marks an answer that cannot be used, such as
	// one without a token or for another repository.
	ErrUnexpectedResponse = errors.New("unexpected response from the token issuer")
	// ErrInvalidRequest marks a request a transport refuses to send.
	ErrInvalidRequest = errors.New("invalid request")
)

var (
	// ownerPattern and repoPattern match a repository's owner and name, as
	// internal/webhook checks them before a job is queued.
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// readLogs is the only permission a token asks for: reading a job's log
// needs Actions (read) and nothing else.
func readLogs() map[string]string { return map[string]string{"actions": "read"} }

// Target is the job whose log a token must read.
type Target struct {
	// InstallationID is the App installation the job's delivery came from.
	InstallationID int64
	// Owner and Repo name the job's repository.
	Owner string
	Repo  string
}

// scope returns the target as github-sts names it, owner/repo.
func (t Target) scope() string { return t.Owner + "/" + t.Repo }

func (t Target) validate() error {
	switch {
	case t.InstallationID <= 0:
		return fmt.Errorf("%w: installation ID must be positive (got %d)", ErrInvalidTarget, t.InstallationID)
	case !ownerPattern.MatchString(t.Owner):
		return fmt.Errorf("%w: owner must match %s", ErrInvalidTarget, ownerPattern)
	case !repoPattern.MatchString(t.Repo) || t.Repo == "." || t.Repo == "..":
		return fmt.Errorf("%w: repository must match %s", ErrInvalidTarget, repoPattern)
	}
	return nil
}

// Token is an installation token and what was granted with it.
type Token struct {
	// Value is sent as "Authorization: Bearer <Value>". Never log it.
	Value string
	// ExpiresAt is when the token stops working, zero when the issuer did
	// not say.
	ExpiresAt time.Time
	// Permissions is what the issuer says it granted.
	Permissions map[string]string
	// Repositories lists the repositories the token reaches, nil for all of
	// the installation's.
	Repositories []string
	// IssuedBy is IssuerApp or IssuerSTS.
	IssuedBy string
}

// SHA256 returns the base64 SHA-256 of the token's value, the form GitHub's
// audit log records as hashed_token.
func (t Token) SHA256() string {
	sum := sha256.Sum256([]byte(t.Value))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// LogValue implements slog.LogValuer, without the value.
func (t Token) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("issued_by", t.IssuedBy),
		slog.Time("expires_at", t.ExpiresAt),
		slog.Any("permissions", t.Permissions),
		slog.Int("repositories", len(t.Repositories)),
		slog.String("sha256", t.SHA256()),
	)
}

// String implements fmt.Stringer, without the value.
func (t Token) String() string {
	keys := slices.Sorted(maps.Keys(t.Permissions))
	perms := make([]string, 0, len(keys))
	for _, k := range keys {
		perms = append(perms, k+":"+t.Permissions[k])
	}
	return fmt.Sprintf("token{issued_by=%s expires_at=%s permissions=%v sha256=%s}",
		t.IssuedBy, t.ExpiresAt.UTC().Format(time.RFC3339), perms, t.SHA256())
}

// GoString implements fmt.GoStringer, without the value.
func (t Token) GoString() string { return t.String() }

// Format implements fmt.Formatter, so %v, %+v, %#v and %s all print String.
func (t Token) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(t.String())) }

// Source gets installation tokens for jobs.
type Source interface {
	// Token returns a token that can read target's job logs.
	Token(ctx context.Context, target Target) (Token, error)
	// Transport returns an http.RoundTripper that sends each request to the
	// GitHub API with a token for target, for a go-github client. It sends
	// the token to the GitHub API host only.
	Transport(target Target) (http.RoundTripper, error)
}

// checkGrant refuses a grant other than actions: read, with metadata: read
// allowed beside it since GitHub adds it to every installation token.
func checkGrant(granted map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(granted)) {
		level := granted[name]
		if (name == "actions" || name == "metadata") && level == "read" {
			continue
		}
		return fmt.Errorf("%w: %.64q: %.16q", ErrWiderGrant, name, level)
	}
	if granted["actions"] != "read" {
		return fmt.Errorf("%w: the grant lacks actions: read", ErrUnexpectedResponse)
	}
	return nil
}
