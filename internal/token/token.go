// Package token gets the installation tokens logbook calls GitHub with, behind
// one Source with two implementations: AppSource, as logbook's own GitHub App
// through go-ghkit, and STSSource, from the github-sts broker.
//
// Each Source asks for one Permission and nothing else, so the token that
// reads every log cannot write, and the one that writes check runs can read no
// log. A grant wider than that, GitHub's metadata: read aside, is refused and
// no token is returned (security/1). Both return go-ghkit's Token, which
// prints, logs and encodes without its value.
package token

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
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
	// ErrWiderGrant marks a token granted more than its Permission and
	// metadata: read. It is dropped, never returned.
	ErrWiderGrant = errors.New("the token grants more than logbook asked for")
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

// Permission is all that a Source's tokens can do.
type Permission struct{ name, level string }

var (
	// ReadLogs reads a job's log, which needs Actions (read) and nothing else.
	ReadLogs = Permission{name: "actions", level: "read"}
	// WriteChecks writes check runs, on the target's repository only.
	WriteChecks = Permission{name: "checks", level: "write"}
)

func (p Permission) String() string { return p.name + ":" + p.level }

func (p Permission) validate() error {
	if p != ReadLogs && p != WriteChecks {
		return fmt.Errorf("%w: the permission is not set", ErrInvalidConfig)
	}
	return nil
}

// Target is the job a token is for.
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

// Source gets installation tokens for jobs.
type Source interface {
	// Token returns a token that has the Source's Permission on target's
	// repository. STSSource revokes it a minute after it last handed it out.
	Token(ctx context.Context, target Target) (ghkit.Token, error)
	// Transport returns an http.RoundTripper that sends each request to the
	// GitHub API with a token for target, for a go-github client. It sends
	// the token to the GitHub API host only.
	Transport(target Target) (http.RoundTripper, error)
	// Close revokes the tokens the Source revokes and has not yet, until ctx
	// ends. Nothing may use the Source after it.
	Close(ctx context.Context)
}

// checkGrant refuses a grant other than p, with metadata: read allowed beside
// it since GitHub adds it to every installation token.
func (p Permission) checkGrant(granted map[string]string) error {
	for _, name := range slices.Sorted(maps.Keys(granted)) {
		level := granted[name]
		if name == p.name && level == p.level || name == "metadata" && level == "read" {
			continue
		}
		return fmt.Errorf("%w: %.64q: %.16q", ErrWiderGrant, name, level)
	}
	if granted[p.name] != p.level {
		return fmt.Errorf("%w: the grant lacks %s", ErrUnexpectedResponse, p)
	}
	return nil
}
