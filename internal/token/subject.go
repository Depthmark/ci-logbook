package token

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// maxSubjectTokenBytes caps a projected token file: a Kubernetes
// service-account JWT is under 2 KB.
const maxSubjectTokenBytes = 16 << 10

// ErrNoUnusedToken marks an exchange that waits for Kubernetes to renew the
// ServiceAccount tokens.
var ErrNoUnusedToken = errors.New("github-sts has seen every ServiceAccount token of this pod, and accepts each one once: Kubernetes renews them within about 10 minutes, and more token files give more of them")

// SubjectTokens hands out the ServiceAccount tokens of a folder, one file
// each, and each token once, since github-sts refuses one it has seen. The
// STSSources of a pod share one. It is safe for concurrent use.
type SubjectTokens struct {
	dir string

	mu   sync.Mutex
	used map[[sha256.Size]byte]bool // the tokens of dir already shown, guarded by mu
}

// NewSubjectTokens returns the SubjectTokens of the folder dir. It reads
// nothing: Kubernetes renews the files, so they are read at each exchange.
func NewSubjectTokens(dir string) (*SubjectTokens, error) {
	if dir == "" {
		return nil, fmt.Errorf("%w: the token folder is required", ErrInvalidConfig)
	}
	return &SubjectTokens{dir: dir}, nil
}

// take returns a token no caller got before, or ErrNoUnusedToken.
func (s *SubjectTokens) take() (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unused, _, err := s.unused()
	if err != nil {
		return "", fmt.Errorf("reading the ServiceAccount tokens for github-sts: %w", err)
	}
	if len(unused) == 0 {
		return "", ErrNoUnusedToken
	}
	s.used[sha256.Sum256([]byte(unused[0]))] = true
	return unused[0], nil
}

// giveBack lets take return tok again.
func (s *SubjectTokens) giveBack(tok string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.used, sha256.Sum256([]byte(tok)))
}

// left returns how many tokens take can still return now, of how many files.
// A folder it cannot read has none left; take reports why.
func (s *SubjectTokens) left() (left, total int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	unused, total, _ := s.unused()
	return len(unused), total
}

// unused reads the tokens of the folder, returns those not shown yet and how
// many it found, and forgets the shown ones Kubernetes has replaced. mu must
// be held.
func (s *SubjectTokens) unused() (unused []string, found int, err error) {
	files, err := os.ReadDir(s.dir)
	if err != nil {
		return nil, 0, err
	}
	used := make(map[[sha256.Size]byte]bool)
	for _, f := range files {
		// Kubernetes keeps folders of its own here, such as "..data".
		if strings.HasPrefix(f.Name(), "..") {
			continue
		}
		tok, err := readSubjectToken(filepath.Join(s.dir, f.Name()))
		if err != nil {
			return nil, 0, err
		}
		found++
		if sum := sha256.Sum256([]byte(tok)); s.used[sum] {
			used[sum] = true
		} else {
			unused = append(unused, tok)
		}
	}
	if found == 0 {
		return nil, 0, fmt.Errorf("%w: the folder %s holds no token", ErrInvalidConfig, s.dir)
	}
	s.used = used
	return unused, found, nil
}

func readSubjectToken(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSubjectTokenBytes+1))
	if err != nil {
		return "", err
	}
	data = bytes.TrimSpace(data)
	switch {
	case len(data) > maxSubjectTokenBytes:
		return "", fmt.Errorf("%w: the token file %s is over %d bytes", ErrInvalidConfig, path, maxSubjectTokenBytes)
	case len(data) == 0:
		return "", fmt.Errorf("%w: the token file %s is empty", ErrInvalidConfig, path)
	}
	return string(data), nil
}
