// Package fs is the sink.Sink that stores objects as files in one folder,
// such as a mounted PersistentVolumeClaim. An object appears under its key in
// one step, once it is whole and on disk, and several processes may share the
// folder.
package fs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/depthmark/ci-logbook/internal/sink"
)

const (
	// tempDir holds the objects being written. No key starts with a dot.
	tempDir = ".tmp"
	// staleAfter is how long after its last write a file in tempDir is one
	// a killed process left, not one another process is still writing.
	staleAfter = time.Hour

	dirMode  = 0o700
	fileMode = 0o600
)

// Sink stores objects under one folder, which it never leaves, even through a
// symbolic link. It is safe for concurrent use.
type Sink struct {
	root *os.Root
}

var _ sink.Sink = (*Sink)(nil)

// New returns the Sink of the folder at dir, which must exist. It refuses a
// folder it cannot write to, or whose file system has no hard links, and
// removes what a killed process left half written.
func New(dir string) (*Sink, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("opening the storage folder: %w", err)
	}
	s := &Sink{root: root}
	if err := s.prepare(); err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("writing to the storage folder %s: %w", dir, err)
	}
	return s, nil
}

func (s *Sink) prepare() error {
	if err := s.root.MkdirAll(tempDir, dirMode); err != nil {
		return err
	}
	if err := s.removeStale(); err != nil {
		return err
	}
	// The two steps every Create takes, so that a folder that cannot take
	// them stops the start and not the first log.
	probe, _, err := s.write(strings.NewReader(""))
	if err != nil {
		return err
	}
	defer func() { _ = s.root.Remove(probe) }()
	linked := probe + ".link"
	if err := s.root.Link(probe, linked); err != nil {
		return err
	}
	return s.root.Remove(linked)
}

func (s *Sink) removeStale() error {
	entries, err := fs.ReadDir(s.root.FS(), tempDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		info, err := e.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue // another process finished it
		}
		if err != nil {
			return err
		}
		if time.Since(info.ModTime()) < staleAfter {
			continue
		}
		if err := s.root.Remove(path.Join(tempDir, e.Name())); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// Create implements sink.Sink. It writes a temporary file, then links it to
// its key: unlike a rename, a link never replaces a file.
func (s *Sink) Create(ctx context.Context, key string, body io.Reader) (sink.Receipt, error) {
	if err := sink.CheckKey(key); err != nil {
		return sink.Receipt{}, err
	}
	temp, receipt, err := s.write(body)
	if err != nil {
		return sink.Receipt{}, fmt.Errorf("writing %s: %w", key, err)
	}
	defer func() { _ = s.root.Remove(temp) }()
	if err := ctx.Err(); err != nil {
		return sink.Receipt{}, fmt.Errorf("writing %s: %w", key, err)
	}
	if err := s.root.MkdirAll(path.Dir(key), dirMode); err != nil {
		return sink.Receipt{}, fmt.Errorf("creating the folder of %s: %w", key, err)
	}
	if err := s.root.Link(temp, key); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return sink.Receipt{}, fmt.Errorf("%w: %s", sink.ErrExists, key)
		}
		return sink.Receipt{}, fmt.Errorf("naming %s: %w", key, err)
	}
	if err := s.syncDirs(path.Dir(key)); err != nil {
		return sink.Receipt{}, fmt.Errorf("syncing the folder of %s: %w", key, err)
	}
	return receipt, nil
}

// Open implements sink.Sink.
func (s *Sink) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := sink.CheckKey(key); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := s.root.Open(key)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s", sink.ErrNotExist, key)
	}
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", key, err)
	}
	return f, nil
}

// write puts body in a temporary file, on disk before it returns, and leaves
// no file behind when it fails.
func (s *Sink) write(body io.Reader) (_ string, _ sink.Receipt, err error) {
	temp := path.Join(tempDir, rand.Text())
	f, err := s.root.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if err != nil {
		return "", sink.Receipt{}, err
	}
	defer func() {
		if err != nil {
			_ = f.Close()
			_ = s.root.Remove(temp)
		}
	}()
	digest := sha256.New()
	size, err := io.Copy(io.MultiWriter(f, digest), body)
	if err != nil {
		return "", sink.Receipt{}, err
	}
	if err := f.Sync(); err != nil {
		return "", sink.Receipt{}, err
	}
	if err := f.Close(); err != nil {
		return "", sink.Receipt{}, err
	}
	return temp, sink.Receipt{SHA256: hex.EncodeToString(digest.Sum(nil)), Size: size}, nil
}

// syncDirs puts dir's entries on disk, and those of each folder above it,
// since Create may have made them too.
func (s *Sink) syncDirs(dir string) error {
	for {
		d, err := s.root.Open(dir)
		if err != nil {
			return err
		}
		err = d.Sync()
		if closeErr := d.Close(); err == nil {
			err = closeErr
		}
		if err != nil || dir == "." {
			return err
		}
		dir = path.Dir(dir)
	}
}
