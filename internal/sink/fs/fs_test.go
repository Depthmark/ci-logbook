package fs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/depthmark/ci-logbook/internal/sink"
	"github.com/depthmark/ci-logbook/internal/sink/sinktest"
)

func open(t *testing.T, dir string) *Sink {
	t.Helper()
	s, err := New(dir)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestSink_Conformance(t *testing.T) {
	sinktest.Run(t, func(t *testing.T) sink.Sink { return open(t, t.TempDir()) })
}

// files lists every file under dir, with its mode.
func files(t *testing.T, dir string) map[string]fs.FileMode {
	t.Helper()
	out := map[string]fs.FileMode{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		out[rel] = info.Mode()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCreate_OnlyTheOwnerReads(t *testing.T) {
	dir := t.TempDir()
	if _, err := open(t, dir).Create(t.Context(), "ops/v1/log.raw.gz", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	got := files(t, dir)
	if len(got) != 1 || got["ops/v1/log.raw.gz"] != 0o600 {
		t.Fatalf("got files %v, want only ops/v1/log.raw.gz, mode 0600", got)
	}
}

func TestCreate_FailedWriteLeavesNoFile(t *testing.T) {
	dir := t.TempDir()
	s := open(t, dir)
	body := io.MultiReader(strings.NewReader("half"), iotest.ErrReader(errors.New("cut")))
	if _, err := s.Create(t.Context(), "ops/log", body); err == nil {
		t.Fatal("got no error")
	}
	if got := files(t, dir); len(got) != 0 {
		t.Fatalf("got files %v, want none", got)
	}
}

func TestNew_RemovesOnlyWhatAKilledProcessLeft(t *testing.T) {
	dir := t.TempDir()
	open(t, dir)
	old, current := filepath.Join(dir, tempDir, "old"), filepath.Join(dir, tempDir, "current")
	for _, p := range []string{old, current} {
		if err := os.WriteFile(p, []byte("half a log"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * staleAfter)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	open(t, dir)
	if _, ok := files(t, dir)[tempDir+"/old"]; ok {
		t.Error("the old file is still there")
	}
	if _, ok := files(t, dir)[tempDir+"/current"]; !ok {
		t.Error("a file another process is writing was removed")
	}
}

func TestCreate_NeverLeavesTheFolder(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	s := open(t, dir)
	if err := os.Symlink(outside, filepath.Join(dir, "ops")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(t.Context(), "ops/log", strings.NewReader("x")); err == nil {
		t.Error("got no error through a symbolic link that leaves the folder")
	}
	if got := files(t, outside); len(got) != 0 {
		t.Errorf("got files %v outside the folder", got)
	}
}

func TestNew_Refused(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root can write to a read-only folder; run as another user")
	}
	readOnly := t.TempDir()
	if err := os.Chmod(readOnly, 0o500); err != nil { //nolint:gosec // a folder needs its execute bit
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{
		"missing":   filepath.Join(t.TempDir(), "missing"),
		"read-only": readOnly,
		"a file":    file,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := New(dir); err == nil {
				t.Fatal("got no error")
			}
		})
	}
}
