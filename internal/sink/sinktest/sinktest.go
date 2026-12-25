// Package sinktest is the conformance suite of sink.Sink. Each Sink runs it
// unchanged from its own tests, so capture can rely on the same behaviour of
// a folder and of a cloud's object storage.
package sinktest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"github.com/depthmark/ci-logbook/internal/sink"
)

const key = "ops/v1/github.com/1/2/2026/12/run-3.1/job-4/log.raw.gz"

// Run checks the Sinks open returns. Each call of open must return an empty
// one.
func Run(t *testing.T, open func(t *testing.T) sink.Sink) {
	t.Helper()

	t.Run("stores the bytes it receives", func(t *testing.T) {
		s := open(t)
		for name, body := range map[string][]byte{
			"small": []byte("a log line\n"),
			"empty": {},
			"large": bytes.Repeat([]byte("0123456789abcdef"), 1<<16), // 1 MiB
		} {
			receipt, err := s.Create(t.Context(), key+"-"+name, bytes.NewReader(body))
			if err != nil {
				t.Fatalf("%s: Create: %v", name, err)
			}
			digest := sha256.Sum256(body)
			if want := (sink.Receipt{SHA256: hex.EncodeToString(digest[:]), Size: int64(len(body))}); receipt != want {
				t.Errorf("%s: got receipt %+v, want %+v", name, receipt, want)
			}
			if got := read(t, s, key+"-"+name); !bytes.Equal(got, body) {
				t.Errorf("%s: Open returned %d bytes that differ from the %d stored", name, len(got), len(body))
			}
		}
	})

	t.Run("never replaces an object", func(t *testing.T) {
		s := open(t)
		if _, err := s.Create(t.Context(), key, strings.NewReader("first")); err != nil {
			t.Fatalf("first Create: %v", err)
		}
		if _, err := s.Create(t.Context(), key, strings.NewReader("second")); !errors.Is(err, sink.ErrExists) {
			t.Fatalf("second Create: got %v, want ErrExists", err)
		}
		if got := read(t, s, key); string(got) != "first" {
			t.Fatalf("got %q, want the first object", got)
		}
	})

	t.Run("lets one of many writers win", func(t *testing.T) {
		s := open(t)
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wg.Go(func() {
				_, errs[i] = s.Create(t.Context(), key, strings.NewReader(strings.Repeat(string(rune('a'+i)), 1<<16)))
			})
		}
		wg.Wait()
		won := -1
		for i, err := range errs {
			switch {
			case err == nil && won < 0:
				won = i
			case err == nil:
				t.Fatalf("writers %d and %d both created the object", won, i)
			case !errors.Is(err, sink.ErrExists):
				t.Fatalf("writer %d: got %v, want ErrExists", i, err)
			}
		}
		if won < 0 {
			t.Fatal("no writer created the object")
		}
		if got, want := string(read(t, s, key)), strings.Repeat(string(rune('a'+won)), 1<<16); got != want {
			t.Fatal("the object is not the winner's")
		}
	})

	t.Run("stores nothing when the body fails", func(t *testing.T) {
		s := open(t)
		cut := errors.New("the stream was cut")
		if _, err := s.Create(t.Context(), key, io.MultiReader(strings.NewReader("half a log"), iotest.ErrReader(cut))); !errors.Is(err, cut) {
			t.Fatalf("got %v, want the body's error", err)
		}
		absent(t, s, key)
		if _, err := s.Create(t.Context(), key, strings.NewReader("the whole log")); err != nil {
			t.Fatalf("Create after a failed one: %v", err)
		}
	})

	t.Run("stores nothing once the context ends", func(t *testing.T) {
		s := open(t)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := s.Create(ctx, key, strings.NewReader("too late")); !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v, want context.Canceled", err)
		}
		absent(t, s, key)
	})

	t.Run("refuses a key that is not one", func(t *testing.T) {
		s := open(t)
		for _, bad := range []string{"", "/etc/passwd", "../up", "ops/../../up", "ops//log", "ops/", ".tmp/x", "ops/a b", "ops/a\n", strings.Repeat("a", 1025)} {
			if _, err := s.Create(t.Context(), bad, strings.NewReader("x")); !errors.Is(err, sink.ErrInvalidKey) {
				t.Errorf("Create(%.20q): got %v, want ErrInvalidKey", bad, err)
			}
			if _, err := s.Open(t.Context(), bad); !errors.Is(err, sink.ErrInvalidKey) {
				t.Errorf("Open(%.20q): got %v, want ErrInvalidKey", bad, err)
			}
		}
	})
}

func read(t *testing.T, s sink.Sink, key string) []byte {
	t.Helper()
	rc, err := s.Open(t.Context(), key)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("reading the object: %v", err)
	}
	return data
}

func absent(t *testing.T, s sink.Sink, key string) {
	t.Helper()
	rc, err := s.Open(t.Context(), key)
	if err == nil {
		_ = rc.Close()
	}
	if !errors.Is(err, sink.ErrNotExist) {
		t.Fatalf("Open: got %v, want ErrNotExist", err)
	}
}
