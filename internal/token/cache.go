package token

import (
	"context"
	"fmt"
	"sync"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
)

// maxCacheEntries bounds the cached tokens, one per repository
// (concurrency/5). Past it, the token closest to its expiry is dropped.
const maxCacheEntries = 10_000

// cache keeps one token per key until refreshBefore its expiry, and runs one
// fetch per key for every concurrent caller. A token without an expiry is
// used once and never kept: github-sts says to refresh it on a schedule of
// the caller's own, and no fetch is the safest one.
type cache struct {
	now   func() time.Time
	fetch func(ctx context.Context, key string) (ghkit.Token, error)

	mu      sync.Mutex
	entries map[string]ghkit.Token // guarded by mu
	flight  flight
}

func newCache(now func() time.Time, fetch func(context.Context, string) (ghkit.Token, error)) *cache {
	return &cache{now: now, fetch: fetch, entries: make(map[string]ghkit.Token)}
}

func (c *cache) get(ctx context.Context, key string) (ghkit.Token, error) {
	if tok, ok := c.lookup(key); ok {
		return tok, nil
	}
	return c.flight.do(ctx, key, func(ctx context.Context) (ghkit.Token, error) {
		// A flight that ended just before this one began may have stored it.
		if tok, ok := c.lookup(key); ok {
			return tok, nil
		}
		tok, err := c.fetch(ctx, key)
		if err != nil {
			return ghkit.Token{}, err
		}
		c.store(key, tok)
		return tok, nil
	})
}

func (c *cache) fresh(tok ghkit.Token) bool {
	return !tok.ExpiresAt.IsZero() && c.now().Before(tok.ExpiresAt.Add(-refreshBefore))
}

func (c *cache) lookup(key string) (ghkit.Token, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	tok, ok := c.entries[key]
	if ok && c.fresh(tok) {
		return tok, true
	}
	delete(c.entries, key)
	return ghkit.Token{}, false
}

func (c *cache) store(key string, tok ghkit.Token) {
	if !c.fresh(tok) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) >= maxCacheEntries {
		for k, t := range c.entries {
			if !c.fresh(t) {
				delete(c.entries, k)
			}
		}
	}
	if len(c.entries) >= maxCacheEntries {
		soonest := ""
		for k, t := range c.entries {
			if soonest == "" || t.ExpiresAt.Before(c.entries[soonest].ExpiresAt) {
				soonest = k
			}
		}
		delete(c.entries, soonest)
	}
	c.entries[key] = tok
}

// drop removes key's token if it is still value, as after a 401.
func (c *cache) drop(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if tok, ok := c.entries[key]; ok && tok.Value == value {
		delete(c.entries, key)
	}
}

// flight collapses concurrent fetches of one key into one, as singleflight
// does outside the standard library (dependencies/1), after go-ghkit's
// flight.go. The fetch runs detached from the callers' cancellation, bounded
// by exchangeTimeout; each caller still stops waiting when its own context
// ends.
type flight struct {
	mu    sync.Mutex
	calls map[string]*call // guarded by mu
}

type call struct {
	done chan struct{}
	tok  ghkit.Token
	err  error
}

func (f *flight) do(ctx context.Context, key string, fn func(context.Context) (ghkit.Token, error)) (ghkit.Token, error) {
	f.mu.Lock()
	c, ok := f.calls[key]
	if !ok {
		if f.calls == nil {
			f.calls = make(map[string]*call)
		}
		c = &call{done: make(chan struct{})}
		f.calls[key] = c
		runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), exchangeTimeout)
		// The goroutine ends when fn does, which exchangeTimeout bounds.
		go func() {
			defer cancel()
			c.tok, c.err = fn(runCtx)
			f.mu.Lock()
			delete(f.calls, key)
			f.mu.Unlock()
			close(c.done)
		}()
	}
	f.mu.Unlock()

	select {
	case <-c.done:
		return c.tok, c.err
	case <-ctx.Done():
		return ghkit.Token{}, fmt.Errorf("waiting for a github-sts exchange: %w", ctx.Err())
	}
}
