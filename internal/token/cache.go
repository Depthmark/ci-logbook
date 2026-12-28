package token

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
)

const (
	// maxCacheEntries bounds the cached tokens, one per repository
	// (concurrency/5). Past it, a token is used once and not kept.
	maxCacheEntries = 10_000
	// idleAfter is how long after its last use a token is revoked. The jobs
	// of one run end seconds apart, so they share a token. It must be longer
	// than a call to GitHub may last, 30 seconds.
	idleAfter = time.Minute
	// maxRevocations is how many tokens close revokes at once.
	maxRevocations = 8
)

// cache keeps one token per key until refreshBefore its expiry, and runs one
// fetch per key for every concurrent caller. Each token it fetched is revoked
// once idleAfter has passed since its last use. A token without an expiry is
// used once and never kept: github-sts says to refresh it on a schedule of
// the caller's own, and no fetch is the safest one.
type cache struct {
	now    func() time.Time
	fetch  func(ctx context.Context, key string) (ghkit.Token, error)
	revoke func(ctx context.Context, key string, tok ghkit.Token)
	// spare returns how many tokens can be fetched now, and at most.
	spare func() (left, total int)

	mu      sync.Mutex
	entries map[string]*entry   // the token of each key, guarded by mu
	open    map[*entry]struct{} // every token not revoked yet, guarded by mu
	flight  flight
}

// entry is a token that was fetched. Its cache's mu guards it.
type entry struct {
	key  string
	tok  ghkit.Token
	used time.Time
	idle *time.Timer // calls retire
}

func newCache(now func() time.Time, fetch func(context.Context, string) (ghkit.Token, error), revoke func(context.Context, string, ghkit.Token), spare func() (left, total int)) *cache {
	return &cache{now: now, fetch: fetch, revoke: revoke, spare: spare, entries: make(map[string]*entry), open: make(map[*entry]struct{})}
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
	e, ok := c.entries[key]
	if ok && c.fresh(e.tok) {
		e.used = time.Now()
		return e.tok, true
	}
	// A call may still be using an old token: retire ends it.
	delete(c.entries, key)
	return ghkit.Token{}, false
}

func (c *cache) store(key string, tok ghkit.Token) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &entry{key: key, tok: tok, used: time.Now()}
	e.idle = time.AfterFunc(idleAfter, func() { c.retire(e) })
	c.open[e] = struct{}{}
	if c.fresh(tok) && len(c.entries) < maxCacheEntries {
		c.entries[key] = e
	}
}

// retire revokes e's token once it was not used for idleAfter. It keeps e when
// a quarter of what can be fetched is gone, or when there is not one left for
// each cached token: no log may wait, or be lost, because a token was revoked
// early. TestSTSSource_AnHourOfLoad holds the rule to that.
func (c *cache) retire(e *entry) {
	spare, total := c.spare()
	c.mu.Lock()
	if wait := idleAfter - time.Since(e.used); wait > 0 {
		e.idle.Reset(wait)
		c.mu.Unlock()
		return
	}
	if c.entries[e.key] == e {
		if c.fresh(e.tok) && (spare < len(c.entries) || 4*spare < 3*total) {
			e.idle.Reset(idleAfter)
			c.mu.Unlock()
			return
		}
		delete(c.entries, e.key)
	}
	_, open := c.open[e]
	delete(c.open, e)
	c.mu.Unlock()
	if open {
		c.revoke(context.Background(), e.key, e.tok)
	}
}

// drop removes key's token if it is still value, as after a 401. There is
// nothing left to revoke.
func (c *cache) drop(key, value string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.entries[key]; ok && e.tok.Value == value {
		e.idle.Stop()
		delete(c.entries, key)
		delete(c.open, e)
	}
}

// close revokes every token still open, until ctx ends. A fetch goes on after
// its callers stop waiting, so close then waits for those and revokes theirs.
func (c *cache) close(ctx context.Context) {
	c.revokeOpen(ctx)
	c.flight.wait(ctx)
	c.revokeOpen(ctx)
}

func (c *cache) revokeOpen(ctx context.Context) {
	c.mu.Lock()
	open := c.open
	c.open, c.entries = make(map[*entry]struct{}), make(map[string]*entry)
	c.mu.Unlock()
	slots := make(chan struct{}, maxRevocations)
	var revocations sync.WaitGroup
	for e := range open {
		e.idle.Stop()
		slots <- struct{}{}
		revocations.Go(func() {
			c.revoke(ctx, e.key, e.tok)
			<-slots
		})
	}
	revocations.Wait()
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

// wait returns once the calls running now have ended, or ctx has.
func (f *flight) wait(ctx context.Context) {
	f.mu.Lock()
	running := slices.Collect(maps.Values(f.calls))
	f.mu.Unlock()
	for _, c := range running {
		select {
		case <-c.done:
		case <-ctx.Done():
			return
		}
	}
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
