package web

import (
	"context"
	"sync"
	"time"

	"openvasconf/internal/gmp"
)

// Every GMP call opens and authenticates a new gvmd connection, which takes
// seconds while scans run, so page loads reuse recent answers.
const (
	gmpVersionTTL = 15 * time.Second
	gmpOptionsTTL = time.Minute
	// Operations and drift show live scan state, so they are kept shorter and
	// a scan start or stop clears the operations answer.
	gmpOperationsTTL = 15 * time.Second
	gmpDriftTTL      = 30 * time.Second
	// driftInspections bounds the parallel GMP connections of one drift check.
	driftInspections = 4
)

// gmpLoadTimeout bounds a shared load, which no longer follows the context of
// the request that started it.
const gmpLoadTimeout = 30 * time.Second

// gmpCache keeps the last successful answer for ttl. Concurrent callers share
// one load instead of each opening GMP connections, and each caller stops
// waiting when its own request ends.
type gmpCache[T any] struct {
	mu      sync.Mutex
	value   T
	loaded  time.Time
	pending *gmpLoad[T]
	// generation changes on reset, so a load started before it neither
	// publishes its answer nor clears a newer pending load.
	generation uint64
}

type gmpLoad[T any] struct {
	done  chan struct{}
	value T
	err   error
}

func (c *gmpCache[T]) get(ctx context.Context, ttl time.Duration, load func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	if !c.loaded.IsZero() && time.Since(c.loaded) < ttl {
		value := c.value
		c.mu.Unlock()
		return value, nil
	}
	call := c.pending
	if call == nil {
		call = &gmpLoad[T]{done: make(chan struct{})}
		c.pending = call
		generation := c.generation
		go func() {
			loadCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), gmpLoadTimeout)
			defer cancel()
			call.value, call.err = load(loadCtx)
			c.mu.Lock()
			if generation == c.generation {
				if call.err == nil {
					c.value, c.loaded = call.value, time.Now()
				}
				c.pending = nil
			}
			c.mu.Unlock()
			close(call.done)
		}()
	}
	c.mu.Unlock()
	select {
	case <-call.done:
		return call.value, call.err
	case <-ctx.Done():
		var zero T
		return zero, ctx.Err()
	}
}

func (c *gmpCache[T]) reset() {
	c.mu.Lock()
	c.loaded, c.pending = time.Time{}, nil
	c.generation++
	c.mu.Unlock()
}

// options returns the scanners, scan configurations, and port lists, cached
// briefly; a scanner added in Greenbone shows up within a minute.
func (s *Server) options(ctx context.Context) (gmp.Options, error) {
	return s.optionsCache.get(ctx, gmpOptionsTTL, s.greenbone.Options)
}
