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
)

// gmpCache keeps the last successful answer for ttl. Holding the lock while
// loading lets concurrent page loads share one GMP call instead of each making one.
type gmpCache[T any] struct {
	mu     sync.Mutex
	value  T
	loaded time.Time
}

func (c *gmpCache[T]) get(ctx context.Context, ttl time.Duration, load func(context.Context) (T, error)) (T, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded.IsZero() && time.Since(c.loaded) < ttl {
		return c.value, nil
	}
	value, err := load(ctx)
	if err == nil {
		c.value, c.loaded = value, time.Now()
	}
	return value, err
}

// options returns the scanners, scan configurations, and port lists, cached
// briefly; a scanner added in Greenbone shows up within a minute.
func (s *Server) options(ctx context.Context) (gmp.Options, error) {
	return s.optionsCache.get(ctx, gmpOptionsTTL, s.greenbone.Options)
}
