package web

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestGMPCacheReusesOnlySuccessfulAnswers(t *testing.T) {
	var cache gmpCache[string]
	calls := 0
	load := func(answer string, err error) func(context.Context) (string, error) {
		return func(context.Context) (string, error) {
			calls++
			return answer, err
		}
	}
	if _, err := cache.get(context.Background(), time.Minute, load("", errors.New("down"))); err == nil {
		t.Fatal("failed load returned no error")
	}
	if value, _ := cache.get(context.Background(), time.Minute, load("22.4", nil)); value != "22.4" || calls != 2 {
		t.Fatalf("after a failure: value=%q calls=%d, want a new load", value, calls)
	}
	if value, _ := cache.get(context.Background(), time.Minute, load("other", nil)); value != "22.4" || calls != 2 {
		t.Fatalf("within ttl: value=%q calls=%d, want the cached answer", value, calls)
	}
	if value, _ := cache.get(context.Background(), 0, load("23.1", nil)); value != "23.1" || calls != 3 {
		t.Fatalf("expired: value=%q calls=%d, want a new load", value, calls)
	}
}

func TestGMPCacheWaitersShareOneLoadAndCanGiveUp(t *testing.T) {
	var cache gmpCache[string]
	release := make(chan struct{})
	var calls atomic.Int32
	slow := func(context.Context) (string, error) {
		calls.Add(1)
		<-release
		return "22.4", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := cache.get(ctx, time.Minute, slow); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("waiter error = %v, want its own deadline", err)
	}
	waited := make(chan string)
	go func() {
		value, _ := cache.get(context.Background(), time.Minute, slow)
		waited <- value
	}()
	time.Sleep(10 * time.Millisecond)
	close(release)
	if value := <-waited; value != "22.4" || calls.Load() != 1 {
		t.Fatalf("value=%q calls=%d, want the shared load's answer from one call", value, calls.Load())
	}
}

func TestGMPCacheResetDropsInFlightLoad(t *testing.T) {
	var cache gmpCache[string]
	release := make(chan struct{})
	started := make(chan struct{})
	go func() {
		_, _ = cache.get(context.Background(), time.Minute, func(context.Context) (string, error) {
			close(started)
			<-release
			return "before", nil
		})
	}()
	<-started
	cache.reset()
	fresh := func(context.Context) (string, error) { return "after", nil }
	if value, _ := cache.get(context.Background(), time.Minute, fresh); value != "after" {
		t.Fatalf("after reset = %q, want a new load", value)
	}
	close(release)
	time.Sleep(10 * time.Millisecond)
	if value, _ := cache.get(context.Background(), time.Minute, fresh); value != "after" {
		t.Fatalf("old load published %q after a reset", value)
	}
}
