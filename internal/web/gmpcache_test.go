package web

import (
	"context"
	"errors"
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
