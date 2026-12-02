/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package oracle

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeFetcher is a test-local Fetcher with a mutable next-value and
// optional error.
type fakeFetcher struct {
	mu    sync.Mutex
	price float64
	err   error
	calls atomic.Int32
}

func (f *fakeFetcher) Fetch(_ context.Context) (float64, error) {
	f.calls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return 0, f.err
	}
	return f.price, nil
}

func (f *fakeFetcher) set(price float64, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.price = price
	f.err = err
}

func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestRefresher_WarmUp_Succeeds(t *testing.T) {
	cache := NewCached(time.Minute, 0.01)
	fetcher := &fakeFetcher{price: 0.28}
	r := NewRefresher(cache, fetcher, time.Second, silentLogger())
	if err := r.WarmUp(context.Background(), time.Second); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	price, _, err := cache.Price(context.Background())
	if err != nil {
		t.Fatalf("Price after warmup: %v", err)
	}
	if price != 0.28 {
		t.Errorf("price = %v, want 0.28", price)
	}
}

func TestRefresher_WarmUp_FetcherErrorPropagates(t *testing.T) {
	cache := NewCached(time.Minute, 0.01)
	fetcher := &fakeFetcher{err: errors.New("boom")}
	r := NewRefresher(cache, fetcher, time.Second, silentLogger())
	err := r.WarmUp(context.Background(), 100*time.Millisecond)
	if err == nil {
		t.Fatal("want error")
	}
	// Cache untouched.
	_, _, perr := cache.Price(context.Background())
	if !errors.Is(perr, ErrNotYetPopulated) {
		t.Errorf("cache was unexpectedly updated: %v", perr)
	}
}

func TestRefresher_StartTicksAndUpdates(t *testing.T) {
	cache := NewCached(time.Minute, 0.01)
	fetcher := &fakeFetcher{price: 0.10}
	// Very short interval so a handful of ticks accumulate during
	// the test window.
	r := NewRefresher(cache, fetcher, 5*time.Millisecond, silentLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)

	// Give the goroutine several ticks to run.
	waitUntil(t, 500*time.Millisecond, func() bool {
		return fetcher.calls.Load() >= 3
	}, "expected at least 3 fetches")

	// Swap in a new value; the next tick should pick it up.
	fetcher.set(0.30, nil)
	waitUntil(t, 500*time.Millisecond, func() bool {
		price, _, err := cache.Price(context.Background())
		return err == nil && price == 0.30
	}, "expected cache to see updated price 0.30")

	r.Stop()
	// Stop must be idempotent.
	r.Stop()
}

func TestRefresher_RecoversAfterTransientError(t *testing.T) {
	cache := NewCached(time.Minute, 0.01)
	fetcher := &fakeFetcher{err: errors.New("transient")}
	r := NewRefresher(cache, fetcher, 5*time.Millisecond, silentLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)

	// Wait for several failing ticks.
	waitUntil(t, 500*time.Millisecond, func() bool {
		return fetcher.calls.Load() >= 2
	}, "expected at least 2 fetch attempts")

	// Still not populated.
	_, _, err := cache.Price(context.Background())
	if !errors.Is(err, ErrNotYetPopulated) {
		t.Errorf("cache should still be empty: %v", err)
	}

	// Fix the fetcher; next tick populates.
	fetcher.set(0.42, nil)
	waitUntil(t, 500*time.Millisecond, func() bool {
		price, _, err := cache.Price(context.Background())
		return err == nil && price == 0.42
	}, "expected cache to populate after fetcher recovered")

	r.Stop()
}

func TestRefresher_Start_IdempotentAndStopWorks(t *testing.T) {
	cache := NewCached(time.Minute, 0.01)
	fetcher := &fakeFetcher{price: 0.1}
	r := NewRefresher(cache, fetcher, 5*time.Millisecond, silentLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	r.Start(ctx) // second Start is a no-op; must not spawn a second goroutine

	// Brief wait so at least one tick lands.
	time.Sleep(20 * time.Millisecond)
	r.Stop()
}

// waitUntil polls cond() every millisecond until it returns true or
// the budget expires. Keeps the refresher tests from being flaky on a
// slow CI runner while still failing clearly when the expected state
// never arrives.
func waitUntil(t *testing.T, budget time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(budget)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("timed out after %s: %s", budget, msg)
}
