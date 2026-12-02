/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLocal_AllowUnderBurst(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1, Burst: 3},
	}, LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for i := 0; i < 3; i++ {
		dec, err := l.Allow(ctx, "b", "k1", 1)
		if err != nil {
			t.Fatalf("err: %v", err)
		}
		if !dec.Allowed {
			t.Fatalf("hit %d denied; want allow", i)
		}
	}
}

func TestLocal_DenyOverBurst(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// pin time so we don't accrue tokens between calls.
	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1, Burst: 2},
	}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	for i := 0; i < 2; i++ {
		dec, _ := l.Allow(ctx, "b", "k1", 1)
		if !dec.Allowed {
			t.Fatalf("hit %d denied; want allow", i)
		}
	}
	dec, _ := l.Allow(ctx, "b", "k1", 1)
	if dec.Allowed {
		t.Fatalf("3rd hit allowed; want deny")
	}
	if dec.RetryAfter <= 0 {
		t.Errorf("retry-after = %v; want >0", dec.RetryAfter)
	}
	// At RPS=1, retry-after should be ~1s (one token's worth of refill).
	if dec.RetryAfter > 2*time.Second {
		t.Errorf("retry-after = %v; want <=2s", dec.RetryAfter)
	}
}

func TestLocal_BucketsIndependent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"a": {RPS: 1, Burst: 1},
		"b": {RPS: 1, Burst: 1},
	}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if dec, _ := l.Allow(ctx, "a", "k1", 1); !dec.Allowed {
		t.Errorf("bucket a first call denied")
	}
	// Bucket a now empty for k1, but bucket b should still allow.
	if dec, _ := l.Allow(ctx, "b", "k1", 1); !dec.Allowed {
		t.Errorf("bucket b first call denied")
	}
	// Both should now be empty.
	if dec, _ := l.Allow(ctx, "a", "k1", 1); dec.Allowed {
		t.Errorf("bucket a second call allowed")
	}
	if dec, _ := l.Allow(ctx, "b", "k1", 1); dec.Allowed {
		t.Errorf("bucket b second call allowed")
	}
}

func TestLocal_KeysIndependent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1, Burst: 1},
	}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if dec, _ := l.Allow(ctx, "b", "k1", 1); !dec.Allowed {
		t.Errorf("k1 first call denied")
	}
	if dec, _ := l.Allow(ctx, "b", "k2", 1); !dec.Allowed {
		t.Errorf("k2 first call denied")
	}
	if dec, _ := l.Allow(ctx, "b", "k1", 1); dec.Allowed {
		t.Errorf("k1 second call allowed")
	}
}

func TestLocal_UnknownBucketAllows(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := NewLocal(ctx, map[string]Policy{}, LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	dec, err := l.Allow(ctx, "missing", "k", 1)
	if err != nil {
		t.Fatal(err)
	}
	if !dec.Allowed {
		t.Errorf("unknown bucket denied; want pass-through")
	}
}

func TestLocal_RefillAfterWait(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 10, Burst: 1},
	}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if dec, _ := l.Allow(ctx, "b", "k", 1); !dec.Allowed {
		t.Fatal("first call denied")
	}
	if dec, _ := l.Allow(ctx, "b", "k", 1); dec.Allowed {
		t.Fatal("second call allowed before refill")
	}
	// Advance time by 200ms — at RPS=10 that's 2 tokens of refill,
	// capped at burst=1.
	now = now.Add(200 * time.Millisecond)
	if dec, _ := l.Allow(ctx, "b", "k", 1); !dec.Allowed {
		t.Errorf("post-refill call denied")
	}
}

func TestLocal_JanitorEvictsIdle(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1, Burst: 1},
	}, LocalConfig{IdleEviction: 2 * time.Second, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	_, _ = l.Allow(ctx, "b", "k1", 1)
	_, _ = l.Allow(ctx, "b", "k2", 1)
	if got := l.keyCount(); got != 2 {
		t.Fatalf("pre-sweep keys = %d; want 2", got)
	}

	// Drive the sweep manually with the clock advanced past the cutoff.
	now = now.Add(10 * time.Second)
	l.sweep()
	if got := l.keyCount(); got != 0 {
		t.Errorf("post-sweep keys = %d; want 0", got)
	}
}

func TestLocal_LRUEvictsOldest(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1, Burst: 1},
	}, LocalConfig{MaxKeys: 2, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	_, _ = l.Allow(ctx, "b", "k1", 1)
	now = now.Add(time.Second)
	_, _ = l.Allow(ctx, "b", "k2", 1)
	now = now.Add(time.Second)
	// Inserting k3 should push k1 (oldest) out.
	_, _ = l.Allow(ctx, "b", "k3", 1)

	if got := l.keyCount(); got != 2 {
		t.Errorf("keyCount = %d; want 2", got)
	}
	l.mu.RLock()
	_, hasK1 := l.buckets["b"]["k1"]
	_, hasK2 := l.buckets["b"]["k2"]
	_, hasK3 := l.buckets["b"]["k3"]
	l.mu.RUnlock()
	if hasK1 {
		t.Errorf("k1 still present; should have been evicted")
	}
	if !hasK2 || !hasK3 {
		t.Errorf("k2=%v k3=%v; both should be present", hasK2, hasK3)
	}
}

func TestLocal_RejectsNegativePolicy(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := NewLocal(ctx, map[string]Policy{"b": {RPS: 1, Burst: 0}}, LocalConfig{}); err == nil {
		t.Errorf("burst=0 accepted; want error")
	}
	if _, err := NewLocal(ctx, map[string]Policy{"b": {RPS: -1, Burst: 1}}, LocalConfig{}); err == nil {
		t.Errorf("rps=-1 accepted; want error")
	}
}

func TestLocal_NilLimiterPassThrough(t *testing.T) {
	t.Parallel()
	dec := Allow(context.Background(), nil, "any", "key", 1)
	if !dec.Allowed {
		t.Errorf("nil limiter denied")
	}
}

// TestLocal_RaceGetOrCreate hammers the get-or-create path with
// concurrent goroutines on the same (bucket, key). Run with -race.
func TestLocal_RaceGetOrCreate(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	l, err := NewLocal(ctx, map[string]Policy{
		"b": {RPS: 1000, Burst: 1000},
	}, LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	const goroutines = 50
	const callsPerG = 50
	var wg sync.WaitGroup
	var allowed int64
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func() {
			defer wg.Done()
			for i := 0; i < callsPerG; i++ {
				dec, _ := l.Allow(ctx, "b", "shared", 1)
				if dec.Allowed {
					atomic.AddInt64(&allowed, 1)
				}
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt64(&allowed); got == 0 {
		t.Errorf("zero allowed under concurrent load; map may be broken")
	}
}

func TestLocal_CloseIdempotent(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := NewLocal(ctx, map[string]Policy{"b": {RPS: 1, Burst: 1}}, LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
	l.Close() // must not panic
}
