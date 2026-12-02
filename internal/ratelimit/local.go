/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ratelimit

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// LocalConfig governs the in-process keyed limiter.
//
// IdleEviction bounds how long a key's bucket survives without traffic
// before the janitor reclaims it. A low value (≈ a few minutes) is
// fine: under the token-bucket model an evicted key returns to a fresh
// burst, which is the same effect as the bucket having had time to
// refill. Default 30 minutes when zero.
//
// MaxKeys caps how many distinct (bucket, key) pairs the limiter will
// hold at once across ALL buckets. Under an IP-rotation attack the map
// would otherwise grow without bound. When the cap is hit, the oldest
// entry (by lastSeen) is evicted before inserting the new one. Default
// 100_000 when zero.
//
// Now is the time source — defaults to time.Now when nil. Tests pin
// this to drive deterministic refill / janitor behavior; production
// callers should leave it nil. Set at construction only — replacing
// it after NewLocal returns races with concurrent Allow calls.
type LocalConfig struct {
	IdleEviction time.Duration
	MaxKeys      int
	Now          func() time.Time
}

// Local is the in-process token-bucket Limiter implementation backed by
// golang.org/x/time/rate. It maintains one rate.Limiter per (bucket,
// key) pair, with a janitor goroutine that evicts entries the caller
// hasn't touched in IdleEviction.
type Local struct {
	policies     map[string]Policy
	idleEviction time.Duration
	maxKeys      int
	mu           sync.RWMutex
	buckets      map[string]map[string]*entry
	totalKeys    int
	stop         chan struct{}
	stopOnce     sync.Once
	now          func() time.Time
}

type entry struct {
	limiter      *rate.Limiter
	lastSeenUnix atomic.Int64 // unix nanoseconds; updated under RLock
}

func (e *entry) lastSeen() time.Time {
	return time.Unix(0, e.lastSeenUnix.Load())
}

func (e *entry) touch(now time.Time) {
	e.lastSeenUnix.Store(now.UnixNano())
}

// NewLocal constructs a Local limiter with the given named policies and
// starts the janitor against ctx — when ctx is canceled the janitor
// goroutine exits. Callers can also call Close() to stop the janitor
// without canceling ctx (useful in tests). Returns an error if any
// policy has a non-positive Burst (a zero burst means the limiter
// never admits anything, almost certainly a config mistake).
func NewLocal(ctx context.Context, policies map[string]Policy, cfg LocalConfig) (*Local, error) {
	for name, p := range policies {
		if p.Burst <= 0 {
			return nil, errors.New("ratelimit: policy " + name + " has burst <= 0")
		}
		if p.RPS < 0 {
			return nil, errors.New("ratelimit: policy " + name + " has rps < 0")
		}
	}
	if cfg.IdleEviction <= 0 {
		cfg.IdleEviction = 30 * time.Minute
	}
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = 100_000
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}

	pcopy := make(map[string]Policy, len(policies))
	for k, v := range policies {
		pcopy[k] = v
	}

	l := &Local{
		policies:     pcopy,
		idleEviction: cfg.IdleEviction,
		maxKeys:      cfg.MaxKeys,
		buckets:      make(map[string]map[string]*entry, len(policies)),
		stop:         make(chan struct{}),
		now:          cfg.Now,
	}
	go l.janitor(ctx)
	return l, nil
}

// Close stops the janitor goroutine. Idempotent. Either ctx
// cancellation OR Close() drains it; both is fine.
func (l *Local) Close() {
	l.stopOnce.Do(func() { close(l.stop) })
}

// Allow charges hits against the (bucket, key) bucket and returns a
// Decision. Unknown buckets return Allowed=true — this matches the
// nil-Limiter pass-through contract: a missing policy MUST NOT block
// traffic, and the misconfiguration would be caught at construction
// time anyway. The returned error is always nil for the local impl.
func (l *Local) Allow(_ context.Context, bucket, key string, hits int) (Decision, error) {
	policy, ok := l.policies[bucket]
	if !ok {
		return Decision{Allowed: true}, nil
	}
	if hits <= 0 {
		hits = 1
	}

	now := l.now()
	lim := l.getOrCreate(bucket, key, policy, now)

	res := lim.ReserveN(now, hits)
	if !res.OK() {
		// hits exceeds the bucket's burst — impossible with hits=1 and
		// burst>0, but defensive: treat as a denial with no useful
		// retry hint.
		return Decision{Allowed: false, Limit: int64(policy.Burst)}, nil
	}
	delay := res.DelayFrom(now)
	if delay > 0 {
		// Caller wasn't admitted right away — cancel the reservation
		// so we don't double-count, and report the wait.
		res.CancelAt(now)
		return Decision{
			Allowed:    false,
			RetryAfter: delay,
			Limit:      int64(policy.Burst),
			ResetAt:    now.Add(delay),
		}, nil
	}
	// Decision.Remaining is intentionally not populated by the local
	// impl: rate.Limiter has no API to read tokens-after-charge
	// atomically with the charge, and TokensAt(now) here would race
	// with concurrent Allow calls on the same bucket+key. A future
	// gubernator-backed impl returns Remaining as part of the same
	// RPC and can populate it accurately.
	return Decision{
		Allowed: true,
		Limit:   int64(policy.Burst),
	}, nil
}

func (l *Local) getOrCreate(bucket, key string, p Policy, now time.Time) *rate.Limiter {
	l.mu.RLock()
	if b, ok := l.buckets[bucket]; ok {
		if e, ok := b[key]; ok {
			e.touch(now)
			lim := e.limiter
			l.mu.RUnlock()
			return lim
		}
	}
	l.mu.RUnlock()

	l.mu.Lock()
	defer l.mu.Unlock()
	// Double-check after upgrading the lock.
	b, ok := l.buckets[bucket]
	if !ok {
		b = make(map[string]*entry)
		l.buckets[bucket] = b
	}
	if e, ok := b[key]; ok {
		e.touch(now)
		return e.limiter
	}

	if l.totalKeys >= l.maxKeys {
		l.evictSampledLocked()
	}

	lim := rate.NewLimiter(rate.Limit(p.RPS), p.Burst)
	e := &entry{limiter: lim}
	e.touch(now)
	b[key] = e
	l.totalKeys++
	return lim
}

// evictSampleSize bounds the approximate-LRU eviction sample. Evicting the
// oldest of a small random sample is O(1), versus the O(total-keys) exact-oldest
// scan this replaced — which fired on EVERY cold insert once the cap was hit, so
// an IP-rotation flood past maxKeys turned each admission into a full-map scan
// under the write lock, serializing the whole limiter (readers included, since a
// cache miss upgrades to the write lock). Precise LRU buys nothing here: an
// evicted bucket simply returns to a fresh burst (see LocalConfig), so an
// approximate victim is as good as the exact oldest for a token bucket.
const evictSampleSize = 8

// evictSampledLocked removes the oldest-by-lastSeen of up to evictSampleSize
// entries taken from the maps' randomized iteration order (Go re-randomizes the
// range start each call, so the leading entries are an unbiased-enough sample).
// O(evictSampleSize) instead of O(total-keys); when the live set is
// <= evictSampleSize the sample covers every entry, so eviction is then exact
// (preserving the small-map LRU behavior the tests assert). Under a flood the
// dominant bucket holds most entries and is thus the likely victim, keeping the
// map bounded without a full scan. Caller must hold the write lock.
func (l *Local) evictSampledLocked() {
	var (
		oldestBucket, oldestKey string
		oldestSeen              time.Time
		found                   bool
		n                       int
	)
sample:
	for bn, b := range l.buckets {
		for k, e := range b {
			ls := e.lastSeen()
			if !found || ls.Before(oldestSeen) {
				oldestBucket, oldestKey, oldestSeen, found = bn, k, ls, true
			}
			if n++; n >= evictSampleSize {
				break sample
			}
		}
	}
	if !found {
		return
	}
	delete(l.buckets[oldestBucket], oldestKey)
	l.totalKeys--
}

func (l *Local) janitor(ctx context.Context) {
	// Sweep at half the eviction window so on average a stale entry
	// lives 1.0–1.5x the configured idle time before being cleaned up.
	tick := l.idleEviction / 2
	if tick < time.Second {
		tick = time.Second
	}
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-l.stop:
			return
		case <-t.C:
			l.sweep()
		}
	}
}

func (l *Local) sweep() {
	cutoff := l.now().Add(-l.idleEviction)
	l.mu.Lock()
	defer l.mu.Unlock()
	for bn, b := range l.buckets {
		for k, e := range b {
			if e.lastSeen().Before(cutoff) {
				delete(b, k)
				l.totalKeys--
			}
		}
		if len(b) == 0 {
			delete(l.buckets, bn)
		}
	}
}

// keyCount returns the total number of live (bucket, key) entries.
// Test-only helper; exported via the test file in the same package.
func (l *Local) keyCount() int {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.totalKeys
}
