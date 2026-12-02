/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"container/heap"
	"context"
	"errors"
	"hash/fnv"
	"math"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// payerFundsGate binds a reserve to a scarce on-chain resource — the payer's
// prepaid-pool opt-in — so a signature alone (free keypairs) can't field an
// unbounded sybil fleet against the ticket store. It answers "is this payer
// opted into the escrow app?" from an in-memory cache, falling back to a
// single, budgeted algod read on a miss.
//
// The scale invariant: NO per-request algod read may enter
// the reserve path. Steady-state opted-in payers are served entirely from the
// cache (a long positive TTL, since opt-in is durable on-chain state). The
// residual hole — an attacker mints a fresh keypair per request, so every
// request is a cache miss and a chain read — is closed by the cold-miss
// budget: it caps the RATE and CONCURRENCY of misses that reach algod and fails
// closed when exhausted, rather than letting a key-rotating flood amplify into
// an AccountInformation storm.
//
// Sybil-robust only once zs.require_payer_sig is on: with the signature
// unenforced an attacker passes this gate by naming any known-opted-in address
// while rotating to dodge the per-account quota. The gate can land and run
// independently, but its DDoS guarantee is realized only after the sig knob
// flips.
type payerFundsGate struct {
	checker payerOptInChecker
	maxKeys int
	now     func() time.Time

	sf     singleflight.Group
	budget *coldMissBudget

	mu   sync.Mutex
	seen map[string]payerFundsEntry
	// exp is a min-heap of (addr, expiry) ordered by expiry so store's expiry +
	// at-cap eviction pop only the earliest-expiring entries — O(log n) amortized
	// — instead of the O(n) full-map sweep that ran on every cache miss. Under a
	// key-rotating flood (every request a fresh, never-seen payer) EVERY OptedIn
	// is a miss and a store, so the old sweep turned the flood into an O(n²) scan
	// on the reserve hot path — exactly the amplification the cold-miss budget
	// exists to prevent. seen is authoritative; a heap node is stale (discarded on
	// pop) when it doesn't match seen[addr].expiry, which happens when a
	// re-checked entry is re-stored with a fresh TTL (negative→positive, or a
	// refreshed positive). Only misses touch the heap; a cache hit (the
	// steady-state opted-in payer) never does.
	exp payerFundsExpiryHeap
}

// payerOptInChecker is the escrow surface the gate needs — one
// AccountInformation-backed opt-in probe. *escrow.Client satisfies it.
type payerOptInChecker interface {
	IsPayerOptedIn(ctx context.Context, payerAddr string) (bool, error)
}

type payerFundsEntry struct {
	optedIn bool
	expiry  time.Time
}

// payerFundsHeapItem is one (addr, expiry) node in the expiry min-heap. expiry
// is the value at push time; expireLocked/evictOneLocked reconcile it against the
// authoritative seen[addr].expiry to detect stale nodes.
type payerFundsHeapItem struct {
	addr   string
	expiry time.Time
}

type payerFundsExpiryHeap []payerFundsHeapItem

func (h payerFundsExpiryHeap) Len() int           { return len(h) }
func (h payerFundsExpiryHeap) Less(i, j int) bool { return h[i].expiry.Before(h[j].expiry) }
func (h payerFundsExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *payerFundsExpiryHeap) Push(x any)        { *h = append(*h, x.(payerFundsHeapItem)) }
func (h *payerFundsExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}

// ErrColdMissBudget signals the cold-miss budget denied a fresh chain read.
// The handler fails closed (503 + Retry-After) rather than call algod, since
// failing open would reopen the exact slot-exhaustion hole the gate closes.
var ErrColdMissBudget = errors.New("payer funds: cold-miss budget exhausted")

const (
	// Positive TTL is long and jittered (10–30 min): opt-in is durable
	// on-chain state reversed only by an explicit close-out, so a stale
	// positive merely admits a payer who would fail at open() anyway. The
	// jitter spreads expiry so a wave of payers admitted together don't all
	// re-hit chain in the same instant.
	payerFundsPosTTLBase   = 10 * time.Minute
	payerFundsPosTTLJitter = 20 * time.Minute
	// Negative TTL is short (a just-deposited payer must not stay locked out).
	payerFundsNegTTL  = 8 * time.Second
	payerFundsMaxKeys = 100_000

	// fundsChainReadTimeout bounds the single opt-in probe. The read is shared
	// across every concurrent waiter on the same payer (single-flight), so it
	// runs on a context detached from any one caller's cancellation (see
	// OptedIn) — this ceiling keeps a hung algod from pinning that shared
	// flight open indefinitely now that no caller can cancel it.
	fundsChainReadTimeout = 5 * time.Second

	// Cold-miss budget: sustained new-payer chain reads per second (token
	// refill), the burst allowance, and the concurrent-in-flight ceiling.
	// These bound how hard a key-rotating flood can lean on algod.
	coldMissRefillPerSec = 50
	coldMissBurst        = 100
	coldMissMaxInFlight  = 32
	// coldMissRetryAfter is the Retry-After the handler sets on a fail-closed
	// 503 so a genuinely-new payer knows to come back.
	coldMissRetryAfter = 2 * time.Second
)

func newPayerFundsGate(checker payerOptInChecker, now func() time.Time) *payerFundsGate {
	if now == nil {
		now = time.Now
	}
	return &payerFundsGate{
		checker: checker,
		maxKeys: payerFundsMaxKeys,
		now:     now,
		budget:  newColdMissBudget(coldMissRefillPerSec, coldMissBurst, coldMissMaxInFlight, now),
		seen:    make(map[string]payerFundsEntry),
		exp:     make(payerFundsExpiryHeap, 0),
	}
}

// OptedIn reports whether payerAddr holds a prepaid-pool opt-in, served from
// cache when a live entry exists. A cold miss consumes the cold-miss budget and
// issues one IsPayerOptedIn — single-flighted per address so a burst of
// first-time reserves for the same payer collapses to one AccountInformation.
// Returns ErrColdMissBudget when the budget is exhausted (caller fails closed);
// a chain error propagates as-is.
func (g *payerFundsGate) OptedIn(ctx context.Context, payerAddr string) (bool, error) {
	// Fast path: a live cache entry needs no chain read.
	if optedIn, ok := g.lookup(payerAddr); ok {
		return optedIn, nil
	}

	// Cold miss. Collapse concurrent misses for the same addr onto one flight;
	// the budget and chain read live inside so they run once per actual read,
	// not once per waiting caller.
	v, err, _ := g.sf.Do(payerAddr, func() (any, error) {
		// A prior flight may have just populated the entry.
		if optedIn, ok := g.lookup(payerAddr); ok {
			return optedIn, nil
		}
		// Budget the read BEFORE touching algod; fail closed on exhaustion.
		release, ok := g.budget.acquire()
		if !ok {
			return false, ErrColdMissBudget
		}
		defer release()

		// singleflight shares this one closure — and its context — across every
		// concurrent waiter on payerAddr. Running the probe on the *leader's*
		// request context would let that caller's disconnect cancel the read and
		// spuriously fail the co-waiters (whose own contexts are alive). Detach
		// from any caller cancellation, then bound it so a hung algod can't hold
		// the flight open forever.
		readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), fundsChainReadTimeout)
		defer cancel()
		optedIn, err := g.checker.IsPayerOptedIn(readCtx, payerAddr)
		if err != nil {
			return false, err
		}
		g.store(payerAddr, optedIn)
		return optedIn, nil
	})
	if err != nil {
		return false, err
	}
	return v.(bool), nil
}

func (g *payerFundsGate) lookup(payerAddr string) (optedIn, ok bool) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if e, hit := g.seen[payerAddr]; hit && now.Before(e.expiry) {
		return e.optedIn, true
	}
	return false, false
}

func (g *payerFundsGate) store(payerAddr string, optedIn bool) {
	now := g.now()
	ttl := payerFundsNegTTL
	if optedIn {
		ttl = payerPosTTL(payerAddr)
	}
	exp := now.Add(ttl)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(now)
	if len(g.seen) >= g.maxKeys {
		g.evictOneLocked()
	}
	g.seen[payerAddr] = payerFundsEntry{optedIn: optedIn, expiry: exp}
	heap.Push(&g.exp, payerFundsHeapItem{addr: payerAddr, expiry: exp})
}

// expireLocked drops entries whose TTL has elapsed by popping the min-expiry heap
// head while it is expired, discarding stale nodes (addr re-stored with a fresh
// TTL, so the node's expiry no longer matches the authoritative one) along the
// way. Amortized O(log n) per store — each node is pushed and popped once —
// replacing the old O(n) full-map sweep that ran on every cache miss (an O(n²)
// flood). Note lookup already treats an expired entry as absent, so this only
// reclaims memory; it never changes a hit/miss decision. Caller holds g.mu.
func (g *payerFundsGate) expireLocked(now time.Time) {
	for g.exp.Len() > 0 {
		top := g.exp[0]
		e, ok := g.seen[top.addr]
		switch {
		case !ok || !e.expiry.Equal(top.expiry):
			heap.Pop(&g.exp) // addr gone or re-stored with a fresh TTL — stale node
		case now.Before(e.expiry):
			return // earliest-expiring live entry still valid; nothing past it is expired
		default:
			heap.Pop(&g.exp)
			delete(g.seen, top.addr)
		}
	}
}

// evictOneLocked removes the single entry with the earliest current expiry when
// the cache is at capacity — the same victim the old O(n) scan chose, popped from
// the heap in O(log n). Stale heads are discarded first so the victim is a live
// entry. Evicting a positive (opted-in) entry early is harmless: the next reserve
// for that payer is a cache miss that re-reads chain (bounded by the cold-miss
// budget). Caller holds g.mu.
func (g *payerFundsGate) evictOneLocked() {
	for g.exp.Len() > 0 {
		top := g.exp[0]
		e, ok := g.seen[top.addr]
		if !ok || !e.expiry.Equal(top.expiry) {
			heap.Pop(&g.exp) // stale
			continue
		}
		heap.Pop(&g.exp)
		delete(g.seen, top.addr)
		return
	}
}

// payerPosTTL derives a per-payer positive TTL in [base, base+jitter). The
// jitter is a deterministic function of the address (FNV hash), so it needs no
// RNG and is reproducible in tests, while still de-correlating expiry across
// payers.
func payerPosTTL(payerAddr string) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(payerAddr))
	return payerFundsPosTTLBase + time.Duration(h.Sum64()%uint64(payerFundsPosTTLJitter))
}

// coldMissBudget is a token bucket (rate + burst) plus a concurrent-in-flight
// cap, gating the chain reads a cache miss would otherwise issue. Both must
// admit; the token is spent on acquire and the in-flight slot is released when
// the read completes.
type coldMissBudget struct {
	mu           sync.Mutex
	tokens       float64
	maxTokens    float64
	refillPerSec float64
	last         time.Time
	now          func() time.Time

	inFlight    int
	maxInFlight int
}

func newColdMissBudget(refillPerSec, burst, maxInFlight int, now func() time.Time) *coldMissBudget {
	if now == nil {
		now = time.Now
	}
	return &coldMissBudget{
		tokens:       float64(burst),
		maxTokens:    float64(burst),
		refillPerSec: float64(refillPerSec),
		last:         now(),
		now:          now,
		maxInFlight:  maxInFlight,
	}
}

// acquire returns (release, true) when both a token and an in-flight slot are
// available; otherwise (nil, false). The caller must call release() once the
// gated chain read completes.
func (b *coldMissBudget) acquire() (release func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = math.Min(b.maxTokens, b.tokens+elapsed*b.refillPerSec)
		b.last = now
	}
	if b.tokens < 1 || b.inFlight >= b.maxInFlight {
		return nil, false
	}
	b.tokens--
	b.inFlight++
	return func() {
		b.mu.Lock()
		b.inFlight--
		b.mu.Unlock()
	}, true
}
