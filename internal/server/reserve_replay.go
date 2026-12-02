/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"container/heap"
	"sync"
	"time"
)

// reserveReplayGuard prevents a captured, signature-verified reserve body from
// being replayed within its signature window. The nonce is the request's
// proxy_recipient — a per-request fresh X25519 recipient that the payer
// signature commits to (see proto/go/ticket/reserve.go CanonicalBytes), so a
// relay that re-sends an identical sealed body reuses the same recipient.
//
// Without this the strike-attribution layer (the per-payer slot cap and abuse
// penalty box) is unsound: a relay could pace replays at the payer's own
// per-account budget, filling the payer's
// slot cap with ghost reservations and manufacturing reserve-and-abandon
// strikes against an honest payer. It closes the *per-node* replay; the
// cross-node case is closed by the signature's (operator_id, node_id) target
// binding.
//
// Lifecycle is two-phase so a failed reservation never consumes the nonce
// (SPEC.md: "record only on a successful slot reservation"; a 401/415/429/500
// must not record):
//
//	tryClaim → pending   (right after a successful Verify)
//	commit   → committed (right after s.tickets.Reserve succeeds)
//	release  → removed   (any bail-out between claim and commit — e.g. a 429)
//
// A pending claim also blocks a concurrent duplicate (both a serial and a
// burst replay are refused), which a bare check-then-record would let slip
// through the window between the two.
type reserveReplayGuard struct {
	ttl     time.Duration
	maxKeys int
	now     func() time.Time

	mu   sync.Mutex
	seen map[string]replayEntry
	// exp is a min-heap of (recipient, expiry) ordered by expiry, so expiry and
	// at-cap eviction pop only the earliest-expiring entries — O(log n) amortized
	// — instead of the O(n) full-map sweep that ran on every cold claim. seen is
	// the authoritative state; a heap node is stale (and discarded on pop) when it
	// doesn't match seen[recipient].expiry, which happens after a commit refreshes
	// the expiry or a release/re-claim churns the entry.
	//
	// Stale nodes are dropped as they surface to the top, so under the normal
	// claim→commit flow the heap holds ~2× the live set. But a claim→release/bail
	// flood (release deletes seen but leaves a FUTURE-dated node — expiry ~now+ttl)
	// can bury those stale nodes behind a live committed node with a smaller
	// expiry, where they can't be popped from the top until the anchor expires.
	// compactLocked rebuilds exp from seen when it grows past 2×maxKeys, hard-
	// bounding the heap regardless of the bail rate (amortized O(1) — it runs at
	// most once per maxKeys pushes).
	exp replayExpiryHeap
}

type replayEntry struct {
	expiry    time.Time
	committed bool
}

// replayHeapItem is one (recipient, expiry) node in the expiry min-heap. expiry
// is the value at push time; expireLocked/evictOneLocked reconcile it against the
// authoritative seen[recipient].expiry to detect stale nodes.
type replayHeapItem struct {
	recipient string
	expiry    time.Time
}

type replayExpiryHeap []replayHeapItem

func (h replayExpiryHeap) Len() int           { return len(h) }
func (h replayExpiryHeap) Less(i, j int) bool { return h[i].expiry.Before(h[j].expiry) }
func (h replayExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *replayExpiryHeap) Push(x any)        { *h = append(*h, x.(replayHeapItem)) }
func (h *replayExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	it := old[n-1]
	*h = old[:n-1]
	return it
}

// reserveReplayTTL is the seen-recipient window: MaxReserveSigAge (60s) +
// DefaultReserveSkew (30s), the longest a genuine signature can be presented,
// so a nonce need not be remembered any longer.
const reserveReplayTTL = 90 * time.Second

// reserveReplayMaxKeys bounds the guard's memory. At the ~3.2 reserves/s that
// saturates a model plus headroom, 90s of nonces is a few hundred entries;
// 100k is generous slack before oldest-first eviction kicks in.
const reserveReplayMaxKeys = 100_000

func newReserveReplayGuard(ttl time.Duration, maxKeys int, now func() time.Time) *reserveReplayGuard {
	if ttl <= 0 {
		ttl = reserveReplayTTL
	}
	if maxKeys <= 0 {
		maxKeys = reserveReplayMaxKeys
	}
	if now == nil {
		now = time.Now
	}
	return &reserveReplayGuard{
		ttl:     ttl,
		maxKeys: maxKeys,
		now:     now,
		seen:    make(map[string]replayEntry),
		exp:     make(replayExpiryHeap, 0),
	}
}

// tryClaim inserts a pending claim for recipient and returns true. If recipient
// already has a live claim (pending or committed) within the window it returns
// false and the caller must refuse the reserve as a replay (409). An expired
// entry is treated as absent.
func (g *reserveReplayGuard) tryClaim(recipient string) bool {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()

	if e, ok := g.seen[recipient]; ok && now.Before(e.expiry) {
		return false
	}
	g.expireLocked(now)
	// Hard-bound the heap: a claim→release/bail flood can bury future-dated stale
	// nodes behind a live anchor where expireLocked can't reach them, growing the
	// heap past maxKeys. Rebuilding from the authoritative seen map drops them all.
	if len(g.exp) > 2*g.maxKeys {
		g.compactLocked()
	}
	if len(g.seen) >= g.maxKeys {
		g.evictOneLocked()
	}
	exp := now.Add(g.ttl)
	g.seen[recipient] = replayEntry{expiry: exp}
	heap.Push(&g.exp, replayHeapItem{recipient: recipient, expiry: exp})
	return true
}

// commit promotes a pending claim to committed and refreshes its expiry to a
// full window from now. Called once the slot reservation has succeeded.
func (g *reserveReplayGuard) commit(recipient string) {
	now := g.now()
	exp := now.Add(g.ttl)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen[recipient] = replayEntry{expiry: exp, committed: true}
	// Re-push with the refreshed expiry; the tryClaim node for this recipient is
	// now stale and gets discarded when it surfaces (its expiry no longer matches
	// seen[recipient].expiry).
	heap.Push(&g.exp, replayHeapItem{recipient: recipient, expiry: exp})
}

// release removes a still-pending claim so a bail-out before commit (e.g. a
// 429 no_capacity) does not consume the nonce. A no-op if the entry was already
// committed (defensive — commit and release are never both reached for one
// request, but never un-record a committed nonce).
func (g *reserveReplayGuard) release(recipient string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e, ok := g.seen[recipient]; ok && !e.committed {
		delete(g.seen, recipient)
	}
}

// expireLocked drops entries whose window has closed by popping the min-expiry
// heap head while it is expired, discarding stale nodes (recipient gone, or a
// node whose expiry no longer matches the refreshed authoritative one) along the
// way. Amortized O(log n) per cold claim — each node is pushed and popped once —
// replacing the old O(n) full-map sweep that ran on every fresh recipient (an
// O(n²) flood). Stale nodes carry a smaller expiry than their live replacement,
// so they cluster at the head and are cleaned promptly regardless of now. Caller
// holds g.mu.
func (g *reserveReplayGuard) expireLocked(now time.Time) {
	for g.exp.Len() > 0 {
		top := g.exp[0]
		e, ok := g.seen[top.recipient]
		switch {
		case !ok || !e.expiry.Equal(top.expiry):
			// Recipient released/evicted, or this node was superseded by a commit
			// or re-claim — stale, drop it without touching seen.
			heap.Pop(&g.exp)
		case now.Before(e.expiry):
			// The earliest-expiring live entry is still within its window; nothing
			// past it can be expired either.
			return
		default:
			heap.Pop(&g.exp)
			delete(g.seen, top.recipient)
		}
	}
}

// evictOneLocked removes the single entry with the earliest current expiry when
// the map is at capacity — the same victim the old O(n) scan chose, but popped
// from the heap in O(log n). Stale heads are discarded first so the victim is a
// live entry. Unlike the ratelimit map this guard has no pinned state to
// protect, so earliest-expiry eviction is always safe. Caller holds g.mu.
func (g *reserveReplayGuard) evictOneLocked() {
	for g.exp.Len() > 0 {
		top := g.exp[0]
		e, ok := g.seen[top.recipient]
		if !ok || !e.expiry.Equal(top.expiry) {
			heap.Pop(&g.exp) // stale
			continue
		}
		heap.Pop(&g.exp)
		delete(g.seen, top.recipient)
		return
	}
}

// compactLocked rebuilds the heap from the authoritative seen map, dropping every
// stale node in one pass. O(len(seen)) but amortized O(1): it runs at most once
// per maxKeys pushes (gated on len(exp) > 2×maxKeys), so it bounds the heap to
// ~2×maxKeys even under a claim→release/bail flood, where released nodes bury
// behind a live anchor and can't be drained from the top. seen stays the single
// source of truth, so this is a pure index rebuild — no observable behavior
// change. Caller holds g.mu.
func (g *reserveReplayGuard) compactLocked() {
	g.exp = g.exp[:0]
	for recipient, e := range g.seen {
		g.exp = append(g.exp, replayHeapItem{recipient: recipient, expiry: e.expiry})
	}
	heap.Init(&g.exp)
}
