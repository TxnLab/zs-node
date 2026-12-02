/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestReplayGuard_ClaimCommitBlocksReplay(t *testing.T) {
	g := newReserveReplayGuard(reserveReplayTTL, reserveReplayMaxKeys, nil)

	if !g.tryClaim("recip-A") {
		t.Fatal("first claim should succeed")
	}
	// A concurrent duplicate (pending, not yet committed) is already blocked.
	if g.tryClaim("recip-A") {
		t.Fatal("second claim of a pending recipient should be refused")
	}
	g.commit("recip-A")
	// Still blocked after commit.
	if g.tryClaim("recip-A") {
		t.Fatal("claim of a committed recipient should be refused")
	}
	// A different recipient is unaffected.
	if !g.tryClaim("recip-B") {
		t.Fatal("distinct recipient should claim freely")
	}
}

func TestReplayGuard_ReleaseFreesNonce(t *testing.T) {
	g := newReserveReplayGuard(reserveReplayTTL, reserveReplayMaxKeys, nil)

	if !g.tryClaim("recip") {
		t.Fatal("claim should succeed")
	}
	// Bail-out before commit (e.g. a 429) releases the nonce.
	g.release("recip")
	if !g.tryClaim("recip") {
		t.Fatal("a released (never-committed) recipient must be reclaimable")
	}
}

func TestReplayGuard_ReleaseDoesNotFreeCommitted(t *testing.T) {
	g := newReserveReplayGuard(reserveReplayTTL, reserveReplayMaxKeys, nil)
	g.tryClaim("recip")
	g.commit("recip")
	g.release("recip") // defensive no-op; must not un-record a committed nonce
	if g.tryClaim("recip") {
		t.Fatal("release must not free a committed nonce")
	}
}

func TestReplayGuard_ExpiryReclaims(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	g := newReserveReplayGuard(90*time.Second, reserveReplayMaxKeys, func() time.Time { return now })

	g.tryClaim("recip")
	g.commit("recip")
	if g.tryClaim("recip") {
		t.Fatal("within window: replay should be blocked")
	}
	// Advance past the window — the nonce is forgotten and reclaimable.
	now = now.Add(91 * time.Second)
	if !g.tryClaim("recip") {
		t.Fatal("after the window the recipient should be reclaimable")
	}
}

func TestReplayGuard_EvictionBounded(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	const maxKeys = 8
	g := newReserveReplayGuard(90*time.Second, maxKeys, func() time.Time { return now })

	// Overfill with distinct live recipients; the map must never exceed maxKeys.
	for i := 0; i < maxKeys*4; i++ {
		g.tryClaim("recip-" + strconv.Itoa(i))
	}
	g.mu.Lock()
	n := len(g.seen)
	g.mu.Unlock()
	if n > maxKeys {
		t.Fatalf("map grew to %d entries, want <= %d", n, maxKeys)
	}
}

// TestReplayGuard_HeapBoundedUnderBailFlood exercises the adversarial pattern the
// single seen map handled for free but the expiry heap does not: claim → release
// (a post-claim bail — a 429, funds-gate refusal, etc.). release deletes the seen
// entry but leaves a FUTURE-dated node in the heap, and a committed reserve early
// in its window anchors the heap top with a smaller expiry, so those stale nodes
// bury behind it and expireLocked can't drain them from the top. Without the
// compaction backstop the heap would grow to the bail count (here 1000); with it
// the heap stays bounded at ~2×maxKeys regardless.
func TestReplayGuard_HeapBoundedUnderBailFlood(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	const maxKeys = 8
	g := newReserveReplayGuard(90*time.Second, maxKeys, clk.Now)

	// A committed reserve early in its window is the low-expiry live anchor that
	// pins the heap top so later stale nodes can't surface.
	if !g.tryClaim("anchor") {
		t.Fatal("anchor claim should succeed")
	}
	g.commit("anchor")

	const bails = 1000
	for i := 0; i < bails; i++ {
		clk.Advance(time.Millisecond) // each bail node gets a larger expiry than the anchor (burial), all within ttl
		r := "bail-" + strconv.Itoa(i)
		if !g.tryClaim(r) {
			t.Fatalf("bail %d: a distinct recipient should always claim", i)
		}
		g.release(r) // post-claim bail: seen[r] gone, but a future-dated node lingers

		g.mu.Lock()
		hlen := len(g.exp)
		g.mu.Unlock()
		if hlen > 2*maxKeys+4 {
			t.Fatalf("bail %d: heap grew to %d entries (want <= %d) — the compaction backstop is not bounding it",
				i, hlen, 2*maxKeys+4)
		}
	}

	// Correctness survives the churn: the committed anchor is still blocked, and a
	// fresh recipient still claims.
	if g.tryClaim("anchor") {
		t.Fatal("committed anchor must remain blocked after the churn")
	}
	if !g.tryClaim("fresh-after-churn") {
		t.Fatal("a fresh recipient must still claim after the churn")
	}
}

func TestReplayGuard_ConcurrentClaimSingleWinner(t *testing.T) {
	g := newReserveReplayGuard(reserveReplayTTL, reserveReplayMaxKeys, nil)

	const n = 64
	var wins int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	wg.Add(n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			<-start
			if g.tryClaim("same-recipient") {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()

	if wins != 1 {
		t.Fatalf("exactly one concurrent claimer should win, got %d", wins)
	}
}
