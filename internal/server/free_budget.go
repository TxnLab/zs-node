/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"math"
	"sync"
	"time"
)

// freeBudget is a Solana node's daily budget of free tokens. A free Solana
// turn opens nothing, so nothing on chain counts it, and a payer key costs
// nothing to make, so a count per payer would bound nothing: the node bounds
// what it gives away in all. The day is UTC's, so the reset the Retry-After
// names is the same instant on every node. The count is in memory, so a
// restart begins the day's count again.
//
// Turns carrying no free credit may spend only uncreditedLimit of it, so a
// payer minting keys can't spend what an issuer's gate holds for the payers
// it let through. Credited turns may spend all of it.
type freeBudget struct {
	limit           uint64
	uncreditedLimit uint64
	now             func() time.Time

	mu              sync.Mutex
	day             time.Time // the UTC midnight that began the day spent counts
	spent           uint64
	spentUncredited uint64
}

func newFreeBudget(limit, uncreditedLimit uint64, now func() time.Time) *freeBudget {
	if now == nil {
		now = time.Now
	}
	return &freeBudget{limit: limit, uncreditedLimit: min(uncreditedLimit, limit), now: now}
}

// freeShare is the part of a free budget of limit tokens, and of a cap of
// inFlight free turns, that turns without a credit may use: share of each
// on a node that trusts an issuer, and all of both on one that trusts none,
// where no turn can carry a credit. Both round down, which keeps the
// rounding for credited turns, but never to nothing: payers without a credit
// are served on the budget, which a share of no tokens or no places would
// end. A share of zero is one; an uncapped inFlight stays uncapped.
func freeShare(limit uint64, inFlight int, share float64, trustsIssuer bool) (uint64, int) {
	if !trustsIssuer || share <= 0 || share >= 1 {
		return limit, inFlight
	}
	places := inFlight
	if inFlight > 0 {
		places = max(1, int(math.Floor(float64(inFlight)*share)))
	}
	return min(limit, max(1, uint64(math.Floor(float64(limit)*share)))), places
}

// rollLocked begins a new count once the UTC day has turned. Caller holds
// b.mu.
func (b *freeBudget) rollLocked(now time.Time) {
	y, m, d := now.UTC().Date()
	if day := time.Date(y, m, d, 0, 0, 0, 0, time.UTC); !day.Equal(b.day) {
		b.day, b.spent, b.spentUncredited = day, 0, 0
	}
}

// exhausted reports whether the day's budget is spent for a turn carrying a
// credit or not, whether only the uncredited share is (so a credit would
// still be served), and how long until it resets.
func (b *freeBudget) exhausted(credited bool) (resetsIn time.Duration, spent, shareOnly bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	b.rollLocked(now)
	all := b.spent >= b.limit
	shareOnly = !all && !credited && b.spentUncredited >= b.uncreditedLimit
	return b.day.AddDate(0, 0, 1).Sub(now), all || shareOnly, shareOnly
}

// spend counts a free receipt's tokens against the day's budget.
func (b *freeBudget) spend(tokens uint64, credited bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.rollLocked(b.now())
	b.spent = saturatingAddU64(b.spent, tokens)
	if !credited {
		b.spentUncredited = saturatingAddU64(b.spentUncredited, tokens)
	}
}
