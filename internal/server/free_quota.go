/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"container/heap"
	"context"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
)

// freeQuotaGate answers "may this payer still open a FREE ticket?" before the
// node signs one. The escrow contract rations free tickets (open() with
// maxPrice == 0, i.e. a model whose declared rates are both zero) per payer per
// 24-hour window, the window anchored at that payer's first free open. The
// contract is the authority — it reverts the open() outright — but the revert
// lands AFTER the node has already signed the open group and handed it over, so
// the caller's turn dies at submit time and the reserve slot stays held until
// the open watchdog reaps it. This gate turns that into an up-front 403.
// (A reverted group is rejected in eval and never committed, so no network fee
// is actually burned — the cost is the failed turn and the stranded slot.)
//
// Same scale invariant as payerFundsGate: NO per-request algod read on the
// reserve path. Unlike opt-in — durable state, so cached for tens of minutes —
// an allowance is spent by the payer's own opens, so the cache is short-lived
// AND locally decremented on every free ticket this node issues. Between the
// two, a burst of free reserves from one payer costs one chain read, not one
// per request.
//
// SEQUENTIALLY the projection only drifts LOW — this node's issues are counted
// immediately, another node's are picked up at the next refresh — so the gate
// errs toward refusing an open that would revert rather than waving it through.
// CONCURRENTLY it can drift high by up to the in-flight count: Allowance and
// Consumed are separate critical sections (Consumed deliberately runs only once
// the reserve is actually being handed out), so N simultaneous reserves for a
// payer with 1 remaining all read 1 and all pass. That is accepted, not
// overlooked. Closing it would mean holding the slot across the whole reserve —
// crypto, sealing, the slot table — and releasing it on every failure path,
// which trades a bounded over-issue for the far worse failure of locking a
// payer out of slots they never received. The contract is the authority either
// way: the surplus opens revert, exactly as they would have without the gate.
//
// The gate is only constructed when the DEPLOYED app actually implements the
// quota (see Server.freeQuota's construction). The embedded ARC-56 is always
// the newest contract, so a node running ahead of the on-chain app would
// otherwise resolve the method, fail every read, and fail closed on every free
// reserve — taking free models offline against a contract that is behaving
// correctly.
type freeQuotaGate struct {
	reader     freeAllowanceReader
	senderAddr string
	maxKeys    int
	now        func() time.Time

	budget *coldMissBudget

	mu   sync.Mutex
	seen map[string]freeQuotaEntry
	// exp is the same (addr, expiry) min-heap payerFundsGate uses, and for the
	// same reason: under a rotating-address flood every request is a miss and a
	// store, so an O(n) sweep per miss would square. Churn profile matches the
	// funds gate exactly — store runs only on a miss (i.e. after the prior entry
	// expired), so a stale node is always past-dated, sits at the top, and is
	// drained by the next store. No compaction backstop needed (contrast the
	// replay guard, whose release path leaves FUTURE-dated stale nodes).
	// Consumed() mutates an entry in place without touching its expiry, so it
	// adds no heap churn at all.
	exp payerFundsExpiryHeap
}

// freeAllowanceReader is the escrow surface the gate needs — one simulated
// freeTicketAllowance read. *escrow.Client satisfies it.
//
// The read is sent from senderAddr (the node's own signing address), not from
// the payer: the node answers for arbitrary caller addresses, and simulate
// charges the SENDER a fee, so an unfunded payer would fail the read outright.
type freeAllowanceReader interface {
	ReadFreeAllowance(ctx context.Context, senderAddr, payerAddr string) (escrow.FreeAllowance, error)
}

// freeQuotaView is the gate's answer about one payer: what the contract's
// readonly reported, projected forward by the free tickets this node has issued
// since. CapPerDay comes from the contract rather than a node-side constant so
// the refusal message can name the real cap without a second copy of it.
type freeQuotaView struct {
	Remaining uint64
	// WindowEndsAt is ALWAYS a real future timestamp — the contract reports the
	// end of the window that would start now when none is running, precisely so
	// callers never have to invent one. Normalized on the way in (see Allowance)
	// so a hypothetical 0 can't reach the handler and render "resets in 1s".
	WindowEndsAt time.Time
	CapPerDay    uint64
}

type freeQuotaEntry struct {
	view   freeQuotaView
	expiry time.Time
}

const (
	// Cache TTL. Short by design — the value is mutable on-chain state that the
	// payer's opens at OTHER nodes also move. Long enough that a burst from one
	// payer collapses to a single read; short enough that a payer whose window
	// rolled over (or who was refused) recovers promptly.
	freeQuotaTTL = 30 * time.Second

	freeQuotaMaxKeys = 100_000

	// Bounds the single allowance read. Shared across every concurrent waiter on
	// the same payer (single-flight) and therefore detached from any one
	// caller's cancellation, so it needs its own ceiling — same rationale as
	// fundsChainReadTimeout.
	freeQuotaChainReadTimeout = 5 * time.Second

	// Defensive stand-in for a WindowEndsAt the contract should never send (0).
	// A day matches the contract's window length, so the refusal copy stays
	// plausible instead of collapsing to "retry immediately".
	freeQuotaFallbackWindow = 24 * time.Hour
)

func newFreeQuotaGate(reader freeAllowanceReader, senderAddr string, now func() time.Time) *freeQuotaGate {
	if now == nil {
		now = time.Now
	}
	return &freeQuotaGate{
		reader:     reader,
		senderAddr: senderAddr,
		maxKeys:    freeQuotaMaxKeys,
		now:        now,
		budget:     newColdMissBudget(coldMissRefillPerSec, coldMissBurst, coldMissMaxInFlight, now),
		seen:       make(map[string]freeQuotaEntry),
		exp:        make(payerFundsExpiryHeap, 0),
	}
}

// Allowance reports how many free tickets payerAddr may still open, when its
// current window lapses, and the contract's per-window cap. Served from cache
// when a live entry exists; a cold miss consumes the cold-miss budget and issues
// one freeTicketAllowance read. Returns ErrColdMissBudget when the budget is
// exhausted (caller fails closed); a chain error propagates as-is.
//
// Not single-flighted, unlike payerFundsGate.OptedIn. That is a deliberate but
// marginal call: concurrent misses for one payer all read the same unchanged
// chain state (no open() has been submitted yet), so collapsing them would lose
// no accuracy — it would just serialize them. Skipping it keeps this path
// simpler at the cost of N simulates for one payer's cold burst, which the
// cold-miss budget already bounds. If free-model traffic ever makes that burst
// matter, single-flighting here is a safe change, not a behavioral one.
func (g *freeQuotaGate) Allowance(ctx context.Context, payerAddr string) (freeQuotaView, error) {
	if e, ok := g.lookup(payerAddr); ok {
		return e.view, nil
	}

	release, ok := g.budget.acquire()
	if !ok {
		return freeQuotaView{}, ErrColdMissBudget
	}
	defer release()

	readCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), freeQuotaChainReadTimeout)
	defer cancel()
	allowance, err := g.reader.ReadFreeAllowance(readCtx, g.senderAddr, payerAddr)
	if err != nil {
		return freeQuotaView{}, err
	}
	// WindowEndsAt is normalized to a real future instant here, once, so nothing
	// downstream has to cope with a missing one. The contract guarantees a
	// non-zero stamp; an earlier version treated 0 as "no window" and left the
	// zero time.Time in place, which flowed into Consumed()'s locally projected
	// exhaustion and rendered "resets in 1s" / Retry-After: 1 — a tight retry
	// invitation on a cap that can take a full day to clear.
	windowEndsAt := time.Unix(int64(allowance.WindowEndsAt), 0)
	if allowance.WindowEndsAt == 0 {
		windowEndsAt = g.now().Add(freeQuotaFallbackWindow)
	}
	view := freeQuotaView{
		Remaining:    allowance.Remaining,
		WindowEndsAt: windowEndsAt,
		CapPerDay:    allowance.CapPerDay,
	}
	g.store(payerAddr, view)
	return view, nil
}

// Consumed records that this node just issued payerAddr a free ticket, dropping
// the cached projection by one. A no-op when the payer has no live entry — the
// next Allowance is a cold miss that reads the real number anyway. Never touches
// the entry's expiry, so it adds no heap churn.
func (g *freeQuotaGate) Consumed(payerAddr string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.seen[payerAddr]
	if !ok || !g.now().Before(e.expiry) || e.view.Remaining == 0 {
		return
	}
	e.view.Remaining--
	g.seen[payerAddr] = e
}

func (g *freeQuotaGate) lookup(payerAddr string) (freeQuotaEntry, bool) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	e, hit := g.seen[payerAddr]
	if !hit || !now.Before(e.expiry) {
		return freeQuotaEntry{}, false
	}
	// An entry whose WINDOW has ended is stale regardless of its TTL: the payer's
	// allowance rolled over to full, and serving the cached (possibly exhausted)
	// view would refuse them with a reset time already in the past — which the
	// handler clamps to "resets in 1s", the tight-retry invitation the 403 exists
	// to avoid. Treat it as a miss and re-read. Safe to compare unconditionally:
	// Allowance normalizes every stored stamp to a real future instant.
	if !now.Before(e.view.WindowEndsAt) {
		return freeQuotaEntry{}, false
	}
	return e, true
}

func (g *freeQuotaGate) store(payerAddr string, view freeQuotaView) {
	now := g.now()
	exp := now.Add(freeQuotaTTL)
	g.mu.Lock()
	defer g.mu.Unlock()
	g.expireLocked(now)
	if len(g.seen) >= g.maxKeys {
		g.evictOneLocked()
	}
	g.seen[payerAddr] = freeQuotaEntry{view: view, expiry: exp}
	heap.Push(&g.exp, payerFundsHeapItem{addr: payerAddr, expiry: exp})
}

// expireLocked drops entries whose TTL has elapsed, discarding stale heap nodes
// (an addr re-stored with a fresh TTL) along the way. Amortized O(log n) per
// store. lookup already treats an expired entry as absent, so this only reclaims
// memory. Caller holds g.mu.
func (g *freeQuotaGate) expireLocked(now time.Time) {
	for g.exp.Len() > 0 {
		top := g.exp[0]
		e, ok := g.seen[top.addr]
		switch {
		case !ok || !e.expiry.Equal(top.expiry):
			heap.Pop(&g.exp) // addr gone or re-stored with a fresh TTL — stale node
		case now.Before(e.expiry):
			return // earliest-expiring live entry still valid
		default:
			heap.Pop(&g.exp)
			delete(g.seen, top.addr)
		}
	}
}

// evictOneLocked removes the earliest-expiring live entry when the cache is at
// capacity. Evicting early is harmless: the next Allowance for that payer is a
// cold miss that re-reads chain (bounded by the cold-miss budget). Caller holds
// g.mu.
func (g *freeQuotaGate) evictOneLocked() {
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
