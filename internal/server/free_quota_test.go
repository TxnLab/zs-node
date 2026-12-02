/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
)

// fakeAllowanceReader counts ReadFreeAllowance calls and returns a per-address
// allowance, an optional error, and the sender it was asked to simulate as.
type fakeAllowanceReader struct {
	calls atomic.Int64

	mu         sync.Mutex
	allowance  map[string]escrow.FreeAllowance
	lastSender string
	err        error

	// Startup-probe behavior (freeQuotaProber). Defaults to "supported".
	supported    bool
	supportErr   error
	supportCalls atomic.Int64
}

// The contract NEVER reports a zero or past WindowEndsAt — with no window
// running it reports the end of the one that would start now. Fakes must match,
// or they mask the stale-window handling the gate depends on.
var farFutureWindowEnd = uint64(time.Now().Add(24 * time.Hour).Unix())

func newFakeAllowanceReader() *fakeAllowanceReader {
	return &fakeAllowanceReader{allowance: map[string]escrow.FreeAllowance{}, supported: true}
}

func (f *fakeAllowanceReader) ReadFreeQuotaMbr(_ context.Context, senderAddr string) (uint64, error) {
	f.supportCalls.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSender = senderAddr
	if f.supportErr != nil {
		return 0, f.supportErr
	}
	if !f.supported {
		// What the real client returns for an app whose ABI router rejects the
		// unknown selector — the wrap the node classifies on.
		return 0, fmt.Errorf("%w (app=1): logic eval error: assert failed", escrow.ErrFreeQuotaUnsupported)
	}
	return 22_500, nil
}

func (f *fakeAllowanceReader) ReadFreeAllowance(ctx context.Context, senderAddr, payerAddr string) (escrow.FreeAllowance, error) {
	f.calls.Add(1)
	if err := ctx.Err(); err != nil {
		return escrow.FreeAllowance{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastSender = senderAddr
	if f.err != nil {
		return escrow.FreeAllowance{}, f.err
	}
	a, ok := f.allowance[payerAddr]
	if !ok {
		// Contract default for a payer with no window running.
		a = escrow.FreeAllowance{Remaining: 20, WindowEndsAt: farFutureWindowEnd, CapPerDay: 20}
	}
	return a, nil
}

func (f *fakeAllowanceReader) set(addr string, a escrow.FreeAllowance) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.allowance[addr] = a
}

func (f *fakeAllowanceReader) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func (f *fakeAllowanceReader) sender() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.lastSender
}

// The allowance is cached for its TTL: a burst of free reserves from one payer
// costs one chain read, not one per request. This is the scale invariant — no
// per-request algod read on the reserve path.
func TestFreeQuota_CachedWithinTTL(t *testing.T) {
	r := newFakeAllowanceReader()
	g := newFreeQuotaGate(r, "NODE-SIGNING", nil)

	for i := 0; i < 20; i++ {
		view, err := g.Allowance(context.Background(), "PAYER")
		if err != nil || view.Remaining != 20 {
			t.Fatalf("call %d: remaining=%d err=%v", i, view.Remaining, err)
		}
	}
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("chain reads = %d, want 1 (cached)", n)
	}
	// The read must simulate as the NODE, not the payer — the payer may be an
	// unfunded address, and simulate charges the sender.
	if got := r.sender(); got != "NODE-SIGNING" {
		t.Fatalf("simulate sender = %q, want the node's signing address", got)
	}
}

// Past the TTL the gate re-reads: the allowance is mutable on-chain state that
// the payer's opens at other nodes also move.
func TestFreeQuota_RereadsAfterTTL(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	r := newFakeAllowanceReader()
	g := newFreeQuotaGate(r, "NODE", clk.Now)

	if _, err := g.Allowance(context.Background(), "PAYER"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(freeQuotaTTL + time.Second)
	r.set("PAYER", escrow.FreeAllowance{Remaining: 0, WindowEndsAt: 1_700_050_000, CapPerDay: 20})

	view, err := g.Allowance(context.Background(), "PAYER")
	if err != nil {
		t.Fatal(err)
	}
	if view.Remaining != 0 {
		t.Fatalf("remaining = %d, want the refreshed 0", view.Remaining)
	}
	if want := time.Unix(1_700_050_000, 0); !view.WindowEndsAt.Equal(want) {
		t.Fatalf("windowEndsAt = %v, want %v", view.WindowEndsAt, want)
	}
	if view.CapPerDay != 20 {
		t.Fatalf("capPerDay = %d, want the contract's 20 (it drives the refusal copy)", view.CapPerDay)
	}
	if n := r.calls.Load(); n != 2 {
		t.Fatalf("chain reads = %d, want 2 (initial + post-TTL refresh)", n)
	}
}

// Each free ticket this node issues decrements the cached projection, so a
// payer's burst is bounded between refreshes instead of every request seeing
// the same pre-consumption number.
func TestFreeQuota_ConsumedDecrementsProjection(t *testing.T) {
	r := newFakeAllowanceReader()
	r.set("PAYER", escrow.FreeAllowance{Remaining: 3, WindowEndsAt: farFutureWindowEnd, CapPerDay: 20})
	g := newFreeQuotaGate(r, "NODE", nil)

	for want := 3; want > 0; want-- {
		view, err := g.Allowance(context.Background(), "PAYER")
		if err != nil {
			t.Fatal(err)
		}
		if view.Remaining != uint64(want) {
			t.Fatalf("remaining = %d, want %d", view.Remaining, want)
		}
		g.Consumed("PAYER")
	}
	view, err := g.Allowance(context.Background(), "PAYER")
	if err != nil {
		t.Fatal(err)
	}
	if view.Remaining != 0 {
		t.Fatalf("remaining = %d after spending the window, want 0", view.Remaining)
	}
	// Still one read: the whole burst was served from the decremented cache.
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("chain reads = %d, want 1", n)
	}
	// Floors at zero rather than wrapping.
	g.Consumed("PAYER")
	if v, _ := g.Allowance(context.Background(), "PAYER"); v.Remaining != 0 {
		t.Fatalf("remaining = %d after an extra Consumed, want 0", v.Remaining)
	}
}

// Consumed on a payer with no live entry is a no-op — the next Allowance is a
// cold miss that reads the real number anyway.
func TestFreeQuota_ConsumedWithoutEntryIsNoop(t *testing.T) {
	r := newFakeAllowanceReader()
	r.set("PAYER", escrow.FreeAllowance{Remaining: 4, WindowEndsAt: farFutureWindowEnd, CapPerDay: 20})
	g := newFreeQuotaGate(r, "NODE", nil)

	g.Consumed("PAYER")
	view, err := g.Allowance(context.Background(), "PAYER")
	if err != nil {
		t.Fatal(err)
	}
	if view.Remaining != 4 {
		t.Fatalf("remaining = %d, want the chain's 4 (the no-op must not have counted)", view.Remaining)
	}
}

// A key-rotating flood (every address distinct → every request a cold miss) is
// stopped by the cold-miss budget, not the cache.
func TestFreeQuota_ColdMissBudgetStopsRotatingFlood(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	r := newFakeAllowanceReader()
	g := newFreeQuotaGate(r, "NODE", func() time.Time { return now })
	const burst = 3
	g.budget = newColdMissBudget(0, burst, coldMissMaxInFlight, func() time.Time { return now })

	denied := 0
	for i := 0; i < 20; i++ {
		_, err := g.Allowance(context.Background(), "ADDR-"+strconv.Itoa(i))
		if errors.Is(err, ErrColdMissBudget) {
			denied++
		}
	}
	if got := r.calls.Load(); got != burst {
		t.Fatalf("chain reads = %d, want burst %d (budget must cap them)", got, burst)
	}
	if denied != 20-burst {
		t.Fatalf("budget-denied = %d, want %d", denied, 20-burst)
	}
}

func TestFreeQuota_ChainErrorPropagates(t *testing.T) {
	r := newFakeAllowanceReader()
	r.setErr(errors.New("algod unreachable"))
	g := newFreeQuotaGate(r, "NODE", nil)

	if _, err := g.Allowance(context.Background(), "PAYER"); err == nil {
		t.Fatal("want the chain error to propagate so the handler can fail closed")
	}
}

// Re-reading one address forever keeps the heap at ~1: store only runs on a
// miss (i.e. after the prior entry expired), so the stale node is always
// past-dated and is drained by the very next store. Same property the funds
// gate relies on; Consumed never touches the heap at all.
func TestFreeQuota_HeapDoesNotAccumulate(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	r := newFakeAllowanceReader()
	g := newFreeQuotaGate(r, "NODE", clk.Now)

	for i := 0; i < 100; i++ {
		if _, err := g.Allowance(context.Background(), "PAYER"); err != nil {
			t.Fatal(err)
		}
		g.Consumed("PAYER")
		g.mu.Lock()
		hlen := len(g.exp)
		g.mu.Unlock()
		if hlen > 2 {
			t.Fatalf("refresh %d: heap grew to %d re-storing one address; expected ~1", i, hlen)
		}
		clk.Advance(freeQuotaTTL + time.Second)
	}
}

// A cached entry whose WINDOW has lapsed must not be served, even inside its
// TTL. The payer's allowance rolled over to full; serving the stale exhausted
// view would refuse them with a reset time already in the past, which the
// handler clamps to "resets in 1s" — exactly the tight-retry invitation the
// 403-not-429 design exists to prevent.
func TestFreeQuota_LapsedWindowEntryIsRefreshed(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	r := newFakeAllowanceReader()
	// Exhausted, with a window ending 5s from now — well inside the 30s TTL.
	r.set("PAYER", escrow.FreeAllowance{
		Remaining:    0,
		WindowEndsAt: uint64(clk.now.Add(5 * time.Second).Unix()),
		CapPerDay:    20,
	})
	g := newFreeQuotaGate(r, "NODE", clk.Now)

	if view, err := g.Allowance(context.Background(), "PAYER"); err != nil || view.Remaining != 0 {
		t.Fatalf("remaining = %d err = %v, want 0", view.Remaining, err)
	}
	// Window lapses; TTL has NOT.
	clk.Advance(10 * time.Second)
	r.set("PAYER", escrow.FreeAllowance{
		Remaining:    20,
		WindowEndsAt: uint64(clk.now.Add(86_400 * time.Second).Unix()),
		CapPerDay:    20,
	})
	view, err := g.Allowance(context.Background(), "PAYER")
	if err != nil {
		t.Fatal(err)
	}
	if view.Remaining != 20 {
		t.Fatalf("remaining = %d, want the rolled-over 20 (stale window must force a re-read)", view.Remaining)
	}
	if !view.WindowEndsAt.After(clk.now) {
		t.Fatalf("windowEndsAt = %v is not in the future — the handler would render 'resets in 1s'", view.WindowEndsAt)
	}
	if n := r.calls.Load(); n != 2 {
		t.Fatalf("chain reads = %d, want 2 (the lapsed-window entry must not be served)", n)
	}
}
