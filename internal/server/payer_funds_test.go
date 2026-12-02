/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeOptInChecker counts IsPayerOptedIn calls and returns a per-address
// verdict, an optional error, and an optional delay (to widen the single-flight
// race window).
type fakeOptInChecker struct {
	calls atomic.Int64
	delay time.Duration

	mu      sync.Mutex
	optedIn map[string]bool
	err     error
}

func newFakeOptInChecker() *fakeOptInChecker {
	return &fakeOptInChecker{optedIn: map[string]bool{}}
}

func (f *fakeOptInChecker) IsPayerOptedIn(ctx context.Context, addr string) (bool, error) {
	f.calls.Add(1)
	// Honor cancellation like a real algod call would — so a test can assert the
	// gate detaches the shared single-flight read from a caller's cancellation.
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return false, f.err
	}
	return f.optedIn[addr], nil
}

func (f *fakeOptInChecker) set(addr string, in bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.optedIn[addr] = in
}

func (f *fakeOptInChecker) setErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.err = err
}

func TestFundsGate_PositiveCached(t *testing.T) {
	c := newFakeOptInChecker()
	c.set("PAYER", true)
	g := newPayerFundsGate(c, nil)

	for i := 0; i < 20; i++ {
		in, err := g.OptedIn(context.Background(), "PAYER")
		if err != nil || !in {
			t.Fatalf("call %d: in=%v err=%v", i, in, err)
		}
	}
	if n := c.calls.Load(); n != 1 {
		t.Fatalf("opted-in payer hit chain %d times, want 1 (rest from cache)", n)
	}
}

func TestFundsGate_NegativeCached(t *testing.T) {
	c := newFakeOptInChecker() // PAYER not opted in
	g := newPayerFundsGate(c, nil)

	for i := 0; i < 5; i++ {
		in, err := g.OptedIn(context.Background(), "PAYER")
		if err != nil || in {
			t.Fatalf("call %d: in=%v err=%v", i, in, err)
		}
	}
	if n := c.calls.Load(); n != 1 {
		t.Fatalf("not-opted-in payer hit chain %d times, want 1 (negative-cached)", n)
	}
}

func TestFundsGate_NegativeTTLShorterThanPositive(t *testing.T) {
	// Opt-in is durable → long positive TTL; a fresh deposit must not stay
	// locked out → short negative TTL.
	pos := payerPosTTL("ANY_ADDR")
	if pos < payerFundsPosTTLBase {
		t.Fatalf("positive TTL %v below base %v", pos, payerFundsPosTTLBase)
	}
	if pos >= payerFundsPosTTLBase+payerFundsPosTTLJitter {
		t.Fatalf("positive TTL %v outside jitter window", pos)
	}
	if payerFundsNegTTL >= payerFundsPosTTLBase {
		t.Fatalf("negative TTL %v must be far shorter than positive base %v", payerFundsNegTTL, payerFundsPosTTLBase)
	}
}

func TestFundsGate_NegativeExpiryRechecks(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newFakeOptInChecker() // not opted in initially
	g := newPayerFundsGate(c, func() time.Time { return now })

	if in, _ := g.OptedIn(context.Background(), "PAYER"); in {
		t.Fatal("should start not-opted-in")
	}
	// Simulate a deposit; advance past the negative TTL so the gate rechecks.
	c.set("PAYER", true)
	now = now.Add(payerFundsNegTTL + time.Second)
	in, err := g.OptedIn(context.Background(), "PAYER")
	if err != nil || !in {
		t.Fatalf("after negative TTL + deposit: in=%v err=%v", in, err)
	}
	if n := c.calls.Load(); n != 2 {
		t.Fatalf("want 2 chain reads (initial + post-expiry recheck), got %d", n)
	}
}

// TestFundsGate_HeapDoesNotAccumulateOnRecheck guards the property that lets the
// funds gate skip the replay guard's compaction backstop: unlike the replay guard
// (whose commit/release churn can leave FUTURE-dated stale nodes), store here only
// runs on a cache miss — which happens after the prior entry has expired — so the
// stale old node is always past-dated, sits at the heap top, and is drained by the
// very next store's expireLocked. Re-checking one address forever therefore keeps
// the heap at ~1, not growing per recheck.
func TestFundsGate_HeapDoesNotAccumulateOnRecheck(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	g := newPayerFundsGate(newFakeOptInChecker(), clk.Now)

	for i := 0; i < 100; i++ {
		g.store("PAYER", false) // negative entry (short TTL)
		g.mu.Lock()
		hlen := len(g.exp)
		g.mu.Unlock()
		if hlen > 2 {
			t.Fatalf("recheck %d: heap grew to %d re-storing one address; expected ~1 (old node drained on re-store)", i, hlen)
		}
		clk.Advance(payerFundsNegTTL + time.Second) // expire the entry before the next store
	}
}

func TestFundsGate_SingleFlightCollapsesConcurrentMisses(t *testing.T) {
	c := newFakeOptInChecker()
	c.set("PAYER", true)
	c.delay = 20 * time.Millisecond
	g := newPayerFundsGate(c, nil)

	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			<-start
			if in, err := g.OptedIn(context.Background(), "PAYER"); err != nil || !in {
				t.Errorf("concurrent OptedIn: in=%v err=%v", in, err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if got := c.calls.Load(); got != 1 {
		t.Fatalf("concurrent misses for one payer issued %d chain reads, want 1", got)
	}
}

// A key-rotating flood (every address distinct → every request a cold miss) is
// stopped by the cold-miss budget, not the cache. With refill 0 and a small
// burst, only `burst` reads reach chain; the rest fail closed.
func TestFundsGate_ColdMissBudgetStopsRotatingFlood(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	c := newFakeOptInChecker() // none opted in
	g := newPayerFundsGate(c, func() time.Time { return now })
	const burst = 3
	g.budget = newColdMissBudget(0, burst, coldMissMaxInFlight, func() time.Time { return now })

	denied := 0
	for i := 0; i < 20; i++ {
		_, err := g.OptedIn(context.Background(), "ADDR-"+strconv.Itoa(i))
		if errors.Is(err, ErrColdMissBudget) {
			denied++
		}
	}
	if got := c.calls.Load(); got != burst {
		t.Fatalf("chain reads = %d, want burst %d (budget must cap them)", got, burst)
	}
	if denied != 20-burst {
		t.Fatalf("budget-denied = %d, want %d", denied, 20-burst)
	}
}

// The shared single-flight read must not inherit a caller's cancellation: a
// canceled caller context must still yield the correct verdict (the read runs
// on a detached, bounded context), not a spurious context.Canceled.
func TestFundsGate_DetachedFromCallerCancellation(t *testing.T) {
	c := newFakeOptInChecker()
	c.set("PAYER", true)
	g := newPayerFundsGate(c, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel() // already canceled before the call

	in, err := g.OptedIn(ctx, "PAYER")
	if err != nil {
		t.Fatalf("canceled caller ctx leaked into the detached read: %v", err)
	}
	if !in {
		t.Fatal("want opted-in verdict despite a canceled caller ctx")
	}
}

func TestFundsGate_ChainErrorNotCached(t *testing.T) {
	c := newFakeOptInChecker()
	sentinel := errors.New("algod down")
	c.setErr(sentinel)
	g := newPayerFundsGate(c, nil)

	if _, err := g.OptedIn(context.Background(), "PAYER"); !errors.Is(err, sentinel) {
		t.Fatalf("first: err=%v, want sentinel", err)
	}
	if _, err := g.OptedIn(context.Background(), "PAYER"); !errors.Is(err, sentinel) {
		t.Fatalf("second: err=%v, want sentinel (errors must not cache)", err)
	}
	if n := c.calls.Load(); n != 2 {
		t.Fatalf("chain errors cached? calls=%d, want 2", n)
	}
}
