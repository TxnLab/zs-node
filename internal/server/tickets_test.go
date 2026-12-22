/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/wire"
)

// fakeClock returns a mutable time source for deterministic TTL tests.
type fakeClock struct{ now time.Time }

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }

// flatCap returns a capFor closure that yields the same cap for every
// model — the common test shape where per-model variation isn't being
// exercised. Stand-in for cfg.Hayai.MaxActiveTicketsFor in unit tests
// that don't instantiate the full config.
func flatCap(n int) func(string) int { return func(string) int { return n } }

func TestTicketStore_ReserveConsumeRoundTrip(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(4), 30*time.Second, nil, clk.Now)

	var key [wire.ResponseKeySize]byte
	key[0] = 1
	expires, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, MinPrice: 42, Model: "gpt-x"})
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if !expires.Equal(clk.now.Add(30 * time.Second)) {
		t.Errorf("unexpected expires_at: got %v", expires)
	}

	got, err := s.Consume("t1")
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if got.Key != key {
		t.Error("returned key differs from stored")
	}
	if got.MaxPrice != 100 {
		t.Errorf("max_price = %d, want 100", got.MaxPrice)
	}
	if got.MinPrice != 42 {
		t.Errorf("min_price = %d, want 42 (the per-request floor pinned at reserve)", got.MinPrice)
	}
	if got.Model != "gpt-x" {
		t.Errorf("model = %q, want gpt-x", got.Model)
	}
}

// reserveP reserves a slot for (id, model) under an authenticated payer — the
// per-payer-cap shape.
func reserveP(s *ticketStore, id, model, payer string) error {
	var key [wire.ResponseKeySize]byte
	_, err := s.Reserve(id, ReserveParams{Key: key, MaxPrice: 1, Model: model, PayerAddr: payer})
	return err
}

func TestTicketStore_PayerSlotCap(t *testing.T) {
	// Model pool of 16, per-payer cap of 2.
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(2), 30*time.Second, nil, nil)

	if err := reserveP(s, "a1", "m", "PAYER-A"); err != nil {
		t.Fatalf("a1: %v", err)
	}
	if err := reserveP(s, "a2", "m", "PAYER-A"); err != nil {
		t.Fatalf("a2: %v", err)
	}
	// Third concurrent slot for PAYER-A on the same model is capped — even
	// though the model pool (16) is nowhere near full.
	if err := reserveP(s, "a3", "m", "PAYER-A"); !errors.Is(err, ErrPayerSlotCap) {
		t.Fatalf("a3 err = %v, want ErrPayerSlotCap", err)
	}
	// A different payer has an independent counter.
	if err := reserveP(s, "b1", "m", "PAYER-B"); err != nil {
		t.Fatalf("PAYER-B should be independent: %v", err)
	}
	if err := reserveP(s, "b2", "m", "PAYER-B"); err != nil {
		t.Fatalf("b2: %v", err)
	}
	// Releasing one of PAYER-A's frees exactly one slot for PAYER-A.
	s.Release("a1")
	if err := reserveP(s, "a3", "m", "PAYER-A"); err != nil {
		t.Fatalf("after release a3: %v", err)
	}
	if err := reserveP(s, "a4", "m", "PAYER-A"); !errors.Is(err, ErrPayerSlotCap) {
		t.Fatalf("a4 err = %v, want ErrPayerSlotCap (re-capped)", err)
	}
}

func TestTicketStore_PayerSlotCap_PerModelIndependent(t *testing.T) {
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(2), 30*time.Second, nil, nil)
	if err := reserveP(s, "a1", "modelA", "P"); err != nil {
		t.Fatal(err)
	}
	if err := reserveP(s, "a2", "modelA", "P"); err != nil {
		t.Fatal(err)
	}
	if err := reserveP(s, "a3", "modelA", "P"); !errors.Is(err, ErrPayerSlotCap) {
		t.Fatalf("modelA should be capped: %v", err)
	}
	// The SAME payer is unaffected on a different model (per-model counter).
	if err := reserveP(s, "b1", "modelB", "P"); err != nil {
		t.Fatalf("modelB must be independent: %v", err)
	}
}

// Consume marks a ticket consumed but frees NO slot; only Release / sweep do.
// So the per-payer counter must NOT drop on Consume (double-decrementing it on
// the later Release would drift it negative and void the cap — decPayerCountLocked
// panics on a zero count, so a regression fails loudly here).
func TestTicketStore_PayerSlotCap_ConsumeDoesNotFree(t *testing.T) {
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(1), 30*time.Second, nil, nil)
	if err := reserveP(s, "a1", "m", "P"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume("a1"); err != nil {
		t.Fatalf("consume: %v", err)
	}
	// Still at cap — an in-flight consumed ticket still occupies the payer's share.
	if err := reserveP(s, "a2", "m", "P"); !errors.Is(err, ErrPayerSlotCap) {
		t.Fatalf("Consume must not free the payer slot; err = %v", err)
	}
	// The deferred Release (one decrement, not a second) frees it cleanly.
	s.Release("a1")
	if err := reserveP(s, "a2", "m", "P"); err != nil {
		t.Fatalf("after release: %v", err)
	}
}

// Every slot-freeing path returns the per-payer counter to zero and prunes the
// key — Release and the TTL sweep both.
func TestTicketStore_PayerSlotCap_CounterZeroOnEveryFreePath(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(2), 5*time.Second, nil, clk.Now)

	// Release path.
	_ = reserveP(s, "a1", "m", "P")
	_ = reserveP(s, "a2", "m", "P")
	s.Release("a1")
	s.Release("a2")
	s.mu.Lock()
	nRelease := len(s.payerCounts)
	s.mu.Unlock()
	if nRelease != 0 {
		t.Fatalf("payerCounts not pruned after Release: %d entries", nRelease)
	}

	// Sweep path: reserve, let the admission window lapse, trigger a sweep.
	_ = reserveP(s, "b1", "m", "P")
	_ = reserveP(s, "b2", "m", "P")
	clk.Advance(6 * time.Second) // both abandoned (never consumed)
	s.Active()                   // runs sweepExpiredLocked
	s.mu.Lock()
	nSweep := len(s.payerCounts)
	s.mu.Unlock()
	if nSweep != 0 {
		t.Fatalf("payerCounts not pruned after sweep: %d entries", nSweep)
	}
	// And the payer can reserve a full fresh cap.
	if err := reserveP(s, "c1", "m", "P"); err != nil {
		t.Fatalf("c1 after free: %v", err)
	}
	if err := reserveP(s, "c2", "m", "P"); err != nil {
		t.Fatalf("c2 after free: %v", err)
	}
}

// With no authenticated payer (non-escrow admission) the per-payer cap is
// inert — the store must not treat the empty address as one capped identity.
func TestTicketStore_PayerSlotCap_EmptyPayerInert(t *testing.T) {
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(1), 30*time.Second, nil, nil)
	for _, id := range []string{"n1", "n2", "n3"} {
		if err := reserveP(s, id, "m", ""); err != nil {
			t.Fatalf("unsigned reserve %s must not be per-payer-capped: %v", id, err)
		}
	}
}

// A zero cap (or a nil payerCapFor via newTicketStore) disables the per-payer
// cap even for an authenticated payer.
func TestTicketStore_PayerSlotCap_Disabled(t *testing.T) {
	s := newTicketStoreWithPayerCap(flatCap(16), flatCap(0), 30*time.Second, nil, nil)
	for _, id := range []string{"a1", "a2", "a3", "a4", "a5"} {
		if err := reserveP(s, id, "m", "P"); err != nil {
			t.Fatalf("cap 0 must not limit (%s): %v", id, err)
		}
	}
	s2 := newTicketStore(flatCap(16), 30*time.Second, nil, nil) // nil payerCapFor
	for _, id := range []string{"x1", "x2", "x3"} {
		if err := reserveP(s2, id, "m", "P"); err != nil {
			t.Fatalf("nil payerCapFor must not limit (%s): %v", id, err)
		}
	}
}

// reservePSig reserves for (id, model) under an authenticated payer whose
// reserve signature is marked verified (the abandon strike is gated on this).
func reservePSig(s *ticketStore, id, model, payer string, sigVerified bool) error {
	var key [wire.ResponseKeySize]byte
	_, err := s.Reserve(id, ReserveParams{Key: key, MaxPrice: 1, Model: model, PayerAddr: payer, SigVerified: sigVerified})
	return err
}

// The abandon hook fires when a signature-verified reserve expires
// UNCONSUMED and is swept — and NOT for a consumed (paid) ticket. The paid-open
// signal is reported by the handler after payment verification, not via the
// store, so Consume fires no store hook at all.
func TestTicketStore_AbuseAbandonHook(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStoreWithPayerCap(flatCap(16), nil, 5*time.Second, nil, clk.Now)
	var abandons []string
	s.SetAbandonHook(func(p string) { abandons = append(abandons, p) })

	// A consumed ticket must NOT fire an abandon (and there is no open hook).
	if err := reservePSig(s, "t1", "m", "PAYER", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume("t1"); err != nil {
		t.Fatalf("consume: %v", err)
	}

	// Unconsumed expiry → onAbandon (the consumed t1 is NOT swept).
	if err := reservePSig(s, "t2", "m", "PAYER", true); err != nil {
		t.Fatal(err)
	}
	clk.Advance(6 * time.Second) // t2 abandoned; t1 consumed (not swept)
	s.Active()                   // triggers sweepExpiredLocked
	if len(abandons) != 1 || abandons[0] != "PAYER" {
		t.Fatalf("onAbandon = %v, want [PAYER]", abandons)
	}
}

// The abandon hook never fires for a reserve that wasn't signature-verified
// (the framing invariant) or that carries no payer — so an unsigned,
// spoofable payer_addr can't be struck.
func TestTicketStore_AbuseAbandonHook_UnverifiedAndEmptyNoFire(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStoreWithPayerCap(flatCap(16), nil, 5*time.Second, nil, clk.Now)
	fired := 0
	s.SetAbandonHook(func(string) { fired++ })

	_ = reservePSig(s, "t1", "m", "VICTIM", false) // claimed but NOT verified → must not strike
	_ = reservePSig(s, "t2", "m", "", true)        // no payer (non-escrow)
	clk.Advance(6 * time.Second)
	s.Active()
	if fired != 0 {
		t.Fatalf("abandon hook must not fire for an unverified or empty payer: %d", fired)
	}
}

func TestTicketStore_ConsumeSingleUse(t *testing.T) {
	s := newTicketStore(flatCap(4), 30*time.Second, nil, nil)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Consume("t1"); err != nil {
		t.Fatalf("first consume: %v", err)
	}
	_, err := s.Consume("t1")
	if !errors.Is(err, ErrTicketAlreadyConsumed) {
		t.Errorf("second consume err = %v, want ErrTicketAlreadyConsumed", err)
	}
}

// Once a ticket's entry is gone, its id still reads as used for as long as a
// payer waits on the request that used it, and no longer. One that nobody used
// never does.
func TestTicketStore_RemembersUsedTickets(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(8), 30*time.Second, nil, clk.Now)
	reserve := func(id string) {
		t.Helper()
		if _, err := s.Reserve(id, ReserveParams{MaxPrice: 10, Model: "m"}); err != nil {
			t.Fatal(err)
		}
	}
	use := func(id string) {
		t.Helper()
		reserve(id)
		if _, err := s.Consume(id); err != nil {
			t.Fatal(err)
		}
		s.Release(id)
	}
	check := func(id string, want error) {
		t.Helper()
		if _, err := s.Peek(id); !errors.Is(err, want) {
			t.Errorf("Peek(%s) = %v, want %v", id, err, want)
		}
		if _, err := s.Consume(id); !errors.Is(err, want) {
			t.Errorf("Consume(%s) = %v, want %v", id, err, want)
		}
	}

	use("a")
	check("a", ErrTicketAlreadyConsumed)
	reserve("given up")
	s.Release("given up")
	check("given up", ErrTicketNotFound)
	reserve("expired")
	clk.Advance(31 * time.Second)
	s.Active()
	check("expired", ErrTicketNotFound)

	// "a" was used 31 seconds before "b".
	use("b")
	clk.Advance(usedTicketMemory - 32*time.Second)
	check("a", ErrTicketAlreadyConsumed)
	clk.Advance(time.Second)
	check("a", ErrTicketNotFound)
	check("b", ErrTicketAlreadyConsumed)
	use("c")
	check("b", ErrTicketAlreadyConsumed)
	clk.Advance(31 * time.Second)
	check("b", ErrTicketNotFound)
	check("c", ErrTicketAlreadyConsumed)
}

// A used id can't be reserved while the store remembers it. Reissued, it would
// hold up the forgetting of every id used after it.
func TestTicketStore_RefusesAUsedID(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(8), 30*time.Second, nil, clk.Now)
	reuses := 0
	for i := range 100 {
		for _, id := range []string{"again", strconv.Itoa(i)} {
			_, err := s.Reserve(id, ReserveParams{MaxPrice: 10, Model: "m"})
			if errors.Is(err, ErrTicketIDTaken) && id == "again" {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Consume(id); err != nil {
				t.Fatal(err)
			}
			s.Release(id)
			if id == "again" {
				reuses++
			}
		}
		clk.Advance(time.Minute)
	}
	if reuses != 10 {
		t.Errorf("one id used %d times in 100 minutes, want once per %v", reuses, usedTicketMemory)
	}
	if len(s.used) > 11 || len(s.usedOrder) != len(s.used) {
		t.Errorf("remembers %d ids and lists %d, want the last ten minutes' alone", len(s.used), len(s.usedOrder))
	}
}

// Forgetting one id per id used would keep a burst for as long as the traffic
// after it is slower.
func TestTicketStore_ForgetsAWholeBurst(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(8), 30*time.Second, nil, clk.Now)
	use := func(id string) {
		t.Helper()
		if _, err := s.Reserve(id, ReserveParams{MaxPrice: 10, Model: "m"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Consume(id); err != nil {
			t.Fatal(err)
		}
		s.Release(id)
	}
	for i := range 5 {
		use(strconv.Itoa(i))
	}
	clk.Advance(usedTicketMemory)
	use("after")
	if len(s.used) != 1 || len(s.usedOrder) != 1 {
		t.Errorf("remembers %d ids and lists %d, want the last alone", len(s.used), len(s.usedOrder))
	}
}

func TestTicketStore_ConsumeUnknown(t *testing.T) {
	s := newTicketStore(flatCap(4), 30*time.Second, nil, nil)
	_, err := s.Consume("never-issued")
	if !errors.Is(err, ErrTicketNotFound) {
		t.Errorf("err = %v, want ErrTicketNotFound", err)
	}
}

func TestTicketStore_Expiry(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(4), 10*time.Second, nil, clk.Now)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(11 * time.Second)

	_, err := s.Consume("t1")
	if !errors.Is(err, ErrTicketExpired) {
		t.Errorf("err = %v, want ErrTicketExpired", err)
	}
}

func TestTicketStore_ExpiredTicketsFreeSlot(t *testing.T) {
	// A ticket that has expired but not been swept must still count as free
	// capacity the next time Reserve is called — the store self-cleans.
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(1), 5*time.Second, nil, clk.Now)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Second) // t1 is now stale

	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Errorf("Reserve after expiry: %v, want slot to be free", err)
	}
	if got := s.Active(); got != 1 {
		t.Errorf("Active = %d, want 1 (t1 swept, t2 live)", got)
	}
}

func TestTicketStore_NoCapacity(t *testing.T) {
	s := newTicketStore(flatCap(2), 30*time.Second, nil, nil)
	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	_, err := s.Reserve("t3", ReserveParams{Key: key, MaxPrice: 10, Model: "m"})
	if !errors.Is(err, ErrNoCapacity) {
		t.Errorf("err = %v, want ErrNoCapacity", err)
	}
}

func TestTicketStore_ReleaseFreesSlot(t *testing.T) {
	s := newTicketStore(flatCap(1), 30*time.Second, nil, nil)
	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	s.Release("t1")
	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Errorf("Reserve after Release: %v, want slot to be free", err)
	}
}

func TestTicketStore_ReleaseIdempotent(t *testing.T) {
	s := newTicketStore(flatCap(4), 30*time.Second, nil, nil)
	// Calling Release on an unknown id is a no-op — matches the handler's
	// defer semantics where admission may never happen on the happy path.
	s.Release("never-issued")
	s.Release("never-issued")
}

// TestTicketStore_PerModelCap: each model has its own independent pool.
// Filling one model's pool must not block reserves for another model,
// even when the second model is also at its own (different) cap.
func TestTicketStore_PerModelCap(t *testing.T) {
	caps := map[string]int{
		"fast-model": 2,
		"slow-model": 1,
	}
	s := newTicketStore(func(m string) int {
		if n, ok := caps[m]; ok {
			return n
		}
		return 16 // global fallback
	}, 30*time.Second, nil, nil)

	var key [wire.ResponseKeySize]byte

	// Fill fast-model (cap 2).
	if _, err := s.Reserve("f1", ReserveParams{Key: key, Model: "fast-model"}); err != nil {
		t.Fatalf("Reserve f1: %v", err)
	}
	if _, err := s.Reserve("f2", ReserveParams{Key: key, Model: "fast-model"}); err != nil {
		t.Fatalf("Reserve f2: %v", err)
	}
	// Third fast-model reserve must hit cap.
	if _, err := s.Reserve("f3", ReserveParams{Key: key, Model: "fast-model"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve f3 err = %v, want ErrNoCapacity", err)
	}
	// slow-model has its own pool — first reserve must succeed even
	// though fast-model's pool is full.
	if _, err := s.Reserve("s1", ReserveParams{Key: key, Model: "slow-model"}); err != nil {
		t.Errorf("Reserve s1: %v, want success (independent pool)", err)
	}
	// slow-model's cap is 1 — second reserve must hit cap.
	if _, err := s.Reserve("s2", ReserveParams{Key: key, Model: "slow-model"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve s2 err = %v, want ErrNoCapacity (slow-model at its own cap of 1)", err)
	}
	// Release one fast-model slot and confirm we can reserve again on
	// fast-model but not on slow-model (slow's count is unaffected).
	s.Release("f1")
	if _, err := s.Reserve("f4", ReserveParams{Key: key, Model: "fast-model"}); err != nil {
		t.Errorf("Reserve f4 after release: %v", err)
	}
	if _, err := s.Reserve("s3", ReserveParams{Key: key, Model: "slow-model"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve s3 err = %v, want ErrNoCapacity (slow-model unaffected by fast-model release)", err)
	}
}

// TestTicketStore_CapacitySnapshot: the snapshot reports capacity +
// in-flight for declared models (idle ones included, at zero in-flight),
// reflects held slots, sweeps abandoned reserves, and surfaces an
// undeclared (e.g. default-priced) model only once it holds a slot.
func TestTicketStore_CapacitySnapshot(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	caps := map[string]int{"fast-model": 2, "slow-model": 1}
	s := newTicketStore(func(m string) int {
		if n, ok := caps[m]; ok {
			return n
		}
		return 5 // global fallback (e.g. a default-priced upstream id)
	}, 30*time.Second, nil, clk.Now)

	byModel := func(snap []ModelCapacity) map[string]ModelCapacity {
		m := make(map[string]ModelCapacity, len(snap))
		for _, mc := range snap {
			m[mc.Model] = mc
		}
		return m
	}

	declared := []string{"fast-model", "slow-model"}

	// Idle: both declared models publish capacity with zero in-flight.
	got := byModel(s.CapacitySnapshot(declared))
	if len(got) != 2 {
		t.Fatalf("idle snapshot has %d entries, want 2: %+v", len(got), got)
	}
	if got["fast-model"] != (ModelCapacity{Model: "fast-model", Capacity: 2, InFlight: 0}) {
		t.Errorf("fast-model idle = %+v", got["fast-model"])
	}
	if got["slow-model"] != (ModelCapacity{Model: "slow-model", Capacity: 1, InFlight: 0}) {
		t.Errorf("slow-model idle = %+v", got["slow-model"])
	}

	var key [wire.ResponseKeySize]byte
	// Fill fast-model to its cap (held by Consume so the sweep can't reclaim).
	for _, id := range []string{"f1", "f2"} {
		if _, err := s.Reserve(id, ReserveParams{Key: key, Model: "fast-model"}); err != nil {
			t.Fatalf("Reserve %s: %v", id, err)
		}
		if _, err := s.Consume(id); err != nil {
			t.Fatalf("Consume %s: %v", id, err)
		}
	}
	// An undeclared default-priced model takes one slot.
	if _, err := s.Reserve("d1", ReserveParams{Key: key, Model: "default-priced"}); err != nil {
		t.Fatalf("Reserve d1: %v", err)
	}
	if _, err := s.Consume("d1"); err != nil {
		t.Fatalf("Consume d1: %v", err)
	}

	got = byModel(s.CapacitySnapshot(declared))
	if got["fast-model"].InFlight != 2 {
		t.Errorf("fast-model in-flight = %d, want 2 (at capacity, 0 free)", got["fast-model"].InFlight)
	}
	// Undeclared model surfaces with its (global-fallback) capacity once busy.
	if mc, ok := got["default-priced"]; !ok || mc.Capacity != 5 || mc.InFlight != 1 {
		t.Errorf("default-priced = %+v (ok=%v), want {cap 5, inflight 1}", mc, ok)
	}

	// An ABANDONED reserve (never consumed) is swept by the snapshot, so it
	// must NOT inflate in-flight after its admission window closes.
	if _, err := s.Reserve("s1", ReserveParams{Key: key, Model: "slow-model"}); err != nil {
		t.Fatalf("Reserve s1: %v", err)
	}
	if mc := byModel(s.CapacitySnapshot(declared))["slow-model"]; mc.InFlight != 1 {
		t.Errorf("slow-model in-flight before sweep = %d, want 1", mc.InFlight)
	}
	clk.Advance(31 * time.Second) // past the 30s admission window
	if mc := byModel(s.CapacitySnapshot(declared))["slow-model"]; mc.InFlight != 0 {
		t.Errorf("slow-model in-flight after sweep = %d, want 0 (abandoned reserve reclaimed)", mc.InFlight)
	}
}

// TestTicketStore_FallbackToGlobalCap: a model with no entry in the
// per-model lookup uses the global default (the closure's fallback).
// Confirms capFor doesn't have to enumerate every model.
func TestTicketStore_FallbackToGlobalCap(t *testing.T) {
	// Only "explicit-model" has a per-model cap; everything else uses
	// the global default (3 in this test).
	s := newTicketStore(func(m string) int {
		if m == "explicit-model" {
			return 1
		}
		return 3
	}, 30*time.Second, nil, nil)

	var key [wire.ResponseKeySize]byte
	// Three reserves on an unlisted model succeed (global default 3).
	for i, id := range []string{"u1", "u2", "u3"} {
		if _, err := s.Reserve(id, ReserveParams{Key: key, Model: "unlisted-model"}); err != nil {
			t.Fatalf("Reserve %s (i=%d): %v", id, i, err)
		}
	}
	// Fourth must hit cap (global default of 3 applies to unlisted-model).
	if _, err := s.Reserve("u4", ReserveParams{Key: key, Model: "unlisted-model"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve u4 err = %v, want ErrNoCapacity (global cap reached)", err)
	}
	// explicit-model's per-model cap (1) still applies independently.
	if _, err := s.Reserve("e1", ReserveParams{Key: key, Model: "explicit-model"}); err != nil {
		t.Fatalf("Reserve e1: %v", err)
	}
	if _, err := s.Reserve("e2", ReserveParams{Key: key, Model: "explicit-model"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve e2 err = %v, want ErrNoCapacity (explicit-model at its own cap of 1)", err)
	}
}

// TestTicketStore_CountsPrunedAtZero: after Reserve + Release, the
// per-model counter entry is removed (not left at 0). Locks in the
// unbounded-growth guard in decCountLocked so a future change can't
// silently make `counts` accumulate stale keys across model churn.
func TestTicketStore_CountsPrunedAtZero(t *testing.T) {
	s := newTicketStore(flatCap(4), 30*time.Second, nil, nil)
	var key [wire.ResponseKeySize]byte

	if _, err := s.Reserve("t1", ReserveParams{Key: key, Model: "ephemeral"}); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if got := s.slots.counts["ephemeral"]; got != 1 {
		t.Fatalf("counts[ephemeral] = %d after Reserve, want 1", got)
	}
	s.Release("t1")
	if _, ok := s.slots.counts["ephemeral"]; ok {
		t.Errorf("counts[ephemeral] should be pruned after the last Release, still present")
	}
}

// TestTicketStore_CountsPrunedAfterSweep: same guarantee via the
// expiry path — sweepExpiredLocked must also dec-and-prune.
func TestTicketStore_CountsPrunedAfterSweep(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(4), 5*time.Second, nil, clk.Now)
	var key [wire.ResponseKeySize]byte

	if _, err := s.Reserve("t1", ReserveParams{Key: key, Model: "ephemeral"}); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	clk.Advance(10 * time.Second) // t1 expired
	// Active() runs sweepExpiredLocked.
	if got := s.Active(); got != 0 {
		t.Fatalf("Active after expiry = %d, want 0", got)
	}
	if _, ok := s.slots.counts["ephemeral"]; ok {
		t.Errorf("counts[ephemeral] should be pruned after sweep, still present")
	}
}

func TestTicketStore_ReserveStoresExactKey(t *testing.T) {
	// The K stored at reserve time is what Consume returns. Any drift here
	// would break the commit_k contract.
	s := newTicketStore(flatCap(1), 30*time.Second, nil, nil)
	var key [wire.ResponseKeySize]byte
	for i := range key {
		key[i] = byte(i ^ 0x5A)
	}
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 10, Model: "m"}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Consume("t1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Key != key {
		t.Fatal("stored key differs from consumed key")
	}
}

// TestTicketStore_AdmittedUntilVsSignedExpiry asserts the two-window
// split: an image-style model with a 10m expires_after produces a
// signed expiry far past the local 30s admission deadline. The
// returned time (used to sign Ticket.ExpiresAt) is the longer value;
// Consume's expiry check still gates on the shorter one.
func TestTicketStore_AdmittedUntilVsSignedExpiry(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	expiresAfterFor := func(model string) time.Duration {
		if model == "sdxl" {
			return 10 * time.Minute
		}
		return 30 * time.Second
	}
	s := newTicketStore(flatCap(2), 30*time.Second, expiresAfterFor, clk.Now)

	var key [wire.ResponseKeySize]byte
	signedExpiry, err := s.Reserve("img", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"})
	if err != nil {
		t.Fatal(err)
	}
	// Returned (signed) expiry is the per-model 10m duration.
	if want := clk.now.Add(10 * time.Minute); !signedExpiry.Equal(want) {
		t.Errorf("signed expiry = %v, want %v", signedExpiry, want)
	}

	// Stored entry carries BOTH timestamps; spy via Consume's surface.
	got, err := s.Consume("img")
	if err != nil {
		t.Fatal(err)
	}
	if !got.ExpiresAt.Equal(clk.now.Add(10 * time.Minute)) {
		t.Errorf("ConsumedTicket.ExpiresAt = %v, want %v", got.ExpiresAt, clk.now.Add(10*time.Minute))
	}
}

// TestTicketStore_ConsumeRejectsAfterAdmissionWindowEvenIfSignedFuture —
// past the 30s open-call window the local admission gate refuses,
// even though the contract-side signed expiry is hours in the future.
// The two windows are independent.
func TestTicketStore_ConsumeRejectsAfterAdmissionWindowEvenIfSignedFuture(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	expiresAfterFor := func(string) time.Duration { return 15 * time.Minute }
	s := newTicketStore(flatCap(2), 30*time.Second, expiresAfterFor, clk.Now)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("img", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); err != nil {
		t.Fatal(err)
	}

	// Advance just past the admission window. Signed expiry is at 15m;
	// admission deadline was at 30s — Consume must refuse.
	clk.Advance(31 * time.Second)
	if _, err := s.Consume("img"); !errors.Is(err, ErrTicketExpired) {
		t.Errorf("Consume past admission window = %v, want ErrTicketExpired", err)
	}
}

// TestTicketStore_InheritsTTLWhenExpiresAfterUnset — chat behavior:
// with nil expiresAfterFor (or one returning 0), the signed expiry
// equals the local TTL. Byte-identical to pre-split semantics.
func TestTicketStore_InheritsTTLWhenExpiresAfterUnset(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	s := newTicketStore(flatCap(1), 30*time.Second, nil, clk.Now)

	var key [wire.ResponseKeySize]byte
	signedExpiry, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "gpt-x"})
	if err != nil {
		t.Fatal(err)
	}
	if want := clk.now.Add(30 * time.Second); !signedExpiry.Equal(want) {
		t.Errorf("signed expiry = %v, want %v (TTL inheritance)", signedExpiry, want)
	}
}

// TestTicketStore_ClampsSignedExpiryAboveAdmittedUntil — defensive:
// a misconfigured expiresAfterFor returning less than ttl would, if
// blindly applied, produce a signed expiry inside the admission
// window (or even before reserve_time). Reserve clamps up to
// admittedUntil so the signed value can never be in the past
// relative to admission.
func TestTicketStore_ClampsSignedExpiryAboveAdmittedUntil(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	expiresAfterFor := func(string) time.Duration { return 5 * time.Second } // less than 30s ttl
	s := newTicketStore(flatCap(1), 30*time.Second, expiresAfterFor, clk.Now)

	var key [wire.ResponseKeySize]byte
	signedExpiry, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "buggy"})
	if err != nil {
		t.Fatal(err)
	}
	want := clk.now.Add(30 * time.Second)
	if !signedExpiry.Equal(want) {
		t.Errorf("signed expiry = %v, want %v (clamped up to admission deadline)", signedExpiry, want)
	}
}

// TestTicketStore_SweepPreservesConsumedInflight — once a ticket is
// consumed, the per-model slot is held by the inflight request, not
// the admission window. Sweep must NOT free it just because
// admittedUntil has passed; otherwise an image-gen model with
// `expires_after=10m` and `ticket_ttl=30s` would silently exceed its
// per-model concurrency cap after 30 seconds.
func TestTicketStore_SweepPreservesConsumedInflight(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	expiresAfterFor := func(string) time.Duration { return 10 * time.Minute }
	s := newTicketStore(flatCap(1), 30*time.Second, expiresAfterFor, clk.Now)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if _, err := s.Consume("t1"); err != nil {
		t.Fatalf("Consume: %v", err)
	}

	// Advance well past the admission window but inside the signed
	// expiry. A second reserve must STILL be rejected — the first
	// request is in flight.
	clk.Advance(2 * time.Minute)
	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); !errors.Is(err, ErrNoCapacity) {
		t.Errorf("Reserve while consumed-inflight = %v, want ErrNoCapacity (the in-flight request still holds the slot)", err)
	}

	// After the handler calls Release, the slot frees and the next
	// reserve succeeds.
	s.Release("t1")
	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); err != nil {
		t.Errorf("Reserve after Release = %v, want nil", err)
	}
}

// TestTicketStore_SweepStillEvictsAbandonedReserves — companion to
// the above: an UN-consumed ticket past its admission window is the
// "client reserved but never submitted" case, and must still be
// reaped so the slot doesn't leak.
func TestTicketStore_SweepStillEvictsAbandonedReserves(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	expiresAfterFor := func(string) time.Duration { return 10 * time.Minute }
	s := newTicketStore(flatCap(1), 30*time.Second, expiresAfterFor, clk.Now)

	var key [wire.ResponseKeySize]byte
	if _, err := s.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	// Don't consume — simulate a proxy that reserved and walked away.
	clk.Advance(31 * time.Second)
	if _, err := s.Reserve("t2", ReserveParams{Key: key, MaxPrice: 100, Model: "sdxl"}); err != nil {
		t.Errorf("Reserve after abandoned reserve = %v, want nil (sweep should free the slot)", err)
	}
}
