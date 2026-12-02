/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/config"
)

// sharedStores is two rails' ticket stores on one pool, each capping every
// model at limit, on one clock.
func sharedStores(limit int) (a, b *ticketStore, clk *fakeClock) {
	clk = &fakeClock{now: time.Unix(1_700_000_000, 0)}
	pool := NewSlotPool()
	a = newTicketStore(flatCap(limit), 5*time.Second, nil, clk.Now)
	b = newTicketStore(flatCap(limit), 5*time.Second, nil, clk.Now)
	a.SetSlotPool(pool)
	b.SetSlotPool(pool)
	return a, b, clk
}

func TestSlotPool_OneRailsTicketHoldsTheOthersSlot(t *testing.T) {
	a, b, _ := sharedStores(1)
	var key [wire.ResponseKeySize]byte
	if _, err := a.Reserve("a1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("a reserve: %v", err)
	}
	if _, err := b.Reserve("b1", ReserveParams{Key: key, Model: "m"}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("b reserve with a holding m's one slot: err %v, want ErrNoCapacity", err)
	}
	if _, err := b.Reserve("b2", ReserveParams{Key: key, Model: "n"}); err != nil {
		t.Fatalf("b reserve of another model: %v; each model keeps its own cap", err)
	}
	a.Release("a1")
	if _, err := b.Reserve("b3", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("b reserve after a released m: %v", err)
	}
	if got := a.slots.count("m"); got != 1 {
		t.Errorf("m holds %d slots, want 1: b's", got)
	}
}

// A rail sweeps its own abandoned reserves only when it is next asked for
// one, so the other rail's reserve must sweep them before refusing.
func TestSlotPool_ReserveSweepsTheOtherRailsAbandonedReserve(t *testing.T) {
	a, b, clk := sharedStores(1)
	var key [wire.ResponseKeySize]byte
	if _, err := a.Reserve("a1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("a reserve: %v", err)
	}
	clk.Advance(10 * time.Second) // past a1's admission window; a is not touched
	if _, err := b.Reserve("b1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("b reserve with a's reserve abandoned: %v", err)
	}
	if got := a.Active(); got != 0 {
		t.Errorf("a holds %d tickets, want its abandoned one swept", got)
	}
}

// A consumed ticket is running inference, past its admission window or not,
// so it keeps its slot from the other rail too.
func TestSlotPool_TheOtherRailsRunningTurnKeepsItsSlot(t *testing.T) {
	a, b, clk := sharedStores(1)
	var key [wire.ResponseKeySize]byte
	if _, err := a.Reserve("a1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("a reserve: %v", err)
	}
	if _, err := a.Consume("a1"); err != nil {
		t.Fatalf("a consume: %v", err)
	}
	clk.Advance(10 * time.Second)
	if _, err := b.Reserve("b1", ReserveParams{Key: key, Model: "m"}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("b reserve with a's turn running: err %v, want ErrNoCapacity", err)
	}
}

// Each store checks the pool's count and takes a slot later, so the take
// itself must refuse once the other rail filled the pool in between.
func TestSlotPool_ConcurrentRailsNeverPassTheCap(t *testing.T) {
	const limit = 3
	a, b, _ := sharedStores(limit)
	var key [wire.ResponseKeySize]byte
	var wg sync.WaitGroup
	var admitted atomic.Int32
	for i := range 64 {
		s := a
		if i%2 == 1 {
			s = b
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Reserve(fmt.Sprint(i), ReserveParams{Key: key, Model: "m"}); err == nil {
				admitted.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := admitted.Load(); got != limit {
		t.Errorf("%d reserves admitted across the rails, want %d", got, limit)
	}
}

// The same race, made deterministic: the other rail takes the last slot after
// this rail's count check passed and before its take. The per-payer cap lookup
// runs between the two, so it stands in for that moment.
func TestSlotPool_TakeRefusesASlotTheOtherRailTookAfterTheCheck(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1_700_000_000, 0)}
	pool := NewSlotPool()
	var key [wire.ResponseKeySize]byte
	b := newTicketStore(flatCap(1), 5*time.Second, nil, clk.Now)
	b.SetSlotPool(pool)
	var raced error
	a := newTicketStoreWithPayerCap(flatCap(1), func(string) int {
		if raced == nil {
			_, raced = b.Reserve("b1", ReserveParams{Key: key, Model: "m"})
			if raced == nil {
				raced = errors.New("taken")
			}
		}
		return 0
	}, 5*time.Second, nil, clk.Now)
	a.SetSlotPool(pool)
	if _, err := a.Reserve("a1", ReserveParams{Key: key, Model: "m", PayerAddr: "P"}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("a reserve after b took the slot mid-reserve: err %v, want ErrNoCapacity", err)
	}
	if raced.Error() != "taken" {
		t.Fatalf("b's reserve in between: %v", raced)
	}
	if got := pool.count("m"); got != 1 {
		t.Errorf("m holds %d slots, want 1: b's", got)
	}
	if got := a.Active(); got != 0 {
		t.Errorf("a holds %d tickets after refusing, want 0", got)
	}
}

// A free with no slot held is a double free: it must fail loudly, or the count
// drifts low and the pool admits past the cap.
func TestSlotPool_FreeingAnUnheldSlotPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("freeing an unheld slot did not panic")
		}
	}()
	NewSlotPool().give("m")
}

// CapacitySnapshot reads the snapshot after the pool's lock is released, while
// the other rail's store may take and free slots, so it must be a copy.
func TestSlotPool_SnapshotIsACopy(t *testing.T) {
	pool := NewSlotPool()
	pool.take("m", 1)
	pool.snapshot()["m"] = 7
	if got := pool.count("m"); got != 1 {
		t.Errorf("writing the snapshot moved the pool's count to %d", got)
	}
}

func TestSlotPool_CapacitySnapshotCountsBothRails(t *testing.T) {
	a, b, _ := sharedStores(4)
	var key [wire.ResponseKeySize]byte
	for i, s := range []*ticketStore{a, b, b} {
		if _, err := s.Reserve(string(rune('a'+i)), ReserveParams{Key: key, Model: "m"}); err != nil {
			t.Fatalf("reserve %d: %v", i, err)
		}
	}
	for name, s := range map[string]*ticketStore{"a": a, "b": b} {
		snap := s.CapacitySnapshot([]string{"m"})
		if len(snap) != 1 || snap[0].InFlight != 3 || snap[0].Capacity != 4 {
			t.Errorf("%s's snapshot %+v, want m at 3 of 4: the shared backend's", name, snap)
		}
	}
}

func TestNewWithOptions_SharesTheSlotPool(t *testing.T) {
	pool := NewSlotPool()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	newServer := func() *Server {
		cfg := &config.Config{Zs: config.HayaiConfig{MaxActiveTickets: 1, TicketTTL: time.Minute}}
		return NewWithOptions(cfg, log, &fakeProvider{}, ks, Options{Slots: pool})
	}
	s1, s2 := newServer(), newServer()
	var key [wire.ResponseKeySize]byte
	if _, err := s1.tickets.Reserve("t1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("first rail's reserve: %v", err)
	}
	if _, err := s2.tickets.Reserve("t2", ReserveParams{Key: key, Model: "m"}); !errors.Is(err, ErrNoCapacity) {
		t.Fatalf("second rail's reserve: err %v, want ErrNoCapacity under the shared cap", err)
	}
}

// A rail handed no pool (one with a ticket cap of its own) counts its tickets
// apart: the other rail filling the shared pool leaves it its own slots.
func TestNewWithOptions_NoSlotPoolKeepsItsOwn(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	cfg := func() *config.Config {
		return &config.Config{Zs: config.HayaiConfig{MaxActiveTickets: 1, TicketTTL: time.Minute}}
	}
	shared := NewWithOptions(cfg(), log, &fakeProvider{}, ks, Options{Slots: NewSlotPool()})
	own := NewWithOptions(cfg(), log, &fakeProvider{}, ks, Options{})
	var key [wire.ResponseKeySize]byte
	if _, err := shared.tickets.Reserve("t1", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("shared rail's reserve: %v", err)
	}
	if _, err := own.tickets.Reserve("t2", ReserveParams{Key: key, Model: "m"}); err != nil {
		t.Fatalf("own-pool rail's reserve with the shared pool full: %v", err)
	}
}

func TestWeightsDigest_ReadsTheSharedSnapshot(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	first := NewWithOptions(&config.Config{}, log, &fakeProvider{}, ks, Options{})
	second := NewWithOptions(&config.Config{}, log, &fakeProvider{}, ks, Options{WeightsFrom: first})
	snap := map[string]weightsResult{"m": {Digest: "sha256:abc"}}
	first.weightsDigests.Store(&snap)
	got, ok := second.weightsDigest("m")
	if !ok || got.Digest != "sha256:abc" {
		t.Errorf("second rail reads %+v, %v; want the first rail's digest", got, ok)
	}
}
