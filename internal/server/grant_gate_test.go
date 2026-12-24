/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"math"
	"strconv"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
)

// fakeGrants is a chain with one grant and one key, the same for whoever asks.
type fakeGrants struct {
	mu    sync.Mutex
	grant *grant.Grant
	key   *grant.Key
	err   error
	reads int
	// onRead, when set, runs inside each read.
	onRead func(ctx context.Context)
}

// newFakeGrants is a grant that pays for anything a test reserves.
func newFakeGrants() *fakeGrants {
	return &fakeGrants{
		grant: &grant.Grant{Active: true, ExpiresAt: math.MaxInt64, DailyLimit: math.MaxUint64, Balance: 1_000_000_000, FreeSlots: 100},
		key: &grant.Key{Active: true, ExpiresAt: math.MaxInt64, MaxPerTicket: math.MaxUint64, DailyLimit: math.MaxUint64,
			TotalLimit: math.MaxUint64, MaxOpenTickets: 100},
	}
}

func (f *fakeGrants) read(ctx context.Context, _ payingGrant, _ string) (*grant.Grant, *grant.Key, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.onRead != nil {
		f.onRead(ctx)
	}
	if f.err != nil {
		return nil, nil, f.err
	}
	// A read never returns the records the last one did, which the gate counts
	// tickets on.
	var g *grant.Grant
	var k *grant.Key
	if f.grant != nil {
		g = new(*f.grant)
	}
	if f.key != nil {
		k = new(*f.key)
	}
	return g, k, nil
}

func (f *fakeGrants) set(edit func(f *fakeGrants)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	edit(f)
}

// readCount is how many reads the chain has served.
func (f *fakeGrants) readCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.reads
}

// gateClock is a gate over chain with a clock the test moves.
func gateClock(chain *fakeGrants) (*grantGate, *time.Time) {
	now := time.Unix(1_800_000_000, 0)
	return newGrantGate(chain.read, func() time.Time { return now }), &now
}

var (
	grant42     = payingGrant{id: 42}
	grantTicket = grant.Ticket{OperatorID: 7, MaxPrice: 100}
)

func judgeTicket(g *grant.Grant, k *grant.Key, now uint64) grant.Reason {
	t := grantTicket
	t.ExpiresAt = now + 60
	return grant.Check(g, k, t, now)
}

func wantReason(t *testing.T, g *grantGate, want grant.Reason) {
	t.Helper()
	if got, err := g.Check(t.Context(), grant42, "AGENT", judgeTicket); got != want || err != nil {
		t.Fatalf("Check = %q, %v; want %q", got, err, want)
	}
}

func wantReads(t *testing.T, f *fakeGrants, want int) {
	t.Helper()
	if got := f.readCount(); got != want {
		t.Fatalf("%d reads, want %d", got, want)
	}
}

// A reading that allows the ticket serves the agent's next reserves for its
// whole life, so an agent at work costs the chain one read each 30 s.
func TestGrantGate_ReadsOncePerTTL(t *testing.T) {
	chain := newFakeGrants()
	g, now := gateClock(chain)
	wantReason(t, g, grant.Allowed)
	*now = now.Add(grantTTL - time.Nanosecond)
	wantReason(t, g, grant.Allowed)
	wantReads(t, chain, 1)
	*now = now.Add(time.Nanosecond)
	wantReason(t, g, grant.Allowed)
	wantReads(t, chain, 2)
}

// A refusal comes only from a recent reading: a ticket that ended since would
// have made room, and the agent has nowhere else to learn that. A recent one is
// enough, so an agent that keeps asking doesn't cost a read each time.
func TestGrantGate_RefusesOnARecentReading(t *testing.T) {
	chain := newFakeGrants()
	chain.key.OpenTickets = 100
	g, now := gateClock(chain)
	wantReason(t, g, grant.ReasonTooManyOpenTickets)
	chain.set(func(f *fakeGrants) { f.key.OpenTickets = 99 })
	*now = now.Add(grantRefusalTTL - time.Nanosecond)
	wantReason(t, g, grant.ReasonTooManyOpenTickets)
	wantReads(t, chain, 1)
	*now = now.Add(time.Nanosecond)
	wantReason(t, g, grant.Allowed)
	wantReads(t, chain, 2)
}

// Tickets offered since the reading count against it, and one that then
// refuses is read again before it does.
func TestGrantGate_CountsWhatItOffered(t *testing.T) {
	chain := newFakeGrants()
	chain.key.MaxOpenTickets = 2
	g, now := gateClock(chain)
	for range 2 {
		wantReason(t, g, grant.Allowed)
		g.Opened(grant42, "AGENT", 100)
	}
	wantReason(t, g, grant.ReasonTooManyOpenTickets)
	wantReads(t, chain, 1)

	// The chain never saw them: the agent abandoned both.
	*now = now.Add(grantRefusalTTL)
	wantReason(t, g, grant.Allowed)
	wantReads(t, chain, 2)
}

// A ticket offered counts in the day it was offered, on a grant and key that
// have spent nothing in it yet.
func TestGrantGate_CountsAgainstTheDay(t *testing.T) {
	for want, limit := range map[grant.Reason]func(f *fakeGrants) *uint64{
		grant.ReasonOverGrantDailyLimit: func(f *fakeGrants) *uint64 { return &f.grant.DailyLimit },
		grant.ReasonOverKeyDailyLimit:   func(f *fakeGrants) *uint64 { return &f.key.DailyLimit },
	} {
		chain := newFakeGrants()
		*limit(chain) = 150
		g, _ := gateClock(chain)
		wantReason(t, g, grant.Allowed)
		g.Opened(grant42, "AGENT", 100)
		wantReason(t, g, want)
		wantReads(t, chain, 1)
	}
}

// Counting for an agent the gate holds no reading of is a no-op, as after the
// reading aged out while the ticket was signed.
func TestGrantGate_OpenedWithoutAReading(t *testing.T) {
	chain := newFakeGrants()
	g, now := gateClock(chain)
	g.Opened(grant42, "AGENT", 100)
	wantReason(t, g, grant.Allowed)
	*now = now.Add(grantTTL)
	g.Opened(grant42, "AGENT", 100)
	chain.set(func(f *fakeGrants) { f.grant, f.key = nil, nil })
	wantReason(t, g, grant.ReasonGrantNotFound)
	g.Opened(grant42, "AGENT", 100)
}

// Each agent on each grant has its own reading: another's would let one key
// spend on the limits of another.
func TestGrantGate_KeysByGrantAndAgent(t *testing.T) {
	chain := newFakeGrants()
	g, _ := gateClock(chain)
	uses := []struct {
		from  payingGrant
		agent string
	}{
		{grant42, "AGENT"}, {grant42, "OTHER"}, {payingGrant{id: 43}, "AGENT"},
		{payingGrant{account: solana.PublicKey{1}}, "AGENT"}, {payingGrant{account: solana.PublicKey{2}}, "AGENT"},
	}
	for range 2 {
		for _, u := range uses {
			if r, err := g.Check(t.Context(), u.from, u.agent, judgeTicket); r != grant.Allowed || err != nil {
				t.Fatalf("Check = %q, %v", r, err)
			}
		}
	}
	wantReads(t, chain, len(uses))
}

// A failed read is no verdict and isn't kept, and neither is a read the budget
// refused, which never reaches the chain.
func TestGrantGate_NoReading(t *testing.T) {
	down := errors.New("algod down")
	chain := newFakeGrants()
	chain.err = down
	g, _ := gateClock(chain)
	for range 2 {
		if r, err := g.Check(t.Context(), grant42, "AGENT", judgeTicket); r != "" || !errors.Is(err, down) {
			t.Fatalf("Check = %q, %v; want the read's error", r, err)
		}
	}
	wantReads(t, chain, 2)

	g.budget = newColdMissBudget(0, 0, grantReadsMaxInFlight, nil)
	if r, err := g.Check(t.Context(), grant42, "AGENT", judgeTicket); r != "" || !errors.Is(err, ErrColdMissBudget) {
		t.Fatalf("Check = %q, %v; want the budget's error", r, err)
	}
	wantReads(t, chain, 2)
}

// An agent's reserves that arrive together cost one read, which one of them
// leaving doesn't fail for the rest.
func TestGrantGate_OneReadForManyReserves(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		chain := newFakeGrants()
		chain.onRead = func(ctx context.Context) {
			select {
			case <-time.After(time.Second):
			case <-ctx.Done():
				t.Error("a caller that left cancelled the read")
			}
		}
		g := newGrantGate(chain.read, nil)
		var wg sync.WaitGroup
		for i := range 8 {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			wg.Go(func() {
				if r, err := g.Check(ctx, grant42, "AGENT", judgeTicket); r != grant.Allowed || err != nil {
					t.Errorf("reserve %d: %q, %v", i, r, err)
				}
			})
			cancel()
		}
		wg.Wait()
		wantReads(t, chain, 1)
	})
}

// An agent's reserves on two grants at once are judged each on its own.
func TestGrantGate_ReadsEachGrantAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGrantGate(func(_ context.Context, from payingGrant, _ string) (*grant.Grant, *grant.Key, error) {
			time.Sleep(time.Second)
			f := newFakeGrants()
			f.grant.Active = from == grant42
			return f.grant, f.key, nil
		}, nil)
		var wg sync.WaitGroup
		for from, want := range map[payingGrant]grant.Reason{grant42: grant.Allowed, {id: 43}: grant.ReasonGrantRevoked} {
			wg.Go(func() {
				if r, err := g.Check(t.Context(), from, "AGENT", judgeTicket); r != want || err != nil {
					t.Errorf("grant %d: %q, %v; want %q", from.id, r, err, want)
				}
			})
		}
		wg.Wait()
	})
}

// A read has its own bound, since one caller's request may have none.
func TestGrantGate_BoundsTheRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		g := newGrantGate(func(ctx context.Context, _ payingGrant, _ string) (*grant.Grant, *grant.Key, error) {
			<-ctx.Done()
			return nil, nil, ctx.Err()
		}, nil)
		start := time.Now()
		if _, err := g.Check(t.Context(), grant42, "AGENT", judgeTicket); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Check = %v, want a deadline", err)
		}
		if took := time.Since(start); took != fundsChainReadTimeout {
			t.Errorf("the read ran %s, want %s", took, fundsChainReadTimeout)
		}
	})
}

// The gate keeps two generations of readings, by age or by number, whichever
// ends one first, so agents minted without end cost it no more memory.
func TestGrantGate_BoundsItsReadings(t *testing.T) {
	kept := func(g *grantGate) int { return len(g.recent) + len(g.aging) }
	t.Run("by age", func(t *testing.T) {
		g, now := gateClock(newFakeGrants())
		for i, want := range []int{1, 2, 2, 2} {
			g.store("agent "+strconv.Itoa(i), &grantReading{at: *now})
			if got := kept(g); got != want {
				t.Errorf("after generation %d the gate keeps %d readings, want %d", i, got, want)
			}
			*now = now.Add(grantTTL)
		}
	})
	t.Run("a generation lasts", func(t *testing.T) {
		g, now := gateClock(newFakeGrants())
		*now = now.Add(grantTTL)
		for i := range 3 {
			g.store("agent "+strconv.Itoa(i), &grantReading{at: *now})
		}
		if g.lookup("agent 0") == nil {
			t.Error("two more agents pushed out a reading just taken")
		}
	})
	t.Run("by number", func(t *testing.T) {
		g, now := gateClock(newFakeGrants())
		for i := range 3 * grantMaxReadings {
			g.store("agent "+strconv.Itoa(i), &grantReading{at: *now})
		}
		if got := kept(g); got != 2*grantMaxReadings {
			t.Errorf("the gate keeps %d readings, want %d", got, 2*grantMaxReadings)
		}
		// One pushed into the older generation still answers.
		if g.lookup("agent "+strconv.Itoa(grantMaxReadings)) == nil {
			t.Error("a reading of the older generation is lost")
		}
	})
}
