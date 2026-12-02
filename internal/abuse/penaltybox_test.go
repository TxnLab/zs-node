/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package abuse

import (
	"testing"
	"time"
)

type clk struct{ t time.Time }

func (c *clk) now() time.Time          { return c.t }
func (c *clk) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClk() *clk { return &clk{t: time.Unix(1_700_000_000, 0)} }

// A pure slot-holder — many abandons, never an open — earns a ban once it
// crosses the floor and the strike budget.
func TestPenaltyBox_AbandonRatioBansSlotHolder(t *testing.T) {
	c := newClk()
	b := New(Config{}, c.now) // conservative defaults
	for i := 0; i < 40; i++ {
		b.RecordAbandon("SLOTHOLDER")
	}
	if banned, _ := b.Banned("SLOTHOLDER"); !banned {
		t.Fatal("a pure slot-holder should be banned after enough ratio-tripping abandons")
	}
}

// A payer that mostly PAYS is never banned by the ratio rule, even with many
// abandons interleaved — the false-positive protection that matters most.
func TestPenaltyBox_AbandonRatioSparesOpener(t *testing.T) {
	c := newClk()
	b := New(Config{}, c.now)
	for i := 0; i < 200; i++ {
		b.RecordOpen("PAYER")    // opens keep the ratio at ~0.5, below AbandonRatio 0.9
		b.RecordAbandon("PAYER") // even a 1:1 abandon:open mix must not ban
	}
	if banned, _ := b.Banned("PAYER"); banned {
		t.Fatal("a payer that mostly opens must never be banned")
	}
}

// Slot-cap trips escalate to a ban, and a second offense (after the first ban
// lapses) yields a longer ban.
func TestPenaltyBox_BanEscalates(t *testing.T) {
	c := newClk()
	b := New(Config{
		DecayWindow:       time.Hour, // no meaningful decay across the test's short advances
		StrikeBudget:      2,
		SlotCapWeight:     2,
		BanBase:           time.Minute,
		MaxBan:            time.Hour,
		OffenseDecayAfter: 24 * time.Hour,
	}, c.now)

	b.RecordSlotCapTrip("P") // 2 >= budget → first ban
	banned, ra := b.Banned("P")
	if !banned || ra > time.Minute {
		t.Fatalf("first ban should be ~base (1m); banned=%v ra=%v", banned, ra)
	}

	c.advance(2 * time.Minute) // first ban lapses
	b.RecordSlotCapTrip("P")   // second offense
	_, ra2 := b.Banned("P")
	if ra2 <= time.Minute || ra2 > 2*time.Minute {
		t.Fatalf("second ban should be ~2× base (2m), got %v", ra2)
	}
}

// The ban never exceeds MaxBan no matter how many offenses accrue.
func TestPenaltyBox_BanCapsAtMax(t *testing.T) {
	c := newClk()
	b := New(Config{
		DecayWindow:       time.Hour,
		StrikeBudget:      1,
		SlotCapWeight:     1,
		BanBase:           time.Minute,
		MaxBan:            10 * time.Minute,
		MaxOffenses:       100,
		OffenseDecayAfter: 24 * time.Hour,
	}, c.now)
	for i := 0; i < 50; i++ {
		c.advance(time.Hour) // ensure the prior ban lapsed before the next strike
		b.RecordSlotCapTrip("P")
	}
	_, ra := b.Banned("P")
	if ra > 10*time.Minute {
		t.Fatalf("ban exceeded MaxBan: %v", ra)
	}
}

// Strikes spread a full decay window apart never accumulate to a ban.
func TestPenaltyBox_DecayPreventsSlowBan(t *testing.T) {
	c := newClk()
	b := New(Config{DecayWindow: time.Minute, StrikeBudget: 4, SlotCapWeight: 2}, c.now)
	b.RecordSlotCapTrip("P") // strikes = 2
	c.advance(time.Minute)   // full window → strikes decay to 0
	b.RecordSlotCapTrip("P") // strikes back to ~2, still < 4
	if banned, _ := b.Banned("P"); banned {
		t.Fatal("strikes spread across the decay window must not accumulate to a ban")
	}
}

// After a clean idle interval the offense count resets, so the next ban starts
// at the base again rather than escalating forever.
func TestPenaltyBox_OffensesResetAfterCleanInterval(t *testing.T) {
	c := newClk()
	b := New(Config{
		DecayWindow:       time.Minute,
		StrikeBudget:      2,
		SlotCapWeight:     2,
		BanBase:           time.Minute,
		MaxBan:            time.Hour,
		OffenseDecayAfter: 10 * time.Minute,
	}, c.now)
	b.RecordSlotCapTrip("P") // first ban (offense 1)
	c.advance(11 * time.Minute)
	b.RecordSlotCapTrip("P") // offense should have reset → base ban again
	_, ra := b.Banned("P")
	if ra > time.Minute {
		t.Fatalf("offense count should have decayed; ban should be base (1m), got %v", ra)
	}
}

// The eviction that bounds the map must never free an ACTIVE ban.
func TestPenaltyBox_EvictionNeverDropsActiveBan(t *testing.T) {
	c := newClk()
	b := New(Config{
		MaxKeys:           3,
		DecayWindow:       time.Hour,
		StrikeBudget:      2,
		SlotCapWeight:     2,
		BanBase:           time.Hour,
		MaxBan:            time.Hour,
		OffenseDecayAfter: 24 * time.Hour,
	}, c.now)

	b.RecordSlotCapTrip("BANNED") // active 1h ban
	// Churn unbanned payers to force evictions.
	for _, p := range []string{"u1", "u2", "u3", "u4", "u5"} {
		b.RecordOpen(p)
	}
	if banned, _ := b.Banned("BANNED"); !banned {
		t.Fatal("an active ban was evicted under memory pressure")
	}
	if n := b.Len(); n > 3 {
		t.Fatalf("map exceeded MaxKeys: %d", n)
	}
}

// Eviction honors the recency index: the least-recently-SEEN unbanned entry is
// evicted, and any access (even a Banned probe) refreshes recency so it
// survives. This guards the O(1) LRU eviction against picking the wrong victim.
func TestPenaltyBox_EvictionIsLRU(t *testing.T) {
	c := newClk()
	b := New(Config{
		MaxKeys:           2,
		DecayWindow:       time.Hour, // no decay across the test
		StrikeBudget:      2,
		SlotCapWeight:     1,
		BanBase:           time.Hour,
		MaxBan:            time.Hour,
		OffenseDecayAfter: 24 * time.Hour,
	}, c.now)

	b.RecordSlotCapTrip("KEEP")    // strikes=1; order LRU=KEEP
	b.RecordSlotCapTrip("EVICTME") // strikes=1; order LRU=KEEP, MRU=EVICTME
	// A Banned probe is an access — it refreshes KEEP, making EVICTME the LRU.
	if banned, _ := b.Banned("KEEP"); banned {
		t.Fatal("KEEP should not be banned yet")
	}
	b.RecordSlotCapTrip("NEW") // map full → evict the LRU (EVICTME), NOT KEEP

	// KEEP survived with strikes=1, so its 2nd strike trips the ban.
	b.RecordSlotCapTrip("KEEP")
	if banned, _ := b.Banned("KEEP"); !banned {
		t.Fatal("KEEP should have survived eviction and banned on its 2nd strike")
	}
	// EVICTME was evicted, so its strikes reset — one fresh trip can't ban it.
	b.RecordSlotCapTrip("EVICTME")
	if banned, _ := b.Banned("EVICTME"); banned {
		t.Fatal("EVICTME was evicted; its strikes should have reset, not banned on one trip")
	}
}

// The empty payer (non-escrow admission) is never tracked or banned.
func TestPenaltyBox_EmptyPayerInert(t *testing.T) {
	b := New(Config{}, nil)
	b.RecordAbandon("")
	b.RecordSlotCapTrip("")
	b.RecordNotOptedIn("")
	b.RecordOpen("")
	if banned, _ := b.Banned(""); banned {
		t.Fatal("empty payer must never be banned")
	}
	if n := b.Len(); n != 0 {
		t.Fatalf("empty payer must not create an entry: %d", n)
	}
}

// A never-seen payer is not banned and creates no entry (cheap check).
func TestPenaltyBox_UnknownPayerCheapAndUnbanned(t *testing.T) {
	b := New(Config{}, nil)
	if banned, _ := b.Banned("STRANGER"); banned {
		t.Fatal("an unknown payer must not be banned")
	}
	if n := b.Len(); n != 0 {
		t.Fatalf("Banned must not create an entry for an unknown payer: %d", n)
	}
}
