/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package settlement

import (
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
)

func dayStart(day uint64) time.Time {
	return time.Unix(int64(day*escrow.SecondsPerDay), 0).UTC()
}

// midday is a time on day that chainClockMargin can't move to another.
func midday(day uint64) time.Time {
	return dayStart(day).Add(12 * time.Hour)
}

// The literal 1 is what a new node's first settle needs: the contract refuses
// it with no op-up funded.
func TestSettleDayTracker_NilAndColdFundOneOpUp(t *testing.T) {
	var nilTracker *SettleDayTracker
	if got := nilTracker.GapOpUps(midday(20_000)); got != 1 {
		t.Errorf("nil tracker GapOpUps = %d, want 1", got)
	}
	// Nil-safety of the writers matters too: a relay-only driver has no tracker.
	nilTracker.Observe(midday(20_000))
	nilTracker.Seed(20_000)

	cold := &SettleDayTracker{}
	if got := cold.GapOpUps(midday(20_000)); got != 1 {
		t.Errorf("cold tracker GapOpUps = %d, want 1", got)
	}
}

func TestSettleDayTracker_GapOpUps(t *testing.T) {
	const today = uint64(20_000)

	for _, tc := range []struct {
		name    string
		lastDay uint64
		want    uint64
	}{
		{"settled today", today, 0},
		// The first settle of a day has to buy an op-up: without one a
		// co-signed settle runs out of opcodes advancing the two rings.
		{"settled yesterday", today - 1, 1},
		{"idle 9 days: 2 × 320 opcodes", today - 9, 1},
		{"idle 10 days: 2 × 360 opcodes", today - 10, 2},
		// An op-up nets less than the 700 opcodes it adds, so these need one
		// more than 1360 / 700 and 2080 / 700 give.
		{"idle 18 days: 2 × 680 opcodes", today - 18, 3},
		{"idle 27 days: 2 × 1040 opcodes", today - 27, 4},
		{"idle past the ring: the longest catch-up, not the reset", today - 40, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &SettleDayTracker{}
			tr.Seed(tc.lastDay)
			if got := tr.GapOpUps(midday(today)); got != tc.want {
				t.Fatalf("GapOpUps = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestSettleDayTracker_Monotone: an older ticket settling late, or a stale
// seed, must not move the tracker back, which would over-fund every settle
// until the next one is observed.
func TestSettleDayTracker_Monotone(t *testing.T) {
	tr := &SettleDayTracker{}
	tr.Observe(midday(20_000))
	tr.Observe(midday(19_990))
	if got := tr.GapOpUps(midday(20_000)); got != 0 {
		t.Fatalf("stale Observe moved the tracker backward: GapOpUps = %d, want 0", got)
	}
	tr.Seed(19_000)
	if got := tr.GapOpUps(midday(20_000)); got != 0 {
		t.Fatalf("stale Seed moved the tracker backward: GapOpUps = %d, want 0", got)
	}
}

// Around 00:00 UTC the contract's day and this node's can differ, and a group
// funded for the wrong one is refused. Each case funds the day change.
func TestSettleDayTracker_AroundMidnight(t *testing.T) {
	const day = uint64(20_000)
	midnight := dayStart(day)

	for _, tc := range []struct {
		name       string
		servedAt   time.Time
		composedAt time.Time
		want       uint64
	}{
		// The settle may be observed after midnight, but its boxes say day-1.
		{"served before midnight", midnight.Add(-time.Second), midday(day), 1},
		// The contract reads the previous block's timestamp, so this settle
		// can still have written day-1.
		{"served just after midnight", midnight.Add(5 * time.Second), midday(day), 1},
		{"served well after midnight", midnight.Add(2 * time.Minute), midday(day), 0},
		// The payer submits this group after midnight.
		{"composed just before midnight", midday(day - 1), midnight.Add(-5 * time.Second), 1},
		{"composed well before midnight", midday(day - 1), midnight.Add(-2 * time.Minute), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &SettleDayTracker{}
			tr.Observe(tc.servedAt)
			if got := tr.GapOpUps(tc.composedAt); got != tc.want {
				t.Fatalf("GapOpUps = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestSettleDayTracker_ObserveIgnoresZeroTime(t *testing.T) {
	tr := &SettleDayTracker{}
	tr.Seed(20_000)
	tr.Observe(time.Time{})
	if got := tr.GapOpUps(midday(20_000)); got != 0 {
		t.Fatalf("zero ServedAt moved the tracker: GapOpUps = %d, want 0", got)
	}
	cold := &SettleDayTracker{}
	cold.Observe(time.Time{})
	if got := cold.day.Load(); got != 0 {
		t.Fatalf("zero ServedAt set the tracker to day %d, want unknown", got)
	}
}
