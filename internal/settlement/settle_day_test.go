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

func TestSettleDayTracker_NilAndColdReportHeadroom(t *testing.T) {
	var nilTracker *SettleDayTracker
	if got := nilTracker.GapOpUps(dayStart(20_000)); got != unknownGapOpUps {
		t.Errorf("nil tracker GapOpUps = %d, want %d", got, unknownGapOpUps)
	}
	// Nil-safety of the writers matters too: a relay-only driver has no tracker.
	nilTracker.Observe(dayStart(20_000))
	nilTracker.Seed(20_000)

	cold := &SettleDayTracker{}
	if got := cold.GapOpUps(dayStart(20_000)); got != unknownGapOpUps {
		t.Errorf("cold tracker GapOpUps = %d, want %d", got, unknownGapOpUps)
	}
}

func TestSettleDayTracker_GapOpUps(t *testing.T) {
	const today = uint64(20_000)

	for _, tc := range []struct {
		name    string
		lastDay uint64
		want    uint64
	}{
		// ringGapIters is gap-1, so settling today or yesterday runs no
		// catch-up loop at all — the steady-state settle op-ups zero times.
		{"settled today", today, 0},
		{"settled yesterday", today - 1, 0},
		{"idle 2 days: 2 iters (one per box)", today - 2, 1},
		{"idle 10 days: 18 iters", today - 10, 2},
		{"idle past the ring: clamped, not reset to 0", today - 40, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := &SettleDayTracker{}
			tr.Seed(tc.lastDay)
			if got := tr.GapOpUps(dayStart(today)); got != tc.want {
				t.Fatalf("GapOpUps = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestSettleDayTracker_Monotone pins the direction that makes the tracker safe:
// it never moves backward, so the derived gap is never under-stated (which
// would under-fund the settle fee and revert the group).
func TestSettleDayTracker_Monotone(t *testing.T) {
	tr := &SettleDayTracker{}
	tr.Observe(dayStart(20_000))
	tr.Observe(dayStart(19_990)) // an older ticket settling late
	if got := tr.GapOpUps(dayStart(20_000)); got != 0 {
		t.Fatalf("stale Observe moved the tracker backward: GapOpUps = %d, want 0", got)
	}
	tr.Seed(19_000) // a stale seed must not regress it either
	if got := tr.GapOpUps(dayStart(20_000)); got != 0 {
		t.Fatalf("stale Seed moved the tracker backward: GapOpUps = %d, want 0", got)
	}
}

// TestSettleDayTracker_ObserveUsesServedAtNotNow is the midnight-straddle guard.
// A settle that lands at 23:59 on day D and is observed at 00:01 on day D+1
// writes day D to the boxes. Advancing to D+1 would under-state a later gap by
// one day, so Observe must key off the ticket's served-at time.
func TestSettleDayTracker_ObserveUsesServedAtNotNow(t *testing.T) {
	const settleDay = uint64(20_000)
	servedAt := dayStart(settleDay).Add(23*time.Hour + 59*time.Minute)

	tr := &SettleDayTracker{}
	tr.Observe(servedAt)

	// Two days later the boxes carry settleDay, so one catch-up iteration runs
	// per box. Had Observe stamped the observation day (settleDay+1), the gap
	// would compute as 1 and fund zero op-ups.
	if got := tr.GapOpUps(dayStart(settleDay + 2)); got != 1 {
		t.Fatalf("GapOpUps = %d, want 1 (tracker advanced past the on-chain write)", got)
	}
}

func TestSettleDayTracker_ObserveIgnoresZeroTime(t *testing.T) {
	tr := &SettleDayTracker{}
	tr.Observe(time.Time{})
	if got := tr.GapOpUps(dayStart(20_000)); got != unknownGapOpUps {
		t.Fatalf("zero ServedAt advanced the tracker: GapOpUps = %d, want %d", got, unknownGapOpUps)
	}
}
