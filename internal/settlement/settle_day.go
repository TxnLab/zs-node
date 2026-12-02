/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package settlement

import (
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
)

// SettleDayTracker carries a LOWER bound on the day index of the most recent
// settle that wrote this node's on-chain boxes, so the atomic settle group can
// size its op-up fee without a box read on the response hot path.
//
// The contract's finalizeSettlement tops up its opcode budget for the
// daily-revenue ring's catch-up loop, which zeroes one bucket per skipped day
// on BOTH the node box and the operator rollup. Each op-up is an inner-txn
// drawing from the group's pooled fee, so a long-idle node's first settle needs
// a larger fee or it reverts. Every settle bumps both boxes, so one settle by
// this node pins both boxes at or after that day — a single tracked day bounds
// the catch-up work on both.
//
// Direction matters. The tracked day must never run AHEAD of the boxes: a day
// that is too new shrinks the computed gap, which shrinks the op-up count,
// which under-pools the fee and reverts the settle. Observe therefore takes the
// settling ticket's served-at time, not the wall clock at observation — a
// ticket is always served before it settles, so day(ServedAt) can only trail
// the on-chain write. Trailing is free: it merely over-funds.
//
// The zero value is usable and reports "unknown" until the first Seed/Observe.
// All methods are nil-safe so a relay-only node (no settlement at all) and the
// server tests can pass a nil tracker.
type SettleDayTracker struct {
	day atomic.Uint64 // day index (unix seconds / SecondsPerDay); 0 = unknown
}

// unknownGapOpUps is what GapOpUps reports before any settle has been observed.
// One op-up of headroom — the fee this path carried unconditionally before it
// learned to size itself, so a cold tracker is never worse than the old
// behavior. A cold node that has also been idle for many days may still
// under-fund its first group; that group fails admission unconfirmed (costing
// the operator nothing) and the settlement watchdog re-settles it via the
// single-app-call path, which reads the real box days.
const unknownGapOpUps = 1

// Seed sets the initial lower bound from a box's bucketsLastDay, read once at
// startup. A zero day (never settled, or the read failed) leaves the tracker
// unknown.
func (t *SettleDayTracker) Seed(day uint64) {
	if t == nil || day == 0 {
		return
	}
	t.advance(day)
}

// Observe records that a settle finalized for a ticket served at servedAt.
// Monotone: the tracker only ever moves forward.
func (t *SettleDayTracker) Observe(servedAt time.Time) {
	if t == nil || servedAt.IsZero() {
		return
	}
	sec := servedAt.Unix()
	if sec <= 0 {
		return
	}
	t.advance(uint64(sec) / escrow.SecondsPerDay)
}

func (t *SettleDayTracker) advance(day uint64) {
	for {
		cur := t.day.Load()
		if day <= cur {
			return
		}
		if t.day.CompareAndSwap(cur, day) {
			return
		}
	}
}

// GapOpUps returns the number of ensureBudget op-up inner-txns an atomic settle
// group composed at now must fund, for escrow.SettleArgs.GapOpUps. Zero at
// steady state (a node that settled today or yesterday runs no catch-up loop).
//
// The iteration count is doubled because the contract runs the catch-up loop on
// the node box and the operator box independently, and it is derived through
// escrow.BoundedRingGapIters rather than the exact mirror: the operator box can
// be FRESHER than this node's last settle (a sibling node of the same operator
// settled more recently), and the exact function's full-wrap reset branch would
// then under-state that fresher box's iterations.
func (t *SettleDayTracker) GapOpUps(now time.Time) uint64 {
	if t == nil {
		return unknownGapOpUps
	}
	last := t.day.Load()
	if last == 0 {
		return unknownGapOpUps
	}
	sec := now.Unix()
	if sec <= 0 {
		return unknownGapOpUps
	}
	today := uint64(sec) / escrow.SecondsPerDay
	return escrow.GapOpUpsForIters(2 * escrow.BoundedRingGapIters(last, today))
}
