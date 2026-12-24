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
// The node box and the operator rollup each keep a ring of daily revenue. A
// settle that finds one last written on an earlier day has to advance it to
// today, zeroing one bucket per skipped day, and the contract's
// finalizeSettlement tops up its opcode budget for that. Each op-up is an
// inner-txn drawing from the group's pooled fee, so a node's first settle of a
// UTC day needs a larger fee than the rest of that day's, and a larger one
// still after idle days, or it reverts. Every settle bumps both boxes, so one
// settle by this node pins both at or after that day — a single tracked day
// bounds the work on both.
//
// Direction matters. The tracked day must never run AHEAD of the boxes: a day
// that is too new shrinks the computed gap, which shrinks the op-up count,
// which under-pools the fee and reverts the settle. Observe therefore takes the
// settling ticket's served-at time, not the wall clock at observation, less
// chainClockMargin: a ticket is served before it settles, so the day this gives
// can only trail the on-chain write. Trailing over-funds, by one min fee a
// settle until the tracker catches up.
//
// The zero value is usable and reports "unknown" until the first Seed/Observe.
// All methods are nil-safe so a relay-only node (no settlement at all) and the
// server tests can pass a nil tracker.
type SettleDayTracker struct {
	day atomic.Uint64 // day index (unix seconds / SecondsPerDay); 0 = unknown
}

// unknownGapOpUps is what GapOpUps reports before any settle has been observed.
// One op-up is what a day change costs, and what a box never written costs, so
// it funds the first settle of a new operator's node. A cold tracker still
// under-funds the first group when either box is many days old, the operator's
// included; that group fails admission unconfirmed (costing the operator
// nothing) and the settlement watchdog re-settles it via the single-app-call
// path, which reads the real box days.
const unknownGapOpUps = 1

// chainClockMargin covers how far the contract's day can differ from this
// node's around 00:00 UTC. The contract reads the previous block's timestamp, a
// few seconds behind real time, and this node's clock may be off by more.
// Without it a ticket served just after midnight can settle into yesterday's
// bucket and still advance the tracker to today, and every later group is then
// refused until something else finalizes.
const chainClockMargin = time.Minute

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
	sec := servedAt.Add(-chainClockMargin).Unix()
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
// group composed at now must fund, for escrow.SettleArgs.GapOpUps. Zero once
// the driver has observed a settle of a ticket served today, at least one
// before that. The payer submits the group after now, so within
// chainClockMargin of midnight it is sized for the next day.
//
// The opcodes are doubled because the contract moves the node box's ring and
// the operator box's on independently, and they come from
// escrow.BoundedRingOpcodes rather than the exact figure: the operator box can
// be FRESHER than this node's last settle (a sibling node of the same operator
// settled more recently), and can then cost more to catch up than a box stale
// enough for the contract to reset its ring in one step.
func (t *SettleDayTracker) GapOpUps(now time.Time) uint64 {
	if t == nil {
		return unknownGapOpUps
	}
	last := t.day.Load()
	if last == 0 {
		return unknownGapOpUps
	}
	sec := now.Add(chainClockMargin).Unix()
	if sec <= 0 {
		return unknownGapOpUps
	}
	today := uint64(sec) / escrow.SecondsPerDay
	return escrow.OpUpsForRingOpcodes(2 * escrow.BoundedRingOpcodes(last, today))
}
