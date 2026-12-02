/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package eviction runs the node's self-eviction watchdog: a periodic check
// that this node's own operator record (the box, or on Solana the Operator
// account) still exists AND is ACTIVE on chain. Once
// the operator is confirmed gone (admin-evicted, admin-unregistered, or
// voluntarily unregistered) the node triggers a graceful, non-zero shutdown —
// an unregistered/evicted operator can no longer open or settle, so it should
// stop rather than serve requests it can never get paid for.
//
// (There is no longer a permissionless sweep that evicts OTHER operators:
// eviction is now an admin-only slashing action on the contract, not something
// nodes drive.)
package eviction

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
)

// DefaultSelfCheckInterval is how often the self-eviction watchdog reads its
// own operator box. Eviction is permanent and rare, so a few minutes is ample
// — fast enough to stop serving (and failing settlements) soon after removal,
// slow enough to be negligible chain load.
const DefaultSelfCheckInterval = 5 * time.Minute

// DefaultSelfCheckThreshold is the number of consecutive "box not found"
// reads required before the watchdog declares the operator evicted and exits.
// Requiring a few in a row rides out a chain reorg that rolls a deletion back
// and any one-off algod hiccup, at the cost of a few extra intervals' delay.
const DefaultSelfCheckThreshold = 3

// selfCheckTimeoutCap bounds a single box-existence read so a hung algod
// can't wedge the watchdog between ticks.
const selfCheckTimeoutCap = 30 * time.Second

// SelfChecker reports whether this operator is still registered AND ACTIVE on
// chain. ChainClient implements it, and SolanaChainClient on Solana. A record
// that's gone OR soft-tombstoned (status == EVICTED) returns (false, nil) —
// both mean the node can no longer open/settle. A transport/timeout failure
// returns (false, err) and must NOT be treated as eviction.
type SelfChecker interface {
	OperatorActive(ctx context.Context, operatorID uint64) (bool, error)
}

// SelfWatcherConfig tunes the self-eviction watchdog. Interval/Threshold fall
// back to the package defaults when non-positive.
type SelfWatcherConfig struct {
	OperatorID uint64
	Interval   time.Duration
	Threshold  int
}

// SelfWatcher periodically confirms this node's own operator box still exists
// on chain and invokes onEvicted once it's been confirmed gone (evicted by
// another node, admin-unregistered, or voluntarily unregistered). An operator
// that no longer exists can't settle, so the node should stop rather than keep
// serving requests it can never get paid for; onEvicted wires that to a
// graceful, non-zero process exit so a supervisor surfaces it.
//
// Lifecycle mirrors Evictor: Start launches the goroutine once; Stop cancels
// and waits. onEvicted is invoked at most once (the run loop returns right
// after firing it).
type SelfWatcher struct {
	checker    SelfChecker
	operatorID uint64
	interval   time.Duration
	threshold  int
	onEvicted  func()
	log        *slog.Logger

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// NewSelfWatcher builds a watchdog. onEvicted is the action taken once the
// operator is confirmed gone — typically "trigger graceful shutdown". Returns
// an error for a nil checker / onEvicted or a zero OperatorID (nothing to
// watch).
func NewSelfWatcher(checker SelfChecker, cfg SelfWatcherConfig, onEvicted func(), log *slog.Logger) (*SelfWatcher, error) {
	if checker == nil {
		return nil, fmt.Errorf("eviction: self-watch checker is nil")
	}
	if onEvicted == nil {
		return nil, fmt.Errorf("eviction: self-watch onEvicted is nil")
	}
	if cfg.OperatorID == 0 {
		return nil, fmt.Errorf("eviction: self-watch operator id is 0")
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultSelfCheckInterval
	}
	if cfg.Threshold < 1 {
		cfg.Threshold = DefaultSelfCheckThreshold
	}
	return &SelfWatcher{
		checker:    checker,
		operatorID: cfg.OperatorID,
		interval:   cfg.Interval,
		threshold:  cfg.Threshold,
		onEvicted:  onEvicted,
		log:        log,
	}, nil
}

// Start launches the watchdog goroutine. Idempotent while running.
func (w *SelfWatcher) Start(ctx context.Context) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.running {
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	w.cancel = cancel
	w.done = make(chan struct{})
	w.running = true
	go w.run(runCtx)
}

// Stop halts the watchdog and waits for it to finish. Idempotent; safe even
// if Start was never called.
func (w *SelfWatcher) Stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	cancel := w.cancel
	done := w.done
	w.running = false
	w.mu.Unlock()

	cancel()
	<-done
}

// run checks immediately at startup (to catch a node restarted after it was
// already evicted) then on each interval. A definitive "not found" increments
// a consecutive-miss counter; an inconclusive read (chain error) leaves it
// unchanged; a present box resets it. Firing onEvicted ends the loop.
func (w *SelfWatcher) run(ctx context.Context) {
	defer close(w.done)
	misses := 0
	if w.evaluate(ctx, &misses) {
		w.fire()
		return
	}
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if w.evaluate(ctx, &misses) {
				w.fire()
				return
			}
		}
	}
}

// evaluate runs one box-existence check and updates *misses. Returns true once
// the consecutive-miss count reaches the threshold (operator confirmed gone).
func (w *SelfWatcher) evaluate(ctx context.Context, misses *int) bool {
	checkCtx, cancel := context.WithTimeout(ctx, minDuration(w.interval, selfCheckTimeoutCap))
	active, err := w.checker.OperatorActive(checkCtx, w.operatorID)
	cancel()
	if err != nil {
		// Inconclusive: only a definitive not-active read counts toward
		// eviction. Leave the counter unchanged so a transient algod blip
		// doesn't reset progress made by genuine misses, nor advance toward a
		// false exit.
		w.log.Warn("self-eviction check inconclusive (chain read failed)",
			slog.Uint64("operator_id", w.operatorID), slog.Any("err", err))
		return false
	}
	if active {
		if *misses > 0 {
			w.log.Info("self-eviction check: operator active again, resetting",
				slog.Uint64("operator_id", w.operatorID), slog.Int("prior_misses", *misses))
		}
		*misses = 0
		return false
	}
	*misses++
	w.log.Warn("self-eviction check: operator not active on chain (gone or evicted)",
		slog.Uint64("operator_id", w.operatorID),
		slog.Int("consecutive_misses", *misses),
		slog.Int("threshold", w.threshold))
	return *misses >= w.threshold
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

func (w *SelfWatcher) fire() {
	w.log.Error("operator no longer registered on chain (evicted or unregistered) — shutting down node",
		slog.Uint64("operator_id", w.operatorID))
	w.onEvicted()
}

// ChainClient is the production SelfChecker backed by a deployed ZeroSignalEscrow
// contract. It only reads the operator box (no signing), so it carries just
// the escrow client.
type ChainClient struct {
	Escrow *escrow.Client
}

// OperatorActive reports whether this operator is still registered AND active.
// escrow.ReadOperatorBox returns (nil, nil) for a deleted/absent box → (false,
// nil); a present box that's soft-tombstoned (status == EVICTED) is also
// (false, nil) since the node can no longer open/settle under it. A transport
// error propagates so the watchdog can treat it as inconclusive.
func (c *ChainClient) OperatorActive(ctx context.Context, operatorID uint64) (bool, error) {
	rec, err := escrow.ReadOperatorBox(ctx, c.Escrow.AppID, operatorID, c.Escrow.Algod)
	if err != nil {
		return false, err
	}
	return rec != nil && rec.Status == escrow.OperatorStatusActive, nil
}
