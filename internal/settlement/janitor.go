/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// Janitor periodically purges terminal-state settlement_entries rows
// older than a configured retention age. It runs as an independent
// background goroutine parented on the caller's context — the driver
// still owns the in-flight rows, so the janitor only ever deletes
// settled / failed entries.
//
// The implementation mirrors the shape of oracle.Refresher /
// tee.Refresher (Start/Stop with a done channel) so main.go can wire
// it into the same shutdown chain as the settlement driver.
type Janitor struct {
	store     Store
	log       *slog.Logger
	interval  time.Duration
	retention time.Duration
	// now is the clock the janitor reads to compute cutoffs. Only safe
	// to mutate before Start — there's no synchronization on this field,
	// so a write concurrent with the run goroutine is a data race. Tests
	// inject a fixed clock by assigning before calling Start or before
	// the first RunOnce.
	now  func() time.Time
	done chan struct{}

	// started flips on the first Start and gates Stop — same rationale
	// as Driver.started: Stop on a never-Started janitor would block
	// forever on <-done, wedging main.go's deferred teardown on any
	// exit path between NewJanitor and Start.
	started atomic.Bool
}

// NewJanitor builds a Janitor. Both retention and interval must be
// strictly positive: a zero retention would set the cutoff to "now",
// which matches every terminal row and silently purges the entire
// settled-history table on the next sweep. main.go gates construction
// on the same condition, but a future caller (CLI tool, integration
// harness) that bypasses that gate must not get a wildcard-delete
// janitor — so we enforce it here too.
func NewJanitor(store Store, retention, interval time.Duration, log *slog.Logger) *Janitor {
	if retention <= 0 {
		panic(fmt.Sprintf("settlement: NewJanitor retention must be > 0, got %v", retention))
	}
	if interval <= 0 {
		panic(fmt.Sprintf("settlement: NewJanitor interval must be > 0, got %v", interval))
	}
	return &Janitor{
		store:     store,
		log:       log,
		interval:  interval,
		retention: retention,
		now:       time.Now,
		done:      make(chan struct{}),
	}
}

// Start launches the janitor goroutine. The first sweep runs
// immediately so a fresh boot after long downtime catches up rather
// than waiting an interval. Subsequent sweeps fire on the ticker.
// Stop (or cancelling ctx) tears down — the goroutine finishes its
// current sweep, closes done, and Stop returns. A second Start is a
// no-op.
func (j *Janitor) Start(ctx context.Context) {
	// CAS before the spawn — see Driver.Start for the ordering argument.
	if !j.started.CompareAndSwap(false, true) {
		return
	}
	go j.run(ctx)
}

// Stop blocks until the janitor goroutine exits. Use with a context
// that's already being cancelled so Stop returns bounded.
//
// Safe to call without a prior Start — returns immediately, so main.go's
// deferred teardown can't wedge on a janitor that was constructed but
// never started.
func (j *Janitor) Stop() {
	if !j.started.Load() {
		return
	}
	<-j.done
}

// RunOnce performs a single purge pass against the store. Exposed
// for tests and for callers that want a synchronous one-shot sweep
// without spawning the background goroutine.
func (j *Janitor) RunOnce(ctx context.Context) (int64, error) {
	cutoff := j.now().Add(-j.retention)
	return j.store.PurgeBefore(ctx, cutoff)
}

func (j *Janitor) run(ctx context.Context) {
	defer close(j.done)

	// Immediate sweep at startup. A node that booted after a long
	// downtime shouldn't wait an hour to start reclaiming space.
	j.tick(ctx)

	ticker := time.NewTicker(j.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			j.tick(ctx)
		}
	}
}

func (j *Janitor) tick(ctx context.Context) {
	if err := ctx.Err(); err != nil {
		return
	}
	n, err := j.RunOnce(ctx)
	if err != nil {
		// Context cancellation lands here too; treat it as a quiet
		// shutdown signal so we don't log it as an error.
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return
		}
		j.log.Warn("settlement janitor: purge failed", slog.Any("err", err))
		return
	}
	if n > 0 {
		j.log.Info("settlement janitor: purged",
			slog.Int64("rows", n),
			slog.Duration("retention", j.retention))
	}
}
