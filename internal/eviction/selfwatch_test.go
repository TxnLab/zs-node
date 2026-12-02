/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package eviction

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// discardLogger is a slog.Logger that drops everything — keeps test output
// clean while the watchdog logs its checks.
func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeChecker is a scripted SelfChecker. Each call pops the next (exists, err)
// pair from results; once exhausted it keeps returning the last entry. It also
// records the call count and can signal each call via onCheck.
type fakeChecker struct {
	mu      sync.Mutex
	results []checkResult
	idx     int
	calls   int
	onCheck func()
}

type checkResult struct {
	exists bool
	err    error
}

func (f *fakeChecker) OperatorActive(ctx context.Context, operatorID uint64) (bool, error) {
	f.mu.Lock()
	f.calls++
	var r checkResult
	if f.idx < len(f.results) {
		r = f.results[f.idx]
		f.idx++
	} else if len(f.results) > 0 {
		r = f.results[len(f.results)-1]
	} else {
		r = checkResult{exists: true}
	}
	hook := f.onCheck
	f.mu.Unlock()
	if hook != nil {
		hook()
	}
	return r.exists, r.err
}

func (f *fakeChecker) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newWatcher(t *testing.T, checker SelfChecker, cfg SelfWatcherConfig, onEvicted func()) *SelfWatcher {
	t.Helper()
	if cfg.OperatorID == 0 {
		cfg.OperatorID = 7
	}
	w, err := NewSelfWatcher(checker, cfg, onEvicted, discardLogger())
	if err != nil {
		t.Fatalf("NewSelfWatcher: %v", err)
	}
	return w
}

func TestSelfWatcher_FiresAfterThresholdConsecutiveMisses(t *testing.T) {
	fired := make(chan struct{}, 1)
	checker := &fakeChecker{results: []checkResult{{exists: false}}} // always gone
	w := newWatcher(t, checker, SelfWatcherConfig{Interval: time.Millisecond, Threshold: 3}, func() {
		fired <- struct{}{}
	})
	w.Start(context.Background())
	defer w.Stop()
	select {
	case <-fired:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not fire within 2s")
	}
	// Must have taken at least `threshold` checks to fire.
	if c := checker.callCount(); c < 3 {
		t.Fatalf("fired after %d checks, want >= 3 (threshold)", c)
	}
}

func TestSelfWatcher_DoesNotFireWhenPresent(t *testing.T) {
	fired := make(chan struct{}, 1)
	checker := &fakeChecker{results: []checkResult{{exists: true}}} // always present
	w := newWatcher(t, checker, SelfWatcherConfig{Interval: time.Millisecond, Threshold: 3}, func() {
		fired <- struct{}{}
	})
	w.Start(context.Background())
	defer w.Stop()
	select {
	case <-fired:
		t.Fatal("watchdog fired while operator box present")
	case <-time.After(150 * time.Millisecond):
		// expected: no fire
	}
}

func TestSelfWatcher_MissesResetOnPresent(t *testing.T) {
	fired := make(chan struct{}, 1)
	// miss, miss, present (reset), then present forever — never reaches 3 in a row.
	checker := &fakeChecker{results: []checkResult{
		{exists: false}, {exists: false}, {exists: true}, {exists: true},
	}}
	w := newWatcher(t, checker, SelfWatcherConfig{Interval: time.Millisecond, Threshold: 3}, func() {
		fired <- struct{}{}
	})
	w.Start(context.Background())
	defer w.Stop()
	select {
	case <-fired:
		t.Fatal("watchdog fired despite a reset before reaching threshold")
	case <-time.After(150 * time.Millisecond):
		// expected
	}
}

func TestSelfWatcher_InconclusiveErrorsDoNotCount(t *testing.T) {
	fired := make(chan struct{}, 1)
	boom := errors.New("algod down")
	// A long run of transport errors must never trip the threshold.
	checker := &fakeChecker{results: []checkResult{{exists: false, err: boom}}}
	w := newWatcher(t, checker, SelfWatcherConfig{Interval: time.Millisecond, Threshold: 3}, func() {
		fired <- struct{}{}
	})
	w.Start(context.Background())
	defer w.Stop()
	select {
	case <-fired:
		t.Fatal("watchdog fired on inconclusive (error) reads")
	case <-time.After(150 * time.Millisecond):
		// expected: errors are inconclusive, never counted
	}
}

func TestSelfWatcher_FiresOnlyOnce(t *testing.T) {
	var count int
	var mu sync.Mutex
	done := make(chan struct{}, 1)
	checker := &fakeChecker{results: []checkResult{{exists: false}}}
	w := newWatcher(t, checker, SelfWatcherConfig{Interval: time.Millisecond, Threshold: 1}, func() {
		mu.Lock()
		count++
		mu.Unlock()
		select {
		case done <- struct{}{}:
		default:
		}
	})
	w.Start(context.Background())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		w.Stop()
		t.Fatal("watchdog did not fire")
	}
	// Give the loop time to (incorrectly) fire again if it were going to.
	time.Sleep(30 * time.Millisecond)
	w.Stop()
	mu.Lock()
	defer mu.Unlock()
	if count != 1 {
		t.Fatalf("onEvicted called %d times, want exactly 1", count)
	}
}

func TestSelfWatcher_ConstructorValidation(t *testing.T) {
	noop := func() {}
	if _, err := NewSelfWatcher(nil, SelfWatcherConfig{OperatorID: 1}, noop, discardLogger()); err == nil {
		t.Error("nil checker = nil err, want error")
	}
	if _, err := NewSelfWatcher(&fakeChecker{}, SelfWatcherConfig{OperatorID: 1}, nil, discardLogger()); err == nil {
		t.Error("nil onEvicted = nil err, want error")
	}
	if _, err := NewSelfWatcher(&fakeChecker{}, SelfWatcherConfig{OperatorID: 0}, noop, discardLogger()); err == nil {
		t.Error("zero operator id = nil err, want error")
	}
	// Defaults applied for non-positive interval/threshold.
	w, err := NewSelfWatcher(&fakeChecker{}, SelfWatcherConfig{OperatorID: 1, Interval: 0, Threshold: 0}, noop, discardLogger())
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if w.interval != DefaultSelfCheckInterval || w.threshold != DefaultSelfCheckThreshold {
		t.Fatalf("defaults not applied: interval=%s threshold=%d", w.interval, w.threshold)
	}
}

func TestSelfWatcher_StopIdempotentAndSafeWithoutStart(t *testing.T) {
	w := newWatcher(t, &fakeChecker{results: []checkResult{{exists: true}}}, SelfWatcherConfig{Interval: time.Hour}, func() {})
	w.Stop() // never started
	w.Stop() // idempotent
	w.Start(context.Background())
	w.Start(context.Background()) // idempotent
	w.Stop()
}
