/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// Static interface check: recorderStore must satisfy Store so future
// Store additions surface here at build time.
var _ Store = (*recorderStore)(nil)

// recorderStore is a Store stub that records PurgeBefore calls and
// returns canned results. Every other method panics — the janitor must
// only ever touch PurgeBefore.
type recorderStore struct {
	mu      sync.Mutex
	calls   []time.Time
	deleted int64
	err     error
	signal  chan struct{} // optional: closed on the first call when set
	once    sync.Once
}

func (s *recorderStore) PurgeBefore(_ context.Context, cutoff time.Time) (int64, error) {
	s.mu.Lock()
	s.calls = append(s.calls, cutoff)
	count := len(s.calls)
	deleted := s.deleted
	err := s.err
	s.mu.Unlock()
	if s.signal != nil && count == 1 {
		s.once.Do(func() { close(s.signal) })
	}
	return deleted, err
}

func (s *recorderStore) RecordPayerAck(context.Context, string, string) error {
	panic("recorderStore: RecordPayerAck not expected")
}

func (s *recorderStore) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.calls)
}

func (s *recorderStore) cutoffAt(i int) time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[i]
}

// Other Store methods — the janitor never calls these. Returning errors
// rather than panicking keeps a misuse from killing the test process if
// someone wires the recorder somewhere it shouldn't go.
func (s *recorderStore) MarkServed(context.Context, Entry) error { return errors.New("unused") }
func (s *recorderStore) ClaimNextDue(context.Context, time.Time) (Entry, error) {
	return Entry{}, errors.New("unused")
}
func (s *recorderStore) MarkSettling(context.Context, string, string, string, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkSettled(context.Context, string, uint64, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkFailed(context.Context, string, error, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkFailedRetry(context.Context, string, error, time.Time, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) Get(context.Context, string) (Entry, error) {
	return Entry{}, errors.New("unused")
}
func (s *recorderStore) ListByStatus(context.Context, Status) ([]Entry, error) {
	return nil, errors.New("unused")
}
func (s *recorderStore) Close() error { return nil }
func (s *recorderStore) MarkPendingLapse(context.Context, string, time.Time, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) ClaimNextLapseDue(context.Context, time.Time) (Entry, error) {
	return Entry{}, errors.New("unused")
}
func (s *recorderStore) MarkLapseSettling(context.Context, string, string, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkLapseSettled(context.Context, string, uint64, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkLapseFailedRetry(context.Context, string, error, time.Time, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkLapseTooEarlyRetry(context.Context, string, error, time.Time, time.Time, time.Time) error {
	return errors.New("unused")
}
func (s *recorderStore) MarkLapseUnconfirmedRetry(context.Context, string, error, time.Time, time.Time) error {
	return errors.New("unused")
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestJanitor_NewJanitorRejectsNonPositive(t *testing.T) {
	// Defense in depth: a zero retention would set cutoff = now and
	// purge every terminal row. main.go gates construction on positive
	// values but the constructor must refuse them too so a future
	// caller can't slip past.
	cases := []struct {
		name      string
		retention time.Duration
		interval  time.Duration
	}{
		{"zero retention", 0, time.Hour},
		{"negative retention", -time.Second, time.Hour},
		{"zero interval", time.Hour, 0},
		{"negative interval", time.Hour, -time.Second},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil {
					t.Errorf("NewJanitor(%v, %v) did not panic", tc.retention, tc.interval)
				}
			}()
			_ = NewJanitor(&recorderStore{}, tc.retention, tc.interval, testLogger())
		})
	}
}

func TestJanitor_RunOnceComputesCutoff(t *testing.T) {
	// The cutoff handed to the store is now - retention.
	store := &recorderStore{deleted: 3}
	fixedNow := time.Date(2026, 5, 13, 12, 0, 0, 0, time.UTC)
	retention := 30 * 24 * time.Hour

	j := NewJanitor(store, retention, time.Hour, testLogger())
	j.now = func() time.Time { return fixedNow }

	n, err := j.RunOnce(context.Background())
	if err != nil {
		t.Fatalf("RunOnce: %v", err)
	}
	if n != 3 {
		t.Errorf("returned count = %d, want 3", n)
	}
	if store.callCount() != 1 {
		t.Fatalf("PurgeBefore calls = %d, want 1", store.callCount())
	}
	want := fixedNow.Add(-retention)
	if !store.cutoffAt(0).Equal(want) {
		t.Errorf("cutoff = %v, want %v", store.cutoffAt(0), want)
	}
}

func TestJanitor_StartSweepsImmediately(t *testing.T) {
	// Start fires the first sweep before the first ticker tick — a
	// node booted after a long downtime shouldn't wait an interval to
	// catch up.
	store := &recorderStore{signal: make(chan struct{})}
	j := NewJanitor(store, time.Hour, time.Hour, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.Start(ctx)

	select {
	case <-store.signal:
	case <-time.After(2 * time.Second):
		t.Fatal("expected immediate purge call on Start; none observed")
	}

	cancel()
	j.Stop() // must return after ctx cancellation
}

func TestJanitor_TickerDrivesSubsequentSweeps(t *testing.T) {
	// A fast tick interval gives multiple sweeps within the test
	// timeout; we expect strictly more than the single startup sweep.
	store := &recorderStore{}
	j := NewJanitor(store, time.Hour, 20*time.Millisecond, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.Start(ctx)

	deadline := time.After(2 * time.Second)
	for {
		if store.callCount() >= 3 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("only saw %d purge calls in 2s, want >= 3", store.callCount())
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	j.Stop()
}

func TestJanitor_StopBlocksUntilGoroutineExits(t *testing.T) {
	// Stop must observe the done channel close — verifies the goroutine
	// reached the deferred close(j.done) on ctx cancel.
	store := &recorderStore{signal: make(chan struct{})}
	j := NewJanitor(store, time.Hour, 50*time.Millisecond, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	j.Start(ctx)

	// Wait for the first sweep so the loop is definitely running.
	<-store.signal

	cancel()
	stopped := make(chan struct{})
	go func() {
		j.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return within 2s of ctx cancellation")
	}
}

// TestJanitor_Start_Idempotent proves the CAS in Start doesn't spawn a
// second run goroutine. The assertion is the sweep count, not "Stop
// returned": each run goroutine performs exactly one immediate startup
// sweep, and the hour-long interval means the ticker never fires, so the
// PurgeBefore call count IS the number of live run loops.
func TestJanitor_Start_Idempotent(t *testing.T) {
	store := &recorderStore{}
	j := NewJanitor(store, time.Hour, time.Hour, testLogger())

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.Start(ctx)
	j.Start(ctx)

	// Both startup sweeps would land immediately; give them room to.
	time.Sleep(150 * time.Millisecond)
	if n := store.callCount(); n != 1 {
		t.Fatalf("%d startup sweeps ran, want 1 — the second Start spawned another run loop", n)
	}

	cancel()
	stopped := make(chan struct{})
	go func() {
		j.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("janitor.Stop did not return after a double Start")
	}
}

// TestJanitor_StopBeforeStart_ReturnsImmediately mirrors the Driver guard:
// Stop waits on a channel only run() closes, so on a never-Started janitor
// it would block forever and wedge main.go's deferred teardown.
func TestJanitor_StopBeforeStart_ReturnsImmediately(t *testing.T) {
	j := NewJanitor(&recorderStore{}, time.Hour, time.Hour, testLogger())

	stopped := make(chan struct{})
	go func() {
		j.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("janitor.Stop blocked on a never-Started janitor — main.go's deferred teardown would hang the process")
	}
}

func TestJanitor_PurgeErrorsDoNotKillLoop(t *testing.T) {
	// A failing PurgeBefore must surface as a WARN log, not a panic
	// or a goroutine death — the next tick still runs.
	var buf bytes.Buffer
	store := &recorderStore{err: errors.New("boom")}
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	j := NewJanitor(store, time.Hour, 10*time.Millisecond, log)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	j.Start(ctx)

	deadline := time.After(2 * time.Second)
	for {
		if store.callCount() >= 3 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("loop died after error: only %d calls observed", store.callCount())
		case <-time.After(10 * time.Millisecond):
		}
	}

	cancel()
	j.Stop()
}

func TestJanitor_ContextCancelledNotLogged(t *testing.T) {
	// A ctx.Canceled error returned by the store mid-sweep must not
	// produce a WARN — that's just shutdown propagating, not a failure.
	var buf bytes.Buffer
	store := &recorderStore{err: context.Canceled}
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	j := NewJanitor(store, time.Hour, 50*time.Millisecond, log)

	ctx, cancel := context.WithCancel(context.Background())
	j.Start(ctx)

	// Wait for the immediate sweep to land.
	deadline := time.Now().Add(2 * time.Second)
	for store.callCount() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("startup sweep never ran")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	j.Stop()

	if got := buf.String(); got != "" {
		t.Errorf("ctx.Canceled produced a log line: %q", got)
	}
}
