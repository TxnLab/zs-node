/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sdkalgod "github.com/algorand/go-algorand-sdk/v2/client/v2/algod"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// watchdogAlgod is a minimal proto/algod.Client fake whose pending
// info responses can be configured as a sequence of fixed answers
// (with the last entry repeated indefinitely once the slice is
// exhausted). The watchdog only calls PendingTransactionInformation,
// so the other methods are unimplemented.
type watchdogAlgod struct {
	mu                sync.Mutex
	pending           []watchdogPendingResp
	pendingIdx        int
	pendingCalls      atomic.Int32
	stayPendingForall bool // when true, ignore pending slice and always return ConfirmedRound==0
}

type watchdogPendingResp struct {
	resp models.PendingTransactionInfoResponse
	err  error
}

func (w *watchdogAlgod) PendingTransactionInformation(_ context.Context, _ string) (models.PendingTransactionInfoResponse, error) {
	w.pendingCalls.Add(1)
	if w.stayPendingForall {
		return models.PendingTransactionInfoResponse{ConfirmedRound: 0}, nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return models.PendingTransactionInfoResponse{}, errors.New("not configured")
	}
	idx := w.pendingIdx
	if idx >= len(w.pending) {
		idx = len(w.pending) - 1
	} else {
		w.pendingIdx++
	}
	r := w.pending[idx]
	return r.resp, r.err
}

func (w *watchdogAlgod) SuggestedParams(_ context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{}, nil
}
func (w *watchdogAlgod) SendRawTransactionGroup(_ context.Context, _ []byte) (string, error) {
	return "", nil
}
func (w *watchdogAlgod) PendingTransactions(_ context.Context, _ uint64) (uint64, []types.SignedTxn, error) {
	return 0, nil, nil
}
func (w *watchdogAlgod) SDKClient() *sdkalgod.Client { return &sdkalgod.Client{} }

func newWatchdogLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestOpenWatchdog_ConfirmedExitsCleanly: the very first poll reports
// ConfirmedRound > 0; the watchdog returns without cancelling.
func TestOpenWatchdog_ConfirmedExitsCleanly(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{resp: models.PendingTransactionInfoResponse{ConfirmedRound: 100}},
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit on confirmed reading")
	}
	if context.Cause(ctx) != nil && !errors.Is(context.Cause(ctx), context.Canceled) {
		t.Errorf("ctx unexpectedly cancelled: cause=%v", context.Cause(ctx))
	}
}

// TestOpenWatchdog_NotFoundCancels: a single algod 404 ("transaction
// not found") triggers immediate cancellation. Admission already
// proved this same algod node observed the txn, so a not-found
// reading here unambiguously means the txn dropped from the pool
// without confirming.
func TestOpenWatchdog_NotFoundCancels(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{err: errors.New("HTTP 404 Not Found: transaction not found")},
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit on not-found reading")
	}
	if !errors.Is(context.Cause(ctx), errOpenUnconfirmed) {
		t.Errorf("cause = %v, want errOpenUnconfirmed", context.Cause(ctx))
	}
	if a.pendingCalls.Load() != 1 {
		t.Errorf("pending lookups = %d, want 1 (cancel must fire on the very first 404)", a.pendingCalls.Load())
	}
}

// A pool that drops the group answers 200 with pool-error set, long before
// any 404; the watchdog must cancel on that, not keep reading it as pending.
func TestOpenWatchdog_PoolErrorCancels(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{resp: models.PendingTransactionInfoResponse{}},
			{resp: models.PendingTransactionInfoResponse{PoolError: "overspend"}},
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit on a pool-error reading")
	}
	if !errors.Is(context.Cause(ctx), errOpenUnconfirmed) {
		t.Errorf("cause = %v, want errOpenUnconfirmed", context.Cause(ctx))
	}
	if n := a.pendingCalls.Load(); n != 2 {
		t.Errorf("pending lookups = %d, want 2 (cancel on the first pool-error)", n)
	}
}

// A confirmed round settles it whatever pool-error says: the open is on chain.
func TestOpenWatchdog_ConfirmedWinsOverPoolError(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{resp: models.PendingTransactionInfoResponse{ConfirmedRound: 100, PoolError: "stale"}},
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit on a confirmed reading")
	}
	if context.Cause(ctx) != nil {
		t.Errorf("ctx cancelled: cause=%v", context.Cause(ctx))
	}
}

// TestOpenWatchdog_TransientErrorKeepsPolling: a non-404 algod error
// (network blip, 5xx, timeout) is treated as transient — the
// watchdog must NOT cancel on it. Verified by feeding a non-404
// error indefinitely, sleeping briefly, then forcibly cancelling
// the parent and checking that the cause was never flipped to
// errOpenUnconfirmed.
func TestOpenWatchdog_TransientErrorKeepsPolling(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{err: errors.New("read tcp 1.2.3.4:80: connection reset by peer")},
		},
	}
	parent, parentCancel := context.WithCancel(context.Background())
	ctx, cancel := context.WithCancelCause(parent)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	time.Sleep(20 * time.Millisecond)

	if c := context.Cause(ctx); errors.Is(c, errOpenUnconfirmed) {
		t.Errorf("transient error triggered cancel; cause=%v", c)
	}

	parentCancel()
	cancel(nil)

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit after parent cancel")
	}
	if a.pendingCalls.Load() < 2 {
		t.Errorf("watchdog only polled %d times; expected multiple polls on transient error", a.pendingCalls.Load())
	}
}

// TestOpenWatchdog_ParentCancelExits: when the parent context is
// cancelled (e.g. client disconnect), the watchdog wakes and exits
// without taking any action. Verified by holding the watchdog in
// the "still pending" state, then cancelling the parent.
func TestOpenWatchdog_ParentCancelExits(t *testing.T) {
	a := &watchdogAlgod{stayPendingForall: true}
	parent, parentCancel := context.WithCancel(context.Background())
	ctx, cancel := context.WithCancelCause(parent)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 5*time.Millisecond, "TICKET-1")
		close(done)
	}()

	time.Sleep(15 * time.Millisecond)
	parentCancel()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit on parent cancel")
	}
	if errors.Is(context.Cause(ctx), errOpenUnconfirmed) {
		t.Error("watchdog incorrectly cancelled with errOpenUnconfirmed on parent cancel")
	}
}

// TestOpenWatchdog_NoopOnEmptyTxID: if the caller didn't pass a
// txid (admission ran in a configuration without on-chain
// verification), the watchdog must be a no-op.
func TestOpenWatchdog_NoopOnEmptyTxID(t *testing.T) {
	a := &watchdogAlgod{}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("watchdog should be no-op when openTxID is empty")
	}
	if a.pendingCalls.Load() != 0 {
		t.Errorf("watchdog made %d algod calls; want 0 on empty-txid no-op", a.pendingCalls.Load())
	}
}

// TestOpenWatchdog_PendingThenConfirmed: the watchdog tolerates a
// run of "still pending" responses and exits cleanly once
// confirmation arrives.
func TestOpenWatchdog_PendingThenConfirmed(t *testing.T) {
	a := &watchdogAlgod{
		pending: []watchdogPendingResp{
			{resp: models.PendingTransactionInfoResponse{ConfirmedRound: 0}},
			{resp: models.PendingTransactionInfoResponse{ConfirmedRound: 0}},
			{resp: models.PendingTransactionInfoResponse{ConfirmedRound: 42}},
		},
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)

	done := make(chan struct{})
	go func() {
		runOpenWatchdog(ctx, cancel, a, newWatchdogLogger(),
			"OPEN-TX", 1*time.Millisecond, "TICKET-1")
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not exit after confirmation")
	}
	if errors.Is(context.Cause(ctx), errOpenUnconfirmed) {
		t.Error("watchdog cancelled despite eventual confirmation")
	}
	if a.pendingCalls.Load() != 3 {
		t.Errorf("pending lookups = %d, want 3 (two pending + one confirmed)", a.pendingCalls.Load())
	}
}
