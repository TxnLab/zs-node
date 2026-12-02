/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// contractFactory produces a fresh Store for one subtest. SQLite
// implementations use t.TempDir / t.Cleanup; the in-memory
// implementation just returns a new struct. Every subtest gets its
// own isolated instance.
type contractFactory func(t *testing.T) Store

// runStoreContract runs the full Store-interface contract as a tree
// of subtests. Every new Store implementation (MemoryStore, SQLiteStore,
// future Postgres/etc.) exercises the same behavior via this harness.
func runStoreContract(t *testing.T, f contractFactory) {
	t.Helper()
	t.Run("MarkServed_ThenClaim", func(t *testing.T) { testMarkServedThenClaim(t, f) })
	t.Run("MarkServed_DuplicateRejected", func(t *testing.T) { testMarkServedDuplicate(t, f) })
	t.Run("SettlingFlow", func(t *testing.T) { testSettlingFlow(t, f) })
	t.Run("MarkFailedRetry_FlipsBackToServed", func(t *testing.T) { testMarkFailedRetryFlipsBack(t, f) })
	t.Run("MarkFailedRetry_NotBeforeGates", func(t *testing.T) { testMarkFailedRetryGates(t, f) })
	t.Run("ClaimNextDue_SkipsGated", func(t *testing.T) { testClaimSkipsGated(t, f) })
	t.Run("MarkFailed_Terminal", func(t *testing.T) { testMarkFailedTerminal(t, f) })
	t.Run("ListByStatus", func(t *testing.T) { testListByStatus(t, f) })
	t.Run("Get_NotFound", func(t *testing.T) { testGetNotFound(t, f) })
	t.Run("LapseFlow_HappyPath", func(t *testing.T) { testLapseFlowHappyPath(t, f) })
	t.Run("LapseClaim_GatedByDeadline", func(t *testing.T) { testLapseClaimGatedByDeadline(t, f) })
	t.Run("LapseClaim_GatedByNotBefore", func(t *testing.T) { testLapseClaimGatedByNotBefore(t, f) })
	t.Run("LapseFailedRetry_FlipsToPendingLapse", func(t *testing.T) { testLapseFailedRetryFlipsBack(t, f) })
	t.Run("LapseTooEarlyRetry_DoesNotConsumeAttempt", func(t *testing.T) { testLapseTooEarlyRetryDoesNotConsumeAttempt(t, f) })
	t.Run("LapseUnconfirmedRetry_DoesNotConsumeAttempt", func(t *testing.T) { testLapseUnconfirmedRetryDoesNotConsumeAttempt(t, f) })
	t.Run("PurgeBefore_DeletesTerminalRowsByAge", func(t *testing.T) { testPurgeDeletesTerminal(t, f) })
	t.Run("PurgeBefore_SkipsInFlight", func(t *testing.T) { testPurgeSkipsInFlight(t, f) })
	t.Run("PurgeBefore_EmptyTable", func(t *testing.T) { testPurgeEmpty(t, f) })
	t.Run("PurgeBefore_ZeroCutoff", func(t *testing.T) { testPurgeZeroCutoff(t, f) })
	t.Run("RecordPayerAck", func(t *testing.T) { testRecordPayerAck(t, f) })
}

func freshReceipt() *ticket.UsageReceipt {
	r := &ticket.UsageReceipt{
		TicketID:          "dGlja2V0LXhvcnZvenowMA==",
		ActualInputCount:  10,
		ActualOutputCount: 3,
		AmountCharged:     41,
	}
	r.SetBodyHashBytes(wire.BodyHashOfBody([]byte("hi")))
	return r
}

func testMarkServedThenClaim(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()

	if err := s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt(), MaxPrice: 100}); err != nil {
		t.Fatalf("MarkServed: %v", err)
	}

	entry, err := s.ClaimNextDue(ctx, time.Now())
	if err != nil {
		t.Fatalf("ClaimNextDue: %v", err)
	}
	if entry.TicketID != "t1" {
		t.Errorf("got ticket id %q, want t1", entry.TicketID)
	}
	if entry.Status != StatusSettling {
		t.Errorf("status = %q, want settling", entry.Status)
	}
	if entry.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", entry.Attempts)
	}
	if entry.Receipt == nil {
		t.Fatal("receipt round-tripped as nil")
	}
	if entry.Receipt.AmountCharged != 41 {
		t.Errorf("receipt amount_charged = %d, want 41 (round-trip broke)", entry.Receipt.AmountCharged)
	}

	if _, err := s.ClaimNextDue(ctx, time.Now()); !errors.Is(err, ErrNoneDue) {
		t.Errorf("expected ErrNoneDue on empty queue, got %v", err)
	}
}

func testMarkServedDuplicate(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()

	if err := s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()}); err != nil {
		t.Fatal(err)
	}
	err := s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	if !errors.Is(err, ErrAlreadyServed) {
		t.Fatalf("expected ErrAlreadyServed, got %v", err)
	}
}

func testSettlingFlow(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	e, _ := s.ClaimNextDue(ctx, time.Now())

	if err := s.MarkSettling(ctx, e.TicketID, "SETTLETX", "OPADDR", time.Now()); err != nil {
		t.Fatalf("MarkSettling: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.SettleTxID != "SETTLETX" {
		t.Errorf("txid = %q, want SETTLETX", got.SettleTxID)
	}
	if got.OperatorAddr != "OPADDR" {
		t.Errorf("operator_addr = %q, want OPADDR", got.OperatorAddr)
	}

	if err := s.MarkSettled(ctx, e.TicketID, 59, time.Now()); err != nil {
		t.Fatalf("MarkSettled: %v", err)
	}
	got, _ = s.Get(ctx, "t1")
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled", got.Status)
	}
	if got.PayerRefund != 59 {
		t.Errorf("payer_refund = %d, want 59", got.PayerRefund)
	}

	if err := s.MarkSettled(ctx, e.TicketID, 59, time.Now()); !errors.Is(err, ErrIllegalStatus) {
		t.Errorf("expected ErrIllegalStatus on re-settle, got %v", err)
	}
}

func testMarkFailedRetryFlipsBack(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	e, _ := s.ClaimNextDue(ctx, time.Now())

	if err := s.MarkFailedRetry(ctx, e.TicketID, errors.New("algod timeout"), time.Now(), time.Time{}); err != nil {
		t.Fatalf("MarkFailedRetry: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (retry flips back)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded")
	}

	next, err := s.ClaimNextDue(ctx, time.Now())
	if err != nil {
		t.Fatalf("re-claim: %v", err)
	}
	if next.Attempts != 2 {
		t.Errorf("attempts = %d after retry, want 2", next.Attempts)
	}
}

func testMarkFailedRetryGates(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})

	now := time.Unix(1_700_000_000, 0)
	if _, err := s.ClaimNextDue(ctx, now); err != nil {
		t.Fatalf("initial claim: %v", err)
	}
	if err := s.MarkFailedRetry(ctx, "t1", errors.New("boom"), now, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.ClaimNextDue(ctx, now.Add(10*time.Second)); !errors.Is(err, ErrNoneDue) {
		t.Fatalf("expected ErrNoneDue while gated, got %v", err)
	}
	if _, err := s.ClaimNextDue(ctx, now.Add(31*time.Second)); err != nil {
		t.Fatalf("post-gate claim: %v", err)
	}
}

func testClaimSkipsGated(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	_ = s.MarkServed(ctx, Entry{TicketID: "gated", Receipt: freshReceipt()})
	if _, err := s.ClaimNextDue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkFailedRetry(ctx, "gated", errors.New("boom"), now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	_ = s.MarkServed(ctx, Entry{TicketID: "fresh", Receipt: freshReceipt()})

	got, err := s.ClaimNextDue(ctx, now)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if got.TicketID != "fresh" {
		t.Errorf("got ticket %q, want fresh (gated entry must be skipped)", got.TicketID)
	}
}

func testMarkFailedTerminal(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	e, _ := s.ClaimNextDue(ctx, time.Now())

	if err := s.MarkFailed(ctx, e.TicketID, errors.New("permanent"), time.Now()); err != nil {
		t.Fatalf("MarkFailed: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed", got.Status)
	}
}

func testListByStatus(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "a", Receipt: freshReceipt()})
	_ = s.MarkServed(ctx, Entry{TicketID: "b", Receipt: freshReceipt()})
	_ = s.MarkServed(ctx, Entry{TicketID: "c", Receipt: freshReceipt()})

	_, _ = s.ClaimNextDue(ctx, time.Now())

	served, err := s.ListByStatus(ctx, StatusServed)
	if err != nil {
		t.Fatal(err)
	}
	settling, _ := s.ListByStatus(ctx, StatusSettling)
	if len(served) != 2 || len(settling) != 1 {
		t.Errorf("served=%d settling=%d, want 2/1", len(served), len(settling))
	}
}

func testGetNotFound(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	if _, err := s.Get(ctx, "never-existed"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get unknown ticket: got %v, want ErrNotFound", err)
	}
}

// advanceToLapseSettling is a helper that drives an entry through
// served → settling → pending_lapse → lapse_settling and returns it.
func advanceToLapseSettling(t *testing.T, s Store, ticketID string, lapseDeadline time.Time, claimAt time.Time) Entry {
	t.Helper()
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: freshReceipt()})
	e, err := s.ClaimNextDue(ctx, time.Now())
	if err != nil {
		t.Fatalf("ClaimNextDue: %v", err)
	}
	if err := s.MarkPendingLapse(ctx, e.TicketID, lapseDeadline, time.Now()); err != nil {
		t.Fatalf("MarkPendingLapse: %v", err)
	}
	e2, err := s.ClaimNextLapseDue(ctx, claimAt)
	if err != nil {
		t.Fatalf("ClaimNextLapseDue: %v", err)
	}
	return e2
}

func testLapseFlowHappyPath(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	deadline := time.Unix(1_700_000_000, 0)
	claimAt := deadline.Add(time.Second)

	e := advanceToLapseSettling(t, s, "t1", deadline, claimAt)
	if e.Status != StatusLapseSettling {
		t.Fatalf("status = %q after ClaimNextLapseDue, want lapse_settling", e.Status)
	}
	if e.LapseAttempts != 1 {
		t.Errorf("lapse_attempts = %d, want 1", e.LapseAttempts)
	}

	if err := s.MarkLapseSettling(ctx, "t1", "LAPSETX01", time.Now()); err != nil {
		t.Fatalf("MarkLapseSettling: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.LapseTxID != "LAPSETX01" {
		t.Errorf("lapse_tx_id = %q, want LAPSETX01", got.LapseTxID)
	}

	if err := s.MarkLapseSettled(ctx, "t1", 17, time.Now()); err != nil {
		t.Fatalf("MarkLapseSettled: %v", err)
	}
	got, _ = s.Get(ctx, "t1")
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled", got.Status)
	}
	if got.PayerRefund != 17 {
		t.Errorf("payer_refund = %d, want 17", got.PayerRefund)
	}

	// Re-settling should error.
	if err := s.MarkLapseSettled(ctx, "t1", 17, time.Now()); !errors.Is(err, ErrIllegalStatus) {
		t.Errorf("expected ErrIllegalStatus on re-lapse-settle, got %v", err)
	}
}

func testLapseClaimGatedByDeadline(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	deadline := now.Add(time.Hour)

	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	e, _ := s.ClaimNextDue(ctx, now)
	if err := s.MarkPendingLapse(ctx, e.TicketID, deadline, now); err != nil {
		t.Fatalf("MarkPendingLapse: %v", err)
	}

	// Claim before deadline — expect ErrNoneDue.
	if _, err := s.ClaimNextLapseDue(ctx, now.Add(30*time.Minute)); !errors.Is(err, ErrNoneDue) {
		t.Errorf("expected ErrNoneDue before deadline, got %v", err)
	}
	// Claim after deadline — should succeed.
	if _, err := s.ClaimNextLapseDue(ctx, deadline.Add(time.Second)); err != nil {
		t.Errorf("unexpected error after deadline: %v", err)
	}
}

func testLapseClaimGatedByNotBefore(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	deadline := now // already past

	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	e, _ := s.ClaimNextDue(ctx, now)
	if err := s.MarkPendingLapse(ctx, e.TicketID, deadline, now); err != nil {
		t.Fatalf("MarkPendingLapse: %v", err)
	}
	// Flip to lapse_settling.
	e2, _ := s.ClaimNextLapseDue(ctx, now.Add(time.Second))
	// Simulate a transient failure — retry with a future NotBefore.
	if err := s.MarkLapseFailedRetry(ctx, e2.TicketID, errors.New("algod blip"), now, now.Add(30*time.Second)); err != nil {
		t.Fatalf("MarkLapseFailedRetry: %v", err)
	}

	// NotBefore gate: should not claim within the delay window.
	if _, err := s.ClaimNextLapseDue(ctx, now.Add(10*time.Second)); !errors.Is(err, ErrNoneDue) {
		t.Errorf("expected ErrNoneDue within NotBefore window, got %v", err)
	}
	// Should claim after NotBefore.
	if _, err := s.ClaimNextLapseDue(ctx, now.Add(31*time.Second)); err != nil {
		t.Errorf("unexpected error after NotBefore: %v", err)
	}
}

func testLapseTooEarlyRetryDoesNotConsumeAttempt(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	e := advanceToLapseSettling(t, s, "t1", now, now.Add(time.Second))
	if e.LapseAttempts != 1 {
		t.Fatalf("lapse_attempts after claim = %d, want 1", e.LapseAttempts)
	}
	// Zero lapseDeadline leaves the entry's own estimate in place — and must not
	// write the 0 sentinel, which ClaimNextLapseDue reads as "due now".
	wantDeadline := e.LapseDeadline
	if err := s.MarkLapseTooEarlyRetry(ctx, e.TicketID, errors.New("too early"), now, now.Add(time.Minute), time.Time{}); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, e.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LapseDeadline.Equal(wantDeadline) {
		t.Errorf("lapse_deadline = %v, want %v unchanged on a zero deadline", got.LapseDeadline, wantDeadline)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
	if got.LapseAttempts != 0 {
		t.Errorf("lapse_attempts = %d, want 0 after timing-only retry", got.LapseAttempts)
	}
	if got.LapseTooEarlyAttempts != 1 {
		t.Errorf("lapse_too_early_attempts = %d, want 1", got.LapseTooEarlyAttempts)
	}

	// A non-zero lapseDeadline ADOPTS the authoritative on-chain deadline, so a
	// node whose configured grace is stale converges instead of re-guessing.
	claimed, err := s.ClaimNextLapseDue(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	onChain := now.Add(time.Hour)
	if err := s.MarkLapseTooEarlyRetry(ctx, claimed.TicketID, errors.New("too early"), now, onChain.Add(time.Minute), onChain); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(ctx, e.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LapseDeadline.Equal(onChain) {
		t.Errorf("lapse_deadline = %v, want the adopted on-chain deadline %v", got.LapseDeadline, onChain)
	}
	if !got.LapseNotBefore.Equal(onChain.Add(time.Minute)) {
		t.Errorf("lapse_not_before = %v, want %v", got.LapseNotBefore, onChain.Add(time.Minute))
	}
	if got.LapseTooEarlyAttempts != 2 {
		t.Errorf("lapse_too_early_attempts = %d, want 2", got.LapseTooEarlyAttempts)
	}

	// An unrelated transient failure must NOT clear the timing count: it says
	// nothing about the deadline, and clearing it lets a blip arriving more
	// often than LapseBenignRetryErrorEvery suppress the ERROR escalation
	// forever.
	claimed, err = s.ClaimNextLapseDue(ctx, onChain.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkLapseFailedRetry(ctx, claimed.TicketID, errors.New("network"), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(ctx, e.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LapseTooEarlyAttempts != 2 {
		t.Errorf("lapse_too_early_attempts = %d, want 2 kept across a non-timing failure", got.LapseTooEarlyAttempts)
	}
	if got.LapseAttempts != 1 {
		t.Errorf("lapse_attempts = %d, want 1; a real failure still spends the budget", got.LapseAttempts)
	}
}

func testLapseUnconfirmedRetryDoesNotConsumeAttempt(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	e := advanceToLapseSettling(t, s, "t1", now, now.Add(time.Second))
	if e.LapseAttempts != 1 {
		t.Fatalf("lapse_attempts after claim = %d, want 1", e.LapseAttempts)
	}
	if err := s.MarkLapseUnconfirmedRetry(ctx, e.TicketID, errors.New("lapse confirmation: algod unavailable"), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Get(ctx, e.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
	if got.LapseAttempts != 0 {
		t.Errorf("lapse_attempts = %d, want 0 after an unconfirmed retry", got.LapseAttempts)
	}
	if got.LapseUnconfirmedAttempts != 1 {
		t.Errorf("lapse_unconfirmed_attempts = %d, want 1", got.LapseUnconfirmedAttempts)
	}

	// The two benign counters are independent: an unconfirmed retry says nothing
	// about the deadline, so it must not bump the too-early alarm.
	if got.LapseTooEarlyAttempts != 0 {
		t.Errorf("lapse_too_early_attempts = %d, want 0; the two benign counters must not alias", got.LapseTooEarlyAttempts)
	}

	// And a real failure still spends the budget afterwards.
	claimed, err := s.ClaimNextLapseDue(ctx, now.Add(2*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.MarkLapseFailedRetry(ctx, claimed.TicketID, errors.New("network"), now, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(ctx, e.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LapseAttempts != 1 {
		t.Errorf("lapse_attempts = %d, want 1; a real failure still spends the budget", got.LapseAttempts)
	}
	if got.LapseUnconfirmedAttempts != 1 {
		t.Errorf("lapse_unconfirmed_attempts = %d, want 1 kept across a non-timing failure", got.LapseUnconfirmedAttempts)
	}
}

// testPurgeDeletesTerminal verifies that terminal-state entries
// whose updated_at falls before the cutoff are deleted, while newer
// terminal entries are kept.
func testPurgeDeletesTerminal(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	old := now.Add(-48 * time.Hour) // before cutoff
	fresh := now.Add(-time.Minute)  // after cutoff
	cutoff := now.Add(-time.Hour)

	// "old-settled": stale settled row, should be deleted.
	_ = s.MarkServed(ctx, Entry{TicketID: "old-settled", Receipt: freshReceipt()})
	_, _ = s.ClaimNextDue(ctx, old)
	_ = s.MarkSettled(ctx, "old-settled", 0, old)

	// "old-failed": stale failed row, should be deleted.
	_ = s.MarkServed(ctx, Entry{TicketID: "old-failed", Receipt: freshReceipt()})
	_, _ = s.ClaimNextDue(ctx, old)
	_ = s.MarkFailed(ctx, "old-failed", errors.New("boom"), old)

	// "fresh-settled": recent terminal row, must NOT be deleted.
	_ = s.MarkServed(ctx, Entry{TicketID: "fresh-settled", Receipt: freshReceipt()})
	_, _ = s.ClaimNextDue(ctx, fresh)
	_ = s.MarkSettled(ctx, "fresh-settled", 0, fresh)

	n, err := s.PurgeBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeBefore: %v", err)
	}
	if n != 2 {
		t.Errorf("deleted = %d, want 2 (the two stale terminal rows)", n)
	}

	if _, err := s.Get(ctx, "old-settled"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old-settled still present: %v", err)
	}
	if _, err := s.Get(ctx, "old-failed"); !errors.Is(err, ErrNotFound) {
		t.Errorf("old-failed still present: %v", err)
	}
	if _, err := s.Get(ctx, "fresh-settled"); err != nil {
		t.Errorf("fresh-settled wrongly deleted: %v", err)
	}
}

// testPurgeSkipsInFlight verifies that in-flight statuses
// (served, settling, pending_lapse, lapse_settling) are never deleted
// regardless of how old their updated_at is.
//
// Each entry is given a distinct ServedAt so ClaimNextDue's FIFO order
// is deterministic and we know which row each claim returns. They are
// added in oldest-first order and advanced through the state machine
// one at a time, so the next ClaimNextDue / ClaimNextLapseDue always
// picks the entry we just inserted.
func testPurgeSkipsInFlight(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	cutoff := now.Add(-time.Hour)
	base := now.Add(-72 * time.Hour)

	type row struct {
		id   string
		step func(t *testing.T, at time.Time)
	}
	rows := []row{
		{"served-old", func(_ *testing.T, _ time.Time) {}},
		{"settling-old", func(t *testing.T, at time.Time) {
			if _, err := s.ClaimNextDue(ctx, at); err != nil {
				t.Fatalf("ClaimNextDue settling-old: %v", err)
			}
		}},
		{"pending-old", func(t *testing.T, at time.Time) {
			e, err := s.ClaimNextDue(ctx, at)
			if err != nil {
				t.Fatalf("ClaimNextDue pending-old: %v", err)
			}
			if err := s.MarkPendingLapse(ctx, e.TicketID, at, at); err != nil {
				t.Fatalf("MarkPendingLapse: %v", err)
			}
		}},
		{"lapse-old", func(t *testing.T, at time.Time) {
			e, err := s.ClaimNextDue(ctx, at)
			if err != nil {
				t.Fatalf("ClaimNextDue lapse-old: %v", err)
			}
			if err := s.MarkPendingLapse(ctx, e.TicketID, at, at); err != nil {
				t.Fatalf("MarkPendingLapse: %v", err)
			}
			if _, err := s.ClaimNextLapseDue(ctx, at.Add(time.Second)); err != nil {
				t.Fatalf("ClaimNextLapseDue: %v", err)
			}
		}},
	}
	for i, r := range rows {
		// Distinct, ascending served_at so FIFO order matches the slice.
		servedAt := base.Add(time.Duration(i) * time.Second)
		if err := s.MarkServed(ctx, Entry{TicketID: r.id, Receipt: freshReceipt(), ServedAt: servedAt}); err != nil {
			t.Fatalf("MarkServed %s: %v", r.id, err)
		}
		r.step(t, servedAt)
	}

	n, err := s.PurgeBefore(ctx, cutoff)
	if err != nil {
		t.Fatalf("PurgeBefore: %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0 (in-flight rows must not be purged)", n)
	}

	for _, r := range rows {
		if _, err := s.Get(ctx, r.id); err != nil {
			t.Errorf("%s wrongly purged: %v", r.id, err)
		}
	}
}

// testPurgeEmpty verifies a purge against an empty table is a no-op.
func testPurgeEmpty(t *testing.T, f contractFactory) {
	s := f(t)
	n, err := s.PurgeBefore(context.Background(), time.Now())
	if err != nil {
		t.Fatalf("PurgeBefore on empty: %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0", n)
	}
}

// testPurgeZeroCutoff verifies that PurgeBefore with a zero cutoff is
// a no-op. The janitor never passes a zero cutoff, but the guard
// prevents an accidental "delete everything terminal" from a future
// caller that computes `now - 0`.
func testPurgeZeroCutoff(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	_ = s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt()})
	_, _ = s.ClaimNextDue(ctx, time.Now())
	_ = s.MarkSettled(ctx, "t1", 0, time.Now())

	n, err := s.PurgeBefore(ctx, time.Time{})
	if err != nil {
		t.Fatalf("PurgeBefore(zero): %v", err)
	}
	if n != 0 {
		t.Errorf("deleted = %d, want 0 (zero cutoff is a no-op)", n)
	}
	if _, err := s.Get(ctx, "t1"); err != nil {
		t.Errorf("t1 wrongly purged on zero cutoff: %v", err)
	}
}

// testRecordPayerAck verifies the ack is kept on any entry the driver may
// still settle, beside the open's signature MarkServed stored, without
// moving UpdatedAt, and refused on an entry that has already ended.
func testRecordPayerAck(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	if err := s.MarkServed(ctx, Entry{TicketID: "t1", Receipt: freshReceipt(), OpenTxID: "SIG"}); err != nil {
		t.Fatal(err)
	}
	served, _ := s.Get(ctx, "t1")
	if err := s.RecordPayerAck(ctx, "t1", "ACK"); err != nil {
		t.Fatalf("RecordPayerAck on served: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.OpenTxID != "SIG" || got.PayerAck != "ACK" {
		t.Errorf("(open, ack) = (%q, %q), want (SIG, ACK)", got.OpenTxID, got.PayerAck)
	}
	if !got.UpdatedAt.Equal(served.UpdatedAt) {
		t.Errorf("updated_at moved from %v to %v; keeping an ack is no transition", served.UpdatedAt, got.UpdatedAt)
	}

	// Every status the driver still works takes it: a claim in flight may
	// fail back to served, and a standing claim may yet settle on the ack.
	now := time.Unix(1_700_000_000, 0)
	steps := []struct {
		status Status
		to     func() error
	}{
		{StatusSettling, func() error { _, err := s.ClaimNextDue(ctx, now); return err }},
		{StatusPendingLapse, func() error { return s.MarkPendingLapse(ctx, "t1", now, now) }},
		{StatusLapseSettling, func() error { _, err := s.ClaimNextLapseDue(ctx, now.Add(time.Second)); return err }},
	}
	for _, st := range steps {
		if err := st.to(); err != nil {
			t.Fatalf("to %s: %v", st.status, err)
		}
		ack := "ACK-" + string(st.status)
		if err := s.RecordPayerAck(ctx, "t1", ack); err != nil {
			t.Fatalf("RecordPayerAck on %s: %v", st.status, err)
		}
		if got, _ := s.Get(ctx, "t1"); got.Status != st.status || got.PayerAck != ack {
			t.Errorf("(status, ack) = (%s, %q), want (%s, %q)", got.Status, got.PayerAck, st.status, ack)
		}
	}

	if err := s.RecordPayerAck(ctx, "missing", "ACK"); !errors.Is(err, ErrNotFound) {
		t.Errorf("RecordPayerAck on missing = %v, want ErrNotFound", err)
	}

	if err := s.MarkLapseSettled(ctx, "t1", 0, now); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPayerAck(ctx, "t1", "ACK3"); !errors.Is(err, ErrIllegalStatus) {
		t.Errorf("RecordPayerAck on settled = %v, want ErrIllegalStatus", err)
	}

	_ = s.MarkServed(ctx, Entry{TicketID: "t2", Receipt: freshReceipt()})
	_ = s.MarkFailed(ctx, "t2", errors.New("permanent"), time.Now())
	if err := s.RecordPayerAck(ctx, "t2", "ACK"); !errors.Is(err, ErrIllegalStatus) {
		t.Errorf("RecordPayerAck on failed = %v, want ErrIllegalStatus", err)
	}
}

func testLapseFailedRetryFlipsBack(t *testing.T, f contractFactory) {
	s := f(t)
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	deadline := now

	e := advanceToLapseSettling(t, s, "t1", deadline, now.Add(time.Second))
	if err := s.MarkLapseFailedRetry(ctx, e.TicketID, errors.New("too early"), now, time.Time{}); err != nil {
		t.Fatalf("MarkLapseFailedRetry: %v", err)
	}
	got, _ := s.Get(ctx, "t1")
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded")
	}
	// Should be claimable again immediately (zero NotBefore).
	if _, err := s.ClaimNextLapseDue(ctx, now.Add(time.Second)); err != nil {
		t.Errorf("should be claimable again: %v", err)
	}
}
