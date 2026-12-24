/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package settlement is the node's durable "served but not yet
// settled" ledger and the background driver that ferries entries
// from served → settling → settled by submitting the operator's
// side of the co-signed escrow.settle call.
//
// The state machine is deliberately small:
//
//	served     — response returned to proxy, receipt signed, no
//	             on-chain submission yet. Created by MarkServed at
//	             the end of handleStreamable.
//	settling   — a driver tick has called ComposeSettle; the txid
//	             is recorded. If the node crashes here, restart
//	             resumes by re-scanning settling entries and
//	             polling algod for the recorded txid.
//	settled    — the settle txn confirmed on-chain. Terminal.
//	failed     — retry budget exhausted, or the ticket is FROZEN
//	             and only the protocol admin's resolveFrozen can
//	             pay it out (with the recorded last_error).
//	             Terminal; operations alert from the
//	             `status=failed, count>0` query.
//
// The contract is co-signed: the proxy calls AckSettle as soon as
// it verifies the receipt, and the node's driver calls Settle as
// soon as the response is served. Either party can go first — the
// contract accepts both orderings and finalizes when the second
// call matches.
//
// This file defines the Store interface and the in-memory impl.
// SQLite promotion is a follow-up — the interface is shaped so a
// sqlite.Store drops in without changing the driver or the handler
// hook. For the interim, MemoryStore gives end-to-end correctness
// on a single-process node; a crash loses the in-flight ledger but
// the refund_inactive backstop + the proxy's AckSettle path still
// recover funds eventually, so the narrow gap is "operator forfeits
// immediate payout on crash, recovers next protocol cycle."
package settlement

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
)

// Status values for ledger entries.
type Status string

const (
	StatusServed        Status = "served"
	StatusSettling      Status = "settling"
	StatusSettled       Status = "settled"
	StatusFailed        Status = "failed"
	StatusPendingLapse  Status = "pending_lapse"  // operator first-call confirmed; awaiting proxy ack or lapse deadline
	StatusLapseSettling Status = "lapse_settling" // settleLapsed txn submitted; awaiting on-chain confirmation
)

// Entry is one row of the ledger. The ticket id is the primary key;
// the contract also keys state by ticket id, so this maps 1:1.
type Entry struct {
	TicketID   string
	Receipt    *ticket.UsageReceipt
	MaxPrice   uint64
	PayerAddr  string // verified-on-chain sender of the open() payment; receives the refund on settle's inner pay
	GrantID    uint64 // the Algorand spending grant that paid, whose agent PayerAddr then is and which the refund goes back to; 0 for the payer's own money. A Solana ticket's account names its grant. Blanked on a terminal row with PayerAddr
	ServedAt   time.Time
	Status     Status
	SettleTxID string // operator-side gtxn[0] (first-half) txid; recorded when status transitions to settling
	AckTxID    string // atomic group's payer-ack gtxn[1] txid, computed at MarkServed. On the happy path this is the txn that fires the disbursement inners, so the driver reads the exact on-chain payer refund from it. Empty when the atomic settle group wasn't composed (escrow disabled / no payer addr / compose error).

	// OpenTxID is the open's transaction id on a rail where the node sends
	// the payer's open (Solana: its signature, payment_ref). The open may
	// not have landed when the row is written, so the driver reads its
	// status: a ticket account missing after a landed open is closed, one
	// missing after an open that never lands was never there.
	OpenTxID string
	// PayerAck is the payer's settle ack on a rail where it outlives one
	// transaction (Solana: payment_settle, a signature over the ack digest
	// with no blockhash in it), so the driver can send the node's
	// cooperative settle again rather than a bare claim. The SQLite store
	// blanks it on a terminal row, as it blanks PayerAddr: it is the payer's
	// signature.
	PayerAck    string
	Attempts    int
	LastError   string
	LastAttempt time.Time

	// OperatorAddr is the operator's payout address that received the
	// AmountCharged inner payment from the settle call. Populated when
	// the driver composes the settle txn (MarkSettling). Empty until the
	// settle txn is on the wire.
	OperatorAddr string

	// PayerRefund is the microUSDC returned to the payer by the settle
	// call's inner USDC refund. Stamped on the terminal MarkSettled/
	// MarkLapseSettled transition once the chain has confirmed the funds
	// movement; the driver reads the exact value from the finalizing txn's
	// inner transactions (see Driver.settledPayerRefund). Under the additive
	// fee model this is maxPrice - amountCharged - netFee (the protocol fee
	// is the payer's, on top of the operator's base charge), NOT the bare
	// maxPrice - amountCharged headroom. Zero until the terminal transition.
	PayerRefund uint64

	// FeeBps / DiscountBps are the ticket's open-time fee snapshot. They are
	// NOT persisted — the driver re-reads them off the ticket box during its
	// own pre-flight state read (Driver.submitAndRecord / the lapse paths,
	// where the box still exists), then stamps them onto this in-memory entry
	// just before settling. They let the payerRefundFor fallback compute the
	// AUTHORITATIVE refund (maxPrice - amountCharged - netFee, netFee =
	// escrow.NetFee) when the exact on-chain refund can't be read from the
	// finalizing txn's inners. Both zero means the box was already gone (the
	// proxy's atomic settle finalized it before the driver ran) — the fallback
	// then degrades to the old maxPrice - amountCharged upper bound, but on that
	// path the inner-txn read is the authoritative source anyway.
	FeeBps      uint64
	DiscountBps uint64
	// NotBefore gates re-claim of a served entry after MarkFailedRetry
	// so the driver's drainReady loop can't re-pick the same failing
	// entry in a tight loop. Zero value means "claimable now".
	NotBefore time.Time
	UpdatedAt time.Time

	// ExpiresAt is the ticket's expiry timestamp, carried from the
	// ConsumedTicket at serve time. Used to compute the lapse deadline
	// (expiresAt + driver.LapseGraceSeconds) after the operator's
	// settle txn confirms. Zero means ExpiresAt was not available at
	// serve time; the driver falls back to now+LapseGraceSeconds.
	ExpiresAt time.Time

	// Lapse-path fields. Populated once the operator's settle txn
	// confirms and the ticket box is still on-chain (status →
	// pending_lapse). The driver's lapse sweep calls settleLapsed after
	// LapseDeadline passes and records the result here.
	LapseDeadline time.Time
	// LapseTxID is the most recent settleLapsed submission. It is NOT cleared
	// when an unconfirmed attempt flips back to pending_lapse, so a stale value
	// here means "the txid of the attempt that went unobserved", not "in flight".
	LapseTxID string
	// LapseAttempts is the lapse path's failure budget, spent only by a real
	// submit failure. ClaimNextLapseDue increments it and the two benign retry
	// classes below hand it back, so it counts failures rather than claims.
	LapseAttempts int
	// LapseTooEarlyAttempts and LapseUnconfirmedAttempts count this entry's two
	// benign retry classes: a contract timing rejection, and a settleLapsed that
	// submitted but was never observed to confirm. Unlike LapseAttempts they are
	// observability state, not a failure budget, and both are CUMULATIVE rather
	// than consecutive: an unrelated failure in the middle of a run does not fix
	// the condition the counter is reporting on, so resetting there would let a
	// blip arriving more often than LapseBenignRetryErrorEvery suppress the ERROR
	// escalation forever. Only a terminal transition ends a count, by ending the
	// entry.
	LapseTooEarlyAttempts    int
	LapseUnconfirmedAttempts int
	LapseNotBefore           time.Time
}

// Store is the persistence layer the driver depends on. Every
// implementation MUST be safe for concurrent use — the driver
// ticks in a goroutine while handlers call MarkServed from
// request-handler goroutines.
//
// ClaimNextDue is the driver's workhorse: it atomically finds one
// served entry and flips it to settling, returning it so the
// caller can submit the settle txn. "Atomically" is load-bearing —
// two concurrent driver ticks (shouldn't happen but defensive)
// must not both pick the same entry and double-submit.
type Store interface {
	// MarkServed records a fresh served entry. Idempotent in intent:
	// re-calling with the same ticket_id is an error; handlers
	// shouldn't mark a ticket twice in one lifecycle.
	MarkServed(ctx context.Context, entry Entry) error

	// ClaimNextDue atomically picks one served entry and transitions
	// it to settling, returning the claimed entry. Returns
	// (Entry{}, ErrNoneDue) when no entries are waiting. The driver
	// calls this on every tick.
	ClaimNextDue(ctx context.Context, now time.Time) (Entry, error)

	// MarkSettling records the txid the driver submitted for this
	// entry along with the operator payout address used in the
	// settle call. The initial settling transition in ClaimNextDue may
	// happen before the txid is known (ATC call comes after); this
	// separate call lets the driver commit the txid for crash
	// recovery and persist which operator address received the funds.
	MarkSettling(ctx context.Context, ticketID, settleTxID, operatorAddr string, at time.Time) error

	// MarkSettled is the happy-path terminal transition. Called after
	// the driver confirms the settle txn made it to the chain. The
	// payerRefund argument is the microAlgos the inner payment returned
	// to the payer (MaxPrice - AmountCharged) and is recorded on the
	// entry so the settled amount is queryable without parsing receipts.
	MarkSettled(ctx context.Context, ticketID string, payerRefund uint64, at time.Time) error

	// MarkFailed records a settlement attempt that failed. If the
	// driver decides the failure is retryable it calls
	// MarkFailedRetry instead to bump the attempt counter and flip
	// back to served; MarkFailed is terminal.
	MarkFailed(ctx context.Context, ticketID string, err error, at time.Time) error

	// MarkFailedRetry records a non-terminal failure. Implementations
	// flip status back to served so ClaimNextDue picks it up again,
	// bump the attempt counter, and set NotBefore to gate re-claim
	// until that wall-clock instant — this keeps the driver's
	// drainReady loop from re-picking the same failing entry in a
	// tight loop within a single drain pass.
	MarkFailedRetry(ctx context.Context, ticketID string, err error, at time.Time, notBefore time.Time) error

	// Get fetches an entry by ticket id. Used by tests and by the
	// driver's crash-recovery path (scan settling entries at
	// startup and check each against algod).
	Get(ctx context.Context, ticketID string) (Entry, error)

	// RecordPayerAck keeps the payer's settle ack on an entry the driver
	// still works (served, settling, pending_lapse, lapse_settling).
	// ErrNotFound for no entry, ErrIllegalStatus for a terminal one. It is
	// not a transition, so UpdatedAt stays.
	RecordPayerAck(ctx context.Context, ticketID, ack string) error

	// ListByStatus returns all entries with the given status. Used
	// at startup to find settling entries left over from a prior
	// process that need to be reconciled with algod.
	ListByStatus(ctx context.Context, status Status) ([]Entry, error)

	// Close releases resources. For MemoryStore this is a no-op; for
	// a future SQLite impl it closes the db handle.
	Close() error

	// Lapse-path methods — used when the operator's settle txn confirms
	// but the ticket box still exists on-chain (operator went first, ticket
	// is in STATUS_PENDING_SETTLE). The driver waits for lapseDeadline then
	// calls settleLapsed to force-finalize the operator's pending claim.

	// MarkPendingLapse transitions settling → pending_lapse and records the
	// deadline after which settleLapsed becomes callable.
	MarkPendingLapse(ctx context.Context, ticketID string, lapseDeadline time.Time, at time.Time) error

	// ClaimNextLapseDue atomically picks one pending_lapse entry whose
	// LapseDeadline is in the past and LapseNotBefore is not in the future,
	// transitions it to lapse_settling, and returns it. Returns ErrNoneDue
	// when no entries qualify.
	ClaimNextLapseDue(ctx context.Context, now time.Time) (Entry, error)

	// MarkLapseSettling records the txid of the submitted settleLapsed call.
	MarkLapseSettling(ctx context.Context, ticketID, lapseTxID string, at time.Time) error

	// MarkLapseSettled is the terminal success for the lapse path. Transitions
	// lapse_settling → settled. Also reachable when settleLapsed fails because
	// the proxy already finalized the ticket (ticket not found / not
	// operator-pending). A ticket the driver has seen FROZEN goes to MarkFailed
	// instead, since nothing it can observe disbursed the escrow.
	// The payerRefund argument carries the same MaxPrice - AmountCharged that
	// MarkSettled records for the non-lapse happy path.
	MarkLapseSettled(ctx context.Context, ticketID string, payerRefund uint64, at time.Time) error

	// MarkLapseFailedRetry records a non-terminal lapse failure, flipping
	// status back to pending_lapse with a NotBefore gate so the driver
	// doesn't immediately re-pick the same entry.
	MarkLapseFailedRetry(ctx context.Context, ticketID string, err error, at, notBefore time.Time) error

	// MarkLapseTooEarlyRetry and MarkLapseUnconfirmedRetry are the two benign
	// twins. ClaimNextLapseDue has already incremented LapseAttempts, so both
	// transitions subtract that attempt again and bump their own counter
	// instead. Neither condition is a failure of the claim itself, so neither
	// may consume the budget that decides when to give up on one.
	//
	//   - too early: the driver's estimated deadline is behind the contract's.
	//     A rejected app call is evaluated at submit and never commits, so the
	//     retry burns no fee. Its trailing lapseDeadline argument is the
	//     authoritative deadline read off the box, which REPLACES the entry's
	//     local estimate so the retry converges instead of re-guessing; zero
	//     means the box could not be read and the estimate stands.
	//   - unconfirmed: settleLapsed submitted but was never observed to confirm
	//     — an algod-reachability or inclusion condition, not a claim defect.
	//
	// The shared consequence is deliberate: because the attempt is given back,
	// a condition that persists FOREVER retries forever. That is the lesser
	// evil. Terminal StatusFailed is not automatically re-drivable — `settlement
	// import` refuses an entry already in the ledger — so recovering one takes a
	// manual `settlement sweep`, which clears the box out-of-band and leaves the
	// ledger row permanently wrong about a ticket that settled. Retrying a free
	// call costs nothing by comparison. The escalating ERROR is the intended
	// remedy instead.
	MarkLapseTooEarlyRetry(ctx context.Context, ticketID string, err error, at, notBefore, lapseDeadline time.Time) error

	// MarkLapseUnconfirmedRetry is the twin for a submitted-but-unconfirmed
	// settleLapsed. Beyond the shared rationale above it is the transition that
	// keeps the lapse path self-healing: the retry submits a fresh transaction,
	// and if the unobserved one actually landed the contract reverts "ticket not
	// found", which handleLapseError resolves to lapse-settled. Going terminal
	// here forfeits that and can record `failed` for a finalized ticket.
	MarkLapseUnconfirmedRetry(ctx context.Context, ticketID string, err error, at, notBefore time.Time) error

	// PurgeBefore deletes terminal-state entries (settled, failed) whose
	// UpdatedAt is non-zero and strictly before cutoff. Returns the
	// number of rows deleted. In-flight entries (served, settling,
	// pending_lapse, lapse_settling) are skipped regardless of age —
	// the janitor must not silently dispose of rows that are still
	// active state-machine work. Safe to call concurrently with the
	// driver: a row claimed mid-purge is in `settling` or
	// `lapse_settling`, neither of which match the delete predicate.
	PurgeBefore(ctx context.Context, cutoff time.Time) (int64, error)
}

// Sentinel errors every Store must use to surface expected conditions.
var (
	ErrNoneDue         = errors.New("settlement: no entries due")
	ErrNotFound        = errors.New("settlement: entry not found")
	ErrAlreadyServed   = errors.New("settlement: ticket already in ledger")
	ErrIllegalStatus   = errors.New("settlement: illegal status transition")
	ErrAttemptOverflow = errors.New("settlement: attempt counter overflowed int")
)

// MemoryStore is the in-memory Store impl. Good enough for local
// dev + unit tests. SQLite is the production path — the Store
// interface stays stable across both.
type MemoryStore struct {
	mu      sync.Mutex
	entries map[string]*Entry
}

// NewMemoryStore returns a ready-to-use in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{entries: make(map[string]*Entry)}
}

// MarkServed inserts a new served entry. Returns ErrAlreadyServed if
// the ticket_id already has a row — handlers marking a ticket twice
// in one request lifecycle is a bug, not a no-op.
func (s *MemoryStore) MarkServed(_ context.Context, entry Entry) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, dup := s.entries[entry.TicketID]; dup {
		return ErrAlreadyServed
	}
	if entry.ServedAt.IsZero() {
		entry.ServedAt = time.Now()
	}
	entry.Status = StatusServed
	entry.UpdatedAt = entry.ServedAt
	// Copy the Receipt pointer — handlers zero the plaintext after
	// attaching the receipt, but the receipt struct itself is
	// immutable once signed, so sharing the pointer is fine.
	s.entries[entry.TicketID] = &entry
	return nil
}

// ClaimNextDue flips one served entry to settling atomically and
// returns it. Returns ErrNoneDue when none are available. Entries
// whose NotBefore is still in the future are skipped — that's the
// retry backoff gate set by MarkFailedRetry. Iteration order over
// the map is Go-random; for a small ledger that's fine. A
// production-scale SQLite impl would use an index + ORDER BY
// served_at for FIFO fairness.
func (s *MemoryStore) ClaimNextDue(_ context.Context, now time.Time) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range s.entries {
		if e.Status != StatusServed {
			continue
		}
		if e.NotBefore.After(now) {
			continue
		}
		e.Status = StatusSettling
		e.Attempts++
		e.LastAttempt = now
		e.UpdatedAt = now
		return *e, nil
	}
	return Entry{}, ErrNoneDue
}

// MarkSettling records the driver's submitted txid and the operator
// payout address used in the settle call. The status field is already
// settling from ClaimNextDue — this call updates SettleTxID so a crash
// restart can find the in-flight submission and persists the operator
// address that received the AmountCharged inner payment.
func (s *MemoryStore) MarkSettling(_ context.Context, ticketID, settleTxID, operatorAddr string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status != StatusSettling {
		return ErrIllegalStatus
	}
	e.SettleTxID = settleTxID
	e.OperatorAddr = operatorAddr
	e.UpdatedAt = at
	return nil
}

// MarkSettled transitions an entry to the terminal settled state and
// records the microAlgos returned to the payer by the settle call's
// inner refund.
func (s *MemoryStore) MarkSettled(_ context.Context, ticketID string, payerRefund uint64, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status != StatusSettling {
		return ErrIllegalStatus
	}
	e.Status = StatusSettled
	e.PayerRefund = payerRefund
	e.UpdatedAt = at
	e.LastError = ""
	return nil
}

// MarkFailed is the terminal-failure transition.
func (s *MemoryStore) MarkFailed(_ context.Context, ticketID string, err error, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	e.Status = StatusFailed
	e.LastError = err.Error()
	e.UpdatedAt = at
	return nil
}

// MarkFailedRetry flips the entry back to served so a later driver
// tick picks it up. Used for transient algod errors, temporary
// network issues, etc. notBefore gates re-claim in ClaimNextDue so
// the driver's drainReady loop can't spin on a persistently-failing
// entry within a single pass.
func (s *MemoryStore) MarkFailedRetry(_ context.Context, ticketID string, err error, at time.Time, notBefore time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	e.Status = StatusServed
	e.LastError = err.Error()
	e.NotBefore = notBefore
	e.UpdatedAt = at
	// SettleTxID is intentionally retained — if the failure mode was
	// "submitted but couldn't confirm", the next attempt can
	// reconcile against the stored txid rather than double-submit.
	return nil
}

// Get returns a copy of the entry.
func (s *MemoryStore) Get(_ context.Context, ticketID string) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return Entry{}, ErrNotFound
	}
	return *e, nil
}

// RecordPayerAck sets PayerAck on a non-terminal entry.
func (s *MemoryStore) RecordPayerAck(_ context.Context, ticketID, ack string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status == StatusSettled || e.Status == StatusFailed {
		return ErrIllegalStatus
	}
	e.PayerAck = ack
	return nil
}

// ListByStatus returns copies of entries matching status.
func (s *MemoryStore) ListByStatus(_ context.Context, status Status) ([]Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]Entry, 0)
	for _, e := range s.entries {
		if e.Status == status {
			out = append(out, *e)
		}
	}
	return out, nil
}

// Close is a no-op for MemoryStore.
func (*MemoryStore) Close() error { return nil }

// MarkPendingLapse transitions settling → pending_lapse and records the lapse deadline.
func (s *MemoryStore) MarkPendingLapse(_ context.Context, ticketID string, lapseDeadline time.Time, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status != StatusSettling {
		return ErrIllegalStatus
	}
	e.Status = StatusPendingLapse
	e.LapseDeadline = lapseDeadline
	e.UpdatedAt = at
	return nil
}

// ClaimNextLapseDue picks one pending_lapse entry past its deadline and
// flips it to lapse_settling atomically.
func (s *MemoryStore) ClaimNextLapseDue(_ context.Context, now time.Time) (Entry, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, e := range s.entries {
		if e.Status != StatusPendingLapse {
			continue
		}
		if e.LapseDeadline.After(now) {
			continue
		}
		if e.LapseNotBefore.After(now) {
			continue
		}
		e.Status = StatusLapseSettling
		e.LapseAttempts++
		e.UpdatedAt = now
		return *e, nil
	}
	return Entry{}, ErrNoneDue
}

// MarkLapseSettling records the settleLapsed txid on a lapse_settling entry.
func (s *MemoryStore) MarkLapseSettling(_ context.Context, ticketID, lapseTxID string, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status != StatusLapseSettling {
		return ErrIllegalStatus
	}
	e.LapseTxID = lapseTxID
	e.UpdatedAt = at
	return nil
}

// MarkLapseSettled transitions lapse_settling → settled (terminal) and
// records the microAlgos returned to the payer by the on-chain refund.
func (s *MemoryStore) MarkLapseSettled(_ context.Context, ticketID string, payerRefund uint64, at time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	if e.Status != StatusLapseSettling {
		return ErrIllegalStatus
	}
	e.Status = StatusSettled
	e.PayerRefund = payerRefund
	e.LastError = ""
	e.UpdatedAt = at
	return nil
}

// MarkLapseFailedRetry flips lapse_settling back to pending_lapse with a
// backoff gate.
func (s *MemoryStore) MarkLapseFailedRetry(_ context.Context, ticketID string, err error, at, notBefore time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	e.Status = StatusPendingLapse
	e.LastError = err.Error()
	e.LapseNotBefore = notBefore
	e.UpdatedAt = at
	return nil
}

// MarkLapseTooEarlyRetry retries without charging the timing-only attempt to
// LapseAttempts. ClaimNextLapseDue incremented it immediately before submit.
func (s *MemoryStore) MarkLapseTooEarlyRetry(_ context.Context, ticketID string, err error, at, notBefore, lapseDeadline time.Time) error {
	return s.markLapseBenignRetry(ticketID, err, at, notBefore, lapseDeadline, func(e *Entry) {
		e.LapseTooEarlyAttempts++
	})
}

// MarkLapseUnconfirmedRetry retries without charging the unconfirmed attempt to
// LapseAttempts. ClaimNextLapseDue incremented it immediately before submit.
func (s *MemoryStore) MarkLapseUnconfirmedRetry(_ context.Context, ticketID string, err error, at, notBefore time.Time) error {
	return s.markLapseBenignRetry(ticketID, err, at, notBefore, time.Time{}, func(e *Entry) {
		e.LapseUnconfirmedAttempts++
	})
}

// markLapseBenignRetry is the shared body of the two benign lapse retries:
// flip back to pending_lapse behind a backoff gate, hand back the attempt
// ClaimNextLapseDue counted, and bump the caller's own counter. A non-zero
// lapseDeadline replaces the entry's local deadline estimate.
func (s *MemoryStore) markLapseBenignRetry(ticketID string, err error, at, notBefore, lapseDeadline time.Time, count func(*Entry)) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.entries[ticketID]
	if !ok {
		return ErrNotFound
	}
	e.Status = StatusPendingLapse
	e.LastError = err.Error()
	e.LapseNotBefore = notBefore
	if !lapseDeadline.IsZero() {
		e.LapseDeadline = lapseDeadline
	}
	count(e)
	if e.LapseAttempts > 0 {
		e.LapseAttempts--
	}
	e.UpdatedAt = at
	return nil
}

// PurgeBefore deletes terminal-state entries (settled, failed) whose
// UpdatedAt is non-zero and strictly before cutoff. In-flight entries
// are skipped regardless of age.
func (s *MemoryStore) PurgeBefore(_ context.Context, cutoff time.Time) (int64, error) {
	if cutoff.IsZero() {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var n int64
	for id, e := range s.entries {
		if e.Status != StatusSettled && e.Status != StatusFailed {
			continue
		}
		if e.UpdatedAt.IsZero() {
			continue
		}
		if !e.UpdatedAt.Before(cutoff) {
			continue
		}
		delete(s.entries, id)
		n++
	}
	return n, nil
}
