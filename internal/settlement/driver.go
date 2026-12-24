/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/ticket"
)

// Submitter is the subset of *escrow.Client the driver uses. Broken
// out so driver tests can pass a fake that records calls without
// needing a real algod.
type Submitter interface {
	// ComposeSettleStandalone is the operator's watchdog/single-txn
	// settle path. Used when the payer's atomic group never landed
	// and the operator's driver needs to set PENDING_SETTLE alone.
	ComposeSettleStandalone(ctx context.Context, args escrow.SettleArgs, signer transaction.TransactionSigner, signerAddr string) (escrow.CallResult, error)
	ComposeSettleLapsed(ctx context.Context, args escrow.SettleLapsedArgs, signer transaction.TransactionSigner, signerAddr string) (escrow.CallResult, error)
}

// BoxChecker reports whether an on-chain ticket box still exists. The
// driver calls this after a settle txn confirms to decide whether it
// was the first or second co-signer: if the box is gone the ticket
// finalized; if it exists the operator went first and the lapse path
// is needed. When nil, the lapse path is disabled (backward compat
// for test drivers that don't wire algod box access).
type BoxChecker interface {
	TicketBoxExists(ctx context.Context, ticketIDRaw []byte) (bool, error)
}

// TicketStateReader exposes the on-chain TicketRecord so the driver can
// diagnose a failed settleLapsed. A "ticket not pending settle" revert
// means the box is still present but state has moved on — almost always
// StatusFrozen (payer disagreed or protested). Reading the record lets
// us log the frozen case loudly instead of treating it as a normal ack.
//
// Returning (nil, nil) means the box is absent (ticket finalized and
// deleted). Tests / offline drivers pass nil here; when nil the driver
// falls back to the old "any lapse-revert is a resolution" behavior.
type TicketStateReader interface {
	ReadTicketBox(ctx context.Context, ticketIDRaw []byte) (*escrow.TicketRecord, error)
}

// Confirmer is the subset of proto/algod.Client the driver uses to
// decide when a submitted settle txn has actually made it onto the
// chain. A settled ledger entry only transitions to StatusSettled
// after the confirmer reports ConfirmedRound > 0 — submit-success
// alone is not enough, because the pool can still reorder or evict a
// recently-admitted txn.
//
// The real algod surface returns 404 for "txn not in pool". Without a
// ledger lookup, we can't tell "evicted" from "confirmed long enough
// ago that the pool-info cache forgot it". For v1 we treat any
// confirmer error or zero ConfirmedRound as "not confirmed" and rely
// on the retry budget + contract-side duplicate detection to keep
// operators from paying themselves twice.
type Confirmer interface {
	PendingTransactionInformation(ctx context.Context, txid string) (models.PendingTransactionInfoResponse, error)
}

// DriverConfig carries the knobs a Driver needs at construction
// time. Defaults are chosen for localnet + low-volume prod:
//
//   - PollInterval 2s is the retry/recovery heartbeat. Happy-path
//     latency is driven by Nudge (the server calls it right after
//     MarkServed), so this interval only gates how quickly a
//     MarkFailedRetry entry is re-attempted and how quickly any
//     never-nudged backlog is drained on startup.
//   - MaxAttempts 5 gives a bounded retry budget on transient algod
//     errors before giving up. Terminal failure logs loudly so
//     operators know to check the `status=failed` query.
//   - RetryDelay 30s is the minimum wall-clock gap between retry
//     attempts for a given entry. The store stores now+RetryDelay in
//     Entry.NotBefore on MarkFailedRetry, and ClaimNextDue skips
//     gated entries — so drainReady terminates on persistent failures
//     instead of spinning the full attempt budget in one pass.
type DriverConfig struct {
	Log               *slog.Logger
	Store             Store
	Escrow            Submitter
	Confirmer         Confirmer                     // algod polling surface used to detect on-chain confirmation of settle txns
	Signer            transaction.TransactionSigner // signs settle on behalf of the operator
	SignerAddr        string                        // operator signing Algorand address (tx sender)
	OperatorOwnerAddr string                        // operator owner payout address (receiver of settle's amount-charged inner pay)
	OperatorID        uint64                        // operator's on-chain id; required so settle/settleLapsed can reference the operator box for the rolled-up metric write
	NodeID            uint64                        // this node's on-chain id; required so settle/settleLapsed can reference the node box for the per-node metric write
	PollInterval      time.Duration
	MaxAttempts       int
	RetryDelay        time.Duration // min wall-clock gap between retry attempts for the same entry

	// ConfirmationTimeout bounds how long submitAndRecord waits for a
	// settle txn to land on-chain before giving up and flipping the
	// entry back to served for another attempt. Default 30s ≈ 7 rounds
	// at 4s/round on mainnet — comfortably past the typical 1-2 round
	// confirmation for a well-funded tx.
	ConfirmationTimeout time.Duration

	// ConfirmationPollInterval is how often the driver polls the
	// confirmer for a given txid. Default 500ms keeps the request rate
	// sane while still catching confirmation within a round or two of
	// it landing.
	ConfirmationPollInterval time.Duration

	// BoxChecker is used after a settle txn confirms to determine
	// whether the ticket was fully finalized (box deleted) or whether
	// the operator was the first co-signer (box still present →
	// pending_lapse). When nil the lapse path is disabled: the driver
	// marks entries settled immediately on confirmation, preserving
	// the pre-lapse behavior and keeping test drivers simple.
	BoxChecker BoxChecker

	// StateReader, when set, is consulted on a failed settleLapsed so
	// the driver can distinguish a clean payer ack (box gone) from a
	// StatusFrozen disagreement (box still present, status != pending).
	// Optional — when nil the driver keeps the pre-diagnosis behavior.
	StateReader TicketStateReader

	// SettleDay, when set, is advanced every time the driver observes a
	// settle finalize — whether it submitted the finalizing call itself or
	// found the payer's atomic group had already landed. The server reads it
	// to size the settle group's op-up fee. Optional; nil means the server
	// falls back to a fixed op-up of headroom.
	SettleDay *SettleDayTracker

	// LapseGraceSeconds is the duration added to a ticket's ExpiresAt
	// to compute the lapse deadline. Must match (or exceed) the
	// ZeroSignalEscrow contract's settlementGraceDefault so that the
	// settleLapsed call lands after the on-chain deadline. Default 5m.
	LapseGraceSeconds time.Duration

	// MaxLapseAttempts caps how many times the driver retries a
	// settleLapsed submission before giving up. Default 5.
	MaxLapseAttempts int

	Now func() time.Time // injectable clock for tests
}

// Driver runs the settlement state machine in a background
// goroutine. One Driver per process, started from main.go after
// the server binds.
type Driver struct {
	cfg     DriverConfig
	done    chan struct{}
	nudgeCh chan struct{}

	// started flips on the first Start and gates Stop. Without it,
	// Stop on a never-Started driver blocks forever on <-done (only
	// run closes it), which would wedge main.go's deferred teardown
	// on any exit path between NewDriver and Start — Recover failing
	// is exactly such a path.
	started atomic.Bool
}

// NewDriver validates its deps and returns a Driver that's ready to
// Start. Explicit required-field checks keep nil-pointer surprises
// out of the hot loop.
func NewDriver(cfg DriverConfig) (*Driver, error) {
	if cfg.Log == nil {
		return nil, errors.New("driver: log is nil")
	}
	if cfg.Store == nil {
		return nil, errors.New("driver: store is nil")
	}
	if cfg.Escrow == nil {
		return nil, errors.New("driver: escrow submitter is nil")
	}
	if cfg.Confirmer == nil {
		return nil, errors.New("driver: confirmer is nil")
	}
	if cfg.Signer == nil {
		return nil, errors.New("driver: signer is nil")
	}
	if cfg.SignerAddr == "" {
		return nil, errors.New("driver: signer addr is empty")
	}
	if cfg.OperatorOwnerAddr == "" {
		return nil, errors.New("driver: operator owner addr is empty")
	}
	if cfg.OperatorID == 0 {
		return nil, errors.New("driver: operator id is zero")
	}
	if cfg.NodeID == 0 {
		return nil, errors.New("driver: node id is zero")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 5
	}
	if cfg.RetryDelay == 0 {
		cfg.RetryDelay = 30 * time.Second
	}
	if cfg.ConfirmationTimeout <= 0 {
		cfg.ConfirmationTimeout = 30 * time.Second
	}
	if cfg.ConfirmationPollInterval <= 0 {
		cfg.ConfirmationPollInterval = 500 * time.Millisecond
	}
	if cfg.LapseGraceSeconds <= 0 {
		cfg.LapseGraceSeconds = 5 * time.Minute
	}
	if cfg.MaxLapseAttempts <= 0 {
		cfg.MaxLapseAttempts = 5
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Driver{
		cfg:     cfg,
		done:    make(chan struct{}),
		nudgeCh: make(chan struct{}, 1),
	}, nil
}

// Nudge wakes the driver's run loop so drainReady happens now
// instead of on the next PollInterval tick. Non-blocking: if a
// wake-up is already pending, additional nudges collapse — the
// drain loop handles bursts by claiming entries until ErrNoneDue.
func (d *Driver) Nudge() {
	select {
	case d.nudgeCh <- struct{}{}:
	default:
	}
}

// Start launches the driver's goroutine. Returns immediately. Call
// Stop (or cancel ctx) to tear down gracefully — the goroutine
// finishes its current tick, closes the done channel, and Stop
// returns once that completes.
//
// A second Start is a no-op; callers that need restart semantics
// should construct a fresh Driver.
func (d *Driver) Start(ctx context.Context) {
	// CAS before the spawn, so an observer that reads started==true is
	// guaranteed run is spawned (or about to be) and its unconditional
	// `defer close(d.done)` will fire — Stop can safely wait. An
	// observer that reads false is guaranteed run was never spawned,
	// so there is nothing to wait for. Neither case can hang.
	//
	// The remaining race is benign but worth naming: a Stop concurrent
	// with the FIRST Start can read false and return while run then
	// launches, leaving a worker alive past teardown. main.go can't hit
	// it (single goroutine, and the teardown cancels driverCtx before
	// calling Stop, so a late run exits on its first select), but don't
	// read this as a general-purpose concurrent-safe pair.
	if !d.started.CompareAndSwap(false, true) {
		return
	}
	go d.run(ctx)
}

// Stop blocks until the driver's goroutine exits. Use with a
// context that's already being cancelled (or a derived one with a
// short timeout) so Stop completes bounded.
//
// Safe to call without a prior Start — returns immediately. main.go's
// deferred teardown runs on every exit path, including ones that
// return between NewDriver and Start (a Recover failure), and without
// this guard those would block forever on a channel nothing closes.
func (d *Driver) Stop() {
	if !d.started.Load() {
		return
	}
	<-d.done
}

// run is the loop. Wakes on three signals:
//
//  1. ctx.Done — exits.
//  2. ticker.C — the PollInterval heartbeat. Kept mainly as a
//     retry/recovery safety net (MarkFailedRetry flips entries back
//     to served; startup-recovery rescans) since Nudge covers the
//     happy path.
//  3. nudgeCh — the server calls Nudge right after MarkServed so
//     Settle submits immediately instead of waiting up to
//     PollInterval.
//
// Both wake paths call drainReady, which claims entries until
// ErrNoneDue — bursts of receipts drain fully without waiting
// additional tick intervals.
func (d *Driver) run(ctx context.Context) {
	defer close(d.done)

	ticker := time.NewTicker(d.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.drainReady(ctx)
			d.drainLapseReady(ctx)
		case <-d.nudgeCh:
			d.drainReady(ctx)
		}
	}
}

// drainReady processes every entry currently due, one at a time,
// until ClaimNextDue reports none remain. Burst-safe: a single
// nudge can process multiple MarkServed'd entries without waiting
// for additional wake-ups.
func (d *Driver) drainReady(ctx context.Context) {
	for {
		if err := ctx.Err(); err != nil {
			return
		}
		entry, err := d.cfg.Store.ClaimNextDue(ctx, d.cfg.Now())
		if errors.Is(err, ErrNoneDue) {
			return
		}
		if err != nil {
			d.cfg.Log.Warn("settlement: claim failed", slog.Any("err", err))
			return
		}
		d.submitAndRecord(ctx, entry)
	}
}

// tickOnce processes a single entry (if any). Exposed for tests so
// they can drive a single tick without wall-clock racing the
// ticker.
func (d *Driver) tickOnce(ctx context.Context) {
	now := d.cfg.Now()
	entry, err := d.cfg.Store.ClaimNextDue(ctx, now)
	if errors.Is(err, ErrNoneDue) {
		return
	}
	if err != nil {
		d.cfg.Log.Warn("settlement: claim failed", slog.Any("err", err))
		return
	}
	d.submitAndRecord(ctx, entry)
}

// submitAndRecord does the outbound escrow.Settle call for an
// entry that ClaimNextDue has just flipped to settling. Any error
// path returns the entry to served (with the attempt counter
// bumped) if there's retry budget left, or marks it terminally
// failed otherwise.
func (d *Driver) submitAndRecord(ctx context.Context, entry Entry) {
	r := entry.Receipt
	if r == nil {
		// Should never happen — MarkServed requires a non-nil receipt.
		// Fail loud and mark terminal so the entry doesn't spin.
		d.cfg.Log.Error("settlement: entry has nil receipt", slog.String("ticket_id", entry.TicketID))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, errors.New("nil receipt"), d.cfg.Now())
		return
	}

	ticketIDRaw, err := decodeTicketID(r.TicketID)
	if err != nil {
		d.cfg.Log.Error("settlement: bad ticket id",
			slog.String("ticket_id", r.TicketID),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, d.cfg.Now())
		return
	}
	digest := ticket.ReceiptSigDigest(r)

	// Pre-flight box check: in the consensus-verified design the proxy
	// normally broadcasts an atomic settle group within seconds of
	// receipt delivery, finalizing the ticket before our watchdog
	// delay elapses. Submitting our own standalone settle against an
	// already-deleted box would just round-trip to algod and revert
	// with `ticket not found`. Skip and mark settled when we observe
	// the box is gone.
	//
	// When a StateReader is wired we use it (not the existence-only
	// BoxChecker) so we can also detect StatusFrozen — a payer-protested
	// ticket whose box is still present but for which settle() will
	// always revert with "ticket not settleable". Catching that here
	// avoids paying a doomed txn fee and routes the entry straight to
	// handleFrozen's terminal transition.
	if d.cfg.StateReader != nil {
		rec, err := d.cfg.StateReader.ReadTicketBox(ctx, ticketIDRaw)
		switch {
		case err != nil:
			d.cfg.Log.Warn("settlement: pre-flight state read failed; falling through to submit",
				slog.String("ticket_id", entry.TicketID),
				slog.Any("err", err))
		case rec == nil:
			d.cfg.Log.Debug("settlement: ticket box already finalized (proxy atomic settle); skipping submit",
				slog.String("ticket_id", entry.TicketID))
			d.markExternallyFinalized(ctx, entry, r)
			return
		case rec.Status == escrow.StatusFrozen:
			d.handleFrozen(ctx, entry, rec, fmt.Errorf("pre-flight: %w", escrow.ErrTicketNotSettleable))
			return
		default:
			// Live ticket box: stamp the open-time fee snapshot onto the
			// in-memory entry so settledPayerRefund's fallback is
			// authoritative. Free — it reuses this pre-flight read and runs
			// on the driver goroutine, off any serve-path inflight slot. The
			// proxy-atomic-settle path (rec == nil above) can't reach this,
			// but there the inner-txn read is the authoritative source.
			entry.FeeBps, entry.DiscountBps = rec.FeeBps, rec.DiscountBps
		}
	} else if d.cfg.BoxChecker != nil {
		exists, err := d.cfg.BoxChecker.TicketBoxExists(ctx, ticketIDRaw)
		if err != nil {
			d.cfg.Log.Warn("settlement: pre-flight box check failed; falling through to submit",
				slog.String("ticket_id", entry.TicketID),
				slog.Any("err", err))
		} else if !exists {
			d.cfg.Log.Debug("settlement: ticket box already finalized (proxy atomic settle); skipping submit",
				slog.String("ticket_id", entry.TicketID))
			d.markExternallyFinalized(ctx, entry, r)
			return
		}
	}

	// settle() in the new design no longer takes a receipt sig — the
	// operator's Algorand-consensus signature on the txn body
	// authenticates the args. The off-chain receipt sig (r.Sig) is
	// still kept for protest evidence and audit, but the contract
	// doesn't consume it on settle. See
	// SPEC.md "Operator authentication".
	d.cfg.Log.Info("settlement: signing settle txn", slog.String("ticket_id", entry.TicketID), slog.String("signer", d.cfg.SignerAddr))
	res, err := d.cfg.Escrow.ComposeSettleStandalone(ctx, escrow.SettleArgs{
		TicketIDRaw:        ticketIDRaw,
		AmountCharged:      r.AmountCharged,
		MaxPrice:           entry.MaxPrice,
		ReceiptDigest:      digest,
		TtftMs:             r.TtftMs,
		DecodeMs:           r.DecodeMs,
		InputCount:         r.ActualInputCount,
		OutputCount:        r.ActualOutputCount,
		OutputUsageType:    uint64(r.OutputUsageType),
		AuxOutputUsageType: uint64(r.AuxOutputUsageType),
		AuxOutputCount:     r.AuxOutputCount,
		AsOperator:         true, // node's settlement driver is always the operator side
		PayerAddr:          entry.PayerAddr,
		GrantID:            entry.GrantID,
		OperatorOwnerAddr:  d.cfg.OperatorOwnerAddr,
		OperatorID:         d.cfg.OperatorID,
		NodeID:             d.cfg.NodeID,
	}, d.cfg.Signer, d.cfg.SignerAddr)
	if err != nil {
		// Distinguish terminal-on-its-face errors (the contract has
		// rejected because there's no ticket box on chain — almost
		// always means the payer's open() was observed in the mempool
		// but never confirmed, e.g. balance shifted between admission
		// and block-production) from transient algod/network errors.
		// Retrying a terminal error wastes the entire MaxAttempts
		// budget (~2.5min default) before the operator sees the real
		// signal in the logs; fail fast and loud instead.
		if isTerminalSettleError(err) {
			switch {
			case errors.Is(err, escrow.ErrSettleAfterRefundDeadline):
				// Settle window has closed (expiresAt + grace passed). The
				// box now belongs to refundInactive (or settleLapsed if the
				// operator had previously gotten a claim in — but that
				// path goes through pending_lapse, not back through
				// submitAndRecord). Failing fast here surfaces the
				// deadline-miss — almost always a node-outage or
				// settlement-driver-stall signal — instead of hiding it
				// behind 5 retries.
				d.cfg.Log.Error("settlement: settle missed refund deadline; giving up (box left for refundInactive by payer or watcher)",
					slog.String("ticket_id", entry.TicketID),
					slog.Time("expires_at", entry.ExpiresAt),
					slog.Any("err", err))
				_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, d.cfg.Now())
			case errors.Is(err, escrow.ErrTicketNotFound):
				// In the consensus-verified design, `ticket not found`
				// post-submit is dominantly the proxy-finalized case:
				// the payer broadcast the atomic settle group between
				// our pre-flight box check (or its absence) and our
				// own submit. The ticket was settled — just not by us.
				// Mark settled with the receipt's amount as the
				// authoritative record so ledger reconciliation lines
				// up with on-chain.
				//
				// The legacy interpretation ("open never confirmed")
				// is now rare: open() is operator-signed in the new
				// flow, so a balance-shift after admission is the only
				// way an admitted open() can fail to confirm — and
				// that requires the operator's account, not the
				// payer's, which the operator controls. Treat this
				// case the same way: ledger says settled, balance
				// reconciliation will surface a real "no funds
				// arrived" anomaly if it actually happened.
				d.cfg.Log.Info("settlement: ticket already finalized externally (proxy atomic settle is the typical cause); marking settled",
					slog.String("ticket_id", entry.TicketID))
				d.markExternallyFinalized(ctx, entry, r)
			case errors.Is(err, escrow.ErrTicketNotSettleable):
				// The contract has rejected settle() because the
				// ticket isn't in OPEN or PENDING_SETTLE — in practice
				// this is a payer protest that landed between our
				// pre-flight read (if any) and our own submit. Only the
				// protocol admin's resolveFrozen leaves FROZEN, so
				// retrying just burns fees and the attempt budget.
				// Route through handleFrozen so the operator sees the
				// same loud signal and ledger row the lapse path
				// produces.
				d.handleFrozen(ctx, entry, nil, err)
			default:
				d.cfg.Log.Error("settlement: terminal settle error; giving up",
					slog.String("ticket_id", entry.TicketID),
					slog.Any("err", err))
				_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, d.cfg.Now())
			}
			return
		}
		d.handleSubmitError(ctx, entry, err)
		return
	}
	if err := d.cfg.Store.MarkSettling(ctx, entry.TicketID, res.TxID, d.cfg.OperatorOwnerAddr, d.cfg.Now()); err != nil {
		// Non-fatal: the txn is on its way and the retry path won't
		// re-claim the entry (it's already in settling status). Logging
		// is the best we can do — the confirmation poll below still
		// runs and can still drive the terminal transition.
		d.cfg.Log.Warn("settlement: record txid failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
	}

	// Wait for on-chain confirmation before flipping to terminal
	// StatusSettled. A submit-success alone is not enough — the pool
	// can still evict a recently-admitted txn, or a node-side algod
	// outage between submit and our first poll could let us flip to
	// "settled" before the txn has actually confirmed.
	if err := d.waitForConfirmation(ctx, res.TxID); err != nil {
		d.cfg.Log.Warn("settlement: confirmation failed, will retry",
			slog.String("ticket_id", entry.TicketID),
			slog.String("settle_txid", res.TxID),
			slog.Any("err", err))
		// entry is already post-claim: both stores increment Attempts inside
		// ClaimNextDue and return the updated row, and nothing between there
		// and here touches it. There is no counter to refresh.
		d.handleSubmitError(ctx, entry, fmt.Errorf("confirmation: %w", err))
		return
	}

	now := d.cfg.Now()

	// Check whether the ticket box still exists on-chain. If it was
	// deleted our settle call was the second co-sign and finalized the
	// ticket — mark settled. If the box is still there we were the
	// first caller (ticket is STATUS_PENDING_SETTLE) and we need to
	// wait for the proxy's ack or call settleLapsed after the deadline.
	// When BoxChecker is nil (tests / lapse path disabled) skip the
	// check and go straight to settled.
	if d.cfg.BoxChecker != nil {
		exists, boxErr := d.cfg.BoxChecker.TicketBoxExists(ctx, ticketIDRaw)
		if boxErr != nil {
			// Treat as "exists" — conservative, safe to try settleLapsed
			// later even if it turns out the proxy already acked.
			d.cfg.Log.Warn("settlement: box-check failed, treating as pending lapse",
				slog.String("ticket_id", entry.TicketID),
				slog.Any("err", boxErr))
			exists = true
		}
		if exists {
			lapseDeadline := lapseDeadlineFor(entry.ExpiresAt, d.cfg.LapseGraceSeconds, now)
			if err := d.cfg.Store.MarkPendingLapse(ctx, entry.TicketID, lapseDeadline, now); err != nil {
				d.cfg.Log.Warn("settlement: mark pending lapse failed",
					slog.String("ticket_id", entry.TicketID),
					slog.Any("err", err))
			} else {
				d.cfg.Log.Info("settlement: operator settle confirmed; awaiting proxy ack or lapse",
					slog.String("ticket_id", entry.TicketID),
					slog.String("settle_txid", res.TxID),
					slog.Time("lapse_deadline", lapseDeadline))
			}
			return
		}
	}

	// Box is gone: our settle was the second co-sign and ran
	// finalizeSettlement, which bumped both revenue-ring boxes.
	d.cfg.SettleDay.Observe(entry.ServedAt)

	if err := d.cfg.Store.MarkSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry, res.TxID), now); err != nil {
		d.cfg.Log.Warn("settlement: mark settled failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
		return
	}
	d.cfg.Log.Info("settlement: settle confirmed",
		slog.String("ticket_id", entry.TicketID),
		slog.String("settle_txid", res.TxID),
		slog.Uint64("amount_microalgos", r.AmountCharged))
}

// waitForConfirmation polls the confirmer for the given txid until it
// reports ConfirmedRound > 0, or until ConfirmationTimeout elapses, or
// until ctx is cancelled. The initial poll runs immediately — the txn
// may already be confirmed by the time submitAndRecord reaches us.
//
// Any confirmer error (404 "not in pool", 5xx, network) fails the wait
// and routes the entry through handleSubmitError. The retry budget and
// NotBefore gate prevent a tight loop on a persistently-misbehaving
// confirmer.
// markExternallyFinalized records a ledger entry as settled by some
// finalization path other than this driver's own settle submit —
// almost always the proxy's atomic settle group (which deletes the
// ticket box without our involvement). Stamps:
//
//   - OperatorAddr: we know it (cfg.OperatorOwnerAddr).
//   - SettleTxID: the operator-side gtxn[0] txid stamped at
//     MarkServed time (the node composed gtxn[0] for the X-Zs-
//     Settle-Group header / zs-settle-group SSE frame, so the
//     canonical bytes — and therefore the txid — are known
//     up-front; signature has no effect on txid). Preserved here
//     so reconciliation queries can find the on-chain group via
//     algod's group lookup. Empty when the atomic settle group
//     wasn't composed at MarkServed time (escrow disabled, no
//     payerAddr, compose error).
//   - PayerRefund: the exact USDC refund read from the finalizing
//     gtxn[1] (payer-ack) inner transactions, falling back to the
//     headroom estimate when that read is unavailable.
func (d *Driver) markExternallyFinalized(ctx context.Context, entry Entry, _ *ticket.UsageReceipt) {
	now := d.cfg.Now()
	// A missing box means SOMETHING deleted the ticket, and only a settle
	// finalize bumps the revenue-ring boxes — refundInactive deletes the box and
	// bumps nothing. Advancing the day tracker on a refund would push it AHEAD
	// of the boxes, which shrinks the next settle group's computed ring gap and
	// under-funds its op-ups.
	//
	// The contract gates refundInactive on latestTimestamp > expiresAt +
	// settlementGraceSeconds, so a box that vanished while the ticket is still
	// short of its bare expiry can only have been finalized. Compare against
	// ExpiresAt rather than the lapse deadline: the node's configured grace may
	// exceed the contract's, which would push this window past the point where
	// a refund became possible. A zero ExpiresAt means we never learned it, so
	// fail closed and skip.
	//
	// On a healthy node the payer acks within seconds of receipt delivery, far
	// inside expiry, so this is what keeps the tracker warm.
	if !entry.ExpiresAt.IsZero() && now.Before(entry.ExpiresAt) {
		d.cfg.SettleDay.Observe(entry.ServedAt)
	}
	// entry.SettleTxID was eagerly stamped at MarkServed time. The
	// status guard on MarkSettling requires status == settling, which
	// ClaimNextDue already transitioned us to.
	if err := d.cfg.Store.MarkSettling(ctx, entry.TicketID, entry.SettleTxID, d.cfg.OperatorOwnerAddr, now); err != nil {
		d.cfg.Log.Warn("settlement: mark-settling (externally-finalized) failed; operator_addr / settle_tx_id may be incomplete",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
	}
	// The atomic group's payer-ack (gtxn[1], entry.AckTxID) is what fired the
	// disbursement inners, so settledPayerRefund reads the exact on-chain refund
	// from it; the headroom estimate is only the fallback when it can't.
	payerRefund := d.settledPayerRefund(ctx, entry)
	if err := d.cfg.Store.MarkSettled(ctx, entry.TicketID, payerRefund, now); err != nil {
		d.cfg.Log.Warn("settlement: mark-settled (externally-finalized) failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
	}
}

func (d *Driver) waitForConfirmation(ctx context.Context, txid string) error {
	ctx, cancel := context.WithTimeout(ctx, d.cfg.ConfirmationTimeout)
	defer cancel()

	ticker := time.NewTicker(d.cfg.ConfirmationPollInterval)
	defer ticker.Stop()

	for {
		info, err := d.cfg.Confirmer.PendingTransactionInformation(ctx, txid)
		if err != nil {
			return fmt.Errorf("pending-tx-info: %w", err)
		}
		if info.ConfirmedRound > 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("awaiting confirmation: %w", ctx.Err())
		case <-ticker.C:
		}
	}
}

// Recover reconciles any entries left in StatusSettling from a prior
// process with the chain. Called at startup (by main.go, after the
// driver is constructed but before Start). For each settling entry
// with a recorded settle txid, it polls the confirmer once:
//
//   - confirmed → flip to StatusSettled (happy path: crash happened
//     between submit and MarkSettled, but the chain made the txn
//     durable for us).
//   - not confirmed / confirmer error → flip back to StatusServed so
//     drainReady re-attempts submission. A duplicate-submit against
//     the escrow contract is rejected by the on-chain state check,
//     which surfaces as a normal settle error and gets routed through
//     handleSubmitError's attempt budget.
//
// An entry in settling with no SettleTxID recorded is a paranoid
// impossibility (MarkSettling is the only path that sets the status),
// but defensively flipped back to served in case a future store impl
// ever lands in that state.
func (d *Driver) Recover(ctx context.Context) error {
	now := d.cfg.Now()

	// Recover settling entries: check if the settle txn confirmed, then
	// do the box-existence check (same as submitAndRecord) so entries
	// that confirmed before a crash are routed correctly to settled or
	// pending_lapse.
	entries, err := d.cfg.Store.ListByStatus(ctx, StatusSettling)
	if err != nil {
		return fmt.Errorf("list settling entries: %w", err)
	}
	if len(entries) > 0 {
		d.cfg.Log.Info("settlement: recovering settling entries", slog.Int("count", len(entries)))
	}
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.SettleTxID == "" {
			d.cfg.Log.Warn("settlement: recover found settling entry with no txid",
				slog.String("ticket_id", e.TicketID))
			_ = d.cfg.Store.MarkFailedRetry(ctx, e.TicketID, errors.New("recover: no settle txid"), now, now)
			continue
		}
		info, err := d.cfg.Confirmer.PendingTransactionInformation(ctx, e.SettleTxID)
		if err != nil || info.ConfirmedRound == 0 {
			cause := err
			if cause == nil {
				cause = errors.New("not confirmed")
			}
			d.cfg.Log.Warn("settlement: recover found unconfirmed entry, retrying",
				slog.String("ticket_id", e.TicketID),
				slog.String("settle_txid", e.SettleTxID),
				slog.Any("err", cause))
			_ = d.cfg.Store.MarkFailedRetry(ctx, e.TicketID, cause, now, now)
			continue
		}
		// Settle txn confirmed — apply the same box-check logic as submitAndRecord.
		if d.cfg.BoxChecker != nil {
			ticketIDRaw, decErr := decodeTicketID(e.TicketID)
			if decErr == nil {
				exists, boxErr := d.cfg.BoxChecker.TicketBoxExists(ctx, ticketIDRaw)
				if boxErr != nil {
					exists = true // conservative: try lapse later
				}
				if exists {
					lapseDeadline := lapseDeadlineFor(e.ExpiresAt, d.cfg.LapseGraceSeconds, now)
					if lErr := d.cfg.Store.MarkPendingLapse(ctx, e.TicketID, lapseDeadline, now); lErr != nil {
						d.cfg.Log.Warn("settlement: recover mark pending lapse failed",
							slog.String("ticket_id", e.TicketID),
							slog.Any("err", lErr))
					} else {
						d.cfg.Log.Info("settlement: recovered to pending_lapse",
							slog.String("ticket_id", e.TicketID))
					}
					continue
				}
			}
		}
		if err := d.cfg.Store.MarkSettled(ctx, e.TicketID, d.settledPayerRefund(ctx, e), now); err != nil {
			d.cfg.Log.Warn("settlement: recover mark settled failed",
				slog.String("ticket_id", e.TicketID),
				slog.Any("err", err))
			continue
		}
		d.cfg.Log.Info("settlement: recovered to settled",
			slog.String("ticket_id", e.TicketID),
			slog.String("settle_txid", e.SettleTxID))
	}

	// Recover lapse_settling entries: same pattern — check whether the
	// lapse txn confirmed; if so mark lapse settled, otherwise retry.
	lapseEntries, err := d.cfg.Store.ListByStatus(ctx, StatusLapseSettling)
	if err != nil {
		return fmt.Errorf("list lapse_settling entries: %w", err)
	}
	if len(lapseEntries) > 0 {
		d.cfg.Log.Info("settlement: recovering lapse_settling entries", slog.Int("count", len(lapseEntries)))
	}
	for _, e := range lapseEntries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if e.LapseTxID == "" {
			d.cfg.Log.Warn("settlement: recover found lapse_settling entry with no txid",
				slog.String("ticket_id", e.TicketID))
			_ = d.cfg.Store.MarkLapseFailedRetry(ctx, e.TicketID, errors.New("recover: no lapse txid"), now, now)
			continue
		}
		info, err := d.cfg.Confirmer.PendingTransactionInformation(ctx, e.LapseTxID)
		if err != nil || info.ConfirmedRound == 0 {
			cause := err
			if cause == nil {
				cause = errors.New("not confirmed")
			}
			d.cfg.Log.Warn("settlement: recover found unconfirmed lapse entry, retrying",
				slog.String("ticket_id", e.TicketID),
				slog.String("lapse_txid", e.LapseTxID),
				slog.Any("err", cause))
			_ = d.cfg.Store.MarkLapseFailedRetry(ctx, e.TicketID, cause, now, now)
			continue
		}
		if err := d.cfg.Store.MarkLapseSettled(ctx, e.TicketID, d.settledPayerRefund(ctx, e), now); err != nil {
			d.cfg.Log.Warn("settlement: recover mark lapse settled failed",
				slog.String("ticket_id", e.TicketID),
				slog.Any("err", err))
			continue
		}
		d.cfg.Log.Info("settlement: recovered lapse to settled",
			slog.String("ticket_id", e.TicketID),
			slog.String("lapse_txid", e.LapseTxID))
	}
	return nil
}

// drainLapseReady processes every pending_lapse entry whose lapse deadline
// has passed. Called from the PollInterval ticker (not nudge — lapse entries
// are not time-critical at the millisecond scale).
func (d *Driver) drainLapseReady(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		entry, err := d.cfg.Store.ClaimNextLapseDue(ctx, d.cfg.Now())
		if errors.Is(err, ErrNoneDue) {
			return
		}
		if err != nil {
			d.cfg.Log.Warn("settlement: lapse claim failed", slog.Any("err", err))
			return
		}
		d.submitLapseAndRecord(ctx, entry)
	}
}

// submitLapseAndRecord submits a settleLapsed call for an entry that
// ClaimNextLapseDue has just flipped to lapse_settling.
func (d *Driver) submitLapseAndRecord(ctx context.Context, entry Entry) {
	ticketIDRaw, err := decodeTicketID(entry.TicketID)
	if err != nil {
		d.cfg.Log.Error("settlement: lapse bad ticket id",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, d.cfg.Now())
		return
	}

	res, err := d.cfg.Escrow.ComposeSettleLapsed(ctx, escrow.SettleLapsedArgs{
		TicketIDRaw:       ticketIDRaw,
		OperatorID:        d.cfg.OperatorID,
		NodeID:            d.cfg.NodeID,
		OperatorOwnerAddr: d.cfg.OperatorOwnerAddr,
		PayerAddr:         entry.PayerAddr,
		GrantID:           entry.GrantID,
	}, d.cfg.Signer, d.cfg.SignerAddr)
	if err != nil {
		d.handleLapseError(ctx, entry, err)
		return
	}

	now := d.cfg.Now()
	if err := d.cfg.Store.MarkLapseSettling(ctx, entry.TicketID, res.TxID, now); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse settling failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
	}

	if err := d.waitForConfirmation(ctx, res.TxID); err != nil {
		d.handleLapseUnconfirmed(ctx, entry, res.TxID, fmt.Errorf("lapse confirmation: %w", err))
		return
	}

	// settleLapsed finalizes, so both revenue-ring boxes were bumped.
	d.cfg.SettleDay.Observe(entry.ServedAt)

	if err := d.cfg.Store.MarkLapseSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry, res.TxID), d.cfg.Now()); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse settled failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
		return
	}
	d.cfg.Log.Info("settlement: settleLapsed confirmed",
		slog.String("ticket_id", entry.TicketID),
		slog.String("lapse_txid", res.TxID))
}

// The two benign lapse retry classes — a contract timing rejection and a
// submitted-but-unconfirmed settleLapsed — are retried every RetryDelay and
// deliberately forever; see MarkLapseTooEarlyRetry for why capping them is the
// worse trade. This rate-limits the resulting operations signal to an ERROR
// every Nth occurrence rather than flooding on every retry. It is the ONLY
// alarm for a condition that never resolves on its own, which is why both
// counters are cumulative: reset one on an unrelated failure and a blip
// arriving more often than this interval silences the alarm for good.
const LapseBenignRetryErrorEvery = 10

// handleLapseError decides how to route a ComposeSettleLapsed failure.
// Contract rejections that mean "the ticket is already resolved" are
// treated as success (the proxy acked first), so we mark lapse settled
// and move on. Transient errors retry up to MaxLapseAttempts.
//
// A "ticket not pending settle" revert is special: the box still exists
// but state is no longer STATUS_PENDING_SETTLE, which is almost always
// STATUS_FROZEN — the payer responded with a disagreeing settle or a
// protest, and the protocol admin's resolveFrozen now owns the escrow. That
// is logged at ERROR and recorded `failed`, never "already resolved": nothing
// has been paid out yet.
//
// The four contract cases are matched with errors.Is, exactly as the settle
// twin's isTerminalSettleError does — never on the error text. The escrow
// client resolves algod's "assert failed pc=NNN" in the program the app runs
// into these sentinels, and each one lands in a different terminal state here,
// so a match that silently stops firing turns a permanent revert into a
// transient retry, burns the lapse budget, and writes a terminal `failed` row
// for a ticket that settled correctly.
func (d *Driver) handleLapseError(ctx context.Context, entry Entry, err error) {
	now := d.cfg.Now()

	// A revert we could not name is still a revert, so say so distinctly: either
	// the app runs a contract version this binary doesn't know, which upgrading
	// the node or the app resolves and waiting doesn't, or algod failed to return
	// the app. It is said before any routing, the give-up branch included: the
	// terminal `failed` row is the one an operator investigates, so that is the
	// attempt that can least afford to lose the diagnosis.
	if revert, ok := errors.AsType[*escrow.ApprovalError](err); ok && revert.Message == "" {
		d.cfg.Log.Warn("settlement: lapse reverted for an unrecognized reason; check that algod is reachable and that this release supports the deployed escrow app",
			slog.String("ticket_id", entry.TicketID),
			slog.Uint64("revert_pc", revert.PC),
			slog.Any("err", err))
		if cause := d.lapseRevertFromBox(ctx, entry, now); cause != nil {
			err = fmt.Errorf("%w: %w", cause, err)
		}
	}

	switch {
	// Clean ack path: the payer's settle was the second co-signer and
	// the contract deleted the box, so settleLapsed reverts on the
	// ticket-existence check.
	case errors.Is(err, escrow.ErrTicketNotFound):
		d.cfg.Log.Info("settlement: lapse not needed (ticket already resolved)",
			slog.String("ticket_id", entry.TicketID))
		_ = d.cfg.Store.MarkLapseSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry), now)
		return

	// pendingBy != OPERATOR on the box — impossible for an entry the driver
	// itself put into pending_lapse, but treat it defensively as resolved.
	case errors.Is(err, escrow.ErrOnlyOperatorClaimsCanLapse):
		d.cfg.Log.Info("settlement: lapse not needed (ticket not operator-pending)",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkLapseSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry), now)
		return

	// Box still present, state moved on. Read it to distinguish STATUS_FROZEN
	// (disagreement, needs ops) from any other non-pending state. Without a
	// StateReader we can't tell them apart and fall back to the old "already
	// resolved" behavior.
	case errors.Is(err, escrow.ErrTicketNotPendingSettle):
		d.handleLapseNotPending(ctx, entry, err, now)
		return

	// The contract's deadline is ahead of ours. Ask the box for the real one
	// rather than guessing again.
	case errors.Is(err, escrow.ErrTooEarlyToLapseSettle):
		d.handleLapseTooEarly(ctx, entry, err, now)
		return
	}

	// Retrying anything else is a guess, but the only safe one, since we can't
	// prove it's permanent. The budget stops it spinning forever.
	d.retryLapseOrGiveUp(ctx, entry, err, now)
}

// lapseRevertFromBox is the revert settleLapsed meets on the ticket as its box
// stands, or nil when the box names none or can't be read. It is asked only
// about a revert that has no name of its own. The name rests on a read of the
// app, and without this a few failed reads would spend the lapse budget and
// end a ticket that settled, or one that froze, as an unexplained `failed` row.
func (d *Driver) lapseRevertFromBox(ctx context.Context, entry Entry, now time.Time) error {
	if d.cfg.StateReader == nil {
		return nil
	}
	ticketIDRaw, err := decodeTicketID(entry.TicketID)
	if err != nil {
		return nil
	}
	rec, err := d.cfg.StateReader.ReadTicketBox(ctx, ticketIDRaw)
	switch {
	case err != nil:
		return nil
	case rec == nil:
		return escrow.ErrTicketNotFound
	case rec.Status == escrow.StatusFrozen:
		return escrow.ErrTicketNotPendingSettle
	case rec.Status == escrow.StatusPendingSettle && escrow.Classify(rec, now) == escrow.VerdictWait:
		return escrow.ErrTooEarlyToLapseSettle
	}
	return nil
}

// retryLapseOrGiveUp is the budgeted lapse retry. LapseAttempts is the budget
// for exactly this exit — the two benign classes hand their attempt back — so a
// run of timing or confirmation retries can't push a genuine failure over the
// cap.
func (d *Driver) retryLapseOrGiveUp(ctx context.Context, entry Entry, err error, now time.Time) {
	if d.cfg.MaxLapseAttempts > 0 && entry.LapseAttempts >= d.cfg.MaxLapseAttempts {
		d.cfg.Log.Error("settlement: lapse giving up",
			slog.String("ticket_id", entry.TicketID),
			slog.Int("lapse_attempts", entry.LapseAttempts),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, now)
		return
	}
	d.cfg.Log.Warn("settlement: lapse submit failed, retrying",
		slog.String("ticket_id", entry.TicketID),
		slog.Int("lapse_attempt", entry.LapseAttempts),
		slog.Any("err", err))
	_ = d.cfg.Store.MarkLapseFailedRetry(ctx, entry.TicketID, err, now, now.Add(d.cfg.RetryDelay))
}

// lapseSkewBuffer pads a lapse retry past the deadline it is waiting on. The
// contract compares against the block timestamp, and escrow.TicketRecord's
// SettlementDeadline godoc puts the skew between that and a local clock on the
// caller — so scheduling exactly at D would re-reject on any positive skew.
const lapseSkewBuffer = 30 * time.Second

// handleLapseTooEarly routes a contract timing rejection onto the deadline the
// CHAIN reports rather than the one the driver estimated.
//
// The driver's LapseDeadline is a local estimate: lapseDeadlineFor computes
// expiresAt + the configured LapseGraceSeconds, while the box carries the
// authoritative D = expires_at + settlement_grace_seconds — which an admin can
// rotate out from under a node's config, and which TicketRecord's own godoc
// calls authoritative over any recomputed value. When the two disagree the old
// behavior could not converge: entry.LapseDeadline is by definition already in
// the past at claim time, so the retry floor collapsed to now+buffer and the
// entry re-guessed the same wrong deadline every RetryDelay until an operator
// noticed the escalating ERROR. Reading the box once reschedules onto the real
// deadline, so the normal case converges in a single retry and the ERROR goes
// back to meaning something is genuinely wrong.
//
// Every read failure falls open onto the old fixed backoff — the box read is a
// scheduling hint, never a gate. StateReader is nil in tests and in any
// deployment that never wired one; the fallback is what those get.
func (d *Driver) handleLapseTooEarly(ctx context.Context, entry Entry, err error, now time.Time) {
	onChain, readErr := d.onChainLapseDeadline(ctx, entry)

	notBefore := entry.LapseDeadline.Add(lapseSkewBuffer)
	if !onChain.IsZero() {
		notBefore = onChain.Add(lapseSkewBuffer)
	}
	// Never schedule into the past or into the current tick. This is also what
	// catches an on-chain deadline that has already passed, where "too early"
	// means clock skew rather than a stale grace and there is nothing to wait
	// for beyond the buffer.
	if notBefore.Before(now.Add(lapseSkewBuffer)) {
		notBefore = now.Add(lapseSkewBuffer)
	}

	tooEarlyAttempts := entry.LapseTooEarlyAttempts + 1
	attrs := []any{
		slog.String("ticket_id", entry.TicketID),
		slog.Int("too_early_attempts", tooEarlyAttempts),
		slog.Time("retry_after", notBefore),
		slog.Any("err", err),
	}
	switch {
	case readErr != nil:
		attrs = append(attrs, slog.Any("deadline_read_err", readErr))
	case !onChain.IsZero():
		attrs = append(attrs, slog.Time("onchain_deadline", onChain))
	}
	if tooEarlyAttempts%LapseBenignRetryErrorEvery == 0 {
		d.cfg.Log.Error("settlement: lapse remains too early; check deadline/grace state", attrs...)
	} else {
		d.cfg.Log.Warn("settlement: lapse too early, will retry", attrs...)
	}

	if mErr := d.cfg.Store.MarkLapseTooEarlyRetry(ctx, entry.TicketID, err, now, notBefore, onChain); mErr != nil {
		// The store write carries the counter the ERROR escalation above keys
		// on, so a silent failure here would retire the only alarm for a
		// permanently wrong deadline.
		d.cfg.Log.Warn("settlement: mark lapse too-early retry failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", mErr))
	}
}

// onChainLapseDeadline reads the authoritative settlement deadline off the
// ticket box. A zero time means "unavailable, use the local estimate" — for no
// StateReader, an unreadable id, a read error, or an absent box. The last case
// is deliberately not special-cased: the next claim's submit reverts "ticket not
// found", which handleLapseError resolves to lapse-settled, and that is a better
// place to conclude the ticket is gone than a scheduling helper.
func (d *Driver) onChainLapseDeadline(ctx context.Context, entry Entry) (time.Time, error) {
	if d.cfg.StateReader == nil {
		return time.Time{}, nil
	}
	ticketIDRaw, err := decodeTicketID(entry.TicketID)
	if err != nil {
		return time.Time{}, err
	}
	rec, err := d.cfg.StateReader.ReadTicketBox(ctx, ticketIDRaw)
	if err != nil {
		return time.Time{}, err
	}
	if rec == nil {
		return time.Time{}, nil
	}
	return rec.SettlementDeadline(), nil
}

// handleLapseUnconfirmed routes a settleLapsed that submitted but was never
// observed to confirm. It retries WITHOUT spending the lapse budget — the
// opposite of what submitAndRecord's confirmation exit does with handleSubmitError
// on the settle path — and that divergence is deliberate on three counts.
//
// The condition is algod reachability or transaction inclusion, not a defect in
// the claim, and it holds every pending_lapse entry at once: under the shipped
// numbers (MaxLapseAttempts 5, RetryDelay 30s, ConfirmationTimeout 30s) a cap
// would turn a few minutes of flaky algod into terminal `failed` rows across the
// whole backlog. And the retry is self-healing — it submits a fresh transaction,
// and if the unobserved one actually landed the contract reverts "ticket not
// found", which handleLapseError resolves to lapse-settled. Going terminal here
// forfeits that recovery and can record `failed` for a finalized ticket.
//
// The escalating ERROR is the ops signal in place of the cap.
func (d *Driver) handleLapseUnconfirmed(ctx context.Context, entry Entry, lapseTxID string, err error) {
	now := d.cfg.Now()
	attempts := entry.LapseUnconfirmedAttempts + 1
	attrs := []any{
		slog.String("ticket_id", entry.TicketID),
		slog.String("lapse_txid", lapseTxID),
		slog.Int("unconfirmed_attempts", attempts),
		slog.Any("err", err),
	}
	if attempts%LapseBenignRetryErrorEvery == 0 {
		d.cfg.Log.Error("settlement: lapse submits but never confirms; check algod reachability", attrs...)
	} else {
		d.cfg.Log.Warn("settlement: lapse confirmation failed, will retry", attrs...)
	}
	if mErr := d.cfg.Store.MarkLapseUnconfirmedRetry(ctx, entry.TicketID, err, now, now.Add(d.cfg.RetryDelay)); mErr != nil {
		d.cfg.Log.Warn("settlement: mark lapse unconfirmed retry failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", mErr))
	}
}

// handleLapseNotPending is the "ticket not pending settle" branch of
// handleLapseError. The revert proves the box was present and out of
// PENDING_SETTLE, and FROZEN is the only state the contract moves a pending
// claim into without deleting the box — the payer's mismatched half (an SDK
// freezes a claim above its receipt) or a protest().
//
// A FROZEN ticket has paid nobody: the escrow sits locked until the protocol
// admin's resolveFrozen splits it. So it is recorded `failed` through the same
// helper the settle path uses, never `settled`, which would stamp a payer
// refund that has not happened. When the read can't confirm the state, the
// claim goes back for another budgeted attempt rather than to a terminal row
// that guesses. That retry has one blind spot: if the admin resolves the ticket
// before it, the submit reverts "ticket not found", which handleLapseError
// cannot tell from a clean payer ack and records `settled` with an estimated
// refund. resolveFrozen is a manual admin action, so the window is narrow.
func (d *Driver) handleLapseNotPending(ctx context.Context, entry Entry, err error, now time.Time) {
	if d.cfg.StateReader == nil {
		d.cfg.Log.Info("settlement: lapse not needed (ticket no longer pending; state reader not wired)",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkLapseSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry), now)
		return
	}

	ticketIDRaw, decErr := decodeTicketID(entry.TicketID)
	if decErr != nil {
		d.cfg.Log.Error("settlement: lapse diagnosis failed (bad ticket id)",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", decErr))
		_ = d.cfg.Store.MarkLapseSettled(ctx, entry.TicketID, d.settledPayerRefund(ctx, entry), now)
		return
	}

	rec, readErr := d.cfg.StateReader.ReadTicketBox(ctx, ticketIDRaw)
	if readErr != nil {
		d.cfg.Log.Warn("settlement: lapse diagnosis read failed",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("err", readErr),
			slog.Any("revert", err))
		d.retryLapseOrGiveUp(ctx, entry, err, now)
		return
	}
	if rec == nil {
		// The revert proved the box present and FROZEN, and only resolveFrozen
		// deletes a frozen box, so the admin's split is already on chain. None
		// of the txids this entry knows fired it, so any refund stamped here
		// would be the headroom estimate, not what the payer got.
		d.cfg.Log.Warn("settlement: ticket was FROZEN and the protocol admin has since resolved it; the split is on chain",
			slog.String("ticket_id", entry.TicketID),
			slog.Any("revert", err))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, fmt.Errorf("frozen, resolved by resolveFrozen: %w", err), now)
		return
	}

	if rec.Status == escrow.StatusFrozen {
		d.handleFrozen(ctx, entry, rec, err)
		return
	}
	d.cfg.Log.Warn("settlement: lapse unexpected non-pending state",
		slog.String("ticket_id", entry.TicketID),
		slog.Uint64("onchain_status", rec.Status),
		slog.Any("revert", err))
	d.retryLapseOrGiveUp(ctx, entry, err, now)
}

// lapseDeadlineFor computes expiresAt + lapse. When expiresAt is zero
// (field was unavailable at serve time) we use now + lapse so the
// driver doesn't immediately fire settleLapsed on a 1970-epoch deadline.
func lapseDeadlineFor(expiresAt time.Time, lapse time.Duration, now time.Time) time.Time {
	if expiresAt.IsZero() {
		return now.Add(lapse)
	}
	return expiresAt.Add(lapse)
}

// payerRefundFromInners reads the exact USDC refund the payer received from a
// confirmed finalizing txn's inner transactions. finalizeSettlement fires at
// most one asset-transfer inner to the payer (the USDC refund), so the first
// axfer inner whose receiver is the payer is that amount. A confirmed txn that
// fired disbursement inners but no payer axfer means the contract skipped a
// zero refund — an authoritative 0, returned with ok=true. ok=false means the
// txid couldn't answer the question (empty, undecodable payer, lookup error,
// not yet confirmed, or no inners at all — e.g. a first-half settle claim),
// and the caller should try another candidate or the headroom estimate.
//
// A refund the contract forfeited to the treasury (the payer can't hold USDC)
// has no payer axfer either, so it also reads as an authoritative 0, which is
// what the payer received.
//
// A grant's refund stays in the contract, credited back to the grant, so it is
// what the payout and the fee, the only transfers then, left of max_price. A
// transaction with neither may be a settle that charged nothing or no
// finalizer at all, and payerRefundFor is exact for the first.
func (d *Driver) payerRefundFromInners(ctx context.Context, entry Entry, txid string) (uint64, bool) {
	if txid == "" || entry.PayerAddr == "" {
		return 0, false
	}
	payer, err := types.DecodeAddress(entry.PayerAddr)
	if err != nil {
		return 0, false
	}
	info, err := d.cfg.Confirmer.PendingTransactionInformation(ctx, txid)
	if err != nil || info.ConfirmedRound == 0 {
		return 0, false
	}
	d.warnForfeitedPayout(entry.TicketID, txid, info.InnerTxns)
	if entry.GrantID != 0 {
		var paid uint64
		for _, inner := range info.InnerTxns {
			if txn := inner.Transaction.Txn; txn.Type == types.AssetTransferTx {
				paid += txn.AssetAmount
			}
		}
		return entry.MaxPrice - min(paid, entry.MaxPrice), paid > 0
	}
	for _, inner := range info.InnerTxns {
		txn := inner.Transaction.Txn
		if txn.Type == types.AssetTransferTx && txn.AssetReceiver == payer {
			return txn.AssetAmount, true
		}
	}
	// Confirmed with disbursement inners but no payer USDC axfer → the payer
	// received nothing (a zero refund, or one forfeited to the treasury).
	if len(info.InnerTxns) > 0 {
		return 0, true
	}
	return 0, false
}

// forfeitedPayoutNote is the note the escrow contract puts on an operator
// payout it sent to the treasury because the operator owner can't hold USDC
// (opted out, or frozen by the asset's freeze address).
const forfeitedPayoutNote = "undeliverable operator payout"

// warnForfeitedPayout reports a payout the contract forfeited. Nothing else
// tells the operator: the ticket settles normally and the ledger records it
// as settled, while the money went to the treasury and is not coming back.
func (d *Driver) warnForfeitedPayout(ticketID, txid string, inners []models.PendingTransactionResponse) {
	for _, inner := range inners {
		txn := inner.Transaction.Txn
		if txn.Type == types.AssetTransferTx && string(txn.Note) == forfeitedPayoutNote {
			d.cfg.Log.Warn("settlement: operator payout forfeited to the treasury; the owner address can't hold USDC (opted out or frozen)",
				slog.String("ticket_id", ticketID),
				slog.String("txid", txid),
				slog.Uint64("amount_micro_usdc", txn.AssetAmount))
		}
	}
}

// settledPayerRefund returns the payer's USDC refund for a finalized entry. It
// prefers the exact value read from the inner transactions of whichever txn
// fired the disbursements — a caller-supplied fresh txid (the driver's own
// settle / settleLapsed submit) first, then the entry's recorded finalizer
// txids (the atomic ack composed at MarkServed, the operator first-half, or the
// lapse txn). Only one of those ever fires the payer inner for a given ticket,
// so order is immaterial. Falls back to payerRefundFor when no candidate is
// confirmed — which subtracts the open-time-snapshot netFee, so it equals the
// on-chain refund. The inner-txn read stays preferred as a direct observation
// that needs no snapshot-capture assumption, and is the only authoritative
// source on the proxy-atomic-settle path (where the box is already gone before
// the driver runs, so submitAndRecord never captured a snapshot to fall on).
func (d *Driver) settledPayerRefund(ctx context.Context, entry Entry, freshTxIDs ...string) uint64 {
	for _, txid := range freshTxIDs {
		if v, ok := d.payerRefundFromInners(ctx, entry, txid); ok {
			return v
		}
	}
	for _, txid := range []string{entry.AckTxID, entry.SettleTxID, entry.LapseTxID} {
		if v, ok := d.payerRefundFromInners(ctx, entry, txid); ok {
			return v
		}
	}
	return payerRefundFor(entry)
}

// payerRefundFor is the fallback used only when the on-chain refund can't be
// read (see settledPayerRefund). Under the additive fee model the payer's debit
// is AmountCharged + netFee, so the refund is MaxPrice - AmountCharged - netFee,
// where netFee derives from the ticket's open-time fee snapshot
// (FeeBps/DiscountBps). The driver stamps that snapshot onto the entry from its
// own pre-flight box read in submitAndRecord (where the box is still present),
// so escrow.ComputeFeeBreakdown — same floor-division as the contract's
// finalizeSettlement — yields exactly what the chain disbursed: AUTHORITATIVE,
// not the old MaxPrice - AmountCharged upper bound. When the snapshot is absent
// (FeeBps == 0 — the box was already finalized by the proxy's atomic settle
// before the driver ran, so there was nothing to read), netFee is 0 and it
// degrades to that upper bound; but on that path the inner-txn read is the
// authoritative source, so the fallback fires only if that read also failed.
// Refund clamps to 0 (the contract asserts AmountCharged + netFee ≤ MaxPrice,
// so it never underflows).
func payerRefundFor(entry Entry) uint64 {
	if entry.Receipt == nil {
		return entry.MaxPrice
	}
	return escrow.ComputeFeeBreakdown(entry.Receipt.AmountCharged, entry.MaxPrice, entry.FeeBps, entry.DiscountBps).Refund
}

// isTerminalSettleError reports whether a ComposeSettle / confirmation
// error is one we know retries can't recover from. Three classifiers today:
//
//   - escrow.ErrTicketNotFound: the box doesn't exist on-chain, which
//     in turn means the payer's open() never confirmed. The payer's
//     funds are still in their account (refund_inactive isn't even
//     applicable since nothing was escrowed) and the operator's
//     compute is forfeit.
//   - escrow.ErrSettleAfterRefundDeadline: the settle window
//     (expiresAt + settlementGraceSeconds) has already passed. settle()
//     can never succeed for this box again; cleanup is the payer's
//     refundInactive (status OPEN or pending-by-PAYER) or — in the
//     rare race where the operator's prior settle confirmed but we're
//     still seeing it as served — settleLapsed via the pending_lapse
//     path. Either way, retrying settle() is wasted budget.
//   - escrow.ErrTicketNotSettleable: the contract has rejected the
//     settle because the ticket is not OPEN or PENDING_SETTLE. The only
//     non-terminal status the box can sit in is STATUS_FROZEN (payer
//     protest or settle mismatch), and the only call that accepts a
//     FROZEN ticket is the protocol admin's resolveFrozen — the operator
//     has nothing left to submit. Retrying just burns fees and the
//     attempt budget; the post-submit switch routes this case through
//     handleFrozen so operators see the FROZEN signal once.
//
// Failing fast surfaces the real signal in the logs in seconds
// instead of MaxAttempts × RetryDelay.
//
// errors.Is rather than substring-matching: the escrow client
// translates algod's "logic eval error pc=NNN" surface into typed
// sentinels, by the program the app runs (proto/go/escrow/errors.go).
// The lapse-side reverts have their own sentinels and their own
// switch in handleLapseError; none of them is terminal for settle().
func isTerminalSettleError(err error) bool {
	return errors.Is(err, escrow.ErrTicketNotFound) ||
		errors.Is(err, escrow.ErrSettleAfterRefundDeadline) ||
		errors.Is(err, escrow.ErrTicketNotSettleable)
}

// handleFrozen is the one terminal transition for a ticket observed to be
// (or just reverted as) STATUS_FROZEN, on either path:
//
//  1. Pre-flight, when StateReader sees rec.Status == StatusFrozen
//     before we ever submit — the cheaper path, no fee paid.
//  2. Post-submit, when ComposeSettleStandalone returns wrapped
//     ErrTicketNotSettleable because a protest landed in the gap
//     between our pre-flight (if any) and submit.
//  3. Lapse, when settleLapsed reverts "not pending settle" and the
//     box reads FROZEN — the usual path for a payer's over-claim freeze,
//     which answers a claim this node already posted.
//
// The row is `failed` with PayerRefund untouched (zero) because nothing has
// moved: the escrow stays locked until the protocol admin's resolveFrozen, and
// the driver never revisits the entry. One helper keeps the three sites from
// disagreeing about what a frozen ticket looks like in the ledger.
//
// rec may be nil — in the post-submit case we don't have it yet, so
// we make one best-effort StateReader read to enrich the log with
// payer/pending fields. A read failure collapses to the minimal log;
// the MarkFailed transition still happens so the entry doesn't spin.
func (d *Driver) handleFrozen(ctx context.Context, entry Entry, rec *escrow.TicketRecord, settleErr error) {
	if rec == nil && d.cfg.StateReader != nil {
		ticketIDRaw, decErr := decodeTicketID(entry.TicketID)
		if decErr == nil {
			r, _ := d.cfg.StateReader.ReadTicketBox(ctx, ticketIDRaw)
			rec = r
		}
	}
	d.logFrozen(entry, rec, settleErr)
	_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, settleErr, d.cfg.Now())
}

// logFrozen emits the structured ERROR line that signals "this ticket
// waits for the protocol admin's resolveFrozen." Emitted only from
// handleFrozen, so the settle and lapse paths give ops dashboards a
// single message to alert on. rec may be nil; when nil the on-chain
// fields are omitted.
func (d *Driver) logFrozen(entry Entry, rec *escrow.TicketRecord, settleErr error) {
	claimed := uint64(0)
	if entry.Receipt != nil {
		claimed = entry.Receipt.AmountCharged
	}
	attrs := []any{
		slog.String("ticket_id", entry.TicketID),
		slog.Uint64("node_claimed_microalgos", claimed),
	}
	if rec != nil {
		// Deliberately no payer_addr here: the payer's Algorand address is a
		// stable pseudonym a third-party log sink (see proto/go/gcplog) could
		// accumulate against. ticket_id is the correlation key for the
		// admin's resolution — it joins to the on-chain ticket box.
		attrs = append(attrs,
			slog.Uint64("onchain_pending_amount", rec.PendingAmount),
			slog.Uint64("onchain_pending_by", rec.PendingBy),
			slog.Uint64("onchain_max_price", rec.MaxPrice))
	}
	if settleErr != nil {
		attrs = append(attrs, slog.Any("revert", settleErr))
	}
	d.cfg.Log.Error("settlement: ticket FROZEN (payer disputed); awaiting the protocol admin's resolveFrozen", attrs...)
}

// handleSubmitError routes to retry vs terminal-failure based on
// the attempt budget. A real SQLite-backed store would also distinguish
// transient vs permanent algod errors here; the in-memory v1 retries
// uniformly up to MaxAttempts. On a retryable failure the entry's
// NotBefore is pushed to now+RetryDelay so drainReady can't re-pick
// the same entry within a single pass.
func (d *Driver) handleSubmitError(ctx context.Context, entry Entry, err error) {
	now := d.cfg.Now()
	if d.cfg.MaxAttempts > 0 && entry.Attempts >= d.cfg.MaxAttempts {
		d.cfg.Log.Error("settlement: giving up",
			slog.String("ticket_id", entry.TicketID),
			slog.Int("attempts", entry.Attempts),
			slog.Any("err", err))
		_ = d.cfg.Store.MarkFailed(ctx, entry.TicketID, err, now)
		return
	}
	d.cfg.Log.Warn("settlement: submit failed, retrying",
		slog.String("ticket_id", entry.TicketID),
		slog.Int("attempt", entry.Attempts),
		slog.Any("err", err))
	_ = d.cfg.Store.MarkFailedRetry(ctx, entry.TicketID, err, now, now.Add(d.cfg.RetryDelay))
}

// decodeTicketID and decodeReceiptSig are package-local shape guards.
// The receipt-signing digest is sourced from ticket.ReceiptSigDigest
// directly so on-chain and off-chain verification feed ed25519 the
// exact same 32 bytes.

func decodeTicketID(b64 string) ([]byte, error) {
	if b64 == "" {
		return nil, errors.New("ticket id is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	if len(raw) != 16 {
		return nil, fmt.Errorf("ticket id decodes to %d bytes, want 16", len(raw))
	}
	return raw, nil
}

func decodeReceiptSig(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("decode base64: %w", err)
	}
	if len(raw) != 64 {
		return nil, fmt.Errorf("receipt sig length %d, want 64", len(raw))
	}
	return raw, nil
}
