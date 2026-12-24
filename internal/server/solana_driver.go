/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/settlement"
)

// programErrBeforeDeadline is zs_escrow's BeforeDeadline, a settle_lapsed
// before the ticket's deadline on the cluster's clock.
// TestSolanaLocalnet_DriverEndsTickets pins it against the real program.
const programErrBeforeDeadline uint32 = 6012

// lapseIndex is settle_lapsed's instruction in the driver's transaction,
// after the two compute-budget instructions.
const lapseIndex = 2

// solanaOpenLandingWindow is how long after a row is served an open with no
// status may still land. The open's blockhash, read at reserve and cached up
// to 15 s, lasts 150 blocks, a minute or two even with skipped slots, and the
// reserve came at most zs.ticket_ttl before the work. Past it a missing
// ticket account and an open with no status mean the open never landed.
const solanaOpenLandingWindow = 5 * time.Minute

// solanaLapseSkew pads the lapse past the ticket's deadline: the program
// compares against the cluster's clock, which can lag this one.
const solanaLapseSkew = 30 * time.Second

// solanaEndingLandTimeout caps how long the driver, which drains one row at
// a time, follows an ending to confirmed. The ending's blockhash lasts a
// minute or two; one that lands after the cap is found on the next attempt's
// read of the ticket.
const solanaEndingLandTimeout = 60 * time.Second

// SolanaDriverConfig carries a SolanaDriver's budgets, the Algorand
// driver's (settlement.DriverConfig). A zero field takes NewSolanaDriver's
// default.
type SolanaDriverConfig struct {
	Log              *slog.Logger
	PollInterval     time.Duration
	MaxAttempts      int
	RetryDelay       time.Duration
	MaxLapseAttempts int
	Now              func() time.Time
}

// SolanaDriver is the settlement driver on the Solana rail, over the same
// ledger and state machine as the Algorand one (settlement.Driver), with the
// rail's own reads and endings:
//
//   - served: the ticket account is read at no earlier slot than the one
//     the open landed in. Closed, it was settled by another path, usually
//     the node's own settle on the payer's ack. Otherwise the node sends
//     settle_cooperative on the ack it kept, or else its claim.
//   - settling: the ending is followed to confirmed, where a landed failure
//     is already final, and the account read again at the slot it landed
//     in: closed is settled, the node's claim standing is pending_lapse
//     until the ticket's deadline.
//   - lapse_settling: settle_lapsed pays the claim the payer didn't answer.
//
// The program's refusals come back from preflight, as Algorand's come back
// from evaluating the approval program at submit, so a refused ending costs
// no fee.
type SolanaDriver struct {
	cfg        SolanaDriverConfig
	store      settlement.Store
	chain      *solanaReserve
	operatorID uint64
	nodeID     uint64
	ownerAddr  string

	done    chan struct{}
	nudgeCh chan struct{}
	started atomic.Bool
}

// NewSolanaDriver builds the Solana rail's driver over the server's ledger.
func (s *Server) NewSolanaDriver(cfg SolanaDriverConfig) (*SolanaDriver, error) {
	switch {
	case s.solana == nil:
		return nil, errors.New("solana driver: the server has no Solana rail")
	case s.settlement == nil:
		return nil, errors.New("solana driver: the server has no ledger")
	case cfg.Log == nil:
		return nil, errors.New("solana driver: log is nil")
	case s.cfg.Zs.OperatorID == 0 || s.cfg.Zs.NodeID == 0:
		return nil, errors.New("solana driver: operator and node ids are required")
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 2 * time.Second
	}
	if cfg.MaxAttempts <= 0 {
		cfg.MaxAttempts = 30
	}
	if cfg.RetryDelay <= 0 {
		cfg.RetryDelay = 30 * time.Second
	}
	if cfg.MaxLapseAttempts <= 0 {
		cfg.MaxLapseAttempts = 5
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &SolanaDriver{
		cfg:        cfg,
		store:      s.settlement,
		chain:      s.solana,
		operatorID: s.cfg.Zs.OperatorID,
		nodeID:     s.cfg.Zs.NodeID,
		ownerAddr:  s.cfg.Zs.OwnerAddr,
		done:       make(chan struct{}),
		nudgeCh:    make(chan struct{}, 1),
	}, nil
}

// Nudge wakes the driver now rather than at its next tick.
func (d *SolanaDriver) Nudge() {
	select {
	case d.nudgeCh <- struct{}{}:
	default:
	}
}

// Start runs the driver until ctx ends. A second Start is a no-op.
func (d *SolanaDriver) Start(ctx context.Context) {
	if !d.started.CompareAndSwap(false, true) {
		return
	}
	go d.run(ctx)
}

// Stop waits for the driver to end. It returns at once on a driver never
// started, so a teardown between construction and Start can't hang.
func (d *SolanaDriver) Stop() {
	if !d.started.Load() {
		return
	}
	<-d.done
}

func (d *SolanaDriver) run(ctx context.Context) {
	defer close(d.done)
	tick := time.NewTicker(d.cfg.PollInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			d.drainReady(ctx)
			d.drainLapseReady(ctx)
		case <-d.nudgeCh:
			d.drainReady(ctx)
		}
	}
}

func (d *SolanaDriver) drainReady(ctx context.Context) {
	for ctx.Err() == nil {
		e, err := d.store.ClaimNextDue(ctx, d.cfg.Now())
		if errors.Is(err, settlement.ErrNoneDue) {
			return
		}
		if err != nil {
			d.cfg.Log.Warn("settlement: claim failed", slog.Any("err", err))
			return
		}
		d.settle(ctx, e)
	}
}

func (d *SolanaDriver) drainLapseReady(ctx context.Context) {
	for ctx.Err() == nil {
		e, err := d.store.ClaimNextLapseDue(ctx, d.cfg.Now())
		if errors.Is(err, settlement.ErrNoneDue) {
			return
		}
		if err != nil {
			d.cfg.Log.Warn("settlement: lapse claim failed", slog.Any("err", err))
			return
		}
		d.lapse(ctx, e)
	}
}

// errOpenNeverLanded is a row whose open has no status and whose ticket
// account doesn't exist, past the time the open could still land.
var errOpenNeverLanded = errors.New("the open never landed")

// errOpenFailed is a row whose open landed and failed.
var errOpenFailed = errors.New("the open failed on chain")

// settle drives one served row, which ClaimNextDue has just made settling.
func (d *SolanaDriver) settle(ctx context.Context, e settlement.Entry) {
	if e.Receipt == nil {
		d.cfg.Log.Error("settlement: entry has nil receipt", slog.String("ticket_id", e.TicketID))
		_ = d.store.MarkFailed(ctx, e.TicketID, errors.New("nil receipt"), d.cfg.Now())
		return
	}
	id, err := parseSolanaTicketID(e.TicketID)
	if err != nil {
		d.cfg.Log.Error("settlement: bad ticket id", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		_ = d.store.MarkFailed(ctx, e.TicketID, err, d.cfg.Now())
		return
	}
	tk, err := d.landedTicket(ctx, e, id)
	switch {
	case errors.Is(err, errOpenFailed), errors.Is(err, errOpenNeverLanded):
		// Nothing was escrowed, so there is nothing to claim.
		d.cfg.Log.Warn("settlement: the ticket was never opened; nothing to settle", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		_ = d.store.MarkFailed(ctx, e.TicketID, err, d.cfg.Now())
		return
	case err != nil:
		d.retry(ctx, e, err)
		return
	case tk == nil:
		d.closedBefore(ctx, e)
		return
	}

	now := d.cfg.Now()
	fields := zsescrow.ClaimFromReceipt(e.Receipt)
	// The program judges the deadline on the cluster's clock, which can lag
	// this one, so inside the skew the ending is sent for it to judge; its
	// refusal costs no fee.
	past := now.Unix() > tk.Deadline()+int64(solanaLapseSkew/time.Second)
	var (
		sig    solana.Signature
		digest [32]byte
		acked  bool
	)
	if tk.Status == zsescrow.TicketOpen || (tk.Status == zsescrow.TicketPendingByOperator && tk.Pending == fields) {
		sig, digest, acked = d.ack(e, tk, id)
	}
	switch {
	case tk.Status == zsescrow.TicketFrozen:
		d.frozen(ctx, e, tk, errors.New("ticket frozen"))
	case tk.Status == zsescrow.TicketPendingByOperator && tk.Pending != fields:
		// Only this node's signing key posts the operator's half, and it
		// posts the receipt's fields, so another claim means a ledger and a
		// chain that disagree about this ticket.
		d.cfg.Log.Error("settlement: the claim on chain is not this receipt's; giving up",
			slog.String("ticket_id", e.TicketID), slog.Uint64("onchain_pending_amount", tk.Pending.Amount),
			slog.Uint64("receipt_amount", fields.Amount))
		_ = d.store.MarkFailed(ctx, e.TicketID, errors.New("claim on chain differs from the receipt"), now)
	case tk.Status == zsescrow.TicketPendingByOperator && (past || !acked):
		// The node's claim stands, from an earlier attempt: it lapses to the
		// node at the deadline unless the payer answers. Reposting it would
		// be a no-op at the node's fee.
		d.pendingLapse(ctx, e, tk)
	case past:
		// The settle window has closed on a ticket the node never claimed:
		// refund_inactive is the payer's now.
		d.cfg.Log.Error("settlement: settle missed the ticket's deadline; giving up",
			slog.String("ticket_id", e.TicketID), slog.Time("deadline", time.Unix(tk.Deadline(), 0)))
		_ = d.store.MarkFailed(ctx, e.TicketID, errors.New("past the ticket's deadline"), now)
	case acked:
		verify := solana.Ed25519Verify(tk.Payer, sig, digest[:])
		d.submit(ctx, e, tk, id, "settle_cooperative", &verify,
			func(end zsescrow.Ending) solana.Instruction { return d.chain.d.SettleCooperative(end, fields) })
	case tk.Status == zsescrow.TicketOpen, tk.Status == zsescrow.TicketPendingByPayer:
		// On the payer's first half the claim is the second: it settles if
		// the payer's fields match, and freezes the ticket for the admin if
		// they don't, as the Algorand driver's settle does against the
		// payer's pending half.
		d.submit(ctx, e, tk, id, "claim", nil,
			func(end zsescrow.Ending) solana.Instruction { return d.chain.d.Claim(end, fields) })
	default:
		d.retry(ctx, e, fmt.Errorf("unknown ticket status %s", tk.Status))
	}
}

// landedTicket reads the row's ticket account as of the slot its open
// landed in, nil when the account is gone. The open's status tells a ticket
// that closed from one that never opened, and its slot keeps an RPC behind
// a load balancer from answering from before the open.
func (d *SolanaDriver) landedTicket(ctx context.Context, e settlement.Entry, id [16]byte) (*zsescrow.Ticket, error) {
	rctx, cancel := context.WithTimeout(ctx, settleReadTimeout)
	defer cancel()
	var open *rpc.SignatureStatus
	if e.OpenTxID != "" {
		sig, err := solana.ParseSignature(e.OpenTxID)
		if err != nil {
			return nil, fmt.Errorf("open signature: %w", err)
		}
		sts, err := d.chain.rail.RPC.GetSignatureStatuses(rctx, []solana.Signature{sig}, true)
		if err != nil {
			return nil, fmt.Errorf("open status: %w", err)
		}
		if len(sts) == 1 && confirmedStatus(sts[0]) {
			open = sts[0]
		}
	}
	if open != nil && open.Err != nil {
		return nil, errOpenFailed
	}
	var slot uint64
	if open != nil {
		slot = open.Slot
	}
	tk, err := d.chain.readTicket(rctx, d.operatorID, d.nodeID, id, slot)
	if err != nil {
		return nil, fmt.Errorf("read ticket: %w", err)
	}
	if tk != nil && !ours(tk, e) {
		// The id opened again: this row's ticket closed.
		return nil, nil
	}
	if tk == nil && open == nil {
		if d.cfg.Now().Before(e.ServedAt.Add(solanaOpenLandingWindow)) {
			return nil, errors.New("the open has not landed yet")
		}
		return nil, errOpenNeverLanded
	}
	return tk, nil
}

// confirmedStatus is whether a signature's status is at confirmed or past
// it. A status at processed may be on a fork the cluster abandons, and an
// account read at confirmed would then find no ticket after an open that
// never happened.
func confirmedStatus(st *rpc.SignatureStatus) bool {
	if st == nil {
		return false
	}
	switch st.ConfirmationStatus {
	case rpc.Confirmed, rpc.Finalized:
		return true
	case "":
		// An older RPC's: a rooted block has no confirmation count.
		return st.Confirmations == nil
	}
	return false
}

// ours is whether tk is the ticket the row was served for. The payer
// chooses the id, so its address can hold a ticket opened later, by another
// payer or by the same one; its expires_at is the row's own, stamped at
// reserve.
func ours(tk *zsescrow.Ticket, e settlement.Entry) bool {
	return tk.Payer.String() == e.PayerAddr && (e.ExpiresAt.IsZero() || tk.ExpiresAt == e.ExpiresAt.Unix())
}

// ack is the payer's kept ack, checked again against the ticket as it is
// now: an ack over another open_seq or by another key would only fail the
// Ed25519 instruction, at the node's fee.
func (d *SolanaDriver) ack(e settlement.Entry, tk *zsescrow.Ticket, id [16]byte) (solana.Signature, [32]byte, bool) {
	if e.PayerAck == "" {
		return solana.Signature{}, [32]byte{}, false
	}
	sig, err := zsescrow.DecodeAckSignature(e.PayerAck)
	if err != nil {
		return solana.Signature{}, [32]byte{}, false
	}
	digest, err := zsescrow.ReceiptAckDigest(d.chain.d, d.chain.rail.Config.GenesisHash, d.operatorID, d.nodeID, id, tk.OpenSeq, e.Receipt)
	if err != nil || !solana.VerifyStrict(tk.Payer, digest[:], sig) {
		d.cfg.Log.Warn("settlement: the kept ack no longer signs this ticket; not sending it", slog.String("ticket_id", e.TicketID))
		return solana.Signature{}, [32]byte{}, false
	}
	return sig, digest, true
}

// submit sends one ending of tk and follows it: pre, when set, goes ahead of
// the ending instruction.
func (d *SolanaDriver) submit(ctx context.Context, e settlement.Entry, tk *zsescrow.Ticket, id [16]byte, kind string, pre *solana.Instruction, ending func(zsescrow.Ending) solana.Instruction) {
	raw, sig, lastValid, err := d.chain.composeEnding(ctx, tk, d.operatorID, d.nodeID, id, pre, ending)
	if err != nil {
		d.retry(ctx, e, fmt.Errorf("compose %s: %w", kind, err))
		return
	}
	if err := d.chain.send(ctx, raw); isPreflightRefusal(err) {
		// The next attempt reads the ticket again, which routes the
		// refusals that follow from its state.
		var rerr *rpc.Error
		errors.As(err, &rerr)
		d.dropAck(ctx, e, pre, rerr.TxErr())
		d.retry(ctx, e, d.refusal(e, kind, err))
		return
	} else if err != nil {
		// No verdict: it may have reached the cluster, so it is followed
		// and resent as if it had.
		d.cfg.Log.Warn("settlement: send failed without a verdict; following it", slog.String("ticket_id", e.TicketID), slog.String("kind", kind), slog.Any("err", err))
	}
	if err := d.store.MarkSettling(ctx, e.TicketID, sig.String(), d.ownerAddr, d.cfg.Now()); err != nil {
		d.cfg.Log.Warn("settlement: record txid failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
	res, err := d.follow(ctx, raw, sig, lastValid)
	switch {
	case shuttingDown(ctx, err):
		// Left settling, under the signature just recorded, for Recover.
	case err != nil:
		d.retry(ctx, e, fmt.Errorf("%s not confirmed: %w", kind, err))
	case res.Err != nil:
		d.dropAck(ctx, e, pre, res.Err)
		d.retry(ctx, e, d.landedFailure(e, kind, res.Err))
	default:
		d.after(ctx, e, id, res.Slot, tk)
	}
}

// follow resends an ending until it lands at confirmed, for at most
// solanaEndingLandTimeout.
func (d *SolanaDriver) follow(ctx context.Context, raw []byte, sig solana.Signature, lastValid uint64) (rpc.SignatureResult, error) {
	t := d.chain.track(raw, sig, lastValid, nil)
	t.startResending()
	wctx, cancel := context.WithTimeout(ctx, solanaEndingLandTimeout)
	defer cancel()
	res, err := t.waitLanded(wctx)
	t.stop()
	return res, err
}

// shuttingDown is whether an ending's watch ended because the driver or the
// rail is stopping, which proves nothing about the ending.
func shuttingDown(ctx context.Context, err error) bool {
	return ctx.Err() != nil || errors.Is(err, context.Canceled)
}

// dropAck forgets the kept ack once the program has judged a
// settle_cooperative sent on it, so the next attempt claims: the Ed25519
// instruction or the ending failed, and sending it again would fail the
// same way at the node's fee. A refusal the program never saw, the fee or
// the blockhash, leaves it. pre is the ending's verify instruction, set only
// on settle_cooperative.
func (d *SolanaDriver) dropAck(ctx context.Context, e settlement.Entry, pre *solana.Instruction, txErr json.RawMessage) {
	if pre == nil || rpc.TxErrName(txErr) != "InstructionError" {
		return
	}
	if err := d.store.RecordPayerAck(ctx, e.TicketID, ""); err != nil {
		d.cfg.Log.Warn("settlement: forget the refused ack failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
}

// after records what a landed ending left, read at the slot it landed in.
// prior is the ticket as the driver last read it, nil after a restart.
func (d *SolanaDriver) after(ctx context.Context, e settlement.Entry, id [16]byte, slot uint64, prior *zsescrow.Ticket) {
	rctx, cancel := context.WithTimeout(ctx, settleReadTimeout)
	tk, err := d.chain.readTicket(rctx, d.operatorID, d.nodeID, id, slot)
	cancel()
	switch {
	case err != nil && prior != nil:
		// The lapse reads the account again before it sends anything, and
		// resolves a ticket that closed meanwhile.
		d.cfg.Log.Warn("settlement: ticket read after the ending failed; treating the claim as standing", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		d.pendingLapse(ctx, e, prior)
	case err != nil:
		// After a restart: the ending landed, so this is no failed attempt.
		// The next one reads the ticket again and finds what it left.
		now := d.cfg.Now()
		d.cfg.Log.Warn("settlement: ticket read after the ending failed; reading it again", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		_ = d.store.MarkFailedRetry(ctx, e.TicketID, fmt.Errorf("read ticket after the ending: %w", err), now, now.Add(d.cfg.RetryDelay))
	case tk == nil || !ours(tk, e):
		feeBps := uint64(d.chain.rail.Config.FeeBps)
		if prior != nil {
			feeBps = uint64(prior.FeeBps)
		}
		if err := d.store.MarkSettled(ctx, e.TicketID, refundFor(e, feeBps), d.cfg.Now()); err != nil {
			d.cfg.Log.Warn("settlement: mark settled failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
			return
		}
		d.cfg.Log.Info("settlement: settle confirmed", slog.String("ticket_id", e.TicketID), slog.Uint64("amount_micro_usdc", e.Receipt.AmountCharged))
	case tk.Status == zsescrow.TicketFrozen:
		// The node's half differed from the payer's.
		d.frozen(ctx, e, tk, errors.New("the claim froze the ticket"))
	default:
		d.pendingLapse(ctx, e, tk)
	}
}

// closedBefore records a row whose ticket closed before the driver reached
// it: the node's settle on the payer's ack, or the payer's own refund after
// the deadline, which the ledger can't tell apart from the account alone.
// The ticket's fee snapshot went with it, so the refund is the Config's
// fee's.
func (d *SolanaDriver) closedBefore(ctx context.Context, e settlement.Entry) {
	now := d.cfg.Now()
	if err := d.store.MarkSettling(ctx, e.TicketID, e.SettleTxID, d.ownerAddr, now); err != nil {
		d.cfg.Log.Warn("settlement: mark settling (closed) failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
	if err := d.store.MarkSettled(ctx, e.TicketID, refundFor(e, uint64(d.chain.rail.Config.FeeBps)), now); err != nil {
		d.cfg.Log.Warn("settlement: mark settled (closed) failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		return
	}
	if !e.ExpiresAt.IsZero() && now.After(e.ExpiresAt) {
		// Past expiry the payer's refund_inactive could have closed it too,
		// paying the node nothing.
		d.cfg.Log.Warn("settlement: ticket closed after its expiry, by the node's settle or the payer's refund; marking settled",
			slog.String("ticket_id", e.TicketID), slog.Time("expires_at", e.ExpiresAt))
		return
	}
	d.cfg.Log.Debug("settlement: ticket already closed; marking settled", slog.String("ticket_id", e.TicketID))
}

// pendingLapse parks a row whose claim stands until settle_lapsed may pay
// it: the ticket's deadline, on the cluster's clock.
func (d *SolanaDriver) pendingLapse(ctx context.Context, e settlement.Entry, tk *zsescrow.Ticket) {
	deadline := time.Unix(tk.Deadline(), 0).Add(solanaLapseSkew)
	if err := d.store.MarkPendingLapse(ctx, e.TicketID, deadline, d.cfg.Now()); err != nil {
		d.cfg.Log.Warn("settlement: mark pending lapse failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		return
	}
	d.cfg.Log.Info("settlement: claim standing; awaiting the payer's ack or the lapse", slog.String("ticket_id", e.TicketID), slog.Time("lapse_deadline", deadline))
}

// lapse sends settle_lapsed for a row ClaimNextLapseDue has just made
// lapse_settling.
func (d *SolanaDriver) lapse(ctx context.Context, e settlement.Entry) {
	now := d.cfg.Now()
	id, err := parseSolanaTicketID(e.TicketID)
	if err != nil {
		d.cfg.Log.Error("settlement: lapse bad ticket id", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		_ = d.store.MarkFailed(ctx, e.TicketID, err, now)
		return
	}
	rctx, cancel := context.WithTimeout(ctx, settleReadTimeout)
	tk, err := d.chain.readTicket(rctx, d.operatorID, d.nodeID, id, 0)
	cancel()
	switch {
	case err != nil:
		d.retryLapse(ctx, e, fmt.Errorf("read ticket: %w", err))
		return
	case tk == nil || !ours(tk, e):
		d.lapseSettled(ctx, e, uint64(d.chain.rail.Config.FeeBps), "lapse not needed (ticket already closed)")
		return
	case tk.Status == zsescrow.TicketFrozen:
		d.frozen(ctx, e, tk, errors.New("ticket frozen"))
		return
	case tk.Status != zsescrow.TicketPendingByOperator:
		d.retryLapse(ctx, e, fmt.Errorf("ticket is %s, not the node's claim", tk.Status))
		return
	case now.Unix() <= tk.Deadline():
		d.tooEarly(ctx, e, tk, errors.New("before the ticket's deadline"))
		return
	}
	raw, sig, lastValid, err := d.chain.composeEnding(ctx, tk, d.operatorID, d.nodeID, id, nil, d.chain.d.SettleLapsed)
	if err != nil {
		d.retryLapse(ctx, e, fmt.Errorf("compose settle_lapsed: %w", err))
		return
	}
	if err := d.chain.send(ctx, raw); isPreflightRefusal(err) {
		var rerr *rpc.Error
		errors.As(err, &rerr)
		index, code, custom := instructionCustomError(rerr.TxErr())
		_, nodeFee := classifySettleTxErr(rerr.TxErr())
		switch {
		case custom && index == lapseIndex && code == programErrBeforeDeadline:
			d.tooEarly(ctx, e, tk, err)
		case custom && index == lapseIndex && code == anchorErrAccountNotInitialized:
			d.lapseSettled(ctx, e, uint64(tk.FeeBps), "lapse not needed (ticket closed meanwhile)")
		case nodeFee, rpc.TxErrName(rerr.TxErr()) == "BlockhashNotFound":
			// Never judged by the program: the claim still stands, so the
			// lapse is owed whenever the node can send it.
			d.lapseUnconfirmed(ctx, e, "", d.refusal(e, "settle_lapsed", err))
		default:
			d.retryLapse(ctx, e, d.refusal(e, "settle_lapsed", err))
		}
		return
	} else if err != nil {
		d.cfg.Log.Warn("settlement: send failed without a verdict; following it", slog.String("ticket_id", e.TicketID), slog.String("kind", "settle_lapsed"), slog.Any("err", err))
	}
	if err := d.store.MarkLapseSettling(ctx, e.TicketID, sig.String(), d.cfg.Now()); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse settling failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
	res, err := d.follow(ctx, raw, sig, lastValid)
	switch {
	case shuttingDown(ctx, err):
		// Left lapse_settling for Recover.
	case err != nil:
		d.lapseUnconfirmed(ctx, e, sig.String(), err)
	case res.Err != nil:
		if index, code, ok := instructionCustomError(res.Err); ok && index == lapseIndex && code == programErrBeforeDeadline {
			d.tooEarly(ctx, e, tk, d.landedFailure(e, "settle_lapsed", res.Err))
			return
		}
		d.retryLapse(ctx, e, d.landedFailure(e, "settle_lapsed", res.Err))
	default:
		d.lapseSettled(ctx, e, uint64(tk.FeeBps), "settle_lapsed confirmed")
	}
}

func (d *SolanaDriver) lapseSettled(ctx context.Context, e settlement.Entry, feeBps uint64, msg string) {
	if err := d.store.MarkLapseSettled(ctx, e.TicketID, refundFor(e, feeBps), d.cfg.Now()); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse settled failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
		return
	}
	d.cfg.Log.Info("settlement: "+msg, slog.String("ticket_id", e.TicketID))
}

// tooEarly reschedules a lapse onto the ticket's own deadline: the cluster's
// clock was behind the driver's. Like the Algorand driver's, it hands the
// attempt back and is never capped (settlement.Store.MarkLapseTooEarlyRetry).
func (d *SolanaDriver) tooEarly(ctx context.Context, e settlement.Entry, tk *zsescrow.Ticket, cause error) {
	now := d.cfg.Now()
	deadline := time.Unix(tk.Deadline(), 0)
	notBefore := deadline.Add(solanaLapseSkew)
	if floor := now.Add(solanaLapseSkew); notBefore.Before(floor) {
		notBefore = floor
	}
	n := e.LapseTooEarlyAttempts + 1
	attrs := []any{slog.String("ticket_id", e.TicketID), slog.Int("too_early_attempts", n), slog.Time("retry_after", notBefore), slog.Any("err", cause)}
	if n%settlement.LapseBenignRetryErrorEvery == 0 {
		d.cfg.Log.Error("settlement: lapse remains too early; check the cluster's clock", attrs...)
	} else {
		d.cfg.Log.Warn("settlement: lapse too early, will retry", attrs...)
	}
	if err := d.store.MarkLapseTooEarlyRetry(ctx, e.TicketID, cause, now, notBefore, deadline); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse too-early retry failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
}

// lapseUnconfirmed retries a settle_lapsed that was sent and never seen to
// land, without spending the lapse budget, as the Algorand driver does: a
// fresh one is refused AccountNotInitialized if the first landed after all.
func (d *SolanaDriver) lapseUnconfirmed(ctx context.Context, e settlement.Entry, txid string, cause error) {
	now := d.cfg.Now()
	n := e.LapseUnconfirmedAttempts + 1
	attrs := []any{slog.String("ticket_id", e.TicketID), slog.String("lapse_txid", txid), slog.Int("unconfirmed_attempts", n), slog.Any("err", cause)}
	if n%settlement.LapseBenignRetryErrorEvery == 0 {
		d.cfg.Log.Error("settlement: lapse sends but never lands; check the RPC", attrs...)
	} else {
		d.cfg.Log.Warn("settlement: lapse not confirmed, will retry", attrs...)
	}
	if err := d.store.MarkLapseUnconfirmedRetry(ctx, e.TicketID, cause, now, now.Add(d.cfg.RetryDelay)); err != nil {
		d.cfg.Log.Warn("settlement: mark lapse unconfirmed retry failed", slog.String("ticket_id", e.TicketID), slog.Any("err", err))
	}
}

// frozen is the one terminal transition for a frozen ticket: nothing has
// been paid, and the admin's resolve_frozen ends it.
func (d *SolanaDriver) frozen(ctx context.Context, e settlement.Entry, tk *zsescrow.Ticket, cause error) {
	d.cfg.Log.Error("settlement: ticket FROZEN (payer disputed); awaiting the protocol admin's resolve_frozen",
		slog.String("ticket_id", e.TicketID),
		slog.Uint64("node_claimed_micro_usdc", e.Receipt.AmountCharged),
		slog.Uint64("onchain_pending_amount", tk.Pending.Amount),
		slog.Uint64("onchain_max_price", tk.MaxPrice),
		slog.Int("freeze_origin", int(tk.FreezeOrigin)))
	_ = d.store.MarkFailed(ctx, e.TicketID, cause, d.cfg.Now())
}

// retry is the budgeted settle retry.
func (d *SolanaDriver) retry(ctx context.Context, e settlement.Entry, cause error) {
	now := d.cfg.Now()
	if e.Attempts >= d.cfg.MaxAttempts {
		d.cfg.Log.Error("settlement: giving up", slog.String("ticket_id", e.TicketID), slog.Int("attempts", e.Attempts), slog.Any("err", cause))
		_ = d.store.MarkFailed(ctx, e.TicketID, cause, now)
		return
	}
	d.cfg.Log.Warn("settlement: settle failed, retrying", slog.String("ticket_id", e.TicketID), slog.Int("attempt", e.Attempts), slog.Any("err", cause))
	_ = d.store.MarkFailedRetry(ctx, e.TicketID, cause, now, now.Add(d.cfg.RetryDelay))
}

// retryLapse is the budgeted lapse retry.
func (d *SolanaDriver) retryLapse(ctx context.Context, e settlement.Entry, cause error) {
	now := d.cfg.Now()
	if e.LapseAttempts >= d.cfg.MaxLapseAttempts {
		d.cfg.Log.Error("settlement: lapse giving up", slog.String("ticket_id", e.TicketID), slog.Int("lapse_attempts", e.LapseAttempts), slog.Any("err", cause))
		_ = d.store.MarkFailed(ctx, e.TicketID, cause, now)
		return
	}
	d.cfg.Log.Warn("settlement: lapse failed, retrying", slog.String("ticket_id", e.TicketID), slog.Int("lapse_attempt", e.LapseAttempts), slog.Any("err", cause))
	_ = d.store.MarkLapseFailedRetry(ctx, e.TicketID, cause, now, now.Add(d.cfg.RetryDelay))
}

// refusal names a preflight refusal, logging the node's own fee shortfall
// as the operator's to fix.
func (d *SolanaDriver) refusal(e settlement.Entry, kind string, err error) error {
	var rerr *rpc.Error
	errors.As(err, &rerr)
	return d.landedFailure(e, kind, rerr.TxErr())
}

func (d *SolanaDriver) landedFailure(e settlement.Entry, kind string, txErr json.RawMessage) error {
	category, nodeFee := classifySettleTxErr(txErr)
	if nodeFee {
		d.cfg.Log.Error("the node's signing key can't pay a settle's fee and stay rent-exempt; fund it with SOL", slog.String("ticket_id", e.TicketID), slog.String("kind", kind))
	}
	return fmt.Errorf("%s refused: %s", kind, category)
}

// Recover reconciles rows a previous process left mid-ending, by the
// signature it recorded: landed is followed through as if just confirmed,
// anything else goes back for another attempt, which reads the ticket again
// before it sends.
func (d *SolanaDriver) Recover(ctx context.Context) error {
	now := d.cfg.Now()
	settling, err := d.store.ListByStatus(ctx, settlement.StatusSettling)
	if err != nil {
		return fmt.Errorf("list settling entries: %w", err)
	}
	for _, e := range settling {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.status(ctx, e.SettleTxID)
		if err != nil || !confirmedStatus(st) || st.Err != nil {
			_ = d.store.MarkFailedRetry(ctx, e.TicketID, recoverCause(err, st), now, now)
			continue
		}
		id, err := parseSolanaTicketID(e.TicketID)
		if err != nil {
			_ = d.store.MarkFailed(ctx, e.TicketID, err, now)
			continue
		}
		d.after(ctx, e, id, st.Slot, nil)
	}
	lapsing, err := d.store.ListByStatus(ctx, settlement.StatusLapseSettling)
	if err != nil {
		return fmt.Errorf("list lapse_settling entries: %w", err)
	}
	for _, e := range lapsing {
		if err := ctx.Err(); err != nil {
			return err
		}
		st, err := d.status(ctx, e.LapseTxID)
		if err != nil || !confirmedStatus(st) || st.Err != nil {
			_ = d.store.MarkLapseFailedRetry(ctx, e.TicketID, recoverCause(err, st), now, now)
			continue
		}
		d.lapseSettled(ctx, e, uint64(d.chain.rail.Config.FeeBps), "recovered lapse to settled")
	}
	return nil
}

// status reads a recorded signature's status, from history: a restart can
// come long after the status cache forgot it.
func (d *SolanaDriver) status(ctx context.Context, txid string) (*rpc.SignatureStatus, error) {
	if txid == "" {
		return nil, errors.New("no recorded signature")
	}
	sig, err := solana.ParseSignature(txid)
	if err != nil {
		return nil, err
	}
	rctx, cancel := context.WithTimeout(ctx, settleReadTimeout)
	defer cancel()
	sts, err := d.chain.rail.RPC.GetSignatureStatuses(rctx, []solana.Signature{sig}, true)
	if err != nil || len(sts) != 1 {
		return nil, err
	}
	return sts[0], nil
}

func recoverCause(err error, st *rpc.SignatureStatus) error {
	switch {
	case err != nil:
		return fmt.Errorf("recover: %w", err)
	case !confirmedStatus(st):
		return errors.New("recover: not landed")
	}
	return errors.New("recover: landed and failed")
}

// refundFor is the payer's refund on a settle at the receipt, under fee_bps.
func refundFor(e settlement.Entry, feeBps uint64) uint64 {
	if e.Receipt == nil {
		return e.MaxPrice
	}
	return settle.ComputeFeeBreakdown(e.Receipt.AmountCharged, e.MaxPrice, feeBps, 0).Refund
}

// composeEnding builds and signs the node's ending of tk: pre, when set,
// then the instruction ending builds.
func (s *solanaReserve) composeEnding(ctx context.Context, tk *zsescrow.Ticket, operatorID, nodeID uint64, id [16]byte, pre *solana.Instruction, ending func(zsescrow.Ending) solana.Instruction) (raw []byte, txSig solana.Signature, lastValid uint64, err error) {
	end := zsescrow.Ending{
		Submitter:  s.rail.Signing,
		OperatorID: operatorID,
		NodeID:     nodeID,
		TicketID:   id,
		RentPayer:  tk.RentPayer,
		Payer:      tk.Payer,
		Grant:      tk.Grant(s.d),
	}
	if err := s.refundFallback(ctx, &end); err != nil {
		return nil, txSig, 0, err
	}
	var ixs []solana.Instruction
	if pre != nil {
		ixs = append(ixs, *pre)
	}
	return s.composeTx(ctx, append(ixs, ending(end))...)
}
