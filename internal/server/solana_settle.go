/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/settlement"
)

// settleSlotWait bounds how long a receipt waits for the payer's open to
// land, to read the open_seq the payer's ack signs over. The open usually
// lands at confirmed well inside the generation. Without the slot the payer
// sends its own ack, which on an open ticket is only a first half: the
// ticket then needs the node's claim, or refund_inactive refunds it in
// full. A var so a test can shorten it.
var settleSlotWait = 5 * time.Second

// settleReadTimeout bounds one ticket-account read, apart from the wait.
const settleReadTimeout = 5 * time.Second

// The compute budget of the node's endings, the open's: settle_cooperative
// and its Ed25519 precompile instruction used 20,540 units on a local
// validator (TestSolanaLocalnet_SettleAckSettlesTheTicket), the claim 12,518
// (TestSolanaLocalnet_DriverEndsTickets), the open 22,666, and the price is
// the open's too. settle_lapsed pays out as settle_cooperative does, without
// the precompile; a local run can't reach its deadline to measure it.
const settleComputeUnitLimit = openComputeUnitLimit

// solanaSettleSlot is a Solana ticket's settle-group slot: its open_seq,
// which the payer's ack digest binds, since a closed ticket's address can be
// opened again with the same id. Only the ticket account knows it, so the
// slot waits for the open to land. ok is false when it hasn't, and the
// response goes out without a slot.
func (s *Server) solanaSettleSlot(ctx context.Context, rc *requestContext) (string, bool) {
	t := rc.solanaOpen
	if t == nil || rc.admitted == nil {
		return "", false
	}
	wctx, cancel := context.WithTimeout(ctx, settleSlotWait)
	res, err := t.waitLanded(wctx)
	cancel()
	if err != nil || res.Err != nil {
		s.log.Info("settle slot: the open has not landed; the payer acks alone", slog.String("ticket_id", rc.ticketID))
		return "", false
	}
	id, err := parseSolanaTicketID(rc.ticketID)
	if err != nil {
		return "", false
	}
	rctx, cancel := context.WithTimeout(ctx, settleReadTimeout)
	defer cancel()
	// At the slot the open landed in or later: an RPC behind a load
	// balancer can answer from a node that hasn't reached it.
	tk, err := s.solana.readTicket(rctx, s.cfg.Zs.OperatorID, s.cfg.Zs.NodeID, id, res.Slot)
	if err != nil || tk == nil || tk.Payer.String() != rc.admitted.PayerAddr {
		s.log.Warn("settle slot: ticket account unreadable; the payer acks alone", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		return "", false
	}
	return zsescrow.FormatOpenSeq(tk.OpenSeq), true
}

// readTicket reads the ticket account for id at this node, at confirmed and
// as of minSlot or later when the RPC can say (0 for any slot), nil when
// there is none. An account the program doesn't own is none either: only
// the program can write one at the address.
func (s *solanaReserve) readTicket(ctx context.Context, operatorID, nodeID uint64, id [16]byte, minSlot uint64) (*zsescrow.Ticket, error) {
	key := s.d.Ticket(s.d.Node(operatorID, nodeID), id)
	var (
		acct *rpc.Account
		err  error
	)
	if r, ok := s.rail.RPC.(rpc.AccountAtReader); ok {
		acct, _, err = r.GetAccountInfoAt(ctx, key, rpc.Confirmed, minSlot)
	} else {
		acct, err = s.rail.RPC.GetAccountInfo(ctx, key, rpc.Confirmed)
	}
	if errors.Is(err, rpc.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if acct == nil || acct.Owner != s.d.Program {
		return nil, nil
	}
	return zsescrow.DecodeTicket(acct.Data)
}

// handleSolanaSettleAck is handleSettleAck on the Solana rail. The payer's
// ack is its signature over the ack digest of the receipt this node signed,
// at the ticket's open_seq; the node submits it as an Ed25519 precompile
// instruction ahead of its settle_cooperative and pays the fee. Every check
// the program would make on the ticket is made here first, so an ack that
// can't settle costs the node no fee.
//
// The answers follow handleSettleAck's, plaintext and naming no ticket.
func (s *Server) handleSolanaSettleAck(w http.ResponseWriter, r *http.Request, ack wire.SettleAck) {
	sig, err := zsescrow.DecodeAckSignature(ack.SettleGroup)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_settle_ack", "payment_settle malformed")
		return
	}
	id, err := parseSolanaTicketID(ack.TicketID)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_settle_ack", "ticket id malformed")
		return
	}
	entry, ok := s.settleAckEntry(w, r, ack.TicketID)
	if !ok {
		return
	}
	if !settleAckable(entry.Status) {
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_too_late", "this ticket is already settled or past its settle window")
		return
	}
	ctx := r.Context()
	op, node := s.cfg.Zs.OperatorID, s.cfg.Zs.NodeID
	tk, err := s.solana.readTicket(ctx, op, node, id, 0)
	if err != nil || tk == nil {
		// A ledger row still served is a ticket this node hasn't seen end,
		// so a missing account is as likely an RPC node behind the one the
		// open landed on.
		s.log.Warn("settle ack: ticket account unreadable", slog.String("ticket_id", ack.TicketID), slog.Any("err", err))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "could not reach the chain")
		return
	}
	// The account's payer is the one whose signature the program checks; the
	// ledger's is the one this receipt was for. They differ only when the id
	// was opened again by another payer, whose ack over the old receipt must
	// not settle the new ticket.
	digest, err := zsescrow.ReceiptAckDigest(s.solana.d, s.solana.rail.Config.GenesisHash, op, node, id, tk.OpenSeq, entry.Receipt)
	if err != nil || tk.Payer.String() != entry.PayerAddr || !solana.VerifyStrict(tk.Payer, digest[:], sig) {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "settle_ack_mismatch", "the ack does not sign this ticket's receipt")
		return
	}
	fields := zsescrow.ClaimFromReceipt(entry.Receipt)
	if code, ok := settleCooperativeRefusal(tk, fields, time.Now()); !ok {
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", code, "the settle was not accepted")
		return
	}
	// The signature holds until the deadline while a settle's blockhash
	// lasts a minute, so the ledger keeps it for a settle sent after this
	// one expires. Failing to keep it costs only that resend, so the
	// settle still goes out.
	if err := s.settlement.RecordPayerAck(ctx, ack.TicketID, ack.SettleGroup); err != nil {
		s.log.Warn("settle ack: ack not recorded", slog.String("ticket_id", ack.TicketID), slog.Any("err", err))
	}
	raw, txSig, lastValid, err := s.solana.composeSettle(ctx, tk, op, node, id, sig, digest, fields)
	if err != nil {
		s.log.Warn("settle ack: compose failed", slog.String("ticket_id", ack.TicketID), slog.Any("err", err))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "could not reach the chain")
		return
	}
	ticketID := ack.TicketID
	t := s.solana.track(raw, txSig, lastValid, func(t *openTrack) {
		switch {
		case t.err != nil && !errors.Is(t.err, context.Canceled):
			// The ledger kept the ack: the driver sends it again on the
			// row while it is served.
			s.log.Warn("settle ack: settle not confirmed", slog.String("ticket_id", ticketID), slog.Any("err", t.err))
		case t.err == nil && t.res.Err != nil:
			category, _ := classifySettleTxErr(t.res.Err)
			s.log.Warn("settle ack: settle landed and failed", slog.String("ticket_id", ticketID), slog.String("reason", category))
		}
	})
	err = s.solana.send(ctx, raw)
	switch {
	case err == nil:
		t.startResending()
	case isPreflightRefusal(err):
		t.stop()
		var rerr *rpc.Error
		errors.As(err, &rerr)
		category, nodeFee := classifySettleTxErr(rerr.TxErr())
		switch {
		case nodeFee:
			s.log.Error("the node's signing key can't pay a settle's fee and stay rent-exempt; fund it with SOL", slog.String("ticket_id", ticketID))
		case category == "BlockhashNotFound":
			// The cached blockhash, or an RPC behind the one it came from:
			// the settle itself was never judged.
			s.log.Warn("settle ack: blockhash not found", slog.String("ticket_id", ticketID))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "could not reach the chain")
			return
		default:
			s.log.Warn("settle ack: the cluster refused the settle", slog.String("ticket_id", ticketID), slog.String("reason", category))
		}
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_rejected", "the settle was not accepted")
		return
	default:
		// No verdict: the send may have reached the cluster. Unlike an open,
		// the node wants this one landed, and a signature lands once, so it
		// resends and keeps watching whatever it answers.
		t.startResending()
		wctx, cancel := context.WithTimeout(ctx, s.cfg.Zs.MempoolPollTimeout)
		res, lerr := t.waitLanded(wctx)
		cancel()
		switch {
		case lerr == nil && res.Err == nil:
		case lerr == nil:
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_rejected", "the settle was not accepted")
			return
		default:
			s.log.Warn("settle ack: submit unconfirmed", slog.String("ticket_id", ticketID))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "could not reach the chain")
			return
		}
	}
	w.WriteHeader(http.StatusAccepted)
}

// settleCooperativeRefusal is the program's check on the ticket before a
// settle_cooperative of fields at now: an open ticket, or the node's own
// first half at exactly fields, inside the deadline. The node signs the
// claim fields itself, so the open ticket's check of them against the
// ticket (check_claim) is the program's alone.
func settleCooperativeRefusal(tk *zsescrow.Ticket, fields zsescrow.ClaimFields, now time.Time) (code string, ok bool) {
	if now.Unix() > tk.Deadline() {
		return "settle_ack_too_late", false
	}
	switch tk.Status {
	case zsescrow.TicketOpen:
		return "", true
	case zsescrow.TicketPendingByOperator:
		if tk.Pending == fields {
			return "", true
		}
	}
	return "settle_ack_rejected", false
}

// composeSettle builds and signs the node's settle_cooperative of tk on the
// payer's ack: sig over digest, for fields.
func (s *solanaReserve) composeSettle(ctx context.Context, tk *zsescrow.Ticket, operatorID, nodeID uint64, id [16]byte, sig solana.Signature, digest [32]byte, fields zsescrow.ClaimFields) (raw []byte, txSig solana.Signature, lastValid uint64, err error) {
	verify := solana.Ed25519Verify(tk.Payer, sig, digest[:])
	return s.composeEnding(ctx, tk, operatorID, nodeID, id, &verify,
		func(end zsescrow.Ending) solana.Instruction { return s.d.SettleCooperative(end, fields) })
}

// refundFallback passes the treasury's USDC account, writable, when the token
// account of the payer, or of the grant that paid, can't take the settle's
// refund, which the program then forfeits there, as the payer's wallet does
// for its own endings.
// Otherwise the settle leaves it out: a write lock on the one protocol-wide
// account would put every settle in one lane. The treasury is read from the
// Config now, since set_config can move it.
func (s *solanaReserve) refundFallback(ctx context.Context, e *zsescrow.Ending) error {
	refundTo := e.Payer
	if !e.Grant.IsZero() {
		refundTo = e.Grant
	}
	ok, err := tokenAccountChecker{s.rail.RPC, s.d}.IsPayerOptedIn(ctx, refundTo.String())
	if err != nil {
		return fmt.Errorf("read the refund's token account: %w", err)
	}
	if ok {
		return nil
	}
	acct, err := s.rail.RPC.GetAccountInfo(ctx, s.d.Config(), rpc.Confirmed)
	if err != nil {
		return fmt.Errorf("read config: %w", err)
	}
	if acct.Owner != s.d.Program {
		return fmt.Errorf("program %s has no Config", s.d.Program)
	}
	c, err := zsescrow.DecodeConfig(acct.Data)
	if err != nil {
		return err
	}
	e.Treasury, e.Fallback = c.Treasury, zsescrow.FallbackWritable
	return nil
}

// classifySettleTxErr names the TransactionError a settle failed with, and
// reports whether it was the node's own fee.
func classifySettleTxErr(txErr []byte) (category string, nodeFee bool) {
	switch name := rpc.TxErrName(txErr); name {
	case "InsufficientFundsForFee", "InsufficientFundsForRent", "AccountNotFound":
		return "node_fee", true
	case "InstructionError":
		if code, ok := rpc.TxCustomError(txErr); ok {
			return fmt.Sprintf("program error %d", code), false
		}
		return "instruction error", false
	case "":
		return "other", false
	default:
		return name, false
	}
}

// settleAckable is whether a ledger row still takes a settle ack: served,
// or the node's own claim in flight, which the settle overtakes.
func settleAckable(st settlement.Status) bool {
	switch st {
	case settlement.StatusServed, settlement.StatusSettling, settlement.StatusPendingLapse:
		return true
	}
	return false
}
