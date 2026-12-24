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
	"net/http"
	"strings"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/settlement"
)

// maxSettleAckBodyBytes bounds a sealed settle ack: two signed app calls,
// base64'd, inside an age envelope, are a few KiB.
const maxSettleAckBodyBytes = 64 << 10

// handleSettleAck takes a payer's completed atomic settle group and submits it
// (SPEC.md § 3a "Settle ack"), so the payer never broadcasts a transaction
// naming itself from its own IP.
//
// The group must be the one this node composed for the ticket: the payer
// half's txid has to equal the AckTxID stamped at MarkServed. That txid
// covers the group id, which commits to the node's own gtxn[0], so the check
// pins both members; algod then checks the payer's signature and the contract
// checks the values. Nothing else is authenticated, and nothing needs to be: a
// matching group is exactly the settle the payer wants on chain, whoever sends
// it.
//
// The driver's own standalone claim does not make the ack late. settle() treats
// a same-side re-claim with matching args as a no-op, so against a pending
// operator claim this group's gtxn[0] passes and the payer's gtxn[1]
// finalizes, which is sooner than settleLapsed would. The ack is refused only
// once the ledger says the ticket is past that point: finalized, failed, or
// lapse already submitted (after D, where settle() reverts anyway).
func (s *Server) handleSettleAck(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, wire.SealedSettleAckContentType) {
		writeOpenAIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "bad_content_type",
			"expected Content-Type: "+wire.SealedSettleAckContentType)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSettleAckBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body", "failed to read request body")
		return
	}
	if s.ephemeral == nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "node_ephemeral_unavailable",
			"node ephemeral sealing key not available")
		return
	}
	ack, err := s.ephemeral.OpenSettleAck(raw)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_settle_ack", "failed to open sealed settle ack")
		return
	}
	if s.solana != nil {
		s.handleSolanaSettleAck(w, r, ack)
		return
	}
	group, err := escrow.DecodeSettleGroup(ack.SettleGroup)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_settle_ack", "settle group malformed")
		return
	}

	entry, ok := s.settleAckEntry(w, r, ack.TicketID)
	if !ok {
		return
	}
	if entry.AckTxID == "" || crypto.GetTxID(group[1].Txn) != entry.AckTxID {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "settle_ack_mismatch", "settle group is not the one this node composed for the ticket")
		return
	}
	if !settleAckable(entry.Status) {
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_too_late", "this ticket is already settled or past its settle window")
		return
	}

	// No driver nudge on success: the driver's own pass finds the group
	// finalized when its standalone-claim delay runs out, as it does for a
	// payer-broadcast one.
	if s.submitSettleAck(r.Context(), w, ack.TicketID, entry.AckTxID, group) {
		w.WriteHeader(http.StatusAccepted)
	}
}

// settleAckEntry reads the ledger row a settle ack names, answering for it
// when there is none. The answers here and after are plaintext and may pass
// a relay, so none names the ticket: with its id a relay could find the
// settle on chain and tie the caller's IP to the payer.
func (s *Server) settleAckEntry(w http.ResponseWriter, r *http.Request, ticketID string) (settlement.Entry, bool) {
	entry, err := s.settlement.Get(r.Context(), ticketID)
	switch {
	case errors.Is(err, settlement.ErrNotFound):
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "settle_ack_unknown_ticket", "no served ticket matches this settle ack")
		return entry, false
	case err != nil:
		s.log.Warn("settle ack: ledger read failed", slog.String("ticket_id", ticketID), slog.Any("err", err))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "settlement ledger unavailable")
		return entry, false
	}
	return entry, true
}

// submitSettleAck submits the group and, on failure, answers for it and
// returns false. algod's error text names the payer, so the log carries only
// the contract's assert text, empty for a revert that couldn't be named, with
// its program counter, or a pool-error category.
//
// A failure that is not a contract revert is checked against the pool once:
// the algod client's retry transport re-sends a submit whose first answer was
// lost, and algod answers 400 to a group it already holds, so "failed" can
// mean "already accepted".
func (s *Server) submitSettleAck(ctx context.Context, w http.ResponseWriter, ticketID, ackTxID string, group []types.SignedTxn) bool {
	err := escrow.SubmitSettleGroup(ctx, s.algod, group)
	if err == nil {
		return true
	}
	if revert, ok := errors.AsType[*escrow.ApprovalError](err); ok {
		s.log.Warn("settle ack: contract rejected the group",
			slog.String("ticket_id", ticketID), slog.String("reason", revert.Message), slog.Uint64("revert_pc", revert.PC))
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_rejected", "the settle group was not accepted")
		return false
	}
	if info, lerr := s.algod.PendingTransactionInformation(ctx, ackTxID); lerr == nil && info.PoolError == "" {
		return true
	}
	if bad, ok := errors.AsType[common.BadRequest](err); ok {
		s.log.Warn("settle ack: algod rejected the group",
			slog.String("ticket_id", ticketID), slog.String("reason", poolErrorCategory(bad.Message)))
		writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "settle_ack_rejected", "the settle group was not accepted")
		return false
	}
	s.log.Warn("settle ack: submit failed", slog.String("ticket_id", ticketID))
	writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "settle_ack_unavailable", "could not reach the chain")
	return false
}
