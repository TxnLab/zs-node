/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/hmac"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"filippo.io/age"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/wire"
)

// verifyAdmissionTag checks that the envelope's admission_tag matches
// HMAC-SHA256 over the ticket's K_response and the envelope's
// identifiers. Called AFTER Peek (we need the key) and BEFORE
// Consume (a forged tag must not burn the ticket). Called BEFORE any
// body mutation — inject.InjectSafetyIdentifier,
// inject.InjectStreamOptionsIncludeUsage — because the tag binds
// sha256(plaintext body) exactly as the proxy sent it.
//
// K_response is passed in rather than read off rc.admitted because
// admitted is nil at this point — Consume has not yet run.
func verifyAdmissionTag(rc *requestContext, key [wire.ResponseKeySize]byte) error {
	if len(rc.admissionTag) == 0 {
		return errors.New("admission_tag: missing")
	}
	expected := wire.ComputeAdmissionTag(key, rc.ticketID, rc.txID, rc.body)
	if !hmac.Equal(rc.admissionTag, expected) {
		return errors.New("admission_tag: mismatch")
	}
	return nil
}

// verifyReplyTo checks that the sealed request's reply_to_public_key is the
// same age recipient the caller declared as proxy_recipient at reserve time —
// the reuse SPEC §1792 already requires, now enforced.
//
// reply_to_public_key is the one inner-header field the admission tag does NOT
// cover (the tag commits to ticket_id, tx_id and sha256(body) only), so without
// this an attacker holding a plaintext inner frame could re-frame the same body
// and tag to their own recipient, receive the response, and recover K_response
// from the wrapped key header. That needs the plaintext frame — a wire observer
// or relay cannot get there — so this is defense-in-depth layered on the tag,
// not a substitute for it (proto/docs/admission-tag.md discusses why binding
// reply-to alone would have been insufficient).
//
// Called alongside verifyAdmissionTag: after Peek, before Consume, so a
// mismatch cannot burn a single-use ticket.
//
// A ticket with NO stored recipient is refused, not waved through. The reserve
// handler always populates it (an unparseable proxy_recipient is rejected with
// invalid_proxy_recipient long before Reserve), so this cannot happen today —
// but ReserveParams.ProxyRecipient is an ordinary optional string, and skipping
// the check on empty would let a future ticketStore.Reserve caller that forgets
// the field silently disable the binding with every test still green. Failing
// closed turns that into an immediate, visible refusal instead.
func verifyReplyTo(rc *requestContext, peeked PeekedTicket) error {
	if peeked.ProxyRecipient == "" {
		return errors.New("reply_to: ticket carries no reserve-time recipient")
	}
	// age.Recipient carries no String(); DecryptRequest only ever produces
	// *age.X25519Recipient (it parses the header field with
	// age.ParseX25519Recipient), so the assertion always holds. Fail closed if
	// that ever stops being true rather than skipping the check.
	x, ok := rc.replyTo.(*age.X25519Recipient)
	if !ok {
		return fmt.Errorf("reply_to: unexpected recipient type %T", rc.replyTo)
	}
	if x.String() != peeked.ProxyRecipient {
		// Don't log or return either recipient — the reserve-time one is a
		// payer-linkable identifier.
		return errors.New("reply_to: does not match the recipient declared at reserve")
	}
	return nil
}

// verifyTicketDeployment refuses a ticket issued with no deployment binding.
// handleReserve refuses an unbound reserve, so it never issues one, but
// ReserveParams.Deployment is an ordinary field: a second Reserve site that
// forgot it would serve a turn whose receipt every payer refuses, after the
// work. Failing closed here, as verifyReplyTo does on a missing recipient,
// turns that into a refusal before any work and before the ticket burns.
func verifyTicketDeployment(peeked PeekedTicket) error {
	if peeked.Deployment.IsZero() {
		return errors.New("ticket carries no escrow deployment")
	}
	return nil
}

// refuseEnvelope runs the checks that MUST happen between Peek and Consume,
// writing the refusal and reporting true when one fails.
// Shared by all three admission sites (handleStreamable, handleImageGeneration,
// handleImageEdit) so the ordering and the error shape can't drift apart.
//
// Named for what true means, matching refuseIfDrained on the same code path: on
// the one branch that decides whether a bad envelope burns a single-use ticket,
// an "if admitted, return" misreading is the expensive one.
//
// Pre-Consume means there is no admitted ticket and so no sealer yet, hence
// plaintext writeOpenAIError + 402, matching the neighbouring ticket failures.
// The two codes stay distinct so a reply-to mismatch (a caller bug, or a
// re-framed envelope) is never laundered into admission_tag_invalid.
func (s *Server) refuseEnvelope(w http.ResponseWriter, rc *requestContext, peeked PeekedTicket) bool {
	if err := verifyAdmissionTag(rc, peeked.Key); err != nil {
		s.log.Warn("admission tag check failed",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error",
			"admission_tag_invalid", err.Error())
		return true
	}
	if err := verifyReplyTo(rc, peeked); err != nil {
		s.log.Warn("reply-to check failed",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error",
			"reply_to_mismatch", err.Error())
		return true
	}
	// ticket_invalid, the Peek failures' code: the ticket, not the envelope,
	// is at fault, and a node defect must not read as the payer's network.
	if err := verifyTicketDeployment(peeked); err != nil {
		s.log.Error("unbound ticket reached admission",
			slog.String("ticket_id", rc.ticketID))
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error",
			"ticket_invalid", err.Error())
		return true
	}
	return false
}

// verifyRequestModel checks that the sealed body asks for the model the ticket
// was reserved (and priced) for.
//
// Every node-side policy decision keys off the TICKET's model — billing rates,
// the input ceiling, tool pricing, the modality and reasoning gates — while the
// body is forwarded to the upstream verbatim, model field included. Without
// this a caller can reserve a cheap model and have the operator run an
// expensive one at the cheap model's rates. Note the direction: this protects
// the OPERATOR from a misdeclaring payer, unlike the admission tag, which
// protects the payer.
//
// Byte-exact comparison is correct: reserve resolves the model by exact map
// lookup with no normalization, the ticket stores the requested string
// verbatim, and Model is inside the ticket's Ed25519 signature.
//
// An unparseable body yields "" from ExtractModel (it is advisory and never
// errors), which is treated as a mismatch — fail closed.
func verifyRequestModel(body []byte, ticketModel string) error {
	got := selection.ExtractModel(body)
	if got == "" {
		return errors.New("request body declares no model")
	}
	if got != ticketModel {
		return fmt.Errorf("request model %q does not match the reserved model %q", got, ticketModel)
	}
	return nil
}

// verifyPaymentGroup is the mempool admission step. Called from
// handleStreamable between ticket consume (which gives us the
// cryptographic admission + K_response) and running inference. It:
//  1. Gets the escrow.open app call. A 9.12+ payer hands over the
//     completed group (rc.openGroup), whose app call must carry the
//     envelope's algorand_tx_id; the node submits it after step 2
//     (submitOpenGroup). Otherwise the payer submitted it, and the node
//     fetches the app call by that txid via
//     algod.PendingTransactionInformation — the right primitive for a
//     single-txn lookup (group id is not a valid lookup key), polling
//     until it lands in the pool, bounded by zs.mempool_poll_timeout.
//  2. Runs proto/escrow.VerifyOpenAppCall against the pending app-call
//     and the operator's published spec (app id, ticket id, operator
//     addresses, ticket max_price). The contract's TEAL — which algod
//     has already evaluated to admit the app-call into the mempool —
//     covers the payment-side invariants (sibling Payment, receiver ==
//     app address, amount == max_price + ticket_mbr), so no second-
//     stage pool scan or TicketMBR-tracking is needed on the node.
//  3. Populates rc.payerAddr from the app call's payerAddr ABI arg
//     (decodeOpenPayerAddrArg), NOT from its Sender: in the
//     consensus-verified design gtxn[1] is sent by the OPERATOR's signing
//     key (VerifyOpenAppCall pins NodeSigningAddr), so the sender says
//     nothing about who paid. The arg is authoritative because the
//     contract asserts usdcPayment.sender == payerAddr. With rc.payerAddr
//     set, inject.InjectSafetyIdentifier becomes a real injection
//     downstream — but only when the operator has opted in via
//     zs.inject_safety_identifier (default off).
//
// Any failure is a *paymentRefusal, answered by writePaymentRefusal with a
// 402 payment_verification_failed so the proxy's error handling can cleanly
// distinguish "payment not real" from "ticket invalid" / "bad envelope".
func (s *Server) verifyPaymentGroup(ctx context.Context, rc *requestContext) error {
	if s.solana != nil {
		// Before the test hook below: a Solana node has no escrow_app_id,
		// which would otherwise serve its tickets unpaid.
		return s.verifySolanaOpen(ctx, rc)
	}
	if s.cfg.Zs.EscrowAppID == 0 {
		// Test-isolation hook: no escrow app configured, so skip
		// on-chain payment verification entirely (algod is also not
		// required). Not a production mode — the proxy refuses
		// escrow_app_id == 0, operator discovery is on-chain, and the
		// settlement CLI refuses to run without an app id, so a 0-mode
		// node is unreachable in production and can't claim any locked
		// USDC. Exists so tests don't need to mock algod.
		return nil
	}
	if s.algod == nil {
		// Config validation should have caught this (algod required
		// when escrow_app_id>0), but be defensive — better to refuse
		// than silently bypass.
		return refusePayment("algod client unavailable", nil)
	}
	if rc.admitted == nil {
		// Admission is always enforced, so this path shouldn't run
		// without an admitted ticket; be loud if it does.
		return refusePayment("no admitted ticket", nil)
	}
	if rc.txID == "" {
		return refusePayment("envelope missing algorand_tx_id", nil)
	}

	// Decode the ticket id into the 16 raw bytes the contract stores.
	ticketIDRaw, err := decodeTicketIDBase64(rc.ticketID)
	if err != nil {
		return refusePayment("malformed ticket id", err)
	}

	// A 9.12+ payer hands over the completed group for this node to submit
	// instead of submitting it from its own IP. Its app call is checked
	// below exactly like one found in the pool, and only then submitted, so
	// the node never broadcasts an open it would refuse.
	var appStx types.SignedTxn
	var handedOver []types.SignedTxn
	if rc.openGroup != "" {
		handedOver, err = escrow.DecodeOpenGroup(rc.openGroup)
		if err != nil {
			return refusePayment("open group malformed", err)
		}
		// The admission tag binds algorand_tx_id, not the group, so this is
		// what ties the handed-over group to the request the tag admitted.
		if crypto.GetTxID(handedOver[1].Txn) != rc.txID {
			return refusePayment("open group does not match algorand_tx_id", nil)
		}
		appStx = handedOver[1]
	} else {
		appStx, err = s.awaitMempoolAppCall(ctx, rc.txID)
		if err != nil {
			return err
		}
	}

	operatorSigningAddr, err := types.DecodeAddress(s.cfg.Zs.SigningAddr)
	if err != nil {
		return refusePayment("node signing address misconfigured", err)
	}

	// payerAddr comes from the AppCall's ABI args at position 4
	// (after selector @ 0, ticketId @ 1, operatorId @ 2, nodeId @ 3;
	// see decodeOpenPayerAddrArg's argPayerAddr = 4). Decode it up-front
	// so we can pass it to VerifyOpenAppCall and stash it on the request
	// context for safety_identifier injection.
	//
	// openFromGrant() has the grant's id there and no payer: the contract
	// takes the agent from gtxn[0]'s sender. The reserve's payer is that
	// agent. The node built gtxn[0] for it, the group id it signed commits to
	// that transaction, and a reserve naming a grant is always signed.
	var payerAddr types.Address
	if rc.admitted.Grant.none() {
		payerAddr, err = decodeOpenPayerAddrArg(appStx)
	} else {
		payerAddr, err = types.DecodeAddress(rc.admitted.PayerAddr)
	}
	if err != nil {
		return refusePayment("open app call malformed", err)
	}

	// Bind the on-chain payer to the one this ticket was reserved for. Note
	// that passing payerAddr into OpenAppCallSpec below makes VerifyOpenAppCall's
	// payer leg compare the arg against itself — that check is meaningful for
	// callers that know the expected payer independently (the payer-side
	// VerifyOpenGroup does), but on this path it is the line below that carries
	// the binding.
	//
	// Gated on SigVerified: an unsigned reserve's payer_addr is spoofable, so
	// comparing against it would let anyone pin a ticket to a payer they don't
	// control. Empty covers EscrowAppID == 0 test mode.
	//
	// This is defense in depth, not the primary control: the node pre-signs the
	// open() app call at reserve with this payer baked in, and the contract
	// requires gtxn[1]'s sender to be the node's signing key, so an attacker
	// cannot author an open() naming a different payer for this ticket. The
	// check catches drift between those two paths.
	if rc.admitted.SigVerified && rc.admitted.PayerAddr != "" && payerAddr.String() != rc.admitted.PayerAddr {
		return refusePayment("open payer does not match the reserved payer", nil)
	}

	if err := escrow.VerifyOpenAppCall(appStx, escrow.OpenAppCallSpec{
		AppID:           s.cfg.Zs.EscrowAppID,
		TicketIDRaw:     ticketIDRaw,
		OperatorID:      s.cfg.Zs.OperatorID,
		NodeID:          s.cfg.Zs.NodeID,
		PayerAddr:       payerAddr,
		GrantID:         rc.admitted.Grant.id,
		MaxPrice:        rc.admitted.MaxPrice,
		NodeSigningAddr: operatorSigningAddr,
	}); err != nil {
		// The rejection's detail prints the mismatched values, the ticket id
		// and addresses among them, so only the field it names is logged.
		var rej *escrow.OpenGroupRejectedError
		if errors.As(err, &rej) {
			err = fmt.Errorf("open app call rejected [%s]", rej.Field)
		}
		return refusePayment("open app call does not match the ticket", err)
	}

	if handedOver != nil {
		if err := s.submitOpenGroup(ctx, rc.txID, handedOver); err != nil {
			return err
		}
	}

	// In the consensus-verified design, gtxn[1].sender is the
	// operator's signing key (consensus-verified at pool admission).
	// The actual payer is encoded as an ABI arg on the open() call —
	// extract it for safety_identifier injection downstream.
	rc.payerAddr = payerAddr.String()
	return nil
}

// paymentRefusal is a verifyPaymentGroup failure. Its 402 is plaintext,
// written before the request is admitted, so a relay on the path reads it.
// Class is therefore fixed text naming the failure and nothing that
// identifies the open: from the txid or the ticket id a relay could look the
// open up on-chain and tie the client's IP to the payer. Cause carries that
// detail for the node's log, never a payer address.
type paymentRefusal struct {
	Class string
	// Reason is the category of a refused open, the fixed label the class
	// ends with, set apart so a payer reads it without parsing the class.
	Reason string
	Cause  error
}

func refusePayment(class string, cause error) error {
	return &paymentRefusal{Class: class, Cause: cause}
}

// refuseOpen is the refusal of an open the node submitted: what rejected it
// (algod, the cluster) and the category, which a payer maps to its own error
// (SPEC §9: mbr_pool and rent_pool are the prepaid pool).
func refuseOpen(rejectedBy, category string) error {
	return &paymentRefusal{Class: fmt.Sprintf("%s (%s)", rejectedBy, category), Reason: category}
}

func (e *paymentRefusal) Error() string {
	if e.Cause == nil {
		return "payment_verification_failed: " + e.Class
	}
	return "payment_verification_failed: " + e.Class + ": " + e.Cause.Error()
}

func (e *paymentRefusal) Unwrap() error { return e.Cause }

// writePaymentRefusal answers a verifyPaymentGroup failure: the whole error
// to the log, only its class to the caller.
func (s *Server) writePaymentRefusal(w http.ResponseWriter, rc *requestContext, err error) {
	s.log.Warn("payment verification failed",
		slog.String("ticket_id", rc.ticketID),
		slog.String("app_call_txid", rc.txID),
		slog.Any("err", err))
	body := openAIError{Message: "payment verification failed", Type: "invalid_request_error", Code: "payment_verification_failed"}
	var refusal *paymentRefusal
	if errors.As(err, &refusal) {
		body.Message += ": " + refusal.Class
		body.Reason = refusal.Reason
	}
	writeOpenAIErrorBody(w, http.StatusPaymentRequired, body)
}

// recordPaidOpen credits the penalty box with a PROVEN on-chain open — the
// "paid" signal that keeps a paying payer out of the reserve-and-abandon ratio.
// It MUST be called only AFTER verifyPaymentGroup succeeds: rc.payerAddr is the
// on-chain-verified payerAddr arg by then (the contract binds the USDC payment's
// sender to it), so unlike the ticket-store Consume hook (which fires before
// payment is proven) this cannot be pumped by a consumed-but-unpaid request.
// Nil-safe (penalty box off) and empty-payer-safe
// (EscrowAppID == 0 test mode leaves rc.payerAddr blank).
//
// A Solana open is admitted before it lands, so verifySolanaOpen proves
// nothing paid; its track credits the payer once the open lands. A free
// Solana turn opens nothing, so it earns no credit.
func (s *Server) recordPaidOpen(rc *requestContext) {
	if s.penaltyBox != nil && rc != nil && rc.payerAddr != "" && s.solana == nil {
		s.penaltyBox.RecordOpen(rc.payerAddr)
	}
}

// decodeOpenPayerAddrArg pulls the ABI-encoded payerAddr arg
// (position 4 — after selector@0, ticketId@1, operatorId@2, nodeId@3 — raw
// 32 bytes per ARC-4 `address` type) off the open() AppCall's
// ApplicationArgs. Returns a structured error if the arg is missing or
// malformed; the contract would reject before admission but we fail closed
// in case of drift.
func decodeOpenPayerAddrArg(appStx types.SignedTxn) (types.Address, error) {
	const argPayerAddr = 4
	args := appStx.Txn.ApplicationArgs
	if len(args) <= argPayerAddr {
		return types.Address{}, fmt.Errorf("open app call has %d args, want ≥ %d", len(args), argPayerAddr+1)
	}
	if len(args[argPayerAddr]) != 32 {
		return types.Address{}, fmt.Errorf("open app call payerAddr arg is %d bytes, want 32", len(args[argPayerAddr]))
	}
	var addr types.Address
	copy(addr[:], args[argPayerAddr])
	return addr, nil
}

// awaitMempoolAppCall resolves the escrow.open application call from
// algod's pending pool, given its transaction id, polling until it
// lands, bounded by zs.mempool_poll_timeout.
//
// No second-stage scan for the payment sibling: the contract's TEAL
// is what guarantees the sibling exists and matches, and algod's
// mempool admission has already evaluated that TEAL. That holds only
// while pool-error is empty: after each block algod re-checks pending
// groups and, on dropping one (the payer's USDC moved first, say),
// keeps answering 200 with pool-error set while it remembers the
// rejection. This algod will not commit such an open, so it is refused
// here rather than admitted; if another node's pool commits it anyway,
// the payer recovers the escrow through refundInactive. The refusal
// names only the category: the raw text names the payer, and this
// error reaches the log and the plaintext 402.
func (s *Server) awaitMempoolAppCall(ctx context.Context, appTxID string) (types.SignedTxn, error) {
	timeout := s.cfg.Zs.MempoolPollTimeout
	interval := s.cfg.Zs.MempoolPollInterval

	deadline := time.Now().Add(timeout)
	for {
		if time.Now().After(deadline) {
			return types.SignedTxn{}, refusePayment("open app call not found in the transaction pool",
				fmt.Errorf("tx %s not found within %s", appTxID, timeout))
		}

		info, err := s.algod.PendingTransactionInformation(ctx, appTxID)
		if err == nil {
			if info.PoolError != "" && info.ConfirmedRound == 0 {
				return types.SignedTxn{}, refusePayment(
					fmt.Sprintf("open app call rejected by the transaction pool (%s)", poolErrorCategory(info.PoolError)), nil)
			}
			return info.Transaction, nil
		}

		// Not yet in the pool (or transient algod error) — back off
		// and retry until the deadline.
		select {
		case <-ctx.Done():
			return types.SignedTxn{}, refusePayment("request cancelled", ctx.Err())
		case <-time.After(interval):
		}
	}
}

// submitOpenGroup broadcasts a handed-over open group to this node's algod.
//
// algod's answer is the same evidence awaitMempoolAppCall waits for: it runs
// the contract's TEAL before accepting the group into its pool, so a clean
// submit admits. A contract revert is refused like a pool-rejected open,
// naming only a category, because algod's text names the payer and its
// balances. A limit of a grant's that another ticket reached first is
// "contract" too, and so is any revert with no name: the app couldn't be read,
// or runs a contract version this binary doesn't know. The payer then isn't
// told that its prepaid pool is full, so the node's operator is.
//
// Any other 400 is checked against the pool once before it is believed: algod
// also answers 400 to a group it already holds, which the algod client's
// retry transport produces when it re-sends a submit whose first answer was
// lost (as does a payer that broadcast the group too), and matching its
// wording would tie admission to an algod version. A failure that is not a 400 (a timeout, a 5xx) may have come after
// algod accepted the group, so it gets awaitMempoolAppCall's whole window.
func (s *Server) submitOpenGroup(ctx context.Context, appTxID string, group []types.SignedTxn) error {
	err := escrow.SubmitOpenGroup(ctx, s.algod, group)
	if err == nil {
		return nil
	}
	if revert, ok := errors.AsType[*escrow.ApprovalError](err); ok {
		category := "contract"
		switch revert.Message {
		case escrow.AssertInsufficientMbrDeposit, escrow.AssertInsufficientMbrDepositFreeQuota, escrow.AssertPayerHasNoMbrDeposit:
			category = "mbr_pool"
		case "":
			s.log.Warn("open group reverted for an unrecognized reason; check that algod is reachable and that this release supports the deployed escrow app",
				slog.String("app_call_txid", appTxID), slog.Uint64("revert_pc", revert.PC))
		}
		return refuseOpen("open group rejected by algod", category)
	}
	if bad, ok := errors.AsType[common.BadRequest](err); ok {
		info, lerr := s.algod.PendingTransactionInformation(ctx, appTxID)
		if lerr == nil && info.PoolError == "" {
			return nil
		}
		return refuseOpen("open group rejected by algod", poolErrorCategory(bad.Message))
	}
	s.log.Warn("open group submit failed; looking for it in the pool", slog.String("app_call_txid", appTxID))
	_, err = s.awaitMempoolAppCall(ctx, appTxID)
	return err
}

// decodeTicketIDBase64 converts the envelope's base64 ticket_id back
// to the 16 raw bytes the contract's ABI uses. Mirrors the proxy
// wallet's decodeTicketID.
func decodeTicketIDBase64(b64 string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("base64: %w", err)
	}
	if len(raw) != 16 {
		return nil, fmt.Errorf("ticket id decodes to %d bytes, want 16", len(raw))
	}
	return raw, nil
}
