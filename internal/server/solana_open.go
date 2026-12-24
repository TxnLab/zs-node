/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// The open's send and watch. A preflight success promises less than
// Algorand's pool acceptance: the RPC forwards the transaction to the next
// few leaders and forgets it, and nothing reserves the payer's USDC, so the
// node owns the open until it lands.
const (
	// openRebroadcastInterval is how often the node resends the open's
	// bytes until it lands. Resending is safe, since the cluster processes
	// a signature once.
	openRebroadcastInterval = 2 * time.Second
	// openStatusPoll paces the status reads. Each is a request against the
	// RPC's rate limit, for every open in flight.
	openStatusPoll = time.Second
	// openTrackTimeout bounds one open's watch. A blockhash lasts about a
	// minute and a half from its read, and an open that has no status past
	// it never lands, so a watch that runs longer is a stuck RPC.
	openTrackTimeout = 3 * time.Minute
)

// Error codes the cluster names when it refuses an open. The localnet tests
// pin both against the real programs.
const (
	// tokenErrInsufficientFunds is SPL Token's InsufficientFunds: the payer's
	// USDC is short of max_price.
	tokenErrInsufficientFunds uint32 = 1
	// openErrInsufficientRentDeposit is zs_escrow's InsufficientRentDeposit:
	// the payer's rent pool can't cover the ticket's rent.
	openErrInsufficientRentDeposit uint32 = 6054
	// anchorErrAccountNotInitialized is Anchor's AccountNotInitialized. On
	// the open it is the payer's rent pool, the one account open reads that
	// the payer creates: the node's own accounts were there at boot.
	anchorErrAccountNotInitialized uint32 = 3012
)

// verifySolanaOpen is verifyPaymentGroup on the Solana rail. The payer
// always hands its open over: the offer the node signed at reserve, with the
// payer's signature added. The node checks it is exactly that offer and
// sends it with preflight. Under the strict policy it then waits until the
// open lands; otherwise the open watchdog follows it while the work runs.
func (s *Server) verifySolanaOpen(ctx context.Context, rc *requestContext) error {
	if rc.admitted == nil {
		return refusePayment("no admitted ticket", nil)
	}
	if rc.admitted.Free {
		// The node issued this ticket free, so nothing is owed and nothing
		// opens. A request that names an open anyway was built for another
		// ticket.
		if rc.openGroup != "" || rc.txID != "" {
			return refusePayment("a free ticket opens nothing", nil)
		}
		rc.payerAddr = rc.admitted.PayerAddr
		return nil
	}
	if rc.openGroup == "" || rc.txID == "" {
		return refusePayment("envelope missing payment_open", nil)
	}
	tx, err := zsescrow.DecodeOpenPayment(rc.openGroup, rc.txID)
	if err != nil {
		return refusePayment("payment_open malformed", err)
	}
	msg, err := tx.Message.MarshalBinary()
	if err != nil {
		return refusePayment("payment_open malformed", err)
	}
	// The offer was composed for the reserved payer, ticket and price, so
	// byte equality is the whole check: the payer's signature is the only
	// thing it may add.
	offer := rc.admitted.OpenOffer
	if len(offer.Message) == 0 || !bytes.Equal(msg, offer.Message) {
		return refusePayment("payment_open is not this ticket's open offer", nil)
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		return refusePayment("payment_open malformed", err)
	}

	t := s.solana.track(raw, tx.Signatures[0], offer.LastValid, s.settleSolanaOpen(rc))
	err = s.solana.send(ctx, raw)
	switch {
	case err == nil:
		t.startResending()
	case isPreflightRefusal(err):
		t.stop()
		return s.refuseSolanaOpen(rc, err)
	default:
		// No verdict: the send may have reached the cluster before it
		// failed, or may not. The node watches, without resending an open
		// it may yet refuse, and admits it only if it lands within the
		// admission window.
		s.log.Warn("open send failed; watching for it in the admission window", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		wctx, cancel := context.WithTimeout(ctx, s.cfg.Zs.MempoolPollTimeout)
		res, lerr := t.waitLanded(wctx)
		cancel()
		if lerr != nil || res.Err != nil {
			t.stop()
			return openNotLanded(rc, res, lerr)
		}
	}
	if s.solana.rail.Strict {
		if res, err := t.wait(ctx); err != nil || res.Err != nil {
			// A request that gave up stops the node landing its open.
			t.stop()
			return openNotLanded(rc, res, err)
		}
	}
	rc.solanaOpen = t
	// The payer's signature verified over an offer naming the reserved
	// payer, and every Solana reserve is signed, so this payer is proven.
	rc.payerAddr = rc.admitted.PayerAddr
	return nil
}

// openNotLanded is the refusal for an open the node waited on and that
// didn't land.
func openNotLanded(rc *requestContext, res rpc.SignatureResult, err error) error {
	switch {
	case errors.Is(err, rpc.ErrExpired):
		return refusePayment("open expired without landing", nil)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return refusePayment("open not landed in time", err)
	case err != nil:
		return refusePayment("open status unavailable", err)
	case res.Err != nil:
		category, _ := classifyOpenTxErr(res.Err, rc.admitted.Grant)
		return refuseOpen("open failed on chain", category)
	}
	return nil
}

// settleSolanaOpen returns what the node does once a request's open is
// decided. Only now is the open proven paid, so the penalty box's paid
// credit waits for it; one that landed and failed is the payer's double
// spend when its funds, or its grant, fell short after preflight. That is a
// strike: the node has worked for it, and paid its fee.
func (s *Server) settleSolanaOpen(rc *requestContext) func(*openTrack) {
	payer, proven, ticketID, from := rc.admitted.PayerAddr, rc.admitted.SigVerified, rc.ticketID, rc.admitted.Grant
	return func(t *openTrack) {
		if t.err != nil {
			return
		}
		if t.res.Err == nil {
			if s.penaltyBox != nil && proven {
				s.penaltyBox.RecordOpen(payer)
			}
			return
		}
		category, payerShort := classifyOpenTxErr(t.res.Err, from)
		s.log.Warn("payer's open landed and failed", slog.String("ticket_id", ticketID), slog.String("category", category))
		if payerShort && s.penaltyBox != nil && proven {
			s.penaltyBox.RecordUnfundedOpen(payer)
		}
	}
}

// refuseSolanaOpen answers a preflight refusal. The cluster's error names
// the failing instruction, so the refusal can say whose shortfall it was:
// the payer's (a strike, as for an unopted payer on Algorand) or the node's
// own signing key, which pays the open's fee. A grant's shortfall is no strike
// here: other agents share its limits, and nothing has been done for this one.
func (s *Server) refuseSolanaOpen(rc *requestContext, err error) error {
	var rerr *rpc.Error
	errors.As(err, &rerr)
	category, payerShort := classifyOpenTxErr(rerr.TxErr(), rc.admitted.Grant)
	switch {
	case payerShort:
		if s.penaltyBox != nil && rc.admitted.SigVerified && rc.admitted.Grant.none() {
			s.penaltyBox.RecordUnfundedOpen(rc.admitted.PayerAddr)
		}
	case category == "node_fee":
		s.log.Error("the node's signing key can't pay an open's fee and stay rent-exempt; fund it with SOL", slog.String("ticket_id", rc.ticketID))
	}
	// Only the category: the simulation's logs name the payer's accounts.
	return refuseOpen("open rejected by the cluster", category)
}

// isPreflightRefusal reports whether err is the cluster's verdict on the open:
// a failed simulation, which sending again repeats.
func isPreflightRefusal(err error) bool {
	var rerr *rpc.Error
	return errors.As(err, &rerr) && rerr.Code == rpc.CodePreflightFailure
}

// classifyOpenTxErr names the TransactionError an open failed with, in
// preflight or on chain, and reports whether the payer's funds fell short, or
// the grant it spends from. An open the grant wouldn't pay for is named by the
// reason the reserve would have been refused with: another ticket reached the
// limit first.
func classifyOpenTxErr(txErr json.RawMessage, from payingGrant) (category string, payerShort bool) {
	switch rpc.TxErrName(txErr) {
	case "BlockhashNotFound":
		return "blockhash_expired", false
	case "InsufficientFundsForFee", "InsufficientFundsForRent", "AccountNotFound":
		// The fee payer is the node's signing key.
		return "node_fee", false
	case "InstructionError":
		index, code, ok := instructionCustomError(txErr)
		if !from.none() {
			if reason, named := zsescrow.GrantOpenRefusal(code); ok && named && index == openFromGrantIndex {
				return string(reason), true
			}
			return "contract", false
		}
		switch {
		case ok && index == openTransferIndex && code == tokenErrInsufficientFunds:
			return "usdc_insufficient", true
		case ok && index == openIndex && (code == openErrInsufficientRentDeposit || code == anchorErrAccountNotInitialized):
			return "rent_pool", true
		case index == openTransferIndex:
			return "usdc_transfer", false
		}
		return "contract", false
	}
	return "other", false
}

// instructionCustomError reads {"InstructionError":[index,{"Custom":code}]}.
// index is set whenever the error names an instruction; ok only when the
// instruction failed with a custom code.
func instructionCustomError(txErr json.RawMessage) (index int, code uint32, ok bool) {
	index = -1
	var tagged map[string][]json.RawMessage
	if json.Unmarshal(txErr, &tagged) != nil || len(tagged["InstructionError"]) != 2 {
		return index, 0, false
	}
	ie := tagged["InstructionError"]
	var i *int
	if json.Unmarshal(ie[0], &i) != nil || i == nil {
		return index, 0, false
	}
	index = *i
	code, ok = rpc.TxCustomError(txErr)
	return index, code, ok
}

// send sends a signed transaction, the payer's open or the node's settle,
// with preflight against processed state, the freshest the RPC simulates
// against: a payer funded just before its reserve is short at finalized. The
// node resends it itself (track), so the RPC doesn't.
func (s *solanaReserve) send(ctx context.Context, raw []byte) error {
	var none uint64
	_, err := s.rail.RPC.SendTransaction(ctx, raw, rpc.SendOptions{PreflightCommitment: rpc.Processed, MaxRetries: &none})
	if err != nil && rpcTxErrName(err) == "AlreadyProcessed" {
		// The cluster has it: a resend of one that already landed.
		return nil
	}
	return err
}

func rpcTxErrName(err error) string {
	var rerr *rpc.Error
	if errors.As(err, &rerr) {
		return rerr.TxErrName()
	}
	return ""
}

// openTrack follows one open until it lands at the rail's commitment or can
// no longer land. It runs detached from the request: a request that ends
// first still needs its open landed to settle.
//
// The watch has two stages. It first waits for confirmed, where a landed
// failure is already final, so the work stops then rather than at the
// commitment; an open that landed cleanly needs no more resending. When the
// commitment is finalized it then waits for that.
//
// The node's settle_cooperative is followed the same way (solana_settle.go).
type openTrack struct {
	landed chan struct{} // closed once the first stage ends
	done   chan struct{} // closed once the watch ends
	cancel context.CancelFunc

	resend     chan struct{}
	resendOnce sync.Once

	// Set before landed closes, then before done closes.
	first    rpc.SignatureResult
	firstErr error
	// Set before done closes.
	res rpc.SignatureResult
	err error
}

// track starts watching an open, which resends nothing until
// startResending. settled runs once the watch ends.
func (s *solanaReserve) track(raw []byte, sig solana.Signature, lastValid uint64, settled func(*openTrack)) *openTrack {
	ctx, cancel := context.WithTimeout(s.ctx, openTrackTimeout)
	t := &openTrack{landed: make(chan struct{}), done: make(chan struct{}), resend: make(chan struct{}), cancel: cancel}
	cm := s.rail.Commitment
	if cm == "" {
		cm = rpc.Finalized
	}
	resendCtx, stopResending := context.WithCancel(ctx)
	s.tracks.Add(2)
	go func() {
		defer s.tracks.Done()
		s.rebroadcast(resendCtx, t.resend, raw)
	}()
	go func() {
		defer s.tracks.Done()
		defer cancel()
		t.first, t.firstErr = s.confirm(ctx, sig, lastValid, rpc.Confirmed)
		stopResending()
		close(t.landed)
		t.res, t.err = t.first, t.firstErr
		if t.err == nil && t.res.Err == nil && cm != rpc.Confirmed {
			t.res, t.err = s.confirm(ctx, sig, lastValid, cm)
		}
		if settled != nil {
			settled(t)
		}
		close(t.done)
	}()
	return t
}

// startResending starts resending the open's bytes until it lands.
func (t *openTrack) startResending() { t.resendOnce.Do(func() { close(t.resend) }) }

// stop ends the watch and any resending: the node has refused the request,
// and doesn't land an open it refused.
func (t *openTrack) stop() { t.cancel() }

// wait returns the open's outcome at the commitment, or ctx's error if ctx
// ends first.
func (t *openTrack) wait(ctx context.Context) (rpc.SignatureResult, error) {
	select {
	case <-t.done:
		return t.res, t.err
	case <-ctx.Done():
		return rpc.SignatureResult{}, ctx.Err()
	}
}

// waitLanded returns the open's outcome at confirmed, or ctx's error if ctx
// ends first.
func (t *openTrack) waitLanded(ctx context.Context) (rpc.SignatureResult, error) {
	select {
	case <-t.landed:
		return t.first, t.firstErr
	case <-ctx.Done():
		return rpc.SignatureResult{}, ctx.Err()
	}
}

// failed reports whether a finished watch proved the open will not settle:
// it landed and failed, or expired without landing. A watch that ended on
// its own timeout or an RPC that stayed down proves neither.
func (t *openTrack) failed() bool {
	return (t.err == nil && t.res.Err != nil) || errors.Is(t.err, rpc.ErrExpired)
}

// confirm waits for the open at cm. With a socket it watches for the
// notification and, from the watch's backstop on, polls beside it, taking
// whichever decides first (solana_pubsub.go says why); without one it polls.
func (s *solanaReserve) confirm(ctx context.Context, sig solana.Signature, lastValid uint64, cm rpc.Commitment) (rpc.SignatureResult, error) {
	ps := s.pubsub.current()
	if ps == nil {
		return s.poll(ctx, sig, lastValid, cm)
	}
	rctx, cancel := context.WithCancel(ctx)
	type outcome struct {
		res     rpc.SignatureResult
		err     error
		watched bool
	}
	out := make(chan outcome, 2)
	go func() {
		res, err := rpc.Confirm(rctx, s.rail.RPC, sig, lastValid, cm, rpc.ConfirmOptions{PubSub: ps, Poll: openStatusPoll})
		out <- outcome{res, err, true}
	}()
	go func() {
		if !sleepCtx(rctx, s.pubsub.backstop) {
			out <- outcome{err: rctx.Err()}
			return
		}
		res, err := s.poll(rctx, sig, lastValid, cm)
		out <- outcome{res, err, false}
	}()
	var (
		o           outcome
		received    int
		watchFailed bool
	)
	for received < 2 {
		o = <-out
		received++
		if o.err == nil || errors.Is(o.err, rpc.ErrExpired) || ctx.Err() != nil {
			break
		}
		// A watch that failed on a read leaves the poll to decide; the poll
		// returns only a verdict or ctx's end.
		watchFailed = watchFailed || o.watched
	}
	cancel()
	// Both are drained, so neither reads the RPC after confirm returns.
	for ; received < 2; received++ {
		<-out
	}
	// A read that failed says nothing about the socket.
	if ctx.Err() == nil && !watchFailed {
		s.pubsub.decided(ps, o.watched)
	}
	return o.res, o.err
}

// poll waits for the open at cm by status reads alone, reading again after a
// failed read: an RPC blip is not evidence about the open.
func (s *solanaReserve) poll(ctx context.Context, sig solana.Signature, lastValid uint64, cm rpc.Commitment) (rpc.SignatureResult, error) {
	for {
		res, err := rpc.Confirm(ctx, s.rail.RPC, sig, lastValid, cm, rpc.ConfirmOptions{Poll: openStatusPoll})
		if err == nil || errors.Is(err, rpc.ErrExpired) || ctx.Err() != nil {
			return res, err
		}
		select {
		case <-ctx.Done():
			return rpc.SignatureResult{}, ctx.Err()
		case <-time.After(openStatusPoll):
		}
	}
}

// rebroadcast resends the open's bytes, once start closes, until ctx ends.
// It skips preflight: the first send simulated, and a resend of a landed
// open is a no-op.
func (s *solanaReserve) rebroadcast(ctx context.Context, start <-chan struct{}, raw []byte) {
	select {
	case <-ctx.Done():
		return
	case <-start:
	}
	var none uint64
	tick := time.NewTicker(openRebroadcastInterval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			_, _ = s.rail.RPC.SendTransaction(ctx, raw, rpc.SendOptions{SkipPreflight: true, MaxRetries: &none})
		}
	}
}

// close stops every open's watch and waits for them to end. A node shutting
// down stops landing the opens it served; the payer's refund backstop
// covers one that never lands.
func (s *solanaReserve) close() {
	s.cancel()
	s.tracks.Wait()
}
