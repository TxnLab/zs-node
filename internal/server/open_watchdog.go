/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
)

// errOpenUnconfirmed is the cause attached to the request context when
// the in-flight watchdog determines the payer's open() app-call has
// dropped from algod's pool without confirming. Returned from
// context.Cause(ctx) so handleStreamable can distinguish this from a
// client-disconnect (context.Canceled alone) and surface a
// payment_verification_failed sealed error instead of the generic
// provider-error path.
var errOpenUnconfirmed = errors.New("payment_verification_failed: open_unconfirmed: payer's open() did not confirm on-chain")

// runOpenWatchdog polls algod for the payer's open() app-call status
// while inference runs and cancels the parent context with
// errOpenUnconfirmed once the txn has dropped from algod's pool.
//
// Decision tree per poll:
//
//   - PendingTransactionInformation returns ConfirmedRound > 0:
//     open is on-chain, settle will work — exit cleanly, no cancel.
//   - Returns ok with pool-error set: after a block, the pool re-checked
//     the group against the new ledger state and dropped it (the
//     payer's USDC moved first, say). This is the drop signal: algod
//     keeps answering 200 with pool-error for as long as it remembers
//     the rejection, so the 404 below comes only later. Cancel.
//   - Returns ok with neither: still pending in pool; keep polling.
//   - Returns "transaction not found" (algod 404): the fallback once
//     algod has forgotten the rejection. Admission proved this algod
//     saw the txn, and its lookup still finds a committed txn for
//     MaxTxnLife (1,000) rounds, so a 404 means the txn left the pool
//     without committing. Cancel.
//   - Returns any other error (network blip, connection reset,
//     5xx): transient. Keep polling rather than false-cancelling
//     a healthy request on a temporary algod outage.
//
// Both signals are this algod's view, not the network's: another
// node's pool can still commit the group, which is why the payer keeps
// refundInactive as recourse.
//
// pool-error carries algod's raw evaluator error, which names the payer
// and their balances, so only its category is logged.
func runOpenWatchdog(
	ctx context.Context,
	cancel context.CancelCauseFunc,
	a algod.Client,
	log *slog.Logger,
	openTxID string,
	pollInterval time.Duration,
	ticketID string,
) {
	if a == nil || openTxID == "" {
		return
	}
	if pollInterval <= 0 {
		pollInterval = 500 * time.Millisecond
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		info, err := a.PendingTransactionInformation(ctx, openTxID)
		switch {
		case err == nil && info.ConfirmedRound > 0:
			return
		case err == nil && info.PoolError != "":
			log.Warn("open watchdog: payer's open() rejected by the transaction pool; cancelling inference",
				slog.String("ticket_id", ticketID),
				slog.String("open_txid", openTxID),
				slog.String("pool_error", poolErrorCategory(info.PoolError)))
			cancel(errOpenUnconfirmed)
			return
		case err == nil:
			// Still pending in pool, ConfirmedRound == 0.
		case isAlgodNotFound(err):
			log.Warn("open watchdog: payer's open() dropped from pool without confirming; cancelling inference",
				slog.String("ticket_id", ticketID),
				slog.String("open_txid", openTxID),
				slog.Any("err", err))
			cancel(errOpenUnconfirmed)
			return
		default:
			// Transient algod error (timeout, connection reset,
			// 5xx). Don't cancel on a temporary blip — the next
			// poll likely succeeds. The ticker provides backoff.
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// watchSolanaOpen is runOpenWatchdog on the Solana rail: it cancels the work
// once the open's track proves it will not settle, because it landed and
// failed or its blockhash expired with no status. Nothing short of that is
// evidence, since an open forwarded to a leader can land at any moment
// until then. The track keeps following the open after the work ends.
func watchSolanaOpen(ctx context.Context, cancel context.CancelCauseFunc, t *openTrack, log *slog.Logger, ticketID string) {
	select {
	case <-ctx.Done():
	case <-t.done:
		if t.failed() {
			log.Warn("open watchdog: payer's open will not land; cancelling inference",
				slog.String("ticket_id", ticketID), slog.Bool("expired", t.err != nil))
			cancel(errOpenUnconfirmed)
		}
	}
}

// openWatchdogMinInterval floors the watchdog's poll cadence. Admission
// polls at zs.mempool_poll_interval because it is waiting on the open to
// appear; the watchdog runs for every paid request's whole inference,
// and a block every few seconds is all it can learn from.
const openWatchdogMinInterval = time.Second

// startOpenWatchdog derives the context a paid request's inference runs
// under, watched by runOpenWatchdog. Every paid path uses it: a buffered
// reply hands the payer the whole response at once, so an unwatched one
// delivers the work for an open() that will not settle. The watch runs
// only when admission verified the open() on-chain (escrow configured,
// algod wired, txID present); otherwise parent comes back unchanged.
// Callers defer rc.haltOpenWatch().
func (s *Server) startOpenWatchdog(parent context.Context, rc *requestContext) context.Context {
	solanaOpen := rc.solanaOpen != nil
	if !solanaOpen && (rc.admitted == nil || rc.txID == "" || s.algod == nil || s.cfg.Zs.EscrowAppID == 0) {
		return parent
	}
	// The watchdog cancels ctx; halting it must not, since a reply still
	// being delivered reads ctx (a cancelled one detaches the receipt).
	// So the loop runs under its own child, which halt cancels.
	ctx, cancel := context.WithCancelCause(parent)
	loopCtx, haltLoop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if solanaOpen {
			watchSolanaOpen(loopCtx, cancel, rc.solanaOpen, s.log, rc.ticketID)
			return
		}
		runOpenWatchdog(loopCtx, cancel, s.algod, s.log, rc.txID,
			max(s.cfg.Zs.MempoolPollInterval, openWatchdogMinInterval), rc.ticketID)
	}()
	rc.haltWatch = sync.OnceFunc(func() {
		haltLoop()
		<-done
	})
	return ctx
}

// haltOpenWatch stops rc's watchdog and waits for it to exit, so the
// cause it may have set on the request context is final. Safe to call
// more than once, and with no watchdog running.
func (rc *requestContext) haltOpenWatch() {
	if rc.haltWatch != nil {
		rc.haltWatch()
	}
}

// openUnconfirmed halts the watchdog and reports whether it cancelled ctx.
// A caller about to deliver work and a receipt asks this rather than
// reading the cause, which a still-running watchdog could set a moment
// after the read.
func openUnconfirmed(ctx context.Context, rc *requestContext) bool {
	rc.haltOpenWatch()
	return errors.Is(context.Cause(ctx), errOpenUnconfirmed)
}

// refuseIfOpenUnconfirmed is handleOpenUnconfirmedIfTriggered's buffered
// twin: when the watchdog has cancelled ctx it writes a sealed 402
// payment_verification_failed with no receipt (there is no ticket box to
// settle against) and returns true. Callers check it whatever the
// provider returned: an upstream reply can complete in the same instant
// as the cancel, and its content must not reach a payer whose payment
// dropped. It halts the watchdog, so call it once the work is done.
func (s *Server) refuseIfOpenUnconfirmed(ctx context.Context, w http.ResponseWriter, rc *requestContext) bool {
	if !openUnconfirmed(ctx, rc) {
		return false
	}
	s.log.Warn("open watchdog cancelled inference; refusing with payment_verification_failed",
		slog.String("ticket_id", rc.ticketID),
		slog.String("open_txid", rc.txID))
	body := marshalOpenAIError("invalid_request_error", "payment_verification_failed",
		"open_unconfirmed: payer's open() did not confirm on-chain")
	s.writeBufferedResponse(w, rc, body, http.StatusPaymentRequired)
	return true
}

// poolErrorCategory reduces algod's pool-error to a fixed label. The raw
// text is the evaluator's error, e.g. "overspend (account <payer>, data
// {...})" or "asset 31566704 missing from <payer>": a payer address and
// balance, which may reach neither a log sink nor the plaintext 402 a
// relay can read.
func poolErrorCategory(poolError string) string {
	switch {
	case strings.Contains(poolError, "overspend"):
		return "overspend"
	case strings.Contains(poolError, "underflow"):
		return "underflow"
	case strings.Contains(poolError, "missing from"):
		return "asset_missing"
	case strings.Contains(poolError, "txn dead"):
		return "txn_dead"
	default:
		return "other"
	}
}

// isAlgodNotFound reports whether an algod-client error indicates the
// txn is absent from both the pending pool and the recent-tx cache
// (the algod 404 surface). Match is substring-based on the error
// string the SDK surfaces ("transaction not found" / "404"); the SDK
// does not expose an HTTP-status-typed error so this is the practical
// classifier.
func isAlgodNotFound(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "not found") || strings.Contains(msg, " 404 ")
}
