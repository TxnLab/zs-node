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
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/pricing"
	"github.com/TxnLab/zerosignal/go/ticket"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/settlement"
)

// buildReceipt constructs and signs an UsageReceipt for the completed
// request. rc.admitted must be non-nil (only the ticket-gated flow
// emits receipts — plaintext passthrough doesn't). bodyHash is sha256
// over the plaintext bytes the node is about to seal (non-stream
// body, or concatenated plaintext stream frames).
//
// Rates on the ticket are microUSDC per 1,000,000 tokens. amount_charged
// bills both legs exactly per token, then clamps the total UP to the
// ticket's per-request min_price (the unified minimum charge — token +
// µALGO components, computed at reserve) and DOWN to ticket.max_price;
// the (0, 0) inference-failure case bypasses min_price and charges 0.
// All arithmetic is overflow-safe and the operator never asks for more
// than was escrowed. See chargeFor.
func (s *Server) buildReceipt(ctx context.Context, rc *requestContext, in receiptInputs) (*ticket.UsageReceipt, error) {
	if rc.admitted == nil {
		return nil, fmt.Errorf("receipt: no admitted ticket")
	}
	if s.keystore == nil && s.solana == nil {
		return nil, fmt.Errorf("receipt: keystore unavailable")
	}
	actualInput, actualOutput := in.InputTokens, in.OutputTokens
	// cachedInput is the cached-read subset of the prompt (billed at the
	// discounted CacheReadRate). Clamp to actualInput so the receipt invariant
	// CachedInputCount <= ActualInputCount holds by construction and chargeFor
	// never underflows nonCached. 0 on the dedicated image route (no token
	// input) and whenever the upstream reported no cached count.
	cachedInput := in.CachedInputTokens
	if cachedInput > actualInput {
		cachedInput = actualInput
	}
	// Clamp DOWN to BaseMax (the operator's base ceiling), not the grossed-up
	// MaxPrice escrow: amount_charged is the operator's base take, and the fee
	// rides on top within the escrow's gross-up headroom (see reserve.go).
	// The dedicated-route image path supplies a pre-computed microUSDC charge
	// (imageprice.CostMicroUSDC) directly — no synthetic tokens — still clamped
	// to BaseMax so the contract's AmountCharged ≤ MaxPrice invariant holds.
	var charged uint64
	if in.HasAmount {
		charged = in.AmountMicroUSDC
		// Apply the per-request min_price floor to a real (non-free) charge,
		// matching chargeFor's min component — so a dedicated image route still
		// recovers the per-request µALGO/token floor. A deliberately-free route
		// (amount 0) stays 0. baseMax ≥ min_price (reserve invariant), so the
		// floor can't exceed the ceiling.
		if charged > 0 && charged < rc.admitted.MinPrice {
			charged = rc.admitted.MinPrice
		}
		if charged > rc.admitted.BaseMax {
			charged = rc.admitted.BaseMax
		}
	} else {
		inRate, cacheRate, outRate := s.settleTokenRates(rc, actualInput)
		charged = chargeFor(actualInput, cachedInput, actualOutput, inRate, cacheRate, outRate, rc.admitted.MinPrice, rc.admitted.BaseMax)
		// Additive per-call charges layered ON TOP of the chat-token charge, all
		// carried in in.ExtraMicroUSDC by applyToolBilling on the SUCCESS paths:
		// rate-basis image TOOLS (Σ imageRate × Factor) plus the per-call tool fees
		// (vendor server-side tools + priced node zs_ built-ins, SPEC.md "Per-call
		// tool pricing"). They are deliberately NOT read from rc here — a failed
		// inference reaches buildReceipt via zeroCostInputs (in.ExtraMicroUSDC == 0)
		// and must bill $0 even if tools accrued fees before the failure. The
		// reserve sized BaseMax to cover chat + image budget + call_cap × rate, so
		// charged + this ≤ BaseMax holds; clamp defensively.
		if in.ExtraMicroUSDC > 0 {
			charged += in.ExtraMicroUSDC
			if charged > rc.admitted.BaseMax {
				charged = rc.admitted.BaseMax
			}
		}
	}

	// Surface zero-charge receipts at decision time so ops don't have
	// to join the settle-confirmed log with the (often earlier) provider
	// error log by ticket_id. The (0, 0) token case is the most common
	// path here — a post-admit error path that bills to zero, or a
	// stream that never captured usage.
	//
	// Only for a ticket that COULD have billed. BaseMax == 0 is a free
	// ticket — the reserve priced it at zero, which is the same predicate the
	// free-ticket quota gate keys on — and charged is clamped to BaseMax
	// above, so zero is arithmetic there, not a signal. Warning on it would
	// fire on every request a free model ever serves, including the wholly
	// successful ones, which is both pure noise at WARN and a false positive
	// by volume: this line backs the `zsnode_zero_cost_receipts` log-based
	// metric (matched on the message string — don't reword it) whose
	// dashboard panel reads as "requests that
	// failed to bill". On a free-model node that panel currently tracks total
	// traffic instead.
	//
	// This drops nothing: the old rationale for logging the non-zero-tokens
	// case was to catch "misconfigured rates (both rates 0)", but a forgotten
	// rate can't reach here — config validation rejects a model with no
	// pricing and no default_pricing at startup, so both-rates-zero is always
	// a deliberate `input_rate: 0` / `output_rate: 0` declaration (see
	// config.go ModelPricing: "A free model must be stated explicitly").
	if charged == 0 && rc.admitted.BaseMax > 0 {
		s.log.Warn("receipt: zero-cost receipt (will settle for 0 microUSDC)",
			slog.String("ticket_id", rc.ticketID),
			slog.String("model", rc.admitted.Model),
			slog.Uint64("input_tokens", actualInput),
			slog.Uint64("output_tokens", actualOutput),
			slog.Uint64("input_rate_microusdc_per_1m", rc.admitted.InputRate),
			slog.Uint64("output_rate_microusdc_per_1m", rc.admitted.OutputRate))
	}

	// ttftMs / decodeMs are the two operator-measured timings carried as
	// separate receipt fields, committed inside the receipt digest and
	// co-signed on settle(). The split is computed by splitTiming from the
	// request timeline:
	//   - requestStart    — stamped at decrypt, before admission (newRequestContext)
	//   - firstTokenAt    — first real model-output frame, streaming only
	//                        (reasoning, content, or tool-call delta — see
	//                        markFirstToken). Ends the TTFT window.
	//   - firstUpstreamFrameAt — first frame of any kind from the provider
	//                        (markUpstreamFrame). Starts the DECODE window, so
	//                        thinking a provider covered with a prelude is
	//                        measured as the generation it is.
	//   - toolExecElapsed — Σ wall-clock spent running hayai built-in tools
	//                        between iterations, subtracted from the decode
	//                        window so a multi-iteration tool loop measures
	//                        the node's own generation rate, not the latency
	//                        of the external tools it called
	// See splitTiming for the exact cases (captured first token vs.
	// non-stream / no-first-token vs. bypassed constructor).
	end := time.Now()
	ttftMs, decodeMs := splitTiming(rc.requestStart, rc.firstTokenAt, rc.firstUpstreamFrameAt, end, rc.toolExecElapsed)
	// Estimated usage must not become an on-chain throughput measurement.
	// ActualOutputCount is a streamed-frame count on that path, so tokens/sec
	// derived from it is meaningless — and settle folds it into the node's AND the
	// operator's tokensPerSecEwma, which payers rank targets by. Zeroing decodeMs
	// reuses the contract's existing `decodeMs > 0 && outputCount > 0` exclusion
	// instead of adding a second guard, and matches the semantics already
	// documented for a no-first-token receipt in proto/go/ticket/receipt.go.
	//
	// ttftMs stays: it is genuinely measured (decrypt → first output frame) and
	// belongs in latencyEwmaMs. Wire-safe — decodeMs is operator-measured, sits in
	// the node-signed canonical bytes, and is co-signed match-or-freeze, so a
	// node-chosen value matches by construction; the proxy only forwards it.
	if rc.usageEstimated {
		decodeMs = 0
	} else if rc.streamedAToken() && in.ReasoningTokens > 0 && !rc.sawReasoningFrame && !rc.decodeWindowAnchored() {
		// The provider billed reasoning tokens having streamed none of them,
		// AND said nothing at all before the answer. Nothing marks where
		// generation began, so the window above covers only the visible tail
		// while ActualOutputCount covers the thinking too. That is the shape
		// that puts a ~50 tok/s model on chain at ~2000 tok/s.
		//
		// The gate is streamedAToken, NOT decodeMs > 0. They look
		// interchangeable and are not: the extreme case here is a provider
		// that thinks for ten seconds and then returns the whole answer in
		// one frame, whose measured tail rounds to 0ms — so a decodeMs > 0
		// gate would exclude precisely the receipts most in need of the
		// fallback, silently, while passing every milder one.
		//
		// The anchored check is what keeps this from being the worse answer in
		// the case it looks like it should own. A provider that opens with a
		// prelude and THEN thinks silently also reports reasoning it never
		// streamed — but its window is already correct (it starts at the
		// prelude, so it covers the thinking and excludes prefill). Firing
		// here would overwrite that measurement with a wider one that folds
		// prefill back in, trading a right answer for a safe one.
		//
		// Suppressing the sample (decodeMs = 0, as usageEstimated does) is the
		// wrong lever HERE: the contract folds only when decodeMs > 0, so a
		// node whose every model has hidden reasoning would keep whatever
		// inflated EWMA it already holds, forever. Falling back to the whole
		// service window folds prefill into decode instead, which UNDER-states
		// throughput — bounded, wrong in the safe direction, and it converges
		// the EWMA down where suppression would pin it.
		if w := end.Sub(rc.requestStart) - rc.toolExecElapsed; w > 0 {
			decodeMs = roundToMillis(w)
		}
	}
	r := &ticket.UsageReceipt{
		TicketID:          rc.ticketID,
		ActualInputCount:  actualInput,
		ActualOutputCount: actualOutput,
		AmountCharged:     charged,
		TtftMs:            ttftMs,
		DecodeMs:          decodeMs,
		// cachedInput is already clamped to actualInput above, so the receipt
		// invariant CachedInputCount <= ActualInputCount holds by construction.
		CachedInputCount: cachedInput,
		// The payer verifies the receipt in its ticket's layout.
		Deployment: rc.admitted.Deployment,
	}
	// v2 usage-type tags. Default both directions to Tokens (the chat shape);
	// callers override OutputUsageType (e.g. Images on the dedicated image
	// route) and leave InputUsageType None when there is no token input
	// (HasAmount marks that intent so a None input isn't re-defaulted).
	r.InputUsageType = in.InputUsageType
	r.OutputUsageType = in.OutputUsageType
	r.AuxOutputUsageType = in.AuxOutputUsageType
	r.AuxOutputCount = in.AuxOutputCount
	if r.OutputUsageType == ticket.UsageTypeNone {
		r.OutputUsageType = ticket.UsageTypeTokens
	}
	if r.InputUsageType == ticket.UsageTypeNone && !in.HasAmount {
		r.InputUsageType = ticket.UsageTypeTokens
	}
	r.SetBodyHashBytes(in.BodyHash)
	// Timing + token counts are loggable (never prompt/response content).
	// Debug so it adds no Info line per request but is there when an
	// operator is diagnosing latency vs throughput. tokens_per_sec is 0 on
	// non-stream / no-first-token receipts (decode == 0), matching the
	// contract's throughput-EWMA exclusion.
	s.log.Debug("receipt timing",
		slog.String("ticket_id", rc.ticketID),
		slog.Uint64("ttft_ms", ttftMs),
		slog.Uint64("decode_ms", decodeMs),
		slog.Uint64("tokens_per_sec", r.TokensPerSec()),
		slog.Uint64("output_tokens", actualOutput),
		// reasoning_tokens is the subset of output_tokens the provider spent
		// thinking; saw_reasoning_frame says whether any of it came down the
		// wire. The pair (reasoning_tokens > 0, saw_reasoning_frame=false) is
		// the hidden-thinking shape, and is the only way an operator can tell
		// from outside that this receipt took the whole-service-window
		// fallback above rather than the measured decode window.
		slog.Uint64("reasoning_tokens", in.ReasoningTokens),
		slog.Bool("saw_reasoning_frame", rc.sawReasoningFrame),
		// True ⇒ output_tokens is a streamed-frame count and tokens_per_sec is
		// therefore 0 by construction (decode_ms zeroed above). Flagged so the
		// line is never read as observed throughput.
		slog.Bool("estimated", rc.usageEstimated))
	if err := r.Sign(ctx, s.signer(), s.cfg.Zs.SigningAddr); err != nil {
		return nil, fmt.Errorf("receipt sign: %w", err)
	}
	return r, nil
}

// roundToMillis converts a Duration to milliseconds with round-to-nearest
// semantics. Negative or zero durations return 0 (a Duration ≤ 0 means
// either an uninitialized timer or a clock that didn't move, neither of
// which carries a meaningful latency signal).
func roundToMillis(d time.Duration) uint64 {
	if d <= 0 {
		return 0
	}
	return uint64((d + time.Millisecond/2) / time.Millisecond)
}

// splitTiming derives the packed receipt timing (ttftMs, decodeMs) from the
// request timeline. It is a pure function so the split — including the
// tool-execution subtraction — is unit-testable without a live stream.
//
//   - requestStart    decrypt, before admission (newRequestContext). Zero means a
//     future code path bypassed the constructor; return (0, 0) — "no
//     signal" — rather than time.Since(zero), a ~63-trillion-ms outlier.
//   - firstTokenAt    first real model-output frame (streaming only). Zero
//     (or not strictly after requestStart) is the non-stream / no-first-
//     token case: pack ttft = total service time, decode = 0, which the
//     contract folds into latency but excludes from the throughput EWMA.
//   - decodeStart     first frame of ANY kind from the provider, including a
//     role-only prelude (requestContext.firstUpstreamFrameAt). Deliberately
//     NOT firstTokenAt: the receipt bills reasoning tokens, so a provider that
//     opens the stream and then thinks would otherwise have its whole thinking
//     phase counted as prefill while its tokens stayed in the numerator, and
//     the contract's outputCount*1000/decodeMs would report a decode rate the
//     hardware never reached. Falls back to firstTokenAt when unstamped, which
//     is the pre-split behaviour.
//   - end             receipt-build time (≈ end of generation).
//   - toolExec        Σ wall-clock spent executing hayai built-in tools
//     between iterations. Subtracted from the decode window so a tool loop
//     reflects the node's generation rate, not the external tools' latency:
//     repeated tool rounds and the model's post-tool generation all count
//     toward throughput, but the time spent waiting on DDG / web-read /
//     image-gen does not count against the operator. Inter-iteration
//     prefill stays in the window (it is genuine node work). Clamped at 0
//     in the unlikely event measured tool time exceeds the raw window.
//
// Rounds to nearest millisecond (not truncate) so a sub-ms window doesn't
// seed the EWMA at 0 — test fixtures and tool-only short-circuits routinely
// run in the µs range.
func splitTiming(requestStart, firstTokenAt, decodeStart, end time.Time, toolExec time.Duration) (ttftMs, decodeMs uint64) {
	if requestStart.IsZero() {
		return 0, 0
	}
	if firstTokenAt.IsZero() || !firstTokenAt.After(requestStart) {
		return roundToMillis(end.Sub(requestStart)), 0
	}
	ttftMs = roundToMillis(firstTokenAt.Sub(requestStart))
	// An unstamped or nonsensical decode start degrades to firstTokenAt rather
	// than to requestStart: a caller that has a first token but no upstream
	// stamp is a path that bypassed markUpstreamFrame, and silently widening
	// the window there would under-report throughput for a reason no operator
	// could see.
	if decodeStart.IsZero() || !decodeStart.After(requestStart) || decodeStart.After(firstTokenAt) {
		decodeStart = firstTokenAt
	}
	decodeWindow := end.Sub(decodeStart) - toolExec
	if decodeWindow < 0 {
		decodeWindow = 0
	}
	return ttftMs, roundToMillis(decodeWindow)
}

// receiptPersistTimeout bounds the detached post-generation work (receipt
// sign, settle-group compose, ledger MarkServed) when the request context has
// already been cancelled by a client disconnect. Generous enough for an algod
// suggested-params round-trip plus a SQLite write.
const receiptPersistTimeout = 15 * time.Second

// persistContext returns a context safe for the durable post-generation work.
// When the request ctx is still live it is returned unchanged (cancel is a
// no-op), so the happy path keeps the request's own deadline/cancellation.
// When ctx has ALREADY been cancelled — the client disconnected mid-stream —
// that work must still complete: otherwise the ticket never enters the ledger,
// the operator never posts a first-half claim, and the contract refunds the
// payer via refundInactive instead of paying the operator via settleLapsed.
// In that case it detaches from the request lifecycle (preserving values)
// under receiptPersistTimeout. The returned cancel must always be called.
func persistContext(ctx context.Context) (context.Context, context.CancelFunc) {
	if ctx.Err() == nil {
		return ctx, func() {}
	}
	return context.WithTimeout(context.WithoutCancel(ctx), receiptPersistTimeout)
}

// markServed adds the signed receipt to the settlement ledger and
// nudges the background driver to submit the operator's settle call
// (subject to the watchdog delay — see SettlementWatchdogSeconds).
// A nil store (ledger not configured) is a no-op.
//
// In the consensus-verified design the proxy normally broadcasts an
// atomic settle group within seconds of receipt delivery, so the
// driver's standalone fire is a fallback for absent payers. Setting
// Entry.NotBefore to ServedAt + WatchdogDelay gives the proxy time
// to settle atomically before the driver wastes a transaction.
//
// ErrAlreadyServed is tolerated — handlers shouldn't double-mark
// but a racy retry shouldn't blow up the response path. Any other
// error logs at warn and the response still returns to the proxy;
// the refund-inactive window on the contract backstops a skipped
// settle so the payer never loses funds.
func (s *Server) markServed(ctx context.Context, rc *requestContext, receipt *ticket.UsageReceipt) {
	if rc.admitted != nil && rc.admitted.Free && receipt != nil {
		// A free Solana turn has nothing to settle: its receipt spends the
		// node's free budget instead of writing a row.
		tokens := receipt.ActualInputCount + receipt.ActualOutputCount
		s.freeBudget.spend(tokens, rc.admitted.Credited)
		s.cm.RecordFreeTokens(tokens)
		return
	}
	if s.settlement == nil || rc.admitted == nil || receipt == nil {
		return
	}
	// The caller's persist context was the live request context when it was
	// made, and the settle-group step before this can wait (a Solana slot
	// waits for the open to land), long enough for the client to hang up.
	// A row lost then means no claim, and refund_inactive refunds work
	// already done.
	ctx, cancel := persistContext(ctx)
	defer cancel()
	now := time.Now()
	var notBefore time.Time
	// s.cfg is nil in some unit-test fixtures that construct Server
	// directly (markserved_test.go). The watchdog delay is a
	// production-only knob; defaulting to "claim immediately" when
	// no config is wired keeps those tests honest.
	if s.cfg != nil {
		if d := s.cfg.Zs.SettlementWatchdogSeconds; d > 0 {
			notBefore = now.Add(time.Duration(d) * time.Second)
		}
	}
	// The driver finds a Solana ticket through its open: whether it
	// landed, and the slot to read the account at.
	var openTxID string
	if rc.solanaOpen != nil {
		openTxID = rc.txID
	}
	err := s.settlement.MarkServed(ctx, settlement.Entry{
		TicketID:  rc.ticketID,
		Receipt:   receipt,
		MaxPrice:  rc.admitted.MaxPrice,
		PayerAddr: rc.payerAddr,
		GrantID:   rc.admitted.Grant.id,
		ServedAt:  now,
		ExpiresAt: rc.admitted.ExpiresAt,
		NotBefore: notBefore,
		// Eagerly stamp the atomic settle group's gtxn[0] (operator
		// first-half) and gtxn[1] (payer-ack) txids — we composed both
		// at receipt-end. The driver's externally-finalized path
		// preserves them, so the final ledger row carries the on-chain
		// reference even when the proxy (not the driver) submitted the
		// finalize. gtxn[1] is the disbursement-firing txn the driver
		// reads the exact payer refund from.
		SettleTxID: rc.atomicSettleTxID,
		AckTxID:    rc.atomicAckTxID,
		OpenTxID:   openTxID,
	})
	if err == nil {
		if s.nudger != nil {
			s.nudger.Nudge()
		}
		return
	}
	if errors.Is(err, settlement.ErrAlreadyServed) {
		// Double-mark is either a retry or a handler bug. Log at debug
		// and move on — the first entry's driver tick still settles it.
		s.log.Debug("settlement: ticket already in ledger",
			slog.String("ticket_id", rc.ticketID))
		return
	}
	s.log.Warn("settlement: mark-served failed; refund_inactive will backstop",
		slog.String("ticket_id", rc.ticketID),
		slog.Any("err", err))
}

// chargeFor returns the clamped amount_charged. Rates are microUSDC
// per 1,000,000 tokens (pinned into the ticket at reserve time from
// USD-per-1M config; USDC has 6 decimals so the conversion is a
// straight 1e6 scale). minPrice is the per-request minimum charge
// pinned on the ticket at reserve time (microUSDC) — see
// reserve.go::computeMinPrice. It is the unified floor: it subsumes the
// former hard-coded 1000-output-token floor (now the token component of
// min_price, sized at reserve from the model's output rate) and the
// optional µALGO-recovery component. 0 when both components were
// disabled / inapplicable (free model, oracle unavailable at reserve,
// zs.min_charge.output_tokens == 0 and zs.min_charge.algo_txns == 0).
// Semantics:
//
//   - (0, 0) is the zero-cost shortcut used by the inference-failure
//     path. It must charge 0 so the refund-in-full receipt actually
//     refunds in full; the minPrice clamp is bypassed here so a failed
//     request never produces a non-zero bill — even when the per-request
//     minimum charge was active for the issued ticket. cachedInputTokens
//     is a subset of inputTokens, so inputTokens == 0 implies no cache.
//   - The input leg splits into a cached-read subset (cachedInputTokens,
//     clamped to inputTokens) billed at cacheReadRate and the rest at
//     inputRate, summed under a SINGLE ceil (see ceilInputCost). Rounding
//     the two sub-legs together — not each separately — makes an unset
//     cache_read_rate (resolved to inputRate at reserve) bill byte-identical
//     to the old flat input leg, and keeps a real discount (cacheReadRate <
//     inputRate) always <= the flat charge. The output leg is a separate
//     ceil, unchanged. There is no output round-up — the "minimum output
//     tokens" semantics live entirely in minPrice now.
//   - The rate-based total is then clamped UP to minPrice (on non-zero
//     usage) and DOWN to baseMax — the operator's BASE ceiling (the ticket's
//     max_price BEFORE the additive-fee gross-up). Reserve-time enforces
//     minPrice <= baseMax by bumping baseMax. The protocol fee rides on top
//     within the escrow's gross-up headroom, so the actual escrowed maxPrice
//     is always >= baseMax + fee.
//   - Any overflow in the arithmetic clamps to baseMax (the operator never
//     charges a base above the reserved ceiling).
//
// Delegates to the shared, golden-vectored settle math (proto/go/pricing.ChargeFor)
// — the same code the proxy and client use to recompute and verify the charge.
func chargeFor(inputTokens, cachedInputTokens, outputTokens, inputRate, cacheReadRate, outputRate, minPrice, baseMax uint64) uint64 {
	return pricing.ChargeFor(inputTokens, cachedInputTokens, outputTokens, inputRate, cacheReadRate, outputRate, minPrice, baseMax)
}

// settleTokenRates returns the microUSDC rates to bill this request's tokens
// with: the ticket's signed rates, stepped back DOWN to the operator's base
// (below-threshold) rates when the request's measured prompt never actually
// reached the long-context threshold the reserve priced it against.
//
// It exists because the reserve and the upstream tier on different quantities.
// The reserve tiers on the RESERVED input_count, which is deliberately an upper
// bound — the caller folds in tool-loop headroom (max_tool_iterations x
// tool_headroom_per_iteration), and a previous_response_id chain reserves the
// model's whole worst case because the node cannot see the hidden history. The
// upstream tiers on the prompt of each individual API call. So a request can be
// signed into the high tier while every call the operator actually paid for was
// billed at the base rate, and the payer would eat a surcharge nobody was
// charged. The measured prompt is ground truth and only exists here, at settle.
//
// Two properties make this safe to do unilaterally at settle:
//
//   - It only ever LOWERS a rate (each is taken as a min against the signed
//     one), so amount_charged can only shrink. The payer-side receipt check is
//     amount_charged <= max_price, never an exact recompute, so a lower charge
//     is always acceptable — and it stays under both min_price's floor handling
//     and BaseMax's ceiling, which chargeFor applies afterwards.
//   - It never raises one. A request whose measured prompt DID reach the
//     threshold but whose ticket was signed at the base rate keeps the base
//     rate; the tier stays a reserve-time commitment the operator can't
//     retroactively escalate.
//
// The comparand is rc.peakPromptTokens — the largest single upstream call's
// prompt — falling back to the receipt's actualInput when no aggregating path
// stamped it. On a single-call request the two are the same number, so the
// fallback is exact. On the estimated-usage path (a stream that completed without
// the upstream ever reporting usage) actualInput is the reserved count itself, so
// no step-down happens — which is self-consistent, since that path already bills
// the reserved worst case in tokens too.
//
// Everything it needs was captured on the ticket at RESERVE
// (ConsumedTicket.BaseTier), so this reads no config and makes no network call.
// That is deliberate: re-resolving the model's pricing here would make the rebate
// depend on live upstream discovery — which reports unavailable for the whole of
// a graceful drain, exactly when requests admitted before SIGTERM are settling —
// and on the operator not having repriced since. Both failures are invisible,
// because no payer-side check recomputes amount_charged. See BaseTierRates.
func (s *Server) settleTokenRates(rc *requestContext, actualInput uint64) (inputRate, cacheReadRate, outputRate uint64) {
	inputRate, cacheReadRate, outputRate = rc.admitted.InputRate, rc.admitted.CacheReadRate, rc.admitted.OutputRate
	base := rc.admitted.BaseTier
	if base.ThresholdTokens == 0 {
		return // no tier on this model — nothing to step down from
	}
	peak := rc.peakPromptTokens
	if peak == 0 {
		peak = actualInput
	}
	if pricing.IsLongContext(peak, base.ThresholdTokens) {
		return
	}
	// Each rate is a min against the signed one, never an assignment. With the
	// base rates now captured at reserve these can only differ when the ticket
	// really was signed into the high tier, but keeping the min makes the
	// "only ever lowers" property structural rather than incidental.
	var downgraded bool
	if base.InputRate < inputRate {
		inputRate, downgraded = base.InputRate, true
	}
	if base.CacheReadRate < cacheReadRate {
		cacheReadRate, downgraded = base.CacheReadRate, true
	}
	if base.OutputRate < outputRate {
		outputRate, downgraded = base.OutputRate, true
	}
	if !downgraded {
		// A sub-threshold prompt on a tiered model that found nothing to lower:
		// the ticket was already signed at the base rates. Worth a line, because
		// this is the shape a silently-broken step-down would also produce, and
		// the rebate has no payer-side check that would catch it.
		s.log.Debug("receipt: sub-threshold prompt on a tiered model, signed rates already at base",
			slog.String("ticket_id", rc.ticketID),
			slog.String("model", rc.admitted.Model),
			slog.Uint64("peak_prompt_tokens", peak),
			slog.Uint64("threshold_tokens", base.ThresholdTokens))
		return
	}
	s.log.Info("receipt: long-context tier stepped down to base rates (measured prompt below threshold)",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", rc.admitted.Model),
		slog.Uint64("peak_prompt_tokens", peak),
		slog.Uint64("reserved_input_count", rc.admitted.InputCount),
		slog.Uint64("threshold_tokens", base.ThresholdTokens))
	return
}

// extractUsageFromNonStream peeks the upstream non-stream response for
// its top-level `usage` object. OpenAI returns usage on every non-
// stream chat-completions / responses reply; upstreams that don't
// yield (0, 0, false) and the caller emits a receipt with zero
// amount_charged — that's still strictly better than no receipt (the
// proxy's settle path refunds the full max_price).
func extractUsageFromNonStream(body []byte) (chatUsage, bool) {
	var peek struct {
		Usage *chatUsage `json:"usage"`
	}
	if err := json.Unmarshal(body, &peek); err != nil {
		return chatUsage{}, false
	}
	if peek.Usage == nil {
		return chatUsage{}, false
	}
	return peek.Usage.normalizeOutputTokens(), true
}

// extractResponsesUsage pulls the authoritative token counts out of any
// of the three terminal SSE events on OpenAI's /v1/responses API:
// response.completed, response.failed, response.incomplete. All three
// carry the same `response.usage` payload shape; only the top-level
// `type` discriminator and the response object's `status` /
// `incomplete_details` / `error` fields differ.
//
// Including failed/incomplete is intentional for billing: a model that
// generated tokens before hitting the user's max_output_tokens cap or
// content_filter has done real work, and the operator should be paid
// for those tokens — same as a chat-completions `finish_reason: "length"`
// stream that bills for every emitted token. Limiting extraction to
// response.completed would silently refund those legitimately-billable
// requests.
//
// The returned chatUsage uses chat-completions field names so downstream
// receipt construction can treat the two shapes uniformly — the rename
// (including `input_tokens_details.cached_tokens` onto
// `chatUsage.PromptTokensDetails.CachedTokens`) is responsesUsageToChat's job,
// shared with the non-streaming twin so the two endpoints can't bill
// differently. All this adds is the terminal-event discrimination.
func extractResponsesUsage(frame []byte) (chatUsage, bool) {
	var peek struct {
		Type     string `json:"type"`
		Response *struct {
			Usage *prototools.ResponsesUsage `json:"usage"`
		} `json:"response"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil {
		return chatUsage{}, false
	}
	switch peek.Type {
	case "response.completed", "response.failed", "response.incomplete":
		// terminal event — extract usage if present
	default:
		return chatUsage{}, false
	}
	if peek.Response == nil || peek.Response.Usage == nil {
		return chatUsage{}, false
	}
	return responsesUsageToChat(*peek.Response.Usage), true
}

// attachReceiptHeader seals the receipt into the X-Zs-Receipt response header.
// Must be called before WriteHeader — http.Header mutations after that are
// silently dropped.
//
// Sealed under K_response because the receipt carries ticket_id, which a
// forwarding relay could resolve to TicketRecord.payer on chain (SPEC.md § 3f).
func (s *Server) attachReceiptHeader(header map[string][]string, rc *requestContext, r *ticket.UsageReceipt) {
	enc, err := r.EncodeReceiptHeader()
	if err != nil {
		s.log.Warn("encode receipt header failed; response proceeds without a receipt", slog.Any("err", err))
		return
	}
	sealed, err := s.sealHeaderValue(rc, wire.SealedHeaderReceipt, enc)
	if err != nil {
		s.log.Warn("seal receipt header failed; response proceeds without a receipt", slog.Any("err", err))
		return
	}
	header[wire.ReceiptHeader] = []string{sealed}
}

// sealHeaderValue seals one post-response metadata value under the request's
// K_response, bound to the named header AAD. The proxy opens it with
// wire.OpenSealedHeader.
func (s *Server) sealHeaderValue(rc *requestContext, name, value string) (string, error) {
	sealer, err := s.newSealer(rc)
	if err != nil {
		return "", err
	}
	return sealer.SealHeader(name, []byte(value))
}

// attachSettleGroupHeader composes + signs the atomic settle group
// (operator-pre-signed gtxn[0] + unsigned payer-ack template gtxn[1])
// and writes it, sealed, to the X-Zs-Settle-Group response header. The
// proxy uses this to broadcast atomic settle with payer ALGO net = 0.
// Must be called before WriteHeader.
//
// Sealed under K_response because the group names the payer address outright —
// gtxn[1]'s sender, and both txns' ForeignAccounts. The transactions do go on
// chain, so encryption buys nothing against a chain observer; it buys
// everything against a relay that also holds the client's IP (SPEC.md § 3f).
//
// Soft-failure: if composition fails (e.g. algod unreachable, no
// operator signer), the response still goes out without the header
// — the proxy falls back to its standalone-ack path automatically.
// markServed remains the durable settlement record.
//
// On the Solana rail the slot carries the ticket's open_seq instead
// (solanaSettleSlot), and without it the payer sends its own ack.
func (s *Server) attachSettleGroupHeader(ctx context.Context, header map[string][]string, rc *requestContext, r *ticket.UsageReceipt) {
	if s.solana != nil {
		slot, ok := s.solanaSettleSlot(ctx, rc)
		if !ok {
			return
		}
		sealed, err := s.sealHeaderValue(rc, wire.SealedHeaderSettleGroup, slot)
		if err != nil {
			s.log.Warn("settle slot: seal failed; response proceeds without it", slog.Any("err", err))
			return
		}
		header[wire.SettleGroupHeader] = []string{sealed}
		return
	}
	if s.escrow == nil || rc.admitted == nil || rc.payerAddr == "" {
		return
	}
	ticketIDRaw, err := decodeTicketIDBase64(rc.ticketID)
	if err != nil {
		s.log.Warn("settle-group: decode ticket id failed", slog.Any("err", err))
		return
	}
	digest := ticket.ReceiptSigDigest(r)
	group, err := s.escrow.ComposeSettleGroup(ctx, escrow.SettleArgs{
		TicketIDRaw:        ticketIDRaw,
		AmountCharged:      r.AmountCharged,
		MaxPrice:           rc.admitted.MaxPrice,
		ReceiptDigest:      digest,
		TtftMs:             r.TtftMs,
		DecodeMs:           r.DecodeMs,
		InputCount:         r.ActualInputCount,
		OutputCount:        r.ActualOutputCount,
		OutputUsageType:    uint64(r.OutputUsageType),
		AuxOutputUsageType: uint64(r.AuxOutputUsageType),
		AuxOutputCount:     r.AuxOutputCount,
		PayerAddr:          rc.payerAddr,
		GrantID:            rc.admitted.Grant.id,
		OperatorOwnerAddr:  s.cfg.Zs.OwnerAddr,
		OperatorID:         s.cfg.Zs.OperatorID,
		NodeID:             s.cfg.Zs.NodeID,
		GapOpUps:           s.settleDay.GapOpUps(time.Now()),
	}, algo.SignWithAccountForATC(s.keystore, s.cfg.Zs.SigningAddr), s.cfg.Zs.SigningAddr)
	if err != nil {
		s.log.Warn("settle-group: compose failed; response proceeds without atomic settle group",
			slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		return
	}
	enc, err := escrow.EncodeSettleGroup(group)
	if err != nil {
		s.log.Warn("settle-group: encode failed", slog.Any("err", err))
		return
	}
	sealed, err := s.sealHeaderValue(rc, wire.SealedHeaderSettleGroup, enc)
	if err != nil {
		s.log.Warn("settle-group: seal failed; response proceeds without atomic settle group",
			slog.Any("err", err))
		return
	}
	header[wire.SettleGroupHeader] = []string{sealed}
	// We composed gtxn[0] (operator's settle, asOperator=true) and the
	// gtxn[1] payer-ack template, so we already know both on-chain txids —
	// the canonical bytes are fixed at sign time, sig has no effect on the
	// txid. Stash for markServed: gtxn[0] → settle_tx_id; gtxn[1] (the txn
	// that fires the disbursement inners on the happy path) → ack_tx_id, so
	// the driver can read the exact on-chain payer refund from it.
	rc.atomicSettleTxID = crypto.GetTxID(group[0].Txn)
	rc.atomicAckTxID = crypto.GetTxID(group[1].Txn)
}
