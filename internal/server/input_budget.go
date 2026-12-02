/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"log/slog"
	"math"
	"net/http"

	"github.com/TxnLab/zerosignal/go/tokenize"
)

// Inference-time input-budget enforcement (SPEC §3a). Realistic reserve
// sizing lets a caller reserve input_count from the actual body plus a
// tool-loop headroom term instead of the full context window. That is only
// safe if the node reconciles actual usage against the reserve at inference
// time — otherwise a caller could under-declare input_count and get the
// operator to serve unpaid work. This file holds that reconciliation:
//
//   - checkInitialInputBudget: the decrypted body's own input must fit the
//     reserved input_count (+ tolerance), and a previous_response_id chain
//     must have reserved worst-case. Rejected before any upstream call —
//     except at the model's ceiling, where the reserve already covers the most
//     the model can bill and the upstream's tokenizer decides fit.
//   - toolLoopBudgetForceFinal: as a tool loop's aggregate input approaches
//     the reserve, force a final synthesis (tool_choice:"none") so the user
//     still gets an answer, cut off from further tool rounds.
//
// Enforcement is gated by zs.reserve.enforce_input_budget, which defaults ON
// (config.go seeds it true; SPEC §3a). Setting it false runs "monitor mode":
// nothing is rejected or cut off, the over-budget event is only metered, and
// the node logs a startup WARN — so an operator can size the real rate before
// enforcing.

// inputBudget returns the reserved input_count grown by the configured
// tolerance (rounded up, so the budget is lenient). This is the ceiling the
// measured input is checked against.
func inputBudget(reserved uint64, tolerance float64) uint64 {
	if tolerance <= 0 {
		return reserved
	}
	slack := uint64(math.Ceil(float64(reserved) * tolerance))
	if reserved > ^uint64(0)-slack {
		return ^uint64(0)
	}
	return reserved + slack
}

// Calibration bounds for the tool-loop spend gate's projection. See
// projectNextInput for why the gate does not use the reserve bound directly.
const (
	// maxObservedBytesPerToken caps the measured ratio. A ratio this high means
	// the round was dominated by content that tokenizes far better than prose;
	// trusting it unbounded would project the next round — which may be
	// ordinary prose — far too low, and the gate would let the loop bill past
	// the reserve.
	//
	// There is deliberately NO matching floor. One would be dead code: the
	// projection is capped at the bound, and est <= bound only once
	// projectionSafetyFactor/ratio <= 1/BytesPerToken, i.e. ratio >= 2.3. Every
	// ratio below that — including every value a floor at BytesPerToken could
	// clamp to — is already absorbed by the cap, so a floor could never change
	// an outcome. Pinned by TestProjectNextInput_SubBoundRatiosCollapseToBound.
	maxObservedBytesPerToken = 6.0
	// projectionSafetyFactor pads the calibrated estimate. The observation is
	// of rounds already sent; the next round can shift content mix (a prose
	// round followed by a base64- or CJK-dense one tokenizes worse), and the
	// gate has to decide before the call that would reveal it.
	projectionSafetyFactor = 1.15
)

// overOutcome labels the metric outcome for a monitored-vs-enforced event.
func overOutcome(enforce bool, cutoff bool) string {
	switch {
	case !enforce:
		return "monitored"
	case cutoff:
		return "tool_cutoff"
	default:
		return "rejected"
	}
}

// checkInitialInputBudget measures the pre-mutation body against the reserved
// input_count and reports whether to reject the request. Three rejection
// causes:
//
//   - chain_reserve_insufficient: the body carries previous_response_id (a
//     server-side history chain the node can't see), but the reserve is below
//     the model's worst case (context_window − max_output). Only checkable
//     when the operator declares a context window for the model.
//   - context_length_exceeded: the bound exceeds the model's ceiling and either
//     the reserve is below it or the bound is past the forward cap
//     (tokenize.CeilingForwardFactor × the budget).
//   - input_budget_exceeded: the decrypted body's own input bound exceeds the
//     reserved input_count plus tolerance but not the model's ceiling — the
//     caller under-declared.
//
// A body over budget whose reserve is AT the ceiling is forwarded instead, up
// to the forward cap.
// The bound runs ~2x a real tokenizer on prose, so refusing on it turned away
// honest chats at under half the real window (SPEC §3a, wire 9.11).
//
// In monitor mode it never returns reject=true; it only records the metric.
// Safe to call once per request after admission (rc.admitted may be nil under
// ticket-gated-admission-off test configs, in which case it is a no-op).
func (s *Server) checkInitialInputBudget(ctx context.Context, rc *requestContext) (reject bool, code, message string) {
	if rc.admitted == nil {
		return false, "", ""
	}
	enforce := s.cfg.Zs.Reserve.EnforceInputBudget
	model := rc.admitted.Model

	// Chain rule: a previous_response_id request re-evaluates its full
	// accumulated history in upstream session state, which the node's
	// body-based bound cannot see, so the caller must have reserved the
	// worst case. Only enforceable when a context window is declared.
	if rc.hasResponseChain {
		if ceil, ok := s.modelInputCeiling(ctx, rc); ok && rc.admitted.InputCount < ceil {
			s.pm.RecordInputBudgetOver(model, "chain", overOutcome(enforce, false))
			s.log.Warn("reserve chain rule: previous_response_id under-reserved",
				slog.String("ticket_id", rc.ticketID),
				slog.String("model", model),
				slog.Uint64("reserved_input", rc.admitted.InputCount),
				slog.Uint64("worst_case", ceil),
				slog.Bool("enforce", enforce))
			if enforce {
				return true, "chain_reserve_insufficient",
					"a previous_response_id request must reserve the model's full context window"
			}
			return false, "", ""
		}
	}

	// Plain / initial-prompt check.
	budget := inputBudget(rc.admitted.InputCount, s.cfg.Zs.Reserve.EffectiveTolerance())
	if rc.preMutationBound <= budget {
		return false, "", ""
	}
	code, message = "input_budget_exceeded", "request input exceeds the amount reserved for this ticket"
	ceil, haveCeil := s.modelInputCeiling(ctx, rc)
	haveCeil = haveCeil && ceil > 0
	switch {
	case haveCeil && rc.admitted.InputCount >= ceil &&
		rc.preMutationBound <= saturatingMulU64(tokenize.CeilingForwardFactor, budget):
		// An honest caller sized from this same body and was clamped here, and
		// the bound runs ~2-2.6x a real tokenizer, so it cannot say whether the
		// prompt fits. Let the upstream's tokenizer judge; its too-long
		// rejection settles at zero cost like ours would have. The factor caps
		// what is forwarded, because a declared window smaller than the
		// backend's real one lets an accepted prompt bill past the reserve, and
		// the operator absorbs what escrow does not cover.
		rc.forwardedAtCeiling = true
		s.pm.RecordInputBudgetOver(model, "initial_prompt", "forwarded")
		s.log.Info("input bound over budget at the context ceiling; forwarding for the upstream to judge fit",
			slog.String("ticket_id", rc.ticketID),
			slog.String("model", model),
			slog.Uint64("measured_input", rc.preMutationBound),
			slog.Uint64("reserved_input", rc.admitted.InputCount),
			slog.Uint64("budget", budget))
		return false, "", ""
	case haveCeil && rc.preMutationBound > ceil:
		// Past the forward cap at the ceiling, or past the ceiling on a smaller
		// reserve: surface the model limit rather than a reserve-accounting
		// error that points at the ticket.
		code, message = "context_length_exceeded", "request input exceeds the model's context window"
	}
	s.pm.RecordInputBudgetOver(model, "initial_prompt", overOutcome(enforce, false))
	s.log.Warn("reserve input budget exceeded on initial body",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", model),
		slog.Uint64("measured_input", rc.preMutationBound),
		slog.Uint64("reserved_input", rc.admitted.InputCount),
		slog.Uint64("budget", budget),
		slog.String("code", code),
		slog.Bool("enforce", enforce))
	if enforce {
		return true, code, message
	}
	return false, "", ""
}

// modelInputCeiling returns the model's worst-case input ceiling —
// context_window − max_output_count — when a context window is declared for
// the request's model. ok=false means no declared window, so neither the chain
// rule nor the ceiling rules of the initial-body check can apply (the operator
// accepts the subsidy risk, same as the reserve cap).
func (s *Server) modelInputCeiling(ctx context.Context, rc *requestContext) (uint64, bool) {
	ctxCfg, ok := s.resolveReserveCeiling(ctx, rc.admitted.Model)
	if !ok || ctxCfg.ContextWindow == 0 {
		return 0, false
	}
	if ctxCfg.ContextWindow <= rc.admitted.MaxOutputCount {
		return 0, true
	}
	return ctxCfg.ContextWindow - rc.admitted.MaxOutputCount, true
}

// offersBuiltinToolsAtCeiling reports whether a request may keep its zs_*
// built-in tools. One forwarded at the ceiling may not: its first upstream call
// alone can use the whole window, so any tool round would be a second
// full-size call billing past the reserve, which escrow clamps and the operator
// absorbs. Stripping the tools rather than forcing tool_choice:"none" keeps the
// request on the plain, live-streaming path, leaves the caller's own function
// tools callable, and needs no upstream to honour tool_choice. Monitor mode
// leaves them, as it leaves every other cutoff.
func (s *Server) offersBuiltinToolsAtCeiling(rc *requestContext) bool {
	return !rc.forwardedAtCeiling || !s.cfg.Zs.Reserve.EnforceInputBudget
}

// toolLoopBudgetForceFinal is called at the top of each tool-loop iteration
// after the first. Tool-loop billing is the cross-iteration AGGREGATE input,
// so as aggIn (the input already billed) plus the next iteration's projected
// input approaches the reserve, further tool rounds would run the operator
// past what was escrowed. When that happens under enforcement, it strips the
// body to tool_choice:"none" so the next call produces a final answer
// synthesized from the tool results gathered so far — the user still gets a
// response, cut off from more tool rounds. In monitor mode it only meters and
// returns the body unchanged. Returns (body, forced).
func (s *Server) toolLoopBudgetForceFinal(rc *requestContext, body []byte, aggIn uint64) ([]byte, bool) {
	if rc.admitted == nil {
		return body, false
	}
	budget := inputBudget(rc.admitted.InputCount, s.cfg.Zs.Reserve.EffectiveTolerance())
	// aggIn is the ACTUAL aggregate prompt tokens the upstream billed so far;
	// next is this request's own measured projection of the grown body. Both
	// sides are now in the same units, which they were not when next was the
	// raw reserve bound — see projectNextInput.
	next := projectNextInput(rc, body)
	// Saturate rather than wrap. A wrapped sum is SMALL, so it would pass the
	// check below and let the loop bill past the reserve — the one direction
	// where the operator eats the difference. Shares saturatingAddU64 with
	// projectNextInput so the overflow behaviour has one implementation and one
	// table test (TestSaturatingAddU64) rather than a hand-inlined twin nothing
	// reaches.
	projected := saturatingAddU64(aggIn, next)
	if projected <= budget {
		return body, false
	}
	enforce := s.cfg.Zs.Reserve.EnforceInputBudget
	s.pm.RecordInputBudgetOver(rc.admitted.Model, "tool_loop", overOutcome(enforce, true))
	s.log.Info("tool loop reached reserved input budget",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", rc.admitted.Model),
		slog.Uint64("agg_input", aggIn),
		slog.Uint64("next_input", next),
		slog.Uint64("budget", budget),
		slog.Bool("enforce", enforce))
	if !enforce {
		return body, false
	}
	return forceFinalAnswer(body), true
}

// noteInputObservation records one completed upstream call: the text bytes the
// body carried and the prompt tokens the upstream actually billed for them.
// Their running ratio is what projectNextInput divides by.
//
// The image tile tokens are subtracted out before the text tokens are banked,
// because actual is the whole prompt — text plus vision — and folding the tile
// cost into a bytes-per-token ratio would corrupt it in the direction of a
// smaller ratio on any request carrying an image.
//
// `actual <= imageTokens` is the ONE guard standing between that subtraction
// and a uint64 underflow, and it must stay `<=`, not `==`. The two sides come
// from independent places: actual is what the upstream billed, imageTokens is
// the node's own tile ESTIMATE. actual strictly below it is ordinary, not
// pathological — v1 prices an un-annotated image at a 2048x2048 fallback the
// upstream may have billed a fraction of. Tightening this to `==` lets that
// case underflow to ~1.8e19, which pins the ratio near zero and silently
// restores the premature cut-offs this whole change removes. Such a round is
// discarded rather than clamped: nothing in it is attributable to text.
// (It also subsumes actual == 0, since imageTokens is never negative — so
// there is deliberately no separate zero check to drift out of step with it.)
//
// Accumulating totals rather than keeping only the last round is deliberate —
// it weights each observation by size, so one small round cannot swing the
// ratio the way a single-sample window would.
func (rc *requestContext) noteInputObservation(body []byte, actual uint64) {
	if rc.admitted == nil {
		return
	}
	textBytes, imageTokens := tokenize.InputTokenSplitVersion(body, rc.admitted.InputBoundVersion)
	if textBytes == 0 || actual <= imageTokens {
		return
	}
	rc.obsTextBytes += textBytes
	rc.obsTextTokens += actual - imageTokens
}

// observedRatio returns the bytes-per-token this request has been measured at,
// clamped at maxObservedBytesPerToken, and ok=false when no usable observation
// has been banked yet.
//
// It is a separate function so the "no usable observation" decision can be
// tested as a boolean. Inlined, its only observable effect was a division by
// zero: float64(bytes)/0 is +Inf, and uint64(math.Ceil(+Inf)) is
// implementation-defined in Go — it saturates on arm64 (where the bound cap
// then hides it) and wraps to 0 on amd64 (where the projection collapses to
// FlatMargin and the gate never forces again for the rest of the request). So
// an inline assertion pinned the guard on one architecture and the cap on the
// other, and could not tell which. Here it pins the guard on both.
func observedRatio(rc *requestContext) (float64, bool) {
	if rc.obsTextTokens == 0 || rc.obsTextBytes == 0 {
		return 0, false
	}
	ratio := float64(rc.obsTextBytes) / float64(rc.obsTextTokens)
	if ratio > maxObservedBytesPerToken {
		ratio = maxObservedBytesPerToken
	}
	return ratio, true
}

// projectNextInput estimates the prompt tokens the next tool-loop iteration
// will actually be billed.
//
// It deliberately does NOT use tokenize.InputTokenBoundVersion directly, which
// is what it used to do. That bound assumes 2 bytes per token — a floor chosen
// so a reserve can never be under-sized — while real prose runs about 4. As a
// reserve that conservatism is the entire point and must stay. As a SPEND GATE
// it is a systematic ~2x over-projection, and it cut live tool loops off at
// roughly half their reserved budget: a grok-4.6 request projected 85,472
// tokens for a round that actually billed 42,854, tripped a budget of 89,526
// it was nowhere near, and was forced into a premature final answer.
//
// So the text term is re-scaled by the bytes-per-token ratio this very request
// has been measured at (same model, same content mix, same tokenizer), while
// the image term is carried across untouched — it is already token arithmetic,
// not bytes, and dividing it by a prose ratio would corrupt it.
//
// Two properties keep this safe, and each one is pinned by a test:
//
//   - With no observation yet it returns the bound unchanged, so the first
//     gated iteration behaves exactly as before.
//   - The result is capped at the bound. That single cap is the whole safety
//     story — it is what makes this change unable to project more optimistically
//     than the code it replaces, for any observation, however degenerate.
//
// Note this is a per-request empirical measurement, not a corpus-fitted
// constant. tokenize/bound_v2.go records an earlier attempt to tighten the
// bound's text term globally, withdrawn because constants fitted to 40 samples
// under-counted unseen shapes by up to 3x. That failure mode does not apply
// here: the sample is the request being measured.
func projectNextInput(rc *requestContext, body []byte) uint64 {
	bound := tokenize.InputTokenBoundVersion(body, rc.admitted.InputBoundVersion)
	ratio, ok := observedRatio(rc)
	if !ok {
		return bound
	}
	textBytes, imageTokens := tokenize.InputTokenSplitVersion(body, rc.admitted.InputBoundVersion)
	textTokens := uint64(math.Ceil(float64(textBytes) / ratio * projectionSafetyFactor))
	est := saturatingAddU64(saturatingAddU64(textTokens, imageTokens), tokenize.FlatMargin)
	// The bound is an upper bound by construction; never project above it.
	if est > bound {
		return bound
	}
	return est
}

// saturatingAddU64 clamps at the uint64 max instead of wrapping, so a
// pathological body can never wrap a projection down into a tiny number that
// silently passes the budget check.
func saturatingAddU64(a, b uint64) uint64 {
	if a > ^uint64(0)-b {
		return ^uint64(0)
	}
	return a + b
}

// saturatingMulU64 is the multiply twin: a wrapped product is SMALL, and the
// forward cap it feeds would then refuse an honest body rather than admit an
// oversized one, but neither direction should depend on overflow.
func saturatingMulU64(a, b uint64) uint64 {
	if a != 0 && b > ^uint64(0)/a {
		return ^uint64(0)
	}
	return a * b
}

// forceFinalAnswer sets tool_choice:"none" on a chat- or responses-shaped
// body so the next upstream call must answer with the tool results already in
// context rather than call more tools. A malformed body is returned
// unchanged (the loop's own cap/stall guards still bound it).
func forceFinalAnswer(body []byte) []byte {
	var m map[string]json.RawMessage
	// A null body decodes without error into a nil map, which a write panics on.
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return body
	}
	m["tool_choice"] = json.RawMessage(`"none"`)
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// rejectAdmitted seals a zero-cost error for a request that was admitted but
// refused before any upstream work, choosing the streaming or buffered shape
// from the (pre-mutation) body's stream flag. Zero-cost: chargeFor returns 0 →
// settlement refunds the reserve in full, so a rejected request costs the payer
// only network fees and the operator only gas.
//
// This is the shape every post-Consume, pre-upstream refusal must use: an
// admitted request has escrow open, so it needs a receipt to settle at zero
// rather than a plaintext error that would leave the ticket to refund_inactive.
// Used by the input-budget check and the reserved-model check.
func (s *Server) rejectAdmitted(w http.ResponseWriter, ctx context.Context, rc *requestContext, kind streamKind, code, message string) {
	if streamableRequest(rc.body) {
		s.rejectAdmittedStream(w, ctx, rc, kind, code, message)
		return
	}
	body := marshalOpenAIError("invalid_request_error", code, message)
	s.maybeAttachReceipt(ctx, w, rc, zeroCostInputs(body))
	s.writeBufferedResponse(w, rc, body, http.StatusBadRequest)
}

// rejectAdmittedStream emits the sealed error over SSE, mirroring the
// pre-frame error path in runStream: build the sealer + SSE writer, write a
// kind-appropriate error frame (collected into the receipt's body_hash), a
// zero-cost receipt, then [DONE]. The receipt MUST precede [DONE] — consumers
// terminate on the sentinel and would raise MissingReceiptError otherwise.
func (s *Server) rejectAdmittedStream(w http.ResponseWriter, ctx context.Context, rc *requestContext, kind streamKind, code, message string) {
	sealer, err := s.newSealer(rc)
	if err != nil {
		s.log.Error("new response sealer failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "seal_failed", "failed to initialize response sealer")
		return
	}
	sse, err := newSSEWriter(w, sealer, rc.timer)
	if err != nil {
		s.log.Error("sse writer init failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "sse_init", err.Error())
		return
	}
	sse.writeHeaders()

	var errFrame []byte
	if kind == streamResponses {
		errFrame = marshalResponsesErrorEvent(code, message)
	} else {
		errFrame = marshalOpenAIError("invalid_request_error", code, message)
	}
	var frames [][]byte
	if rc.admitted != nil {
		buf := make([]byte, len(errFrame))
		copy(buf, errFrame)
		frames = append(frames, buf)
	}
	_ = sse.writeFrame(errFrame)
	if rc.admitted != nil {
		s.emitStreamReceipt(ctx, sse, rc, frames, chatUsage{})
	}
	_ = sse.writeDone()
}
