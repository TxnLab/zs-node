/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
)

// hayaiSubstring is a heuristic substring used only for a smoking-gun
// diagnostic: if a frame classifies as FrameToolCallClient but still
// carries this substring, something upstream of the stitcher has leaked
// a hayai built-in name into the client-facing wire.
var hayaiSubstring = []byte(`"zs_`)

// peekEventType extracts the top-level `"type"` value from an SSE frame
// payload without doing a full unmarshal. Returns "" when the frame is
// not valid JSON or lacks a type field.
func peekEventType(frame []byte) string {
	var peek struct {
		Type string `json:"type"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(frame), &peek); err != nil {
		return ""
	}
	return peek.Type
}

// isToolsEchoFrame reports whether a frame is a Responses-API lifecycle
// envelope that legitimately echoes the request's `tools[]` array. Those
// echoes carry hayai built-in tool *definitions* (names like
// "zs_web_search") — that's the request's own tool catalog, not a
// leak. Excluding them keeps the trip-wire focused on frames that could
// actually exfiltrate a query, result, or tool invocation the client
// shouldn't see.
func isToolsEchoFrame(kind streamKind, frame []byte) bool {
	if kind != streamResponses {
		return false
	}
	switch peekEventType(frame) {
	case "response.created", "response.in_progress", "response.queued":
		return true
	}
	return false
}

func classLabel(c prototools.FrameClassification) string {
	switch c {
	case prototools.FrameUnknown:
		return "unknown"
	case prototools.FrameContent:
		return "content"
	case prototools.FrameTerminal:
		return "terminal"
	case prototools.FrameStatus:
		return "status"
	case prototools.FrameToolCallBuiltin:
		return "tool_call_hayai"
	case prototools.FrameToolCallClient:
		return "tool_call_client"
	default:
		return "?"
	}
}

// runStreamWithTools runs the streaming chat→tool→chat loop for a
// request whose body contains at least one hayai built-in tool entry.
//
// Design goal: hayai tool rounds are invisible to the client, client-
// defined tool calls pass through unchanged, AND the final content
// iteration streams in real time (no buffer-then-replay delay).
//
// Per-frame classification (via the stitcher) drives suppression:
//
//   - FrameContent          → flip to live, flush pre-content buffer,
//     forward frames directly.
//   - FrameToolCallBuiltin  → NEVER reaches the wire. Collected by the
//     stitcher for server-side execution; if hayai calls are stitched
//     when the iteration ends, another upstream round runs.
//   - FrameToolCallClient   → forwarded to the wire (respecting
//     live/buffered rules). The client is responsible for executing
//     these just like the standard OpenAI tool-calling flow.
//   - FrameTerminal         → suppressed when the iteration has
//     stitched hayai calls (more iterations coming); otherwise
//     forwarded as the end-of-stream.
//   - FrameStatus           → defensively dropped if echoed by
//     upstream (status events are node-originated).
//   - FrameUnknown          → buffered pre-live, forwarded post-live.
//
// An iteration that goes live AND has hayai calls is the interleaved
// case: content was already streamed (can't be unsent), so we execute
// the tools, emit status frames around the execution, and let the next
// upstream iteration stream its content into the same open SSE
// connection. The terminal from iteration N is suppressed so the final
// iteration's terminal closes the stream.
//
// Usage is aggregated across every iteration so the receipt bills the
// payer for the full tool-loop cost.
func (s *Server) runStreamWithTools(w http.ResponseWriter, ctx context.Context, rc *requestContext, kind streamKind) {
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
	// A tool-loop stream is silent across each upstream round's prefill and
	// during server-side tool execution — keep bytes flowing so an intermediary
	// idle timeout can't reset it.
	defer sse.startHeartbeat(ctx, s.cfg.Server.SSEKeepAliveInterval)()

	maxIter := s.cfg.Zs.BuiltinTools.MaxIterations
	if maxIter <= 0 {
		maxIter = 20
	}
	maxStall := s.cfg.Zs.BuiltinTools.MaxStalledIterations
	if maxStall <= 0 {
		maxStall = 3
	}
	stall := newStallTracker(maxStall)

	var (
		body                   = rc.body
		aggUsage               chatUsage
		receiptFrames          [][]byte
		receiptEmitted         bool
		sawResponsesTerminator bool
		// upstreamTruncated flips when the stream ended with no terminal event
		// (operator-side context-window failure). Hoisted so emitReceiptOnce
		// refunds a truncation in full instead of billing the partial output.
		upstreamTruncated bool
		// leakReasked bounds the re-ask of a budget-forced final round that
		// came back as unparsed tool-call markup to exactly one attempt.
		leakReasked bool
		// pendingCitations carries citations from THIS iteration's
		// tool calls forward to the NEXT iteration's first content
		// frame. We can't emit response.output_text.annotation.added
		// before a message item is open, so the drain happens inside
		// runStreamIteration on the FrameContent live-transition.
		// Responses API only — chat completions has no equivalent.
		pendingCitations []prototools.CitationEffect
		// pendingChatCitations is the Chat-API analogue. Chat has no
		// annotations field, so the drain emits a synthetic content
		// delta carrying a markdown Sources block immediately before
		// the final iteration's terminal frame (or before the buffered
		// terminals when the iteration produced no model content).
		pendingChatCitations []prototools.CitationEffect
		// markerOutputIndex counts zs_*_call markers emitted so far,
		// used as the synthetic `output_index` on each marker pair.
		// Upstream's own output items have their own per-stream indices
		// that may collide; clients are expected to correlate by item_id.
		markerOutputIndex int
	)
	ls := newLoopStats()
	collectReceiptFrame := func(frame []byte) {
		if rc.admitted == nil {
			return
		}
		buf := make([]byte, len(frame))
		copy(buf, frame)
		receiptFrames = append(receiptFrames, buf)
	}
	emitReceiptOnce := func() {
		if receiptEmitted || rc.admitted == nil {
			return
		}
		// Same billing-integrity backstop as the non-tool runStream: a CLEANLY
		// completed tool-loop stream that delivered output but carried no usage
		// chunk bills the produced-output estimate rather than settling for zero.
		// resolveStreamUsage substitutes fallbackUsage (clamped) in that case;
		// an output-free completion still bills zero. Excluded: an upstream
		// truncation (no terminal event — operator-side failure) refunds in
		// full, and a client disconnect never reaches here (context.Canceled →
		// provErr branch).
		if !upstreamTruncated {
			aggUsage = s.resolveStreamUsage(rc, aggUsage, "tool_loop_completed_without_usage", false)
		}
		s.emitStreamReceipt(ctx, sse, rc, receiptFrames, aggUsage)
		receiptEmitted = true
	}
	// haltLoop is the shared terminal for the two "model wouldn't stop
	// calling tools" outcomes — the absolute cap (cap_exceeded) and the
	// stuck-in-a-loop stall (stalled). Both emit a sealed error frame + a
	// zero-cost receipt so the proxy drives escrow.settle(0), then [DONE].
	// The error frame is collected into receiptFrames FIRST so it
	// participates in the receipt's body_hash; otherwise the proxy's
	// recomputed hash (which covers everything sealed on the wire) would
	// diverge and trigger Protest. Any pendingCitations accumulated by
	// prior tool rounds are intentionally dropped — the user is getting an
	// error, so surfacing partial Sources for an answer they never received
	// would mislead more than it helps.
	haltLoop := func(code, msg string, outcome loopOutcome) {
		// Kind-aware error shape, mirroring the provider-error and
		// upstream-truncation terminals below: a chat-style {"error":{...}}
		// frame in a Responses stream is unclassifiable and the client SDK /
		// TUI silently drops it (see marshalResponsesErrorEvent). This
		// matters most for the stall terminal — the primary guard, expected
		// to fire far more often than the rare absolute cap.
		var errFrame []byte
		switch kind {
		case streamResponses:
			errFrame = marshalResponsesErrorEvent(code, msg)
		default:
			errFrame = marshalOpenAIError("server_error", code, msg)
		}
		collectReceiptFrame(errFrame)
		_ = sse.writeFrame(errFrame)
		if rc.admitted != nil && !receiptEmitted {
			s.emitStreamReceipt(ctx, sse, rc, receiptFrames, chatUsage{})
			receiptEmitted = true
		}
		_ = sse.writeDone()
		s.finishToolLoop(rc, ls, outcome)
	}

	// Feed produced images back to the model only when it accepts image input
	// (see Server.acceptsImageInput); stable for the request, so resolve once.
	allowImageFeedback := s.acceptsImageInput(ctx, modelOf(rc))
	// Per-prompt input_image cap (0 = uncapped). Clamp the client-sent body
	// before the first upstream call too — a request already over the cap would
	// 400 before any tool runs. On Responses, tool-loop re-sends are re-clamped
	// inside appendResponsesToolOutputs; Chat never feeds images back, so its
	// count can't grow across iterations and the up-front clamp suffices.
	maxInImg := s.maxInputImagesFor(modelOf(rc))
	if maxInImg > 0 {
		if clamped, _, cerr := clampInputImages(kind, body, maxInImg); cerr == nil {
			body = clamped
		}
	}
	// Replay reasoning items across the tool round only for reasoning models,
	// or whenever the translate path folds them onto the assistant message
	// instead (see Server.replayReasoningItems). Stable for the request.
	emitReasoning := s.replayReasoningItems(ctx, modelOf(rc))

	for iter := 0; iter < maxIter; iter++ {
		// Reserve input-budget guard (SPEC §3a). Tool-loop billing is the
		// cross-iteration aggregate input; once it would run past the reserve,
		// force a final synthesis (tool_choice:"none") so this iteration answers
		// from the tool results already gathered and the stream ends cleanly
		// (receipt-before-[DONE] via the existing final-iteration path) rather
		// than opening another tool round. Skip iter==0 so the first call runs.
		forcedFinal := false
		if iter > 0 {
			if nb, forced := s.toolLoopBudgetForceFinal(rc, body, aggUsage.PromptTokens); forced {
				body = nb
				forcedFinal = true
			}
		}
		// Hold a budget-forced round so its output can still be withheld if it
		// comes back as unparsed tool-call markup instead of the answer the
		// force was supposed to produce. See runStreamIteration.
		classifyLeak := func(content string, truncated, incompleteStructured bool) (prototools.LeakScan, leakDisposition) {
			return s.classifyToolCallLeak(rc, &ls, content, forcedFinal, truncated, incompleteStructured, maxStall)
		}
		// aggUsage accumulates inside the iteration, so this round's own prompt
		// tokens are the delta across the call.
		promptBefore := aggUsage.PromptTokens
		finished, perr := s.runStreamIteration(ctx, rc, sse, kind, body, &aggUsage, collectReceiptFrame, &sawResponsesTerminator, &pendingCitations, &pendingChatCitations, forcedFinal, classifyLeak)
		// Calibrate the spend gate from what this round actually cost, so the
		// next iteration is projected from measured reality rather than the
		// reserve's 2-bytes/token floor.
		//
		// Only on a clean round. An errored one is RE-RUN by the image-cap
		// backstop below (iter--), so banking it would charge this round's
		// bytes twice against one round's tokens.
		//
		// The `>` is redundant TODAY — a zero delta is reached in practice and
		// noteInputObservation discards it on its own actual <= imageTokens
		// guard. It is kept for the case that guard cannot cover: the
		// subtraction is unsigned, so if aggUsage ever stops accumulating and
		// starts being assigned per round, a decrease would wrap to ~1.8e19 and
		// pin the measured ratio near zero for the rest of the request.
		if perr == nil && aggUsage.PromptTokens > promptBefore {
			rc.noteInputObservation(body, aggUsage.PromptTokens-promptBefore)
		}
		if perr != nil {
			// Zero-config backstop (see runToolLoopResponsesNonStream): learn
			// the upstream's per-prompt image cap from its rejection, clamp to
			// it, and redo this iteration once. The "At most N image(s)…" 400 is
			// a pre-response rejection — runStreamIteration returns it before
			// emitFn ever runs, so no frames were written and re-running is
			// side-effect-free. The !finished.live guard makes that explicit:
			// never re-run an iteration that already forwarded content, so a
			// provider that somehow emitted-then-400'd can't double-emit. The
			// dropped>0 guard bounds the retries — each one strictly shrinks the
			// image count, so even a pathological upstream that returns an
			// ever-smaller cap converges (it can't loop without dropping).
			if !finished.live {
				if limit, lok := imageLimitFromErr(perr); lok {
					if clamped, dropped, cerr := clampInputImages(kind, body, limit); cerr == nil && dropped > 0 {
						if maxInImg == 0 || limit < maxInImg {
							maxInImg = limit
						}
						body = clamped
						s.log.LogAttrs(ctx, slog.LevelInfo, "auto-clamped input images after upstream limit; retrying",
							slog.Int("limit", limit), slog.Int("dropped", dropped),
							slog.String("model", modelOf(rc)), slog.String("ticket_id", rc.ticketID))
						iter--
						continue
					}
				}
			}
			// Watchdog-cancellation: payer's open() never confirmed.
			// Mirrors the same branch in runStream — emit sealed
			// payment_verification_failed and skip the receipt.
			if s.handleOpenUnconfirmedIfTriggered(ctx, sse, rc) {
				s.finishToolLoop(rc, ls, outcomeOpenUnconfirmed)
				return
			}
			// Node-side policy refusal (xAI ZDR gate) on the first provider
			// call: seal a clean error frame from the refusal's fields + a
			// zero-cost receipt before [DONE]. Mirrors the runStream branch;
			// must precede the UpstreamError check (distinct type).
			if refusal, ok := errors.AsType[*llm.ProviderRefusalError](perr); ok {
				s.log.Warn("refusing upstream stream (policy)",
					slog.String("code", refusal.Code), slog.Int("status", refusal.Status))
				var errFrame []byte
				switch kind {
				case streamResponses:
					errFrame = marshalResponsesErrorEvent(refusal.Code, refusal.Message)
				default:
					errFrame = marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
				}
				collectReceiptFrame(errFrame)
				_ = sse.writeFrame(errFrame)
				if rc.admitted != nil && !receiptEmitted {
					s.emitStreamReceipt(ctx, sse, rc, receiptFrames, chatUsage{})
					receiptEmitted = true
				}
				_ = sse.writeDone()
				s.finishToolLoop(rc, ls, outcomePolicyRefusal)
				return
			}
			// Kind-specific error shape — chat-style `{"error":{...}}`
			// in a Responses stream is an unclassified frame that the
			// TUI silently drops. See the parallel branch in runStream.
			var errFrame []byte
			if uerr, ok := errors.AsType[*llm.UpstreamError](perr); ok {
				// Structured upstream rejection — reshape with a
				// client-meaningful code (provider_overloaded for a
				// transient overload, the upstream's own code otherwise)
				// instead of collapsing everything to provider_error.
				// Mirrors runStream so the tool-loop path classifies
				// upstream errors identically.
				s.logUpstreamRejection(rc, uerr, kindLabel(kind))
				switch kind {
				case streamResponses:
					errFrame = marshalResponsesErrorEvent(clientErrorCode(uerr), uerr.Message)
				default:
					typ, code := clientErrorTypeCode(uerr)
					errFrame = marshalOpenAIError(typ, code, uerr.Message)
				}
			} else {
				s.logProviderStreamFailure(ctx, perr, streamPathToolLoop)
				switch kind {
				case streamResponses:
					errFrame = marshalResponsesErrorEvent("provider_error", perr.Error())
				default:
					errFrame = marshalOpenAIError("server_error", "provider_error", perr.Error())
				}
			}
			collectReceiptFrame(errFrame)
			_ = sse.writeFrame(errFrame)
			if rc.admitted != nil && !receiptEmitted {
				// aggUsage is the authoritative cross-iteration total, so this
				// is the one path with real measured work to bill when the
				// policy says to. billStreamFailure decides: a disconnect bills
				// it, an operator-side failure (transient status, or none at
				// all — the backend at its admission capacity lands here) is
				// zero-cost, and a non-transient rejection bills it because the
				// request is what failed and the iterations really did run.
				// emitStreamReceipt persists on a detached context so a
				// disconnect can't abort the ledger write; settleLapsed then
				// pays the operator after the grace.
				usage := s.billStreamFailure(ctx, rc, perr, aggUsage)
				s.emitStreamReceipt(ctx, sse, rc, receiptFrames, usage)
				receiptEmitted = true
			}
			_ = sse.writeDone()
			s.finishToolLoop(rc, ls, outcomeProviderError)
			return
		}
		// A forced-final round that came back as unparsed tool-call markup.
		// Nothing was written and nothing was collected for the receipt, so the
		// round can simply be run again — once. The re-ask carries the same
		// body (tool_choice:"none" retained) and no appended tool results, so
		// it is one more call of the size the budget already committed to for
		// the final synthesis, not an open-ended round. A second leak means the
		// backend cannot produce prose here and the turn ends zero-cost rather
		// than presenting protocol text as the answer.
		if finished.heldSuppressed {
			if !leakReasked {
				leakReasked = true
				s.log.Info("re-asking the budget-forced final round after unparsed tool-call markup",
					slog.String("ticket_id", rc.ticketID), slog.String("model", modelOf(rc)))
				iter--
				continue
			}
			haltLoop("tool_call_markup_leak",
				"the model returned unparsed tool-call markup instead of a final answer after the reserved input budget was reached; nothing was charged",
				outcomeLeakSuppressed)
			return
		}
		// A tool call the upstream failed to parse, on a round where running it
		// is still permitted. Repair the assistant turn so it CLAIMS the call —
		// without that the next iteration sends a tool result with no matching
		// tool_call and a strict upstream rejects the whole request — then fall
		// into the normal execution path below, which is what buys the
		// provenance gate, status frames, citations and the stall guard.
		if finished.leakDisposition == leakRecover {
			var dispatch []prototools.ToolCall
			var rerr error
			if kind == streamChat {
				finished.assistantMsg, dispatch, rerr = prototools.RepairChatAssistantWithRecoveredCalls(
					finished.assistantMsg, finished.leak, rc.hayaiNames, s.tools.Defs())
			} else {
				finished.assistantItems, dispatch, rerr = prototools.RepairResponsesItemsWithRecoveredCalls(
					finished.assistantItems, finished.leak, rc.hayaiNames, s.tools.Defs())
			}
			if rerr != nil {
				s.log.Warn("repair assistant turn for recovered tool call", slog.Any("err", rerr))
			} else {
				finished.hayaiCalls = dispatch
			}
		}
		if len(finished.hayaiCalls) == 0 {
			// Final iteration. Either:
			//   - the stream went live (content already flushed) and
			//     ended without more hayai calls, OR
			//   - the stream produced no content and no hayai calls
			//     (client-defined tool calls were already forwarded as
			//     they arrived; or an empty provider response).
			// When Chat AND the iteration never went live AND we have
			// pending Sources to surface, emit the citations as the
			// only content delta before flushing the buffered terminal
			// frames. The live case is handled inside emitFn at the
			// FrameTerminal branch so citations can land between the
			// last model content delta and the stop chunk.
			//
			// A failed write in either flush below means the client is gone.
			// Both used to return right there, which skipped emitReceiptOnce —
			// so a turn whose answer was fully generated signed NO receipt and
			// wrote NO ledger row, and the operator was paid nothing for work
			// the payer's escrow had already funded (the escrow then stranded
			// until refundInactive). Fall through instead: every write past
			// this point is best-effort on a dead socket anyway, and the ledger
			// row is the durable record settleLapsed pays from. Frames are
			// collected only AFTER a successful write, so body_hash still
			// covers exactly what reached the wire.
			if kind == streamChat && !finished.live && len(pendingChatCitations) > 0 {
				wrap := []prototools.ToolEffect{{Citations: pendingChatCitations}}
				if payload, ok, merr := prototools.MarshalChatCitationsContentDelta(wrap); merr == nil && ok {
					if werr := sse.writeFrame(payload); werr != nil {
						s.logClientGoneAtFlush(rc, werr)
					} else {
						collectReceiptFrame(payload)
					}
				} else if merr != nil {
					s.log.Warn("marshal chat citations delta failed", slog.Any("err", merr))
				}
				pendingChatCitations = pendingChatCitations[:0]
			}
			// Flush any buffered frames — the pre-content buffer when the
			// iteration never went live, plus any terminal restored after a
			// truncated round's incomplete calls were dropped — so
			// bookkeeping or client-tool-call frames reach the wire.
			for _, f := range finished.buffered {
				if err := sse.writeFrame(f); err != nil {
					s.logClientGoneAtFlush(rc, err)
					break
				}
				collectReceiptFrame(f)
			}
			// Same upstream-truncation guard as runStream: when the
			// final iteration's stream EOFs without [DONE] (chat) /
			// response.completed | response.failed | response.incomplete
			// (responses), surface a typed error event so the TUI's
			// existing "stream error" rendering kicks in.
			switch kind {
			case streamChat:
				upstreamTruncated = !finished.upstreamTerminated
			case streamResponses:
				upstreamTruncated = !finished.upstreamTerminated
			}
			if upstreamTruncated {
				s.logUpstreamTruncation(rc, kind)
				var errFrame []byte
				switch kind {
				case streamResponses:
					errFrame = marshalResponsesErrorEvent("upstream_truncated",
						"upstream LLM stream ended without a terminal event — most often the runtime's actual context window is smaller than this operator advertises")
				default:
					errFrame = marshalOpenAIError("server_error", "upstream_truncated",
						"upstream LLM stream ended without a terminal event — most often the runtime's actual context window is smaller than this operator advertises")
				}
				collectReceiptFrame(errFrame)
				_ = sse.writeFrame(errFrame)
			}
			emitReceiptOnce()
			if kind == streamChat || finished.upstreamDone {
				_ = sse.writeDone()
			}
			s.finishToolLoop(rc, ls, outcomeOK)
			return
		}
		// Hayai tool calls: execute, append messages, next iteration.
		if err := ctx.Err(); err != nil {
			// Client disconnected between iterations — after one or more
			// completed iterations may already have produced output (e.g. a
			// rendered image whose synthetic tokens are folded into aggUsage
			// below). The provErr branch above only catches a disconnect
			// observed mid-iteration; a cancellation that lands in the window
			// after a clean iteration return would otherwise fall through here
			// and drop the accumulated usage on the floor (operator paid $0).
			// Bill the work done with the same policy and detached-persist as
			// that branch so settleLapsed pays after the grace.
			if rc.admitted != nil && !receiptEmitted {
				usage := s.billStreamFailure(ctx, rc, err, aggUsage)
				s.emitStreamReceipt(ctx, sse, rc, receiptFrames, usage)
				receiptEmitted = true
			}
			_ = sse.writeDone()
			s.finishToolLoop(rc, ls, outcomeProviderError)
			return
		}
		if stall.observe(finished.hayaiCalls) {
			// Stuck in a loop — the model kept repeating builtin tool calls
			// it already made without progress. Abort before re-running the
			// same work (and before emitting this iteration's status/marker
			// frames). Same sealed-error + zero-cost-receipt shape as the
			// cap terminal, but a distinct code/outcome so the client and the
			// metric name the real cause.
			haltLoop("tool_loop_stalled",
				"built-in tool loop stalled: model repeated tool calls without making progress",
				outcomeStalled)
			return
		}
		// Emit sealed "in progress" status frames (Responses API only —
		// Chat Completions has no OpenAI-shaped in-progress event type).
		// Each call gets a fresh item_id reused between in_progress and
		// completed so a client can correlate the pair.
		// Status frames are collected into the receipt hash like any
		// other sealed frame — both sides (node hash-at-sign, proxy
		// hash-at-verify) see them in the same order.
		statusIDs := make([]string, len(finished.hayaiCalls))
		for i := range statusIDs {
			statusIDs[i] = prototools.NewStatusItemID()
		}
		if kind == streamResponses {
			for i, c := range finished.hayaiCalls {
				// Preflight, NOT ActionForCall: these frames go out before any
				// call in the iteration executes, while zs_web_read's
				// provenance gate runs later, per-call, inside
				// executeBuiltinCalls. Advertising a read's URL here would render
				// "Reading <attacker URL>" for a fetch the node then refuses —
				// exactly the injection the gate exists to stop. A read's URL
				// rides the completed frame instead, from effects[i].Action,
				// which is set on the success path only.
				action := prototools.ActionForCallPreflight(c.Name, json.RawMessage(c.Arguments))
				if err := writeStatusFrame(sse, collectReceiptFrame, prototools.StatusEventToolCallInProgress, statusIDs[i], c, i, action); err != nil {
					s.log.Warn("write status frame failed", slog.Any("err", err))
				}
			}
		}
		// Refresh the edit-source image (see the non-stream loop) so a
		// zs_image_edit call with no `image` arg edits the latest image
		// in the conversation.
		if kind == streamResponses {
			rc.editSourceImage, _ = prototools.LatestResponsesInputImage(body)
		}
		// Time the tool execution so splitTiming can subtract it from the
		// receipt's decode window — looping for tools shouldn't count against
		// the operator's tokens/sec, but the generation around it does.
		toolStart := time.Now()
		// Stream any image tool's in-flight signals this iteration runs as
		// sealed frames keyed to the call's in_progress/completed status
		// item_id: response.zs_image.progress (numeric %) and
		// response.zs_image.partial (a preview render). Responses API only
		// (Chat has no status-frame shape, and no in_progress frame was
		// emitted above to correlate against). Both sinks are invoked
		// synchronously from inside ExecuteImage on this goroutine, so their
		// frame writes are serialized with the loop's own.
		var imageEmit *imageStreamEmitter
		if kind == streamResponses {
			imageEmit = &imageStreamEmitter{
				progress: func(callIndex int, node string, value, max int) {
					if callIndex < 0 || callIndex >= len(statusIDs) {
						return
					}
					if err := writeImageProgressFrame(sse, collectReceiptFrame, statusIDs[callIndex], value, max, node); err != nil {
						s.log.Warn("write image progress frame failed", slog.Any("err", err))
					}
				},
				partial: func(callIndex int, mime string, data []byte) {
					if callIndex < 0 || callIndex >= len(statusIDs) {
						return
					}
					if err := writeImagePartialFrame(sse, collectReceiptFrame, statusIDs[callIndex], data, mime); err != nil {
						s.log.Warn("write image partial frame failed", slog.Any("err", err))
					}
				},
			}
		}
		// Close each call out the moment it finishes rather than after
		// the whole batch: its marker items, then its citations, then its
		// completed status frame. Calls run sequentially, so on a
		// multi-search round the client now resolves one row at a time —
		// "searched X (+2 sources) / still searching Y" — instead of
		// sitting silent for the batch and flipping everything at once.
		//
		// Per-call ordering is unchanged (a call's markers still precede
		// its completed frame); only the interleaving across calls is.
		// Frames stay monotonically ordered and each is receipt-collected
		// as it is written, so the body_hash is unaffected.
		//
		// Responses API only — chat completions has no shape for markers
		// or status events and accumulates its citations after the batch.
		var onCallDone callDoneFn
		if kind == streamResponses {
			onCallDone = func(i int, eff prototools.ToolEffect) {
				if len(eff.CallItem) > 0 {
					if err := writeMarkerFrame(sse, collectReceiptFrame, true, markerOutputIndex, eff.CallItem); err != nil {
						s.log.Warn("write marker added frame failed", slog.Any("err", err))
					}
					if err := writeMarkerFrame(sse, collectReceiptFrame, false, markerOutputIndex, eff.CallItem); err != nil {
						s.log.Warn("write marker done frame failed", slog.Any("err", err))
					}
					markerOutputIndex++
				}
				if len(eff.Citations) > 0 {
					pendingCitations = append(pendingCitations, eff.Citations...)
				}
				if i < 0 || i >= len(finished.hayaiCalls) {
					return
				}
				// eff is this call's own effect, so Action is nil unless the
				// tool actually ran — which is what lets a zs_web_read
				// advertise its URL here and nowhere earlier.
				if err := writeStatusFrame(sse, collectReceiptFrame, prototools.StatusEventToolCallCompleted, statusIDs[i], finished.hayaiCalls[i], i, eff.Action); err != nil {
					s.log.Warn("write status frame failed", slog.Any("err", err))
				}
			}
		}
		results, effects, attachments, iterStats := s.executeBuiltinCalls(ctx, rc, iter, finished.hayaiCalls, imageEmit, onCallDone)
		rc.toolExecElapsed += time.Since(toolStart)
		ls.merge(iterStats)
		// Chat path: no markers (no shape for them), no status events
		// (no OpenAI Chat event type for in_progress/completed). Just
		// accumulate citations for emission before the next iteration's
		// terminal frame.
		if kind == streamChat {
			for _, eff := range effects {
				if len(eff.Citations) > 0 {
					pendingChatCitations = append(pendingChatCitations, eff.Citations...)
				}
			}
		}
		switch kind {
		case streamChat:
			body, err = prototools.AppendToolMessagesChat(body, finished.assistantMsg, results)
		case streamResponses:
			body, err = appendResponsesToolOutputs(body, finished.assistantItems, results, attachments, allowImageFeedback, maxInImg, emitReasoning)
		}
		if err != nil {
			s.log.Error("append tool messages failed", slog.String("err_category", errCategory(err)))
			errFrame := marshalOpenAIError("server_error", "tool_loop_append_failed", err.Error())
			collectReceiptFrame(errFrame)
			_ = sse.writeFrame(errFrame)
			if rc.admitted != nil && !receiptEmitted {
				s.emitStreamReceipt(ctx, sse, rc, receiptFrames, chatUsage{})
				receiptEmitted = true
			}
			_ = sse.writeDone()
			s.finishToolLoop(rc, ls, outcomeAppendError)
			return
		}
	}

	// Absolute cap exceeded — the model kept making (distinct, progressing)
	// tool rounds past MaxIterations without settling. The stall guard above
	// catches the more common stuck-in-a-loop case first; this backstop only
	// fires for a long distinct-but-useless chain. Same sealed-error +
	// zero-cost-receipt terminal as a stall (see haltLoop).
	haltLoop("tool_loop_cap_exceeded", "built-in tool loop exceeded max iterations", outcomeCapExceeded)
}

// logClientGoneAtFlush records that the caller's socket died while the final
// iteration was flushing its trailing frames. Worth its own line because the
// stream still terminates as `ok` — the model produced the answer and the
// receipt bills it — so without this the operator has no signal that the bytes
// never landed. The write error is a transport error, never response content.
func (s *Server) logClientGoneAtFlush(rc *requestContext, err error) {
	s.log.Warn("client went away while flushing the final frames; billing the work produced",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", modelOf(rc)),
		slog.Any("err", err))
}

// iterationResult carries everything the loop controller needs after an
// iteration closes: whether the iteration went live (wrote content to
// the wire), the stitched hayai tool calls (empty → final iteration),
// the assistant re-append payload (chat: single message; responses:
// output items list), and buffered frames (flushed in the final
// iteration if the stream never went live).
type iterationResult struct {
	live           bool
	hayaiCalls     []prototools.ToolCall
	assistantMsg   json.RawMessage   // chat variant
	assistantItems []json.RawMessage // responses variant
	buffered       [][]byte
	// leak / leakDisposition carry the verdict on tool-call markup the
	// upstream failed to parse into a structured call. Set only when the
	// round stitched no hayai calls; leakNone otherwise.
	leak            prototools.LeakScan
	leakDisposition leakDisposition
	// heldSuppressed reports that this round ran under hold (the reserve
	// budget had forced it final), leaked, and its frames were therefore
	// DISCARDED — nothing reached the wire and nothing was collected for the
	// receipt. The controller decides whether to re-ask or terminate.
	heldSuppressed bool
	// upstreamTerminated records what arrived from the provider, independently
	// of whether a pending built-in call caused the terminal to be withheld from
	// the client. If that call is later found incomplete, the controller can
	// preserve the legitimate length/incomplete outcome instead of synthesizing
	// upstream_truncated.
	upstreamTerminated bool
	// upstreamDone distinguishes a provider-sent plaintext [DONE] from a
	// Responses terminal event. Native Responses streams sometimes send both;
	// when the sentinel was suppressed with an incomplete call, it still must be
	// restored after the receipt.
	upstreamDone bool
}

// runStreamIteration opens one upstream SSE stream on body, stitches
// frames via the endpoint-appropriate stitcher, and selectively
// forwards, buffers, or suppresses each frame based on the stitcher's
// classification. Returns the stitched iteration state: hayaiCalls
// drives whether another iteration runs, and live records whether
// content was already streamed to the wire.
//
// aggUsage is updated in-place with this iteration's usage; the
// caller holds the aggregate across all iterations.
func (s *Server) runStreamIteration(
	ctx context.Context,
	rc *requestContext,
	sse *sseWriter,
	kind streamKind,
	body []byte,
	aggUsage *chatUsage,
	collectReceiptFrame func([]byte),
	sawResponsesTerminator *bool,
	pendingCitations *[]prototools.CitationEffect,
	pendingChatCitations *[]prototools.CitationEffect,
	hold bool,
	classifyLeak func(content string, truncated, incompleteStructured bool) (prototools.LeakScan, leakDisposition),
) (finished iterationResult, provErr error) {
	var (
		chatStitcher *prototools.ChatToolCallStitcher
		respStitcher *prototools.ResponsesToolCallStitcher
		buffered     [][]byte
		// terminal frames withheld only because a built-in call appeared to be
		// pending. They are restored if end-of-iteration sanitation removes every
		// pending built-in call as incomplete.
		suppressedTerminals [][]byte
		live                bool
		upstreamTerminated  bool
		upstreamDone        bool
		// iterStartedContent flips on the first non-whitespace
		// FrameContent of the iteration so the leading-whitespace trim
		// runs at most once per iteration boundary. Reset to false at
		// every runStreamIteration call so a fresh iteration after a
		// tool round gets its own boundary trim. Chat-path only.
		iterStartedContent bool
	)
	if kind == streamChat {
		chatStitcher = prototools.NewChatToolCallStitcher(rc.hayaiNames)
	} else {
		respStitcher = prototools.NewResponsesToolCallStitcher(rc.hayaiNames)
	}

	cloneFrame := func(f []byte) []byte {
		b := make([]byte, len(f))
		copy(b, f)
		return b
	}

	// hayaiPending returns the number of hayai tool calls stitched so
	// far this iteration. Used to decide whether a terminal frame
	// closes the stream for the client or just ends an invisible round
	// (next iteration will send its own terminal).
	hayaiPending := func() int {
		var calls []prototools.ToolCall
		if chatStitcher != nil {
			calls = chatStitcher.ToolCalls()
		} else {
			calls = respStitcher.ToolCalls()
		}
		return len(filterHayaiCalls(calls, rc.hayaiNames))
	}

	emitFn := func(frame []byte) error {
		// Count output frames across all iterations for the no-usage fallback
		// estimate (see fallbackUsage) — matters only if the loop ends without
		// captured usage but produced output (client disconnect mid-iteration).
		if rc.admitted != nil && isOutputFrameCheap(frame, kind) {
			rc.outputFramesSeen++
		}
		if isDoneFrame(frame) {
			// Never forwarded from here, live or not: the controller writes the
			// receipt and then [DONE] once it knows this round is the last. A
			// live round that ends with no structured call can still be
			// recovered from leaked markup, and a [DONE] written here would put
			// the receipt ahead of the next round, which a client never reads.
			// Never put it in buffered: those entries are sealed JSON frames.
			upstreamTerminated = true
			upstreamDone = true
			return nil
		}

		var class prototools.FrameClassification
		if chatStitcher != nil {
			class = chatStitcher.Observe(frame)
		} else {
			class = respStitcher.Observe(frame)
		}

		// Trip-wire: any zs-prefixed bytes on a frame that would
		// otherwise be forwarded (FrameToolCallClient bypasses the
		// buffer, FrameUnknown forwards when live) indicates either a
		// rewriter gap or a classification miss. This should never fire
		// once the stitcher classifies correctly.
		if (class == prototools.FrameToolCallClient || class == prototools.FrameUnknown) && !isToolsEchoFrame(kind, frame) {
			if bytes.Contains(frame, hayaiSubstring) {
				// Diagnostic only — never log frame bytes: this frame is
				// client-facing content (tool-call delta or forwarded
				// model output), which must not reach logs. Metadata only.
				slog.Warn("zs-prefixed content on non-suppressed frame",
					"kind", kindLabel(kind),
					"event_type", peekEventType(frame),
					"class", classLabel(class),
					"live", live,
				)
			}
		}

		// Capture usage regardless of live state. Responses usage is
		// carried inside response.completed (terminal); chat usage rides
		// either a standalone usage-only chunk (OpenAI) or the final
		// content chunk (GLM/z.ai). Bill off either (SawUsage); strip from
		// the client-visible stream only the standalone shape we injected
		// (SawUsageChunk) — a combined content+usage chunk must reach the
		// client intact so it keeps the final content + finish_reason.
		stripUsageFrame := false
		if kind == streamChat {
			if chatStitcher.SawUsage() {
				u := chatStitcher.Usage()
				// SawUsage is sticky — detect fresh capture by
				// whether this frame itself contains `"usage"`.
				if containsUsageField(frame) {
					// GeneratedOutputTokens, not CompletionTokens: on an upstream
					// that reports reasoning separately, the raw field is visible
					// output only and would bill a fraction of the work.
					asChat := chatUsage{PromptTokens: u.PromptTokens, CompletionTokens: u.GeneratedOutputTokens(), TotalTokens: u.TotalTokens}
					if c := u.CachedTokens(); c > 0 {
						asChat.PromptTokensDetails = &promptTokensDetails{CachedTokens: c}
					}
					if r := u.ReasoningTokens(); r > 0 {
						asChat.CompletionTokensDetails = &completionTokensDetails{ReasoningTokens: r}
					}
					s.logStreamUsage(rc, asChat, kind)
					addUsage(aggUsage, asChat)
					// The aggregate bills; the per-iteration peak decides the
					// long-context tier, since the upstream prices each call on its
					// own prompt.
					rc.notePromptTokens(asChat.PromptTokens)
					// Meter this iteration's vendor server-side tool calls off the
					// terminal usage frame (structured usage on xAI); summed across
					// the streaming loop, once per iteration.
					s.meterVendorToolCalls(rc, frame)
					if rc.usageFrameInjected && chatStitcher.SawUsageChunk() {
						stripUsageFrame = true
					}
				}
			}
		} else {
			// Capture usage on any terminal Responses event — completed,
			// failed, or incomplete. The stitcher parses usage from all
			// three; billing must follow suit so the operator gets paid
			// for partial-but-real work (max_output_tokens hit, content
			// filter cut-off, mid-generation failure with usage reported).
			if class == prototools.FrameTerminal && containsResponsesTerminator(frame) {
				u := respStitcher.Usage()
				asChat := chatUsage{PromptTokens: u.InputTokens, CompletionTokens: u.GeneratedOutputTokens(), TotalTokens: u.TotalTokens}
				if c := u.CachedTokens(); c > 0 {
					asChat.PromptTokensDetails = &promptTokensDetails{CachedTokens: c}
				}
				if r := u.ReasoningTokens(); r > 0 {
					asChat.CompletionTokensDetails = &completionTokensDetails{ReasoningTokens: r}
				}
				s.logStreamUsage(rc, asChat, kind)
				addUsage(aggUsage, asChat)
				// The aggregate bills; the per-iteration peak decides the
				// long-context tier, since the upstream prices each call on its own
				// prompt.
				rc.notePromptTokens(asChat.PromptTokens)
				// Meter this iteration's vendor server-side tool calls off the
				// terminal response.completed frame (structured usage + output[]);
				// summed across the streaming loop, once per iteration.
				s.meterVendorToolCalls(rc, frame)
			}
		}

		switch class {
		case prototools.FrameContent:
			// Leading-whitespace trim on the FIRST non-whitespace content
			// frame of the iteration, Chat-only. Some models (Qwen3 in
			// thinking mode especially) emit leading "\n\n" when
			// continuing after a tool round whose stitched assistant
			// message had content:null. The trim strips that artifact
			// from the wire without mutating the stitcher's contentBuf —
			// the next iteration's body still carries the model's exact
			// emitted bytes.
			if kind == streamChat && !iterStartedContent {
				if trimmed, drop, terr := prototools.TrimChatContentDeltaLeadingSpace(frame); terr != nil {
					s.log.Warn("trim chat content leading whitespace", slog.Any("err", terr))
				} else {
					if drop {
						return nil
					}
					if trimmed != nil {
						frame = trimmed
					}
					iterStartedContent = true
				}
			}
			if !live {
				for _, b := range buffered {
					collectReceiptFrame(b)
					if err := sse.writeFrame(b); err != nil {
						return err
					}
				}
				buffered = nil
				live = true
				// Drain pending citations from prior tool rounds. They
				// must arrive AFTER the message item opens (already
				// signaled by upstream's output_item.added) and BEFORE
				// the first text delta below — otherwise SDK
				// implementations that validate annotations against an
				// open output_text content part will reject them.
				// Responses API only — chatStitcher has no equivalent.
				if respStitcher != nil && pendingCitations != nil && len(*pendingCitations) > 0 {
					itemID, outputIdx, ok := respStitcher.CurrentMessageItem()
					if ok {
						for i, c := range *pendingCitations {
							annFrame, err := prototools.MarshalAnnotationAddedFrame(itemID, outputIdx, 0, i, c)
							if err != nil {
								s.log.Warn("annotation frame marshal failed", slog.Any("err", err))
								continue
							}
							collectReceiptFrame(annFrame)
							if err := sse.writeFrame(annFrame); err != nil {
								return err
							}
						}
					} else {
						s.log.Warn("pending citations dropped — no message item open",
							slog.Int("count", len(*pendingCitations)))
					}
					*pendingCitations = (*pendingCitations)[:0]
				}
			}
			collectReceiptFrame(frame)
			return sse.writeFrame(frame)

		case prototools.FrameToolCallBuiltin:
			// Hayai call fragments are collected by the stitcher and
			// executed server-side; they never reach the wire.
			return nil

		case prototools.FrameToolCallClient:
			// Client-defined tool-call fragments always pass through
			// immediately. Forwarding bypasses the pre-content buffer
			// so a mixed iteration (hayai + client calls) doesn't
			// drop the client fragments when the buffer is discarded
			// for the next hayai-triggered iteration.
			if bytes.Contains(frame, hayaiSubstring) {
				slog.Warn("zs-prefixed name on client tool-call path",
					"kind", kind,
					"zs_names_len", len(rc.hayaiNames),
				)
			}
			collectReceiptFrame(frame)
			return sse.writeFrame(frame)

		case prototools.FrameUnknown:
			if live {
				collectReceiptFrame(frame)
				return sse.writeFrame(frame)
			}
			buffered = append(buffered, cloneFrame(frame))
			return nil

		case prototools.FrameTerminal:
			if kind == streamResponses && containsResponsesTerminator(frame) {
				upstreamTerminated = true
			}
			// Suppress terminal frames when another iteration is
			// coming. The next upstream stream will emit its own
			// terminal, which will be forwarded when the loop finally
			// settles on a content-only iteration.
			if hayaiPending() > 0 {
				if !stripUsageFrame {
					suppressedTerminals = append(suppressedTerminals, cloneFrame(frame))
				}
				return nil
			}
			// Final-iteration terminator reaching the wire — flag it
			// so the controller's upstream-truncation guard knows the
			// iteration ended cleanly. Responses-only: chat's [DONE]
			// sets upstreamDone at the top of emitFn.
			if kind == streamResponses && sawResponsesTerminator != nil {
				*sawResponsesTerminator = true
				// Operator-visibility: response.failed / response.incomplete
				// ARE upstream rejections (most often a context overflow
				// that surfaced as an upstream-side error rather than a
				// silent connection drop). The TUI already renders them
				// to the user; this just bumps the metric so the rate
				// shows up in /metrics.
				if bytes.Contains(frame, responseFailedNeedle) || bytes.Contains(frame, responseIncompleteNeedle) {
					s.logUpstreamStreamFailure(rc, frame)
				}
			}
			// Chat: drain pending Sources before any terminal-class
			// frame so they land between the last model content delta
			// and the stop / usage chunk. Drains exactly once per final
			// iteration (cleared after emit). The !live final-iteration
			// case is handled in the controller, before buffered frames
			// flush.
			if kind == streamChat && live && pendingChatCitations != nil && len(*pendingChatCitations) > 0 {
				wrap := []prototools.ToolEffect{{Citations: *pendingChatCitations}}
				if payload, ok, merr := prototools.MarshalChatCitationsContentDelta(wrap); merr == nil && ok {
					collectReceiptFrame(payload)
					if werr := sse.writeFrame(payload); werr != nil {
						return werr
					}
				} else if merr != nil {
					s.log.Warn("marshal chat citations delta failed", slog.Any("err", merr))
				}
				*pendingChatCitations = (*pendingChatCitations)[:0]
			}
			if live {
				if stripUsageFrame {
					return nil
				}
				collectReceiptFrame(frame)
				return sse.writeFrame(frame)
			}
			// Buffer terminal frames — the controller flushes them
			// in the final-iteration branch.
			buffered = append(buffered, cloneFrame(frame))
			return nil

		case prototools.FrameStatus:
			// Status events are node-originated. Drop any upstream
			// echo defensively so the wire only sees the ones we emit.
			return nil
		}
		return nil
	}

	// Hold-and-replay, used ONLY on a round the reserve input budget already
	// forced to be final. Content normally goes to the wire the instant the
	// first FrameContent arrives (live flips below), which is right: streaming
	// is the product. But a forced round is the one round that must either
	// produce an answer or produce nothing — if it comes back as unparsed
	// tool-call markup we have to be able to NOT send it, and by iteration end
	// live content is unrecallable. So for that one round the provider drives a
	// collector, the decision is made once the stream closes, and the frames
	// are then either replayed through the real emitFn in order or dropped
	// whole. The cost is that a forced round bursts at the end instead of
	// streaming; it is bounded to one round under enforce_input_budget with the
	// reserve actually spent. Do not "optimize" this onto the general path.
	//
	// Receipt integrity is preserved by construction: collectReceiptFrame runs
	// inside emitFn at WRITE time, so a dropped round contributes nothing to
	// receiptFrames and a replayed round contributes exactly what went on the
	// wire. The keepalive heartbeat keeps running through the hold window, so a
	// silent forced round can't be idle-killed by an L7 hop.
	var held [][]byte
	// The provider callback is the ONLY seam that sees a frame at the instant
	// the upstream produced it, so the timing stamps live here, above the hold
	// branch — a budget-forced round replays its frames through emitFn after
	// the stream has closed, which would date them to the replay. That is
	// currently unreachable rather than a live bug (the force is skipped for
	// iter==0, so a held round always follows one that already stamped), and
	// the placement is what keeps `never forced first` from silently becoming
	// load-bearing. Everything about DELIVERY — outputFramesSeen, the receipt
	// frame collection — stays in emitFn, where it belongs.
	drive := func(frame []byte) error {
		// Stamp TTFT on the first real-output frame across all iterations —
		// a chat content/tool_call delta or a responses output_text.delta.
		// Idempotent, so the first model token of the loop wins regardless
		// of which iteration produced it.
		rc.markFirstToken(frame, kind)
		rc.markUpstreamFrame(frame, kind)
		if hold {
			held = append(held, cloneFrame(frame))
			return nil
		}
		return emitFn(frame)
	}

	switch kind {
	case streamChat:
		provErr = s.provider.ChatCompletionStream(ctx, body, drive)
	case streamResponses:
		provErr = s.provider.ResponseStream(ctx, body, drive)
	}
	if provErr != nil && upstreamTerminated {
		// The upstream finished the round and then failed, as when a stream
		// resets after its [DONE]. The round's outcome is its terminal, as in
		// runStream, where the receipt goes out at [DONE] and the late error
		// changes nothing. Treating it as a failure would refund a delivered
		// answer and show the client an error after finish_reason.
		s.log.LogAttrs(ctx, slog.LevelWarn, "provider stream failed after the round's terminal; round kept",
			slog.String("err_category", errCategory(provErr)),
			slog.String("path", streamPathToolLoop))
		provErr = nil
	}
	if provErr != nil {
		return iterationResult{live: live}, provErr
	}

	var leak prototools.LeakScan
	disp := leakNone
	if hold {
		// Classify off a THROWAWAY stitcher: the real one must observe each
		// frame exactly once, and it will, during the replay below.
		var content string
		var probeCalls []prototools.ToolCall
		var probeTruncated bool
		if kind == streamChat {
			probe := prototools.NewChatToolCallStitcher(rc.hayaiNames)
			for _, f := range held {
				probe.Observe(f)
			}
			content, probeCalls = probe.Content(), probe.ToolCalls()
			probeTruncated = probe.FinishReason() == finishReasonLength
		} else {
			probe := prototools.NewResponsesToolCallStitcher(rc.hayaiNames)
			for _, f := range held {
				probe.Observe(f)
			}
			content, probeCalls = probe.Content(), probe.ToolCalls()
			probeTruncated = probe.Status() == responsesStatusIncomplete
		}
		probeHayai := filterHayaiCalls(probeCalls, rc.hayaiNames)
		probeHayai, incompleteStructured := dropIncompleteToolCalls(probeHayai, probeTruncated)
		if len(probeHayai) == 0 && classifyLeak != nil {
			leak, disp = classifyLeak(content, probeTruncated, incompleteStructured > 0)
		}
		if disp == leakSuppress {
			// Nothing was written and nothing was collected — the controller
			// is free to re-ask this same round or to terminate.
			return iterationResult{leak: leak, leakDisposition: disp, heldSuppressed: true}, nil
		}
		for _, f := range held {
			if err := emitFn(f); err != nil {
				return iterationResult{live: live}, err
			}
		}
	}

	// Stitch the iteration's final state. Tool calls are reported to
	// the controller regardless of live state so the interleaved
	// content-then-tool case can drive another iteration.
	var calls []prototools.ToolCall
	var content string
	var truncated bool
	if chatStitcher != nil {
		calls, content = chatStitcher.ToolCalls(), chatStitcher.Content()
		truncated = chatStitcher.FinishReason() == finishReasonLength
	} else {
		calls, content = respStitcher.ToolCalls(), respStitcher.Content()
		truncated = respStitcher.Status() == responsesStatusIncomplete
	}
	hayaiCalls := filterHayaiCalls(calls, rc.hayaiNames)
	// The announce/arguments split is what makes this necessary. A stream can
	// carry a tool call's ANNOUNCE delta (id + name, `arguments:""`) and then
	// stop before the arguments ever arrive — and Kronk ≥1.30.4 discards the
	// whole round's structured calls on a length stop, so the completing delta
	// is never sent at all. The stitcher faithfully reports that as a call,
	// `hayaiCalls` is non-empty, and the loop dispatches a tool the model never
	// finished asking for — with the classifier below never consulted, because
	// it only runs when there are no structured calls.
	//
	// `truncated` is what separates that from a zero-argument call the model
	// DID finish asking for; see prototools.CompleteToolArguments.
	hayaiCalls, incompleteStructured := dropIncompleteToolCalls(hayaiCalls, truncated)
	if !hold && len(hayaiCalls) == 0 && classifyLeak != nil {
		// On a live round the markup has already gone to the client frame by
		// frame and cannot be un-sent, so leakVoidRound cannot strip here the
		// way the non-streaming loops do. What it still buys is the half that
		// matters: recovery is withheld, so a call the model never finished
		// authoring is not dispatched.
		leak, disp = classifyLeak(content, truncated, incompleteStructured > 0)
	}
	if len(hayaiCalls) == 0 && incompleteStructured > 0 {
		// The terminal was legitimate; it was withheld only because the announce
		// fragment made the call look pending. Once sanitation proves there is no
		// executable built-in call, put the terminal back on the final wire —
		// but a Responses terminal repeats the round's whole output snapshot
		// inside `response.output`, dropped zs_* call included, so it must be
		// sanitized on the way out or the client is handed a function_call it is
		// expected to execute and cannot. Chat needs no equivalent: its terminal
		// is a bare delta carrying finish_reason, never accumulated tool_calls.
		for _, f := range suppressedTerminals {
			if kind == streamResponses {
				if clean, n, serr := prototools.SanitizeIncompleteBuiltinCallsResponsesEvent(f, rc.hayaiNames, truncated); serr == nil && n > 0 {
					f = clean
				} else if serr != nil {
					s.log.Warn("sanitize restored responses terminal", slog.Any("err", serr))
				}
			}
			buffered = append(buffered, f)
		}
	}
	result := iterationResult{
		live:               live,
		hayaiCalls:         hayaiCalls,
		buffered:           buffered,
		leak:               leak,
		leakDisposition:    disp,
		upstreamTerminated: upstreamTerminated,
		upstreamDone:       upstreamDone,
	}
	// The assistant turn is also needed when a call is being RECOVERED from
	// markup — that round has no structured calls by definition, so gating on
	// hayaiCalls alone would hand the repair helper an empty message.
	if len(hayaiCalls) > 0 || disp == leakRecover {
		if chatStitcher != nil {
			result.assistantMsg = chatStitcher.AssistantMessage()
		} else {
			result.assistantItems = respStitcher.OutputItems()
		}
	}
	return result, nil
}

// writeStatusFrame seals and emits one hayai tool-round status event
// (in_progress or completed) through the sseWriter. The sealer's frame
// counter advances like any other data frame. itemID correlates the
// in_progress / completed pair for the same call. The frame is also
// recorded via collectReceipt so the signed UsageReceipt's body_hash
// matches the proxy-side hash (which counts every decrypted frame).
//
// action (optional, nil-safe) describes what the round is doing — the
// search query, the page URL, the sources found — so the client can label
// the round concretely. A nil action marshals to exactly the pre-9.4 shape.
// Note it is prompt-derived content: it belongs on the sealed wire and
// nowhere near a log line.
func writeStatusFrame(sse *sseWriter, collectReceipt func([]byte), eventType, itemID string, c prototools.ToolCall, outputIndex int, action *prototools.ToolAction) error {
	payload, err := prototools.MarshalToolCallStatusWithAction(eventType, itemID, c.Name, c.ID, outputIndex, action)
	if err != nil {
		return err
	}
	collectReceipt(payload)
	return sse.writeFrame(payload)
}

// writeImageProgressFrame seals and emits one image-progress event
// (response.zs_image.progress) through the sseWriter while a built-in image
// tool renders. Like writeStatusFrame it advances the sealer's frame counter
// and is recorded via collectReceipt so the signed UsageReceipt's body_hash
// matches the proxy-side hash (which counts every decrypted frame). itemID is
// the call's status item_id, so the client correlates progress with the
// in_progress/completed pair. value/max are the backend's sampling-step
// counter; node is its stage label (advisory). The payload carries no prompt
// or image content — only step counters.
func writeImageProgressFrame(sse *sseWriter, collectReceipt func([]byte), itemID string, value, max int, node string) error {
	payload, err := prototools.MarshalImageProgress(itemID, value, max, node)
	if err != nil {
		return err
	}
	collectReceipt(payload)
	return sse.writeFrame(payload)
}

// writeImagePartialFrame seals and emits one image-partial (preview) event
// (response.zs_image.partial) through the sseWriter — a base64-encoded
// intermediate render frame while a built-in image tool generates. Like the
// other frame writers it advances the sealer's frame counter and is recorded
// via collectReceipt so the signed body_hash matches the proxy-side hash. This
// is image CONTENT: it is sealed like the final image, never plaintext, so a
// relay can't read a partial render. itemID is the call's status item_id.
func writeImagePartialFrame(sse *sseWriter, collectReceipt func([]byte), itemID string, data []byte, mime string) error {
	payload, err := prototools.MarshalImagePartial(itemID, base64.StdEncoding.EncodeToString(data), mime)
	if err != nil {
		return err
	}
	collectReceipt(payload)
	return sse.writeFrame(payload)
}

// writeMarkerFrame emits a synthetic response.output_item.added (added
// = true) or .done frame carrying a zs_*_call marker item. The pair
// is what makes server-side tool execution show up in the client's
// output[] trace as a real Responses-API output item, the same pattern
// OpenAI uses for native web_search_call / code_interpreter_call. Both
// frames travel through the standard sealed/receipt-hashed path.
func writeMarkerFrame(sse *sseWriter, collectReceipt func([]byte), added bool, outputIndex int, item json.RawMessage) error {
	var payload []byte
	var err error
	if added {
		payload, err = prototools.MarshalMarkerItemAddedFrame(outputIndex, item)
	} else {
		payload, err = prototools.MarshalMarkerItemDoneFrame(outputIndex, item)
	}
	if err != nil {
		return err
	}
	collectReceipt(payload)
	return sse.writeFrame(payload)
}

// containsUsageField is a cheap substring probe for `"usage"` on chat
// SSE frames. Avoids a JSON unmarshal on every normal content chunk.
func containsUsageField(frame []byte) bool {
	return contains(frame, usageFieldNeedle)
}

// containsResponseCompleted is the responses-API analogue: detect the
// terminal event without unmarshaling every frame.
func containsResponseCompleted(frame []byte) bool {
	return contains(frame, responseCompletedNeedle)
}

// containsResponsesTerminator is the broader sibling: matches any of
// the three terminal /v1/responses events (completed, failed,
// incomplete). All three carry the same response.usage shape, so
// the billing path captures from all three to bill for partial-but-
// real work.
func containsResponsesTerminator(frame []byte) bool {
	return contains(frame, responseCompletedNeedle) ||
		contains(frame, responseFailedNeedle) ||
		contains(frame, responseIncompleteNeedle)
}

// contains is a tiny helper — pulls bytes.Contains out of the main
// import so the file stays on the minimum set.
func contains(hay, needle []byte) bool {
	if len(needle) == 0 {
		return true
	}
	return indexOf(hay, needle) >= 0
}

func indexOf(hay, needle []byte) int {
	if len(needle) == 0 {
		return 0
	}
	if len(needle) > len(hay) {
		return -1
	}
	for i := 0; i <= len(hay)-len(needle); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			if hay[i+j] != needle[j] {
				match = false
				break
			}
		}
		if match {
			return i
		}
	}
	return -1
}

// addUsage sums one iteration's usage into the cross-iteration aggregate.
// CompletionTokens is expected to be ALREADY normalized by the caller (the
// stitcher-to-chatUsage boundary), so the aggregate carries true generated
// output; the reasoning count is summed alongside for the usage log only and is
// never re-added to the total.
func addUsage(agg *chatUsage, u chatUsage) {
	agg.PromptTokens += u.PromptTokens
	agg.CompletionTokens += u.CompletionTokens
	agg.TotalTokens += u.TotalTokens
	if c := u.CachedTokens(); c > 0 {
		if agg.PromptTokensDetails == nil {
			agg.PromptTokensDetails = &promptTokensDetails{}
		}
		agg.PromptTokensDetails.CachedTokens += c
	}
	if r := u.ReasoningTokens(); r > 0 {
		if agg.CompletionTokensDetails == nil {
			agg.CompletionTokensDetails = &completionTokensDetails{}
		}
		agg.CompletionTokensDetails.ReasoningTokens += r
	}
}
