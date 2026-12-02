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
	"fmt"
	"log/slog"
	"strings"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/favicon"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
)

// ErrToolLoopCapExceeded means the handler hit the absolute MaxIterations
// ceiling — the model kept making (distinct, progressing) chat→tool rounds
// without settling on a final answer. This is the coarse safety backstop,
// not the primary loop guard (see ErrToolLoopStalled). The handler surfaces
// it to the client as a sealed 502 error.
var ErrToolLoopCapExceeded = errors.New("builtin tool loop exceeded max iterations")

// ErrToolLoopStalled means the model got stuck in a loop: it kept issuing
// builtin tool calls it had already made — repeating the same (tool name,
// arguments) — for MaxStalledIterations consecutive rounds without making
// progress. This is the PRIMARY tool-loop guard: it fires fast when the
// model spins, while a chain of distinct, progressing tool calls runs
// freely up to MaxIterations. The handler surfaces it to the client as a
// sealed 502 error, distinct from ErrToolLoopCapExceeded so operators can
// tell a genuine loop apart from a legitimately long turn.
var ErrToolLoopStalled = errors.New("builtin tool loop stalled: model repeated tool calls without making progress")

// ErrToolLoopLeakSuppressed means the model asked for a tool by emitting its
// chat template's raw markup into the visible content channel — the upstream
// never parsed it into a structured call — on a round where the loop had
// already been forced to a final answer by the reserve input budget. The call
// cannot be run (the budget is spent) and the markup is not an answer, so the
// handler surfaces a sealed 502 and a zero-cost receipt rather than presenting
// protocol text to the user as the reply.
var ErrToolLoopLeakSuppressed = errors.New("builtin tool loop: upstream returned unparsed tool-call markup instead of a final answer")

// leakDisposition is what the loop should do about tool-call markup that the
// upstream failed to parse. See classifyToolCallLeak.
type leakDisposition int

const (
	// leakNone — nothing recognizable. The overwhelmingly common case.
	leakNone leakDisposition = iota
	// leakIgnore — markup recognized, but the round also produced real prose.
	// That prose is an answer worth shipping; only strip the markup.
	leakIgnore
	// leakRecover — the markup was the round's entire output. Run the call and
	// continue the loop, so the user gets the answer the model was reaching for.
	leakRecover
	// leakSuppress — same, but recovery is not permitted (the reserve input
	// budget already forced this round to be final, or the per-request recovery
	// budget is spent). Terminate rather than ship markup as the answer.
	leakSuppress
	// leakVoidRound — the upstream cut the round off for length while the model
	// was mid-tool-call. Strip every recognized span AND the trailing partial
	// one, and run nothing. See classifyToolCallLeak.
	leakVoidRound
)

func (d leakDisposition) String() string {
	switch d {
	case leakIgnore:
		return "ignored"
	case leakRecover:
		return "recovered"
	case leakSuppress:
		return "suppressed"
	case leakVoidRound:
		return "void_round"
	default:
		return "none"
	}
}

// classifyToolCallLeak decides what to do about an iteration that produced no
// STRUCTURED hayai tool calls, given the visible content it produced instead.
//
// Callers must only reach here when `len(hayaiCalls) == 0` — that entry
// condition is the first of three false-positive gates. The second is the name
// gate inside ScanLeakedToolCalls (the parsed name must be a tool this request
// actually offered), and the third is SoleOutput (the markup must be the whole
// visible output, so an answer that merely *mentions* the syntax is shipped
// untouched). All three are required; loosening any one of them turns a model
// talking about tools into a model running them.
//
// Recovery is bounded three ways. The stall tracker is unchanged and still
// sees recovered calls, so a model leaking the SAME call every round trips
// ErrToolLoopStalled exactly as a structural repeat would. The per-request
// recovery budget below bounds the distinct-leak case the stall tracker cannot
// see — a backend with no tool-call parser at all, running a genuine
// search→read→search chain, would otherwise be recovered every single round.
// And MaxIterations remains the absolute backstop.
//
// `truncated` (the round ended on finish_reason "length") short-circuits all of
// that — see the leakVoidRound branch. It is the one input that can fire with
// ZERO parsed calls, because the span the model was writing when the cap hit
// may not have reached its own name yet.
func (s *Server) classifyToolCallLeak(rc *requestContext, ls *loopStats, content string, forced, truncated, incompleteStructured bool, maxStall int) (prototools.LeakScan, leakDisposition) {
	if s.tools == nil || len(rc.hayaiNames) == 0 || (content == "" && !incompleteStructured) {
		return prototools.LeakScan{}, leakNone
	}
	var scan prototools.LeakScan
	if content != "" {
		scan = prototools.ScanLeakedToolCalls(content, rc.hayaiNames, s.tools.Defs())
	}

	d := leakRecover
	switch {
	case truncated:
		// The upstream stopped generating mid-tool-call. Kronk ≥1.30.4 responds
		// by discarding EVERY structured call on the round — including ones that
		// parsed cleanly — and emitting the raw syntax as assistant content, so
		// this arrives looking exactly like an unparsed-markup leak. It is not
		// one, and it must not be recovered: a truncated round is no evidence
		// the model meant to complete the call, and dispatching is the
		// irreversible direction. Strip what is recognizable, run nothing.
		//
		// Deliberately NOT leakSuppress. Suppression terminates the loop with a
		// sealed 502 and a zero-cost receipt, which is right when markup is
		// standing in for an answer that will never come. Here the work was
		// genuinely done and `finish_reason: "length"` is an ordinary outcome
		// callers already handle, so the round ships as a normal truncated
		// answer with the protocol text removed.
		if len(scan.Calls) == 0 && !incompleteStructured && !prototools.HasTruncatedToolCallMarkup(content, rc.hayaiNames, s.tools.Defs()) {
			return prototools.LeakScan{}, leakNone
		}
		// A round the reserve budget already forced to be final has no next
		// round to fall back on, and stripping a truncated tool call can leave
		// nothing at all behind. Suppressing refunds the payer; shipping them an
		// empty answer does not — so `forced` still wins here.
		d = leakVoidRound
		if forced {
			d = leakSuppress
		}
	case len(scan.Calls) == 0:
		return scan, leakNone
	case !scan.SoleOutput:
		d = leakIgnore
	case forced, ls.recoveries >= maxStall:
		d = leakSuppress
	}
	if d == leakRecover {
		ls.recoveries++
	}

	// A void round can carry a partial span and no parsed call at all, so
	// neither of these is safe to index unconditionally.
	var syntax, tool string
	if len(scan.Calls) > 0 {
		syntax = string(scan.Calls[0].Syntax)
		tool = scan.Calls[0].Call.Name
	}
	s.pm.RecordToolCallLeak(syntax, d.String())
	// Metadata only — never the arguments, the URL, or the span bytes. The
	// tool name is a zs_* identifier the node itself minted and already logs
	// elsewhere in this file; everything else here is prompt-derived.
	s.log.Warn("upstream leaked tool-call markup into the content channel",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", modelOf(rc)),
		slog.String("syntax", syntax),
		slog.String("disposition", d.String()),
		slog.Int("calls", len(scan.Calls)),
		slog.String("tool", tool),
		slog.Bool("budget_forced", forced),
		slog.Bool("length_truncated", truncated),
		slog.Bool("incomplete_structured", incompleteStructured))
	return scan, d
}

// finishReasonLength is the OpenAI finish_reason for a generation stopped by
// the output-token cap. responsesStatusIncomplete is the Responses surface's
// equivalent — that shape has no finish_reason.
const (
	finishReasonLength        = "length"
	responsesStatusIncomplete = "incomplete"
)

// dropIncompleteToolCalls removes stitched calls that cannot be dispatched as
// written. It is the streaming twin of proto's
// SanitizeIncompleteBuiltinCalls{Chat,Responses} and shares their rule, in
// prototools.CompleteToolArguments: unparseable arguments always go, empty
// arguments only on a truncated round. Call it only after the stream has
// closed, when no further fragment can arrive.
func dropIncompleteToolCalls(calls []prototools.ToolCall, truncated bool) ([]prototools.ToolCall, int) {
	out := calls[:0:0]
	dropped := 0
	for _, c := range calls {
		if !prototools.CompleteToolArguments(c.Arguments, truncated) {
			dropped++
			continue
		}
		out = append(out, c)
	}
	return out, dropped
}

// chatRoundTruncated reports that a non-streaming Chat body ended because the
// model hit its output-token cap rather than finishing. Any choice reporting
// "length" is enough: the loop only asks in order to void the round, and a
// partial tool call in one choice is not made safe by another choice stopping
// cleanly.
func chatRoundTruncated(resp []byte) bool {
	var body struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal(resp, &body) != nil {
		return false
	}
	for _, c := range body.Choices {
		if c.FinishReason == finishReasonLength {
			return true
		}
	}
	return false
}

// responsesRoundTruncated is chatRoundTruncated's Responses twin. That surface
// has no finish_reason, so the signal is status:"incomplete".
//
// `incomplete_details.reason` is authoritative WHEN THE BACKEND SENDS IT, and
// absent that, status alone has to do — `responsestochat.ChatToResponse` maps a
// truncated chat completion to status "incomplete" and emits no
// `incomplete_details` at all, so on every `translate_responses_to_chat`
// deployment (vertexai, local, llamacpp by default, z.ai/GLM) there is nothing
// else to read. Requiring the reason made this return false on all of them.
//
// Reading a content_filter stop as truncated too is deliberate and harmless:
// the only consequence is voiding a round's tool markup, and a filtered turn is
// equally not evidence that the model finished asking for the call.
//
// This mirrors probe.responsesHitOutputCap (internal/probe/responses_paths.go),
// which solved the same problem first — keep the two in step.
func responsesRoundTruncated(resp []byte) bool {
	var body struct {
		Status            string `json:"status"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
	}
	if json.Unmarshal(resp, &body) != nil {
		return false
	}
	if body.IncompleteDetails != nil && body.IncompleteDetails.Reason != "" {
		return body.IncompleteDetails.Reason == "max_output_tokens"
	}
	return body.Status == "incomplete"
}

// runToolLoopChatNonStream runs the chat→tool→chat loop for a non-
// streaming /v1/chat/completions request. Returns the final upstream
// response body with its `usage` field rewritten to the aggregate
// across every iteration and any accumulated tool-effect citations
// spliced onto the assistant message's content as a markdown Sources
// block.
//
// The loop aborts on ErrToolLoopCapExceeded when the model keeps
// calling hayai tools past the configured limit. Upstream errors are
// returned untouched so the handler's existing error path can emit a
// zero-cost receipt and surface the OpenAI-shaped error to the client.
func (s *Server) runToolLoopChatNonStream(ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
	maxIter := s.cfg.Zs.BuiltinTools.MaxIterations
	if maxIter <= 0 {
		maxIter = 20
	}
	maxStall := s.cfg.Zs.BuiltinTools.MaxStalledIterations
	if maxStall <= 0 {
		maxStall = 3
	}
	stall := newStallTracker(maxStall)
	body := rc.body
	var aggIn, aggOut, aggCached uint64
	ls := newLoopStats()
	// allEffects collects per-call ToolEffect bundles across every
	// iteration. On the final iteration we splice the accumulated
	// citations onto choices[0].message.content as a markdown Sources
	// block (Chat has no annotations field). Marker items are dropped —
	// no wire-stable Chat surface for them.
	var allEffects []prototools.ToolEffect
	// Per-prompt input_image cap (0 = uncapped). Clamp the client-sent body
	// before the first upstream call: a Chat request carrying more images than
	// the model accepts (several uploads at once, or a client replaying prior-
	// turn images) would 400 before any tool runs. Chat never feeds tool-
	// produced images back, so — unlike the Responses loop — the count can't
	// grow across iterations and no per-iteration re-clamp is needed.
	maxInImg := s.maxInputImagesFor(modelOf(rc))
	if maxInImg > 0 {
		if clamped, _, cerr := prototools.ClampChatInputImages(body, maxInImg); cerr == nil {
			body = clamped
		}
	}

	for i := 0; i < maxIter; i++ {
		// Reserve input-budget guard (SPEC §3a). Tool-loop billing is the
		// cross-iteration aggregate input, so once aggIn + this iteration's
		// projected input would run past the reserve, force a final synthesis
		// (tool_choice:"none") rather than another tool round — the user still
		// gets an answer. Skip i==0 so at least the first call always runs.
		forcedFinal := false
		if i > 0 {
			if nb, forced := s.toolLoopBudgetForceFinal(rc, body, aggIn); forced {
				body = nb
				forcedFinal = true
			}
		}
		resp, err := s.provider.ChatCompletion(ctx, body)
		if err != nil {
			// Zero-config backstop (see runToolLoopResponsesNonStream): a vision
			// upstream that caps images per prompt (vLLM limit_mm_per_prompt)
			// rejects with "At most N image(s)…" before producing output. Learn
			// N, clamp to it, and retry once; the dropped>0 guard bounds this to
			// a single retry — once the body is at N, re-clamping changes nothing.
			if limit, lok := imageLimitFromErr(err); lok {
				if clamped, dropped, cerr := prototools.ClampChatInputImages(body, limit); cerr == nil && dropped > 0 {
					if maxInImg == 0 || limit < maxInImg {
						maxInImg = limit
					}
					body = clamped
					s.log.LogAttrs(ctx, slog.LevelInfo, "auto-clamped input images after upstream limit; retrying",
						slog.Int("limit", limit), slog.Int("dropped", dropped),
						slog.String("model", modelOf(rc)), slog.String("ticket_id", rc.ticketID))
					resp, err = s.provider.ChatCompletion(ctx, body)
				}
			}
		}
		if err != nil {
			if openWatchdogCancelled(ctx) {
				s.finishToolLoop(rc, ls, outcomeOpenUnconfirmed)
			} else {
				s.finishToolLoop(rc, ls, outcomeProviderError)
			}
			return nil, aggIn, aggOut, withPartialUsage(err, aggIn, aggOut, aggCached)
		}
		if u, ok := extractUsageFromNonStream(resp); ok {
			aggIn += u.PromptTokens
			// The aggregate bills; the per-iteration peak decides the long-context
			// tier, since the upstream prices each call on its own prompt.
			rc.notePromptTokens(u.PromptTokens)
			// Calibrate the spend gate: this pairs the bytes just sent with the
			// tokens they actually cost, so the next iteration is projected from
			// measured reality rather than the reserve's 2-bytes/token floor.
			rc.noteInputObservation(body, u.PromptTokens)
			// Already reasoning-normalized — extractUsageFromNonStream applies
			// the rule at the parse boundary. The Responses branch below has to
			// ask for it explicitly because it decodes a proto type directly.
			aggOut += u.CompletionTokens
			aggCached += u.CachedTokens()
		}
		// Meter this iteration's vendor server-side tool calls (once per upstream
		// response) so a mixed zs_+vendor request bills the vendor fees summed
		// across the loop. runNonStream's aggregated branch does NOT meter, so
		// there is no double count.
		s.meterVendorToolCalls(rc, resp)
		truncated := chatRoundTruncated(resp)
		incompleteStructured := 0
		if sanitized, dropped, sanitizeErr := prototools.SanitizeIncompleteBuiltinCallsChat(resp, rc.hayaiNames, truncated); sanitizeErr == nil {
			resp, incompleteStructured = sanitized, dropped
		}
		assistantMsg, calls, _, parseErr := prototools.ExtractToolCallsChat(resp)
		if parseErr != nil {
			// Parse failure on the upstream body is non-fatal — we
			// can't find tool calls so treat this as the final
			// iteration and let the client see the body as-is.
			s.log.Warn("tool loop: parse chat response failed; returning upstream body verbatim",
				slog.String("err_category", errCategory(parseErr)))
			s.finishToolLoop(rc, ls, outcomeOK)
			final, spliceErr := prototools.SpliceEffectsChatBody(resp, allEffects)
			if spliceErr != nil {
				s.log.Warn("splice chat effects on parse-failure path", slog.Any("err", spliceErr))
				final = resp
			}
			return prototools.SetChatUsage(final, aggIn, aggOut, aggCached), aggIn, aggOut, nil
		}
		hayaiCalls := filterHayaiCalls(calls, rc.hayaiNames)
		if len(hayaiCalls) == 0 {
			// No STRUCTURED hayai call. Before treating that as a final
			// answer, check whether the model actually asked for one and the
			// upstream simply failed to parse it out of the content channel.
			scan, disp := s.classifyToolCallLeak(rc, &ls, prototools.ChatAssistantContent(assistantMsg), forcedFinal, truncated, incompleteStructured > 0, maxStall)
			switch disp {
			case leakVoidRound:
				// Ship the truncated answer with the protocol text removed, and
				// dispatch nothing — hayaiCalls stays empty, so the block below
				// finalizes as an ordinary round.
				if stripped, serr := prototools.StripTruncatedChatBodyMarkup(resp, rc.hayaiNames, s.tools.Defs()); serr == nil {
					resp = stripped
				}
				// `resp` is what ships; `assistantMsg` is only read by the
				// recovery path, which this disposition does not take.
			case leakSuppress:
				s.finishToolLoop(rc, ls, outcomeLeakSuppressed)
				return nil, aggIn, aggOut, ErrToolLoopLeakSuppressed
			case leakRecover:
				repaired, dispatch, rerr := prototools.RepairChatAssistantWithRecoveredCalls(assistantMsg, scan, rc.hayaiNames, s.tools.Defs())
				if rerr != nil {
					s.log.Warn("repair chat assistant for recovered tool call", slog.Any("err", rerr))
					break
				}
				// Fall into the normal execution path below with the repaired
				// turn: that is what buys the provenance gate, the stall
				// guard, citations and per-tool metrics for free.
				assistantMsg, hayaiCalls = repaired, dispatch
			case leakIgnore:
				// The round answered the user; only the markup has to go.
				if stripped, serr := prototools.StripChatBodyMarkup(resp, rc.hayaiNames, s.tools.Defs()); serr == nil {
					resp = stripped
				}
			}
			if len(hayaiCalls) == 0 {
				// Model did not call a hayai tool — whatever it returned
				// is the final answer (which may itself contain user-
				// function tool_calls for the client to execute).
				s.finishToolLoop(rc, ls, outcomeOK)
				final, spliceErr := prototools.SpliceEffectsChatBody(resp, allEffects)
				if spliceErr != nil {
					s.log.Warn("splice chat effects failed; returning unspliced body", slog.Any("err", spliceErr))
					final = resp
				}
				return prototools.SetChatUsage(final, aggIn, aggOut, aggCached), aggIn, aggOut, nil
			}
		}
		if err := ctx.Err(); err != nil {
			if openWatchdogCancelled(ctx) {
				s.finishToolLoop(rc, ls, outcomeOpenUnconfirmed)
			} else {
				s.finishToolLoop(rc, ls, outcomeProviderError)
			}
			return nil, 0, 0, err
		}
		if stall.observe(hayaiCalls) {
			// Model is stuck repeating tool calls it already made — abort
			// before re-running the same work. Distinct from the cap:
			// surfaced as ErrToolLoopStalled so the outcome metric and the
			// client error message name the real cause.
			s.finishToolLoop(rc, ls, outcomeStalled)
			return nil, aggIn, aggOut, ErrToolLoopStalled
		}
		results, effects, _, iterStats := s.executeBuiltinCalls(ctx, rc, i, hayaiCalls, nil, nil)
		ls.merge(iterStats)
		allEffects = append(allEffects, effects...)
		body, err = prototools.AppendToolMessagesChat(body, assistantMsg, results)
		if err != nil {
			s.finishToolLoop(rc, ls, outcomeAppendError)
			return nil, 0, 0, fmt.Errorf("append tool messages: %w", err)
		}
	}
	s.finishToolLoop(rc, ls, outcomeCapExceeded)
	return nil, aggIn, aggOut, ErrToolLoopCapExceeded
}

// runToolLoopResponsesNonStream is the /v1/responses variant. It works
// on input[] items rather than messages[] and uses the Responses-flavor
// usage field names.
func (s *Server) runToolLoopResponsesNonStream(ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
	maxIter := s.cfg.Zs.BuiltinTools.MaxIterations
	if maxIter <= 0 {
		maxIter = 20
	}
	maxStall := s.cfg.Zs.BuiltinTools.MaxStalledIterations
	if maxStall <= 0 {
		maxStall = 3
	}
	stall := newStallTracker(maxStall)
	body := rc.body
	var aggIn, aggOut, aggCached uint64
	ls := newLoopStats()
	// allEffects collects per-call ToolEffect bundles across every
	// iteration. On the final iteration (the one that returns content
	// and no more hayai calls) we splice them onto the response body so
	// the client sees citations + a zs_*_call marker per call —
	// matching OpenAI's effects-only visibility for built-in tools.
	var allEffects []prototools.ToolEffect
	// Feed produced images back to the model only when it accepts image
	// input; a text-only chat model (common under translate_responses_to_chat)
	// would reject the input_image turn. Stable for the request, so resolve once.
	allowImageFeedback := s.acceptsImageInput(ctx, modelOf(rc))
	// Per-prompt input_image cap (0 = uncapped). Clamp the client-sent body
	// before the first upstream call too: a request that already carries more
	// images than the model accepts (e.g. several prior turns' images replayed)
	// would 400 before any tool runs. Tool-loop re-sends are clamped inside
	// appendResponsesToolOutputs.
	maxInImg := s.maxInputImagesFor(modelOf(rc))
	if maxInImg > 0 {
		if clamped, _, cerr := prototools.ClampResponsesInputImages(body, maxInImg); cerr == nil {
			body = clamped
		}
	}
	// Replay reasoning items across the tool round only for reasoning models,
	// or whenever the translate path folds them onto the assistant message
	// instead (see Server.replayReasoningItems). Stable for the request, so
	// resolve once.
	emitReasoning := s.replayReasoningItems(ctx, modelOf(rc))

	for i := 0; i < maxIter; i++ {
		// Reserve input-budget guard (SPEC §3a) — see runToolLoopChatNonStream.
		forcedFinal := false
		if i > 0 {
			if nb, forced := s.toolLoopBudgetForceFinal(rc, body, aggIn); forced {
				body = nb
				forcedFinal = true
			}
		}
		resp, err := s.provider.Response(ctx, body)
		if err != nil {
			// Zero-config backstop: a vision upstream that caps images per
			// prompt (vLLM limit_mm_per_prompt) rejects with "At most N
			// image(s)…" before producing output. Learn N, clamp to it, and
			// retry once; tighten maxInImg so later iterations clamp
			// proactively. The dropped>0 guard bounds this to a single retry —
			// once the body is at N, re-clamping changes nothing.
			if limit, lok := imageLimitFromErr(err); lok {
				if clamped, dropped, cerr := prototools.ClampResponsesInputImages(body, limit); cerr == nil && dropped > 0 {
					if maxInImg == 0 || limit < maxInImg {
						maxInImg = limit
					}
					body = clamped
					s.log.LogAttrs(ctx, slog.LevelInfo, "auto-clamped input images after upstream limit; retrying",
						slog.Int("limit", limit), slog.Int("dropped", dropped),
						slog.String("model", modelOf(rc)), slog.String("ticket_id", rc.ticketID))
					resp, err = s.provider.Response(ctx, body)
				}
			}
		}
		if err != nil {
			if openWatchdogCancelled(ctx) {
				s.finishToolLoop(rc, ls, outcomeOpenUnconfirmed)
			} else {
				s.finishToolLoop(rc, ls, outcomeProviderError)
			}
			return nil, aggIn, aggOut, withPartialUsage(err, aggIn, aggOut, aggCached)
		}
		if u, ok := extractResponsesNonStreamUsage(resp); ok {
			aggIn += u.InputTokens
			// The aggregate bills; the per-iteration peak decides the long-context
			// tier, since the upstream prices each call on its own prompt.
			rc.notePromptTokens(u.InputTokens)
			// Calibrate the spend gate — see the Chat twin above.
			rc.noteInputObservation(body, u.InputTokens)
			// GeneratedOutputTokens, not the raw OutputTokens field: on an
			// upstream that reports reasoning separately the field is visible
			// output only. See prototools.GeneratedOutputTokens.
			aggOut += u.GeneratedOutputTokens()
			aggCached += u.CachedTokens()
		}
		// Meter this iteration's vendor server-side tool calls (usage + output[])
		// once per upstream response; summed across the loop, no double count.
		s.meterVendorToolCalls(rc, resp)
		truncated := responsesRoundTruncated(resp)
		incompleteStructured := 0
		if sanitized, dropped, sanitizeErr := prototools.SanitizeIncompleteBuiltinCallsResponses(resp, rc.hayaiNames, truncated); sanitizeErr == nil {
			resp, incompleteStructured = sanitized, dropped
		}
		assistantItems, calls, _, parseErr := prototools.ExtractToolCallsResponses(resp)
		if parseErr != nil {
			s.log.Warn("tool loop: parse responses body failed; returning upstream body verbatim",
				slog.String("err_category", errCategory(parseErr)))
			s.finishToolLoop(rc, ls, outcomeOK)
			final, spliceErr := prototools.SpliceEffectsResponsesBody(resp, allEffects)
			if spliceErr != nil {
				s.log.Warn("splice effects on parse-failure path", slog.Any("err", spliceErr))
				final = resp
			}
			return prototools.SetResponsesUsage(final, aggIn, aggOut, aggCached), aggIn, aggOut, nil
		}
		hayaiCalls := filterHayaiCalls(calls, rc.hayaiNames)
		if len(hayaiCalls) == 0 {
			// See the Chat variant: a round with no structured call may still
			// have asked for one, in markup the upstream never parsed.
			scan, disp := s.classifyToolCallLeak(rc, &ls, prototools.ResponsesOutputText(assistantItems), forcedFinal, truncated, incompleteStructured > 0, maxStall)
			switch disp {
			case leakVoidRound:
				// See the Chat variant.
				if stripped, serr := prototools.StripTruncatedResponsesBodyMarkup(resp, rc.hayaiNames, s.tools.Defs()); serr == nil {
					resp = stripped
				}
			case leakSuppress:
				s.finishToolLoop(rc, ls, outcomeLeakSuppressed)
				return nil, aggIn, aggOut, ErrToolLoopLeakSuppressed
			case leakRecover:
				repaired, dispatch, rerr := prototools.RepairResponsesItemsWithRecoveredCalls(assistantItems, scan, rc.hayaiNames, s.tools.Defs())
				if rerr != nil {
					s.log.Warn("repair responses items for recovered tool call", slog.Any("err", rerr))
					break
				}
				assistantItems, hayaiCalls = repaired, dispatch
			case leakIgnore:
				if stripped, serr := prototools.StripResponsesBodyMarkup(resp, rc.hayaiNames, s.tools.Defs()); serr == nil {
					resp = stripped
				}
			}
			if len(hayaiCalls) == 0 {
				s.finishToolLoop(rc, ls, outcomeOK)
				final, spliceErr := prototools.SpliceEffectsResponsesBody(resp, allEffects)
				if spliceErr != nil {
					s.log.Warn("splice effects failed; returning unspliced body", slog.Any("err", spliceErr))
					final = resp
				}
				return prototools.SetResponsesUsage(final, aggIn, aggOut, aggCached), aggIn, aggOut, nil
			}
		}
		if err := ctx.Err(); err != nil {
			if openWatchdogCancelled(ctx) {
				s.finishToolLoop(rc, ls, outcomeOpenUnconfirmed)
			} else {
				s.finishToolLoop(rc, ls, outcomeProviderError)
			}
			return nil, 0, 0, err
		}
		if stall.observe(hayaiCalls) {
			// Model is stuck repeating tool calls it already made — abort
			// before re-running the same work. See the Chat variant.
			s.finishToolLoop(rc, ls, outcomeStalled)
			return nil, aggIn, aggOut, ErrToolLoopStalled
		}
		// Refresh the edit-source image from the body the model just saw,
		// so a zs_image_edit call with no `image` arg edits the latest
		// image in the conversation (fed back this loop or carried from a
		// prior turn).
		rc.editSourceImage, _ = prototools.LatestResponsesInputImage(body)
		results, effects, attachments, iterStats := s.executeBuiltinCalls(ctx, rc, i, hayaiCalls, nil, nil)
		ls.merge(iterStats)
		allEffects = append(allEffects, effects...)
		body, err = appendResponsesToolOutputs(body, assistantItems, results, attachments, allowImageFeedback, maxInImg, emitReasoning)
		if err != nil {
			s.finishToolLoop(rc, ls, outcomeAppendError)
			return nil, 0, 0, fmt.Errorf("append function_call_output: %w", err)
		}
	}
	s.finishToolLoop(rc, ls, outcomeCapExceeded)
	return nil, aggIn, aggOut, ErrToolLoopCapExceeded
}

// filterHayaiCalls returns only the tool calls whose function name
// maps to a registered hayai built-in. Callers that weren't rewritten
// get an empty map in rc.hayaiNames and see zero calls here — the
// regular single-shot path still runs.
func filterHayaiCalls(calls []prototools.ToolCall, names map[string]prototools.BuiltinToolType) []prototools.ToolCall {
	if len(calls) == 0 {
		return nil
	}
	out := make([]prototools.ToolCall, 0, len(calls))
	for _, c := range calls {
		if _, ok := names[c.Name]; ok {
			out = append(out, c)
			continue
		}
		// Defense-in-depth: a call with the reserved `zs_` prefix is
		// node-owned regardless of whether the rewriter registered it.
		// Route it to the internal loop so executeBuiltinCalls surfaces a
		// structured "unknown builtin tool" error the model can observe,
		// rather than leaking the call to the wire or dropping it.
		if prototools.IsBuiltinToolType(c.Name) {
			out = append(out, c)
		}
	}
	return out
}

// stallTracker detects a model that is "stuck in a loop" — one that keeps
// issuing builtin tool calls it has already made instead of converging on
// an answer. It is the PRIMARY tool-loop guard; MaxIterations is only a
// coarse absolute backstop. A request whose tool calls keep changing (a
// genuine search→read→search chain) makes progress every round and never
// trips, while a model repeating the same (tool, arguments) trips after
// `limit` consecutive no-progress rounds.
//
// Progress is defined by call-signature novelty, NOT by streamed content:
// an iteration counts as progress iff it issues at least one signature
// (callSignature) not seen earlier in this request, which resets the
// consecutive-stall streak. An iteration whose calls are all repeats
// extends the streak; observe reports true once it reaches `limit`. The
// seen-set is request-scoped so oscillation (A, B, A, B, …) is caught too:
// once A and B are both seen, every later A or B is a repeat.
type stallTracker struct {
	seen   map[string]struct{}
	stalls int
	limit  int
}

func newStallTracker(limit int) *stallTracker {
	return &stallTracker{seen: make(map[string]struct{}), limit: limit}
}

// observe records the builtin tool calls one iteration produced and reports
// whether the model is now stuck (the consecutive no-progress streak has
// reached the limit, so the caller should abort BEFORE re-running the same
// calls). An iteration issuing at least one never-before-seen signature
// resets the streak; an all-repeat iteration extends it. An empty slice
// can't occur here (the loop returns on zero hayai calls before observing),
// but is treated as no-progress defensively.
func (st *stallTracker) observe(calls []prototools.ToolCall) bool {
	progressed := false
	for _, c := range calls {
		sig := callSignature(c)
		if _, ok := st.seen[sig]; !ok {
			st.seen[sig] = struct{}{}
			progressed = true
		}
	}
	if progressed {
		st.stalls = 0
	} else {
		st.stalls++
	}
	return st.limit > 0 && st.stalls >= st.limit
}

// callSignature is the loop-detection identity of a builtin tool call: the
// tool name plus its canonicalized JSON arguments. Two calls with the same
// name and semantically identical arguments (key order / whitespace aside)
// share a signature, so a model re-issuing "the same" search is recognized
// as a repeat regardless of trivial serialization differences. The
// tool_call ID is deliberately excluded — providers mint a fresh ID per
// call, so including it would make every call look novel and defeat the
// check.
func callSignature(c prototools.ToolCall) string {
	return c.Name + "\x00" + canonicalToolArgs(c.Arguments)
}

// canonicalToolArgs normalizes a tool call's raw JSON arguments so
// semantically-equal argument objects collapse to one string: it decodes
// then re-encodes through encoding/json, which sorts object keys and strips
// insignificant whitespace. Arguments that don't parse as JSON (or are
// empty) fall back to the trimmed raw string — still a stable identity,
// just not canonicalized.
func canonicalToolArgs(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var v interface{}
	if err := json.Unmarshal([]byte(trimmed), &v); err != nil {
		return trimmed
	}
	b, err := json.Marshal(v)
	if err != nil {
		return trimmed
	}
	return string(b)
}

// imageStreamEmitter carries the streaming Responses loop's per-call SSE
// emitters for an image tool's in-flight signals. Both are keyed by callIndex,
// which the loop maps to the call's status item_id so progress/preview frames
// correlate with the right in_progress/completed pair. Either field may be nil.
type imageStreamEmitter struct {
	// progress seals a response.zs_image.progress frame (numeric step counter).
	progress func(callIndex int, node string, value, max int)
	// partial seals a response.zs_image.partial frame (a base64 preview image).
	partial func(callIndex int, mime string, data []byte)
}

// callDoneFn is invoked immediately after call callIndex finishes and
// before the next call in the batch starts, carrying that call's finished
// effect. The streaming Responses loop uses it to emit the call's marker +
// completed status frames right then, so a multi-tool round resolves one
// row at a time on the client rather than going silent for the whole batch
// and landing everything at once.
//
// Calls are dispatched sequentially on the loop goroutine, so this runs
// serialized with the loop's own frame writes — same guarantee the image
// progress/preview sinks rely on.
//
// It MUST be invoked on every exit path of the per-call loop body,
// including the ones that skip execution: the client pairs each
// in_progress frame with a completed one, so a call that skips this leaves
// a row shimmering in the UI forever.
type callDoneFn func(callIndex int, effect prototools.ToolEffect)

// executeBuiltinCalls runs the hayai tool calls one iteration produced.
// Tool errors become JSON error payloads in the result content so the
// LLM can observe and recover on the next iteration.
//
// Each call is instrumented at three levels:
//   - DEBUG "builtin tool call"  — pre-call line (metadata only, no args)
//   - INFO  "builtin tool call done" / WARN on err — one line per call with latency
//   - Prometheus: invocations/errors counter + duration histogram via s.tm
//
// Calls within an iteration run sequentially so cross-call citation
// numbering stays contiguous: each ToolWithEffects receives a
// startCitationNumber computed from rc.runningCitationCount + the
// citations already returned earlier in this batch. Sequential dispatch
// trades parallelism (rare in practice — models typically emit one
// hayai tool call per assistant turn) for a clean numbering invariant
// the model and the client both rely on.
//
// The third return value is the per-call ToolEffect bundle (citations +
// marker item) the tool loop accumulates for splicing onto the final
// non-streaming body or emitting as synthetic SSE frames during a
// stream. Tools that don't implement tools.ToolWithEffects contribute a
// zero-valued effect — splicing logic gracefully handles empty bundles.
//
// The returned loopIterStats rolls up per-tool counts and latency for
// this iteration; `stats.latency` is the wall-clock sum across calls
// since they're now serial.
//
// imageEmit, when non-nil, carries the streaming Responses loop's per-call SSE
// emitters for an image tool's in-flight signals — sampling progress and
// latent previews, each invoked with the call index so the frame can reuse the
// call's status item_id. Only the streaming Responses loop supplies one (it
// seals response.zs_image.progress / .partial frames); the non-streaming loops
// pass nil. It's plumbed to the provider via llm.WithImageProgress on a
// per-call context so the ImageProvider seam stays byte-in/byte-out.
//
// onCallDone, when non-nil, fires as each call finishes so the caller can
// stream that call's result immediately instead of waiting for the batch
// (see callDoneFn). The non-streaming loops pass nil.
func (s *Server) executeBuiltinCalls(ctx context.Context, rc *requestContext, iter int, calls []prototools.ToolCall, imageEmit *imageStreamEmitter, onCallDone callDoneFn) ([]prototools.ToolResult, []prototools.ToolEffect, [][]prototools.ImageAttachment, loopIterStats) {
	results := make([]prototools.ToolResult, len(calls))
	effects := make([]prototools.ToolEffect, len(calls))
	// attachments[i] holds the images call i produced (image tools);
	// nil for every non-image tool. The Responses callers feed these back
	// to the model as input_image content parts.
	attachments := make([][]prototools.ImageAttachment, len(calls))
	stats := loopIterStats{perTool: make(map[string]int, len(calls))}
	model := modelOf(rc)
	ticketID := ""
	startN := 1
	if rc != nil {
		ticketID = rc.ticketID
		startN = rc.runningCitationCount + 1
	}
	// Seed the zs_web_read provenance allow-set once per request from the
	// user's own text. Search-result URLs are folded in below as each search
	// tool returns, so a read issued later in the same batch already sees
	// them. See web_read_gate.go.
	if rc != nil && !rc.readURLsSeeded {
		rc.readableURLs = seedReadableURLs(rc.body)
		rc.readURLsSeeded = true
	}

	// Hand call i's finished effect to the caller so it can stream that
	// call's frames now rather than after the batch. Call this on EVERY exit
	// path of the loop body below, including the ones that never dispatch the
	// tool — a call that skips it leaves the client's row shimmering forever
	// (the in_progress frame has already gone out, and nothing else closes
	// the pair). Covered by
	// TestExecuteHayaiCalls_OnCallDoneFiresOnEveryExitPath.
	callDone := func(i int) {
		if onCallDone != nil {
			onCallDone(i, effects[i])
		}
	}

	for i, c := range calls {
		hayaiType := prototools.BuiltinToolType(c.Name)
		tool, ok := s.tools.Get(hayaiType)
		if !ok {
			results[i] = prototools.ToolResult{
				ToolCallID: c.ID,
				Content:    toolErrorJSON(fmt.Sprintf("unknown builtin tool: %s", c.Name)),
			}
			callDone(i)
			continue
		}
		// Provenance gate (Layer 1): zs_web_read may only fetch a URL the
		// user provided or that a prior search in THIS request returned. This
		// closes the indirect-prompt-injection exfiltration channel — a
		// fetched page steering the model to encode conversation data into an
		// attacker-controlled URL. A blocked read returns a tool-error
		// observation (the model recovers) and never touches the network.
		// Never log the URL/host (privacy invariant) — only that a read was
		// blocked.
		if rc != nil && c.Name == toolTypeWebRead {
			var ra webReadURLArg
			_ = json.Unmarshal([]byte(c.Arguments), &ra)
			gateStart := time.Now()
			if reason := webReadBlockReason(rc, ra.URL); reason != "" {
				// Record it like any other failed tool call so the invocation
				// and error counters + duration histogram stay consistent with
				// the dispatch path below (a blocked read is a call that
				// failed, not a call that never happened).
				d := time.Since(gateStart)
				s.tm.RecordCall(c.Name, d, errWebReadBlocked)
				stats.perTool[c.Name]++
				stats.latency += d
				s.log.LogAttrs(ctx, slog.LevelDebug, "web_read blocked by provenance gate",
					slog.String("tool", c.Name),
					slog.String("call_id", c.ID),
					slog.Int("iter", iter),
					slog.String("ticket_id", ticketID),
				)
				results[i] = prototools.ToolResult{
					ToolCallID: c.ID,
					Content:    toolErrorJSON(reason),
				}
				callDone(i)
				continue
			}
		}
		// c.Arguments is model-generated tool-call input derived from the
		// prompt (search query, URL, image prompt) — never log it.
		s.log.LogAttrs(ctx, slog.LevelDebug, "builtin tool call",
			slog.String("tool", c.Name),
			slog.String("call_id", c.ID),
			slog.Int("iter", iter),
			slog.String("ticket_id", ticketID),
			slog.String("model", model),
			slog.Int("citation_start", startN),
			slog.Int("args_len", len(c.Arguments)),
		)
		start := time.Now()
		var content string
		var effect prototools.ToolEffect
		var images []prototools.ImageAttachment
		var err error
		if imgTool, isImg := tool.(tools.ImageTool); isImg {
			// image tools dispatch to s.imageProvider with per-request
			// deps (bound image model + remaining budget). Budget is checked
			// inside the tool against deps.BudgetRemaining; we debit by the
			// number actually produced after it returns. The chat model that
			// admitted this request supplies the binding — a model that
			// doesn't offer the tool yields a graceful error (reachable when
			// the operator advertises the tool operator-wide but this
			// particular model has no binding).
			edit := hayaiType == prototools.ToolTypeImageEdit
			tc, bindOK := s.cfg.Zs.ImageToolConfigFor(modelOf(rc), edit)
			if !bindOK {
				content = toolErrorJSON(fmt.Sprintf("model %q does not offer tool %s", modelOf(rc), c.Name))
			} else {
				remaining := rc.imageBudgetRemaining
				if edit {
					remaining = rc.imageEditBudgetRemaining
				}
				// The edit tool resolves its source from the latest image in
				// the conversation when the model omits `image` (it can't
				// reproduce a prior image's base64). rc.editSourceImage is
				// refreshed each iteration from the request input[].
				sourceImage := ""
				if edit {
					sourceImage = rc.editSourceImage
				}
				deps := tools.ImageToolDeps{
					Provider:        s.imageProvider,
					ImageModel:      tc.Model,
					MaxN:            tc.EffectiveMaxN(),
					BudgetRemaining: remaining,
					SourceImage:     sourceImage,
				}
				// Hand the tool the size/quality cap so it clamps the model's
				// choice down to it (an over-cap request still succeeds, billed at
				// the cap).
				deps.MaxSize = tc.EffectiveMaxSize()
				deps.MaxQuality = tc.EffectiveMaxQuality()
				deps.DefaultSize = tc.DefaultSize
				deps.DefaultQuality = tc.DefaultQuality
				// Attach the per-call in-flight sink (streaming Responses loop
				// only) so the image backend can surface sampling progress and
				// latent previews. Bind the call index for the frame's item_id
				// correlation; nil emitter ⇒ ctx unchanged ⇒ no in-flight frames.
				imgCtx := ctx
				if imageEmit != nil {
					idx := i
					prog := &llm.ImageProgress{}
					if imageEmit.progress != nil {
						prog.OnProgress = func(node string, value, max int) {
							imageEmit.progress(idx, node, value, max)
						}
					}
					if imageEmit.partial != nil {
						prog.OnPreview = func(mime string, data []byte) {
							imageEmit.partial(idx, mime, data)
						}
					}
					imgCtx = llm.WithImageProgress(ctx, prog)
				}
				var used tools.ImageToolUsage
				content, effect, images, used, err = imgTool.ExecuteImage(imgCtx, json.RawMessage(c.Arguments), deps)
				if edit {
					rc.imageEditBudgetRemaining -= len(images)
					stats.editsUsed += len(images)
				} else {
					rc.imageBudgetRemaining -= len(images)
					stats.imagesUsed += len(images)
				}
				// Bill each produced image at the size it was actually DELIVERED
				// at (measured off the returned bytes, clamped to the operator
				// cap — see tools.ImageToolUsage), and count it for the aux
				// Images metric, accumulating on the request context across the
				// whole loop (both stream + non-stream receipt builders read it).
				// Summed per image rather than count × one size: n > 1 need not
				// come back at identical sizes.
				if len(images) > 0 {
					rc.imageMicroUSDC += imagecommon.SumImageMicroUSDC(tc.RateMicroUSDC(), used.Sizes, used.Quality)
					rc.imageRateImages += len(images)
				}
			}
			attachments[i] = images
		} else if et, ok := tool.(tools.ToolWithEffects); ok {
			content, effect, err = et.ExecuteWithEffects(ctx, json.RawMessage(c.Arguments), startN)
		} else {
			content, err = tool.Execute(ctx, json.RawMessage(c.Arguments))
		}
		d := time.Since(start)
		s.tm.RecordCall(c.Name, d, err)
		stats.perTool[c.Name]++
		stats.latency += d
		if err != nil {
			s.log.Warn("builtin tool execution failed",
				slog.String("tool", c.Name),
				slog.String("call_id", c.ID),
				slog.Int("iter", iter),
				slog.String("ticket_id", ticketID),
				slog.Duration("latency", d),
				slog.String("err_category", errCategory(err)))
			content = toolErrorJSON(err.Error())
		} else {
			s.log.LogAttrs(ctx, slog.LevelInfo, "builtin tool call done",
				slog.String("tool", c.Name),
				slog.String("call_id", c.ID),
				slog.Int("iter", iter),
				slog.Duration("latency", d),
				slog.Int("result_bytes", len(content)),
				slog.Int("citations", len(effect.Citations)),
				slog.String("ticket_id", ticketID),
				slog.String("model", model),
			)
			// Bill this successful zs_ built-in call at its configured per-call
			// rate (SPEC.md "Per-call tool pricing"). Image tools are billed per
			// produced image above (imageMicroUSDC), so exclude them here to avoid
			// double-billing; unpriced zs_ tools record a harmless count that
			// toolFeeMicroUSDC prices at 0 (free).
			if rc != nil && hayaiType != prototools.ToolTypeImageGeneration && hayaiType != prototools.ToolTypeImageEdit {
				rc.recordZsToolCall(string(hayaiType))
			}
		}
		// Fold this call's citation URLs into the provenance allow-set so a
		// zs_web_read of a result URL — later in this same batch or in a
		// following iteration — passes the gate above. Only search tools
		// return citations; web_read/image tools contribute none.
		if rc != nil {
			addReadableCitationURLs(rc.readableURLs, effect)
		}
		results[i] = prototools.ToolResult{
			ToolCallID: c.ID,
			Content:    content,
		}
		// Describe what this round did, for the completed status frame
		// (SPEC.md § 5.3.1 `action`). Set HERE, on the success path only —
		// every early exit above (unknown tool, a zs_web_read the provenance
		// gate refused) `continue`s and leaves it nil, and a tool that
		// returned an error is excluded by the `err == nil` guard. That is
		// what makes a URL on the wire mean "this page was actually fetched"
		// rather than "the model asked for this page": the gate decides
		// whether we *may* fetch, and only the dispatch below establishes
		// that we *did*. Don't hoist it above the gate, and don't drop the
		// error guard — a read that cleared the gate and then 503'd (or was
		// refused by the tool's own SSRF check) must advertise nothing.
		//
		// A failed round therefore falls back to whatever its in_progress
		// frame already said: the client keeps the earlier action when a
		// completed frame carries none, so a failed search still reads
		// "Searched for X" rather than losing the query.
		if err == nil {
			if action := prototools.ActionForCall(c.Name, json.RawMessage(c.Arguments)); action != nil {
				action.Sources = prototools.SourcesFromCitations(effect.Citations)
				s.attachSourceIcons(ctx, rc, action, onCallDone != nil)
				effect.Action = action
			}
		}
		effects[i] = effect
		startN += len(effect.Citations)
		callDone(i)
	}
	if rc != nil {
		rc.runningCitationCount = startN - 1
	}
	return results, effects, attachments, stats
}

// loopIterStats rolls up one iteration's per-tool dispatch count and
// total tool-execution latency. The outer tool-loop controller merges
// successive iterations into a loopStats for the final summary.
type loopIterStats struct {
	perTool map[string]int
	latency time.Duration
	// imagesUsed / editsUsed count images produced by the image tools
	// this iteration (gen vs edit). They are plain counters; the rate-basis
	// image charge is tracked separately on the requestContext
	// (imageMicroUSDC / imageRateImages).
	imagesUsed int
	editsUsed  int
}

// loopStats carries the accumulated state of one tool loop from start
// to terminal. Populated by merging each iteration's loopIterStats.
type loopStats struct {
	iterations int
	perTool    map[string]int
	latency    time.Duration // summed across iterations
	start      time.Time
	// recoveries counts rounds where a tool call was recovered from unparsed
	// markup in the content channel. It bounds the distinct-leak case the
	// stall tracker cannot see — see classifyToolCallLeak.
	recoveries int
}

func newLoopStats() loopStats {
	return loopStats{
		perTool: map[string]int{},
		start:   time.Now(),
	}
}

func (ls *loopStats) merge(it loopIterStats) {
	ls.iterations++
	ls.latency += it.latency
	for name, n := range it.perTool {
		ls.perTool[name] += n
	}
}

// openWatchdogCancelled reports whether a non-streaming loop's failed round
// was the open watchdog cancelling ctx: that surfaces as a provider error,
// but it is its own outcome, as on the streaming loop.
func openWatchdogCancelled(ctx context.Context) bool {
	return errors.Is(context.Cause(ctx), errOpenUnconfirmed)
}

// finishToolLoop is the single terminal point for every tool loop
// branch (happy, cap-exceeded, provider error, append error). It
// records the Prometheus outcome + iterations + duration and emits one
// INFO slog line summarising what the model did this request.
func (s *Server) finishToolLoop(rc *requestContext, ls loopStats, outcome loopOutcome) {
	d := time.Since(ls.start)
	s.tm.RecordLoop(outcome, ls.iterations, d)
	attrs := []any{
		slog.String("outcome", string(outcome)),
		slog.Int("iterations", ls.iterations),
		slog.Duration("duration", d),
		slog.Duration("total_tool_latency", ls.latency),
	}
	if rc != nil {
		if rc.ticketID != "" {
			attrs = append(attrs, slog.String("ticket_id", rc.ticketID))
		}
		if rc.admitted != nil {
			attrs = append(attrs, slog.String("model", rc.admitted.Model))
		}
	}
	for name, n := range ls.perTool {
		attrs = append(attrs, slog.Int("tool_"+name, n))
	}
	s.log.Info("tool loop finished", attrs...)
}

// truncate returns s truncated to at most n bytes, marking the suffix
// when cut. Used for DEBUG-only argument and result previews — keeps
// large tool payloads (web_read can return tens of KB) from flooding
// logs. Does not guard against splitting a UTF-8 codepoint mid-byte;
// the suffix marker makes occasional decode warnings obvious.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}

// modelOf reads rc.admitted.Model with nil-guards so future refactors
// that call executeBuiltinCalls from a pre-admission path don't panic.
// Today admission always runs before the tool loop, so the empty
// string only surfaces when a test harness omits admitted.
func modelOf(rc *requestContext) string {
	if rc == nil || rc.admitted == nil {
		return ""
	}
	return rc.admitted.Model
}

func toolErrorJSON(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}

// clampBudgetToInt narrows a uint64 image budget to a non-negative int.
// Budgets are tiny (the proxy clamps max_n), so this can't realistically
// overflow; the guard keeps a pathological value from wrapping negative.
func clampBudgetToInt(v uint64) int {
	const maxInt = int(^uint(0) >> 1)
	if v > uint64(maxInt) {
		return maxInt
	}
	return int(v)
}

// imageToolOffers reports whether this request may offer the image-generation
// and image-edit tools to the model. Each requires BOTH that the admitted chat
// model is bound to the tool (the operator configured image_tools for it) AND a
// non-zero per-request budget (the client reserved image work via tool_budgets).
// Mirrors client/'s offerGenTool/offerEditTool gate; feeds
// dropUnofferableImageTools so an unfulfillable image tool never reaches the
// model. The budgets are seeded at admission; modelOf reads rc.admitted.
func (s *Server) imageToolOffers(rc *requestContext) (offerGen, offerEdit bool) {
	model := modelOf(rc)
	_, genBound := s.cfg.Zs.ImageToolConfigFor(model, false)
	_, editBound := s.cfg.Zs.ImageToolConfigFor(model, true)
	offerGen = genBound && rc.imageBudgetRemaining > 0
	offerEdit = editBound && rc.imageEditBudgetRemaining > 0
	return offerGen, offerEdit
}

// dropUnofferableImageTools removes hayai image-tool entries from the request
// body's tools[] when this request cannot fulfill them, so the upstream model
// is never offered a tool whose call would only be refused mid-loop (see
// imageToolOffers for the offer conditions). A ReAct-prone model otherwise spins
// that refusal into garbage output. This mirrors client/'s offerGenTool gate
// (client/src/stream/pipeline.ts) as node-side defense-in-depth against callers
// that advertise an image tool without budgeting it.
//
// The bare opt-in shape ({"type":"zs_image_*"}) is identical on Chat and
// Responses, so one pass covers both endpoints. A body with no image-tool entry
// is returned byte-for-byte unchanged (same tolerant contract as
// prototools.RewriteBuiltinTools*); it is re-marshaled only when an entry is
// actually dropped, and an emptied tools[] is omitted entirely rather than left
// as [] (matching client/, since some upstreams treat tools:[] differently from
// an absent key). Runs before the rewrite, in the same post-admission stage, so
// it never affects the AAD / body_hash signed over the un-mutated body.
func dropUnofferableImageTools(body []byte, offerGen, offerEdit bool) []byte {
	if offerGen && offerEdit {
		return body
	}
	// Cheap pre-filter: nothing to drop unless the body actually names an
	// image tool. Skips the shallow JSON parse on the text-only hot path (the
	// rewriter parses the body again immediately after). Mirrors handlers.go's
	// bodyMentionsHayai idiom; a zs_image_search false-positive just falls
	// through and finds nothing to drop.
	if !bytes.Contains(body, []byte(`"zs_image_`)) {
		return body
	}
	return filterTools(body, func(toolType string) bool {
		return (toolType == string(prototools.ToolTypeImageGeneration) && !offerGen) ||
			(toolType == string(prototools.ToolTypeImageEdit) && !offerEdit)
	})
}

// stripBuiltinTools removes EVERY hayai built-in tool entry ({"type":"zs_*"})
// from the request body's tools[]. Used by handleStreamable in place of the
// rewrite when the bound chat model declares tool_use:false (see
// Server.modelSupportsTools): the built-in tools are all dispatched to the
// upstream as function-call tools, so a model that can't tool-call would only be
// handed definitions it can't use — and the bare opt-in shape would otherwise
// reach the upstream as an unknown tool type. Mirrors client/'s
// modelSupportsTools suppression (client/src/stream/pipeline.ts) as node-side
// defense-in-depth for callers (ui/tui via the proxy, or a non-compliant client)
// that opt into hayai tools against an incapable model.
func stripBuiltinTools(body []byte) []byte {
	// Cheap pre-filter: nothing to strip unless the body names a hayai tool.
	if !bytes.Contains(body, []byte(`"zs_`)) {
		return body
	}
	return filterTools(body, prototools.IsBuiltinToolType)
}

// filterTools removes entries from the request body's tools[] for which drop
// returns true on the entry's "type". The bare {"type":...} opt-in shape is
// identical on Chat and Responses, so one pass covers both endpoints. A body
// with no tools[] (or no dropped entry) is returned byte-for-byte unchanged; an
// emptied tools[] is omitted entirely rather than left as [] (some upstreams
// treat tools:[] differently from an absent key). Runs in the post-admission
// stage, so it never touches the AAD / body_hash signed over the un-mutated body.
func filterTools(body []byte, drop func(toolType string) bool) []byte {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return body
	}
	rawTools, ok := obj["tools"]
	if !ok {
		return body
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(rawTools, &arr); err != nil {
		return body
	}
	filtered := make([]json.RawMessage, 0, len(arr))
	changed := false
	for _, entry := range arr {
		var typed struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(entry, &typed); err == nil && drop(typed.Type) {
			changed = true
			continue
		}
		filtered = append(filtered, entry)
	}
	if !changed {
		return body
	}
	if len(filtered) == 0 {
		// Every tool was dropped — omit tools[] entirely rather than ship [].
		delete(obj, "tools")
	} else {
		newTools, err := json.Marshal(filtered)
		if err != nil {
			return body
		}
		obj["tools"] = newTools
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return body
	}
	return out
}

// hasAnyAttachment reports whether any tool call in this iteration
// produced images to feed back to the model.
func hasAnyAttachment(attachments [][]prototools.ImageAttachment) bool {
	for _, a := range attachments {
		if len(a) > 0 {
			return true
		}
	}
	return false
}

// appendResponsesToolOutputs appends the iteration's tool results to the
// /v1/responses body. It uses the image-aware helper (which also appends an
// input_image user message per produced image) only when an image tool ran
// AND allowImageFeedback is set — i.e. the bound chat model accepts image
// input (see Server.acceptsImageInput). Otherwise it uses the plain helper:
// non-image tool loops stay byte-exact, and a text-only chat model gets just
// the function_call_output status instead of an input_image it would reject.
// The produced image still reaches the client via the marker item either way.
//
// After an image is fed back, the running image count (the user's uploads plus
// every image fed back this loop) can exceed the vision upstream's per-prompt
// cap (limit_mm_per_prompt → "At most N image(s)…" 400). maxInputImages (the
// operator-declared context.max_input_images, 0 = no cap) trims the oldest
// images to fit while keeping the just-produced one. A clamp parse failure
// forwards the unclamped body rather than dropping the iteration.
//
// emitReasoning gates reasoning replay (see Server.modelEmitsReasoning): when
// false the bound model is not a reasoning backend, so any reasoning items the
// stitcher captured are dropped before re-append — a non-reasoning runtime's
// "reasoning" is plain text that loops the model when fed back.
func appendResponsesToolOutputs(body []byte, items []json.RawMessage, results []prototools.ToolResult, attachments [][]prototools.ImageAttachment, allowImageFeedback bool, maxInputImages int, emitReasoning bool) ([]byte, error) {
	if !emitReasoning {
		items = dropReasoningItems(items)
	}
	var out []byte
	var err error
	if allowImageFeedback && hasAnyAttachment(attachments) {
		out, err = prototools.AppendImageToolOutputsResponses(body, items, results, attachments)
	} else {
		out, err = prototools.AppendFunctionCallOutputsResponses(body, items, results)
	}
	if err != nil {
		return nil, err
	}
	if maxInputImages > 0 {
		if clamped, _, cerr := prototools.ClampResponsesInputImages(out, maxInputImages); cerr == nil {
			return clamped, nil
		}
	}
	return out, nil
}

// dropReasoningItems removes type:"reasoning" items from a replayed
// assistant-output slice, preserving the order of the rest. Used for
// non-reasoning backends whose "reasoning" is plain text that must not be fed
// back into the tool loop. The input slice is not mutated.
func dropReasoningItems(items []json.RawMessage) []json.RawMessage {
	out := make([]json.RawMessage, 0, len(items))
	for _, it := range items {
		var t struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(it, &t) == nil && t.Type == "reasoning" {
			continue
		}
		out = append(out, it)
	}
	return out
}

// maxInputImagesFor returns the per-prompt input_image cap the operator
// declared for model (context.max_input_images), narrowed to int, or 0 for
// "no cap". The Responses tool loops use it to keep fed-back tool images plus
// the user's uploads within a vision upstream's limit_mm_per_prompt.
func (s *Server) maxInputImagesFor(model string) int {
	if c, ok := s.cfg.Zs.ModelContextFor(model); ok {
		return clampBudgetToInt(c.MaxInputImages)
	}
	return 0
}

// imageLimitFromErr reports the per-prompt image cap an upstream advertised by
// rejecting the request, when err is that rejection (an HTTP 400 *UpstreamError
// whose message names the cap). The Responses tool loops use it as a zero-config
// backstop: an operator who never set context.max_input_images still recovers,
// because the node learns the real cap from the 400, clamps to it, and retries
// once. ok=false for any other error, so normal error handling proceeds.
//
// The pattern itself lives in llm.ImageLimitFromErr because the init wizard's
// capability probe provokes the same 400 on purpose to discover the cap — one
// parser, so the two can't drift.
func imageLimitFromErr(err error) (limit int, ok bool) {
	return llm.ImageLimitFromErr(err)
}

// clampInputImages caps the per-prompt input-image count in a request body to
// max, dispatching to the endpoint-appropriate clamp (Chat messages[] vs
// Responses input[]) so the kind-generic paths (runNonStream / runStream /
// runStreamWithTools) stay branch-free. max <= 0 returns the body unchanged. It
// backs both the proactive clamp (from context.max_input_images) and the
// reactive backstop (learning the cap from an "At most N image(s)…" 400).
func clampInputImages(kind streamKind, body []byte, max int) (out []byte, dropped int, err error) {
	if kind == streamResponses {
		return prototools.ClampResponsesInputImages(body, max)
	}
	return prototools.ClampChatInputImages(body, max)
}

// extractResponsesNonStreamUsage reads the top-level `usage` object
// from a non-streaming /v1/responses body. The Responses API uses
// input_tokens / output_tokens (not prompt_tokens / completion_tokens),
// so we can't reuse extractUsageFromNonStream for this path.
func extractResponsesNonStreamUsage(body []byte) (prototools.ResponsesUsage, bool) {
	var peek struct {
		Usage *prototools.ResponsesUsage `json:"usage"`
	}
	if err := json.Unmarshal(body, &peek); err != nil || peek.Usage == nil {
		return prototools.ResponsesUsage{}, false
	}
	return *peek.Usage, true
}

// extractResponsesNonStreamChatUsage reads a non-streaming /v1/responses
// body's usage and returns it in the chat shape every billing consumer reads.
//
// It exists because the two shapes are NOT interchangeable and the failure is
// silent: chatUsage carries no input_tokens / output_tokens tags, so decoding a
// Responses body into it yields a populated-but-zeroed usage object — ok=true,
// counts 0 — and the request settles at zero for real work. The non-stream path
// has no fallbackUsage backstop to catch it either. So runNonStream must pick
// the extractor by streamKind; cachedFromAggregateBody makes the same split on
// the aggregated path.
func extractResponsesNonStreamChatUsage(body []byte) (chatUsage, bool) {
	u, ok := extractResponsesNonStreamUsage(body)
	if !ok {
		return chatUsage{}, false
	}
	return responsesUsageToChat(u), true
}

// responsesUsageToChat renames a Responses usage block onto the chat shape —
// input/output → prompt/completion, and the two detail sub-objects onto their
// chat spellings — then applies the shared reasoning-fold rule so downstream
// reads one authoritative output number.
//
// It is the ONLY place that rename happens, and both Responses billing paths go
// through it: extractResponsesUsage (streaming terminal event) and
// extractResponsesNonStreamChatUsage (non-stream body). Keep it that way — a
// second copy is a usage field that gets added to one endpoint and not the
// other, i.e. the same request billing differently depending on whether it
// streamed.
func responsesUsageToChat(u prototools.ResponsesUsage) chatUsage {
	out := chatUsage{
		PromptTokens:     u.InputTokens,
		CompletionTokens: u.OutputTokens,
		TotalTokens:      u.TotalTokens,
	}
	if c := u.CachedTokens(); c > 0 {
		out.PromptTokensDetails = &promptTokensDetails{CachedTokens: c}
	}
	if r := u.ReasoningTokens(); r > 0 {
		out.CompletionTokensDetails = &completionTokensDetails{ReasoningTokens: r}
	}
	return out.normalizeOutputTokens()
}

// attachSourceIcons decorates a completed round's action with the favicon of
// each site it consulted (SPEC § 5.3.1 `action.icons`).
//
// `streaming` is `onCallDone != nil` at the call site, which is exactly
// `kind == streamResponses` — the only path that emits status frames at all.
// It is the gate because nothing else consumes an action: fetching icons for
// a non-streaming round, or for a Chat round with no frame shape to carry
// them, would add the round's whole favicon deadline to a request that then
// throws the result away.
//
// Everything here is best-effort. A refused host, a timeout, or a site with
// no favicon is an absence, and an absent icon renders as the client's
// generic link glyph — which is also what a pre-9.4 node produces.
func (s *Server) attachSourceIcons(ctx context.Context, rc *requestContext, action *prototools.ToolAction, streaming bool) {
	if !streaming || s.favicons == nil || action == nil {
		return
	}
	urls := favicon.SourceURLsFromAction(action)
	if len(urls) == 0 {
		return
	}

	// Skip hosts already sent on this stream before fetching, not after:
	// a repeat host costs neither a request nor wire bytes.
	if rc != nil {
		if rc.sentIconHosts == nil {
			rc.sentIconHosts = make(map[string]struct{})
		}
		fresh := urls[:0:0]
		for _, u := range urls {
			h, ok := prototools.IconHostKey(u)
			if !ok {
				continue
			}
			if _, dup := rc.sentIconHosts[h]; dup {
				continue
			}
			fresh = append(fresh, u)
		}
		urls = fresh
		if len(urls) == 0 {
			return
		}
	}

	hosts, icons := s.favicons.IconsFor(ctx, urls)
	action.AttachIcons(hosts, icons)
	if rc != nil {
		for h := range action.Icons {
			rc.sentIconHosts[h] = struct{}{}
		}
	}
}
