/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/TxnLab/zerosignal/go/selection"
	prototools "github.com/TxnLab/zerosignal/go/tools"

	"github.com/TxnLab/zs-node/internal/llm"
)

// probeToolName is the throwaway function the tool-use probe offers. Named
// once so the leaked-markup scan can gate on the same name the probe sent.
const probeToolName = "zs_probe_echo"

// effortTiers is the reasoning-effort taxonomy the probe walks when the model
// card names none, in the order zs.models[].context.reasoning.allowed_efforts
// lists them. Each accepted tier is recorded; a model that accepts none is not
// a reasoning model as far as this deployment is concerned.
// "minimal" and "xhigh" are current OpenAI tiers; without them allowed_efforts
// under-reports on a gpt-5-class backend, and an under-declared tier is a
// setting clients are never offered. "none" is the spelling several backends
// use for what OpenAI calls "off" — both are probed because a backend that
// takes one usually rejects the other, and a rejected tier in allowed_efforts
// is a 400 for the client that selects it.
//
// This is the FALLBACK ladder, not the ladder. A blanket taxonomy can only ask
// "does this 2xx?", and a 2xx is not an answer: xAI takes reasoning_effort
// "minimal" and "xhigh" on grok-4.5 and ignores them (its own docs and its
// models.dev card both say low/medium/high), so walking the blanket list wrote
// two tiers into the config that do nothing — a setting the client offers, the
// user pays for, and no error anywhere reports. The same posture the rest of
// this file takes toward a 4xx applies to a 2xx from a permissive gateway:
// acceptance is not capability. So the card bounds the ladder when it names
// tiers, and this list runs only when nothing else has an opinion.
// Ordered universal-first. The ladder can be cut short by a backend that
// answers an unrecognized VALUE with a server error instead of a 400 (Kronk
// 500s `reasoning_effort: "off"` with "is not valid option[off]"), and with the
// exotic tiers leading, one such value used to cost every standard tier behind
// it — the probe concluded "rejects the reasoning_effort knob" for a deployment
// that takes medium perfectly well. probeReasoning no longer aborts on the first
// such tier, but ordering the ones every backend understands first means the
// useful answers are already in hand if it ever does.
var effortTiers = []string{"low", "medium", "high", "minimal", "none", "off", "xhigh"}

// maxConsecutiveUndeterminedTiers is how many tiers in a row may fail to answer
// before the ladder gives up. One is a value this backend doesn't recognize;
// several in a row is the backend itself failing, and there is no point paying
// for the rest of the ladder against it.
const maxConsecutiveUndeterminedTiers = 2

// probePNG is a 32×32 opaque checkerboard PNG as a data URL —106 bytes, and
// the image the vision probe leads with.
//
// It is deliberately NOT the 1×1 transparent pixel this probe used to send.
// A 1×1 fully-transparent image is degenerate: several hosted vision backends
// reject it during preprocessing ("invalid image", a minimum-dimension rule),
// and that rejection says nothing whatsoever about whether the model accepts
// image input. Reading it as "text-only" wrote input_modalities without "image"
// for models that see images perfectly well. A small but ordinary image is the
// same negligible cost and actually tests the question.
const probePNG = "data:image/png;base64," +
	"iVBORw0KGgoAAAANSUhEUgAAACAAAAAgCAIAAAD8GO2jAAAAMUlEQVR42mP4jwMw4ACkqmcYtWDUgiFgwWjQjVow" +
	"asH/0aAYtWDUgtH6YNSCUQtAAADLs/pM8N4REgAAAABJRU5ErkJggg=="

// tinyPNG is the 1×1 transparent pixel, kept as the SECOND attempt only: a
// backend that refuses probePNG might still be a vision model with a maximum
// dimension or a byte-size rule, and one more 70-byte request is cheaper than
// a wrong verdict.
const tinyPNG = "data:image/png;base64," +
	"iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

// probeModel runs the active capability suite against one model and folds the
// results into m at OriginProbe. Every probe is a max_tokens:1 request; the
// suite is a fixed, small number of calls per model.
//
// Failures are informative, not fatal: a probe that errors leaves its field
// alone so a weaker layer (catalog, runner) still fills it.
func probeModel(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	// An embedding model (flagged from its id at discovery) serves no chat
	// surface — probing it for tool use / reasoning / vision would just draw
	// server errors. Skip it; askModels excludes it from the catalog.
	if m.Embedding {
		return
	}
	t = t.forModel(m.ID)
	// Confirm the model actually serves chat before probing chat capabilities.
	// A model that fails a plain completion with a server error (a 5xx or an
	// HTML error page) isn't a chat model — an embedding model reached via a
	// name that didn't match the id heuristic does exactly this — so recording
	// tool_use: false / text-only from its later probes would be wrong.
	//
	// postChat first adapts away a rejection of the probe's OWN request shape
	// (max_tokens / temperature, which OpenAI's reasoning models refuse). The
	// resulting policy is carried into every sub-probe below, so one adaptation
	// covers the whole suite instead of each probe re-discovering it.
	basic, pol := postChat(ctx, t.at("model.basic"), base, m.ID, nil, paramPolicy{})
	rep.ActiveCalls++
	if pol != (paramPolicy{}) {
		rep.ActiveCalls++ // the adapted retry
		m.RejectsMaxTokens = boolPtr(pol.noMaxTokens)
		m.RejectsTemperature = boolPtr(pol.noTemperature)
		rep.addFinding(paramPolicyFinding(m.ID, pol))
	}
	m.params = pol
	if !basic.ok() {
		switch {
		case basic.Err != nil:
			// No answer at all — a reset, a refused connection, or the probe
			// timeout. This is the one failure shape that used to leave the run
			// with nothing to reconcile: serverErrored() is false here by
			// construction and postRetrying won't retry it either, so the model
			// reached reconcileChatProbeFailures indistinguishable from one
			// that answered fine and padded the healthy denominator with it.
			m.ChatProbeNoAnswer = describeStatus(basic)
		case serverErrored(basic):
			// Record it; don't rule on it. "This model doesn't serve chat" and
			// "the backend stopped answering" produce the identical observation
			// here, and only the whole run can tell them apart — a verdict of
			// Embedding excludes the model from the catalog and from a generated
			// config, so it must not be reached from one request in isolation.
			// reconcileChatProbeFailures decides once every model has been tried.
			m.ChatProbeFailed = describeStatus(basic)
		}
		// Whatever the shape (no answer, server error, or a clean rejection),
		// the chat-capability probes below can't produce a trustworthy signal —
		// stop here.
		return
	}
	m.ChatResponseHeader = basic.Header

	probeToolUse(ctx, t, base, m, rep)
	probeVision(ctx, t, base, m, rep)
	probeReasoning(ctx, t, base, m, rep)
	probeCachedTokens(ctx, t, base, m, rep)
	probeMaxOutput(ctx, t, base, m, rep)
}

// probeToolUse establishes whether this deployment takes a tools[] request,
// and reports acceptance and emission as two separate facts.
//
// It asks twice, because one question doesn't answer it. The first request
// forces a call (tool_choice: "required"), which is the strongest signal — a
// 2xx there means both the field and the forced form work. But a rejection of
// the FORCED form is not a rejection of tool calling: plenty of deployments
// (several vLLM tool-call parsers, some llama.cpp Jinja templates, and more
// than one hosted gateway) accept the same tools[] with tool_choice: "auto"
// and refuse only "required". Recording tool_use: false from that first 4xx —
// which is what this probe used to do — writes a wrong config for a backend
// whose tools work perfectly in normal use.
//
// So a conclusive rejection of "required" falls through to a second request
// with "auto". Only a conclusive rejection of BOTH means the deployment can't
// tool-call. That case is still the valuable one, and it's why the probe
// outranks the catalog: vLLM without --enable-auto-tool-choice rejects tools
// even for a model whose card advertises them.
func probeToolUse(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	tool := map[string]any{
		"type": "function",
		"function": map[string]any{
			"name":        probeToolName,
			"description": "Echo a value back. Used once to detect tool-calling support.",
			"parameters": map[string]any{
				"type":       "object",
				"properties": map[string]any{"value": map[string]any{"type": "string"}},
				"required":   []string{"value"},
			},
		},
	}
	// Room to finish a whole tool call. A tight cap truncates the model
	// mid-arguments and the verdict then reads false for a backend that emits
	// them perfectly well — guaranteed on a REASONING model, which spends its
	// budget thinking before any call starts (glm-5.2 burns ~22 tokens first).
	// A ceiling, not a spend: the model stops at the end of the call.
	//
	// `messages` overrides chatBodyPolicy's default prompt. The two legs ask
	// DIFFERENT questions and so need different prompts; see below.
	auto := map[string]any{
		"tools": []any{tool}, "tool_choice": "auto", "max_tokens": toolProbeTokens,
		"messages": []any{map[string]any{"role": "user", "content": toolProbePrompt}},
	}

	res, _ := postChat(ctx, t.at("tool_use.auto"), base, m.ID, auto, m.params)
	rep.ActiveCalls++
	// Only a structured 4xx is a trustworthy verdict. A transport error, a
	// transient overload, or a server error (a 5xx / an HTML error page — LM
	// Studio returns an HTML 500 when a model chokes on tools) says nothing;
	// leave the field to the catalog / runner rather than baking a false
	// tool_use: false.
	if !res.ok() && !conclusiveNegative(res) {
		// Record WHY nothing was recorded. The verdict is still withheld — that
		// is the point — but "no verdict" and "never probed" are both a nil
		// ToolsAccepted, and only this tells them apart. Without it the model
		// renders with no tool rows at all and the Responses A/B skips itself
		// citing a rejection that never happened.
		m.ToolUseUndetermined = describeStatus(res)
		return
	}

	// prev is read BEFORE claim(), which sets the origin as a side effect —
	// reading it afterwards always reports OriginProbe.
	prev := m.origin("tool_use")

	if res.ok() {
		m.ToolsAccepted = boolPtr(true)
		// A response the backend cut short at the token ceiling is evidence
		// about the budget, not about the parser: the model may have been about
		// to emit the call. Record nothing rather than a false negative, and
		// stay silent — the same rule the 4xx probes follow.
		emitted := responseHasToolCalls(res.Body)
		if emitted || !responseHitLengthCap(res.Body) {
			m.ToolCallsEmitted = boolPtr(emitted)
		} else {
			m.ToolCallsUndetermined = fmt.Sprintf(
				"the response hit the %d-token probe cap before any tool call", toolProbeTokens)
		}
		if !m.claim("tool_use", OriginProbe) {
			return
		}
		m.ToolUse = boolPtr(true)
		if m.ToolCallsEmitted != nil && !*m.ToolCallsEmitted {
			// Distinguish "the model chose not to call" from "the model DID
			// call and this deployment never parsed it". The second leaves the
			// chat template's raw markup sitting in the content channel, which
			// is a verdict, not a suspicion — and it is the failure that reaches
			// users as protocol text in place of an answer.
			if responseHasLeakedToolCall(res.Body) {
				m.ToolCallMarkupLeak = boolPtr(true)
				rep.addFinding(Finding{
					Severity: SeverityWarn,
					Model:    m.ID,
					Summary:  "tool calls are emitted as text, not parsed",
					Detail:   "the backend returned the model's native tool-call markup inside choices[].message.content instead of a structured tool_calls entry — the model asked for the tool and this deployment did not parse the request",
					Hint:     "tool calls will not fire for this model, and the markup reaches clients as part of the answer. " + toolHintFor(rep.Runtime),
				})
			} else {
				rep.addFinding(Finding{
					Severity: SeverityInfo,
					Model:    m.ID,
					Summary:  "tool calls accepted but not emitted",
					Detail:   "the backend accepted a tools[] request that asked for a call and returned no tool_calls",
					Hint:     "advertised as tool-capable. If clients report tools never firing, verify the runtime's tool-call parser (vLLM: --tool-call-parser).",
				})
			}
		}
		probeForcedToolChoice(ctx, t, base, m, rep, tool)
		return
	}

	m.ToolsAccepted = boolPtr(false)
	if !m.claim("tool_use", OriginProbe) {
		return
	}
	m.ToolUse = boolPtr(false)
	finding := Finding{
		Severity: SeverityWarn,
		Model:    m.ID,
		Summary:  "backend rejected tool calling",
		Detail:   describeStatus(res),
		Hint:     "advertised as tool_use: false. " + toolHintFor(rep.Runtime),
	}
	// When the catalog says otherwise, say so explicitly — this is the
	// disagreement operators most need to see, because it means their serving
	// flags are wrong rather than the model being incapable.
	if prev == OriginCatalog && m.CatalogID != "" && m.catalogSaidToolUse {
		finding.Detail += " (models.dev lists this model as tool-capable, so this is a deployment setting, not a model limitation)"
	}
	rep.addFinding(finding)
}

// toolHintFor returns runtime-specific advice for a tool-calling rejection, so
// an LM Studio user isn't told to pass vLLM flags.
func toolHintFor(rt Runtime) string {
	switch rt {
	case RuntimeVLLM, RuntimeSGLang:
		return "On vLLM/SGLang, enable it with --enable-auto-tool-choice and a --tool-call-parser matching the model's chat template."
	case RuntimeLMStudio:
		return "In LM Studio, confirm the loaded model advertises tool use and that you're on a recent build — some models reject a forced tool call even though they support tools in normal use."
	case RuntimeLlamaCpp:
		return "llama-server needs --jinja with a chat template that declares tool support."
	case RuntimeKronk:
		return "In Kronk, confirm the model's catalog entry advertises the tooling capability (GET /v1/kronk/catalog) — it is derived from the GGUF's chat template."
	case RuntimeOllama:
		return "In Ollama, confirm the model's template declares tool support (the model's capabilities list should include \"tools\")."
	default:
		return "Confirm the backend has tool calling enabled for this model."
	}
}

// probeForcedToolChoice establishes whether tool_choice:"required" actually
// forces a call, which is a different question from whether the backend accepts
// the field — and the difference matters to a client that depends on forcing.
//
// It deliberately uses the UNMOTIVATED prompt. A prompt that asks for the tool
// would get a call whether or not the forcing took effect, so it cannot tell the
// two apart; "hi" with a tool offered warrants no call, so a call that appears
// anyway is the forcing working. This is the one question the bare prompt is the
// right instrument for — the same prompt that made the emission probe lie.
//
// Three outcomes, recorded as two fields:
//
//	4xx           → accepted=false, honored=false: the form is refused outright
//	2xx, no call  → accepted=true,  honored=false: accepted and silently ignored
//	2xx, a call   → accepted=true,  honored=true
//
// The middle case is the worst of the three for a client and the least visible:
// it gets a plain answer where it required a call, with no error to notice.
func probeForcedToolChoice(ctx context.Context, t Target, base string, m *Model, rep *Report, tool map[string]any) {
	forced := map[string]any{
		"tools": []any{tool}, "tool_choice": "required", "max_tokens": toolProbeTokens,
		"messages": []any{map[string]any{"role": "user", "content": probePrompt}},
	}
	res, _ := postChat(ctx, t.at("tool_use.required"), base, m.ID, forced, m.params)
	rep.ActiveCalls++

	if !res.ok() {
		if !conclusiveNegative(res) {
			return
		}
		m.ForcedToolChoiceAccepted = boolPtr(false)
		m.ForcedToolChoice = boolPtr(false)
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Model:    m.ID,
			Summary:  `tools accepted only with tool_choice: "auto"`,
			Detail:   fmt.Sprintf(`the backend rejected tool_choice:"required" (%s) but accepted the same tools[] with "auto"`, describeStatus(res)),
			Hint:     `advertised as tool_use: true — normal tool calling works. A client that FORCES a call (tool_choice:"required", or a named function) still gets a 4xx from this backend.`,
		})
		return
	}

	m.ForcedToolChoiceAccepted = boolPtr(true)
	emitted := responseHasToolCalls(res.Body)
	if !emitted && responseHitLengthCap(res.Body) {
		return // truncated: no verdict, same rule as everywhere else
	}
	m.ForcedToolChoice = boolPtr(emitted)
	if emitted {
		return
	}

	// "required" is accepted and ignored. The obvious workaround is to name the
	// function instead — so establish whether that works here rather than
	// recommending it, because on Kronk it does not and the operator would be
	// sent to a second silent failure. One extra call, only on the backends
	// that already failed the leg above.
	named := probeNamedToolChoice(ctx, t, base, m, rep, tool)
	rep.addFinding(Finding{
		Severity: SeverityWarn,
		Model:    m.ID,
		Summary:  `tool_choice: "required" is accepted but not honored`,
		Detail:   "a request that warranted no tool call was sent with tool_choice:\"required\" and came back with none",
		Hint: "a client that depends on forcing a call gets a plain answer instead, with no error to detect. " +
			namedToolChoiceHint(named),
	})
}

// probeNamedToolChoice asks the same unmotivated question with the forced-
// function form, which is a genuinely different request shape: "required" says
// call SOMETHING, a named function says call THIS. A runtime can implement one
// and not the other — and one that implements the named form as a tools[] filter
// rather than a generation constraint implements neither in the sense that
// matters, while answering 2xx to both.
//
// Returns nil for anything inconclusive (rejected form, truncation, transport
// failure): the caller turns nil into "no workaround established", never into
// "the workaround works".
func probeNamedToolChoice(ctx context.Context, t Target, base string, m *Model, rep *Report, tool map[string]any) *bool {
	body := map[string]any{
		"tools": []any{tool}, "max_tokens": toolProbeTokens,
		"tool_choice": map[string]any{
			"type":     "function",
			"function": map[string]any{"name": probeToolName},
		},
		"messages": []any{map[string]any{"role": "user", "content": probePrompt}},
	}
	res, _ := postChat(ctx, t.at("tool_use.named"), base, m.ID, body, m.params)
	rep.ActiveCalls++
	if !res.ok() {
		return nil
	}
	emitted := responseHasToolCalls(res.Body)
	if !emitted && responseHitLengthCap(res.Body) {
		return nil
	}
	m.NamedToolChoice = boolPtr(emitted)
	return m.NamedToolChoice
}

// namedToolChoiceHint states only what the probe established. The old wording
// recommended a named function unconditionally, which is wrong on any runtime
// that treats the named form as a menu filter.
func namedToolChoiceHint(named *bool) string {
	switch {
	case named == nil:
		return "Naming the function instead could not be established here, so validate client-side rather than assuming either form forces a call."
	case *named:
		return `A NAMED function (tool_choice:{"type":"function",...}) does force a call on this backend — prefer that over "required".`
	default:
		return "Naming the function instead does NOT force a call here either, so this backend has no working way to force one — validate client-side and re-ask."
	}
}

// probeVision establishes whether the deployment takes image input — what
// context.input_modalities advertises, and what gates whether the Responses
// tool loop feeds produced images back to the model.
//
// Two images, and a rejection has to be about the CAPABILITY to count. Both
// guards exist because a single 4xx from a single image is not the question
// being asked: a backend can refuse one particular image (too small,
// unsupported format, failed to decode) while handling image input all day.
// Recording that as "text-only" makes the node stop advertising vision it has,
// which no log anywhere will explain.
func probeVision(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	res, ok := tryVisionImage(ctx, t.at("vision"), base, m, rep, probePNG)
	if !ok {
		// Not a verdict yet: a transport error, a transient overload, or a
		// server error. Leave the existing (catalog / runner) modalities alone.
		if res == nil {
			return
		}
		// A conclusive rejection of the ordinary image. Before believing it,
		// try the degenerate one — a maximum-dimension or byte-size rule would
		// reject probePNG and accept this.
		alt, altOK := tryVisionImage(ctx, t.at("vision.tiny"), base, m, rep, tinyPNG)
		if altOK {
			return // accepted, and tryVisionImage already recorded it
		}
		if alt == nil {
			return // inconclusive
		}
		// Both refused. Only a message that names the CAPABILITY is evidence
		// of "no image input"; one that names the IMAGE is evidence about the
		// probe's own payload, and must not become a config field.
		if !rejectsImageInput(res.errText()) && !rejectsImageInput(alt.errText()) {
			m.ImageRejection = res.errText()
			rep.addFinding(Finding{
				Severity: SeverityInfo,
				Model:    m.ID,
				Summary:  "image input left undecided (no config change needed)",
				Detail:   fmt.Sprintf("the backend refused both probe images with wording that names neither the image nor the capability, so no conclusion was drawn either way: %s", res.errText()),
				Hint:     "nothing was written to input_modalities, and a declared context.input_modalities stands as-is. Act on this only if you believe the model DOES take images, in which case declare context.input_modalities: [\"text\", \"image\"].",
			})
			return
		}
		m.ImageRejection = res.errText()
		// Drop "image" from whatever the catalog/runner reported — but do NOT
		// flatten the list to ["text"]: the probe only tested image, so any
		// audio/video modality another layer reported must survive (it was
		// never contradicted).
		if m.claim("input_modalities", OriginProbe) {
			m.InputModalities = withImageModality(m.InputModalities, false)
		}
	}
}

// tryVisionImage sends one image and folds a positive result into m.
//
// Returns (nil, false) when the result is no verdict at all, (res, false) on a
// conclusive rejection, and (res, true) when image input was established.
func tryVisionImage(ctx context.Context, t Target, base string, m *Model, rep *Report, image string) (*httpResult, bool) {
	parts := []any{
		map[string]any{"type": "text", "text": probePrompt},
		map[string]any{"type": "image_url", "image_url": map[string]any{"url": image}},
	}
	res := t.post(ctx, joinURL(base, "/chat/completions"),
		chatBodyContentPolicy(m.ID, parts, nil, m.params))
	rep.ActiveCalls++

	if res.ok() {
		if m.claim("input_modalities", OriginProbe) {
			m.InputModalities = withImageModality(m.InputModalities, true)
		}
		// A vision model has a per-prompt image cap worth discovering.
		probeImageCap(ctx, t, base, m, rep, image)
		return &res, true
	}
	if !conclusiveNegative(res) {
		return nil, false
	}
	// An image-cap rejection is a *positive* vision signal that happened to
	// trip a limit of 0 or fewer than 1 — vanishingly unlikely, but handle it
	// rather than recording "text-only" from it.
	if limit, ok := llm.ImageLimitFromMessage(res.errText()); ok && limit >= 1 {
		if m.claim("input_modalities", OriginProbe) {
			m.InputModalities = withImageModality(m.InputModalities, true)
		}
		if m.claim("max_input_images", OriginProbe) {
			m.MaxInputImages = uint64(limit)
		}
		return &res, true
	}
	return &res, false
}

// rejectsImageInput reports whether an upstream error says the MODEL cannot
// take images, as opposed to saying it did not like THIS image.
//
// The distinction is the whole point. "This model does not support image
// input" is a capability verdict worth writing into a config; "invalid image",
// "image too small", "unsupported image format" are complaints about the
// probe's own payload, and a vision model can emit them all day.
//
// Image-specific wording is checked FIRST because the two overlap: "unsupported
// image format" carries an "unsupported" marker while being purely about the
// bytes sent. Anything unrecognized is treated as inconclusive — a false
// negative here silently un-advertises a capability the operator has, which is
// strictly worse than deferring to the catalog.
func rejectsImageInput(msg string) bool {
	msg = strings.ToLower(msg)
	for _, aboutTheImage := range []string{
		"invalid image", "image is invalid", "corrupt", "could not decode", "cannot decode",
		"failed to decode", "unable to decode", "decode the image", "image format",
		"unsupported format", "too small", "too large", "too big", "dimension",
		"resolution", "pixel", "image size", "download the image", "fetch the image",
		"invalid url", "invalid base64", "media type",
	} {
		if strings.Contains(msg, aboutTheImage) {
			return false
		}
	}
	for _, aboutTheModel := range []string{
		"does not support image", "doesn't support image", "not support image input",
		"image input is not supported", "does not support vision", "no vision",
		"not a multimodal", "not multimodal", "text-only", "text only",
		"image_url is not supported", "unsupported content type", "unsupported content part",
		"only supports text", "content type 'image", `content type "image`,
	} {
		if strings.Contains(msg, aboutTheModel) {
			return true
		}
	}
	return allowListExcludesImage(msg)
}

// allowListExcludesImage reports whether the error ENUMERATES the content-part
// types this model accepts and image is not among them — z.ai's
// "messages.content.type is invalid, allowed values: ['text']" is the case this
// exists for.
//
// An enumerated allow-list is a capability statement, not a complaint about the
// bytes sent: the API is describing the schema for this model's content parts.
// Reading it as inconclusive left the probe unable to confirm a text-only model
// that had just said so unambiguously, which surfaced as a report line implying
// something might be wrong with a config that was exactly right.
//
// The scan is bounded to a window after the marker so a mention of "image"
// elsewhere in a longer message cannot flip the verdict, and the list must name
// text — an allow-list naming neither is not about modalities at all.
func allowListExcludesImage(msg string) bool {
	const window = 120
	for _, marker := range []string{"allowed values", "allowed value", "allowed types", "must be one of", "one of:"} {
		i := strings.Index(msg, marker)
		if i < 0 {
			continue
		}
		tail := msg[i:]
		if len(tail) > window {
			tail = tail[:window]
		}
		if cut := strings.IndexAny(tail, "\n;"); cut >= 0 {
			tail = tail[:cut]
		}
		if strings.Contains(tail, "text") && !strings.Contains(tail, "image") {
			return true
		}
	}
	return false
}

// withImageModality returns the modality list with "text" guaranteed present
// and "image" added or removed per hasImage, preserving every other modality
// in its original order. The vision probe only tests image acceptance, so it
// must not clobber audio/video signals a stronger-informed layer supplied.
func withImageModality(existing []string, hasImage bool) []string {
	out := make([]string, 0, len(existing)+1)
	seenText := false
	for _, mod := range existing {
		if mod == "image" {
			continue // re-added below iff hasImage
		}
		if mod == "text" {
			seenText = true
		}
		out = append(out, mod)
	}
	if !seenText {
		out = append([]string{"text"}, out...)
	}
	if hasImage {
		out = append(out, "image")
	}
	return out
}

// probeImageCap discovers the per-prompt image ceiling (vLLM's
// limit_mm_per_prompt) by sending a batch of images and reading the cap out
// of the rejection. One extra call: if a modest batch is accepted, we record
// no cap rather than bisecting upward — an unset cap is the node's default
// and only tightens behavior once declared.
func probeImageCap(ctx context.Context, t Target, base string, m *Model, rep *Report, image string) {
	const batch = 4
	parts := []any{map[string]any{"type": "text", "text": probePrompt}}
	for i := 0; i < batch; i++ {
		// The same image the vision probe just got accepted — sending a
		// different one risks a rejection about the image rather than the cap.
		parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]any{"url": image}})
	}
	res := t.at("image_cap").post(ctx, joinURL(base, "/chat/completions"),
		chatBodyContentPolicy(m.ID, parts, nil, m.params))
	rep.ActiveCalls++
	if res.ok() || res.Err != nil {
		return
	}
	limit, ok := llm.ImageLimitFromMessage(res.errText())
	if !ok || limit >= batch {
		return
	}
	if m.claim("max_input_images", OriginProbe) {
		m.MaxInputImages = uint64(limit)
		rep.addFinding(Finding{
			Severity: SeverityInfo,
			Model:    m.ID,
			Summary:  fmt.Sprintf("per-prompt image cap is %d", limit),
			Detail:   "the backend rejects prompts carrying more images than this",
			Hint:     "declared as context.max_input_images so the node trims the oldest images instead of letting the request 400.",
		})
	}
}

// reasoningBaselineTokens is the output budget for the no-knob baseline. It is
// deliberately much larger than the 1-16 tokens the other probes ask for: on
// every runtime that counts reasoning against the output budget, a 16-token cap
// truncates the model mid-thought and nothing reasoning-shaped ever reaches the
// response — so a real reasoning model would read as "emits no reasoning".
// Free on a self-hosted runtime; roughly $0.003 at $10/1M output on a metered
// one, which is why the wizard's cost prompt exists.
//
// This one may still truncate — a Qwen3.6-35B spent all 256 on reasoning — and
// that is fine here in a way it is NOT for toolProbeTokens: the baseline only
// asks WHETHER reasoning appears, and a truncated thought is still a thought.
// Don't read `finish_reason: "length"` on this step as a defect.
const reasoningBaselineTokens = 256

// toolProbeTokens is the output budget for both tool-use legs — enough for a
// reasoning model to think AND THEN emit a complete tool call with arguments.
// Matches the Responses A/B's abMaxOutputTokens, which exists for the same
// reason.
//
// 128 was sized for the call alone, on the assumption that thinking costs a few
// dozen tokens first. Measured against a local Qwen3.6-35B on Kronk, both legs
// came back finish_reason "length" with completion_tokens 128, ALL 128 of them
// reasoning_tokens and zero visible output — the model was still enumerating the
// tool's parameters when the budget ran out. Given 1024 the same model thinks
// for 128 and then emits the call. The cap is a ceiling, not a spend: a model
// that calls the tool stops there, so this costs nothing on backends that were
// already answering.
const toolProbeTokens = 1024

// toolProbePrompt asks for the call the probe is trying to observe.
//
// The shared "hi" does not, and that is enough to lose the observation: a
// backend that treats tool_choice:"required" leniently — z.ai does, answering
// 200 — returns no tool_calls because nothing in the prompt warrants one, and
// the probe then reports the runtime's tool-call parser as broken. The
// Responses A/B has always used a motivated prompt ("What is the weather in
// Paris? Call the tool.") and gets a clean call out of that same backend.
//
// Fixed and synthetic like every other probe input, so the trace stays
// content-free.
const toolProbePrompt = `Call the zs_probe_echo tool with the value "ping".`

// probeReasoning answers two independent questions and reports them separately:
//
//  1. does this deployment EMIT reasoning? (a plain request, no knob)
//  2. does it accept the reasoning_effort knob, and at which tiers?
//
// They are genuinely independent, and conflating them is a false negative that
// bites real deployments. A vLLM serving DeepSeek-R1, or llama-server with
// --reasoning-format, streams reasoning happily while rejecting reasoning_effort
// as an unknown argument. Deriving the verdict from the effort ladder alone —
// which this probe used to do — declared such a model "not a reasoning model".
//
// The distinction matters beyond advertising, in both directions. The Responses
// tool loop replays reasoning items only to models it believes reason, so a
// wrongly-undeclared model silently stops having its reasoning replayed. And
// allowed_efforts is not free to over-declare: responsestochat maps a client's
// reasoning.effort onto the top-level reasoning_effort field, so advertising a
// tier this backend rejects turns into a 400 for that client — or, on a gateway
// that accepts the field and ignores it, a setting the user pays for that
// changes nothing and reports no error. The proxy unions allowed_efforts across
// operators, so one node's spurious tier reaches every client on the network.
//
// Which is why the ladder is bounded by the model card (m.catalogEfforts) when
// it names tiers. This is the one place the catalog is better evidence than the
// probe despite ranking below it: OriginProbe wins because a deployment can
// LACK what the card claims, and that stays true — the probe still drops any
// documented tier this backend rejects. It just no longer asks questions whose
// 2xx it cannot interpret. See effortTiers.
func probeReasoning(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	// (1) Baseline: does it reason at all, with nothing asked of it?
	baseline, _ := postChat(ctx, t.at("reasoning.baseline"), base, m.ID,
		map[string]any{"max_tokens": reasoningBaselineTokens}, m.params)
	rep.ActiveCalls++
	emitted := baseline.ok() && responseHasReasoning(baseline.Body)
	if baseline.ok() {
		m.ReasoningEmitted = boolPtr(emitted)
	}
	if baseline.ok() && responseHasInlineReasoning(baseline.Body) {
		m.InlineReasoning = boolPtr(true)
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Model:    m.ID,
			Summary:  "chain-of-thought is emitted inline in the content channel",
			Detail:   "a plain request came back with a <think>-style block inside choices[].message.content rather than in a structured reasoning field",
			Hint:     "the node forwards content verbatim, so this reasoning reaches users as part of the answer and is billed as visible output. Configure the runtime's reasoning parser (vLLM --reasoning-parser, llama-server --reasoning-format) so it lands in reasoning_content instead.",
		})
	}

	// (2) The effort ladder, bounded by the model card when it names tiers.
	ladder, bounded := effortTiers, false
	if len(m.catalogEfforts) > 0 {
		ladder, bounded = m.catalogEfforts, true
	}
	var accepted, undetermined []string
	sawContent := emitted
	consecutiveUndetermined := 0
	for _, tier := range ladder {
		res, _ := postChat(ctx, t.at("reasoning.effort."+tier), base, m.ID,
			map[string]any{"reasoning_effort": tier, "max_tokens": 16}, m.params)
		rep.ActiveCalls++
		if res.ok() {
			accepted = append(accepted, tier)
			consecutiveUndetermined = 0
			if responseHasReasoning(res.Body) {
				sawContent = true
			}
			continue
		}
		// A structured 4xx means this specific effort tier isn't supported — a
		// valid per-tier signal. Anything else (a transport error, a transient
		// overload, a server error) is no verdict about THIS TIER, and the tier
		// is simply left out of `accepted`, which is the conservative direction:
		// never advertise an effort nothing confirmed.
		//
		// It used to abort the whole ladder, on the reasoning that a partial
		// ladder must not become the allowed set. But the tiers already asked
		// each answered for themselves, and the ones not yet asked are exactly
		// what the abort threw away — a backend that 500s one unrecognized value
		// lost every standard tier behind it. So keep going, and stop only when
		// consecutive tiers all fail to answer, which is a sick backend rather
		// than one bad value.
		if !conclusiveNegative(res) {
			undetermined = append(undetermined, tier)
			consecutiveUndetermined++
			if consecutiveUndetermined >= maxConsecutiveUndeterminedTiers {
				break
			}
			continue
		}
		consecutiveUndetermined = 0
		// Recorded per tier, and OUTSIDE the switch below, because a refusal is
		// the one thing here that stays true whatever happens to the rest of the
		// ladder: this tier answered, and it answered no. The overall verdict can
		// still come out inconclusive two tiers later without making that untrue.
		m.EffortsRefused = append(m.EffortsRefused, tier)
	}
	// Inconclusive only when NOTHING answered: with even one accepted tier the
	// list is a set of efforts observed to work, and the undetermined ones are
	// excluded rather than guessed at.
	ladderInconclusive := len(accepted) == 0 && len(undetermined) > 0
	if !ladderInconclusive {
		m.ReasoningEffortAccepted = boolPtr(len(accepted) > 0)
	}

	// Decide before claiming — claim() records the origin as a side effect.
	switch {
	case len(accepted) > 0 && !ladderInconclusive:
		if !m.claim("reasoning", OriginProbe) {
			return
		}
		r := &Reasoning{Supported: true, AllowedEfforts: accepted}
		// Default to the middle of what's accepted, preferring "medium" when
		// the backend takes it — matching the config example's taxonomy.
		r.DefaultEffort = accepted[len(accepted)-1]
		for _, tier := range accepted {
			if tier == "medium" {
				r.DefaultEffort = "medium"
				break
			}
		}
		m.Reasoning = r
		if bounded {
			rep.addFinding(Finding{
				Severity: SeverityInfo,
				Model:    m.ID,
				Summary:  "reasoning efforts probed against the model card",
				Detail: fmt.Sprintf("models.dev (%s) documents %s, and the backend accepted %s — no other tier was asked about",
					m.CatalogID, strings.Join(m.catalogEfforts, ", "), strings.Join(accepted, ", ")),
				Hint: "advertised as exactly that list. A gateway that accepts an undocumented tier usually ignores it, so probing beyond the card writes settings that silently do nothing. If you know this deployment takes more, declare them in context.reasoning.allowed_efforts — config wins over the probe.",
			})
		}
		if !sawContent {
			rep.addFinding(Finding{
				Severity: SeverityInfo,
				Model:    m.ID,
				Summary:  "reasoning_effort accepted but no reasoning content returned",
				Detail:   fmt.Sprintf("accepted efforts: %s", strings.Join(accepted, ", ")),
				Hint:     "many gateways accept the field and ignore it. If this model doesn't actually reason, set context.reasoning.supported: false — the Responses tool loop replays reasoning items only for declared reasoning models.",
			})
		}

	case emitted:
		// Reasons, but the knob is unavailable (or the ladder was inconclusive
		// and we can't say which tiers work). Declare it a reasoning model with
		// NO allowed_efforts: supported: true is what keeps the Responses tool
		// loop replaying reasoning items, while an empty effort list keeps a
		// client from sending a tier this backend would 400 on.
		if !m.claim("reasoning", OriginProbe) {
			return
		}
		m.Reasoning = &Reasoning{Supported: true}
		if ladderInconclusive {
			// Nothing answered. "Rejects the knob" would be a claim about
			// requests whose replies said nothing — and the advice that follows
			// from it (advertise no efforts) withholds a knob the backend may
			// well support. Report the hole instead of inventing a verdict.
			rep.addFinding(Finding{
				Severity: SeverityWarn,
				Model:    m.ID,
				Summary:  "emits reasoning, but the effort ladder reached no verdict",
				Detail: fmt.Sprintf("a plain request came back carrying reasoning content; no reasoning_effort tier answered conclusively (%s)",
					strings.Join(undetermined, ", ")),
				Hint: "advertised as reasoning.supported: true with no allowed_efforts, which is the safe default and MAY be understating this backend — nothing observed a tier being rejected. Try the tiers by hand and declare the ones that work in context.reasoning.allowed_efforts; config wins over the probe.",
			})
			break
		}
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Model:    m.ID,
			Summary:  "emits reasoning but rejects the reasoning_effort knob",
			Detail: fmt.Sprintf("a plain request came back carrying reasoning content, while every reasoning_effort tier asked (%s) was rejected",
				strings.Join(m.EffortsRefused, ", ")),
			Hint: "advertised as reasoning.supported: true with no allowed_efforts — the node keeps replaying reasoning items in the tool loop, and clients are not offered an effort setting this backend would reject.",
		})

	case ladderInconclusive:
		// No baseline reasoning and no trustworthy ladder — say nothing and
		// let the catalog / runner fill the field.

	default:
		if !m.claim("reasoning", OriginProbe) {
			return
		}
		m.Reasoning = &Reasoning{Supported: false}
	}
}

// probeCachedTokens establishes whether the upstream reports a cached-prefix
// token count. Without it, a cache_read_rate in the config is inert — the
// node bills every input token at the input rate regardless.
//
// The same prompt is sent twice: some backends only populate the field once a
// prefix is actually cached.
func probeCachedTokens(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	body := chatBodyPolicy(m.ID, map[string]any{"max_tokens": 4}, m.params)
	url := joinURL(base, "/chat/completions")
	t = t.at("cached_tokens")
	for i := 0; i < 2; i++ {
		res := t.post(ctx, url, body)
		rep.ActiveCalls++
		if !res.ok() {
			return
		}
		if extractUsage(res.Body).reportsCachedTokens() {
			m.CachedTokens = boolPtr(true)
			m.setOrigin("cached_tokens", OriginProbe)
			return
		}
	}
	m.CachedTokens = boolPtr(false)
	m.setOrigin("cached_tokens", OriginProbe)
}

// probeMaxOutput discovers the model's output ceiling by asking for an absurd
// number of tokens and reading the limit out of the rejection. Many backends
// silently clamp instead of rejecting, in which case nothing is learned and the
// catalog value stands.
//
// The request is STREAMED and abandoned after the first frame. That is the whole
// reason this can run against a hosted gateway: a backend that rejects the
// absurd value still does so before any frame (so the ceiling parses exactly as
// it would non-streaming), while a backend that clamps it starts generating —
// and hanging up after ~1KB usually caps the damage at a handful of billable
// tokens instead of a full-length completion at the model's real ceiling.
//
// "Usually" because the bound relies on the upstream still generating when the
// reset lands. It isn't for a gateway that produces the whole response before
// shipping a byte — LiteLLM's fake_stream shim for providers with no native
// streaming, or any reverse proxy buffering responses — where the full
// completion is generated and billed regardless. Nothing in the response
// distinguishes those, so this is a strong mitigation rather than a guarantee. This probe
// used to be skipped entirely for anything not self-hosted to avoid that charge,
// which left every hosted operator's max_output_tokens to the models.dev catalog
// (and to nothing at all under --offline).
func probeMaxOutput(ctx context.Context, t Target, base string, m *Model, rep *Report) {
	const absurd = 1 << 30
	res := t.at("max_output").postStreamPeek(ctx, joinURL(base, "/chat/completions"),
		chatBodyPolicy(m.ID, map[string]any{"max_tokens": absurd, "stream": true}, m.params))
	rep.ActiveCalls++
	if res.Err != nil {
		return // unreachable; the weaker layers keep whatever they claimed
	}
	rejection := res.errText()
	if res.ok() {
		// A 2xx is not necessarily an acceptance on a streaming request: vLLM
		// and SGLang may answer 200 and put the rejection in the first frame.
		// The peeked bytes already contain it.
		rejection = firstSSEErrorMessage(res.Body)
		if rejection == "" {
			return // genuinely accepted — clamped, so nothing was learned
		}
	}
	limit, kind := parseTokenCeiling(rejection)
	switch kind {
	case ceilingNone:
		// Unrecognized wording: evidence about nothing, so claim nothing.
		return
	case ceilingOutput:
		// A cap at or above the window is the unroutable shape — see
		// tokenCeilingKind. Refuse it rather than record it: an operator with no
		// declared max_output_tokens still serves, one with this value serves
		// nobody.
		if m.ContextWindow > 0 && limit >= m.ContextWindow {
			return
		}
		if m.claim("max_output_tokens", OriginProbe) {
			m.MaxOutputTokens = limit
		}
	case ceilingContext:
		// The backend just told us this deployment's real window, which beats
		// the catalog's view of the model in the abstract (a vLLM started with
		// --max-model-len below the model's native window is the case that
		// matters). Nothing is learned about the output cap.
		if m.claim("context_window", OriginProbe) {
			m.ContextWindow = limit
		}
	}
}

// responseHitLengthCap reports whether the upstream stopped because it ran out
// of output budget rather than because the model was done. When that happens,
// the absence of anything in the response says nothing about what the model can
// produce — only that it did not get far enough to produce it.
func responseHitLengthCap(body []byte) bool {
	var shaped struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	for _, c := range shaped.Choices {
		// "length" is OpenAI's spelling; vLLM and others also use
		// "max_tokens" / "max_output_tokens" for the same condition.
		switch c.FinishReason {
		case "length", "max_tokens", "max_output_tokens":
			return true
		}
	}
	return false
}

// responseHasToolCalls reports whether a chat completion carried tool calls.
func responseHasToolCalls(body []byte) bool {
	var shaped struct {
		Choices []struct {
			Message struct {
				ToolCalls []json.RawMessage `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	for _, c := range shaped.Choices {
		if len(c.Message.ToolCalls) > 0 {
			return true
		}
	}
	return false
}

// responseHasLeakedToolCall reports whether the model asked for the probe's
// tool by emitting its chat template's tool-call markup into the VISIBLE
// content channel — the signature of a deployment with no tool-call parser
// configured for this model's template.
//
// Like responseHasInlineReasoning this is a POSITIVE signal only: absence says
// nothing (a model may simply have chosen not to call). Presence says two
// things at once — the model DID want the tool, AND this deployment ships that
// request to users as part of the answer.
//
// The scan is gated on the probe's own tool name, so a model that merely
// discusses tool-call syntax in its reply cannot trip it.
func responseHasLeakedToolCall(body []byte) bool {
	var shaped struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	names := map[string]prototools.BuiltinToolType{
		probeToolName: prototools.BuiltinToolType(probeToolName),
	}
	for _, c := range shaped.Choices {
		if len(prototools.ScanLeakedToolCalls(c.Message.Content, names, nil).Calls) > 0 {
			return true
		}
	}
	return false
}

// inlineReasoningTags are the chain-of-thought delimiters models emit into the
// VISIBLE content channel when the serving runtime has no reasoning parser
// configured. DeepSeek-R1 and its distills, Qwen3 in thinking mode, and GLM all
// do this; the tag never appears in a structured reasoning field.
var inlineReasoningTags = []string{"<think>", "<thinking>", "<reasoning>"}

// responseHasInlineReasoning reports whether the model put its chain-of-thought
// in choices[].message.content as a tagged block instead of a structured field.
//
// This is a POSITIVE signal only, and never a negative: its absence says
// nothing (most reasoning backends use the structured field, which is the
// well-behaved case). Its presence says two things at once — the model reasons,
// AND this deployment is shipping that reasoning to users as part of the
// answer, because nothing downstream separates an inline tag from prose.
func responseHasInlineReasoning(body []byte) bool {
	var shaped struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	for _, c := range shaped.Choices {
		lower := strings.ToLower(c.Message.Content)
		for _, tag := range inlineReasoningTags {
			if strings.Contains(lower, tag) {
				return true
			}
		}
	}
	return false
}

// responseHasReasoning reports whether a chat completion carried reasoning
// content, in any of the spellings in the wild: vLLM's `reasoning` (renamed
// from `reasoning_content`), the older `reasoning_content`, OpenAI's
// `usage.completion_tokens_details.reasoning_tokens`, and — as a positive
// signal only — an inline <think> block in the visible content channel.
func responseHasReasoning(body []byte) bool {
	if responseHasInlineReasoning(body) {
		return true
	}
	var shaped struct {
		Choices []struct {
			Message struct {
				Reasoning        json.RawMessage `json:"reasoning"`
				ReasoningContent json.RawMessage `json:"reasoning_content"`
			} `json:"message"`
		} `json:"choices"`
		Usage struct {
			CompletionTokensDetails *struct {
				ReasoningTokens uint64 `json:"reasoning_tokens"`
			} `json:"completion_tokens_details"`
		} `json:"usage"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	for _, c := range shaped.Choices {
		if hasJSONContent(c.Message.Reasoning) || hasJSONContent(c.Message.ReasoningContent) {
			return true
		}
	}
	return shaped.Usage.CompletionTokensDetails != nil &&
		shaped.Usage.CompletionTokensDetails.ReasoningTokens > 0
}

// hasJSONContent reports whether a raw JSON value is present and non-empty.
// Reasoning fields arrive as a string on most backends and as an array of
// blocks on some, so the check is shape-agnostic: null, "", [], and {} are
// all "nothing here".
func hasJSONContent(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	switch trimmed {
	case "", "null", `""`, "[]", "{}":
		return false
	}
	return true
}

// tokenCeilingKind is what an over-large max_tokens rejection is complaining
// about. Which one it is decides which FIELD the number belongs in, and getting
// that wrong is not a harmless approximation.
//
// vLLM and SGLang — the runtimes this probe runs against most — answer with the
// model's CONTEXT LENGTH, not an output cap: "This model's maximum context
// length is 32768 tokens. However, you requested 1073741832 tokens (8 in the
// messages, 1073741824 in the completion)." Recording that 32768 as
// max_output_tokens produces the one value that makes the operator unroutable:
// DeriveMaxOutput returns a declared max verbatim, so the sizing filter
// evaluates input + context_window <= context_window — false for every
// non-empty request — and the node's own reserve gate rejects max_output >=
// context_window on top of that. The operator silently stops being selected.
type tokenCeilingKind int

const (
	// ceilingNone: the wording names neither, so the message is evidence about
	// nothing. Same default-to-inconclusive posture as rejectsImageInput.
	ceilingNone tokenCeilingKind = iota
	// ceilingOutput: a cap on the completion (max_tokens / max_output_tokens /
	// max_completion_tokens).
	ceilingOutput
	// ceilingContext: the model's context window.
	ceilingContext
)

// contextCeilingMarkers name the window. Checked FIRST, because a message can
// legitimately name both ("max_tokens must be less than the model's maximum
// context length (32768)") and there the number is the window.
var contextCeilingMarkers = []string{
	"context length", "context window", "maximum context", "context_length", "max_model_len",
}

// outputCeilingMarkers name a cap on the completion itself.
var outputCeilingMarkers = []string{
	"max_tokens", "max_output_tokens", "max_completion_tokens",
	"max output tokens", "completion tokens", "output tokens",
}

func classifyTokenCeiling(msg string) tokenCeilingKind {
	lower := strings.ToLower(msg)
	for _, m := range contextCeilingMarkers {
		if strings.Contains(lower, m) {
			return ceilingContext
		}
	}
	for _, m := range outputCeilingMarkers {
		if strings.Contains(lower, m) {
			return ceilingOutput
		}
	}
	return ceilingNone
}

// Sanity bounds on a parsed ceiling, per kind. A number outside its bound is
// not a limit this backend is describing, whatever the wording suggests.
const (
	// maxCredibleOutputCeiling bounds an output cap. The largest real one today
	// is well under this; the bound exists so a stray large number in the
	// message can't become a max_output_tokens no model could honor.
	maxCredibleOutputCeiling = 16 * selection.DefaultMaxOutputCeiling
	// maxCredibleContextWindow bounds a context window, which legitimately runs
	// far larger than any output cap — Llama-4 Scout is 10,485,760.
	maxCredibleContextWindow = 1 << 24
)

// parseTokenCeiling pulls the largest plausible token ceiling out of an
// over-large-max_tokens rejection and reports which limit it describes.
//
// Numbers are taken from WHITESPACE-separated tokens that are entirely numeric
// once surrounding punctuation is stripped — not from digit runs anywhere in the
// message. The distinction is load-bearing: hosted providers name the model in
// the rejection, and model ids carry dates. Anthropic answers
//
//	max_tokens: 1073741824 > 64000, which is the maximum allowed number of
//	output tokens for claude-sonnet-4-5-20250929
//
// and a digit-run scan mines "20250929" out of that id, which beats the real
// 64000 and lands a nonsense ceiling in the operator's config. Requiring a whole
// token rejects the id outright. (This was unreachable while the probe was gated
// to self-hosted runtimes, which don't name dated models in ceiling messages.)
//
// Deliberately conservative in three more ways: the wording must name a limit at
// all (an unrecognized message, or the bare "HTTP 400" errText renders for a
// non-JSON body, yields no verdict); a number must look like a token budget
// (>= 256), so a stray "1" can't become a max_output_tokens of 1; and it must
// fall under the credible bound for its kind.
func parseTokenCeiling(msg string) (uint64, tokenCeilingKind) {
	kind := classifyTokenCeiling(msg)
	if kind == ceilingNone {
		return 0, ceilingNone
	}
	bound := maxCredibleOutputCeiling
	if kind == ceilingContext {
		bound = maxCredibleContextWindow
	}
	var best uint64
	for _, field := range strings.Fields(msg) {
		// Strip punctuation the sentence put around the number ("64000,",
		// "(8", "1073741824."). Anything still non-numeric after that is part
		// of an identifier, not a standalone figure.
		f := strings.Trim(field, ".,;:!?()[]{}'\"`")
		if f == "" || strings.IndexFunc(f, func(r rune) bool { return r < '0' || r > '9' }) >= 0 {
			continue
		}
		var n uint64
		if _, err := fmt.Sscanf(f, "%d", &n); err != nil {
			continue
		}
		// Ignore the absurd value we sent — it's echoed back in most messages.
		if n >= 1<<30 {
			continue
		}
		if n >= 256 && n <= bound && n > best {
			best = n
		}
	}
	if best == 0 {
		return 0, ceilingNone
	}
	return best, kind
}
