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

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/llm/responsestochat"
)

// llm.openai.translate_responses_to_chat has two settings and no obvious way
// to choose between them. The endpoint matrix only establishes whether a
// trivial no-tools POST /responses returns 2xx, which is a much weaker signal
// than it looks: a backend can serve plain /responses and still fall over the
// moment a tool round-trip goes through it, and — the direction that has
// actually bitten this project — the emulation path can fail against a strict
// upstream because of the SHAPE the translator produces, not because anything
// is wrong with the backend. GLM/z.ai reject consecutive assistant messages
// with an opaque `400 1210`, which is why buildMessages coalesces them.
//
// So both settings get exercised for real, with the same two-turn tool
// conversation:
//
//	false → POST /responses, natively
//	true  → responsestochat.RequestToChat → POST /chat/completions → ChatToResponse
//
// Turn 1 must produce a function call; turn 2 feeds the result back and must
// be accepted. Turn 2 is the half that matters — it is where the assistant/tool
// message ordering, the tool_choice reshaping, and the call-id round-trip are
// all exercised at once, and a single-turn check sees none of it.
//
// Streaming is deliberately out of scope: the streaming translator is stateful
// and needs a frame pump, which is a much larger harness for a question this
// answers well enough. That is a real coverage gap, not a claim of
// equivalence — StreamTranslator is a separate implementation of the same
// translation, so a defect confined to it survives a clean verdict here. Say so
// in the report (Limitations) rather than letting "works" read as "all paths
// verified".

// PathVerdict is what happened when one setting was tried end to end.
type PathVerdict string

const (
	// PathWorks: both turns succeeded and turn 1 produced a tool call.
	PathWorks PathVerdict = "works"
	// PathUnavailable: the route isn't implemented here (404/405/501). This is
	// the expected answer for native /responses on llama.cpp and older vLLM —
	// it is what translate_responses_to_chat exists for, not a fault.
	PathUnavailable PathVerdict = "unavailable"
	// PathBroken: the route exists but the conversation failed — a non-2xx, a
	// transport error, or no tool call where the other path produced one.
	PathBroken PathVerdict = "broken"
	// PathInconclusive: the route answered, but the turn never got to test what
	// it was testing — the model spent the output budget before emitting a call.
	// Distinct from broken on purpose: a reasoning model thinks before it calls,
	// so a cap that runs out is evidence about abMaxOutputTokens and nothing
	// else. Reporting it as broken tells an operator to fix tool calling that
	// this same run may already have proved works.
	PathInconclusive PathVerdict = "inconclusive"
)

// TurnResult is one request in the two-turn conversation.
type TurnResult struct {
	Status    int    `json:"status,omitempty"`
	OK        bool   `json:"ok"`
	Latency   string `json:"latency,omitempty"`
	ToolCalls int    `json:"tool_calls"`
	Err       string `json:"err,omitempty"`
}

// PathResult is one setting's outcome.
type PathResult struct {
	Verdict PathVerdict  `json:"verdict"`
	Turns   []TurnResult `json:"turns,omitempty"`
	// Detail is the one-line reason behind a non-works verdict.
	Detail string `json:"detail,omitempty"`
	// ReasoningItems is how many reasoning items turn 1 produced on this leg.
	// Zero on the translated leg while turn 1 carries none means the
	// translation dropped the model's thinking on the way back.
	ReasoningItems int `json:"reasoning_items"`
	// ReasoningEchoRejected is set when turn 2 failed with the model's
	// reasoning replayed and then SUCCEEDED without it — the upstream will not
	// accept its own reasoning echoed back in this shape.
	ReasoningEchoRejected bool `json:"reasoning_echo_rejected,omitempty"`
}

// ResponsesPathComparison is the empirical answer to
// llm.openai.translate_responses_to_chat.
type ResponsesPathComparison struct {
	Model      string     `json:"model"`
	Native     PathResult `json:"native"`
	Translated PathResult `json:"translated"`
	// Recommend is the value llm.openai.translate_responses_to_chat should
	// take. nil when neither path worked — there is nothing to recommend, and
	// saying "false" would read as an endorsement of the native route.
	Recommend *bool  `json:"recommend,omitempty"`
	Reason    string `json:"reason"`
	Calls     int    `json:"calls"`
}

// Limitations names what this comparison did NOT cover, so a "works" verdict is
// not read as more than it is.
func (c *ResponsesPathComparison) Limitations() []string {
	return []string{
		"non-streaming only — the streaming translator is a separate implementation and was not exercised",
	}
}

// abToolName is the synthetic tool the comparison offers. Like every other
// probe input it is content-free and fixed.
const abToolName = "zs_probe_weather"

const abUserPrompt = "What is the weather in Paris? Call the tool."

// abToolOutput is the fabricated tool result fed back on turn 2. Its content is
// irrelevant — what's under test is whether the backend accepts the SHAPE of a
// tool result following its own tool call.
const abToolOutput = `{"temp_c":18,"summary":"cloudy"}`

// abMaxOutputTokens has to cover THINKING plus a complete tool call with
// arguments, not just the call. A reasoning model spends its budget planning
// before the first call token, and 128 — enough for the call alone — left a
// local reasoning GGUF truncated on both legs, which the comparison then read
// as two broken routes.
//
// A ceiling, not a spend: a model that calls the tool stops there, so this
// costs nothing on the backends that were already fine. The pair with
// responsesHitOutputCap is the point — raise the cap so the common case
// completes, and refuse to draw a verdict when it still doesn't.
const abMaxOutputTokens = 1024

// abRetryOutputTokens is the one larger budget turn 1 is retried at when the
// first attempt truncates mid-thought.
//
// It exists because no single constant is right: how long a reasoning model
// thinks before its first call token varies between runs of the SAME model on
// the same prompt, so a cap picked for the observed worst case is still a guess,
// and the failure mode of guessing low is a working route reported as no
// verdict. Escalating on the one signal that identifies the cap as the obstacle
// costs a second request only on the runs that need it, and nothing on the runs
// that don't.
//
// Two attempts, not a loop: past this the honest answer is "no verdict", and an
// unbounded ladder would spend real money on a metered backend to reach the same
// place.
const abRetryOutputTokens = 4 * abMaxOutputTokens

// CompareResponsesPaths runs the two-turn tool conversation down both routes
// and reports which setting this deployment should use.
//
// forceToolChoice should be true only when the tool probe established that this
// model accepts tool_choice:"required" — otherwise the comparison would fail
// for the reason probeToolUse just diagnosed, which tells the operator nothing
// new about the Responses question.
func CompareResponsesPaths(ctx context.Context, t Target, base, model string, forceToolChoice bool) *ResponsesPathComparison {
	cmp := &ResponsesPathComparison{Model: model}
	choice := "auto"
	if forceToolChoice {
		choice = "required"
	}

	cmp.Native = runResponsesPath(ctx, t, base, model, choice, cmp, nativeLeg{})
	cmp.Translated = runResponsesPath(ctx, t, base, model, choice, cmp, translatedLeg{})
	cmp.recommend()
	return cmp
}

// ReasoningNotes returns the reasoning-continuity observations from the two
// legs, as human-readable lines. Empty when there is nothing to say.
//
// This is the half of the comparison that a plain 2xx check cannot see. A
// reasoning model that plans across several tool calls needs its own
// chain-of-thought returned on each turn; a path that silently drops it works
// perfectly for one round and then degrades — the model loses the thread and
// starts narrating the tool protocol as prose instead of calling tools. That
// shows up here as reasoning on the native leg but none on the translated one.
func (c *ResponsesPathComparison) ReasoningNotes() []string {
	var notes []string
	if c.Native.ReasoningItems > 0 && c.Translated.ReasoningItems == 0 &&
		c.Translated.Verdict != PathUnavailable {
		notes = append(notes,
			"the native leg returned reasoning but the translated leg returned none — a reasoning model served this way loses its thinking on every tool round")
	}
	// Ordered, not a map range: this text is rendered into the doctor report and
	// its line order must be stable across runs.
	for _, leg := range []struct {
		label string
		res   PathResult
	}{{"native", c.Native}, {"translated", c.Translated}} {
		if leg.res.ReasoningEchoRejected {
			notes = append(notes,
				leg.label+" leg: the upstream rejected its own reasoning replayed on turn 2 — reasoning must not be echoed back on this path")
		}
	}
	return notes
}

// leg is one of the two routes under test. Both take and return Responses-shaped
// bytes, which is the point: the caller builds ONE conversation and each leg is
// responsible only for how it gets those bytes to the backend and back.
type leg interface {
	// send delivers a Responses-shaped request and returns a Responses-shaped
	// response body alongside the raw HTTP result.
	send(ctx context.Context, t Target, base string, req []byte, turn int) ([]byte, httpResult, error)
}

type nativeLeg struct{}

func (nativeLeg) send(ctx context.Context, t Target, base string, req []byte, turn int) ([]byte, httpResult, error) {
	// Reproduce the serving path exactly, for the reason spelled out on
	// translatedLeg below: the node shapes every outbound /responses body
	// (OpenAIPassthrough.shapeResponses), so a leg that skipped it would be
	// answering about a request the daemon never sends. Inert until a probe
	// body carries a `reasoning` object; here so the two legs can't drift, and
	// driven directly by TestNativeLeg_ReproducesResponsesShaping so it can't
	// rot into dead code unnoticed.
	if shaped, serr := inject.StripNonDirectiveReasoning(req, inject.InferDialect(base)); serr == nil {
		req = shaped
	}
	res := t.at(fmt.Sprintf("ab.native.turn%d", turn)).post(ctx, joinURL(base, "/responses"), req)
	return res.Body, res, nil
}

type translatedLeg struct{}

func (translatedLeg) send(ctx context.Context, t Target, base string, req []byte, turn int) ([]byte, httpResult, error) {
	chatReq, err := responsestochat.RequestToChat(req)
	if err != nil {
		return nil, httpResult{}, fmt.Errorf("responses→chat translation failed: %w", err)
	}
	// Reproduce the serving path exactly. The node applies dialect shaping to
	// every outbound chat body (OpenAIPassthrough.shapeChat); the probe posts
	// through its own client, so without this the leg would be testing a
	// request the daemon never sends — and the answer it gives is supposed to
	// be about the real one. Matters most for z.ai, where the shaping is what
	// makes the upstream HONOR the reasoning this leg replays.
	if shaped, serr := inject.PreserveThinking(chatReq, inject.InferDialect(base)); serr == nil {
		chatReq = shaped
	}
	res := t.at(fmt.Sprintf("ab.translated.turn%d", turn)).
		post(ctx, joinURL(base, "/chat/completions"), chatReq)
	if !res.ok() {
		return res.Body, res, nil
	}
	out, err := responsestochat.ChatToResponse(res.Body)
	if err != nil {
		return nil, res, fmt.Errorf("chat→responses translation failed: %w", err)
	}
	return out, res, nil
}

func runResponsesPath(ctx context.Context, t Target, base, model, choice string, cmp *ResponsesPathComparison, l leg) PathResult {
	t = t.forModel(model)
	var out PathResult

	// --- turn 1: ask for a tool call ---
	input := []any{abUserMessage()}
	budget, retried := abMaxOutputTokens, false
	req, err := abRequest(model, input, choice, budget)
	if err != nil {
		return PathResult{Verdict: PathBroken, Detail: err.Error()}
	}
	body, res, terr := l.send(ctx, t, base, req, 1)
	cmp.Calls++
	calls, outputItems, reasoningItems := parseResponsesOutput(body)

	// How long a reasoning model thinks before its first call token varies run
	// to run: the same Qwen3.6-35B that called cleanly inside 1024 tokens spent
	// the whole 1024 thinking on the next run, which turned a working native
	// route into "no verdict". Sizing the constant for the worst case is a guess
	// that gets falsified by the next model, so buy the room only when it is
	// actually needed — once, on the one condition that says the cap is what
	// stopped us. A turn that FINISHED and produced no call has answered the
	// question and is not retried.
	if terr == nil && res.ok() && len(calls) == 0 && responsesHitOutputCap(body) {
		if retryReq, rerr := abRequest(model, input, choice, abRetryOutputTokens); rerr == nil {
			budget, retried = abRetryOutputTokens, true
			body, res, terr = l.send(ctx, t, base, retryReq, 1)
			cmp.Calls++
			calls, outputItems, reasoningItems = parseResponsesOutput(body)
		}
	}

	turn1 := abTurnResult(res, terr)
	turn1.ToolCalls = len(calls)
	out.ReasoningItems = reasoningItems
	out.Turns = append(out.Turns, turn1)

	switch {
	case terr != nil:
		// A translation error is OUR bug, not the backend's — a caller should
		// hear about it in those terms.
		return finish(out, PathBroken, terr.Error())
	case isNotImplemented(res.Status):
		return finish(out, PathUnavailable, describeStatus(res))
	case !res.ok():
		return finish(out, PathBroken, describeStatus(res))
	case len(calls) == 0 && responsesHitOutputCap(body):
		// Truncated even after the retry bought it more room. Every sibling probe
		// refuses to draw a conclusion from a response cut short (see
		// probeToolUse); this one has to as well, or a reasoning model makes both
		// routes look broken for a reason that is neither route's.
		detail := fmt.Sprintf("turn 1 hit the %d-token output cap before emitting a function_call", budget)
		if retried {
			detail = fmt.Sprintf("turn 1 hit the output cap before emitting a function_call, at %d and again at %d",
				abMaxOutputTokens, abRetryOutputTokens)
		}
		return finish(out, PathInconclusive, detail+" — no verdict on this route")
	case len(calls) == 0:
		return finish(out, PathBroken,
			fmt.Sprintf("turn 1 succeeded but returned no function_call (tool_choice: %q)", choice))
	}

	// --- turn 2: feed the tool result back ---
	// The next input is the original input, plus everything the model emitted,
	// plus one function_call_output per call. Replaying the model's own output
	// verbatim is what a real client does, and it is what exercises the
	// assistant-turn coalescing on the translated leg.
	input = append(input, outputItems...)
	for _, c := range calls {
		input = append(input, map[string]any{
			"type":    "function_call_output",
			"call_id": c,
			"output":  abToolOutput,
		})
	}
	// Never force on turn 2 — the model should answer in prose now, and a
	// forced call would make a correct backend look broken. It inherits turn 1's
	// budget: a model that needed the extra room to think will need it again,
	// and the cap is a ceiling rather than a spend.
	req, err = abRequest(model, input, "auto", budget)
	if err != nil {
		return finish(out, PathBroken, err.Error())
	}
	body, res, terr = l.send(ctx, t, base, req, 2)
	cmp.Calls++
	turn2 := abTurnResult(res, terr)
	calls2, _, _ := parseResponsesOutput(body)
	turn2.ToolCalls = len(calls2)
	out.Turns = append(out.Turns, turn2)

	switch {
	case terr != nil:
		return finish(out, PathBroken, terr.Error())
	case !res.ok():
		// Attribution: turn 2 replayed the model's reasoning. Re-run it without
		// so a failure is pinned on the thing that actually caused it — the
		// reasoning echo, or the message shape it would otherwise be blamed on.
		// Only worth a call when there was reasoning to remove.
		if reasoningItems > 0 {
			if plain, perr := abRequest(model, withoutReasoningItems(input), "auto", budget); perr == nil {
				_, res2, terr2 := l.send(ctx, t, base, plain, 2)
				cmp.Calls++
				if terr2 == nil && res2.ok() {
					out.ReasoningEchoRejected = true
					return finish(out, PathBroken,
						"turn 2 failed only when the model's own reasoning was replayed: "+describeStatus(res))
				}
			}
		}
		return finish(out, PathBroken,
			"turn 2 (tool result resubmitted) failed: "+describeStatus(res))
	}
	return finish(out, PathWorks, "")
}

func finish(r PathResult, v PathVerdict, detail string) PathResult {
	r.Verdict, r.Detail = v, detail
	return r
}

func abUserMessage() map[string]any {
	return map[string]any{
		"type": "message",
		"role": "user",
		"content": []any{
			map[string]any{"type": "input_text", "text": abUserPrompt},
		},
	}
}

func abRequest(model string, input []any, toolChoice string, maxOutputTokens int) ([]byte, error) {
	body, err := json.Marshal(map[string]any{
		"model": model,
		"input": input,
		"tools": []any{map[string]any{
			"type":        "function",
			"name":        abToolName,
			"description": "Return the weather for a city.",
			"parameters": map[string]any{
				"type":       "object",
				"properties": map[string]any{"city": map[string]any{"type": "string"}},
				"required":   []string{"city"},
			},
		}},
		"tool_choice":       toolChoice,
		"max_output_tokens": maxOutputTokens,
		// Match the serving path's privacy-preserving default; the prompt is
		// synthetic, but there's no reason to have an upstream retain it.
		"store": false,
	})
	if err != nil {
		return nil, fmt.Errorf("build responses request: %w", err)
	}
	return body, nil
}

func abTurnResult(res httpResult, terr error) TurnResult {
	tr := TurnResult{Status: res.Status, OK: terr == nil && res.ok(), Latency: fmtLatency(res.Latency)}
	switch {
	case terr != nil:
		tr.Err = terr.Error()
	case !res.ok():
		tr.Err = res.errText()
	}
	return tr
}

// parseResponsesOutput pulls the function-call ids and the raw output items out
// of a Responses-shaped body. The items are returned verbatim so turn 2 can
// replay them exactly as the model emitted them — including any opaque
// per-call extra_content (Gemini's thought_signature), which a re-serialized
// copy would drop and which the upstream requires echoed back.
//
// Reasoning items are KEPT, and reasoningItems counts them. They used to be
// dropped on the grounds that the translated leg discarded them anyway, so
// replaying them on the native leg alone would make the two legs answer
// different questions. Both halves of that changed: the translator now carries
// reasoning across as reasoning_content, and a reasoning model that plans over
// several tool calls depends on getting it back — so replaying on BOTH legs is
// what makes them answer the same question, and it is the only way this
// comparison can see a backend that rejects or needs the echo.
func parseResponsesOutput(body []byte) (callIDs []string, items []any, reasoningItems int) {
	if len(body) == 0 {
		return nil, nil, 0
	}
	var shaped struct {
		Output []json.RawMessage `json:"output"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return nil, nil, 0
	}
	for _, raw := range shaped.Output {
		var item struct {
			Type   string `json:"type"`
			CallID string `json:"call_id"`
			ID     string `json:"id"`
		}
		if json.Unmarshal(raw, &item) != nil {
			continue
		}
		if item.Type == "reasoning" {
			reasoningItems++
		}
		items = append(items, json.RawMessage(raw))
		if item.Type == "function_call" {
			id := item.CallID
			if id == "" {
				id = item.ID
			}
			callIDs = append(callIDs, id)
		}
	}
	return callIDs, items, reasoningItems
}

// withoutReasoningItems returns the input with reasoning items removed, for the
// attribution retry: when turn 2 fails with reasoning replayed, re-running it
// without is what distinguishes "this upstream rejects the reasoning echo" from
// "turn 2 was broken anyway".
// responsesHitOutputCap reports whether a Responses-shaped body was cut short
// at max_output_tokens — the Responses spelling of the chat shape's
// finish_reason: "length", which responseHitLengthCap reads.
//
// incomplete_details.reason is authoritative when the backend sends it. Absent
// that, status alone is the signal: responsestochat.ChatToResponse maps a
// truncated chat completion to status "incomplete" and emits no
// incomplete_details, so the translated leg has nothing else to go on. Reading a
// content_filter stop as capped too is deliberate — a filtered turn is equally
// not evidence about the route, which is the only question here.
func responsesHitOutputCap(body []byte) bool {
	var shaped struct {
		Status            string `json:"status"`
		IncompleteDetails *struct {
			Reason string `json:"reason"`
		} `json:"incomplete_details"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	if shaped.IncompleteDetails != nil && shaped.IncompleteDetails.Reason != "" {
		return shaped.IncompleteDetails.Reason == "max_output_tokens"
	}
	return shaped.Status == "incomplete"
}

func withoutReasoningItems(input []any) []any {
	out := make([]any, 0, len(input))
	for _, it := range input {
		raw, ok := it.(json.RawMessage)
		if !ok {
			out = append(out, it)
			continue
		}
		var head struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &head) == nil && head.Type == "reasoning" {
			continue
		}
		out = append(out, it)
	}
	return out
}

// recommend fills Recommend and Reason from the two verdicts.
func (c *ResponsesPathComparison) recommend() {
	nativeOK := c.Native.Verdict == PathWorks
	translatedOK := c.Translated.Verdict == PathWorks

	switch {
	case nativeOK && translatedOK:
		// Both work, so prefer the native route: the translator has to strip
		// previous_response_id and the reasoning knob (responsesOnlyFields),
		// so emulating when you don't have to costs real capability.
		c.Recommend = boolPtr(false)
		c.Reason = "both routes work; native /v1/responses preserves previous_response_id and the reasoning knob, which the translator has to strip"
	case translatedOK && c.Native.Verdict == PathInconclusive:
		// The translation works and the native route never got to answer. That
		// is NOT a reason to switch away from native, and the switch is not free:
		// the translator strips previous_response_id and the reasoning knob, so
		// recommending it costs real capability on a route nothing observed
		// failing. A recommendation here becomes a FAIL in doctor telling the
		// operator to change a working config off the back of a truncated turn.
		//
		// Only a native route that is genuinely broken or absent earns "true" —
		// which is the llama.cpp / older-vLLM case this comparison exists for.
		c.Reason = fmt.Sprintf("the responses→chat translation completed a two-turn tool call, but the native route reached no verdict (%s) — nothing observed it failing, so this is not a reason to change the setting",
			firstNonEmpty(c.Native.Detail, "no detail"))
	case translatedOK:
		c.Recommend = boolPtr(true)
		c.Reason = fmt.Sprintf("native /v1/responses is %s (%s); the responses→chat translation completed a two-turn tool call",
			c.Native.Verdict, firstNonEmpty(c.Native.Detail, "no detail"))
	case nativeOK:
		c.Recommend = boolPtr(false)
		c.Reason = fmt.Sprintf("native /v1/responses completed a two-turn tool call; the responses→chat translation is %s (%s)",
			c.Translated.Verdict, firstNonEmpty(c.Translated.Detail, "no detail"))
	case c.Inconclusive():
		// A route that never got to answer is not a route that failed. Saying
		// "neither completed a two-turn tool call" about a turn the cap cut
		// short reads as a backend defect and sends the operator to fix tool
		// calling that may already work.
		c.Reason = fmt.Sprintf("the comparison did not get a verdict, which is not evidence against either route — native: %s (%s); translated: %s (%s)",
			c.Native.Verdict, firstNonEmpty(c.Native.Detail, "no detail"),
			c.Translated.Verdict, firstNonEmpty(c.Translated.Detail, "no detail"))
	default:
		c.Reason = fmt.Sprintf("neither route completed a two-turn tool call — native: %s (%s); translated: %s (%s)",
			c.Native.Verdict, firstNonEmpty(c.Native.Detail, "no detail"),
			c.Translated.Verdict, firstNonEmpty(c.Translated.Detail, "no detail"))
	}
}

// Inconclusive reports whether there is no recommendation BECAUSE a route was
// never tested, as opposed to because a route was observed failing. Callers
// phrase the no-recommendation case off this: the two need different advice, and
// only one of them is about the backend.
//
// It deliberately covers the case where the other leg worked. One route
// completing does not make an untested route a failure, and the advice an
// operator needs there is "leave it alone and re-run", not "switch".
func (c *ResponsesPathComparison) Inconclusive() bool {
	if c.Recommend != nil {
		return false
	}
	return c.Native.Verdict == PathInconclusive || c.Translated.Verdict == PathInconclusive
}

// Summary renders the comparison for a human.
func (c *ResponsesPathComparison) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "translate_responses_to_chat (probed with %s)\n", c.Model)
	fmt.Fprintf(&b, "  false  native /v1/responses           %s\n", c.Native.describe())
	fmt.Fprintf(&b, "  true   responses→chat translation     %s\n", c.Translated.describe())
	if c.Recommend != nil {
		fmt.Fprintf(&b, "  recommended: %v — %s\n", *c.Recommend, c.Reason)
	} else {
		fmt.Fprintf(&b, "  no recommendation — %s\n", c.Reason)
	}
	for _, n := range c.ReasoningNotes() {
		fmt.Fprintf(&b, "  reasoning: %s\n", n)
	}
	for _, l := range c.Limitations() {
		fmt.Fprintf(&b, "  not covered: %s\n", l)
	}
	return b.String()
}

func (r PathResult) describe() string {
	out := strings.ToUpper(string(r.Verdict))
	if r.Verdict == PathWorks {
		return fmt.Sprintf("%-12s(%d turns, %d tool call(s))", out, len(r.Turns), r.toolCalls())
	}
	if r.Detail != "" {
		return fmt.Sprintf("%-12s%s", out, r.Detail)
	}
	return out
}

func (r PathResult) toolCalls() int {
	n := 0
	for _, t := range r.Turns {
		n += t.ToolCalls
	}
	return n
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// abSkipFinding explains why the A/B did not run, distinguishing the three
// reasons — because two of them carry opposite advice and the third is neither.
//
// "No probed model accepted tool calls" was said for all three, including the
// case where the tool probe never got a trustworthy answer at all. That reads as
// a backend that refuses tools and sends the operator to fix tool calling, when
// nothing observed a rejection. Only a model whose ToolsAccepted is an actual
// false earns that instruction.
func abSkipFinding(rep *Report, want string) Finding {
	f := Finding{Severity: SeverityInfo, Summary: "translate_responses_to_chat comparison skipped"}
	if want != "" && rep.Model(want) == nil {
		f.Detail = fmt.Sprintf("the requested model %q was not among the probed models", want)
		f.Hint = "name a model this run probed, or drop the flag to let the comparison pick one."
		return f
	}
	for i := range rep.Models {
		if m := &rep.Models[i]; m.ToolsAccepted != nil && !*m.ToolsAccepted {
			f.Detail = "no probed model accepted tool calls, and the comparison is a two-turn tool conversation"
			f.Hint = "pass a tool-capable model id to run it, or fix tool calling on this backend first."
			return f
		}
	}
	f.Detail = "the comparison is a two-turn tool conversation and no probed model was ESTABLISHED to accept tool calls — " +
		"the tool probe reached no verdict, which is not the same as a backend that refuses tools"
	f.Hint = "nothing here observed tool calling fail. Re-run, or pass a known tool-capable model id."
	return f
}

// abTarget picks the model the comparison runs against: the operator's choice
// when they named one and it was probed, else the first model this run found
// to accept tools. Returns "" when there is no suitable model, which is a
// legitimate outcome — the comparison needs a tool-capable model to mean
// anything.
func abTarget(rep *Report, want string) (id string, forced bool) {
	if want != "" {
		m := rep.Model(want)
		if m == nil {
			return "", false
		}
		return m.ID, m.ForcedToolChoice != nil && *m.ForcedToolChoice
	}
	for i := range rep.Models {
		m := &rep.Models[i]
		if m.ToolsAccepted != nil && *m.ToolsAccepted {
			return m.ID, m.ForcedToolChoice != nil && *m.ForcedToolChoice
		}
	}
	return "", false
}
