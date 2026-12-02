/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

// probeEndpoints establishes which HTTP surfaces the backend actually
// implements, using one representative model. Two of the answers change the
// generated config directly:
//
//   - /responses missing → llm.openai.translate_responses_to_chat: true
//   - streaming usage missing or stream_options rejected → the backend fails
//     the node's startup usage gate (reported as an error finding)
//
// Everything else is reported for the operator's benefit. Each call asks for
// exactly one output token.
func probeEndpoints(ctx context.Context, t Target, base, model string, rep *Report) {
	// GET /models already succeeded (it's how the base was resolved), so
	// record it without re-fetching.
	rep.Endpoints.Models = EndpointResult{Probed: true, OK: true, Status: http.StatusOK}

	// Non-streaming chat is the floor. If it fails, the node cannot serve
	// this backend at all and every later probe would just repeat the error.
	// postChat adapts away a rejection of the probe's own request shape first,
	// so an o-series / gpt-5 backend doesn't fail the floor over max_tokens.
	chat, pol := postChat(ctx, t.at("endpoints.chat"), base, model, nil, paramPolicy{})
	rep.ActiveCalls++
	rep.Endpoints.ChatCompletions = chat.result()
	if !chat.ok() {
		rep.addFinding(Finding{
			Severity: SeverityError,
			Summary:  "POST /chat/completions failed",
			Detail:   chat.errText(),
			Hint:     "the node serves every prompt through this endpoint — fix it before configuring the node. Check the API key (Authorization is set from --api-key-env) and that the model id is served.",
		})
		return
	}
	if pol != (paramPolicy{}) {
		rep.ActiveCalls++ // the adapted retry
		rep.addFinding(paramPolicyFinding("", pol))
	}

	// Streaming chat, with usage injection forced the same way
	// inject.InjectStreamOptionsIncludeUsage does on the serving path. The
	// adapted policy carries over — otherwise the stream probe would repeat
	// the rejection the floor just worked around.
	streamReq := chatBodyPolicy(model, map[string]any{
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	}, pol)
	stream := t.at("endpoints.chat_stream").postStream(ctx, joinURL(base, "/chat/completions"), streamReq)
	rep.ActiveCalls++
	rep.Endpoints.ChatStream = stream.result()
	switch {
	case stream.ok():
		sawUsage, sawDone := scanSSEForUsageAndDone(stream.Body)
		rep.Endpoints.StreamUsage = boolPtr(sawUsage)
		rep.Endpoints.ChatStreamDone = boolPtr(sawDone)
		rep.Endpoints.StreamOptionsAccepted = boolPtr(true)
		if !sawUsage {
			rep.addFinding(Finding{
				Severity: SeverityError,
				Summary:  "streaming responses carry no usage object",
				Detail:   "the backend accepted stream_options.include_usage but never sent a usage chunk with token counts",
				Hint:     "the node bills streaming work from that chunk and refuses to start against a backend that can't report it — this backend will FAIL the node's startup usage probe. Use an OpenAI-compatible backend that reports token usage in the terminal stream chunk.",
			})
		}
	case isBadRequest(stream.Status):
		// A 400 on the streaming request when the non-streaming one worked
		// points at stream_options being rejected as an unknown field — a
		// backend the node's startup usage gate will refuse (it forces the
		// field and can't bill streaming work without the usage chunk).
		rep.Endpoints.StreamOptionsAccepted = boolPtr(false)
		rep.addFinding(Finding{
			Severity: SeverityError,
			Summary:  "backend rejected stream_options.include_usage",
			Detail:   stream.errText(),
			Hint:     "the node forces this field to obtain authoritative token counts and refuses to start against a backend that rejects it — this backend will FAIL the node's startup usage probe. Use an OpenAI-compatible backend that accepts stream_options and reports usage.",
		})
	default:
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "streaming chat completions failed",
			Detail:   stream.errText(),
			Hint:     "clients that stream will fail against this backend; non-streaming requests still work.",
		})
	}

	// The Responses API. Only 404/405/501 is evidence the route isn't
	// implemented (llama-server, older LM Studio, some vLLM builds) — that is
	// what translate_responses_to_chat exists for. Every other failure is
	// evidence about THIS REQUEST, not about the endpoint: a 400 means the
	// route parsed the body and disliked its contents, and a 5xx / HTML page /
	// transport error says nothing at all. Recording those as "no native
	// /v1/responses" silently turns emulation on for a backend that implements
	// it fine, costing previous_response_id and the reasoning knob for every
	// client — so they are marked inconclusive and the runtime default decides.
	resp := t.at("endpoints.responses").post(ctx, joinURL(base, "/responses"), responsesBody(model, false))
	rep.ActiveCalls++
	rep.Endpoints.Responses = resp.result()
	if !resp.ok() {
		if isNotImplemented(resp.Status) {
			rep.Endpoints.ResponsesMissing = append(rep.Endpoints.ResponsesMissing, model)
			rep.addFinding(Finding{
				Severity: SeverityInfo,
				Summary:  "no native /v1/responses",
				Detail:   resp.errText(),
				Hint:     "the generated config sets llm.openai.translate_responses_to_chat: true, so the node emulates the Responses API on top of chat completions.",
			})
			return
		}
		rep.Endpoints.ResponsesInconclusive = true
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "/v1/responses probe was inconclusive",
			Detail:   resp.errText(),
			Hint:     "this is not a 404/405/501, so it is no evidence the route is missing — translate_responses_to_chat falls back to the runtime default instead of being flipped on by a transient failure. Re-run to get a verdict.",
		})
		return
	}

	// Native Responses: check streaming works too, and note whether it ends
	// with [DONE] (native vLLM does; OpenAI does not).
	respStream := t.at("endpoints.responses_stream").postStream(ctx, joinURL(base, "/responses"), responsesBody(model, true))
	rep.ActiveCalls++
	rep.Endpoints.ResponsesStream = respStream.result()
	if respStream.ok() {
		_, sawDone := scanSSEForUsageAndDone(respStream.Body)
		rep.Endpoints.ResponsesStreamDone = boolPtr(sawDone)
	} else {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Summary:  "/v1/responses works but does not stream",
			Detail:   respStream.errText(),
			Hint:     "consider llm.openai.translate_responses_to_chat: true so the node emulates Responses over the chat path, which does stream.",
		})
	}
}

// probeEmbeddings records whether the backend has an embeddings surface. It's
// informational only — the proxy's /v1/embeddings route is deliberately
// disabled, so nothing in the generated config depends on this.
func probeEmbeddings(ctx context.Context, t Target, base, model string, rep *Report) {
	body, _ := json.Marshal(map[string]any{"model": model, "input": "zs"})
	res := t.at("endpoints.embeddings").post(ctx, joinURL(base, "/embeddings"), body)
	rep.ActiveCalls++
	rep.Endpoints.Embeddings = res.result()
}

// RouteCheck is ResponsesRoutes' verdict, in the node's boot-check terms.
type RouteCheck struct {
	// Missing answered 404/405/501. The boot check refuses on any of them.
	Missing []string
	// Inconclusive answered something that is evidence about the request
	// rather than the route (a 5xx, an auth failure, a transport error). The
	// boot check warns and boots.
	Inconclusive []string
	// Unchecked were not reached before ctx ended. The boot check skips them
	// the same way, with a warning.
	Unchecked []string
	// Calls is the number of requests sent.
	Calls int
}

// ResponsesRoutes asks, for each model, whether POST /responses exists, the
// way the node's boot check (llm.VerifyResponsesRoutes) does: the same
// zero-token body (the model, and no input), and the same reading. A 2xx or a
// 400/422 means the route parsed the body; only 404/405/501 is absence. A
// gateway can serve the route per model and leave some out, so each model is
// asked. It costs no tokens, which is why doctor runs it in a passive probe too.
func ResponsesRoutes(ctx context.Context, t Target, base string, models []string) RouteCheck {
	var out RouteCheck
	for i, id := range models {
		if ctx.Err() != nil {
			out.Unchecked = append(out.Unchecked, models[i:]...)
			break
		}
		body, _ := json.Marshal(map[string]string{"model": id})
		res := t.forModel(id).at("endpoints.responses_route").post(ctx, joinURL(base, "/responses"), body)
		out.Calls++
		switch {
		case res.ok(), res.Err == nil && isBadRequest(res.Status):
		case res.Err == nil && isNotImplemented(res.Status):
			out.Missing = append(out.Missing, id)
		default:
			out.Inconclusive = append(out.Inconclusive, id)
		}
	}
	return out
}

// probeResponsesRoutes is ResponsesRoutes inside the endpoint matrix, for the
// wizard: a model listed here turns translation on in the generated config.
func probeResponsesRoutes(ctx context.Context, t Target, base string, models []string, rep *Report) {
	check := ResponsesRoutes(ctx, t, base, models)
	rep.ActiveCalls += check.Calls
	rep.Endpoints.ResponsesMissing = append(rep.Endpoints.ResponsesMissing, check.Missing...)
	for _, id := range check.Missing {
		rep.addFinding(Finding{
			Severity: SeverityInfo,
			Model:    id,
			Summary:  "no native /v1/responses for this model",
			Hint: "the generated config sets llm.openai.translate_responses_to_chat: true, which emulates the route " +
				"for every model. If the backend serves it for the others, dropping this model from zs.models keeps " +
				"the native route for them instead.",
		})
	}
	for _, id := range check.Inconclusive {
		rep.addFinding(Finding{
			Severity: SeverityWarn,
			Model:    id,
			Summary:  "/v1/responses route probe was inconclusive for this model",
			Hint:     "this is not a 404/405/501, so it is no evidence the route is missing. Re-run to get a verdict.",
		})
	}
}

// isNotImplemented reports the statuses that mean "this route doesn't exist
// here" rather than "your request was wrong".
func isNotImplemented(status int) bool {
	return status == http.StatusNotFound || status == http.StatusMethodNotAllowed ||
		status == http.StatusNotImplemented
}

func isBadRequest(status int) bool {
	return status == http.StatusBadRequest || status == http.StatusUnprocessableEntity
}

// probePrompt is the fixed, content-free prompt every active probe sends. It
// is synthetic by construction — no operator or user data ever reaches the
// upstream from the wizard.
const probePrompt = "hi"

// paramPolicy records which of the probe's OWN request-shaping fields a
// backend rejects, so every later probe against that model stops sending them.
//
// This exists because the probe's default body is not universally accepted:
// OpenAI's reasoning models (o-series / gpt-5) hard-reject both max_tokens
// ("use max_completion_tokens") and a non-default temperature ("only the
// default (1) is supported"). Without adapting, the chat floor 400s, the
// active suite aborts (see probeEndpoints and probeModel), and a perfectly
// serveable backend reads as unusable — while the node's own startup gate
// (llm.VerifyUsageReporting) sends neither field and boots against it fine.
type paramPolicy struct {
	// noMaxTokens sends max_completion_tokens in place of max_tokens.
	noMaxTokens bool
	// noTemperature omits temperature entirely.
	noTemperature bool
}

// apply rewrites a request map in place per the policy. It runs after the
// caller's extra fields are merged, so a probe-supplied max_tokens override
// (probeToolUse, probeMaxOutput) is adapted too.
func (p paramPolicy) apply(req map[string]any) {
	if p.noMaxTokens {
		if v, ok := req["max_tokens"]; ok {
			delete(req, "max_tokens")
			req["max_completion_tokens"] = v
		}
	}
	if p.noTemperature {
		delete(req, "temperature")
	}
}

// adaptTo reports the policy revised for a rejection of the probe's own
// request shape, and whether anything changed. Only a conclusive negative (a
// structured 4xx) is read — a 5xx or an HTML error page says nothing about
// which fields are supported.
func (p paramPolicy) adaptTo(res httpResult) (paramPolicy, bool) {
	if !conclusiveNegative(res) {
		return p, false
	}
	msg := res.errText()
	out, changed := p, false
	if !p.noMaxTokens && rejectsParam(msg, "max_tokens") {
		out.noMaxTokens, changed = true, true
	}
	if !p.noTemperature && rejectsParam(msg, "temperature") {
		out.noTemperature, changed = true, true
	}
	return out, changed
}

// rejectsParam reports whether an upstream error says the named request field
// is unsupported for this model, as opposed to saying its VALUE was out of
// range. The distinction is load-bearing: "max_tokens must be at most 4096" is
// the ceiling probeMaxOutput deliberately provokes, and re-shaping the request
// from it would silently disable that probe.
func rejectsParam(msg, param string) bool {
	msg = strings.ToLower(msg)
	if !strings.Contains(msg, param) {
		return false
	}
	// A value-out-of-range complaint names the field too; it is not a rejection
	// of the field itself.
	for _, ceiling := range []string{"at most", "must be less", "maximum", "too large", "exceeds", "greater than"} {
		if strings.Contains(msg, ceiling) {
			return false
		}
	}
	for _, marker := range []string{
		"unsupported", "not supported", "unrecognized", "unknown",
		"does not support", "only the default", "not permitted", "invalid parameter",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// paramPolicyFinding explains an adaptation to the operator. It is worth a
// finding rather than silence because the same rejection reaches their own
// clients: anything sending max_tokens to this model gets the same 4xx.
func paramPolicyFinding(model string, pol paramPolicy) Finding {
	var rejected, hints []string
	if pol.noMaxTokens {
		rejected = append(rejected, "max_tokens")
		hints = append(hints, "send max_completion_tokens instead of max_tokens")
	}
	if pol.noTemperature {
		rejected = append(rejected, "temperature")
		hints = append(hints, "omit temperature (only the model's default is accepted)")
	}
	return Finding{
		Severity: SeverityInfo,
		Model:    model,
		Summary:  "backend rejects " + strings.Join(rejected, " and "),
		Detail:   "the probe re-sent its requests without those fields and continued; this is the OpenAI reasoning-model (o-series / gpt-5) request shape",
		Hint: "nothing to configure on the node — it never sends them. Clients calling this model directly must " +
			strings.Join(hints, ", and ") + ".",
	}
}

// postChat sends a chat request and, when the backend rejects the probe's own
// request-shaping fields rather than the capability under test, re-sends with
// those fields adapted. Returns the final result and the policy that produced
// it, so the caller can carry the adaptation forward to the next probe.
func postChat(ctx context.Context, t Target, base, model string, extra map[string]any, pol paramPolicy) (httpResult, paramPolicy) {
	url := joinURL(base, "/chat/completions")
	res := t.post(ctx, url, chatBodyPolicy(model, extra, pol))
	// Loop rather than retry once: backends report one bad field at a time.
	// OpenAI answers the max_tokens complaint and only mentions temperature
	// once max_tokens is gone, so a single retry still fails. Bounded by the
	// number of fields the policy tracks — each pass must set a new flag or
	// adaptTo reports no change.
	for range paramPolicyFields {
		adapted, changed := pol.adaptTo(res)
		if !changed {
			break
		}
		pol = adapted
		res = t.at(t.step+".adapted").post(ctx, url, chatBodyPolicy(model, extra, pol))
	}
	return res, pol
}

// paramPolicyFields is how many adaptations one postChat can make — one per
// field paramPolicy tracks. Keep in step with paramPolicy.
const paramPolicyFields = 2

// chatBody builds a minimal chat-completions request, merging any extra
// top-level fields (stream, tools, reasoning_effort, ...).
func chatBody(model string, extra map[string]any) []byte {
	return chatBodyPolicy(model, extra, paramPolicy{})
}

func chatBodyPolicy(model string, extra map[string]any, pol paramPolicy) []byte {
	req := map[string]any{
		"model":       model,
		"messages":    []any{map[string]any{"role": "user", "content": probePrompt}},
		"max_tokens":  1,
		"temperature": 0,
	}
	for k, v := range extra {
		req[k] = v
	}
	pol.apply(req)
	out, _ := json.Marshal(req)
	return out
}

// chatBodyContent builds a chat request whose single user message carries
// structured content parts (used by the vision and image-cap probes).
func chatBodyContent(model string, parts []any, extra map[string]any) []byte {
	return chatBodyContentPolicy(model, parts, extra, paramPolicy{})
}

func chatBodyContentPolicy(model string, parts []any, extra map[string]any, pol paramPolicy) []byte {
	req := map[string]any{
		"model":       model,
		"messages":    []any{map[string]any{"role": "user", "content": parts}},
		"max_tokens":  1,
		"temperature": 0,
	}
	for k, v := range extra {
		req[k] = v
	}
	pol.apply(req)
	out, _ := json.Marshal(req)
	return out
}

// responsesBody builds a minimal Responses API request.
func responsesBody(model string, stream bool) []byte {
	req := map[string]any{
		"model":             model,
		"input":             probePrompt,
		"max_output_tokens": 16,
	}
	if stream {
		req["stream"] = true
	}
	out, _ := json.Marshal(req)
	return out
}

// scanSSEForUsageAndDone walks a captured SSE body and reports whether any
// frame carried a non-empty usage object and whether the stream terminated
// with the [DONE] sentinel.
//
// Deliberately accepts usage in either shape: on a standalone empty-choices
// chunk (OpenAI) or bundled onto the final content chunk (GLM / z.ai). The
// serving path has the same split — billing accepts both, only the
// client-visible strip is gated on the empty-choices form.
//
// Reads with bufio.Reader.ReadBytes, not bufio.Scanner: the 64KB Scanner line
// cap is a footgun on SSE bodies and the node bans it on streaming paths.
func scanSSEForUsageAndDone(body []byte) (sawUsage, sawDone bool) {
	r := bufio.NewReader(bytes.NewReader(body))
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			trimmed := bytes.TrimSpace(line)
			if payload, ok := bytes.CutPrefix(trimmed, []byte("data:")); ok {
				payload = bytes.TrimSpace(payload)
				if bytes.Equal(payload, []byte("[DONE]")) {
					sawDone = true
				} else if frameHasUsage(payload) {
					sawUsage = true
				}
			}
		}
		if err != nil {
			return sawUsage, sawDone
		}
	}
}

// firstSSEErrorMessage returns the message from a LEADING error-shaped SSE
// frame, or "" when the stream opens with real content (or with nothing
// parseable).
//
// vLLM and SGLang don't always reject an invalid *streaming* request with a
// pre-stream non-2xx: some answer HTTP 200 and deliver the rejection in-band as
// a `data: {"error":…}` frame. The serving path already converts that shape
// (llm.upstreamErrorFromErrorFrame); without the same handling here, an
// over-large-max_tokens rejection on those runtimes reads as "accepted, clamped,
// nothing learned" — on exactly the runtimes the ceiling probe most targets.
//
// Two rules, matching the serving path: only a frame before any content counts
// (content already sent means the request was accepted), and a payload carrying
// real choices alongside an error field is a content chunk, not an error frame.
//
// Reads with bufio.Reader.ReadBytes, never bufio.Scanner.
func firstSSEErrorMessage(body []byte) string {
	r := bufio.NewReader(bytes.NewReader(body))
	for {
		line, err := r.ReadBytes('\n')
		if len(line) > 0 {
			if payload, ok := bytes.CutPrefix(bytes.TrimSpace(line), []byte("data:")); ok {
				payload = bytes.TrimSpace(payload)
				if bytes.Equal(payload, []byte("[DONE]")) {
					return ""
				}
				msg, isErr := sseErrorMessage(payload)
				if !isErr {
					return "" // a real content frame — the stream was accepted
				}
				return msg
			}
		}
		if err != nil {
			return ""
		}
	}
}

// sseErrorMessage reports whether an SSE data payload is an error frame, and
// its human-readable message when it is.
func sseErrorMessage(payload []byte) (string, bool) {
	var shaped struct {
		Error   json.RawMessage `json:"error"`
		Choices json.RawMessage `json:"choices"`
	}
	if json.Unmarshal(payload, &shaped) != nil {
		return "", false
	}
	if len(shaped.Error) == 0 || bytes.Equal(bytes.TrimSpace(shaped.Error), []byte("null")) {
		return "", false
	}
	if len(shaped.Choices) > 0 && !bytes.Equal(bytes.TrimSpace(shaped.Choices), []byte("null")) {
		return "", false
	}
	return upstreamErrorMessage(payload), true
}

// frameHasUsage reports whether an SSE data payload carries a usage object
// with at least one non-zero token count. Covers both the chat shape
// (top-level `usage`) and the Responses shape (`response.usage`).
func frameHasUsage(payload []byte) bool {
	var shaped struct {
		Usage    *usageCounts `json:"usage"`
		Response *struct {
			Usage *usageCounts `json:"usage"`
		} `json:"response"`
	}
	if json.Unmarshal(payload, &shaped) != nil {
		return false
	}
	if shaped.Usage.populated() {
		return true
	}
	return shaped.Response != nil && shaped.Response.Usage.populated()
}

// usageCounts is the token-count subset of an OpenAI usage object, in both the
// chat (prompt_/completion_) and Responses (input_/output_) spellings.
type usageCounts struct {
	PromptTokens     uint64 `json:"prompt_tokens"`
	CompletionTokens uint64 `json:"completion_tokens"`
	TotalTokens      uint64 `json:"total_tokens"`
	InputTokens      uint64 `json:"input_tokens"`
	OutputTokens     uint64 `json:"output_tokens"`

	PromptTokensDetails *struct {
		CachedTokens uint64 `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	InputTokensDetails *struct {
		CachedTokens uint64 `json:"cached_tokens"`
	} `json:"input_tokens_details"`
}

func (u *usageCounts) populated() bool {
	if u == nil {
		return false
	}
	return u.PromptTokens > 0 || u.CompletionTokens > 0 || u.TotalTokens > 0 ||
		u.InputTokens > 0 || u.OutputTokens > 0
}

// reportsCachedTokens reports whether the upstream surfaced a cached-prefix
// count — the signal that setting a cache_read_rate would actually change
// anything. A backend that never reports one bills every input token at the
// full input rate regardless.
func (u *usageCounts) reportsCachedTokens() bool {
	if u == nil {
		return false
	}
	return u.PromptTokensDetails != nil || u.InputTokensDetails != nil
}

// extractUsage pulls the usage object out of a non-streaming response body.
func extractUsage(body []byte) *usageCounts {
	var shaped struct {
		Usage *usageCounts `json:"usage"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return nil
	}
	return shaped.Usage
}

// describeStatus renders a status code plus the upstream's message, for
// findings that quote an exact rejection.
func describeStatus(res httpResult) string {
	msg := res.errText()
	if res.Status == 0 {
		return msg
	}
	bare := fmt.Sprintf("HTTP %d", res.Status)
	msg = strings.TrimSpace(msg)
	// errText already collapses a body-less failure to the bare status, so
	// prefixing again renders "HTTP 404: HTTP 404".
	if msg == "" || msg == bare {
		return bare
	}
	return fmt.Sprintf("%s: %s", bare, msg)
}
