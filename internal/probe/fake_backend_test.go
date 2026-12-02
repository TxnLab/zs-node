/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeBackend is a scriptable OpenAI-compatible server. Each runtime's
// distinguishing endpoints are opted into by the test, so a "vLLM" fake
// really is just "OpenAI shape + max_model_len + /version" — the same
// evidence the fingerprinter has to work from in production.
type fakeBackend struct {
	t *testing.T

	// apiRoot is the path prefix the OpenAI endpoints live under, so a test
	// can reproduce the "operator gave the bare host" and the z.ai
	// "/api/paas/v4" cases.
	apiRoot string

	models []map[string]any

	// Native metadata endpoints. A nil value means the route 404s.
	props    map[string]any // llama.cpp /props
	lmStudio map[string]any // LM Studio /api/v1/models
	// Kronk's native surface, which unlike the others is versioned:
	// /v1/kronk/models, /v1/kronk/catalog, and the per-model detail.
	kronkModels  map[string]any
	kronkCatalog []any
	kronkDetail  map[string]any
	ollamaTags   map[string]any // Ollama /api/tags
	ollamaShow   map[string]map[string]any
	version      map[string]any // vLLM /version
	sglangInfo   map[string]any // SGLang /get_model_info
	tgiInfo      map[string]any // TGI /info
	hasResponses bool
	// responsesStatus, when non-zero, makes /responses answer with this status
	// regardless of hasResponses.
	responsesStatus int
	// responsesMissingFor 404s /responses for these models only, as a gateway
	// with a per-model path allowlist does.
	responsesMissingFor map[string]bool
	// responsesFailWithInput answers a /responses request that carries input
	// with a 500, for these models only: the route is there, the
	// representative's token-carrying probe is inconclusive.
	responsesFailWithInput map[string]bool

	// Behavior switches for the active probes.
	chatFails bool
	// chatHeader adds these response headers to every chat answer for the
	// model id, as xAI reports its ZDR and watermark settings.
	chatHeader map[string]http.Header
	// toolHTML500 makes tool-carrying chat requests answer HTTP 500 with an
	// HTML error page — LM Studio's behavior when a model chokes on a forced
	// tool call. It must NOT be read as "tool calling unsupported".
	toolHTML500 bool
	// chatServerError makes every chat request answer HTTP 500 with an HTML
	// body — an embedding model reached via a non-embedding-looking id.
	chatServerError bool
	// chatServerErrorFor makes chat requests for this specific model id answer
	// HTTP 500 with an HTML body, while other models still work — the mixed
	// catalog case (a chat model beside an embedding one).
	chatServerErrorFor string
	// toolTransientBudget makes the first N tool-carrying chat requests answer
	// 503 (a retryable overload) before succeeding, so a test can prove a
	// transient blip is retried rather than read as a capability verdict.
	toolTransientBudget int
	toolTransientSeen   int
	rejectTools         bool
	toolCallInResponse  bool
	// leakToolCallMarkup models a runtime with no tool-call parser configured:
	// the model emits its chat template's tool-call tokens and they come back
	// verbatim in the content channel instead of as a structured tool_calls
	// entry. Only meaningful alongside toolCallInResponse:false.
	leakToolCallMarkup bool
	// finishReason overrides the chat finish_reason ("stop" when empty), so a
	// test can model a response the backend cut short at the token ceiling.
	finishReason     string
	rejectReasoning  bool
	reasoningEfforts map[string]bool // nil = accept all
	// effortServerError answers this one reasoning_effort tier with an HTML 500
	// — a verdict about nothing, which is what breaks the ladder. Distinct from
	// reasoningEfforts, whose rejections are structured 400s the probe is
	// entitled to read as "this tier is unsupported".
	effortServerError string
	// wedgeAfterChats reproduces a backend that serves normally and then STOPS:
	// the first N chat completions succeed, and every one after that answers an
	// HTML 500. That is the real shape of an OOM mid-probe — the endpoint matrix
	// gets its answers, then the per-model probes all fail — and it is the only
	// way to reach the per-model failure path, since a backend that is broken
	// from the start fails the matrix and the run stops there.
	//
	// wedgeAfterChatsFor narrows the wedge to one model id, leaving the others
	// working, which is the partial case: one model's probe fails after that
	// SAME model already answered the matrix.
	//
	// wedgeHangsUpFor makes a tripped wedge fail at the TRANSPORT level for
	// these ids — the connection dies unanswered instead of returning an HTML
	// 500. That is the other half of what an OOM looks like, and mixing the two
	// is the case a 5xx-only count got wrong: three models timing out beside one
	// 500 read as "1 of 4 failed", so the all-failed guard stood down and the
	// one model that DID produce evidence was called an embedding.
	wedgeAfterChats    int
	wedgeAfterChatsFor string
	wedgeHangsUpFor    map[string]bool
	chatsServed        int
	// effortServerErrorAll answers EVERY reasoning_effort tier with an HTML 500 —
	// a backend that has stopped answering rather than one that dislikes a
	// particular value. The ladder must give up quickly instead of paying for
	// every tier, and must claim no rejection.
	effortServerErrorAll bool
	// effortsSeen records which reasoning_effort tiers were actually requested,
	// so a test can assert on how many the ladder paid for and not merely on the
	// verdict it reached.
	effortsSeen   map[string]bool
	emitReasoning bool
	rejectImages  bool
	// rejectImageMessage overrides the 400 body used for rejectImages, so a
	// test can reproduce a backend that complains about the IMAGE rather than
	// about its own capability.
	rejectImageMessage string
	// rejectSmallImages 400s an image below minPixelBytes, reproducing a vision
	// backend with a minimum-dimension rule — the shape that made a 1×1 probe
	// image read as "this model is text-only".
	rejectSmallImages   bool
	imageLimit          int // >0 emits the "At most N image(s)" 400
	rejectStreamOptions bool
	streamOmitsUsage    bool
	reportCachedTokens  bool
	maxOutputTokenCeil  uint64
	// maxOutputRejectsWithContextLen makes the over-budget rejection quote the
	// model's CONTEXT LENGTH instead of an output cap — vLLM and SGLang's actual
	// wording. The number in that message is the window, not a completion cap,
	// and recording it as max_output_tokens is what makes an operator unroutable.
	maxOutputRejectsWithContextLen bool
	// maxOutputRejectsInBand answers a STREAMING over-budget request with HTTP
	// 200 and the rejection in the first SSE frame, instead of a pre-stream 4xx.
	// SGLang does this for exactly this error class (sgl-project#19996), and the
	// serving path already handles the shape (llm.upstreamErrorFromErrorFrame).
	maxOutputRejectsInBand bool
	// clampsAbsurdMaxTokens reproduces a backend that silently CLAMPS an
	// over-large max_tokens instead of rejecting it — the case the max-output
	// probe learns nothing from and, on a metered gateway, pays for. Such a
	// request streams until the client hangs up (writeChatStreamGenerating);
	// abandoned is closed when it does. Scoped to the absurd request alone so
	// ordinary streaming probes are unaffected.
	clampsAbsurdMaxTokens bool
	abandoned             chan struct{}
	abandonedOnce         sync.Once

	responsesStreamFails bool

	// rejectForcedToolChoice 400s only tool_choice:"required", accepting the
	// same tools[] with "auto" — several vLLM tool-call parsers, some llama.cpp
	// templates, and more than one gateway behave exactly this way. Recording a
	// tool_use: false from it is a false negative.
	rejectForcedToolChoice bool
	// honorsOnlyNamedToolChoice accepts every tool_choice form but emits a call
	// ONLY for the named-function shape, leaving "required" silently ignored.
	// Pairs with toolCallInResponse:false to model the runtime split the named
	// leg exists to tell apart — Kronk is the opposite case (it honors neither),
	// and without this knob "the probe never asked" and "the probe asked and the
	// answer was no" produce the same fixture.
	honorsOnlyNamedToolChoice bool
	// rejectNamedToolChoice 400s the forced-FUNCTION shape while still accepting
	// "required" — the mirror of rejectForcedToolChoice, and the fixture that
	// makes the named leg's inconclusive arm reachable. Without it nothing can
	// produce a rejected named form, so "the workaround was refused" and "the
	// workaround works" are indistinguishable to the suite.
	rejectNamedToolChoice bool
	// truncateNamedToolChoice answers the forced-FUNCTION shape with
	// finish_reason "length" and no call — a model that spends its budget on a
	// preamble. Says nothing about forcing, and must not be read as a negative.
	truncateNamedToolChoice bool
	// emitReasoningAlways emits reasoning on EVERY chat 200, with no
	// reasoning_effort asked for — a vLLM serving DeepSeek-R1, or llama-server
	// with --reasoning-format. Pairs with rejectReasoning to reproduce "the
	// model reasons but the knob is unknown here".
	emitReasoningAlways bool
	// emitReasoningTokens reports reasoning through OpenAI's spelling
	// (usage.completion_tokens_details.reasoning_tokens) rather than a message
	// field.
	emitReasoningTokens bool
	// reasoningMinTokens withholds reasoning unless max_tokens is at least this
	// large — the truncation that makes a too-small probe budget read as "emits
	// no reasoning".
	reasoningMinTokens uint64
	// thinksBeforeCallingTokens models a REASONING model on a tools[] request:
	// under this output budget it burns the whole cap thinking and comes back
	// finish_reason "length" with no tool_calls; at or above it, it calls
	// normally. Measured shape — a Qwen3.6-35B on Kronk spent all 128 tokens of
	// the old cap on reasoning_content and emitted no call.
	thinksBeforeCallingTokens uint64
	// rejectMaxTokens / rejectTemperature reproduce OpenAI's reasoning-model
	// request shape: max_tokens must be max_completion_tokens, and temperature
	// must be absent.
	rejectMaxTokens   bool
	rejectTemperature bool
	// abToolCall makes /v1/responses emit a function_call on turn 1 and a text
	// answer once a function_call_output is present, so the two-turn comparison
	// can run natively.
	abToolCall bool
	// abResponsesToolFails 200s a plain /v1/responses but 400s one carrying
	// tools[] — a backend whose Responses route exists but can't tool-call,
	// which the endpoint matrix alone cannot see.
	abResponsesToolFails bool
	// abTruncated answers a tool-carrying /v1/responses with a reasoning item
	// and status "incomplete" instead of a function_call — the reasoning model
	// that spends its whole output budget thinking before the first call token.
	// The chat-side twin is finishReason: "length" with toolCallInResponse off.
	abTruncated bool
	// abTruncatedBelow truncates the same way, but only when the request's
	// max_output_tokens is under this — a reasoning model that needs more room
	// than the first attempt bought and calls fine once it has it. That is the
	// case the turn-1 retry exists for, and the only way to prove the retry ran.
	abTruncatedBelow int
	// onChat, when set, is handed every decoded chat request, so a test can
	// assert on the BODY the node produced rather than only on the verdict it
	// reached. Called under the fake's lock.
	onChat func(chatRequest)

	mu    sync.Mutex
	calls map[string]int

	srv *httptest.Server
}

func newFakeBackend(t *testing.T) *fakeBackend {
	t.Helper()
	f := &fakeBackend{t: t, apiRoot: "/v1", calls: map[string]int{}, abandoned: make(chan struct{})}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

// URL is the API root a well-configured operator would supply.
func (f *fakeBackend) URL() string { return f.srv.URL + f.apiRoot }

// HostURL is the bare host, i.e. the classic misconfiguration.
func (f *fakeBackend) HostURL() string { return f.srv.URL }

func (f *fakeBackend) callCount(path string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[path]
}

// wedgedNow counts this chat request and reports whether the backend has
// "stopped serving" by now — see wedgeAfterChats.
func (f *fakeBackend) wedgedNow(model string) bool {
	if f.wedgeAfterChats == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.chatsServed++
	if f.chatsServed <= f.wedgeAfterChats {
		return false
	}
	return f.wedgeAfterChatsFor == "" || f.wedgeAfterChatsFor == model
}

func (f *fakeBackend) noteEffort(tier string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.effortsSeen == nil {
		f.effortsSeen = map[string]bool{}
	}
	f.effortsSeen[tier] = true
}

// sawEffort reports whether the ladder actually asked about this tier — the
// difference between a verdict withheld and a request never sent.
func (f *fakeBackend) sawEffort(tier string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.effortsSeen[tier]
}

func (f *fakeBackend) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls[r.URL.Path]++
	f.mu.Unlock()

	// Native metadata endpoints live at the host root.
	switch r.URL.Path {
	case "/props":
		f.writeJSONOr404(w, f.props)
		return
	case "/api/v1/models":
		f.writeJSONOr404(w, f.lmStudio)
		return
	case "/api/tags":
		f.writeJSONOr404(w, f.ollamaTags)
		return
	case "/api/show":
		f.handleOllamaShow(w, r)
		return
	case "/version":
		f.writeJSONOr404(w, f.version)
		return
	case "/get_model_info":
		f.writeJSONOr404(w, f.sglangInfo)
		return
	case "/info":
		f.writeJSONOr404(w, f.tgiInfo)
		return
	}

	rest, ok := strings.CutPrefix(r.URL.Path, f.apiRoot)
	if !ok {
		http.NotFound(w, r)
		return
	}
	// Kronk's native surface hangs off the API ROOT, not the host root — so it
	// is resolved here, past the apiRoot cut, and a test can move the whole
	// backend under a path prefix to model a reverse-proxied Kronk.
	if strings.HasPrefix(rest, "/kronk/models/") {
		f.writeJSONOr404(w, f.kronkDetail) // per-model detail: context window
		return
	}
	switch rest {
	case "/kronk/models":
		f.writeJSONOr404(w, f.kronkModels)
		return
	case "/kronk/catalog":
		if f.kronkCatalog == nil {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		writeJSON(w, f.kronkCatalog)
		return
	}
	switch rest {
	case "/models":
		writeJSON(w, map[string]any{"object": "list", "data": f.models})
	case "/chat/completions":
		f.handleChat(w, r)
	case "/responses":
		// responsesStatus overrides the outcome so a test can distinguish a
		// conclusive "not implemented" from a failure that says nothing about
		// the route.
		if f.responsesStatus != 0 {
			http.Error(w, `{"error":{"message":"upstream unavailable"}}`, f.responsesStatus)
			return
		}
		if !f.hasResponses {
			http.NotFound(w, r)
			return
		}
		f.handleResponses(w, r)
	case "/embeddings":
		writeJSON(w, map[string]any{"object": "list", "data": []any{}})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeBackend) handleOllamaShow(w http.ResponseWriter, r *http.Request) {
	if f.ollamaShow == nil {
		http.NotFound(w, r)
		return
	}
	var req struct {
		Model string `json:"model"`
	}
	body, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(body, &req)
	detail, ok := f.ollamaShow[req.Model]
	if !ok {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, detail)
}

// chatRequest is the subset of an inbound chat body the fake reacts to.
type chatRequest struct {
	Model               string            `json:"model"`
	MaxTokens           uint64            `json:"max_tokens"`
	MaxCompletionTokens uint64            `json:"max_completion_tokens"`
	Temperature         *float64          `json:"temperature"`
	Stream              bool              `json:"stream"`
	StreamOptions       map[string]any    `json:"stream_options"`
	Tools               []json.RawMessage `json:"tools"`
	ToolChoice          json.RawMessage   `json:"tool_choice"`
	ReasoningEffort     string            `json:"reasoning_effort"`
	Messages            []struct {
		Role       string            `json:"role"`
		Content    json.RawMessage   `json:"content"`
		ToolCallID string            `json:"tool_call_id"`
		ToolCalls  []json.RawMessage `json:"tool_calls"`
	} `json:"messages"`
}

// outputBudget is whichever output cap the request carried, so a fake reacting
// to the budget works the same for a backend that renamed the field.
func (c chatRequest) outputBudget() uint64 {
	if c.MaxTokens > 0 {
		return c.MaxTokens
	}
	return c.MaxCompletionTokens
}

// forcesToolChoice reports tool_choice:"required".
func (c chatRequest) forcesToolChoice() bool {
	var s string
	return json.Unmarshal(c.ToolChoice, &s) == nil && s == "required"
}

// namesToolChoice reports the forced-FUNCTION shape, which is a different
// request from "required": one says call something, the other says call this.
// The name is returned, not just a boolean, so the fake can reject a
// tool_choice naming a function that isn't in tools[] the way every real
// backend does — otherwise a probe that asks for the wrong name looks fine.
func (c chatRequest) namesToolChoice() (string, bool) {
	var shaped struct {
		Type     string `json:"type"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if json.Unmarshal(c.ToolChoice, &shaped) != nil ||
		shaped.Type != "function" || shaped.Function.Name == "" {
		return "", false
	}
	return shaped.Function.Name, true
}

// offersTool reports whether tools[] contains a function by this name. vLLM,
// llama.cpp and OpenAI all 400 when tool_choice names one that isn't offered.
func (c chatRequest) offersTool(name string) bool {
	for _, raw := range c.Tools {
		var t struct {
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if json.Unmarshal(raw, &t) == nil && t.Function.Name == name {
			return true
		}
	}
	return false
}

// hasToolResult reports whether a tool result has been fed back, i.e. this is
// the second turn of the A/B conversation.
func (c chatRequest) hasToolResult() bool {
	for _, m := range c.Messages {
		if m.Role == "tool" {
			return true
		}
	}
	return false
}

// imageParts counts image content parts across every message.
func (c chatRequest) imageParts() int {
	n := 0
	for _, m := range c.Messages {
		var parts []struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(m.Content, &parts) != nil {
			continue
		}
		for _, p := range parts {
			if p.Type == "image_url" {
				n++
			}
		}
	}
	return n
}

// smallestImageBytes returns the decoded byte length of the smallest image
// content part in the request, or 0 when it carries none. A stand-in for the
// dimension check a real vision backend performs.
func (c chatRequest) smallestImageBytes() int {
	smallest := 0
	for _, m := range c.Messages {
		var parts []struct {
			Type     string `json:"type"`
			ImageURL struct {
				URL string `json:"url"`
			} `json:"image_url"`
		}
		if json.Unmarshal(m.Content, &parts) != nil {
			continue
		}
		for _, p := range parts {
			if p.Type != "image_url" {
				continue
			}
			_, b64, ok := strings.Cut(p.ImageURL.URL, ",")
			if !ok {
				continue
			}
			raw, err := base64.StdEncoding.DecodeString(b64)
			if err != nil {
				continue
			}
			if smallest == 0 || len(raw) < smallest {
				smallest = len(raw)
			}
		}
	}
	return smallest
}

// minImageBytes is the threshold rejectSmallImages enforces. The 1×1 probe
// pixel is 70 bytes; the 32×32 checkerboard is 106.
const minImageBytes = 90

func (f *fakeBackend) handleChat(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req chatRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "malformed request")
		return
	}
	if f.onChat != nil {
		f.mu.Lock()
		f.onChat(req)
		f.mu.Unlock()
	}
	for k, v := range f.chatHeader[req.Model] {
		w.Header()[k] = v
	}
	if f.chatFails {
		writeErr(w, http.StatusUnauthorized, "invalid api key")
		return
	}
	if f.chatServerError || (f.chatServerErrorFor != "" && req.Model == f.chatServerErrorFor) {
		writeHTML500(w)
		return
	}
	if f.wedgedNow(req.Model) {
		if f.wedgeHangsUpFor[req.Model] {
			f.hangUp(w)
			return
		}
		writeHTML500(w)
		return
	}
	if len(req.Tools) > 0 && f.toolHTML500 {
		writeHTML500(w)
		return
	}

	// The request-shape rejections come first: OpenAI's reasoning models refuse
	// the field outright, before looking at anything else in the body.
	if f.rejectMaxTokens && req.MaxTokens > 0 {
		writeErr(w, http.StatusBadRequest,
			"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.")
		return
	}
	if f.rejectTemperature && req.Temperature != nil {
		writeErr(w, http.StatusBadRequest,
			"Unsupported value: 'temperature' does not support 0 with this model. Only the default (1) is supported.")
		return
	}
	if f.maxOutputTokenCeil > 0 && req.outputBudget() > f.maxOutputTokenCeil {
		if f.maxOutputRejectsInBand && req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			writeSSE(w, map[string]any{"error": map[string]any{
				"message": fmt.Sprintf("This model's maximum context length is %d tokens. However, you requested %d tokens.",
					f.maxOutputTokenCeil, req.outputBudget()+8),
				"type": "BadRequestError", "code": 400,
			}})
			return
		}
		if f.maxOutputRejectsWithContextLen {
			// vLLM/SGLang verbatim: names the context length, echoes the absurd
			// request, and breaks it down into prompt + completion.
			writeErr(w, http.StatusBadRequest, fmt.Sprintf(
				"This model's maximum context length is %d tokens. However, you requested %d tokens (8 in the messages, %d in the completion). Please reduce the length of the messages or completion.",
				f.maxOutputTokenCeil, req.outputBudget()+8, req.outputBudget()))
			return
		}
		writeErr(w, http.StatusBadRequest,
			fmt.Sprintf("max_tokens must be at most %d", f.maxOutputTokenCeil))
		return
	}
	if imgs := req.imageParts(); imgs > 0 {
		if f.rejectImages {
			msg := f.rejectImageMessage
			if msg == "" {
				msg = "This model does not support image input"
			}
			writeErr(w, http.StatusBadRequest, msg)
			return
		}
		if f.rejectSmallImages && req.smallestImageBytes() < minImageBytes {
			writeErr(w, http.StatusBadRequest,
				"Invalid image: image dimensions are below the minimum supported size")
			return
		}
		if f.imageLimit > 0 && imgs > f.imageLimit {
			writeErr(w, http.StatusBadRequest,
				fmt.Sprintf("At most %d image(s) may be provided in one prompt.", f.imageLimit))
			return
		}
	}
	if len(req.Tools) > 0 && f.toolTransientBudget > 0 {
		f.mu.Lock()
		transient := f.toolTransientSeen < f.toolTransientBudget
		if transient {
			f.toolTransientSeen++
		}
		f.mu.Unlock()
		if transient {
			writeErr(w, http.StatusServiceUnavailable, "server overloaded, retry later")
			return
		}
	}
	if len(req.Tools) > 0 && f.rejectTools {
		writeErr(w, http.StatusBadRequest, "tool calling is not enabled on this server")
		return
	}
	if f.rejectForcedToolChoice && req.forcesToolChoice() {
		writeErr(w, http.StatusBadRequest, `tool_choice "required" is not supported by this server`)
		return
	}
	if name, named := req.namesToolChoice(); named {
		// Every real backend refuses a tool_choice naming a function it wasn't
		// offered. Unconditional, not a knob: a probe that asks for the wrong
		// name is a bug on every backend, so no fixture should tolerate it.
		if !req.offersTool(name) {
			writeErr(w, http.StatusBadRequest,
				fmt.Sprintf("tool_choice names %q, which is not in tools[]", name))
			return
		}
		if f.rejectNamedToolChoice {
			writeErr(w, http.StatusBadRequest, "tool_choice with a named function is not supported by this server")
			return
		}
		if f.truncateNamedToolChoice {
			writeJSON(w, map[string]any{
				"id": "chatcmpl-probe", "object": "chat.completion", "model": req.Model,
				"choices": []any{map[string]any{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": "", "reasoning_content": "picking arguments"},
					"finish_reason": "length",
				}},
				"usage": f.usage(),
			})
			return
		}
	}
	if req.ReasoningEffort != "" {
		f.noteEffort(req.ReasoningEffort)
		if f.rejectReasoning {
			writeErr(w, http.StatusBadRequest, "unrecognized request argument supplied: reasoning_effort")
			return
		}
		if f.effortServerErrorAll ||
			(f.effortServerError != "" && req.ReasoningEffort == f.effortServerError) {
			writeHTML500(w)
			return
		}
		if f.reasoningEfforts != nil && !f.reasoningEfforts[req.ReasoningEffort] {
			writeErr(w, http.StatusBadRequest,
				fmt.Sprintf("reasoning_effort %q is not supported", req.ReasoningEffort))
			return
		}
	}
	if req.StreamOptions != nil && f.rejectStreamOptions {
		writeErr(w, http.StatusBadRequest, "unknown field: stream_options")
		return
	}

	if req.Stream {
		if f.clampsAbsurdMaxTokens && req.outputBudget() >= absurdOutputBudget {
			f.writeChatStreamGenerating(w, r)
			return
		}
		f.writeChatStream(w, req)
		return
	}

	msg := map[string]any{"role": "assistant", "content": "ok"}
	// A reasoning model spends its budget thinking before the first call token.
	// Under the cap it returns finish_reason "length" with nothing but reasoning
	// — which is a statement about the budget, not about tool calling.
	if f.thinksBeforeCallingTokens > 0 && len(req.Tools) > 0 &&
		req.outputBudget() < f.thinksBeforeCallingTokens {
		writeJSON(w, map[string]any{
			"id": "chatcmpl-probe", "object": "chat.completion", "model": req.Model,
			"choices": []any{map[string]any{
				"index":         0,
				"message":       map[string]any{"role": "assistant", "content": "", "reasoning_content": "still deciding which parameter"},
				"finish_reason": "length",
			}},
			"usage": f.usage(),
		})
		return
	}
	if len(req.Tools) > 0 && f.honorsOnlyNamedToolChoice && !req.hasToolResult() {
		if _, named := req.namesToolChoice(); named {
			msg["tool_calls"] = []any{map[string]any{
				"id": "call_1", "type": "function",
				"function": map[string]any{"name": toolNameOf(req), "arguments": `{"value":"x"}`},
			}}
			msg["content"] = nil
		}
	} else if len(req.Tools) > 0 && f.toolCallInResponse && !req.hasToolResult() {
		msg["tool_calls"] = []any{map[string]any{
			"id": "call_1", "type": "function",
			"function": map[string]any{"name": toolNameOf(req), "arguments": `{"value":"x"}`},
		}}
		msg["content"] = nil
	} else if len(req.Tools) > 0 && f.leakToolCallMarkup && !req.hasToolResult() {
		msg["content"] = "<tool_call>" + toolNameOf(req) +
			"<arg_key>value</arg_key><arg_value>x</arg_value></tool_call>"
	}
	usage := f.usage()
	if (req.ReasoningEffort != "" && f.emitReasoning) ||
		(f.emitReasoningAlways && req.outputBudget() >= f.reasoningMinTokens) {
		if f.emitReasoningTokens {
			usage["completion_tokens_details"] = map[string]any{"reasoning_tokens": 42}
		} else {
			msg["reasoning_content"] = "thinking about it"
		}
	}
	writeJSON(w, map[string]any{
		"id":      "chatcmpl-probe",
		"object":  "chat.completion",
		"model":   req.Model,
		"choices": []any{map[string]any{"index": 0, "message": msg, "finish_reason": f.chatFinishReason()}},
		"usage":   usage,
	})
}

func (f *fakeBackend) chatFinishReason() string {
	if f.finishReason != "" {
		return f.finishReason
	}
	return "stop"
}

// toolNameOf echoes back the name of the first offered tool, so a fake tool
// call always matches the tool the caller actually asked about.
func toolNameOf(req chatRequest) string {
	if len(req.Tools) == 0 {
		return "zs_probe_echo"
	}
	var t struct {
		Name     string `json:"name"`
		Function struct {
			Name string `json:"name"`
		} `json:"function"`
	}
	if json.Unmarshal(req.Tools[0], &t) != nil {
		return "zs_probe_echo"
	}
	if t.Function.Name != "" {
		return t.Function.Name
	}
	if t.Name != "" {
		return t.Name
	}
	return "zs_probe_echo"
}

func (f *fakeBackend) usage() map[string]any {
	u := map[string]any{"prompt_tokens": 7, "completion_tokens": 1, "total_tokens": 8}
	if f.reportCachedTokens {
		u["prompt_tokens_details"] = map[string]any{"cached_tokens": 4}
	}
	return u
}

const (
	// absurdOutputBudget is the threshold at which clampsAbsurdMaxTokens
	// engages. The max-output probe asks for 1<<30; every other probe asks for
	// ≤ a few hundred, so scoping on the budget keeps this fixture from
	// perturbing the endpoint matrix and the rest of the capability suite.
	absurdOutputBudget = 1 << 20
	// primerChunks is how many content chunks writeChatStreamGenerating emits up
	// front — enough bytes (~208 each) that a peeking reader's small limit is
	// satisfied without blocking, so it reaches its Close.
	primerChunks = 8
	// hangupWait bounds how long the handler waits to observe the client
	// leaving. Only a probe that did NOT hang up ever burns it.
	hangupWait = 2 * time.Second
)

// writeChatStreamGenerating stands in for a backend that CLAMPS an absurd
// max_tokens instead of rejecting it: it really does start generating a
// full-length completion, so the max-output probe must abandon the stream rather
// than read (and, on a metered gateway, pay for) all of it.
//
// It primes the stream and then BLOCKS on the client going away, rather than
// racing it with a fixed number of chunks. That race is unwinnable in both
// directions on loopback: write enough bytes and a full reader trips
// maxProbeBody and closes too (making the assertion vacuous), write few enough
// and the kernel socket buffer swallows them all before the FIN is observed.
// Waiting inverts it into a clean signal — a probe that is still reading gets no
// more data and never closes, so the wait times out and `abandoned` stays open.
func (f *fakeBackend) writeChatStreamGenerating(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)
	chunk := map[string]any{
		"id": "chatcmpl-probe", "object": "chat.completion.chunk",
		"choices": []any{map[string]any{
			"index": 0, "delta": map[string]any{"content": strings.Repeat("token ", 16)},
		}},
	}
	for i := 0; i < primerChunks; i++ {
		writeSSE(w, chunk)
		if flusher != nil {
			flusher.Flush()
		}
	}
	select {
	case <-r.Context().Done():
		f.abandonedOnce.Do(func() { close(f.abandoned) })
	case <-time.After(hangupWait):
	}
}

// awaitStreamAbandoned reports whether the client hung up mid-stream, waiting up
// to hangupWait for the server to observe it. The wait is the point: the client
// closes its side and the handler's context cancellation lands asynchronously,
// so reading a flag the moment Interrogate returns is a race the assertion loses
// even when the probe behaved correctly.
func (f *fakeBackend) awaitStreamAbandoned() bool {
	select {
	case <-f.abandoned:
		return true
	case <-time.After(hangupWait):
		return false
	}
}

func (f *fakeBackend) writeChatStream(w http.ResponseWriter, req chatRequest) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	writeSSE(w, map[string]any{
		"id": "chatcmpl-probe", "object": "chat.completion.chunk", "model": req.Model,
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "ok"}}},
	})
	if !f.streamOmitsUsage {
		writeSSE(w, map[string]any{
			"id": "chatcmpl-probe", "object": "chat.completion.chunk", "model": req.Model,
			"choices": []any{}, "usage": f.usage(),
		})
	}
	fmt.Fprint(w, "data: [DONE]\n\n")
}

func (f *fakeBackend) handleResponses(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	var req struct {
		Model           string            `json:"model"`
		Stream          bool              `json:"stream"`
		Tools           []json.RawMessage `json:"tools"`
		MaxOutputTokens int               `json:"max_output_tokens"`
		Input           []struct {
			Type string `json:"type"`
			Name string `json:"name"`
		} `json:"input"`
	}
	_ = json.Unmarshal(body, &req)
	if f.responsesMissingFor[req.Model] {
		http.NotFound(w, r)
		return
	}
	// The boot check's zero-token body carries no input; the endpoint
	// matrix's representative probe does.
	if f.responsesFailWithInput[req.Model] && bytes.Contains(body, []byte(`"input"`)) {
		writeErr(w, http.StatusInternalServerError, "upstream exploded")
		return
	}

	if len(req.Tools) > 0 {
		if f.abResponsesToolFails {
			writeErr(w, http.StatusBadRequest, "tools are not supported on this endpoint")
			return
		}
		if f.abTruncated || (f.abTruncatedBelow > 0 && req.MaxOutputTokens < f.abTruncatedBelow) {
			writeJSON(w, map[string]any{
				"id": "resp_probe", "object": "response", "model": req.Model,
				"status":             "incomplete",
				"incomplete_details": map[string]any{"reason": "max_output_tokens"},
				"output": []any{map[string]any{
					"type": "reasoning", "id": "rs_1", "summary": []any{},
				}},
				"usage": map[string]any{"input_tokens": 7, "output_tokens": abMaxOutputTokens},
			})
			return
		}
		if f.abToolCall {
			f.writeResponsesTurn(w, req.Model, hasFunctionCallOutput(req.Input))
			return
		}
	}

	if req.Stream {
		if f.responsesStreamFails {
			writeErr(w, http.StatusBadRequest, "streaming is not supported on this endpoint")
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		writeSSE(w, map[string]any{"type": "response.output_text.delta", "delta": "ok"})
		writeSSE(w, map[string]any{
			"type":     "response.completed",
			"response": map[string]any{"usage": map[string]any{"input_tokens": 7, "output_tokens": 1}},
		})
		return
	}
	writeJSON(w, map[string]any{
		"id": "resp_probe", "object": "response", "model": req.Model,
		"output": []any{}, "usage": map[string]any{"input_tokens": 7, "output_tokens": 1},
	})
}

// writeResponsesTurn emits a Responses-shaped turn: a function_call on the
// first pass, a text answer once the tool result has come back.
func (f *fakeBackend) writeResponsesTurn(w http.ResponseWriter, model string, answered bool) {
	var output []any
	if answered {
		output = []any{map[string]any{
			"type": "message", "id": "msg_1", "role": "assistant", "status": "completed",
			"content": []any{map[string]any{"type": "output_text", "text": "It is 18C and cloudy."}},
		}}
	} else {
		output = []any{map[string]any{
			"type": "function_call", "id": "fc_1", "call_id": "call_1",
			"name": "zs_probe_weather", "arguments": `{"city":"Paris"}`, "status": "completed",
		}}
	}
	writeJSON(w, map[string]any{
		"id": "resp_probe", "object": "response", "model": model, "status": "completed",
		"output": output,
		"usage":  map[string]any{"input_tokens": 7, "output_tokens": 5},
	})
}

// hasFunctionCallOutput reports whether the caller already fed a tool result
// back, which is what distinguishes turn 2 from turn 1.
func hasFunctionCallOutput(input []struct {
	Type string `json:"type"`
	Name string `json:"name"`
}) bool {
	for _, i := range input {
		if i.Type == "function_call_output" {
			return true
		}
	}
	return false
}

func (f *fakeBackend) writeJSONOr404(w http.ResponseWriter, payload map[string]any) {
	if payload == nil {
		http.NotFound(w, nil2Req(w))
		return
	}
	writeJSON(w, payload)
}

// nil2Req exists because http.NotFound wants a *Request it never reads for
// the 404 path; passing a zero-value request keeps the helper one-line.
func nil2Req(http.ResponseWriter) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://x/", nil)
	return r
}

func writeJSON(w http.ResponseWriter, payload any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(payload)
}

func writeSSE(w http.ResponseWriter, payload any) {
	data, _ := json.Marshal(payload)
	fmt.Fprintf(w, "data: %s\n\n", data)
}

// hangUp kills the connection without answering at all. Every other failure
// knob in this file writes a RESPONSE, so this is the only one that reaches the
// probe as res.Err != nil — a crashed runtime, an OOM-killed worker, or a proxy
// dropping the socket. Hijack-and-close rather than a stall, so a test costs
// nothing instead of waiting out the 30s probe timeout to observe the same
// transport error.
func (f *fakeBackend) hangUp(w http.ResponseWriter) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		f.t.Errorf("fake backend: ResponseWriter is not a Hijacker; httptest serves HTTP/1.1, so this cannot be reached")
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		f.t.Errorf("fake backend: hijack failed: %v", err)
		return
	}
	_ = conn.Close()
}

// writeHTML500 emulates a reverse-proxy / crashed-runtime error page: an HTML
// body with a 500 status, exactly the shape LM Studio returns when a model
// can't handle a request.
func writeHTML500(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write([]byte("<!DOCTYPE html>\n<html><head><title>Error</title></head>" +
		"<body><pre>Internal Server Error</pre></body></html>\n"))
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{"message": msg, "type": "invalid_request_error"},
	})
}

// --- runtime presets -------------------------------------------------------

// vLLMBackend serves one model with the max_model_len decoration and a
// /version endpoint, and has no native /v1/responses.
func vLLMBackend(t *testing.T, modelID string, maxLen uint64) *fakeBackend {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": modelID, "object": "model", "max_model_len": maxLen, "owned_by": "vllm"}}
	f.version = map[string]any{"version": "0.11.0"}
	return f
}

// llamaCppBackend serves llama-server's shape: /props with n_ctx and
// total_slots, /v1/models carrying meta.n_ctx_train, no /v1/responses.
func llamaCppBackend(t *testing.T, modelID string, nCtx uint64, slots int, vision bool) *fakeBackend {
	f := newFakeBackend(t)
	f.models = []map[string]any{{
		"id": modelID, "object": "model",
		"meta": map[string]any{"n_ctx_train": nCtx * 2},
	}}
	f.props = map[string]any{
		"default_generation_settings": map[string]any{"n_ctx": nCtx},
		"total_slots":                 slots,
		"build_info":                  "b4321",
		"modalities":                  map[string]any{"vision": vision},
	}
	return f
}

// kronkBackend serves Kronk's shape up to v1.31.3: bare GGUF file stems on
// /v1/models, with the models-directory layout (owned_by + model_family) and the
// capability flags only on the native /v1/kronk/* surface.
//
// admission is the model_config.admission-capacity to publish; 0 omits the key
// entirely, standing in for a Kronk build predating it.
func kronkBackend(t *testing.T, modelID, ownedBy, modelFamily string, ctxWin, admission uint64) *fakeBackend {
	return kronkBackendWithServedID(t, modelID, modelID, ownedBy, modelFamily, ctxWin, admission)
}

// kronkCanonicalBackend serves Kronk's shape from v1.31.4 on, where both the
// OpenAI list and the native list report the canonical "<org>/<file stem>".
//
// It exists alongside kronkBackend rather than replacing it because an operator
// upgrades Kronk on their own schedule, so both id shapes are live shapes and
// the wire carries no version to branch on.
func kronkCanonicalBackend(t *testing.T, modelID, ownedBy, modelFamily string, ctxWin, admission uint64) *fakeBackend {
	return kronkBackendWithServedID(t, ownedBy+"/"+modelID, modelID, ownedBy, modelFamily, ctxWin, admission)
}

// kronkBackendWithServedID builds the fake from the two ids that differ between
// eras: servedID is what the model lists report, catalogModelID is the file stem
// the catalog key is built from (always the stem, in both eras).
func kronkBackendWithServedID(t *testing.T, servedID, catalogModelID, ownedBy, modelFamily string, ctxWin, admission uint64) *fakeBackend {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": servedID, "object": "model", "owned_by": ownedBy}}
	f.kronkModels = map[string]any{"object": "list", "data": []any{map[string]any{
		"id": servedID, "object": "model", "owned_by": ownedBy,
		"model_family": modelFamily, "validated": true,
	}}}
	f.kronkCatalog = []any{map[string]any{
		"id": ownedBy + "/" + catalogModelID, "owned_by": ownedBy, "model_family": modelFamily,
		"revision": "main", "downloaded": true, "validated": true,
		"capabilities": map[string]any{
			"endpoint": "chat_completion", "streaming": true, "tooling": true, "reasoning": true,
		},
	}}
	modelConfig := map[string]any{"context-window": ctxWin}
	if admission > 0 {
		modelConfig["nseq-max"] = admission / 2
		modelConfig["queue-depth"] = 2
		modelConfig["admission-capacity"] = admission
	}
	f.kronkDetail = map[string]any{"model_config": modelConfig}
	f.hasResponses = true
	return f
}

// lmStudioBackend serves LM Studio's native /api/v1/models alongside the
// OpenAI surface, and implements /v1/responses natively.
func lmStudioBackend(t *testing.T, modelID string, ctxLen uint64) *fakeBackend {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": modelID, "object": "model"}}
	f.lmStudio = map[string]any{"models": []any{map[string]any{
		"key":                modelID,
		"type":               "llm",
		"max_context_length": ctxLen,
		"quantization":       map[string]any{"name": "Q4_K_M", "bits_per_weight": 4},
		"params_string":      "7B",
		"capabilities":       map[string]any{"tool_use": true, "vision": false},
	}}}
	f.hasResponses = true
	return f
}

// ollamaBackend serves Ollama's native /api/tags + /api/show with a
// capability list, plus the OpenAI-compatible surface under /v1.
func ollamaBackend(t *testing.T, modelID string, caps []string, ctxLen uint64) *fakeBackend {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": modelID, "object": "model"}}
	f.ollamaTags = map[string]any{"models": []any{map[string]any{"model": modelID, "name": modelID}}}
	f.ollamaShow = map[string]map[string]any{modelID: {
		"capabilities": caps,
		"details": map[string]any{
			"family": "qwen3", "parameter_size": "8.2B", "quantization_level": "Q4_K_M",
		},
		"model_info": map[string]any{"qwen3.context_length": ctxLen},
	}}
	return f
}
