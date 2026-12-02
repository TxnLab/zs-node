/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package responsestochat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Emit is the callback the StreamTranslator invokes for each Responses-shaped
// SSE data payload it produces. Mirrors the FrameEmitter shape used by
// llm.Provider so adapters can pass the handler's emit straight through.
type Emit func(frame []byte) error

// StreamTranslator converts an /v1/chat/completions SSE stream into the
// /v1/responses event sequence. One translator handles one stream end-to-end:
// callers feed it chat frames via Translate and call Finish on stream end so
// it can flush response.output_item.done + response.completed.
//
// Behavior summary:
//   - Lazily emits response.created + response.in_progress on the first chat
//     frame so the downstream id/model are populated authoritatively.
//   - Tracks one assistant message item and any number of function_call items
//     (indexed by the chat delta's tool_calls[].index). Items are emitted in
//     the order their first content fragment arrives.
//   - Swallows the chat usage chunk and [DONE] sentinel — usage is folded
//     into the terminal response.completed event in Responses field names so
//     extractResponsesUsage finds it; [DONE] is a chat-only convention.
//   - On a chat error frame (top-level "error" object), passes it through
//     unchanged. The handler's runStream surfaces upstream errors in chat-
//     error shape regardless of endpoint kind, so consistency wins.
type StreamTranslator struct {
	seqNum int
	// itemIDSeed seeds unique-within-response item ids (msg_…, fc_…_N).
	// It is NOT exposed as the top-level response.id — see responseObject
	// for why translated streams emit an empty id.
	itemIDSeed string
	model      string
	createdAt  int64
	headerSent bool

	reasoning *streamItem
	msg       *streamItem
	toolCalls map[int]*streamItem
	items     []*streamItem

	finalUsage   *responsesUsage
	finishReason string
	completed    bool
}

type streamItem struct {
	kind      string // "message" or "function_call"
	id        string
	outputIdx int
	started   bool

	text strings.Builder

	callID string
	name   string
	args   strings.Builder
	// extra is the opaque extra_content captured from whichever tool_call
	// delta first carried it — surfaced back to the client so it can echo
	// e.g. Gemini's thought_signature on the next turn.
	extra json.RawMessage
}

type responsesUsage struct {
	InputTokens         uint64               `json:"input_tokens"`
	OutputTokens        uint64               `json:"output_tokens"`
	TotalTokens         uint64               `json:"total_tokens"`
	InputTokensDetails  *inputTokensDetails  `json:"input_tokens_details,omitempty"`
	OutputTokensDetails *outputTokensDetails `json:"output_tokens_details,omitempty"`
}

type inputTokensDetails struct {
	CachedTokens uint64 `json:"cached_tokens"`
}

type outputTokensDetails struct {
	ReasoningTokens uint64 `json:"reasoning_tokens"`
}

// NewStreamTranslator constructs a translator with empty state. One per
// stream — do not reuse across requests.
func NewStreamTranslator() *StreamTranslator {
	return &StreamTranslator{toolCalls: make(map[int]*streamItem)}
}

// Translate consumes one chat-completions SSE data payload and emits zero or
// more Responses-shaped frames via emit. Empty inputs and the [DONE] sentinel
// are silently swallowed.
func (t *StreamTranslator) Translate(frame []byte, emit Emit) error {
	if len(frame) == 0 {
		return nil
	}
	if isDoneSentinel(frame) {
		return nil
	}

	if isJSONErrorFrame(frame) {
		return emit(frame)
	}

	var chunk chatStreamChunk
	if err := json.Unmarshal(frame, &chunk); err != nil {
		return fmt.Errorf("chat stream: decode chunk: %w", err)
	}

	if !t.headerSent {
		t.itemIDSeed = responseIDFromChatID(chunk.ID)
		t.model = chunk.Model
		t.createdAt = chunk.Created
		if err := t.emitCreated(emit); err != nil {
			return err
		}
		if err := t.emitInProgress(emit); err != nil {
			return err
		}
		t.headerSent = true
	}

	// Capture the authoritative usage for the terminal response.completed.
	// OpenAI emits it on a standalone chunk with empty `choices`; GLM/z.ai
	// bundle it onto the final content chunk (non-empty `choices` +
	// `finish_reason`). Accept either, but ignore a mid-stream chunk that
	// carries a partial usage object without a finish_reason. The standalone
	// usage-only chunk is swallowed (a Responses-API client expects usage
	// inside response.completed, not as a standalone event); a combined
	// content+usage chunk falls through so its content/finish_reason still
	// translate.
	if chunk.Usage != nil && (len(chunk.Choices) == 0 || chunkHasFinishReason(chunk.Choices)) {
		t.finalUsage = &responsesUsage{
			InputTokens:  chunk.Usage.PromptTokens,
			OutputTokens: chunk.Usage.outputTokens(),
			TotalTokens:  chunk.Usage.TotalTokens,
		}
		if cached := chunk.Usage.cachedTokens(); cached > 0 {
			t.finalUsage.InputTokensDetails = &inputTokensDetails{
				CachedTokens: cached,
			}
		}
		if reasoning := chunk.Usage.reasoningTokens(); reasoning > 0 {
			t.finalUsage.OutputTokensDetails = &outputTokensDetails{
				ReasoningTokens: reasoning,
			}
		}
		if len(chunk.Choices) == 0 {
			return nil
		}
	}

	for _, ch := range chunk.Choices {
		if err := t.handleChoice(ch, emit); err != nil {
			return err
		}
		if ch.FinishReason != "" {
			t.finishReason = ch.FinishReason
		}
	}
	return nil
}

// Finish flushes any open items and emits the terminal response.completed
// event. Idempotent — repeated calls after the first are no-ops, so callers
// can safely pair Translate-of-[DONE] with an unconditional Finish.
func (t *StreamTranslator) Finish(emit Emit) error {
	if t.completed {
		return nil
	}
	if !t.headerSent {
		// Stream ended before any chat frames arrived. Synthesize a
		// minimal response.created so a Responses client doesn't see a
		// totally empty stream — better than leaving them hanging.
		t.itemIDSeed = "synthetic"
		if err := t.emitCreated(emit); err != nil {
			return err
		}
		if err := t.emitInProgress(emit); err != nil {
			return err
		}
		t.headerSent = true
	}

	for _, item := range t.items {
		if err := t.closeItem(item, emit); err != nil {
			return err
		}
	}

	if err := t.emitCompleted(emit); err != nil {
		return err
	}
	t.completed = true
	return nil
}

func (t *StreamTranslator) handleChoice(ch chatStreamChoice, emit Emit) error {
	// Reasoning arrives before visible content on a thinking model, so handle
	// it first: the reasoning item then takes the lower output index, matching
	// native Responses ordering (reasoning item, then message).
	if delta := reasoningText(ch.Delta.ReasoningContent, ch.Delta.Reasoning); delta != "" {
		if err := t.handleReasoningDelta(delta, emit); err != nil {
			return err
		}
	}
	if len(ch.Delta.Content) > 0 {
		if err := t.handleContentDelta(ch.Delta.Content, emit); err != nil {
			return err
		}
	}
	for _, tc := range ch.Delta.ToolCalls {
		if err := t.handleToolCallDelta(tc, emit); err != nil {
			return err
		}
	}
	return nil
}

func (t *StreamTranslator) handleReasoningDelta(text string, emit Emit) error {
	if t.reasoning == nil {
		t.reasoning = &streamItem{
			kind:      "reasoning",
			id:        reasoningItemID(t.itemIDSeed),
			outputIdx: len(t.items),
		}
		t.items = append(t.items, t.reasoning)
	}
	if !t.reasoning.started {
		if err := t.emitReasoningItemAdded(t.reasoning, emit); err != nil {
			return err
		}
		t.reasoning.started = true
	}
	t.reasoning.text.WriteString(text)
	return t.emitReasoningDelta(t.reasoning, text, emit)
}

func (t *StreamTranslator) handleContentDelta(text string, emit Emit) error {
	if t.msg == nil {
		t.msg = &streamItem{
			kind:      "message",
			id:        messageItemID(t.itemIDSeed),
			outputIdx: len(t.items),
		}
		t.items = append(t.items, t.msg)
	}
	if !t.msg.started {
		if err := t.emitMessageItemAdded(t.msg, emit); err != nil {
			return err
		}
		t.msg.started = true
	}
	t.msg.text.WriteString(text)
	return t.emitTextDelta(t.msg, text, emit)
}

func (t *StreamTranslator) handleToolCallDelta(delta chatToolCallDelta, emit Emit) error {
	idx := delta.Index
	item, ok := t.toolCalls[idx]
	if !ok {
		item = &streamItem{
			kind:      "function_call",
			outputIdx: len(t.items),
		}
		t.toolCalls[idx] = item
		t.items = append(t.items, item)
	}
	if delta.ID != "" {
		item.callID = delta.ID
	}
	if delta.Function.Name != "" {
		item.name = delta.Function.Name
	}
	// First-non-empty wins: the signature may ride a different delta than
	// the name/args for this tool_call index.
	if len(item.extra) == 0 && len(delta.ExtraContent) > 0 {
		item.extra = delta.ExtraContent
	}

	// Emit output_item.added once we have enough state (call_id + name) to
	// describe the function call. OpenAI surfaces these on the first chunk
	// of a tool call; if the upstream omits them, fall back to the
	// translator-generated id.
	if !item.started && item.name != "" {
		if item.id == "" {
			item.id = functionCallItemID(t.itemIDSeed, idx)
		}
		if err := t.emitFunctionCallItemAdded(item, emit); err != nil {
			return err
		}
		item.started = true
	}

	if delta.Function.Arguments != "" {
		item.args.WriteString(delta.Function.Arguments)
		if item.started {
			if err := t.emitFunctionCallArgsDelta(item, delta.Function.Arguments, emit); err != nil {
				return err
			}
		}
	}
	return nil
}

func (t *StreamTranslator) closeItem(item *streamItem, emit Emit) error {
	if !item.started {
		// Item has no content (or never received a name/call_id for a
		// tool call); skipping the close events keeps the Responses
		// stream coherent.
		return nil
	}
	switch item.kind {
	case "reasoning":
		if err := t.emitReasoningTextDone(item, emit); err != nil {
			return err
		}
		return t.emitReasoningItemDone(item, emit)
	case "message":
		if err := t.emitTextDone(item, emit); err != nil {
			return err
		}
		return t.emitMessageItemDone(item, emit)
	case "function_call":
		if err := t.emitFunctionCallArgsDone(item, emit); err != nil {
			return err
		}
		return t.emitFunctionCallItemDone(item, emit)
	}
	return nil
}

// ---- frame builders ----

func (t *StreamTranslator) nextSeq() int {
	t.seqNum++
	return t.seqNum - 1
}

func (t *StreamTranslator) responseObject(status string, includeOutputs, includeUsage bool) map[string]any {
	// id is deliberately empty: this stream was synthesized from a
	// stateless chat completion, so the upstream has no session for the
	// client to resume via previous_response_id. Emitting a real-looking
	// id would lure clients into pinning the next turn to it; the
	// translator strips previous_response_id before forwarding (see
	// responsesOnlyFields in request.go), so the upstream would silently
	// lose all prior context.
	resp := map[string]any{
		"id":         "",
		"object":     "response",
		"created_at": t.createdAt,
		"status":     status,
		"model":      t.model,
	}
	if includeOutputs {
		out := make([]map[string]any, 0, len(t.items))
		for _, item := range t.items {
			if !item.started {
				continue
			}
			out = append(out, t.itemSnapshot(item, "completed"))
		}
		resp["output"] = out
	} else {
		resp["output"] = []any{}
	}
	if includeUsage && t.finalUsage != nil {
		resp["usage"] = t.finalUsage
	} else if includeUsage {
		resp["usage"] = nil
	}
	return resp
}

func (t *StreamTranslator) itemSnapshot(item *streamItem, status string) map[string]any {
	switch item.kind {
	case "reasoning":
		// Raw CoT lands in the reasoning item's `content` array (a
		// reasoning_text part), leaving `summary` empty — the upstream sends
		// full reasoning tokens, not the model-authored summaries that the
		// reasoning_summary_text events carry. Mirrors how the message case
		// emits its content part with the accumulated text (empty on `added`).
		return map[string]any{
			"type":    "reasoning",
			"id":      item.id,
			"status":  status,
			"summary": []any{},
			"content": []map[string]any{
				{"type": "reasoning_text", "text": item.text.String()},
			},
		}
	case "message":
		content := []map[string]any{
			{
				"type":        "output_text",
				"text":        item.text.String(),
				"annotations": []any{},
			},
		}
		return map[string]any{
			"type":    "message",
			"id":      item.id,
			"status":  status,
			"role":    "assistant",
			"content": content,
		}
	case "function_call":
		snap := map[string]any{
			"type":      "function_call",
			"id":        item.id,
			"call_id":   item.callID,
			"name":      item.name,
			"arguments": item.args.String(),
			"status":    status,
		}
		// Surface opaque per-call state (Gemini's thought_signature) so a
		// Responses-ingress client can echo it next turn; the terminal
		// snapshots (output_item.done / response.completed) are authoritative.
		if len(item.extra) > 0 {
			snap["extra_content"] = item.extra
		}
		return snap
	}
	return nil
}

func (t *StreamTranslator) emitCreated(emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.created",
		"sequence_number": t.nextSeq(),
		"response":        t.responseObject("in_progress", false, true),
	})
}

func (t *StreamTranslator) emitInProgress(emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.in_progress",
		"sequence_number": t.nextSeq(),
		"response":        t.responseObject("in_progress", false, true),
	})
}

func (t *StreamTranslator) emitReasoningItemAdded(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.added",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "in_progress"),
	})
}

func (t *StreamTranslator) emitReasoningDelta(item *streamItem, delta string, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.reasoning_text.delta",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"content_index":   0,
		"delta":           delta,
	})
}

func (t *StreamTranslator) emitReasoningTextDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.reasoning_text.done",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"content_index":   0,
		"text":            item.text.String(),
	})
}

func (t *StreamTranslator) emitReasoningItemDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.done",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "completed"),
	})
}

func (t *StreamTranslator) emitMessageItemAdded(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.added",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "in_progress"),
	})
}

func (t *StreamTranslator) emitTextDelta(item *streamItem, delta string, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_text.delta",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"content_index":   0,
		"delta":           delta,
	})
}

func (t *StreamTranslator) emitTextDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_text.done",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"content_index":   0,
		"text":            item.text.String(),
	})
}

func (t *StreamTranslator) emitMessageItemDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.done",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "completed"),
	})
}

func (t *StreamTranslator) emitFunctionCallItemAdded(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.added",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "in_progress"),
	})
}

func (t *StreamTranslator) emitFunctionCallArgsDelta(item *streamItem, delta string, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.function_call_arguments.delta",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"delta":           delta,
	})
}

func (t *StreamTranslator) emitFunctionCallArgsDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.function_call_arguments.done",
		"sequence_number": t.nextSeq(),
		"item_id":         item.id,
		"output_index":    item.outputIdx,
		"arguments":       item.args.String(),
	})
}

func (t *StreamTranslator) emitFunctionCallItemDone(item *streamItem, emit Emit) error {
	return emitEvent(emit, map[string]any{
		"type":            "response.output_item.done",
		"sequence_number": t.nextSeq(),
		"output_index":    item.outputIdx,
		"item":            t.itemSnapshot(item, "completed"),
	})
}

func (t *StreamTranslator) emitCompleted(emit Emit) error {
	// Map chat finish_reason to the corresponding terminal Responses
	// event. OpenAI's wire schema uses three distinct event types
	// (response.completed / response.incomplete / response.failed),
	// and the openai-go SDK's event union dispatches on `type` — a
	// `response.completed` carrying status:"incomplete" looks like a
	// successful completion to client code, so the TUI's error path
	// never fires and the user sees a partial answer with no error.
	// Emitting the right type makes the existing client-side rendering
	// just work.
	eventType := "response.completed"
	status := "completed"
	var incompleteReason string
	switch t.finishReason {
	case "length":
		eventType = "response.incomplete"
		status = "incomplete"
		incompleteReason = "max_output_tokens"
	case "content_filter":
		eventType = "response.incomplete"
		status = "incomplete"
		incompleteReason = "content_filter"
	}
	resp := t.responseObject(status, true, true)
	if incompleteReason != "" {
		resp["incomplete_details"] = map[string]any{"reason": incompleteReason}
	}
	return emitEvent(emit, map[string]any{
		"type":            eventType,
		"sequence_number": t.nextSeq(),
		"response":        resp,
	})
}

func emitEvent(emit Emit, payload map[string]any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal response event: %w", err)
	}
	return emit(body)
}

// ---- chat-side parsing helpers ----

type chatStreamChunk struct {
	ID      string             `json:"id"`
	Object  string             `json:"object"`
	Created int64              `json:"created"`
	Model   string             `json:"model"`
	Choices []chatStreamChoice `json:"choices"`
	Usage   *chatUsage         `json:"usage,omitempty"`
}

type chatStreamChoice struct {
	Index        int             `json:"index"`
	Delta        chatStreamDelta `json:"delta"`
	FinishReason string          `json:"finish_reason"`
}

// chunkHasFinishReason reports whether any choice in the chunk carries a
// finish_reason — i.e. it is the terminal chunk. GLM/z.ai attach the usage
// object to that final content chunk rather than to a standalone
// empty-choices chunk, so this is how we recognise usage on their streams.
func chunkHasFinishReason(choices []chatStreamChoice) bool {
	for _, ch := range choices {
		if ch.FinishReason != "" {
			return true
		}
	}
	return false
}

type chatStreamDelta struct {
	Role      string              `json:"role"`
	Content   string              `json:"content"`
	ToolCalls []chatToolCallDelta `json:"tool_calls"`
	Refusal   string              `json:"refusal"`
	// Reasoning extensions emitted by OpenAI-compatible reasoning backends.
	// The canonical Chat Completions delta has no reasoning field, but every
	// reasoning-capable upstream this node fronts surfaces CoT through one of
	// these: reasoning_content (a string — vLLM / SGLang / DeepSeek) or
	// reasoning (OpenRouter and others; a string, or a structured object).
	// Same shapes server/handlers.go already sniffs for output-frame / TTFT
	// detection — carrying them here turns them into Responses reasoning events
	// instead of silently dropping the model's thinking.
	ReasoningContent string          `json:"reasoning_content"`
	Reasoning        json.RawMessage `json:"reasoning"`
}

// reasoningText extracts a plain-text reasoning fragment from the two
// reasoning-extension shapes OpenAI-compatible backends attach to a chat
// message/delta. reasoning_content is always a string (vLLM's older name /
// SGLang / DeepSeek). reasoning is a string on current vLLM and OpenRouter, but
// some gateways emit it as a structured object or array; those are flattened to
// their text-bearing fields (see extractReasoning) rather than dropped, so a
// model reached through such a backend still surfaces its thinking. Opaque or
// encrypted payloads (data / signature only) yield nothing, so an encrypted
// reasoning blob is never mistaken for text. Returns "" when neither carries
// recoverable text.
func reasoningText(reasoningContent string, reasoning json.RawMessage) string {
	if reasoningContent != "" {
		return reasoningContent
	}
	return extractReasoning(reasoning)
}

// reasoningTextKeys are the object keys, in priority order, that carry
// human-readable reasoning text across OpenAI-compatible backends. Keys outside
// this set (data, signature, id, format, index, type, …) are ignored so an
// opaque or encrypted reasoning payload is never mistaken for text.
var reasoningTextKeys = []string{"text", "content", "summary", "reasoning"}

// extractReasoning flattens a raw `reasoning` payload to plain text, tolerating
// the three shapes seen in the wild: a JSON string (vLLM / OpenRouter), an
// object with a text-bearing key, or an array of such strings/objects
// (OpenRouter's reasoning_details block list). Array elements are concatenated
// in order. Anything with no recoverable text — including an encrypted-only
// object like {"type":"reasoning.encrypted","data":"…"} — yields "".
func extractReasoning(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return ""
	}
	switch raw[0] {
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err == nil {
			return s
		}
	case '{':
		return reasoningFromObject(raw)
	case '[':
		var elems []json.RawMessage
		if err := json.Unmarshal(raw, &elems); err != nil {
			return ""
		}
		var b strings.Builder
		for _, el := range elems {
			b.WriteString(extractReasoning(el))
		}
		return b.String()
	}
	return ""
}

// reasoningFromObject returns the first present text-bearing key's string value
// from a reasoning object, ignoring opaque siblings.
func reasoningFromObject(raw json.RawMessage) string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ""
	}
	for _, k := range reasoningTextKeys {
		v, ok := obj[k]
		if !ok {
			continue
		}
		var s string
		if err := json.Unmarshal(v, &s); err == nil && s != "" {
			return s
		}
	}
	return ""
}

type chatToolCallDelta struct {
	Index        int                   `json:"index"`
	ID           string                `json:"id"`
	Type         string                `json:"type"`
	Function     chatFunctionCallDelta `json:"function"`
	ExtraContent json.RawMessage       `json:"extra_content"`
}

type chatFunctionCallDelta struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

func isDoneSentinel(frame []byte) bool {
	trimmed := strings.TrimSpace(string(frame))
	return trimmed == "[DONE]"
}

func isJSONErrorFrame(frame []byte) bool {
	var peek struct {
		Error *json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil {
		return false
	}
	return peek.Error != nil
}
