/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package responsestochat

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestStreamTranslator_ReasoningContent is the golden case for reasoning
// carry-through: a chat-completions stream whose deltas carry reasoning_content
// (vLLM / SGLang / DeepSeek) must translate into the native Responses reasoning
// event sequence — an output_item.added reasoning item, reasoning_text.delta
// fragments, and a terminal reasoning_text.done / output_item.done — with the
// reasoning item ordered BEFORE the message item, exactly as a native
// /v1/responses reasoning model emits. Before this the translator dropped
// reasoning_content on the floor and the client saw no thinking on any
// translate_responses_to_chat operator.
func TestStreamTranslator_ReasoningContent(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-r","object":"chat.completion.chunk","created":1700,"model":"deepseek-r1","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-r","choices":[{"index":0,"delta":{"reasoning_content":"Let me "},"finish_reason":null}]}`,
		`{"id":"chatcmpl-r","choices":[{"index":0,"delta":{"reasoning_content":"think."},"finish_reason":null}]}`,
		`{"id":"chatcmpl-r","choices":[{"index":0,"delta":{"content":"Hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-r","choices":[{"index":0,"delta":{"content":"!"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-r","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"chatcmpl-r","choices":[],"usage":{"prompt_tokens":5,"completion_tokens":8,"total_tokens":13}}`,
		`[DONE]`,
	)

	wantTypes := []string{
		"response.created",
		"response.in_progress",
		"response.output_item.added",    // reasoning (output_index 0)
		"response.reasoning_text.delta", // "Let me "
		"response.reasoning_text.delta", // "think."
		"response.output_item.added",    // message (output_index 1)
		"response.output_text.delta",    // "Hi"
		"response.output_text.delta",    // "!"
		"response.reasoning_text.done",
		"response.output_item.done", // reasoning
		"response.output_text.done",
		"response.output_item.done", // message
		"response.completed",
	}
	if gotTypes := eventTypes(events); !equalSlices(gotTypes, wantTypes) {
		t.Fatalf("event order mismatch:\n got  %v\n want %v", gotTypes, wantTypes)
	}

	// The reasoning item is added first, at output_index 0, with a stable
	// rs_<seed> id derived from the chat id (so the streaming item and the
	// terminal snapshot share one id — no vLLM-style id regeneration on the
	// translate path).
	reasoningAdded := events[2]["item"].(map[string]any)
	if reasoningAdded["type"] != "reasoning" {
		t.Errorf("first added item type = %v, want reasoning", reasoningAdded["type"])
	}
	if reasoningAdded["id"] != "rs_r" {
		t.Errorf("reasoning item id = %v, want rs_r", reasoningAdded["id"])
	}
	if events[2]["output_index"].(float64) != 0 {
		t.Errorf("reasoning output_index = %v, want 0", events[2]["output_index"])
	}

	// Deltas carry the reasoning fragments and target the reasoning item id.
	if events[3]["delta"] != "Let me " || events[4]["delta"] != "think." {
		t.Errorf("reasoning deltas wrong: %v / %v", events[3]["delta"], events[4]["delta"])
	}
	if events[3]["item_id"] != "rs_r" {
		t.Errorf("reasoning delta item_id = %v, want rs_r", events[3]["item_id"])
	}

	// The message item takes the next output_index.
	messageAdded := events[5]["item"].(map[string]any)
	if messageAdded["type"] != "message" {
		t.Errorf("second added item type = %v, want message", messageAdded["type"])
	}
	if events[5]["output_index"].(float64) != 1 {
		t.Errorf("message output_index = %v, want 1", events[5]["output_index"])
	}

	// reasoning_text.done carries the full accumulated reasoning.
	if events[8]["text"] != "Let me think." {
		t.Errorf("reasoning_text.done text = %v, want 'Let me think.'", events[8]["text"])
	}

	// response.completed.output[] holds [reasoning, message] in order, with the
	// reasoning text in a reasoning_text content part.
	resp := events[len(events)-1]["response"].(map[string]any)
	output := resp["output"].([]any)
	if len(output) != 2 {
		t.Fatalf("completed output len = %d, want 2: %+v", len(output), output)
	}
	rItem := output[0].(map[string]any)
	if rItem["type"] != "reasoning" || rItem["status"] != "completed" {
		t.Errorf("completed output[0] shape wrong: %+v", rItem)
	}
	rContent := rItem["content"].([]any)[0].(map[string]any)
	if rContent["type"] != "reasoning_text" || rContent["text"] != "Let me think." {
		t.Errorf("completed reasoning content wrong: %+v", rContent)
	}
	mItem := output[1].(map[string]any)
	mContent := mItem["content"].([]any)[0].(map[string]any)
	if mItem["type"] != "message" || mContent["text"] != "Hi!" {
		t.Errorf("completed output[1] message wrong: %+v", mItem)
	}
}

// TestStreamTranslator_ReasoningFieldString covers the OpenRouter-style shape
// where the reasoning fragment rides a `reasoning` string (not
// reasoning_content). It must translate identically.
func TestStreamTranslator_ReasoningFieldString(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-o","model":"m","choices":[{"index":0,"delta":{"reasoning":"Hmm"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-o","choices":[{"index":0,"delta":{"content":"Yes"},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	var sawReasoningDelta bool
	for _, ev := range events {
		if ev["type"] == "response.reasoning_text.delta" {
			sawReasoningDelta = true
			if ev["delta"] != "Hmm" {
				t.Errorf("reasoning delta = %v, want Hmm", ev["delta"])
			}
		}
	}
	if !sawReasoningDelta {
		t.Fatalf("string-shaped `reasoning` field produced no reasoning_text.delta: %v", eventTypes(events))
	}
	resp := events[len(events)-1]["response"].(map[string]any)
	if output := resp["output"].([]any); output[0].(map[string]any)["type"] != "reasoning" {
		t.Errorf("completed output[0] = %v, want reasoning", output[0])
	}
}

// reasoningDeltaText returns the concatenated text of every
// response.reasoning_text.delta in an event stream (empty when none).
func reasoningDeltaText(events []map[string]any) string {
	var b strings.Builder
	for _, ev := range events {
		if ev["type"] == "response.reasoning_text.delta" {
			if s, ok := ev["delta"].(string); ok {
				b.WriteString(s)
			}
		}
	}
	return b.String()
}

// TestStreamTranslator_ReasoningObjectText pins that an object-shaped `reasoning`
// with a text-bearing key (some OpenAI-compatible gateways wrap the CoT as
// {"text":"…"} / {"content":"…"} rather than a bare string) is flattened to a
// reasoning_text delta instead of dropped.
func TestStreamTranslator_ReasoningObjectText(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-obj","model":"m","choices":[{"index":0,"delta":{"reasoning":{"text":"Hmm"},"content":"Yes"},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	if got := reasoningDeltaText(events); got != "Hmm" {
		t.Fatalf("object reasoning text = %q, want %q (types: %v)", got, "Hmm", eventTypes(events))
	}
}

// TestStreamTranslator_ReasoningArray pins that an array-shaped `reasoning`
// (OpenRouter's reasoning_details block list — an array of {text} / string
// elements) is concatenated in order into a single reasoning delta.
func TestStreamTranslator_ReasoningArray(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-arr","model":"m","choices":[{"index":0,"delta":{"reasoning":[{"type":"reasoning.text","text":"Let me "},{"type":"reasoning.text","text":"think."}],"content":"Yes"},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	if got := reasoningDeltaText(events); got != "Let me think." {
		t.Fatalf("array reasoning text = %q, want %q (types: %v)", got, "Let me think.", eventTypes(events))
	}
}

// TestStreamTranslator_ReasoningEncryptedSkipped pins the no-leak invariant: an
// encrypted-only reasoning payload (data/signature, no text-bearing key) must
// NOT surface — neither as a reasoning event nor by leaking the opaque blob into
// any delta. The stream degrades to message-only.
func TestStreamTranslator_ReasoningEncryptedSkipped(t *testing.T) {
	const blob = "QUJDs2VjcmV0"
	events := run(t,
		`{"id":"chatcmpl-enc","model":"m","choices":[{"index":0,"delta":{"reasoning":{"type":"reasoning.encrypted","data":"`+blob+`"},"content":"Hi"},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	for _, tp := range eventTypes(events) {
		if tp == "response.reasoning_text.delta" || tp == "response.reasoning_text.done" {
			t.Fatalf("encrypted reasoning leaked a reasoning event: %v", eventTypes(events))
		}
	}
	for _, ev := range events {
		if s, ok := ev["delta"].(string); ok && strings.Contains(s, blob) {
			t.Fatalf("encrypted reasoning blob leaked into a delta: %q", s)
		}
	}
	resp := events[len(events)-1]["response"].(map[string]any)
	output := resp["output"].([]any)
	if len(output) != 1 || output[0].(map[string]any)["type"] != "message" {
		t.Errorf("expected message-only output, got %+v", output)
	}
}

// TestStreamTranslator_ReasoningObjectNoTextSkipped pins that an object-shaped
// `reasoning` with NO text-bearing key (only opaque metadata) still degrades to
// a message-only stream rather than mis-rendering the object.
func TestStreamTranslator_ReasoningObjectNoTextSkipped(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-obj","model":"m","choices":[{"index":0,"delta":{"reasoning":{"detail":"opaque"},"content":"Hi"},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	for _, tp := range eventTypes(events) {
		if tp == "response.reasoning_text.delta" || tp == "response.reasoning_text.done" {
			t.Fatalf("no-text reasoning object leaked a reasoning event: %v", eventTypes(events))
		}
	}
	resp := events[len(events)-1]["response"].(map[string]any)
	output := resp["output"].([]any)
	if len(output) != 1 || output[0].(map[string]any)["type"] != "message" {
		t.Errorf("expected message-only output, got %+v", output)
	}
}

// TestChatToResponse_ReasoningObjectText is the non-stream twin of
// TestStreamTranslator_ReasoningObjectText: an object-shaped message.reasoning
// with a text key surfaces a reasoning item in the translated output[].
func TestChatToResponse_ReasoningObjectText(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-o","object":"chat.completion","created":1700,"model":"m",
		"choices":[{"index":0,"message":{"role":"assistant","content":"Hi!","reasoning":{"text":"Let me think."}},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":5,"completion_tokens":8,"total_tokens":13}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var output []map[string]any
	if err := json.Unmarshal(got["output"], &output); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if len(output) != 2 {
		t.Fatalf("output len = %d, want 2 (reasoning + message): %+v", len(output), output)
	}
	rItem := output[0]
	if rItem["type"] != "reasoning" {
		t.Fatalf("output[0] type = %v, want reasoning", rItem["type"])
	}
	rContent := rItem["content"].([]any)[0].(map[string]any)
	if rContent["type"] != "reasoning_text" || rContent["text"] != "Let me think." {
		t.Errorf("reasoning content wrong: %+v", rContent)
	}
}

// TestChatToResponse_ReasoningContent is the non-stream twin: a chat completion
// whose assistant message carries reasoning_content must surface a reasoning
// item ordered before the message item in the translated output[].
func TestChatToResponse_ReasoningContent(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-r","object":"chat.completion","created":1700,"model":"deepseek-r1",
		"choices":[{"index":0,"message":{"role":"assistant","content":"Hi!","reasoning_content":"Let me think."},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":5,"completion_tokens":8,"total_tokens":13}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var output []map[string]any
	if err := json.Unmarshal(got["output"], &output); err != nil {
		t.Fatalf("decode output: %v", err)
	}
	if len(output) != 2 {
		t.Fatalf("output len = %d, want 2 (reasoning + message): %+v", len(output), output)
	}
	// Reasoning first.
	rItem := output[0]
	if rItem["type"] != "reasoning" || rItem["status"] != "completed" {
		t.Errorf("output[0] shape wrong: %+v", rItem)
	}
	if rItem["id"] != "rs_r" {
		t.Errorf("reasoning item id = %v, want rs_r", rItem["id"])
	}
	rContent := rItem["content"].([]any)[0].(map[string]any)
	if rContent["type"] != "reasoning_text" || rContent["text"] != "Let me think." {
		t.Errorf("reasoning content wrong: %+v", rContent)
	}
	// Message second.
	mItem := output[1]
	if mItem["type"] != "message" {
		t.Errorf("output[1] type = %v, want message", mItem["type"])
	}
	mContent := mItem["content"].([]any)[0].(map[string]any)
	if mContent["type"] != "output_text" || mContent["text"] != "Hi!" {
		t.Errorf("message content wrong: %+v", mContent)
	}
}
