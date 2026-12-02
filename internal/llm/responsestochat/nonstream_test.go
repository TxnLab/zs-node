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

func TestChatToResponse_TextOnly(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-abc",
		"object":"chat.completion",
		"created":1700000000,
		"model":"qwen-2.5-0.5b",
		"choices":[{"index":0,"message":{"role":"assistant","content":"hello!"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if string(got["object"]) != `"response"` {
		t.Errorf("object = %s, want \"response\"", got["object"])
	}
	// Translated responses must NOT carry a usable id — the upstream is a
	// stateless chat completion, so previous_response_id continuity is
	// impossible. Emitting a real id would lure clients into setting
	// previous_response_id on the next turn (which the translator strips).
	if string(got["id"]) != `""` {
		t.Errorf("id should be empty for translated response, got %s", got["id"])
	}
	// Internal item ids still need to be unique within the response.
	var output []map[string]any
	if err := json.Unmarshal(got["output"], &output); err != nil {
		t.Fatalf("decode output for item-id check: %v", err)
	}
	if msgID, _ := output[0]["id"].(string); msgID != "msg_abc" {
		t.Errorf("message item id = %q, want msg_abc (derived from chatcmpl-abc)", msgID)
	}
	if string(got["status"]) != `"completed"` {
		t.Errorf("status = %s, want \"completed\"", got["status"])
	}

	// Usage uses Responses field names — this is what extractResponsesUsage
	// in node/internal/server/receipt.go peeks for.
	var usage struct {
		InputTokens  uint64 `json:"input_tokens"`
		OutputTokens uint64 `json:"output_tokens"`
		TotalTokens  uint64 `json:"total_tokens"`
	}
	if err := json.Unmarshal(got["usage"], &usage); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if usage.InputTokens != 12 || usage.OutputTokens != 3 || usage.TotalTokens != 15 {
		t.Errorf("usage shape wrong: %+v", usage)
	}

	// Output is a single message item with output_text content.
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1: %+v", len(output), output)
	}
	if output[0]["type"] != "message" || output[0]["role"] != "assistant" {
		t.Errorf("message item wrong: %+v", output[0])
	}
	content, _ := output[0]["content"].([]any)
	if len(content) != 1 {
		t.Fatalf("content len = %d, want 1", len(content))
	}
	part := content[0].(map[string]any)
	if part["type"] != "output_text" || part["text"] != "hello!" {
		t.Errorf("output_text wrong: %+v", part)
	}
}

func TestChatToResponse_ToolCalls(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-xyz",
		"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
			{"id":"call_1","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"NYC\"}"}}
		]},"finish_reason":"tool_calls"}],
		"usage":{"prompt_tokens":20,"completion_tokens":8,"total_tokens":28}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var output []map[string]any
	_ = json.Unmarshal(got["output"], &output)
	// When the assistant message is pure tool_calls (no text/refusal),
	// no message item is emitted — only the function_call item.
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1: %+v", len(output), output)
	}
	if output[0]["type"] != "function_call" {
		t.Errorf("expected function_call: %+v", output[0])
	}
	if output[0]["call_id"] != "call_1" || output[0]["name"] != "get_weather" {
		t.Errorf("function_call fields wrong: %+v", output[0])
	}
	if output[0]["arguments"] != `{"city":"NYC"}` {
		t.Errorf("arguments wrong: %v", output[0]["arguments"])
	}
}

func TestChatToResponse_LengthFinishReasonMapsToIncomplete(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-a",
		"choices":[{"index":0,"message":{"role":"assistant","content":"truncated"},"finish_reason":"length"}],
		"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	if string(got["status"]) != `"incomplete"` {
		t.Errorf("status = %s, want \"incomplete\"", got["status"])
	}
}

func TestChatToResponse_ErrorBodyPassesThrough(t *testing.T) {
	in := []byte(`{"error":{"type":"invalid_request_error","message":"bad model"}}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	if string(out) != string(in) {
		t.Errorf("error body should pass through unchanged: %s", out)
	}
}

func TestChatToResponse_PreservesCachedTokens(t *testing.T) {
	// chat-shape prompt_tokens_details.cached_tokens must round-trip into
	// Responses-shape input_tokens_details.cached_tokens on the non-stream
	// envelope.
	in := []byte(`{
		"id":"chatcmpl-z","object":"chat.completion","created":1700,"model":"m",
		"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":7}}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var usage struct {
		InputTokens        uint64 `json:"input_tokens"`
		InputTokensDetails *struct {
			CachedTokens uint64 `json:"cached_tokens"`
		} `json:"input_tokens_details"`
	}
	if err := json.Unmarshal(resp["usage"], &usage); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if usage.InputTokensDetails == nil {
		t.Fatalf("input_tokens_details missing: %s", resp["usage"])
	}
	if usage.InputTokensDetails.CachedTokens != 7 {
		t.Errorf("cached_tokens = %d, want 7", usage.InputTokensDetails.CachedTokens)
	}
}

func TestChatToResponse_PreservesDeepSeekCacheHit(t *testing.T) {
	// DeepSeek reports the cache-read count at the top level
	// (prompt_cache_hit_tokens) instead of under prompt_tokens_details; it must
	// still surface as Responses-shape input_tokens_details.cached_tokens.
	in := []byte(`{
		"id":"chatcmpl-ds","object":"chat.completion","created":1700,"model":"m",
		"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_cache_hit_tokens":7,"prompt_cache_miss_tokens":5}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var resp map[string]json.RawMessage
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var usage struct {
		InputTokensDetails *struct {
			CachedTokens uint64 `json:"cached_tokens"`
		} `json:"input_tokens_details"`
	}
	if err := json.Unmarshal(resp["usage"], &usage); err != nil {
		t.Fatalf("decode usage: %v", err)
	}
	if usage.InputTokensDetails == nil {
		t.Fatalf("input_tokens_details missing: %s", resp["usage"])
	}
	if usage.InputTokensDetails.CachedTokens != 7 {
		t.Errorf("cached_tokens = %d, want 7", usage.InputTokensDetails.CachedTokens)
	}
}

// TestChatToResponse_PreservesExtraContent pins the response-side passthrough
// of a tool_call's opaque extra_content (Gemini's thought_signature) when a
// Responses-ingress client is served by a chat-only upstream via
// translate_responses_to_chat. Without it the client never receives the
// signature, so its next-turn resubmission omits it and Gemini 400s.
func TestChatToResponse_PreservesExtraContent(t *testing.T) {
	in := []byte(`{
		"id":"chatcmpl-g",
		"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
			{"id":"call_1","type":"function","function":{"name":"web_search","arguments":"{}"},"extra_content":{"google":{"thought_signature":"SIG<opaque>"}}}
		]},"finish_reason":"tool_calls"}],
		"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
	}`)
	out, err := ChatToResponse(in)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	if !strings.Contains(string(out), "thought_signature") {
		t.Fatalf("function_call item dropped extra_content: %s", out)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var output []map[string]any
	_ = json.Unmarshal(got["output"], &output)
	if len(output) != 1 || output[0]["type"] != "function_call" {
		t.Fatalf("expected one function_call item: %+v", output)
	}
	if _, ok := output[0]["extra_content"]; !ok {
		t.Fatalf("function_call item missing extra_content: %+v", output[0])
	}
}
