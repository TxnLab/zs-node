/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package responsestochat

import (
	"encoding/json"
	"testing"
)

// run feeds a sequence of chat-stream data payloads through the translator
// and returns the resulting Responses-shaped frames as parsed event maps.
func run(t *testing.T, frames ...string) []map[string]any {
	t.Helper()
	tr := NewStreamTranslator()
	var out []map[string]any
	emit := func(frame []byte) error {
		var ev map[string]any
		if err := json.Unmarshal(frame, &ev); err != nil {
			t.Fatalf("emit: invalid JSON: %s — %v", frame, err)
		}
		out = append(out, ev)
		return nil
	}
	for _, f := range frames {
		if err := tr.Translate([]byte(f), emit); err != nil {
			t.Fatalf("Translate(%q): %v", f, err)
		}
	}
	if err := tr.Finish(emit); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	return out
}

func eventTypes(events []map[string]any) []string {
	out := make([]string, 0, len(events))
	for _, ev := range events {
		t, _ := ev["type"].(string)
		out = append(out, t)
	}
	return out
}

func TestStreamTranslator_TextOnly(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-x","object":"chat.completion.chunk","created":1700,"model":"qwen-0.5b","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-x","choices":[{"index":0,"delta":{"content":"Hel"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-x","choices":[{"index":0,"delta":{"content":"lo!"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"chatcmpl-x","choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3,"total_tokens":10}}`,
		`[DONE]`,
	)
	gotTypes := eventTypes(events)
	wantTypes := []string{
		"response.created",
		"response.in_progress",
		"response.output_item.added",
		"response.output_text.delta",
		"response.output_text.delta",
		"response.output_text.done",
		"response.output_item.done",
		"response.completed",
	}
	if !equalSlices(gotTypes, wantTypes) {
		t.Errorf("event order mismatch:\n got  %v\n want %v", gotTypes, wantTypes)
	}
	// response.created carries the upstream model but NOT a usable id —
	// translated streams emit an empty id so clients don't try to set
	// previous_response_id on the next turn (chat completions has no
	// session state to resume).
	first := events[0]["response"].(map[string]any)
	if first["id"] != "" {
		t.Errorf("response.id = %v, want empty (translated streams must not advertise a resumable id)", first["id"])
	}
	if first["model"] != "qwen-0.5b" {
		t.Errorf("response.model = %v", first["model"])
	}
	// The internal item id is still derived from the chat id so multi-item
	// streams stay coherent within a single response.
	addedItem := events[2]["item"].(map[string]any)
	if id, _ := addedItem["id"].(string); id != "msg_x" {
		t.Errorf("message item.id = %q, want msg_x (derived from chatcmpl-x)", id)
	}
	if first["status"] != "in_progress" {
		t.Errorf("created status = %v, want in_progress", first["status"])
	}
	// Deltas carry the content fragments.
	if events[3]["delta"] != "Hel" || events[4]["delta"] != "lo!" {
		t.Errorf("text deltas wrong: %v / %v", events[3]["delta"], events[4]["delta"])
	}
	// response.completed has Responses-shape usage and the full output[].
	last := events[len(events)-1]
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v", last)
	}
	resp := last["response"].(map[string]any)
	usage := resp["usage"].(map[string]any)
	if usage["input_tokens"].(float64) != 7 || usage["output_tokens"].(float64) != 3 || usage["total_tokens"].(float64) != 10 {
		t.Errorf("response.completed usage shape wrong: %+v", usage)
	}
	output := resp["output"].([]any)
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1", len(output))
	}
	msg := output[0].(map[string]any)
	if msg["type"] != "message" || msg["status"] != "completed" {
		t.Errorf("final message item shape wrong: %+v", msg)
	}
	content := msg["content"].([]any)[0].(map[string]any)
	if content["text"] != "Hello!" {
		t.Errorf("final text = %v, want Hello!", content["text"])
	}
}

// TestStreamTranslator_UsageOnFinalContentChunk covers GLM/z.ai's shape: the
// `usage` object rides the final content chunk (non-empty choices +
// finish_reason), with NO separate empty-choices usage chunk. The translator
// must still fold that usage into response.completed AND translate the
// chunk's content/finish — previously the empty-choices guard dropped the
// usage on the floor, producing a `usage:null` terminal event (which in turn
// zeroed the node's receipt).
func TestStreamTranslator_UsageOnFinalContentChunk(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-glm","object":"chat.completion.chunk","created":1700,"model":"glm-4.5-flash","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-glm","choices":[{"index":0,"delta":{"content":"Hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-glm","choices":[{"index":0,"delta":{"content":"!"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v", last)
	}
	resp := last["response"].(map[string]any)
	usage, ok := resp["usage"].(map[string]any)
	if !ok {
		t.Fatalf("response.completed has no usage (usage lost from combined chunk): %+v", resp["usage"])
	}
	if usage["input_tokens"].(float64) != 10 || usage["output_tokens"].(float64) != 5 || usage["total_tokens"].(float64) != 15 {
		t.Errorf("response.completed usage shape wrong: %+v", usage)
	}
	// The combined chunk's content must still be translated, not swallowed.
	output := resp["output"].([]any)
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1", len(output))
	}
	msg := output[0].(map[string]any)
	content := msg["content"].([]any)[0].(map[string]any)
	if content["text"] != "Hi!" {
		t.Errorf("final text = %v, want Hi! (content from the usage-bearing chunk dropped)", content["text"])
	}
}

func TestStreamTranslator_ToolCall(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-y","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"get_weather","arguments":""}}]},"finish_reason":null}]}`,
		`{"id":"chatcmpl-y","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":"}}]},"finish_reason":null}]}`,
		`{"id":"chatcmpl-y","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"NYC\"}"}}]},"finish_reason":null}]}`,
		`{"id":"chatcmpl-y","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`{"id":"chatcmpl-y","choices":[],"usage":{"prompt_tokens":15,"completion_tokens":7,"total_tokens":22}}`,
		`[DONE]`,
	)
	wantTypes := []string{
		"response.created",
		"response.in_progress",
		"response.output_item.added",
		"response.function_call_arguments.delta",
		"response.function_call_arguments.delta",
		"response.function_call_arguments.done",
		"response.output_item.done",
		"response.completed",
	}
	gotTypes := eventTypes(events)
	if !equalSlices(gotTypes, wantTypes) {
		t.Errorf("event order mismatch:\n got  %v\n want %v", gotTypes, wantTypes)
	}
	added := events[2]
	addedItem := added["item"].(map[string]any)
	if addedItem["type"] != "function_call" || addedItem["name"] != "get_weather" || addedItem["call_id"] != "call_1" {
		t.Errorf("function_call item.added shape wrong: %+v", addedItem)
	}
	// args.done carries the full accumulated arguments string.
	done := events[5]
	if done["arguments"] != `{"city":"NYC"}` {
		t.Errorf("args.done = %v, want {\"city\":\"NYC\"}", done["arguments"])
	}
	// response.completed.output[] contains the function_call.
	resp := events[len(events)-1]["response"].(map[string]any)
	output := resp["output"].([]any)
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1", len(output))
	}
	fn := output[0].(map[string]any)
	if fn["arguments"] != `{"city":"NYC"}` || fn["call_id"] != "call_1" {
		t.Errorf("final function_call wrong: %+v", fn)
	}
}

func TestStreamTranslator_NoUsage_SkipsUsageInCompleted(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-z","model":"m","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-z","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	resp := last["response"].(map[string]any)
	if u, ok := resp["usage"]; !ok || u != nil {
		t.Errorf("missing usage should serialize null, got %v / ok=%v", u, ok)
	}
}

func TestStreamTranslator_DoneSentinelSwallowed(t *testing.T) {
	tr := NewStreamTranslator()
	count := 0
	emit := func([]byte) error { count++; return nil }
	if err := tr.Translate([]byte(`[DONE]`), emit); err != nil {
		t.Fatalf("Translate [DONE]: %v", err)
	}
	if count != 0 {
		t.Errorf("DONE leaked through translator: %d frames emitted", count)
	}
}

func TestStreamTranslator_ErrorFramePassesThrough(t *testing.T) {
	tr := NewStreamTranslator()
	var emitted [][]byte
	emit := func(b []byte) error {
		buf := make([]byte, len(b))
		copy(buf, b)
		emitted = append(emitted, buf)
		return nil
	}
	in := []byte(`{"error":{"type":"server_error","message":"upstream blew up"}}`)
	if err := tr.Translate(in, emit); err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if len(emitted) != 1 {
		t.Fatalf("error passthrough emitted %d frames", len(emitted))
	}
	if string(emitted[0]) != string(in) {
		t.Errorf("error frame mutated:\n got  %s\n want %s", emitted[0], in)
	}
}

func TestStreamTranslator_LengthFinishMapsIncomplete(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-q","choices":[{"index":0,"delta":{"content":"trunc"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-q","choices":[{"index":0,"delta":{},"finish_reason":"length"}]}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	// finish_reason="length" must map to the response.incomplete event
	// (NOT response.completed with nested status:"incomplete"). The
	// openai-go SDK dispatches on `type`, and the TUI's error handler
	// keys on the response.incomplete discriminator — a completed event
	// looks like success, so without the right type the user sees a
	// partial answer with no error. incomplete_details.reason is the
	// signal the client surfaces in the error box.
	if last["type"] != "response.incomplete" {
		t.Fatalf("type = %v, want response.incomplete", last["type"])
	}
	resp := last["response"].(map[string]any)
	if resp["status"] != "incomplete" {
		t.Errorf("status = %v, want incomplete", resp["status"])
	}
	details, ok := resp["incomplete_details"].(map[string]any)
	if !ok {
		t.Fatalf("incomplete_details missing or wrong type: %v", resp["incomplete_details"])
	}
	if details["reason"] != "max_output_tokens" {
		t.Errorf("incomplete_details.reason = %v, want max_output_tokens", details["reason"])
	}
}

func TestStreamTranslator_ContentFilterMapsIncomplete(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-cf","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-cf","choices":[{"index":0,"delta":{},"finish_reason":"content_filter"}]}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	if last["type"] != "response.incomplete" {
		t.Fatalf("type = %v, want response.incomplete", last["type"])
	}
	resp := last["response"].(map[string]any)
	details, ok := resp["incomplete_details"].(map[string]any)
	if !ok {
		t.Fatalf("incomplete_details missing or wrong type: %v", resp["incomplete_details"])
	}
	if details["reason"] != "content_filter" {
		t.Errorf("incomplete_details.reason = %v, want content_filter", details["reason"])
	}
}

func TestStreamTranslator_FinishIdempotent(t *testing.T) {
	tr := NewStreamTranslator()
	var count int
	emit := func([]byte) error { count++; return nil }
	_ = tr.Translate([]byte(`{"id":"chatcmpl-a","choices":[{"index":0,"delta":{"content":"x"},"finish_reason":"stop"}]}`), emit)
	_ = tr.Finish(emit)
	first := count
	_ = tr.Finish(emit)
	if count != first {
		t.Errorf("Finish should be idempotent; count went %d → %d", first, count)
	}
}

func TestStreamTranslator_PreservesCachedTokens(t *testing.T) {
	// chat-shape prompt_tokens_details.cached_tokens must round-trip into the
	// Responses-shape input_tokens_details.cached_tokens on the terminal
	// response.completed event.
	events := run(t,
		`{"id":"chatcmpl-c","model":"m","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"chatcmpl-c","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":9}}}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v", last)
	}
	resp := last["response"].(map[string]any)
	usage := resp["usage"].(map[string]any)
	if usage["input_tokens"].(float64) != 12 || usage["output_tokens"].(float64) != 3 {
		t.Errorf("usage core fields wrong: %+v", usage)
	}
	details, ok := usage["input_tokens_details"].(map[string]any)
	if !ok {
		t.Fatalf("input_tokens_details missing on response.completed: %+v", usage)
	}
	if details["cached_tokens"].(float64) != 9 {
		t.Errorf("cached_tokens = %v, want 9", details["cached_tokens"])
	}
}

func TestStreamTranslator_PreservesDeepSeekCacheHit(t *testing.T) {
	// DeepSeek's top-level prompt_cache_hit_tokens must map into the
	// Responses-shape input_tokens_details.cached_tokens on response.completed.
	events := run(t,
		`{"id":"chatcmpl-ds","model":"m","choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":null}]}`,
		`{"id":"chatcmpl-ds","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
		`{"id":"chatcmpl-ds","choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_cache_hit_tokens":9,"prompt_cache_miss_tokens":3}}`,
		`[DONE]`,
	)
	last := events[len(events)-1]
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v", last)
	}
	resp := last["response"].(map[string]any)
	usage := resp["usage"].(map[string]any)
	details, ok := usage["input_tokens_details"].(map[string]any)
	if !ok {
		t.Fatalf("input_tokens_details missing on response.completed: %+v", usage)
	}
	if details["cached_tokens"].(float64) != 9 {
		t.Errorf("cached_tokens = %v, want 9", details["cached_tokens"])
	}
}

func equalSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// TestStreamTranslator_PreservesExtraContent pins the streaming response-side
// passthrough of a tool_call's opaque extra_content (Gemini's
// thought_signature). The signature rides the first tool_call delta; it must
// surface on the terminal function_call item (output_item.done and
// response.completed.output[]) so a Responses-ingress client can echo it.
func TestStreamTranslator_PreservesExtraContent(t *testing.T) {
	events := run(t,
		`{"id":"chatcmpl-g","model":"m","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"web_search","arguments":""},"extra_content":{"google":{"thought_signature":"SIG<opaque>"}}}]},"finish_reason":null}]}`,
		`{"id":"chatcmpl-g","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]},"finish_reason":null}]}`,
		`{"id":"chatcmpl-g","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`,
		`{"id":"chatcmpl-g","choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`,
		`[DONE]`,
	)
	// output_item.done must carry the signature.
	var doneItem map[string]any
	for _, ev := range events {
		if ev["type"] == "response.output_item.done" {
			doneItem, _ = ev["item"].(map[string]any)
		}
	}
	if doneItem == nil {
		t.Fatalf("no output_item.done emitted")
	}
	if _, ok := doneItem["extra_content"]; !ok {
		t.Fatalf("output_item.done dropped extra_content: %+v", doneItem)
	}
	// And the terminal response.completed.output[] copy.
	resp := events[len(events)-1]["response"].(map[string]any)
	output := resp["output"].([]any)
	if len(output) != 1 {
		t.Fatalf("output len = %d, want 1", len(output))
	}
	fn := output[0].(map[string]any)
	if _, ok := fn["extra_content"]; !ok {
		t.Fatalf("response.completed function_call dropped extra_content: %+v", fn)
	}
}
