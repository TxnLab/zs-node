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

func TestRequestToChat_StringInputWithInstructions(t *testing.T) {
	in := []byte(`{
		"model":"qwen-2.5-0.5b",
		"instructions":"you are concise",
		"input":"hello there",
		"stream":true,
		"max_output_tokens":256,
		"temperature":0.2
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Responses-only fields must be removed.
	if _, ok := got["instructions"]; ok {
		t.Errorf("instructions leaked into chat body")
	}
	if _, ok := got["input"]; ok {
		t.Errorf("input leaked into chat body")
	}
	if _, ok := got["max_output_tokens"]; ok {
		t.Errorf("max_output_tokens not renamed")
	}
	// max_tokens must carry the value.
	if string(got["max_tokens"]) != "256" {
		t.Errorf("max_tokens = %s, want 256", got["max_tokens"])
	}
	// Pass-through fields kept verbatim.
	if string(got["stream"]) != "true" {
		t.Errorf("stream not passed through: %s", got["stream"])
	}
	if string(got["temperature"]) != "0.2" {
		t.Errorf("temperature not passed through: %s", got["temperature"])
	}
	// messages: [{role:system,...}, {role:user,...}]
	var msgs []chatMessage
	if err := json.Unmarshal(got["messages"], &msgs); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	if len(msgs) != 2 {
		t.Fatalf("messages len = %d, want 2", len(msgs))
	}
	if msgs[0].Role != "system" || string(msgs[0].Content) != `"you are concise"` {
		t.Errorf("system msg wrong: %+v", msgs[0])
	}
	if msgs[1].Role != "user" || string(msgs[1].Content) != `"hello there"` {
		t.Errorf("user msg wrong: %+v", msgs[1])
	}
}

func TestRequestToChat_InputArrayWithMixedItems(t *testing.T) {
	in := []byte(`{
		"model":"x",
		"input":[
			{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hello!"}]},
			{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"NYC\"}"},
			{"type":"function_call_output","call_id":"call_1","output":"{\"temp\":72}"},
			{"type":"message","role":"user","content":"what next?"}
		]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var msgs []chatMessage
	if err := json.Unmarshal(got["messages"], &msgs); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	// The assistant content message ("hello!") and the function_call that
	// immediately follows it collapse into one canonical Chat assistant
	// turn carrying both content and tool_calls — strict upstreams reject
	// the consecutive-assistant-messages shape the old per-item mapping
	// produced, so the message count drops from 5 to 4.
	if len(msgs) != 4 {
		t.Fatalf("messages len = %d, want 4: %+v", len(msgs), msgs)
	}
	if msgs[0].Role != "user" || string(msgs[0].Content) != `"hi"` {
		t.Errorf("msg[0] wrong: %+v", msgs[0])
	}
	if msgs[1].Role != "assistant" || string(msgs[1].Content) != `"hello!"` {
		t.Errorf("msg[1] should be assistant with content: %+v", msgs[1])
	}
	if len(msgs[1].ToolCalls) != 1 {
		t.Fatalf("msg[1] should carry one tool_call: %+v", msgs[1])
	}
	tc := msgs[1].ToolCalls[0]
	if tc.ID != "call_1" || tc.Type != "function" || tc.Function.Name != "get_weather" {
		t.Errorf("tool_call wrong: %+v", tc)
	}
	if tc.Function.Arguments != `{"city":"NYC"}` {
		t.Errorf("tool_call arguments wrong: %s", tc.Function.Arguments)
	}
	if msgs[2].Role != "tool" || msgs[2].ToolCallID != "call_1" {
		t.Fatalf("msg[2] should be tool result: %+v", msgs[2])
	}
	if string(msgs[2].Content) != `"{\"temp\":72}"` {
		t.Errorf("tool result content wrong: %s", msgs[2].Content)
	}
	if msgs[3].Role != "user" || string(msgs[3].Content) != `"what next?"` {
		t.Errorf("msg[3] wrong: %+v", msgs[3])
	}
}

func TestRequestToChat_DeveloperRoleMappedToSystem(t *testing.T) {
	in := []byte(`{
		"input":[{"type":"message","role":"developer","content":"system-y guidance"}]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var msgs []chatMessage
	_ = json.Unmarshal(got["messages"], &msgs)
	if len(msgs) != 1 || msgs[0].Role != "system" {
		t.Errorf("developer role should map to system: %+v", msgs)
	}
}

func TestRequestToChat_ToolsHoistedToNested(t *testing.T) {
	in := []byte(`{
		"input":"hi",
		"tools":[
			{"type":"function","name":"get_weather","description":"current weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}},"strict":true},
			{"type":"web_search"}
		]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(got["tools"], &tools); err != nil {
		t.Fatalf("decode tools: %v", err)
	}
	// web_search dropped (chat doesn't support hosted tools).
	if len(tools) != 1 {
		t.Fatalf("tools len = %d, want 1: %+v", len(tools), tools)
	}
	if string(tools[0]["type"]) != `"function"` {
		t.Errorf("tool type wrong: %s", tools[0]["type"])
	}
	var fn map[string]json.RawMessage
	_ = json.Unmarshal(tools[0]["function"], &fn)
	if string(fn["name"]) != `"get_weather"` {
		t.Errorf("nested name wrong: %s", fn["name"])
	}
	if string(fn["strict"]) != `true` {
		t.Errorf("nested strict wrong: %s", fn["strict"])
	}
	// Top-level name field on the chat tool is gone.
	if _, ok := tools[0]["name"]; ok {
		t.Errorf("top-level name should not appear on chat tool entry")
	}
}

func TestRequestToChat_ParallelToolCallsGrouped(t *testing.T) {
	in := []byte(`{
		"input":[
			{"type":"message","role":"user","content":"weather in NYC and LA?"},
			{"type":"function_call","call_id":"call_a","name":"get_weather","arguments":"{\"city\":\"NYC\"}"},
			{"type":"function_call","call_id":"call_b","name":"get_weather","arguments":"{\"city\":\"LA\"}"},
			{"type":"function_call_output","call_id":"call_a","output":"{\"temp\":72}"},
			{"type":"function_call_output","call_id":"call_b","output":"{\"temp\":85}"}
		]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var msgs []chatMessage
	if err := json.Unmarshal(got["messages"], &msgs); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	// user, one assistant carrying BOTH parallel calls, then the two tool
	// results in order. Two separate assistant messages (the old shape)
	// would place tool(call_a) after an assistant whose only tool_call is
	// call_b — invalid for strict upstreams.
	if len(msgs) != 4 {
		t.Fatalf("messages len = %d, want 4: %+v", len(msgs), msgs)
	}
	if msgs[1].Role != "assistant" {
		t.Fatalf("msg[1] should be the assistant turn: %+v", msgs[1])
	}
	// A tool-call-only assistant message carries content:null (canonical
	// OpenAI shape; some strict providers require the key present).
	if string(msgs[1].Content) != "null" {
		t.Errorf("msg[1] content = %s, want null", msgs[1].Content)
	}
	if len(msgs[1].ToolCalls) != 2 {
		t.Fatalf("msg[1] should carry both parallel calls: %+v", msgs[1].ToolCalls)
	}
	if msgs[1].ToolCalls[0].ID != "call_a" || msgs[1].ToolCalls[1].ID != "call_b" {
		t.Errorf("tool_call ids/order wrong: %+v", msgs[1].ToolCalls)
	}
	if msgs[2].Role != "tool" || msgs[2].ToolCallID != "call_a" {
		t.Errorf("msg[2] should be tool result for call_a: %+v", msgs[2])
	}
	if msgs[3].Role != "tool" || msgs[3].ToolCallID != "call_b" {
		t.Errorf("msg[3] should be tool result for call_b: %+v", msgs[3])
	}
}

func TestRequestToChat_AssistantContentPlusToolCalls(t *testing.T) {
	// An assistant turn that emits text AND a tool call (interleaved) is
	// two consecutive input items; they must collapse into one assistant
	// message carrying both content and tool_calls.
	in := []byte(`{
		"input":[
			{"type":"message","role":"user","content":"search it"},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"let me look"}]},
			{"type":"function_call","call_id":"c1","name":"zs_web_search","arguments":"{\"query\":\"x\"}"}
		]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	var msgs []chatMessage
	_ = json.Unmarshal(got["messages"], &msgs)
	if len(msgs) != 2 {
		t.Fatalf("messages len = %d, want 2: %+v", len(msgs), msgs)
	}
	if msgs[1].Role != "assistant" || string(msgs[1].Content) != `"let me look"` {
		t.Errorf("assistant content not preserved: %+v", msgs[1])
	}
	if len(msgs[1].ToolCalls) != 1 || msgs[1].ToolCalls[0].ID != "c1" {
		t.Errorf("assistant tool_call not merged onto content message: %+v", msgs[1])
	}
}

func TestRequestToChat_ToolChoiceTranslated(t *testing.T) {
	t.Run("function selector nested", func(t *testing.T) {
		in := []byte(`{"input":"hi","tool_choice":{"type":"function","name":"get_weather"}}`)
		out, err := RequestToChat(in)
		if err != nil {
			t.Fatalf("RequestToChat: %v", err)
		}
		var got map[string]json.RawMessage
		_ = json.Unmarshal(out, &got)
		var tc struct {
			Type     string `json:"type"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		}
		if err := json.Unmarshal(got["tool_choice"], &tc); err != nil {
			t.Fatalf("decode tool_choice: %v", err)
		}
		if tc.Type != "function" || tc.Function.Name != "get_weather" {
			t.Errorf("tool_choice not nested under function: %s", got["tool_choice"])
		}
	})
	for _, v := range []string{`"auto"`, `"none"`, `"required"`} {
		t.Run("string "+v, func(t *testing.T) {
			in := []byte(`{"input":"hi","tool_choice":` + v + `}`)
			out, err := RequestToChat(in)
			if err != nil {
				t.Fatalf("RequestToChat: %v", err)
			}
			var got map[string]json.RawMessage
			_ = json.Unmarshal(out, &got)
			if string(got["tool_choice"]) != v {
				t.Errorf("string tool_choice not passed through: got %s, want %s", got["tool_choice"], v)
			}
		})
	}
}

func TestRequestToChat_ResponsesOnlyFieldsDropped(t *testing.T) {
	in := []byte(`{
		"input":"hi",
		"previous_response_id":"resp_abc",
		"reasoning":{"summary":"auto"},
		"text":{"format":{"type":"text"}},
		"include":["reasoning.encrypted_content"],
		"truncation":"auto"
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	for _, k := range []string{"previous_response_id", "reasoning", "text", "include", "truncation", "input"} {
		if _, ok := got[k]; ok {
			t.Errorf("%q should have been dropped", k)
		}
	}
	// A summary-only reasoning object carries no effort, so nothing is mapped
	// onto reasoning_effort — `summary` has no chat analogue.
	if _, ok := got["reasoning_effort"]; ok {
		t.Errorf("reasoning_effort should not appear for a summary-only reasoning object")
	}
}

// TestRequestToChat_MapsReasoningEffort pins the one piece of the Responses
// `reasoning` object that DOES cross to chat completions: `effort` maps 1:1 onto
// the top-level `reasoning_effort` scalar (same value set). The `reasoning`
// object itself is still dropped; only the scalar is carried, and only because
// the caller set it.
func TestRequestToChat_MapsReasoningEffort(t *testing.T) {
	in := []byte(`{"input":"hi","reasoning":{"effort":"high","summary":"auto"}}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	if string(got["reasoning_effort"]) != `"high"` {
		t.Errorf("reasoning_effort = %s, want \"high\"", got["reasoning_effort"])
	}
	// The Responses-only `reasoning` object must not survive alongside the
	// mapped scalar — a strict upstream would reject the unknown block.
	if _, ok := got["reasoning"]; ok {
		t.Errorf("`reasoning` object should have been dropped, only reasoning_effort mapped")
	}
}

// store is caller-controlled with a privacy-preserving default
// (proxy + node default it to false when the client omitted the field;
// an explicit caller value is preserved). Both possible values must
// round-trip through this translator verbatim — Chat Completions also
// accepts the field, and dropping or rewriting it here would corrupt
// the contract a caller opted into. See SPEC.md "Upstream retention:
// caller-controlled, default off".
func TestRequestToChat_StorePassedThrough(t *testing.T) {
	for _, want := range []string{"false", "true"} {
		t.Run("store="+want, func(t *testing.T) {
			in := []byte(`{"input":"hi","store":` + want + `}`)
			out, err := RequestToChat(in)
			if err != nil {
				t.Fatalf("RequestToChat: %v", err)
			}
			var got map[string]json.RawMessage
			_ = json.Unmarshal(out, &got)
			if string(got["store"]) != want {
				t.Errorf("store not passed through: got %s, want %s", got["store"], want)
			}
		})
	}
}

func TestRequestToChat_PassesThroughUnknownFields(t *testing.T) {
	in := []byte(`{
		"input":"hi",
		"top_p":0.95,
		"safety_identifier":"alg_abc",
		"user":"u1",
		"metadata":{"k":"v"}
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	_ = json.Unmarshal(out, &got)
	for _, k := range []string{"top_p", "safety_identifier", "user", "metadata"} {
		if _, ok := got[k]; !ok {
			t.Errorf("%q not passed through", k)
		}
	}
}

// TestRequestToChat_PreservesExtraContent pins the responses→chat passthrough
// of a function_call item's opaque extra_content (Gemini's thought_signature):
// a chat-only upstream reached via translation still receives the per-call
// state it requires echoed back. A function_call WITHOUT extra_content must
// emit a tool_call with no extra_content key (byte-identical for other
// providers).
func TestRequestToChat_PreservesExtraContent(t *testing.T) {
	in := []byte(`{
		"model":"google/gemini-3.1-pro-preview",
		"input":[
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"thinking"}]},
			{"type":"function_call","call_id":"call_1","name":"web_search","arguments":"{}","extra_content":{"google":{"thought_signature":"SIG<opaque>"}}},
			{"type":"function_call","call_id":"call_2","name":"get_time","arguments":"{}"}
		]
	}`)
	out, err := RequestToChat(in)
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var msgs []chatMessage
	if err := json.Unmarshal(got["messages"], &msgs); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	if len(msgs) != 1 || len(msgs[0].ToolCalls) != 2 {
		t.Fatalf("expected one assistant turn with two tool_calls, got %+v", msgs)
	}
	withSig := msgs[0].ToolCalls[0]
	if !json.Valid(withSig.Extra) || !strings.Contains(string(withSig.Extra), "thought_signature") {
		t.Fatalf("extra_content not preserved on first tool_call: %s", withSig.Extra)
	}
	// The second call had none — must stay empty so it serializes without the key.
	if len(msgs[0].ToolCalls[1].Extra) != 0 {
		t.Fatalf("second tool_call should have no extra_content, got %s", msgs[0].ToolCalls[1].Extra)
	}
	// And the marshalled message must not introduce the key for the second call.
	reEnc, _ := json.Marshal(msgs[0].ToolCalls[1])
	if strings.Contains(string(reEnc), "extra_content") {
		t.Fatalf("byte-identical regression: extra_content leaked onto no-sig tool_call: %s", reEnc)
	}
}

// messagesOf runs the translation and returns the resulting chat messages.
func messagesOf(t *testing.T, in string) []chatMessage {
	t.Helper()
	out, err := RequestToChat([]byte(in))
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	var msgs []chatMessage
	if err := json.Unmarshal(got["messages"], &msgs); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	return msgs
}

// A reasoning item precedes the assistant turn it belongs to, and must land on
// that turn as reasoning_content. Dropping it is what makes a model that plans
// across tool calls lose its plan mid-task.
func TestRequestToChat_ReasoningItemBecomesReasoningContent(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"glm-5.2",
		"input":[
			{"type":"message","role":"user","content":[{"type":"input_text","text":"weather?"}]},
			{"type":"reasoning","id":"rs_1","summary":[],"content":[{"type":"reasoning_text","text":"I should call the tool."}]},
			{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{}"}
		]
	}`)
	if len(msgs) != 2 {
		t.Fatalf("expected user + assistant turn, got %d: %+v", len(msgs), msgs)
	}
	if msgs[1].Role != "assistant" {
		t.Fatalf("second message role = %q, want assistant", msgs[1].Role)
	}
	if msgs[1].ReasoningContent != "I should call the tool." {
		t.Fatalf("reasoning_content = %q, want %q", msgs[1].ReasoningContent, "I should call the tool.")
	}
	// The reasoning item must not have become its own message.
	if len(msgs[1].ToolCalls) != 1 {
		t.Fatalf("expected the tool call on the same turn, got %+v", msgs[1])
	}
}

// Reasoning attaches to a normal assistant message too, not only the
// synthesized tool-call-only turn.
func TestRequestToChat_ReasoningAttachesToAssistantMessage(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"glm-5.2",
		"input":[
			{"type":"reasoning","id":"rs_1","content":[{"type":"reasoning_text","text":"pondering"}]},
			{"type":"message","role":"assistant","content":[{"type":"output_text","text":"the answer"}]}
		]
	}`)
	if len(msgs) != 1 || msgs[0].ReasoningContent != "pondering" {
		t.Fatalf("reasoning did not attach to the assistant message: %+v", msgs)
	}
}

// z.ai requires the echoed blocks to match the sequence the model generated, so
// consecutive items concatenate in order.
func TestRequestToChat_MultipleReasoningItemsConcatenateInOrder(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"glm-5.2",
		"input":[
			{"type":"reasoning","id":"rs_1","content":[{"type":"reasoning_text","text":"first. "}]},
			{"type":"reasoning","id":"rs_2","content":[{"type":"reasoning_text","text":"second."}]},
			{"type":"function_call","call_id":"c1","name":"t","arguments":"{}"}
		]
	}`)
	if len(msgs) != 1 || msgs[0].ReasoningContent != "first. second." {
		t.Fatalf("reasoning_content = %q, want %q", msgs[0].ReasoningContent, "first. second.")
	}
}

// Native OpenAI-style reasoning items carry summary_text rather than
// reasoning_text; read it as a fallback.
func TestRequestToChat_ReasoningSummaryFallback(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"o5",
		"input":[
			{"type":"reasoning","id":"rs_1","summary":[{"type":"summary_text","text":"a summary"}],"content":[]},
			{"type":"function_call","call_id":"c1","name":"t","arguments":"{}"}
		]
	}`)
	if len(msgs) != 1 || msgs[0].ReasoningContent != "a summary" {
		t.Fatalf("summary fallback not read: %+v", msgs)
	}
}

// Opaque ciphertext is not text — an encrypted reasoning payload must never
// become a reasoning_content string.
func TestRequestToChat_EncryptedReasoningNotExtracted(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"o5",
		"input":[
			{"type":"reasoning","id":"rs_1","encrypted_content":"gAAAAABm<opaque>","summary":[],"content":[]},
			{"type":"function_call","call_id":"c1","name":"t","arguments":"{}"}
		]
	}`)
	if len(msgs) != 1 || msgs[0].ReasoningContent != "" {
		t.Fatalf("encrypted reasoning leaked into reasoning_content: %+v", msgs)
	}
}

// Byte-identical-translation guard: a conversation with no reasoning must not
// gain the key.
func TestRequestToChat_NoReasoningOmitsKey(t *testing.T) {
	out, err := RequestToChat([]byte(`{
		"model":"gpt-5",
		"input":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}]
	}`))
	if err != nil {
		t.Fatalf("RequestToChat: %v", err)
	}
	if strings.Contains(string(out), "reasoning_content") {
		t.Fatalf("non-reasoning conversation gained reasoning_content:\n%s", out)
	}
}

// Reasoning with no assistant turn to land on is dropped rather than
// misattributed to a user or tool message.
func TestRequestToChat_OrphanReasoningNotMisattributed(t *testing.T) {
	msgs := messagesOf(t, `{
		"model":"glm-5.2",
		"input":[
			{"type":"reasoning","id":"rs_1","content":[{"type":"reasoning_text","text":"stray"}]},
			{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"}]}
		]
	}`)
	for _, m := range msgs {
		if m.ReasoningContent != "" {
			t.Fatalf("reasoning attached to a %q message: %+v", m.Role, m)
		}
	}
}
