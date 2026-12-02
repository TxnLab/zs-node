/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package responsestochat translates between OpenAI's /v1/responses API and
// /v1/chat/completions for backends that only implement the latter. The two
// shapes diverge on three axes: request envelope (input/instructions vs
// messages), response envelope (output[] of items vs choices[].message), and
// streaming events (typed response.* events vs choices[].delta chunks).
//
// All translation entry points are pure functions — no provider state — so
// they can be reused by any provider via WrapWithResponsesTranslation or
// invoked directly from a provider that wants inline translation.
package responsestochat

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// Top-level Responses-API request fields that have no analogue in
// /v1/chat/completions and would either be rejected by the upstream or
// silently misinterpreted. Stripped during translation.
var responsesOnlyFields = map[string]struct{}{
	"instructions":         {}, // consumed → leading system message
	"input":                {}, // consumed → messages[]
	"tools":                {}, // consumed → re-emitted in chat shape
	"max_output_tokens":    {}, // consumed → renamed to max_tokens
	"previous_response_id": {}, // chat has no equivalent
	"reasoning":            {}, // consumed → .effort re-emitted as reasoning_effort
	"text":                 {}, // structured-output spec
	"include":              {}, // selects optional response fields
	"truncation":           {}, // chat handles truncation differently
	"prompt_cache_key":     {}, // caller-supplied cache/session correlator, never forwarded
}

// RequestToChat converts a /v1/responses request body into a
// /v1/chat/completions request body. The standard injection pipeline
// (instructions, tools, safety_identifier) has already been applied by the
// handler before this is called, so the input is a fully-formed Responses
// request — we just reshape it.
func RequestToChat(body []byte) ([]byte, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, fmt.Errorf("responses→chat: decode body: %w", err)
	}

	out := make(map[string]json.RawMessage, len(top)+1)

	messages, err := buildMessages(top["instructions"], top["input"])
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(messages)
	if err != nil {
		return nil, fmt.Errorf("responses→chat: marshal messages: %w", err)
	}
	out["messages"] = encoded

	if rawTools, ok := top["tools"]; ok && len(rawTools) > 0 && !isJSONNull(rawTools) {
		translated, err := translateTools(rawTools)
		if err != nil {
			return nil, err
		}
		out["tools"] = translated
	}

	if v, ok := top["max_output_tokens"]; ok && !isJSONNull(v) {
		out["max_tokens"] = v
	}

	// The Responses `reasoning` object is dropped (responsesOnlyFields) — chat
	// completions has no equivalent block — but its `effort` sub-field maps 1:1
	// onto chat's top-level `reasoning_effort` scalar (same value set:
	// minimal/low/medium/high). Carry it across so a client that opts into a
	// reasoning depth — within the model's advertised allowed_efforts on
	// /v1/zs/details — still tunes the upstream on the translate path. `summary`
	// has no chat analogue and is intentionally not mapped. Emitted ONLY when
	// the caller actually set effort: existing traffic (summary-only, or no
	// reasoning at all) stays byte-identical, and a backend that doesn't
	// implement reasoning_effort never sees the field unless a client opted in.
	if raw, ok := top["reasoning"]; ok && !isJSONNull(raw) {
		var r struct {
			Effort string `json:"effort"`
		}
		if err := json.Unmarshal(raw, &r); err == nil && r.Effort != "" {
			effort, err := json.Marshal(r.Effort)
			if err != nil {
				return nil, fmt.Errorf("responses→chat: marshal reasoning_effort: %w", err)
			}
			out["reasoning_effort"] = effort
		}
	}

	for k, v := range top {
		if _, drop := responsesOnlyFields[k]; drop {
			continue
		}
		out[k] = v
	}

	// tool_choice's function-selector object differs between the two APIs
	// (Responses: {"type":"function","name":x}; Chat: nested under
	// "function"). Reshape after the passthrough copy so the translated
	// value wins. String forms ("auto"/"none"/"required") are identical.
	if rawChoice, ok := top["tool_choice"]; ok && !isJSONNull(rawChoice) {
		translated, err := translateToolChoice(rawChoice)
		if err != nil {
			return nil, err
		}
		out["tool_choice"] = translated
	}

	return json.Marshal(out)
}

// chatMessage mirrors the subset of OpenAI Chat Completions message shape we
// need to emit. Content is RawMessage so we can write either a plain string
// or an array of content parts without re-decoding.
type chatMessage struct {
	Role    string          `json:"role"`
	Content json.RawMessage `json:"content,omitempty"`
	Name    string          `json:"name,omitempty"`
	// ReasoningContent carries a preceding Responses `reasoning` item's text
	// onto the assistant turn it belongs to. Reasoning-capable chat upstreams
	// accept it on the request side under the same name they emit it on the
	// response side, and a model that carries plan state across tool calls
	// needs it echoed back — z.ai requires the "complete, unmodified
	// reasoning_content" or GLM loses its plan after every action.
	// omitempty so non-reasoning conversations translate byte-identically.
	ReasoningContent string         `json:"reasoning_content,omitempty"`
	ToolCalls        []chatToolCall `json:"tool_calls,omitempty"`
	ToolCallID       string         `json:"tool_call_id,omitempty"`
}

type chatToolCall struct {
	ID       string           `json:"id"`
	Type     string           `json:"type"`
	Function chatFunctionCall `json:"function"`
	// Extra carries the source function_call item's `extra_content` (e.g.
	// Gemini's thought_signature) onto the emitted chat tool_call so a
	// chat-only upstream reached via responses→chat translation still
	// receives the opaque per-call state it requires echoed back.
	// omitempty so non-Gemini providers emit byte-identical tool_calls.
	Extra json.RawMessage `json:"extra_content,omitempty"`
}

type chatFunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

func buildMessages(rawInstructions, rawInput json.RawMessage) ([]chatMessage, error) {
	var msgs []chatMessage

	if len(rawInstructions) > 0 && !isJSONNull(rawInstructions) {
		var s string
		if err := json.Unmarshal(rawInstructions, &s); err != nil {
			return nil, fmt.Errorf("responses→chat: instructions must be a string: %w", err)
		}
		if s != "" {
			content, _ := json.Marshal(s)
			msgs = append(msgs, chatMessage{Role: "system", Content: content})
		}
	}

	if len(rawInput) == 0 || isJSONNull(rawInput) {
		return msgs, nil
	}

	// `input` is either a string (treated as the user turn) or an array
	// of input items.
	if rawInput[0] == '"' {
		var s string
		if err := json.Unmarshal(rawInput, &s); err != nil {
			return nil, fmt.Errorf("responses→chat: input string: %w", err)
		}
		content, _ := json.Marshal(s)
		msgs = append(msgs, chatMessage{Role: "user", Content: content})
		return msgs, nil
	}

	if rawInput[0] != '[' {
		return nil, errors.New("responses→chat: input must be a string or array")
	}

	var items []json.RawMessage
	if err := json.Unmarshal(rawInput, &items); err != nil {
		return nil, fmt.Errorf("responses→chat: input array: %w", err)
	}
	// Coalesce each assistant turn into one canonical Chat message: an
	// optional content message plus its function_call items collapse to a
	// single {role:assistant, content, tool_calls:[…]} entry, immediately
	// followed by the tool result messages. openIdx tracks the assistant
	// message still open for tool_call attachment (-1 when none). Emitting
	// one assistant message per function_call item — the old behavior —
	// produced consecutive assistant messages and tool results that don't
	// follow their requesting call, which OpenAI tolerates but strict
	// upstreams (GLM/z.ai) reject with a 400.
	openIdx := -1
	// Reasoning items precede the assistant turn they belong to, so their text
	// is held here until that turn exists. Multiple items concatenate in order:
	// the echo has to reproduce the sequence the model generated.
	pendingReasoning := ""
	attachReasoning := func(m *chatMessage) {
		if pendingReasoning == "" {
			return
		}
		m.ReasoningContent += pendingReasoning
		pendingReasoning = ""
	}
	for _, item := range items {
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(item, &head); err != nil {
			return nil, fmt.Errorf("responses→chat: input item: %w", err)
		}
		switch head.Type {
		case "", "message":
			m, err := translateMessageItem(item)
			if err != nil {
				return nil, err
			}
			if m.Role == "assistant" {
				attachReasoning(&m)
			}
			msgs = append(msgs, m)
			if m.Role == "assistant" {
				openIdx = len(msgs) - 1
			} else {
				// A non-assistant turn means the buffered reasoning had no
				// assistant turn to land on; drop it rather than misattribute
				// it to a user/tool message.
				pendingReasoning = ""
				openIdx = -1
			}
		case "function_call":
			tc, err := buildToolCall(item)
			if err != nil {
				return nil, err
			}
			if openIdx >= 0 {
				msgs[openIdx].ToolCalls = append(msgs[openIdx].ToolCalls, tc)
				attachReasoning(&msgs[openIdx])
			} else {
				m := chatMessage{
					Role:      "assistant",
					Content:   json.RawMessage("null"),
					ToolCalls: []chatToolCall{tc},
				}
				attachReasoning(&m)
				msgs = append(msgs, m)
				openIdx = len(msgs) - 1
			}
		case "function_call_output":
			converted, err := translateFunctionCallOutputItem(item)
			if err != nil {
				return nil, err
			}
			msgs = append(msgs, converted...)
			openIdx = -1
		case "reasoning":
			// Carried onto the assistant turn this item precedes, as
			// reasoning_content. The chat schema OpenAI publishes has no such
			// field, but every reasoning-capable upstream this node fronts
			// added one in BOTH directions — the same field the response side
			// of this package already reads. Dropping it here is what makes a
			// model that plans across tool calls lose its plan mid-task.
			// Does not close the open turn.
			pendingReasoning += reasoningItemText(item)
		case "item_reference":
			// An opaque pointer to server-side state a stateless chat upstream
			// does not have; nothing to translate. Does not close the open turn.
		default:
			// Unknown item type — drop rather than fail. Callers may add
			// new item types over time; corrupting the conversation is
			// worse than silently omitting an item the chat-only upstream
			// wouldn't understand anyway.
		}
	}
	return msgs, nil
}

// reasoningItemText pulls the plain-text chain-of-thought out of a Responses
// `reasoning` item, or "" when it carries none.
//
// Two shapes are read. `content[]` holds `reasoning_text` parts — what this
// package's own response side emits when translating a chat upstream's
// reasoning, so it is what a client replays back to us. `summary[]` holds
// `summary_text` parts, which is what native OpenAI-style reasoning items
// carry; it is the fallback because a summary is a lossy stand-in for the full
// trace.
//
// `encrypted_content` is deliberately not read: it is opaque ciphertext, not
// text, and the reasoning-extraction discipline in this package is that an
// encrypted payload never becomes a text field.
func reasoningItemText(item json.RawMessage) string {
	var shaped struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		Summary []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"summary"`
	}
	if err := json.Unmarshal(item, &shaped); err != nil {
		return ""
	}
	var b strings.Builder
	for _, p := range shaped.Content {
		if p.Type == "reasoning_text" || p.Type == "text" {
			b.WriteString(p.Text)
		}
	}
	if b.Len() > 0 {
		return b.String()
	}
	for _, p := range shaped.Summary {
		if p.Type == "summary_text" || p.Type == "text" {
			b.WriteString(p.Text)
		}
	}
	return b.String()
}

func translateMessageItem(item json.RawMessage) (chatMessage, error) {
	var msg struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(item, &msg); err != nil {
		return chatMessage{}, fmt.Errorf("responses→chat: message item: %w", err)
	}
	if msg.Role == "" {
		msg.Role = "user"
	}
	// Map developer → system; chat-completions historically only knows
	// system, and the developer role is a Responses-era distinction the
	// chat-only backend will reject.
	if msg.Role == "developer" {
		msg.Role = "system"
	}

	content, err := convertContent(msg.Content)
	if err != nil {
		return chatMessage{}, err
	}
	return chatMessage{Role: msg.Role, Content: content}, nil
}

// convertContent reduces a Responses content field (string or array of
// content parts) into a chat-completions content value.
//
// Text-only content collapses to a plain JSON string — the historical
// behavior, kept so chat-only upstreams that reject content arrays for
// simple turns are unaffected.
//
// When the content carries one or more `input_image` parts (e.g.
// the image a zs_image_generation tool round attaches for the model to
// describe or edit on the next turn), it is converted to a chat-vision
// content-part array
// ([{type:"text",text:…},{type:"image_url",image_url:{url:…}}]) so a
// vision-capable chat upstream actually sees the image. The bound chat
// model accepting images is the operator's responsibility. Audio and
// other non-text, non-image parts are still dropped — no chat analogue.
func convertContent(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || isJSONNull(raw) {
		return json.Marshal("")
	}
	if raw[0] == '"' {
		// Already a plain string — pass through verbatim.
		return raw, nil
	}
	if raw[0] != '[' {
		return nil, errors.New("responses→chat: content must be string or array")
	}
	var parts []struct {
		Type     string          `json:"type"`
		Text     string          `json:"text"`
		Refusal  string          `json:"refusal"`
		ImageURL json.RawMessage `json:"image_url"`
		Detail   string          `json:"detail"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return nil, fmt.Errorf("responses→chat: content array: %w", err)
	}

	hasImage := false
	for _, p := range parts {
		if p.Type == "input_image" && len(p.ImageURL) > 0 {
			hasImage = true
			break
		}
	}
	if !hasImage {
		var sb strings.Builder
		for _, p := range parts {
			switch p.Type {
			case "input_text", "output_text", "text":
				sb.WriteString(p.Text)
			case "refusal":
				sb.WriteString(p.Refusal)
			}
		}
		return json.Marshal(sb.String())
	}

	// Mixed text + image: emit a chat-vision content-part array, preserving
	// the original part order.
	type chatImageURL struct {
		URL    string `json:"url"`
		Detail string `json:"detail,omitempty"`
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		switch p.Type {
		case "input_text", "output_text", "text":
			if p.Text != "" {
				out = append(out, map[string]any{"type": "text", "text": p.Text})
			}
		case "refusal":
			if p.Refusal != "" {
				out = append(out, map[string]any{"type": "text", "text": p.Refusal})
			}
		case "input_image":
			url := imageURLString(p.ImageURL)
			if url == "" {
				continue
			}
			out = append(out, map[string]any{
				"type":      "image_url",
				"image_url": chatImageURL{URL: url, Detail: p.Detail},
			})
		}
	}
	return json.Marshal(out)
}

// imageURLString extracts the URL from a Responses input_image's
// `image_url` field, which may be a bare string ("data:…" / "https://…")
// or an object {"url":"…"}.
func imageURLString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	if raw[0] == '"' {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return s
		}
		return ""
	}
	var obj struct {
		URL string `json:"url"`
	}
	if json.Unmarshal(raw, &obj) == nil {
		return obj.URL
	}
	return ""
}

// buildToolCall parses a Responses-API function_call input item into a
// single Chat-Completions tool_call. The caller attaches it to the
// assistant message for the turn (grouping parallel calls into one
// message) rather than emitting a standalone assistant message per call —
// strict upstreams (GLM/z.ai) reject the split shape OpenAI tolerates.
func buildToolCall(item json.RawMessage) (chatToolCall, error) {
	var fc struct {
		CallID       string          `json:"call_id"`
		ID           string          `json:"id"`
		Name         string          `json:"name"`
		Arguments    string          `json:"arguments"`
		ExtraContent json.RawMessage `json:"extra_content"`
	}
	if err := json.Unmarshal(item, &fc); err != nil {
		return chatToolCall{}, fmt.Errorf("responses→chat: function_call item: %w", err)
	}
	id := fc.CallID
	if id == "" {
		id = fc.ID
	}
	return chatToolCall{
		ID:   id,
		Type: "function",
		Function: chatFunctionCall{
			Name:      fc.Name,
			Arguments: fc.Arguments,
		},
		Extra: fc.ExtraContent,
	}, nil
}

func translateFunctionCallOutputItem(item json.RawMessage) ([]chatMessage, error) {
	var out struct {
		CallID string          `json:"call_id"`
		Output json.RawMessage `json:"output"`
	}
	if err := json.Unmarshal(item, &out); err != nil {
		return nil, fmt.Errorf("responses→chat: function_call_output item: %w", err)
	}
	// `output` may be a string or a structured object; chat-completions
	// only accepts string content for tool messages, so stringify when
	// we got an object/array.
	var contentStr string
	if len(out.Output) > 0 && out.Output[0] == '"' {
		if err := json.Unmarshal(out.Output, &contentStr); err != nil {
			return nil, fmt.Errorf("responses→chat: function_call_output content: %w", err)
		}
	} else {
		contentStr = string(out.Output)
	}
	encoded, _ := json.Marshal(contentStr)
	return []chatMessage{{
		Role:       "tool",
		Content:    encoded,
		ToolCallID: out.CallID,
	}}, nil
}

// translateTools rewrites a Responses-API tools[] (function definition fields
// hoisted to the top level) into a Chat-Completions tools[] (function
// definition nested under a `function` key). Non-function tools are dropped
// — chat-only backends don't support hosted tools (web_search, file_search,
// etc.); the request would have failed upstream regardless.
func translateTools(raw json.RawMessage) ([]byte, error) {
	var src []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &src); err != nil {
		return nil, fmt.Errorf("responses→chat: tools[]: %w", err)
	}
	dst := make([]map[string]json.RawMessage, 0, len(src))
	for _, t := range src {
		var typ string
		if rawType, ok := t["type"]; ok {
			_ = json.Unmarshal(rawType, &typ)
		}
		if typ != "function" {
			continue
		}
		fn := make(map[string]json.RawMessage, 4)
		for _, k := range []string{"name", "description", "parameters", "strict"} {
			if v, ok := t[k]; ok {
				fn[k] = v
			}
		}
		fnBytes, err := json.Marshal(fn)
		if err != nil {
			return nil, fmt.Errorf("responses→chat: marshal tool function: %w", err)
		}
		dst = append(dst, map[string]json.RawMessage{
			"type":     mustEncode("function"),
			"function": fnBytes,
		})
	}
	return json.Marshal(dst)
}

// translateToolChoice reshapes a Responses-API tool_choice into its
// Chat-Completions form. String values ("auto", "none", "required") are
// identical across both APIs and pass through. A function selector is
// {"type":"function","name":"x"} on Responses but
// {"type":"function","function":{"name":"x"}} on Chat. A value already in
// the nested Chat shape, or any other form, passes through unchanged.
func translateToolChoice(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || raw[0] != '{' {
		return raw, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return nil, fmt.Errorf("responses→chat: tool_choice: %w", err)
	}
	var typ string
	if rawType, ok := obj["type"]; ok {
		_ = json.Unmarshal(rawType, &typ)
	}
	if typ != "function" {
		return raw, nil
	}
	if _, ok := obj["function"]; ok {
		return raw, nil // already Chat-shaped
	}
	name, ok := obj["name"]
	if !ok {
		return raw, nil
	}
	fnBytes, err := json.Marshal(map[string]json.RawMessage{"name": name})
	if err != nil {
		return nil, fmt.Errorf("responses→chat: tool_choice function: %w", err)
	}
	return json.Marshal(map[string]json.RawMessage{
		"type":     mustEncode("function"),
		"function": fnBytes,
	})
}

func mustEncode(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func isJSONNull(b json.RawMessage) bool {
	return len(b) == 4 && b[0] == 'n' && b[1] == 'u' && b[2] == 'l' && b[3] == 'l'
}
