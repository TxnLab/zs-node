/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package responsestochat

import (
	"encoding/json"
	"fmt"
	"strings"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// ChatToResponse converts a non-streaming /v1/chat/completions response body
// into a /v1/responses response body. Mirrors what the streaming translator
// emits in the terminal `response.completed` event so the receipt path's
// extractUsageFromNonStream sees a consistent shape across the two flows.
//
// On a chat error body (top-level `error` object), it's returned unchanged —
// OpenAI errors are the authoritative client-facing representation, and the
// node's error path inside the handler doesn't depend on the wrapping shape.
func ChatToResponse(chatBody []byte) ([]byte, error) {
	if isChatError(chatBody) {
		return chatBody, nil
	}

	var c chatCompletion
	if err := json.Unmarshal(chatBody, &c); err != nil {
		return nil, fmt.Errorf("chat→responses: decode body: %w", err)
	}

	// itemIDSeed is used purely to derive unique-within-response item ids
	// (msg_…, fc_…_N). The top-level response.id is deliberately emitted
	// as the empty string: this response was synthesized from a stateless
	// chat completion, so the upstream has no session to resume. Returning
	// a real-looking id would lure clients into setting
	// previous_response_id on the next turn — the translator strips that
	// field before forwarding (see responsesOnlyFields), so the upstream
	// would silently lose all prior context.
	itemIDSeed := responseIDFromChatID(c.ID)
	output, err := buildOutputItems(itemIDSeed, c.Choices)
	if err != nil {
		return nil, err
	}

	status := "completed"
	if len(c.Choices) > 0 {
		switch c.Choices[0].FinishReason {
		case "length":
			status = "incomplete"
		case "content_filter":
			status = "incomplete"
		}
	}

	resp := map[string]any{
		"id":         "",
		"object":     "response",
		"created_at": c.Created,
		"status":     status,
		"model":      c.Model,
		"output":     output,
	}
	if c.Usage != nil {
		usage := map[string]any{
			"input_tokens":  c.Usage.PromptTokens,
			"output_tokens": c.Usage.outputTokens(),
			"total_tokens":  c.Usage.TotalTokens,
		}
		if cached := c.Usage.cachedTokens(); cached > 0 {
			usage["input_tokens_details"] = map[string]uint64{
				"cached_tokens": cached,
			}
		}
		if reasoning := c.Usage.reasoningTokens(); reasoning > 0 {
			usage["output_tokens_details"] = map[string]uint64{
				"reasoning_tokens": reasoning,
			}
		}
		resp["usage"] = usage
	}
	return json.Marshal(resp)
}

type chatCompletion struct {
	ID      string       `json:"id"`
	Object  string       `json:"object"`
	Created int64        `json:"created"`
	Model   string       `json:"model"`
	Choices []chatChoice `json:"choices"`
	Usage   *chatUsage   `json:"usage,omitempty"`
}

type chatChoice struct {
	Index        int         `json:"index"`
	Message      chatRespMsg `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type chatRespMsg struct {
	Role      string         `json:"role"`
	Content   *string        `json:"content"`
	ToolCalls []chatToolCall `json:"tool_calls,omitempty"`
	Refusal   *string        `json:"refusal,omitempty"`
	// Reasoning extensions — see chatStreamDelta / reasoningText in stream.go.
	ReasoningContent string          `json:"reasoning_content,omitempty"`
	Reasoning        json.RawMessage `json:"reasoning,omitempty"`
}

type chatUsage struct {
	PromptTokens        uint64               `json:"prompt_tokens"`
	CompletionTokens    uint64               `json:"completion_tokens"`
	TotalTokens         uint64               `json:"total_tokens"`
	PromptTokensDetails *promptTokensDetails `json:"prompt_tokens_details,omitempty"`
	// DeepSeek reports its cache-read count at the top level instead of under
	// prompt_tokens_details; folded into the canonical count by cachedTokens().
	PromptCacheHitTokens uint64 `json:"prompt_cache_hit_tokens,omitempty"`
	// Reasoning breakdown — needed because the Responses `output_tokens` this
	// translator emits is defined to INCLUDE reasoning, while some chat
	// upstreams exclude it from completion_tokens. See outputTokens().
	CompletionTokensDetails *completionTokensDetails `json:"completion_tokens_details,omitempty"`
}

type promptTokensDetails struct {
	CachedTokens uint64 `json:"cached_tokens"`
}

type completionTokensDetails struct {
	ReasoningTokens uint64 `json:"reasoning_tokens"`
}

// cachedTokens normalizes the cache-read count across provider shapes
// (prompt_tokens_details.cached_tokens vs. DeepSeek's top-level
// prompt_cache_hit_tokens) so the responses-translation path carries it to the
// client's input_tokens_details and the node's extractResponsesUsage.
func (u *chatUsage) cachedTokens() uint64 {
	if u == nil {
		return 0
	}
	if u.PromptTokensDetails != nil {
		return u.PromptTokensDetails.CachedTokens
	}
	return u.PromptCacheHitTokens
}

// reasoningTokens is the nil-safe reasoning count off the chat-shaped usage.
func (u *chatUsage) reasoningTokens() uint64 {
	if u == nil || u.CompletionTokensDetails == nil {
		return 0
	}
	return u.CompletionTokensDetails.ReasoningTokens
}

// outputTokens is the value to emit as the Responses shape's `output_tokens`.
//
// The two APIs disagree in a way that matters here: OpenAI's Responses API
// defines output_tokens as INCLUDING reasoning, but a chat upstream may report
// completion_tokens as visible output only (xAI/grok). Copying the field
// across verbatim would emit a Responses body that is wrong by its own spec —
// and since the node bills a translated stream by re-reading this very usage
// block (extractResponsesUsage), it would also under-charge the operator.
// prototools.GeneratedOutputTokens only credits reasoning when the upstream's
// own total corroborates that completion excludes it.
func (u *chatUsage) outputTokens() uint64 {
	if u == nil {
		return 0
	}
	return prototools.GeneratedOutputTokens(
		u.PromptTokens, u.CompletionTokens, u.reasoningTokens(), u.TotalTokens)
}

func buildOutputItems(itemIDSeed string, choices []chatChoice) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(choices)+1)
	for _, ch := range choices {
		// Reasoning item — emitted before the message so the output[] order
		// matches native Responses (reasoning, then message). Raw CoT lands in
		// a reasoning_text content part; summary stays empty (the upstream
		// sends full reasoning, not model-authored summaries).
		if r := reasoningText(ch.Message.ReasoningContent, ch.Message.Reasoning); r != "" {
			out = append(out, map[string]any{
				"type":    "reasoning",
				"id":      reasoningItemID(itemIDSeed),
				"status":  "completed",
				"summary": []any{},
				"content": []map[string]any{
					{"type": "reasoning_text", "text": r},
				},
			})
		}
		// Message item — emitted whenever there's text content OR no
		// tool calls. Skipping pure-tool-calls turns matches what the
		// Responses API emits.
		hasText := ch.Message.Content != nil && *ch.Message.Content != ""
		hasRefusal := ch.Message.Refusal != nil && *ch.Message.Refusal != ""
		if hasText || hasRefusal || len(ch.Message.ToolCalls) == 0 {
			content := make([]map[string]any, 0, 2)
			if hasText {
				content = append(content, map[string]any{
					"type": "output_text",
					"text": *ch.Message.Content,
					// Empty annotations[] keeps the shape identical to
					// what real Responses output emits.
					"annotations": []any{},
				})
			}
			if hasRefusal {
				content = append(content, map[string]any{
					"type":    "refusal",
					"refusal": *ch.Message.Refusal,
				})
			}
			out = append(out, map[string]any{
				"type":    "message",
				"id":      messageItemID(itemIDSeed),
				"status":  "completed",
				"role":    "assistant",
				"content": content,
			})
		}
		for i, tc := range ch.Message.ToolCalls {
			item := map[string]any{
				"type":      "function_call",
				"id":        functionCallItemID(itemIDSeed, i),
				"call_id":   tc.ID,
				"name":      tc.Function.Name,
				"arguments": tc.Function.Arguments,
				"status":    "completed",
			}
			// Surface the upstream's opaque per-call state (Gemini's
			// extra_content.google.thought_signature) back to a
			// Responses-ingress client so it can echo it on the next turn —
			// without it the client's resubmission is missing the signature
			// and Gemini 400s. omitempty-equivalent: only set when present.
			if len(tc.Extra) > 0 {
				item["extra_content"] = tc.Extra
			}
			out = append(out, item)
		}
	}
	return out, nil
}

// responseIDFromChatID extracts the upstream chat id's distinguishing
// suffix ("chatcmpl-abc" → "abc") for use as an itemIDSeed. Empty chat
// ids fall back to a "synthetic" sentinel so item ids stay non-empty.
// The result is NEVER used as the top-level response.id — see
// responseObject in stream.go and ChatToResponse in this file.
func responseIDFromChatID(chatID string) string {
	if chatID == "" {
		return "synthetic"
	}
	return strings.TrimPrefix(chatID, "chatcmpl-")
}

func messageItemID(seed string) string {
	return "msg_" + seed
}

func reasoningItemID(seed string) string {
	return "rs_" + seed
}

func functionCallItemID(seed string, idx int) string {
	return fmt.Sprintf("fc_%s_%d", seed, idx)
}

// isChatError peeks at the body for a top-level `error` object. OpenAI uses
// this shape for any error response (4xx/5xx), and the node's error path
// forwards it verbatim — translating it would obscure the actual reason
// the upstream rejected the call.
func isChatError(body []byte) bool {
	var peek struct {
		Error *json.RawMessage `json:"error"`
	}
	if err := json.Unmarshal(body, &peek); err != nil {
		return false
	}
	return peek.Error != nil
}
