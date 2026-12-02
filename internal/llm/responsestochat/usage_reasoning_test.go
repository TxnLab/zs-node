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

// grokChatUsage is a chat-shaped usage block from an upstream that reports
// reasoning OUTSIDE completion_tokens (xAI/grok): 2497 + 7 + 153 == 2657.
const grokChatUsage = `{"prompt_tokens":2497,"completion_tokens":7,"total_tokens":2657,` +
	`"completion_tokens_details":{"reasoning_tokens":153}}`

type translatedUsage struct {
	InputTokens         uint64 `json:"input_tokens"`
	OutputTokens        uint64 `json:"output_tokens"`
	TotalTokens         uint64 `json:"total_tokens"`
	OutputTokensDetails *struct {
		ReasoningTokens uint64 `json:"reasoning_tokens"`
	} `json:"output_tokens_details"`
}

// TestChatToResponse_OutputTokensIncludesReasoning pins the non-streaming
// translation. The Responses API defines output_tokens as INCLUDING reasoning,
// so copying a grok completion_tokens across verbatim would emit a body that
// contradicts its own total — and the node bills a translated response by
// re-reading this block, so it would under-charge too.
func TestChatToResponse_OutputTokensIncludesReasoning(t *testing.T) {
	chat := []byte(`{"id":"chatcmpl-abc","object":"chat.completion","created":1,"model":"grok-4.5",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],` +
		`"usage":` + grokChatUsage + `}`)

	out, err := ChatToResponse(chat)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var body struct {
		Usage translatedUsage `json:"usage"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode translated body: %v", err)
	}
	if body.Usage.OutputTokens != 160 {
		t.Fatalf("output_tokens = %d, want 160 (7 visible + 153 reasoning)", body.Usage.OutputTokens)
	}
	if body.Usage.OutputTokensDetails == nil || body.Usage.OutputTokensDetails.ReasoningTokens != 153 {
		t.Fatalf("output_tokens_details = %+v, want reasoning_tokens 153", body.Usage.OutputTokensDetails)
	}
}

// TestChatToResponse_ReasoningAlreadyIncluded is the no-double-count twin:
// an OpenAI-convention upstream (total == prompt + completion) must translate
// output_tokens through unchanged.
func TestChatToResponse_ReasoningAlreadyIncluded(t *testing.T) {
	chat := []byte(`{"id":"chatcmpl-abc","object":"chat.completion","created":1,"model":"o4",` +
		`"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],` +
		`"usage":{"prompt_tokens":2497,"completion_tokens":160,"total_tokens":2657,` +
		`"completion_tokens_details":{"reasoning_tokens":153}}}`)

	out, err := ChatToResponse(chat)
	if err != nil {
		t.Fatalf("ChatToResponse: %v", err)
	}
	var body struct {
		Usage translatedUsage `json:"usage"`
	}
	if err := json.Unmarshal(out, &body); err != nil {
		t.Fatalf("decode translated body: %v", err)
	}
	if body.Usage.OutputTokens != 160 {
		t.Fatalf("output_tokens = %d, want 160 unchanged", body.Usage.OutputTokens)
	}
}

// TestStreamTranslator_OutputTokensIncludesReasoning is the streaming twin:
// the usage folded into the terminal response.completed event must carry the
// reasoning-inclusive count, since that event is what the node's
// extractResponsesUsage bills off.
func TestStreamTranslator_OutputTokensIncludesReasoning(t *testing.T) {
	tr := NewStreamTranslator()
	var frames []string
	emit := func(f []byte) error {
		frames = append(frames, string(f))
		return nil
	}

	content := []byte(`{"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"grok-4.5",` +
		`"choices":[{"index":0,"delta":{"role":"assistant","content":"hi"},"finish_reason":null}]}`)
	if err := tr.Translate(content, emit); err != nil {
		t.Fatalf("Translate content: %v", err)
	}
	stop := []byte(`{"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"grok-4.5",` +
		`"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)
	if err := tr.Translate(stop, emit); err != nil {
		t.Fatalf("Translate stop: %v", err)
	}
	usageChunk := []byte(`{"id":"chatcmpl-abc","object":"chat.completion.chunk","created":1,"model":"grok-4.5",` +
		`"choices":[],"usage":` + grokChatUsage + `}`)
	if err := tr.Translate(usageChunk, emit); err != nil {
		t.Fatalf("Translate usage: %v", err)
	}
	if err := tr.Finish(emit); err != nil {
		t.Fatalf("Finish: %v", err)
	}

	var completed string
	for _, f := range frames {
		if strings.Contains(f, `"type":"response.completed"`) {
			completed = f
		}
	}
	if completed == "" {
		t.Fatalf("no response.completed frame emitted; frames: %v", frames)
	}

	var ev struct {
		Response struct {
			Usage translatedUsage `json:"usage"`
		} `json:"response"`
	}
	if err := json.Unmarshal([]byte(completed), &ev); err != nil {
		t.Fatalf("decode response.completed: %v", err)
	}
	if ev.Response.Usage.OutputTokens != 160 {
		t.Fatalf("output_tokens = %d, want 160 (7 visible + 153 reasoning)", ev.Response.Usage.OutputTokens)
	}
	if ev.Response.Usage.OutputTokensDetails == nil ||
		ev.Response.Usage.OutputTokensDetails.ReasoningTokens != 153 {
		t.Fatalf("output_tokens_details = %+v, want reasoning_tokens 153",
			ev.Response.Usage.OutputTokensDetails)
	}
}
