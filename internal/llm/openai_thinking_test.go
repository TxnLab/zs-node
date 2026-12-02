/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// captureBody stands up a stub upstream and returns the body it received.
func captureBody(t *testing.T, call func(p *OpenAIPassthrough) error, baseHost string) []byte {
	t.Helper()
	var got []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "k", 5*time.Second, nil)
	// The dialect is derived from BaseURL, which is the httptest loopback URL
	// here; re-derive it from the base_url the operator would actually set so
	// the test states the real URL rather than a dialect constant.
	p.dialect = inject.InferDialect(baseHost)
	if err := call(p); err != nil {
		t.Fatalf("call: %v", err)
	}
	return got
}

// A z.ai chat request must carry the Preserved Thinking opt-in, or the upstream
// ignores the reasoning_content the stitcher echoes back and GLM loses its plan
// across tool rounds.
func TestPassthrough_ChatCarriesPreservedThinkingForZAI(t *testing.T) {
	body := captureBody(t, func(p *OpenAIPassthrough) error {
		_, err := p.ChatCompletion(context.Background(), []byte(`{"model":"glm-5.2","messages":[]}`))
		return err
	}, "https://api.z.ai/api/paas/v4")

	var obj struct {
		Thinking struct {
			ClearThinking *bool `json:"clear_thinking"`
		} `json:"thinking"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("parse upstream body: %v\n%s", err, body)
	}
	if obj.Thinking.ClearThinking == nil || *obj.Thinking.ClearThinking {
		t.Fatalf("clear_thinking not set false on the outbound chat body:\n%s", body)
	}
}

// The shaping must never reach a non-z.ai upstream — an unknown field is a 400
// on a strict backend.
func TestPassthrough_ChatUnshapedForOtherUpstreams(t *testing.T) {
	const req = `{"model":"gpt-5","messages":[]}`
	body := captureBody(t, func(p *OpenAIPassthrough) error {
		_, err := p.ChatCompletion(context.Background(), []byte(req))
		return err
	}, "https://api.openai.com/v1")
	if strings.Contains(string(body), "thinking") {
		t.Fatalf("non-z.ai upstream received thinking shaping:\n%s", body)
	}
}

// /responses has a different request schema, so the thinking shaping must not
// land there even when the dialect matches. Scope: this body carries no
// `reasoning` key, so it observes the thinking shaper and nothing else — the
// /responses shaper is covered in openai_reasoning_test.go.
func TestPassthrough_ResponsesNeverShaped(t *testing.T) {
	for name, call := range responseEntrypoints(t, `{"model":"glm-5.2","input":"hi"}`) {
		t.Run(name, func(t *testing.T) {
			body := captureBody(t, call, "https://api.z.ai/api/paas/v4")
			if strings.Contains(string(body), "thinking") {
				t.Fatalf("/responses body was shaped:\n%s", body)
			}
		})
	}
}

// End-to-end over the seam that actually failed in production: a client sends
// /v1/responses carrying the model's prior reasoning, the node emulates the
// endpoint on a chat-only z.ai upstream, and BOTH halves of Preserved Thinking
// have to arrive together. reasoning_content alone is ignored without
// clear_thinking:false; clear_thinking:false alone has nothing to preserve.
func TestTranslatedResponses_CarriesReasoningAndPreservedThinking(t *testing.T) {
	var got []byte
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		got, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],` +
			`"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "k", 5*time.Second, nil)
	p.dialect = inject.InferDialect("https://api.z.ai/api/paas/v4")
	provider := WrapWithResponsesTranslation(p, nil)

	// A conversation mid-tool-loop: the model reasoned, called a tool, and the
	// result is being fed back — exactly the turn that degraded.
	_, err := provider.Response(context.Background(), []byte(`{
		"model":"glm-5.2",
		"input":[
			{"type":"message","role":"user","content":[{"type":"input_text","text":"weather?"}]},
			{"type":"reasoning","id":"rs_1","summary":[],"content":[{"type":"reasoning_text","text":"I will call the tool."}]},
			{"type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{}"},
			{"type":"function_call_output","call_id":"call_1","output":"18C"}
		]
	}`))
	if err != nil {
		t.Fatalf("Response: %v", err)
	}

	if gotPath != "/v1/chat/completions" {
		t.Fatalf("upstream path = %q, want the chat endpoint", gotPath)
	}
	var body struct {
		Thinking struct {
			ClearThinking *bool `json:"clear_thinking"`
		} `json:"thinking"`
		Messages []struct {
			Role             string `json:"role"`
			ReasoningContent string `json:"reasoning_content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(got, &body); err != nil {
		t.Fatalf("parse upstream body: %v\n%s", err, got)
	}
	if body.Thinking.ClearThinking == nil || *body.Thinking.ClearThinking {
		t.Errorf("thinking.clear_thinking not false — the upstream will discard prior reasoning:\n%s", got)
	}
	var found string
	for _, m := range body.Messages {
		if m.Role == "assistant" && m.ReasoningContent != "" {
			found = m.ReasoningContent
		}
	}
	if found != "I will call the tool." {
		t.Errorf("assistant reasoning_content = %q, want the model's own reasoning echoed back:\n%s", found, got)
	}
}
