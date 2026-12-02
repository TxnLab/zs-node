/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// lmStudioApiV1Payload mirrors a real LM Studio /api/v1/models response.
// Captures the schema variations the parser needs to handle: an LLM
// with a runtime-configured context_length under loaded_instances, an
// unloaded VLM with vision: true, and a plain LLM with no loaded
// instances (max_context_length-only).
const lmStudioApiV1Payload = `{
  "models": [
    {
      "key": "google/gemma-4-26b-a4b",
      "type": "llm",
      "architecture": "gemma4",
      "max_context_length": 262144,
      "capabilities": {
        "reasoning": {"allowed_options": ["off","on"], "default": "on"},
        "trained_for_tool_use": true,
        "vision": true
      },
      "loaded_instances": [{
        "config": {"context_length": 30000, "flash_attention": true},
        "id": "google/gemma-4-26b-a4b"
      }]
    },
    {
      "key": "llava-v1.6-mistral-7b",
      "type": "vlm",
      "max_context_length": 32768,
      "capabilities": {"vision": true},
      "loaded_instances": []
    },
    {
      "key": "qwen2.5-coder-7b-instruct",
      "type": "llm",
      "max_context_length": 131072,
      "capabilities": {"vision": false, "trained_for_tool_use": true},
      "loaded_instances": []
    }
  ]
}`

func TestLMStudioProvider_DiscoveredModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/models" {
			t.Errorf("expected /api/v1/models, got %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(lmStudioApiV1Payload))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 {
		t.Fatalf("expected 3 entries, got %d (%v)", len(got), got)
	}

	loaded := got["google/gemma-4-26b-a4b"]
	if loaded.ContextWindow != 30000 {
		t.Errorf("loaded model context = %d (want runtime config 30000, not training max 262144)", loaded.ContextWindow)
	}
	if !equalSlice(loaded.InputModalities, []string{"text", "image"}) {
		t.Errorf("loaded model input modalities = %v", loaded.InputModalities)
	}

	vlm := got["llava-v1.6-mistral-7b"]
	if vlm.ContextWindow != 32768 {
		t.Errorf("vlm context = %d (want max_context_length 32768)", vlm.ContextWindow)
	}
	if !equalSlice(vlm.InputModalities, []string{"text", "image"}) {
		t.Errorf("vlm input modalities = %v", vlm.InputModalities)
	}

	llm := got["qwen2.5-coder-7b-instruct"]
	if llm.ContextWindow != 131072 {
		t.Errorf("llm context = %d", llm.ContextWindow)
	}
	if !equalSlice(llm.InputModalities, []string{"text"}) {
		t.Errorf("llm input modalities = %v (vision is false)", llm.InputModalities)
	}
}

// TestLMStudioProvider_DiscoveredModels_NotCached confirms the provider
// re-hits /api/v1/models on every call — discovery caching now lives in
// the server-side llm.HealthMonitor, not here, so each call is a fresh
// view of what LM Studio currently has loaded.
func TestLMStudioProvider_DiscoveredModels_NotCached(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(lmStudioApiV1Payload))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	for i := 0; i < 5; i++ {
		if _, err := p.DiscoveredModels(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if hits != 5 {
		t.Errorf("expected one upstream fetch per call (no internal cache), got %d", hits)
	}
}

// A network failure (LM Studio offline) surfaces as an error so the
// HealthMonitor counts it as a failed probe; once LM Studio is back the
// next call succeeds — nothing is cached on either side.
func TestLMStudioProvider_DiscoveredModels_NetworkFailureSurfaced(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		if n == 1 {
			// Force the client to see a transport-style failure by
			// hijacking and closing the connection on the first hit.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("response writer does not support hijack")
			}
			conn, _, err := hj.Hijack()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(lmStudioApiV1Payload))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	if _, err := p.DiscoveredModels(context.Background()); err == nil {
		t.Fatal("expected first call to surface the transport error")
	}
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("second call should hit upstream and succeed, got %v", err)
	}
	if len(got) == 0 {
		t.Errorf("recovered upstream's models missing: %v", got)
	}
}

func TestLMStudioProvider_DiscoveredModels_HtmlSoftFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<html>404</html>`))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("HTML 404 should soft-fail, got %v", err)
	}
	if got != nil {
		t.Errorf("expected nil discovery on parse failure, got %v", got)
	}
}

// The soft failure above must not depend on the 404 carrying an unparseable
// body: whether an older LM Studio answers with HTML or with a JSON error
// object is an accident of the build, and only a TRANSPORT failure means the
// backend is down. Returning the error here instead flips the HealthMonitor to
// "upstream unavailable", which advertises zero models and refuses every
// reserve while /v1/chat/completions works perfectly.
func TestLMStudioProvider_DiscoveredModels_JSONErrorStatusSoftFails(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"unknown route"}`))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("a JSON-bodied 404 must soft-fail like the HTML one, got %v", err)
	}
	if got != nil {
		t.Errorf("expected nil discovery, got %v", got)
	}
}

// The status is the whole signal for the soft-fail callers, so it has to reach
// them as a status — and an operator debugging an admin-gated endpoint has to
// read "401 Unauthorized", not the JSON decoder's complaint about the body.
func TestDoGetJSON_NonSuccessIsATypedStatusError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil)
	_, err := p.getJSON(context.Background(), "/models")
	if !isDiscoveryStatusError(err) {
		t.Fatalf("err = %v (%T), want a *discoveryStatusError", err, err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Errorf("err = %q, want it to name the status", err)
	}
}

// TestLMStudioProvider_ListModels_DelegatesToV1Models confirms the
// provider does NOT take over /v1/models with the LM Studio-native
// rich shape — that endpoint must remain OpenAI-compatible for clients.
func TestLMStudioProvider_ListModels_DelegatesToV1Models(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("expected /v1/models passthrough, got %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"a","object":"model"}]}`))
	}))
	defer srv.Close()

	p := NewLMStudioProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	body, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"object":"list","data":[{"id":"a","object":"model"}]}` {
		t.Errorf("body = %s", body)
	}
}

func equalSlice(a, b []string) bool {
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

func TestLMStudioInputModalities_HandlesArrayCapabilities(t *testing.T) {
	// Some LM Studio versions emit capabilities as an array of strings;
	// ensure the parser still detects vision rather than failing.
	got := lmStudioInputModalities("llm", []byte(`["vision","tool_use"]`))
	if !equalSlice(got, []string{"text", "image"}) {
		t.Errorf("array capabilities: got %v", got)
	}
	got = lmStudioInputModalities("llm", []byte(`["tool_use"]`))
	if !equalSlice(got, []string{"text"}) {
		t.Errorf("array capabilities w/o vision: got %v", got)
	}
}

// TestParseLMStudioModels_ReasoningAndToolUse asserts the reasoning + tool-use
// decode across the fixture's capability shapes.
func TestParseLMStudioModels_ReasoningAndToolUse(t *testing.T) {
	got, err := parseLMStudioModels([]byte(lmStudioApiV1Payload))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	// Object caps with reasoning{allowed_options,default} + trained_for_tool_use.
	gemma := got["google/gemma-4-26b-a4b"]
	if gemma.Reasoning == nil || !gemma.Reasoning.Supported {
		t.Fatalf("gemma reasoning = %+v, want supported", gemma.Reasoning)
	}
	if !equalSlice(gemma.Reasoning.AllowedEfforts, []string{"off", "on"}) {
		t.Errorf("gemma allowed efforts = %v, want [off on]", gemma.Reasoning.AllowedEfforts)
	}
	if gemma.Reasoning.DefaultEffort != "on" {
		t.Errorf("gemma default effort = %q, want on", gemma.Reasoning.DefaultEffort)
	}
	if gemma.ToolUse == nil || !*gemma.ToolUse {
		t.Errorf("gemma tool_use = %v, want *true", gemma.ToolUse)
	}

	// Object caps with only vision → no reasoning, tool_use unknown.
	llava := got["llava-v1.6-mistral-7b"]
	if llava.Reasoning != nil {
		t.Errorf("llava reasoning = %+v, want nil", llava.Reasoning)
	}
	if llava.ToolUse != nil {
		t.Errorf("llava tool_use = %v, want nil", llava.ToolUse)
	}

	// Object caps {vision:false, trained_for_tool_use:true} → tool_use only.
	qwen := got["qwen2.5-coder-7b-instruct"]
	if qwen.ToolUse == nil || !*qwen.ToolUse {
		t.Errorf("qwen tool_use = %v, want *true", qwen.ToolUse)
	}
	if qwen.Reasoning != nil {
		t.Errorf("qwen reasoning = %+v, want nil", qwen.Reasoning)
	}
}

func TestParseParamsString(t *testing.T) {
	cases := []struct {
		in   string
		want uint64
	}{
		{"4B", 4_000_000_000},
		{"26B", 26_000_000_000},
		{"30.5B", 30_500_000_000},
		{"7.62B", 7_620_000_000},
		{"512M", 512_000_000},
		{"1.5m", 1_500_000},
		{"4b", 4_000_000_000},
		{" 8B ", 8_000_000_000},
		{"", 0},
		{"garbage", 0},
		{"100", 0}, // no B/M suffix
		{"B", 0},   // no number
		{"-4B", 0},
	}
	for _, tc := range cases {
		if got := parseParamsString(tc.in); got != tc.want {
			t.Errorf("parseParamsString(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestParseLMStudioModels_Coordinates(t *testing.T) {
	payload := `{"models":[
		{"key":"qwen2.5-7b","type":"llm","max_context_length":131072,"architecture":"qwen2","quantization":"Q4_K_M","params_string":"7.62B"},
		{"key":"object-quant","type":"llm","max_context_length":8192,"quantization":{"name":"Q8_0","bits_per_weight":8},"params_string":"3B"},
		{"key":"bad-quant","type":"llm","max_context_length":8192,"quantization":[1,2,3],"params_string":"3B"},
		{"key":"bare","type":"llm","max_context_length":4096}
	]}`
	got, err := parseLMStudioModels([]byte(payload))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}

	q := got["qwen2.5-7b"]
	if q.Quantization != "Q4_K_M" {
		t.Errorf("quantization = %q, want Q4_K_M", q.Quantization)
	}
	if q.Parameters != 7_620_000_000 {
		t.Errorf("parameters = %d, want 7_620_000_000", q.Parameters)
	}

	// Newer LM Studio /api/v1 builds report quantization as an object — it
	// must decode to its name, not fail the whole models parse.
	obj := got["object-quant"]
	if obj.Quantization != "Q8_0" {
		t.Errorf("object quantization = %q, want Q8_0", obj.Quantization)
	}
	if obj.Parameters != 3_000_000_000 {
		t.Errorf("object parameters = %d, want 3_000_000_000", obj.Parameters)
	}

	// An unexpected quantization shape degrades to "" without dropping the
	// model or failing the parse (taxonomy is advisory).
	bad := got["bad-quant"]
	if bad.Quantization != "" {
		t.Errorf("bad-shape quantization = %q, want \"\"", bad.Quantization)
	}
	if bad.Parameters != 3_000_000_000 {
		t.Errorf("bad-shape parameters = %d, want 3_000_000_000", bad.Parameters)
	}

	// A model with no taxonomy fields leaves them zero (the runner said nothing).
	bare := got["bare"]
	if bare.Quantization != "" || bare.Parameters != 0 {
		t.Errorf("bare taxonomy = {%q,%d}, want all zero", bare.Quantization, bare.Parameters)
	}
}

// TestLMStudioReasoningAndToolUse_ArrayAndBadShape covers the array form and
// the soft-degrade on absent / malformed capabilities.
func TestLMStudioReasoningAndToolUse_ArrayAndBadShape(t *testing.T) {
	// Array form: "reasoning" sets support (no taxonomy), "tool_use" sets true.
	r, tu := lmStudioReasoningAndToolUse([]byte(`["reasoning","tool_use"]`))
	if r == nil || !r.Supported || len(r.AllowedEfforts) != 0 {
		t.Errorf("array reasoning = %+v, want supported w/o taxonomy", r)
	}
	if tu == nil || !*tu {
		t.Errorf("array tool_use = %v, want *true", tu)
	}

	// Array without either → both nil.
	r, tu = lmStudioReasoningAndToolUse([]byte(`["vision"]`))
	if r != nil || tu != nil {
		t.Errorf("array w/o caps = (%+v, %v), want (nil, nil)", r, tu)
	}

	// Absent / malformed → (nil, nil).
	for _, raw := range []string{``, `   `, `42`, `"x"`, `{`} {
		if r, tu := lmStudioReasoningAndToolUse([]byte(raw)); r != nil || tu != nil {
			t.Errorf("caps %q → (%+v, %v), want (nil, nil)", raw, r, tu)
		}
	}
}

// TestLMStudioReasoningAndToolUse_ObjectFieldsIndependent asserts the two
// object-form capability fields decode independently: an unexpected shape on
// one must not discard a valid value on the other, and a bare-bool reasoning
// is tolerated.
func TestLMStudioReasoningAndToolUse_ObjectFieldsIndependent(t *testing.T) {
	// A bool-shaped `reasoning` (not the documented object) must NOT nuke a
	// valid trained_for_tool_use — the regression the independent decode fixes.
	r, tu := lmStudioReasoningAndToolUse([]byte(`{"reasoning":true,"trained_for_tool_use":true}`))
	if r == nil || !r.Supported || len(r.AllowedEfforts) != 0 {
		t.Errorf("bool reasoning = %+v, want supported w/o taxonomy", r)
	}
	if tu == nil || !*tu {
		t.Errorf("tool_use = %v, want *true (must survive the bool reasoning)", tu)
	}

	// reasoning:false → explicit unsupported (distinct from nil); tool_use absent → nil.
	r, tu = lmStudioReasoningAndToolUse([]byte(`{"reasoning":false}`))
	if r == nil || r.Supported {
		t.Errorf("reasoning:false = %+v, want non-nil unsupported", r)
	}
	if tu != nil {
		t.Errorf("absent tool_use = %v, want nil", tu)
	}

	// A garbage `trained_for_tool_use` shape must not discard a valid object reasoning.
	r, tu = lmStudioReasoningAndToolUse([]byte(`{"reasoning":{"allowed_options":["off","high"],"default":"high"},"trained_for_tool_use":"yes"}`))
	if r == nil || !r.Supported || !equalSlice(r.AllowedEfforts, []string{"off", "high"}) || r.DefaultEffort != "high" {
		t.Errorf("reasoning = %+v, want supported [off high] default high (survives bad tool_use)", r)
	}
	if tu != nil {
		t.Errorf("malformed tool_use = %v, want nil (soft-degrade)", tu)
	}
}
