/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func TestExtractRawUsage(t *testing.T) {
	cases := []struct {
		name  string
		frame string
		want  string // "" => nil
	}{
		{"chat usage", `{"choices":[],"usage":{"prompt_tokens":10,"prompt_cache_hit_tokens":4}}`, `{"prompt_tokens":10,"prompt_cache_hit_tokens":4}`},
		{"responses usage", `{"type":"response.completed","response":{"usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":3}}}}`, `{"input_tokens":10,"input_tokens_details":{"cached_tokens":3}}`},
		{"content delta, no usage", `{"choices":[{"delta":{"content":"x"}}]}`, ``},
		{"null usage", `{"usage":null}`, ``},
		{"done sentinel", `[DONE]`, ``},
		{"garbage", `not-json`, ``},
	}
	for _, c := range cases {
		got := extractRawUsage([]byte(c.frame))
		if c.want == "" {
			if got != nil {
				t.Errorf("%s: got %s, want nil", c.name, got)
			}
			continue
		}
		if string(got) != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestMaybeLogRawUsage_GatedAndCaptures(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	// DeepSeek-style top-level cache field plus a hypothetical unknown field —
	// the point of the diagnostic is to surface fields the decoder ignores.
	frame := []byte(`{"choices":[],"usage":{"prompt_tokens":10,"prompt_cache_hit_tokens":4,"vendor_cache":7}}`)

	// Off by default: nothing logged.
	off := NewOpenAIPassthrough("http://x/v1", "", 0, logger)
	off.maybeLogRawUsage(frame)
	if buf.Len() != 0 {
		t.Fatalf("logged while disabled: %s", buf.String())
	}

	// Enabled: logs the raw usage object verbatim, including fields the node
	// doesn't decode (vendor_cache).
	on := NewOpenAIPassthrough("http://x/v1", "", 0, logger).WithRawUsageLog(true)
	on.maybeLogRawUsage(frame)
	out := buf.String()
	if !strings.Contains(out, "raw upstream usage") {
		t.Errorf("missing log message: %s", out)
	}
	if !strings.Contains(out, "prompt_cache_hit_tokens") || !strings.Contains(out, "vendor_cache") {
		t.Errorf("raw usage did not preserve all fields: %s", out)
	}

	// A content-delta frame with no usage object must not log.
	buf.Reset()
	on.maybeLogRawUsage([]byte(`{"choices":[{"delta":{"content":"hi"}}]}`))
	if buf.Len() != 0 {
		t.Errorf("logged a frame with no usage: %s", buf.String())
	}
}

func TestOpenAIPassthrough_ChatCompletion(t *testing.T) {
	var gotAuth, gotCT, gotPath string
	var gotBody []byte

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-abc","choices":[]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk-test", 0, nil)
	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"gpt-4"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("chatcmpl-abc")) {
		t.Errorf("resp = %s", resp)
	}
	if gotAuth != "Bearer sk-test" {
		t.Errorf("Authorization = %q", gotAuth)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q", gotCT)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q", gotPath)
	}
	if !bytes.Equal(gotBody, []byte(`{"model":"gpt-4"}`)) {
		t.Errorf("body mismatch: %s", gotBody)
	}
}

func TestOpenAIPassthrough_EmptyKeyOmitsAuthHeader(t *testing.T) {
	// LM Studio and llama-server don't authenticate by default. The
	// runtime-aware providers leave APIKey="" and rely on this branch.
	var sawAuth bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, sawAuth = r.Header["Authorization"]
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "", 0, nil)
	if _, err := p.ChatCompletion(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if sawAuth {
		t.Errorf("Authorization header should be omitted when APIKey is empty")
	}

	// Also covers the GET path (used by ListModels/GetModel).
	if _, err := p.ListModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if sawAuth {
		t.Errorf("Authorization header should be omitted on GET when APIKey is empty")
	}
}

func TestOpenAIPassthrough_IgnoresClientAuth(t *testing.T) {
	// Confirm the provider injects its own Authorization even when caller
	// state is ambiguous — the node must never propagate a client bearer.
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk-node", 0, nil)
	_, _ = p.ChatCompletion(context.Background(), []byte(`{}`))
	if gotAuth != "Bearer sk-node" {
		t.Errorf("Authorization = %q, want node key", gotAuth)
	}
}

func TestOpenAIPassthrough_ForwardsUpstreamErrorBody(t *testing.T) {
	// Non-2xx upstream responses should still return the body bytes
	// so the proxy/client can render the OpenAI error shape, AND
	// surface a typed *UpstreamError so the handler can log/metric
	// and propagate the upstream's HTTP status.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad","code":"context_length_exceeded","type":"invalid_request_error"}}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	resp, err := p.ChatCompletion(context.Background(), []byte(`{}`))
	if !bytes.Contains(resp, []byte(`"bad"`)) {
		t.Errorf("resp = %s", resp)
	}
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if uerr.Status != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", uerr.Status)
	}
	if uerr.Code != "context_length_exceeded" {
		t.Errorf("code = %q, want context_length_exceeded", uerr.Code)
	}
	if uerr.Message != "bad" {
		t.Errorf("message = %q, want bad", uerr.Message)
	}
}

func TestOpenAIPassthrough_Stream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "text/event-stream" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"Hello\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"delta\":\" world\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3", len(frames))
	}
	if string(frames[0]) != `{"delta":"Hello"}` {
		t.Errorf("frame[0] = %s", frames[0])
	}
	if string(frames[1]) != `{"delta":" world"}` {
		t.Errorf("frame[1] = %s", frames[1])
	}
	if string(frames[2]) != "[DONE]" {
		t.Errorf("frame[2] = %s", frames[2])
	}
}

func TestOpenAIPassthrough_Stream_NonSSEUpstream(t *testing.T) {
	// Upstream that returns JSON instead of SSE (a real error case) is
	// surfaced as a typed *UpstreamError carrying the raw body so the
	// handler can reshape into a wire-correct error event for the
	// endpoint. Emitting the body verbatim as a single SSE frame would
	// produce something the openai-go SDK can't classify, so the frame
	// is intentionally NOT emitted from this layer.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(500)
		_, _ = w.Write([]byte(`{"error":{"message":"boom","code":"server_error","type":"server_error"}}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if uerr.Status != 500 {
		t.Errorf("status = %d, want 500", uerr.Status)
	}
	if uerr.Code != "server_error" {
		t.Errorf("code = %q, want server_error", uerr.Code)
	}
	if !bytes.Contains(uerr.Body, []byte("boom")) {
		t.Errorf("body = %s", uerr.Body)
	}
	if len(frames) != 0 {
		t.Errorf("got %d frames, want 0 (handler reshapes the error)", len(frames))
	}
}

func TestOpenAIPassthrough_Stream_EmitErrorAborts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: a\n\ndata: b\n\ndata: [DONE]\n\n")
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	count := 0
	err := p.ChatCompletionStream(context.Background(), []byte(`{}`), func(f []byte) error {
		count++
		if count == 1 {
			return io.ErrUnexpectedEOF
		}
		return nil
	})
	if err == nil {
		t.Fatal("want error propagated from emit")
	}
	if count != 1 {
		t.Errorf("emit called %d times after returning error, want 1", count)
	}
}

func TestOpenAIPassthrough_Stream_InBandErrorFrame(t *testing.T) {
	// vLLM/SGLang stream some rejections (e.g. the image-cap 400) as a 200 +
	// `data: {"error":…}` frame — the HTTP status stays 200, the real status
	// rides error.code. The pump must convert a PRE-CONTENT error frame into a
	// typed *UpstreamError (Status from the numeric code) WITHOUT emitting it,
	// so the handler's image-cap auto-clamp retry engages.
	const errFrame = `{"error":{"message":"At most 2 image(s) may be provided in one prompt. (parameter=image)","type":"BadRequestError","param":"image","code":400}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "data: "+errFrame+"\n\n")
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if uerr.Status != 400 {
		t.Errorf("status = %d, want 400 (from numeric error.code)", uerr.Status)
	}
	if !strings.Contains(uerr.Message, "At most 2 image") {
		t.Errorf("message = %q, want the image-cap text", uerr.Message)
	}
	if len(frames) != 0 {
		t.Errorf("got %d frames, want 0 (error converted, not emitted)", len(frames))
	}
}

func TestOpenAIPassthrough_Stream_ContentThenErrorForwarded(t *testing.T) {
	// An error frame that arrives AFTER real content can't be intercepted (the
	// content is already on the wire): it is forwarded verbatim like any mid-
	// stream frame, and no synthesized error is raised.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		_, _ = io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n")
		_, _ = io.WriteString(w, "data: {\"error\":{\"message\":\"boom\",\"code\":400}}\n\n")
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatalf("err = %v, want nil (post-content error is forwarded, not raised)", err)
	}
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2 (content + forwarded error)", len(frames))
	}
	if !bytes.Contains(frames[1], []byte("boom")) {
		t.Errorf("second frame should be the forwarded error: %s", frames[1])
	}
}

func TestOpenAIPassthrough_Stream_2xxJSONErrorBody(t *testing.T) {
	// A streaming request answered 200 with a NON-SSE application/json error
	// body is also an in-band error: convert to a typed *UpstreamError rather
	// than emitting the raw bytes as a frame.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"error":{"message":"At most 2 image(s) may be provided in one prompt.","code":400}}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if uerr.Status != 400 {
		t.Errorf("status = %d, want 400", uerr.Status)
	}
	if len(frames) != 0 {
		t.Errorf("got %d frames, want 0 (in-band error converted, not emitted)", len(frames))
	}
}

func TestOpenAIPassthrough_ListModels(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/models" {
			t.Errorf("got %s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	resp, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("list")) {
		t.Errorf("resp = %s", resp)
	}
}

func TestOpenAIPassthrough_DiscoveredModels(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/v1/models" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"gpt-4"},{"id":"gpt-4o-mini"},{"id":""}]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := got["gpt-4"]; !ok {
		t.Errorf("missing gpt-4 in %+v", got)
	} else if d.ContextWindow != 0 {
		t.Errorf("gpt-4 ContextWindow = %d, want 0 (real OpenAI omits max_model_len)", d.ContextWindow)
	}
	if _, ok := got["gpt-4o-mini"]; !ok {
		t.Errorf("missing gpt-4o-mini in %+v", got)
	}
	if _, ok := got[""]; ok {
		t.Errorf("empty id should be skipped, got %+v", got)
	}
	// No internal cache — each call re-hits /v1/models. (The server-side
	// llm.HealthMonitor owns the discovery cadence and the cached view
	// the per-request consumers read.)
	if _, err := p.DiscoveredModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if hits != 2 {
		t.Errorf("upstream hits = %d, want 2 (no internal cache)", hits)
	}
}

// TestOpenAIPassthrough_DiscoveredModels_VLLMMaxModelLen covers the
// vLLM / SGLang shape: /v1/models entries carry max_model_len reflecting
// the runtime --max-model-len cap. That value must populate
// DiscoveredModel.ContextWindow so reserve admission and
// /v1/zs/details enforce/advertise the actual server ceiling rather
// than the model card's training max.
func TestOpenAIPassthrough_DiscoveredModels_VLLMMaxModelLen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"id":"llama-3.1-70b","max_model_len":32768},
			{"id":"qwen-2.5-coder-32b","max_model_len":0},
			{"id":"mistral-7b"}
		]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "", 0, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if d := got["llama-3.1-70b"]; d.ContextWindow != 32768 {
		t.Errorf("llama-3.1-70b ContextWindow = %d, want 32768", d.ContextWindow)
	}
	// max_model_len: 0 is treated as absent — no cap declared, fall
	// through to whatever the proxy / config provides.
	if d := got["qwen-2.5-coder-32b"]; d.ContextWindow != 0 {
		t.Errorf("qwen-2.5-coder-32b ContextWindow = %d, want 0", d.ContextWindow)
	}
	if d := got["mistral-7b"]; d.ContextWindow != 0 {
		t.Errorf("mistral-7b ContextWindow = %d, want 0", d.ContextWindow)
	}
}

// TestOpenAIPassthrough_DiscoveredModels_MoonshotExtensions covers
// Moonshot's (Kimi) extended /v1/models card: the passthrough reads
// context_length (as ContextWindow), supports_image_in/_video_in (input
// modalities), supports_reasoning + the effort taxonomy, and derives
// tool-use from owned_by. Payload is a trimmed capture of a real Kimi API
// response.
func TestOpenAIPassthrough_DiscoveredModels_MoonshotExtensions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"id":"kimi-k3","owned_by":"moonshot","supports_image_in":true,"supports_video_in":true,"supports_reasoning":true,"supports_dynamic_tools":true,"think_efforts":{"support":true,"valid_efforts":["max"],"default_effort":"max"},"reasoning_efforts":{"support":true,"valid_efforts":["max"],"default_effort":"max"},"context_length":1048576},
			{"id":"kimi-k2.7-code","owned_by":"moonshot","supports_image_in":true,"supports_video_in":true,"supports_reasoning":true,"context_length":262144}
		]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	k3, ok := got["kimi-k3"]
	if !ok {
		t.Fatalf("missing kimi-k3 in %+v", got)
	}
	// context_length populates ContextWindow (Moonshot omits max_model_len).
	if k3.ContextWindow != 1048576 {
		t.Errorf("kimi-k3 ContextWindow = %d, want 1048576", k3.ContextWindow)
	}
	if want := []string{"text", "image", "video"}; !slices.Equal(k3.InputModalities, want) {
		t.Errorf("kimi-k3 InputModalities = %v, want %v", k3.InputModalities, want)
	}
	if k3.Reasoning == nil || !k3.Reasoning.Supported {
		t.Fatalf("kimi-k3 Reasoning = %+v, want supported", k3.Reasoning)
	}
	if want := []string{"max"}; !slices.Equal(k3.Reasoning.AllowedEfforts, want) {
		t.Errorf("kimi-k3 AllowedEfforts = %v, want %v", k3.Reasoning.AllowedEfforts, want)
	}
	if k3.Reasoning.DefaultEffort != "max" {
		t.Errorf("kimi-k3 DefaultEffort = %q, want max", k3.Reasoning.DefaultEffort)
	}
	if k3.ToolUse == nil || !*k3.ToolUse {
		t.Errorf("kimi-k3 ToolUse = %v, want &true", k3.ToolUse)
	}

	// k2.7-code signals reasoning but ships no effort taxonomy and no
	// supports_dynamic_tools — reasoning is supported-without-tiers, and
	// ToolUse is still &true because the whole Moonshot family (keyed off
	// owned_by) supports function-calling, not just the models that happen to
	// carry the narrower supports_dynamic_tools flag.
	k27, ok := got["kimi-k2.7-code"]
	if !ok {
		t.Fatalf("missing kimi-k2.7-code in %+v", got)
	}
	if k27.ContextWindow != 262144 {
		t.Errorf("kimi-k2.7-code ContextWindow = %d, want 262144", k27.ContextWindow)
	}
	if want := []string{"text", "image", "video"}; !slices.Equal(k27.InputModalities, want) {
		t.Errorf("kimi-k2.7-code InputModalities = %v, want %v", k27.InputModalities, want)
	}
	if k27.Reasoning == nil || !k27.Reasoning.Supported {
		t.Fatalf("kimi-k2.7-code Reasoning = %+v, want supported", k27.Reasoning)
	}
	if len(k27.Reasoning.AllowedEfforts) != 0 || k27.Reasoning.DefaultEffort != "" {
		t.Errorf("kimi-k2.7-code effort taxonomy = %+v, want empty", k27.Reasoning)
	}
	if k27.ToolUse == nil || !*k27.ToolUse {
		t.Errorf("kimi-k2.7-code ToolUse = %v, want &true (Moonshot family)", k27.ToolUse)
	}
}

// TestOpenAIPassthrough_DiscoveredModels_ExplicitModalities covers the standard
// input_modalities / output_modalities arrays xAI (and other gateways) publish:
// they're authoritative (so grok-4.x isn't mis-detected text-only), non-canonical
// extras like "pdf" are dropped, "text" is ensured as the base, and the explicit
// array wins over the Moonshot supports_* flags.
func TestOpenAIPassthrough_DiscoveredModels_ExplicitModalities(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"id":"grok-4.5","input_modalities":["text","image","pdf"],"output_modalities":["text"]},
			{"id":"vision-only","input_modalities":["image"]},
			{"id":"array-wins","input_modalities":["text"],"supports_image_in":true},
			{"id":"plain","owned_by":"openai"}
		]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// xAI vision model: "pdf" dropped, text+image kept, output text.
	if want := []string{"text", "image"}; !slices.Equal(got["grok-4.5"].InputModalities, want) {
		t.Errorf("grok-4.5 InputModalities = %v, want %v", got["grok-4.5"].InputModalities, want)
	}
	if want := []string{"text"}; !slices.Equal(got["grok-4.5"].OutputModalities, want) {
		t.Errorf("grok-4.5 OutputModalities = %v, want %v", got["grok-4.5"].OutputModalities, want)
	}
	// Array without text gets "text" prepended.
	if want := []string{"text", "image"}; !slices.Equal(got["vision-only"].InputModalities, want) {
		t.Errorf("vision-only InputModalities = %v, want %v", got["vision-only"].InputModalities, want)
	}
	// Explicit array wins over the Moonshot flag: text-only, not image.
	if want := []string{"text"}; !slices.Equal(got["array-wins"].InputModalities, want) {
		t.Errorf("array-wins InputModalities = %v, want %v (explicit array wins)", got["array-wins"].InputModalities, want)
	}
	// No modality info at all ⇒ nil (config stays authoritative).
	if got["plain"].InputModalities != nil {
		t.Errorf("plain InputModalities = %v, want nil", got["plain"].InputModalities)
	}
}

// TestOpenAIPassthrough_DiscoveredModels_NonMoonshotNoCapabilities locks the
// backward-compat guarantee: an upstream that carries none of the Moonshot
// extensions (real OpenAI, vanilla vLLM) yields a bare DiscoveredModel —
// InputModalities / Reasoning / ToolUse all nil so operator config stays
// authoritative — and max_model_len takes precedence over context_length
// when both are present.
func TestOpenAIPassthrough_DiscoveredModels_NonMoonshotNoCapabilities(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"object":"list","data":[
			{"id":"gpt-4o","owned_by":"openai"},
			{"id":"local-vlm","owned_by":"vllm","supports_video_in":true,"max_model_len":32768,"context_length":65536}
		]}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}

	// A plain OpenAI entry: no capability signal at all → every optional field nil.
	gpt := got["gpt-4o"]
	if gpt.InputModalities != nil || gpt.Reasoning != nil || gpt.ToolUse != nil {
		t.Errorf("gpt-4o = %+v, want all capability fields nil", gpt)
	}
	if gpt.ContextWindow != 0 {
		t.Errorf("gpt-4o ContextWindow = %d, want 0", gpt.ContextWindow)
	}

	// max_model_len (runtime cap) wins over context_length when both present;
	// a non-Moonshot owner does not get the family tool-use default even with
	// a video-in flag set. video-only → ["text","video"] (no "image").
	vlm := got["local-vlm"]
	if vlm.ContextWindow != 32768 {
		t.Errorf("local-vlm ContextWindow = %d, want 32768 (max_model_len wins)", vlm.ContextWindow)
	}
	if want := []string{"text", "video"}; !slices.Equal(vlm.InputModalities, want) {
		t.Errorf("local-vlm InputModalities = %v, want %v", vlm.InputModalities, want)
	}
	if vlm.ToolUse != nil {
		t.Errorf("local-vlm ToolUse = %v, want nil (non-Moonshot owner)", *vlm.ToolUse)
	}
}

func TestOpenAIPassthrough_GetModel(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models/gpt-4" {
			t.Errorf("path = %q", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"id":"gpt-4","object":"model"}`))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/v1", "sk", 0, nil)
	resp, err := p.GetModel(context.Background(), "gpt-4")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("gpt-4")) {
		t.Errorf("resp = %s", resp)
	}
}

// TestOpenAIPassthrough_NonV1RootedBaseURL is the z.ai regression: a base
// URL like https://api.z.ai/api/paas/v4 must have /chat/completions and
// /models appended directly, not /v1/chat/completions, because z.ai's
// OpenAI-compatible API root is not /v1-rooted. Same shape covers any
// future provider whose API is rooted at a non-/v1 path. Covers both
// non-streaming and streaming paths since they share the BaseURL+path
// concatenation but go through separate methods (postJSON vs. postStream).
func TestOpenAIPassthrough_NonV1RootedBaseURL(t *testing.T) {
	var gotChatPath, gotModelsPath, gotResponsesPath, gotModelByIDPath string
	var gotChatStreamPath, gotResponsesStreamPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streaming := r.Header.Get("Accept") == "text/event-stream"
		switch {
		case r.URL.Path == "/api/paas/v4/chat/completions" && streaming:
			gotChatStreamPath = r.URL.Path
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		case r.URL.Path == "/api/paas/v4/chat/completions":
			gotChatPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/paas/v4/responses" && streaming:
			gotResponsesStreamPath = r.URL.Path
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
		case r.URL.Path == "/api/paas/v4/responses":
			gotResponsesPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/paas/v4/models":
			gotModelsPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/api/paas/v4/models/some-model":
			gotModelByIDPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{}`))
		default:
			t.Errorf("unexpected path: %q (streaming=%v)", r.URL.Path, streaming)
		}
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL+"/api/paas/v4", "sk", 0, nil)
	if _, err := p.ChatCompletion(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Response(context.Background(), []byte(`{}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ListModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.GetModel(context.Background(), "some-model"); err != nil {
		t.Fatal(err)
	}
	if err := p.ChatCompletionStream(context.Background(), []byte(`{}`), func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := p.ResponseStream(context.Background(), []byte(`{}`), func([]byte) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if gotChatPath != "/api/paas/v4/chat/completions" {
		t.Errorf("chat path = %q", gotChatPath)
	}
	if gotResponsesPath != "/api/paas/v4/responses" {
		t.Errorf("responses path = %q", gotResponsesPath)
	}
	if gotModelsPath != "/api/paas/v4/models" {
		t.Errorf("models path = %q", gotModelsPath)
	}
	if gotModelByIDPath != "/api/paas/v4/models/some-model" {
		t.Errorf("model-by-id path = %q", gotModelByIDPath)
	}
	if gotChatStreamPath != "/api/paas/v4/chat/completions" {
		t.Errorf("chat stream path = %q", gotChatStreamPath)
	}
	if gotResponsesStreamPath != "/api/paas/v4/responses" {
		t.Errorf("responses stream path = %q", gotResponsesStreamPath)
	}
}

// TestOpenAIPassthrough_DebugDumpErrors covers the DEV-ONLY upstream-error
// dump: when enabled it writes the request the node sent and the upstream's
// error response (including the error.message rendered with real newlines) to
// the dump writer; when disabled it stays completely silent.
func TestOpenAIPassthrough_DebugDumpErrors(t *testing.T) {
	// vLLM/Pydantic-shaped error: an OpenAI envelope whose message carries
	// embedded newlines — exactly the "unescaped, easy to read" case.
	const errBody = `{"error":{"message":"221 validation errors:\n  {'type': 'string_type', 'loc': ('body', 'input', 'str')}","type":"invalid_request_error"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(errBody))
	}))
	defer srv.Close()

	const reqBody = `{"model":"m","input":[{"role":"developer","type":"message"}]}`

	t.Run("enabled dumps request and unescaped response", func(t *testing.T) {
		var buf bytes.Buffer
		p := NewOpenAIPassthrough(srv.URL+"/v1", "sk-test", 0, nil).WithDebugDumpErrors(true)
		p.debugDumpWriter = &buf

		// postJSON path (non-streaming /v1/responses).
		_, err := p.Response(context.Background(), []byte(reqBody))
		if err == nil {
			t.Fatal("expected an UpstreamError from a 400")
		}
		var uerr *UpstreamError
		if !errors.As(err, &uerr) || uerr.Status != http.StatusBadRequest {
			t.Fatalf("err = %v, want *UpstreamError status 400", err)
		}

		dump := buf.String()
		for _, want := range []string{
			"UPSTREAM ERROR DUMP",
			"HTTP 400",
			`"input"`, // request body, pretty-printed
			"error.message (unescaped)",
			"221 validation errors:\n  {'type': 'string_type'", // real newline, not \n
		} {
			if !strings.Contains(dump, want) {
				t.Errorf("dump missing %q\n--- dump ---\n%s", want, dump)
			}
		}

		// postStream path (a non-SSE 400 surfaces an UpstreamError too).
		buf.Reset()
		streamErr := p.ChatCompletionStream(context.Background(), []byte(reqBody), func([]byte) error { return nil })
		if streamErr == nil {
			t.Fatal("expected an UpstreamError from a 400 on the stream path")
		}
		if !strings.Contains(buf.String(), "UPSTREAM ERROR DUMP") {
			t.Errorf("stream path did not dump: %s", buf.String())
		}
	})

	t.Run("disabled is silent", func(t *testing.T) {
		var buf bytes.Buffer
		p := NewOpenAIPassthrough(srv.URL+"/v1", "sk-test", 0, nil)
		p.debugDumpWriter = &buf // set but flag off → still no-op

		if _, err := p.Response(context.Background(), []byte(reqBody)); err == nil {
			t.Fatal("expected an UpstreamError from a 400")
		}
		if buf.Len() != 0 {
			t.Errorf("dump should be empty when debug_dump_errors is off, got: %s", buf.String())
		}
	})
}

// zdrChatServer returns an httptest server that replies to /chat/completions
// with a 200 JSON body, setting x-zero-data-retention to hdr (skipped when
// hdr == ""). Used to exercise the per-request ZDR guard on postJSON.
func zdrChatServer(t *testing.T, hdr string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hdr != "" {
			w.Header().Set("x-zero-data-retention", hdr)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
}

func TestOpenAIPassthrough_RequireZDR_NonStream(t *testing.T) {
	cases := []struct {
		name       string
		header     string
		require    bool
		wantRefuse bool
	}{
		{"confirmed passes", "true", true, false},
		{"case-insensitive true passes", "TRUE", true, false},
		{"false refused", "false", true, true},
		{"absent refused", "", true, true},
		{"guard off ignores absent", "", false, false},
		{"guard off ignores false", "false", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := zdrChatServer(t, tc.header)
			defer srv.Close()

			p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRequireZDR(tc.require)
			body, err := p.ChatCompletion(context.Background(), []byte(`{"model":"grok"}`))

			var refusal *ProviderRefusalError
			if tc.wantRefuse {
				if !errors.As(err, &refusal) {
					t.Fatalf("err = %v, want *ProviderRefusalError", err)
				}
				if refusal.Status != http.StatusForbidden {
					t.Errorf("status = %d, want 403", refusal.Status)
				}
				if refusal.Code != ZeroDataRetentionCode {
					t.Errorf("code = %q, want %q", refusal.Code, ZeroDataRetentionCode)
				}
				if body != nil {
					t.Errorf("body = %q, want nil (handler synthesizes)", body)
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected err: %v", err)
				}
				if len(body) == 0 {
					t.Error("want upstream body forwarded")
				}
			}
		})
	}
}

// headerChatServer answers /chat/completions with a 200 JSON body carrying
// the given response headers.
func headerChatServer(t *testing.T, hdr http.Header) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range hdr {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"ok","choices":[]}`))
	}))
}

func TestOpenAIPassthrough_RefuseWatermark_NonStream(t *testing.T) {
	cases := []struct {
		name       string
		header     string // "" = absent
		refuse     bool
		wantRefuse bool
	}{
		{"watermarked refused", "true", true, true},
		{"case-insensitive true refused", "TRUE", true, true},
		{"padded true refused", " true ", true, true},
		{"false passes", "false", true, false},
		// Absent is "not watermarked" per xAI, and is what every model
		// outside xAI's watermark list sends. Refusing it would refuse them.
		{"absent passes", "", true, false},
		{"malformed passes", "yes", true, false},
		{"guard off ignores true", "true", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			hdr := http.Header{}
			if tc.header != "" {
				hdr.Set("x-watermark", tc.header)
			}
			srv := headerChatServer(t, hdr)
			defer srv.Close()

			p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRefuseWatermark(tc.refuse)
			body, err := p.ChatCompletion(context.Background(), []byte(`{"model":"grok"}`))

			if tc.wantRefuse {
				refusal, ok := errors.AsType[*ProviderRefusalError](err)
				if !ok {
					t.Fatalf("err = %v, want *ProviderRefusalError", err)
				}
				if refusal.Status != http.StatusForbidden || refusal.Code != WatermarkedOutputCode {
					t.Errorf("refusal = %d %q, want 403 %q", refusal.Status, refusal.Code, WatermarkedOutputCode)
				}
				if body != nil {
					t.Errorf("body = %q, want nil (handler synthesizes)", body)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected err: %v", err)
			}
			if len(body) == 0 {
				t.Error("want upstream body forwarded")
			}
		})
	}
}

// When both gates fail, the ZDR refusal is the one reported: a retained
// response is the worse outcome, and it is the one the operator must fix first.
func TestOpenAIPassthrough_ZDRRefusalWinsOverWatermark(t *testing.T) {
	srv := headerChatServer(t, http.Header{"X-Watermark": []string{"true"}})
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRequireZDR(true).WithRefuseWatermark(true)
	_, err := p.ChatCompletion(context.Background(), []byte(`{"model":"grok"}`))
	refusal, ok := errors.AsType[*ProviderRefusalError](err)
	if !ok || refusal.Code != ZeroDataRetentionCode {
		t.Fatalf("err = %v, want the %s refusal", err, ZeroDataRetentionCode)
	}

	// And with ZDR confirmed, the same response is refused for the watermark,
	// so the first assertion is about ORDER and not about one gate masking
	// the other.
	srv2 := headerChatServer(t, http.Header{
		"X-Watermark":           []string{"true"},
		"X-Zero-Data-Retention": []string{"true"},
	})
	defer srv2.Close()
	p2 := NewOpenAIPassthrough(srv2.URL, "sk", 0, nil).WithRequireZDR(true).WithRefuseWatermark(true)
	_, err = p2.ChatCompletion(context.Background(), []byte(`{"model":"grok"}`))
	refusal, ok = errors.AsType[*ProviderRefusalError](err)
	if !ok || refusal.Code != WatermarkedOutputCode {
		t.Fatalf("err = %v, want the %s refusal", err, WatermarkedOutputCode)
	}
}

func TestOpenAIPassthrough_RefuseWatermark_Stream(t *testing.T) {
	sseServer := func(watermark string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if watermark != "" {
				w.Header().Set("x-watermark", watermark)
			}
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(200)
			flusher, _ := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: {\"delta\":\"text\"}\n\n")
			flusher.Flush()
			_, _ = io.WriteString(w, "data: [DONE]\n\n")
			flusher.Flush()
		}))
	}
	stream := func(t *testing.T, url string) (int, error) {
		t.Helper()
		p := NewOpenAIPassthrough(url, "sk", 0, nil).WithRefuseWatermark(true)
		var frames int
		err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func([]byte) error {
			frames++
			return nil
		})
		return frames, err
	}

	t.Run("watermarked refused pre-emit", func(t *testing.T) {
		srv := sseServer("true")
		defer srv.Close()
		frames, err := stream(t, srv.URL)
		refusal, ok := errors.AsType[*ProviderRefusalError](err)
		if !ok || refusal.Code != WatermarkedOutputCode {
			t.Fatalf("err = %v, want the %s refusal", err, WatermarkedOutputCode)
		}
		if frames != 0 {
			t.Errorf("emit called %d times, want 0 (refusal is pre-emit)", frames)
		}
	})
	t.Run("absent passes", func(t *testing.T) {
		srv := sseServer("")
		defer srv.Close()
		frames, err := stream(t, srv.URL)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if frames != 2 {
			t.Errorf("got %d frames, want 2", frames)
		}
	})
	t.Run("non-SSE fallback refused", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("x-watermark", "true")
			w.Header().Set("Content-Type", "text/plain")
			w.WriteHeader(200)
			_, _ = w.Write([]byte("just some text, not SSE and not an OpenAI error"))
		}))
		defer srv.Close()
		frames, err := stream(t, srv.URL)
		refusal, ok := errors.AsType[*ProviderRefusalError](err)
		if !ok || refusal.Code != WatermarkedOutputCode {
			t.Fatalf("err = %v, want the %s refusal", err, WatermarkedOutputCode)
		}
		if frames != 0 {
			t.Errorf("emit called %d times, want 0 (refused pre-emit)", frames)
		}
	})
}

func TestOpenAIPassthrough_RequireZDR_Stream_RefusesPreEmit(t *testing.T) {
	// Upstream accepts the stream (text/event-stream, 200) but omits the ZDR
	// header. The guard must refuse BEFORE any frame reaches emit.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"leak\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRequireZDR(true)
	var frames int
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames++
		return nil
	})
	var refusal *ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want *ProviderRefusalError", err)
	}
	if refusal.Code != ZeroDataRetentionCode {
		t.Errorf("code = %q, want %q", refusal.Code, ZeroDataRetentionCode)
	}
	if frames != 0 {
		t.Errorf("emit called %d times, want 0 (refusal is pre-emit)", frames)
	}
}

func TestOpenAIPassthrough_RequireZDR_Stream_ConfirmedPasses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-zero-data-retention", "true")
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"ok\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRequireZDR(true)
	var frames int
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames++
		return nil
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if frames != 2 {
		t.Errorf("got %d frames, want 2", frames)
	}
}

func TestOpenAIPassthrough_RequireZDR_Stream_NonSSEFallbackRefuses(t *testing.T) {
	// A 2xx non-SSE, non-error body would normally be emitted verbatim. With
	// the guard on and no ZDR header, it must be refused pre-emit instead.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(200)
		_, _ = w.Write([]byte("just some text, not SSE and not an OpenAI error"))
	}))
	defer srv.Close()

	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRequireZDR(true)
	var frames int
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames++
		return nil
	})
	var refusal *ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want *ProviderRefusalError", err)
	}
	if frames != 0 {
		t.Errorf("emit called %d times, want 0 (refused pre-emit)", frames)
	}
}
