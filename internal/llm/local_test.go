/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

// fakeChildProvider returns a LocalLlamaProvider whose supervisor is
// pre-populated with a httptest endpoint, bypassing the
// Supervisor.Start spawn path. Returns the test handler so callers
// can assert on the request shape forwarded by the provider.
func fakeChildProvider(t *testing.T, handler http.HandlerFunc) (*LocalLlamaProvider, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse httptest url: %v", err)
	}
	port, _ := strconv.Atoi(u.Port())

	p := &LocalLlamaProvider{
		sup: &Supervisor{
			cfg: SupervisorConfig{
				Host: u.Hostname(),
				Port: port,
			},
			ready: make(chan struct{}),
			done:  make(chan struct{}),
		},
		client: &http.Client{Timeout: 0},
	}
	// Mark the supervisor "ready" pointing at the httptest server.
	p.sup.endpoint = srv.URL
	close(p.sup.ready)
	return p, srv
}

func TestLocalLlamaProvider_ChatCompletion(t *testing.T) {
	var gotPath, gotAuth, gotCT string
	var gotBody []byte

	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-local"}`))
	})

	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"qwen"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("chatcmpl-local")) {
		t.Errorf("resp = %s", resp)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q", gotPath)
	}
	if gotAuth != "" {
		t.Errorf("Authorization = %q (local provider must not send a bearer)", gotAuth)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q", gotCT)
	}
	if !bytes.Equal(gotBody, []byte(`{"model":"qwen"}`)) {
		t.Errorf("body mismatch: %s", gotBody)
	}
}

func TestLocalLlamaProvider_Stream(t *testing.T) {
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Accept"); got != "text/event-stream" {
			t.Errorf("Accept = %q", got)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"a\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"delta\":\"b\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	})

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
	if string(frames[0]) != `{"delta":"a"}` || string(frames[1]) != `{"delta":"b"}` || string(frames[2]) != "[DONE]" {
		t.Errorf("frames = %q %q %q", frames[0], frames[1], frames[2])
	}
}

func TestLocalLlamaProvider_StreamMultilineData(t *testing.T) {
	// SSE permits multi-line data: spans (joined with \n by RFC).
	// The framer must reassemble them before emit.
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: line1\ndata: line2\n\n")
	})
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), nil, func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("frames = %v", frames)
	}
	if string(frames[0]) != "line1\nline2" {
		t.Errorf("frame = %q", frames[0])
	}
}

func TestLocalLlamaProvider_ListModelsSynthesized(t *testing.T) {
	p := &LocalLlamaProvider{
		catalog: []localModelDescriptor{
			{ID: "qwen-0.5b", ContextWindow: 32768},
			{ID: "qwen-7b", ContextWindow: 131072},
		},
		created: 12345,
	}
	resp, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		Object string `json:"object"`
		Data   []struct {
			ID      string `json:"id"`
			Object  string `json:"object"`
			Created int64  `json:"created"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, resp)
	}
	if parsed.Object != "list" {
		t.Errorf("object = %q", parsed.Object)
	}
	if len(parsed.Data) != 2 {
		t.Fatalf("data len = %d", len(parsed.Data))
	}
	if parsed.Data[0].ID != "qwen-0.5b" || parsed.Data[1].ID != "qwen-7b" {
		t.Errorf("ids = %q %q", parsed.Data[0].ID, parsed.Data[1].ID)
	}
	for i, d := range parsed.Data {
		if d.Object != "model" {
			t.Errorf("data[%d].object = %q", i, d.Object)
		}
		if d.OwnedBy != "local" {
			t.Errorf("data[%d].owned_by = %q", i, d.OwnedBy)
		}
		if d.Created != 12345 {
			t.Errorf("data[%d].created = %d", i, d.Created)
		}
	}
}

func TestLocalLlamaProvider_DiscoveredModelsFromCatalog(t *testing.T) {
	// Two entries even though config validation forbids more than one
	// today — the constructor and DiscoveredModels iterate the
	// catalog slice, so we exercise the multi-entry path here as a
	// guard against future single-model assumptions sneaking back in.
	p := &LocalLlamaProvider{
		catalog: []localModelDescriptor{
			{ID: "qwen-0.5b", ContextWindow: 32768},
			{ID: "qwen-7b", ContextWindow: 131072},
		},
	}
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("len(got) = %d, want 2", len(got))
	}
	for _, want := range []struct {
		id  string
		ctx uint64
	}{{"qwen-0.5b", 32768}, {"qwen-7b", 131072}} {
		entry, ok := got[want.id]
		if !ok {
			t.Errorf("missing entry for %q", want.id)
			continue
		}
		if entry.ContextWindow != want.ctx {
			t.Errorf("%s ContextWindow = %d, want %d", want.id, entry.ContextWindow, want.ctx)
		}
		if len(entry.InputModalities) != 1 || entry.InputModalities[0] != "text" {
			t.Errorf("%s InputModalities = %v, want [text]", want.id, entry.InputModalities)
		}
		if len(entry.OutputModalities) != 1 || entry.OutputModalities[0] != "text" {
			t.Errorf("%s OutputModalities = %v, want [text]", want.id, entry.OutputModalities)
		}
	}
}

func TestLocalLlamaProvider_DiscoveredModelsEmptyCatalog(t *testing.T) {
	p := &LocalLlamaProvider{}
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Errorf("got = %v, want nil for empty catalog", got)
	}
}

func TestLocalLlamaProvider_GetModel(t *testing.T) {
	p := &LocalLlamaProvider{
		catalog: []localModelDescriptor{{ID: "qwen-0.5b", ContextWindow: 32768}},
		created: 100,
	}

	got, err := p.GetModel(context.Background(), "qwen-0.5b")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte(`"id":"qwen-0.5b"`)) {
		t.Errorf("hit body = %s", got)
	}

	miss, err := p.GetModel(context.Background(), "nonexistent")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(miss, []byte(`"code":"model_not_found"`)) {
		t.Errorf("miss body = %s", miss)
	}
	if !bytes.Contains(miss, []byte(`nonexistent`)) {
		t.Errorf("miss body should mention model id: %s", miss)
	}
}

// The /v1/responses surface is emulated by WrapWithResponsesTranslation, which
// is how buildProvider constructs this provider — so the translation tests
// exercise the wrapped provider, not the bare one.
func TestLocalLlamaProvider_WrappedResponseTranslatesToChat(t *testing.T) {
	var gotPath string
	var gotBody []byte
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-local","object":"chat.completion","created":1700,"model":"qwen","choices":[{"index":0,"message":{"role":"assistant","content":"hi back"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`))
	})

	wrapped := WrapWithResponsesTranslation(p, discardLogger(t))
	resp, err := wrapped.Response(context.Background(), []byte(`{"model":"qwen","instructions":"be brief","input":"say hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("upstream path = %q, want /v1/chat/completions", gotPath)
	}
	// Upstream saw a chat-shaped request, not the original Responses body.
	if !bytes.Contains(gotBody, []byte(`"messages"`)) {
		t.Errorf("upstream body should contain messages[]: %s", gotBody)
	}
	if bytes.Contains(gotBody, []byte(`"instructions"`)) || bytes.Contains(gotBody, []byte(`"input"`)) {
		t.Errorf("Responses-only fields leaked into chat body: %s", gotBody)
	}
	// Returned body is in Responses shape with usage in Responses field names.
	if !bytes.Contains(resp, []byte(`"object":"response"`)) {
		t.Errorf("response missing \"object\":\"response\": %s", resp)
	}
	if !bytes.Contains(resp, []byte(`"input_tokens":4`)) || !bytes.Contains(resp, []byte(`"output_tokens":2`)) {
		t.Errorf("usage shape wrong: %s", resp)
	}
}

func TestLocalLlamaProvider_WrappedResponseStreamTranslatesEvents(t *testing.T) {
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, r *http.Request) {
		// Verify stream_options.include_usage was forced on by the translator
		// so the Responses-shaped response.completed event can carry usage.
		body, _ := io.ReadAll(r.Body)
		if !bytes.Contains(body, []byte(`"include_usage":true`)) {
			t.Errorf("expected include_usage=true on chat stream body: %s", body)
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		write := func(s string) {
			_, _ = io.WriteString(w, s)
			flusher.Flush()
		}
		write("data: {\"id\":\"chatcmpl-x\",\"model\":\"m\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\"},\"finish_reason\":null}]}\n\n")
		write("data: {\"id\":\"chatcmpl-x\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"},\"finish_reason\":null}]}\n\n")
		write("data: {\"id\":\"chatcmpl-x\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n")
		write("data: {\"id\":\"chatcmpl-x\",\"choices\":[],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":1,\"total_tokens\":4}}\n\n")
		write("data: [DONE]\n\n")
	})

	var frames [][]byte
	wrapped := WrapWithResponsesTranslation(p, discardLogger(t))
	err := wrapped.ResponseStream(context.Background(), []byte(`{"model":"m","input":"hi","stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) == 0 {
		t.Fatalf("no frames emitted")
	}
	first := decodeFrame(t, frames[0])
	if first["type"] != "response.created" {
		t.Errorf("first event = %v, want response.created", first["type"])
	}
	last := decodeFrame(t, frames[len(frames)-1])
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v, want response.completed", last["type"])
	}
	resp := last["response"].(map[string]any)
	usage := resp["usage"].(map[string]any)
	if usage["input_tokens"].(float64) != 3 || usage["output_tokens"].(float64) != 1 {
		t.Errorf("response.completed.usage shape wrong: %+v", usage)
	}
	// Chat sentinel must not leak into the Responses stream.
	for _, f := range frames {
		if bytes.Equal(bytes.TrimSpace(f), []byte("[DONE]")) {
			t.Errorf("[DONE] sentinel leaked into Responses stream")
		}
	}
}

func decodeFrame(t *testing.T, frame []byte) map[string]any {
	t.Helper()
	var ev map[string]any
	if err := json.Unmarshal(frame, &ev); err != nil {
		t.Fatalf("decode frame: %v\n  body: %s", err, frame)
	}
	return ev
}

func TestLocalLlamaProvider_NotReadyError(t *testing.T) {
	// No endpoint set on the supervisor → endpointOrError returns an
	// error rather than dialing :0 or whatever the default is.
	p := &LocalLlamaProvider{
		sup: &Supervisor{
			ready: make(chan struct{}),
			done:  make(chan struct{}),
		},
		client: &http.Client{Timeout: time.Second},
	}
	if _, err := p.ChatCompletion(context.Background(), nil); err == nil {
		t.Fatal("want error when supervisor endpoint is empty")
	} else if !strings.Contains(err.Error(), "model_unavailable") {
		t.Errorf("err = %v", err)
	}
}

// streamFrames runs ChatCompletionStream with a stub upstream that emits the
// given SSE data payloads (one per "data:" line, blank-line-terminated) and
// returns the frames the provider re-emits. Used to assert what the
// terminal usage chunk looks like after maybeSynthesizeCachedTokens runs.
func streamFrames(t *testing.T, payloads []string) [][]byte {
	t.Helper()
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		for _, payload := range payloads {
			_, _ = io.WriteString(w, "data: "+payload+"\n\n")
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	return frames
}

func decodeUsageFromFrame(t *testing.T, frame []byte) (uint64, bool) {
	t.Helper()
	var peek struct {
		Usage *struct {
			PromptTokensDetails *struct {
				CachedTokens uint64 `json:"cached_tokens"`
			} `json:"prompt_tokens_details"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil {
		t.Fatalf("decode usage frame: %v\n  body: %s", err, frame)
	}
	if peek.Usage == nil || peek.Usage.PromptTokensDetails == nil {
		return 0, false
	}
	return peek.Usage.PromptTokensDetails.CachedTokens, true
}

func TestLocalLlamaProvider_SynthesizesCachedTokensFromTimings(t *testing.T) {
	// Older llama.cpp build that emits timings.cache_n but not
	// prompt_tokens_details. Provider should rewrite the terminal frame.
	frames := streamFrames(t, []string{
		`{"choices":[{"index":0,"delta":{"content":"hi"}}]}`,
		`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15},"timings":{"cache_n":9}}`,
	})
	if len(frames) < 2 {
		t.Fatalf("got %d frames, want >= 2", len(frames))
	}
	// Last frame is the rewritten usage chunk.
	cached, ok := decodeUsageFromFrame(t, frames[len(frames)-1])
	if !ok {
		t.Fatalf("synthesized prompt_tokens_details missing from terminal frame: %s", frames[len(frames)-1])
	}
	if cached != 9 {
		t.Errorf("cached = %d, want 9 (from timings.cache_n)", cached)
	}
}

func TestLocalLlamaProvider_PassesThroughNativeCachedTokens(t *testing.T) {
	// Modern build emits prompt_tokens_details.cached_tokens directly. Provider
	// must not overwrite it with cache_n synthesis.
	frames := streamFrames(t, []string{
		`{"choices":[{"index":0,"delta":{"content":"hi"}}]}`,
		`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":7}},"timings":{"cache_n":99}}`,
	})
	cached, ok := decodeUsageFromFrame(t, frames[len(frames)-1])
	if !ok {
		t.Fatalf("native prompt_tokens_details lost: %s", frames[len(frames)-1])
	}
	if cached != 7 {
		t.Errorf("cached = %d, want 7 (native, not 99 from timings.cache_n)", cached)
	}
}

func TestLocalLlamaProvider_NoCacheInfoLeavesFrameUnchanged(t *testing.T) {
	// Build emits neither prompt_tokens_details nor timings.cache_n.
	// Frame passes through unmodified; downstream readers see cached=0.
	frames := streamFrames(t, []string{
		`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15}}`,
	})
	if len(frames) != 1 {
		t.Fatalf("got %d frames, want 1", len(frames))
	}
	if _, ok := decodeUsageFromFrame(t, frames[0]); ok {
		t.Errorf("synthesized prompt_tokens_details on a frame that had no cache info: %s", frames[0])
	}
}

func TestLocalLlamaProvider_CachedTokensClampedToPromptLength(t *testing.T) {
	// llama.cpp can report cache_n > prompt_tokens in some edge cases
	// (counts include reused KV across slots). The synthesizer must clamp.
	frames := streamFrames(t, []string{
		`{"choices":[],"usage":{"prompt_tokens":5,"completion_tokens":1,"total_tokens":6},"timings":{"cache_n":99}}`,
	})
	cached, ok := decodeUsageFromFrame(t, frames[len(frames)-1])
	if !ok {
		t.Fatalf("synthesized prompt_tokens_details missing")
	}
	if cached != 5 {
		t.Errorf("cached = %d, want 5 (clamped to prompt_tokens)", cached)
	}
}

func TestLocalLlamaProvider_NonStreamSynthesizesCachedTokens(t *testing.T) {
	// Non-stream path: the body is JSON, not SSE. Provider must still
	// synthesize prompt_tokens_details from timings.cache_n.
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-x","choices":[{"message":{"role":"assistant","content":"hi"}}],"usage":{"prompt_tokens":10,"completion_tokens":1,"total_tokens":11},"timings":{"cache_n":4}}`))
	})
	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"q"}`))
	if err != nil {
		t.Fatal(err)
	}
	cached, ok := decodeUsageFromFrame(t, resp)
	if !ok {
		t.Fatalf("non-stream synthesis missing: %s", resp)
	}
	if cached != 4 {
		t.Errorf("cached = %d, want 4", cached)
	}
}

func TestLocalLlamaProvider_NonStreamRejectionIsTypedUpstreamError(t *testing.T) {
	// llama-server rejecting the prompt (over the runtime's real context
	// window) must reach the handler as a *llm.UpstreamError — that type is
	// what the server's failure taxonomy keys on to log the rejection and
	// pass the upstream status through. Without it the rejection took the
	// happy path: HTTP 200 with the error JSON sealed as the completion.
	const body = `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"the request exceeds the available context size"}}`
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, body)
	})

	raw, err := p.ChatCompletion(context.Background(), []byte(`{"model":"q"}`))
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v (%T), want *UpstreamError", err, err)
	}
	if uerr.Status != http.StatusBadRequest {
		t.Errorf("Status = %d, want 400", uerr.Status)
	}
	if uerr.Code != "context_length_exceeded" {
		t.Errorf("Code = %q", uerr.Code)
	}
	// The upstream body rides along with the error: the handler forwards it
	// byte-identical so the client sees the real OpenAI error shape.
	if string(raw) != body {
		t.Errorf("body = %s, want the upstream body verbatim", raw)
	}
}

func TestLocalLlamaProvider_NonStreamRejectionIsNotRetried(t *testing.T) {
	// The retry loop lives in OpenAIPassthrough and deliberately not here —
	// the upstream is a supervised loopback child, and re-sending a prompt
	// it just rejected only doubles the work.
	var calls int
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, `{"error":{"message":"busy"}}`)
	})

	if _, err := p.ChatCompletion(context.Background(), []byte(`{"model":"q"}`)); err == nil {
		t.Fatal("want an error on 503")
	}
	if calls != 1 {
		t.Errorf("upstream called %d times, want 1 (no retry on this provider)", calls)
	}
}

func TestLocalLlamaProvider_StreamRejectionIsTypedUpstreamError(t *testing.T) {
	// A non-SSE answer to a streaming request is a rejection. It must surface
	// typed (carrying the raw body) so the handler reshapes it into the
	// wire-correct error event, never as an unframed emit no client can parse.
	//
	// The typing keys on the STATUS, so the body's shape is irrelevant: an
	// OpenAI envelope, a bare string, or nothing at all must all classify.
	// That is the difference between parseUpstreamError and the frame-shape
	// classifier next to it, and it is only visible on the latter two.
	tests := []struct {
		name     string
		status   int
		body     string
		wantCode string
	}{
		{
			name:     "OpenAI-shaped 4xx",
			status:   http.StatusBadRequest,
			body:     `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"too long"}}`,
			wantCode: "context_length_exceeded",
		},
		{
			// llama-server does not always answer in the OpenAI envelope.
			name:   "4xx whose body is not an OpenAI error object",
			status: http.StatusBadRequest,
			body:   "the prompt is larger than the context size",
		},
		{
			// The child dying mid-accept, or an LB 502 with nothing in it.
			// Typed before the empty-body check, or the status is lost.
			name:   "5xx with an empty body",
			status: http.StatusServiceUnavailable,
			body:   "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})

			var frames [][]byte
			err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
				frames = append(frames, append([]byte(nil), f...))
				return nil
			})
			var uerr *UpstreamError
			if !errors.As(err, &uerr) {
				t.Fatalf("err = %v (%T), want *UpstreamError", err, err)
			}
			if uerr.Status != tc.status {
				t.Errorf("Status = %d, want %d", uerr.Status, tc.status)
			}
			if uerr.Code != tc.wantCode {
				t.Errorf("Code = %q, want %q", uerr.Code, tc.wantCode)
			}
			if string(uerr.Body) != tc.body {
				t.Errorf("Body = %q, want the upstream body verbatim", uerr.Body)
			}
			if len(frames) != 0 {
				t.Errorf("emitted %d frames, want 0 — the rejection must not reach the wire unframed", len(frames))
			}
		})
	}
}

func TestLocalLlamaProvider_Stream2xxNonSSEStillEmits(t *testing.T) {
	// A 2xx with a non-SSE content type isn't classifiable as an error, so the
	// historical behaviour stands: emit the bytes so the client sees something.
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-x"}`)
	})

	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(frames) != 1 || string(frames[0]) != `{"id":"chatcmpl-x"}` {
		t.Errorf("frames = %q", frames)
	}
}

func TestLocalLlamaProvider_ResponsesWithoutWrapperIsUnsupported(t *testing.T) {
	// Nothing is meant to reach these unwrapped (buildProvider always wraps),
	// so they answer with a clean OpenAI-shaped error rather than pretending
	// llama-server serves /v1/responses.
	p, _ := fakeChildProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("unwrapped Responses call must not reach the upstream")
	})

	// The stub is what a wrapper-less deployment would return to a client, so
	// it has to be a well-formed OpenAI error object, not just a string that
	// happens to contain the code.
	wantShape := func(t *testing.T, body []byte) {
		t.Helper()
		var env struct {
			Error struct {
				Type    string `json:"type"`
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(body, &env); err != nil {
			t.Fatalf("stub body is not JSON: %v (%s)", err, body)
		}
		if env.Error.Type != "invalid_request_error" || env.Error.Code != "unsupported_endpoint" || env.Error.Message == "" {
			t.Errorf("stub error = %+v, want an OpenAI invalid_request_error/unsupported_endpoint with a message", env.Error)
		}
	}

	body, err := p.Response(context.Background(), []byte(`{"model":"q","input":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	wantShape(t, body)

	var frames [][]byte
	if err := p.ResponseStream(context.Background(), nil, func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 {
		t.Fatalf("frames = %q, want 1", frames)
	}
	wantShape(t, frames[0])
}

func TestLocalLlamaProvider_PermanentFailureError(t *testing.T) {
	p := &LocalLlamaProvider{
		sup: &Supervisor{
			ready:      make(chan struct{}),
			done:       make(chan struct{}),
			permFailed: true,
		},
		client: &http.Client{Timeout: time.Second},
	}
	_, err := p.ChatCompletion(context.Background(), nil)
	if err == nil || !strings.Contains(err.Error(), "permanently unavailable") {
		t.Errorf("err = %v", err)
	}
}
