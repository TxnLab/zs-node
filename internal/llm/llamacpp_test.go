/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

const llamaCppModelsPayload = `{
  "object": "list",
  "data": [{
    "id": "qwen3-4b-instruct.gguf",
    "object": "model",
    "created": 1735142223,
    "owned_by": "llamacpp",
    "meta": {"n_ctx_train": 131072, "n_params": 4000000000, "size": 2100000000}
  }]
}`

const llamaCppPropsVisionPayload = `{
  "model_path": "/models/llava.gguf",
  "modalities": {"vision": true},
  "default_generation_settings": {"n_ctx": 65536}
}`

const llamaCppPropsTextPayload = `{
  "model_path": "/models/qwen3-4b.gguf",
  "modalities": {"vision": false},
  "default_generation_settings": {"n_ctx": 32768}
}`

func newLlamaCppTestServer(t *testing.T, modelsBody, propsBody string, propsStatus int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(modelsBody))
	})
	mux.HandleFunc("/props", func(w http.ResponseWriter, _ *http.Request) {
		if propsStatus != 0 {
			w.WriteHeader(propsStatus)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(propsBody))
	})
	return httptest.NewServer(mux)
}

func TestLlamaCppProvider_DiscoveredModels_VisionTrue(t *testing.T) {
	srv := newLlamaCppTestServer(t, llamaCppModelsPayload, llamaCppPropsVisionPayload, 0)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("expected 1 entry, got %d", len(got))
	}
	entry := got["qwen3-4b-instruct.gguf"]
	if entry.ContextWindow != 65536 {
		t.Errorf("context window = %d (want 65536 from runtime n_ctx)", entry.ContextWindow)
	}
	if !equalSlice(entry.InputModalities, []string{"text", "image"}) {
		t.Errorf("input modalities = %v", entry.InputModalities)
	}
	if !equalSlice(entry.OutputModalities, []string{"text"}) {
		t.Errorf("output modalities = %v", entry.OutputModalities)
	}
}

// An empty id is dropped. On a confidential node it would reach attest.HApp,
// which refuses it and so stops every mint.
func TestLlamaCppProvider_DiscoveredModels_SkipsEmptyID(t *testing.T) {
	srv := newLlamaCppTestServer(t, `{"data":[{"id":""},{"id":"m"}]}`, llamaCppPropsTextPayload, 0)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got[""]; ok || len(got) != 1 {
		t.Errorf("discovered = %v, want only \"m\"", got)
	}
}

func TestLlamaCppProvider_DiscoveredModels_TextOnly(t *testing.T) {
	srv := newLlamaCppTestServer(t, llamaCppModelsPayload, llamaCppPropsTextPayload, 0)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	entry := got["qwen3-4b-instruct.gguf"]
	if entry.ContextWindow != 32768 {
		t.Errorf("context window = %d (want runtime n_ctx 32768)", entry.ContextWindow)
	}
	if !equalSlice(entry.InputModalities, []string{"text"}) {
		t.Errorf("input modalities = %v", entry.InputModalities)
	}
}

func TestLlamaCppProvider_DiscoveredModels_FallsBackToTrainCtxWhenPropsFails(t *testing.T) {
	srv := newLlamaCppTestServer(t, llamaCppModelsPayload, "", http.StatusNotFound)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("/props 404 should be soft-fail, got err: %v", err)
	}
	entry := got["qwen3-4b-instruct.gguf"]
	if entry.ContextWindow != 131072 {
		t.Errorf("context window = %d (expected n_ctx_train fallback = 131072)", entry.ContextWindow)
	}
	if !equalSlice(entry.InputModalities, []string{"text"}) {
		t.Errorf("input modalities = %v (expected default text-only when /props is missing)", entry.InputModalities)
	}
}

// TestLlamaCppProvider_ListModels_DelegatesToV1Models confirms the
// provider does NOT take over /v1/models with an enriched shape — that
// endpoint must stay OpenAI-compatible for clients reading it directly.
// Runtime metadata is exposed via DiscoveredModels (which the
// /v1/zs/details handler consumes), not via /v1/models.
func TestLlamaCppProvider_ListModels_DelegatesToV1Models(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			t.Errorf("expected /v1/models passthrough, got %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"x","object":"model"}]}`))
	}))
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	body, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"object":"list","data":[{"id":"x","object":"model"}]}` {
		t.Errorf("body = %s", body)
	}
}

// TestLlamaCppProvider_DiscoveredModels_NotCached confirms the provider
// re-fetches /v1/models and /props on every call — discovery caching
// now lives in the server-side llm.HealthMonitor, not here.
func TestLlamaCppProvider_DiscoveredModels_NotCached(t *testing.T) {
	var modelsHits, propsHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&modelsHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(llamaCppModelsPayload))
	})
	mux.HandleFunc("/props", func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&propsHits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(llamaCppPropsTextPayload))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	for i := 0; i < 4; i++ {
		if _, err := p.DiscoveredModels(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if modelsHits != 4 || propsHits != 4 {
		t.Errorf("expected one fetch each per call (no internal cache), got models=%d props=%d", modelsHits, propsHits)
	}
}

// TestLlamaCppProvider_DiscoveredModels_FailureSurfaced confirms that a
// /v1/models fetch failure surfaces as an error (so the HealthMonitor
// counts it as a failed probe) and that a subsequent call against a
// recovered llama-server succeeds — nothing is cached on either side.
func TestLlamaCppProvider_DiscoveredModels_FailureSurfaced(t *testing.T) {
	var modelsHits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&modelsHits, 1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`<html>boom</html>`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(llamaCppModelsPayload))
	})
	mux.HandleFunc("/props", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(llamaCppPropsTextPayload))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	if _, err := p.DiscoveredModels(context.Background()); err == nil {
		t.Fatal("expected first call to fail on parse error")
	}
	got, err := p.DiscoveredModels(context.Background())
	if err != nil {
		t.Fatalf("second call should succeed against recovered server, got %v", err)
	}
	if _, ok := got["qwen3-4b-instruct.gguf"]; !ok {
		t.Errorf("recovered server's model missing: %v", got)
	}
}

// TestLlamaCppProvider_ChatCompletion_SynthesizesCachedTokens verifies the
// external llamacpp provider applies the same timings.cache_n ->
// prompt_tokens_details.cached_tokens normalization as the supervised
// LocalLlamaProvider, so cached counts reach the observe-phase usage log on the
// external path too.
func TestLlamaCppProvider_ChatCompletion_SynthesizesCachedTokens(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15},"timings":{"cache_n":9}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`))
	if err != nil {
		t.Fatalf("chat: %v", err)
	}
	cached, ok := decodeUsageFromFrame(t, resp)
	if !ok {
		t.Fatalf("synthesized prompt_tokens_details missing: %s", resp)
	}
	if cached != 9 {
		t.Errorf("cached = %d, want 9 (from timings.cache_n)", cached)
	}
}

// The cached-token override must not eat the upstream's error body on the way
// past: the handler forwards those bytes byte-identical as the client-facing
// error, so returning nil with the error hands the client the right status and
// nothing to read.
func TestLlamaCppProvider_ChatCompletion_CarriesUpstreamErrorBody(t *testing.T) {
	const body = `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"too long"}}`
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`))
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v (%T), want *UpstreamError", err, err)
	}
	if string(resp) != body {
		t.Errorf("body = %q, want the upstream error body verbatim", resp)
	}
}

// TestLlamaCppProvider_ChatCompletionStream_SynthesizesCachedTokens is the
// streaming analogue: the emit wrapper must synthesize on the terminal usage
// frame.
func TestLlamaCppProvider_ChatCompletionStream_SynthesizesCachedTokens(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		for _, f := range []string{
			`{"choices":[{"index":0,"delta":{"content":"hi"}}]}`,
			`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":3,"total_tokens":15},"timings":{"cache_n":9}}`,
		} {
			_, _ = w.Write([]byte("data: " + f + "\n\n"))
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	p := NewLlamaCppProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"model":"m","messages":[],"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(frames) < 2 {
		t.Fatalf("got %d frames, want >= 2", len(frames))
	}
	cached, ok := decodeUsageFromFrame(t, frames[len(frames)-1])
	if !ok {
		t.Fatalf("synthesized prompt_tokens_details missing from terminal frame: %s", frames[len(frames)-1])
	}
	if cached != 9 {
		t.Errorf("cached = %d, want 9 (from timings.cache_n)", cached)
	}
}
