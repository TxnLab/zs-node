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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/oauth2"

	"github.com/TxnLab/zs-node/internal/config"
)

func newTestVertexProvider(t *testing.T, baseURL, token string) *VertexAIProvider {
	t.Helper()
	cfg := config.VertexAIConfig{
		Project:  "test-project",
		Location: "us-central1",
		Endpoint: baseURL,
		Models: []config.VertexAIModelDescriptor{
			{ID: "google/gemini-2.5-flash", ContextWindow: 1_000_000},
		},
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})
	p, err := NewVertexAIProviderWithTokenSource(cfg, ts, nil)
	if err != nil {
		t.Fatalf("NewVertexAIProviderWithTokenSource: %v", err)
	}
	return p
}

func TestVertexAI_ChatCompletion(t *testing.T) {
	var gotAuth, gotPath, gotCT string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		gotCT = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-vertex","choices":[]}`))
	}))
	defer srv.Close()

	p := newTestVertexProvider(t, srv.URL, "fake-access-token")
	resp, err := p.ChatCompletion(context.Background(), []byte(`{"model":"google/gemini-2.5-flash"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(resp, []byte("chatcmpl-vertex")) {
		t.Errorf("resp = %s", resp)
	}
	if gotAuth != "Bearer fake-access-token" {
		t.Errorf("Authorization = %q, want Bearer fake-access-token", gotAuth)
	}
	if gotPath != "/chat/completions" {
		t.Errorf("path = %q, want /chat/completions (no /v1/ prefix on leaf)", gotPath)
	}
	if gotCT != "application/json" {
		t.Errorf("Content-Type = %q", gotCT)
	}
	if !bytes.Contains(gotBody, []byte("gemini-2.5-flash")) {
		t.Errorf("body forwarded incorrectly: %s", gotBody)
	}
}

func TestVertexAI_ForwardsUpstreamErrorBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"message":"bad","code":"context_length_exceeded","type":"invalid_request_error"}}`))
	}))
	defer srv.Close()

	p := newTestVertexProvider(t, srv.URL, "tok")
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
}

func TestVertexAI_StreamRejectionIsTyped(t *testing.T) {
	// The status is typed before the empty-body check, so a rejection with
	// nothing in it still carries the taxonomy the handler branches on
	// (logUpstreamRejection, the metric, the upstream's status). Reordering
	// those two blocks pins the status at 502 and drops the rejection signal.
	//
	// The body rides along on uerr.Body, which is where the handler reads it
	// from to reshape the wire-correct error event — an empty-bodied case
	// cannot see that, so one row carries real bytes.
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "empty body", status: http.StatusServiceUnavailable},
		{
			name:   "with a body to forward",
			status: http.StatusBadRequest,
			body:   `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"too long"}}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			p := newTestVertexProvider(t, srv.URL, "tok")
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
			if string(uerr.Body) != tc.body {
				t.Errorf("Body = %q, want the upstream body verbatim", uerr.Body)
			}
			if len(frames) != 0 {
				t.Errorf("emitted %d frames, want 0", len(frames))
			}
		})
	}
}

func TestVertexAI_Stream(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer streamtok" {
			t.Errorf("Authorization = %q", r.Header.Get("Authorization"))
		}
		if r.Header.Get("Accept") != "text/event-stream" {
			t.Errorf("Accept = %q", r.Header.Get("Accept"))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"Hello\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: {\"delta\":\" world\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	p := newTestVertexProvider(t, srv.URL, "streamtok")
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
	if string(frames[2]) != "[DONE]" {
		t.Errorf("last frame = %s, want [DONE]", frames[2])
	}
}

func TestVertexAI_TokenRefreshedPerRequest(t *testing.T) {
	// Confirm authHeader pulls from the TokenSource on each call so a
	// rotating token (the production case) reaches the wire. Use an
	// atomic counter as the token value.
	var calls atomic.Int64
	rotating := oauth2.TokenSource(rotatingTokenSource{calls: &calls})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("Authorization"))
	}))
	defer srv.Close()

	cfg := config.VertexAIConfig{
		Project:  "p",
		Location: "us-central1",
		Endpoint: srv.URL,
		Models:   []config.VertexAIModelDescriptor{{ID: "m", ContextWindow: 1024}},
	}
	p, err := NewVertexAIProviderWithTokenSource(cfg, rotating, nil)
	if err != nil {
		t.Fatal(err)
	}
	r1, _ := p.ChatCompletion(context.Background(), []byte(`{}`))
	r2, _ := p.ChatCompletion(context.Background(), []byte(`{}`))
	if string(r1) == string(r2) {
		t.Errorf("expected distinct Authorization headers across calls, got %q twice", r1)
	}
	if !strings.HasPrefix(string(r1), "Bearer ") || !strings.HasPrefix(string(r2), "Bearer ") {
		t.Errorf("missing Bearer prefix: %q / %q", r1, r2)
	}
}

func TestVertexAI_ListModels(t *testing.T) {
	p := newTestVertexProvider(t, "http://unused", "tok")
	out, err := p.ListModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"id":"google/gemini-2.5-flash"`)) {
		t.Errorf("ListModels missing model id: %s", out)
	}
	if !bytes.Contains(out, []byte(`"owned_by":"google"`)) {
		t.Errorf("ListModels missing owned_by: %s", out)
	}
	if !bytes.Contains(out, []byte(`"object":"list"`)) {
		t.Errorf("ListModels missing list envelope: %s", out)
	}
}

func TestVertexAI_GetModel(t *testing.T) {
	p := newTestVertexProvider(t, "http://unused", "tok")
	got, err := p.GetModel(context.Background(), "google/gemini-2.5-flash")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte(`"id":"google/gemini-2.5-flash"`)) {
		t.Errorf("GetModel missing id: %s", got)
	}

	missing, err := p.GetModel(context.Background(), "anthropic/claude-not-here")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(missing, []byte(`"code":"model_not_found"`)) {
		t.Errorf("GetModel for missing model didn't surface model_not_found: %s", missing)
	}
}

func TestVertexAI_DefaultURLConstruction(t *testing.T) {
	// When Endpoint is empty, the canonical regional URL is built from
	// project + location.
	cfg := config.VertexAIConfig{
		Project:  "myproj",
		Location: "europe-west4",
		Models:   []config.VertexAIModelDescriptor{{ID: "m", ContextWindow: 1024}},
	}
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
	p, err := NewVertexAIProviderWithTokenSource(cfg, ts, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://europe-west4-aiplatform.googleapis.com/v1/projects/myproj/locations/europe-west4/endpoints/openapi"
	if p.baseURL != want {
		t.Errorf("baseURL = %q, want %q", p.baseURL, want)
	}
}

func TestVertexAI_RejectsMissingProjectLocationWhenEndpointEmpty(t *testing.T) {
	ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "tok"})
	cfg := config.VertexAIConfig{
		Models: []config.VertexAIModelDescriptor{{ID: "m", ContextWindow: 1024}},
	}
	if _, err := NewVertexAIProviderWithTokenSource(cfg, ts, nil); err == nil {
		t.Fatal("expected error when project + location missing and endpoint unset")
	}
}

func TestVertexAI_ResponseStubError(t *testing.T) {
	// Stub /v1/responses path returns an OpenAI-shaped error so a deployment
	// that forgot to wrap with WrapWithResponsesTranslation surfaces a
	// useful message instead of a silent 404.
	p := newTestVertexProvider(t, "http://unused", "tok")
	body, err := p.Response(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte(`"unsupported_endpoint"`)) {
		t.Errorf("expected unsupported_endpoint code, got: %s", body)
	}
}

func TestVertexAI_WrappedWithTranslator(t *testing.T) {
	// Confirms the production wiring shape: the provider, wrapped with
	// WrapWithResponsesTranslation and pointed at a chat-completions
	// upstream, serves a /v1/responses request end-to-end.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","created":1,"model":"google/gemini-2.5-flash","choices":[{"index":0,"message":{"role":"assistant","content":"hello"},"finish_reason":"stop"}],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`))
	}))
	defer srv.Close()

	raw := newTestVertexProvider(t, srv.URL, "tok")
	wrapped := WrapWithResponsesTranslation(raw, nil)
	out, err := wrapped.Response(context.Background(), []byte(`{"model":"google/gemini-2.5-flash","input":"hi"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out, []byte(`"object":"response"`)) {
		t.Errorf("wrapped Response should produce a Responses-shaped envelope, got: %s", out)
	}
}

// rotatingTokenSource hands out a unique AccessToken on every Token() call
// so the test can detect that authHeader fetches per request rather than
// caching across the provider's lifetime.
type rotatingTokenSource struct {
	calls *atomic.Int64
}

func (r rotatingTokenSource) Token() (*oauth2.Token, error) {
	n := r.calls.Add(1)
	return &oauth2.Token{AccessToken: tokenFor(n)}, nil
}

func tokenFor(n int64) string {
	return "tok-" + strings.Repeat("x", int(n))
}
