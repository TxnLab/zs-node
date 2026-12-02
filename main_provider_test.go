/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// localProviderConfig is a minimal `provider: local` config. binary_path points
// at a file that does not exist: buildProvider only *starts* the supervisor
// (the spawn happens on its own goroutine and retries with backoff), so the
// construction under test needs no llama-server and no toolchain — and the
// returned stop hook tears the loop down.
func localProviderConfig(t *testing.T) *config.Config {
	t.Helper()
	return &config.Config{
		LLM: config.LLMConfig{
			Provider: "local",
			Local: config.LocalLLMConfig{
				BinaryPath: filepath.Join(t.TempDir(), "llama-server-does-not-exist"),
				Host:       "127.0.0.1",
				Models: []config.LocalModelConfig{
					{ID: "qwen-test", ModelPath: filepath.Join(t.TempDir(), "fake.gguf"), ContextWindow: 4096},
				},
			},
		},
		Zs: config.HayaiConfig{MaxActiveTickets: 2},
	}
}

// vertexProviderConfig is a `provider: vertexai` config wired through the
// newVertexAIProvider seam, since the real constructor needs ADC and mints a
// token before returning. endpoint points at a closed loopback port: the
// construction is what's under test, and any Response() call must fail to
// connect rather than reach Google.
func vertexProviderConfig(t *testing.T) *config.Config {
	t.Helper()
	real := newVertexAIProvider
	newVertexAIProvider = func(_ context.Context, c config.VertexAIConfig, log *slog.Logger) (*llm.VertexAIProvider, error) {
		return llm.NewVertexAIProviderWithTokenSource(c, oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "test"}), log)
	}
	t.Cleanup(func() { newVertexAIProvider = real })

	return &config.Config{
		LLM: config.LLMConfig{
			Provider: "vertexai",
			VertexAI: config.VertexAIConfig{
				Project:  "p",
				Location: "us-central1",
				Endpoint: "http://127.0.0.1:1/v1",
				Timeout:  2 * time.Second,
				Models:   []config.VertexAIModelDescriptor{{ID: "google/gemini-test", ContextWindow: 4096}},
			},
		},
	}
}

// TestBuildProvider_ChatOnlyBackendsAreWrapped is the whole reason these two
// providers may answer /v1/responses with a stub: on both, the translation
// wrapper is the only thing serving that endpoint. Nothing else observes the
// construction, so a dropped wrapper is a silent, total outage of
// /v1/responses — every request answered with unsupported_endpoint — plus, since
// Server.replayReasoningItems reads the wrapper's presence, a silent return to
// stripping the model's reasoning between tool rounds.
func TestBuildProvider_ChatOnlyBackendsAreWrapped(t *testing.T) {
	tests := []struct {
		name string
		cfg  func(t *testing.T) *config.Config
	}{
		{name: "local", cfg: localProviderConfig},
		{name: "vertexai", cfg: vertexProviderConfig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, stop, _, err := buildProvider(tc.cfg(t), discardLogger(), nil)
			if err != nil {
				t.Fatalf("buildProvider: %v", err)
			}
			if stop != nil {
				defer func() { _ = stop() }()
			}
			if p == nil {
				t.Fatal("provider = nil")
			}

			// What a client would actually get. Both backends are
			// unreachable here, so the only way to see a body is the stub —
			// which is what an unwrapped provider answers with.
			body, err := p.Response(context.Background(), []byte(`{"model":"m","input":"hi"}`))
			if err == nil && bytes.Contains(body, []byte("unsupported_endpoint")) {
				t.Error("/v1/responses answered with the unwrapped stub — WrapWithResponsesTranslation is missing from buildProvider")
			}
			if !llm.TranslatesResponses(p) {
				t.Error("provider does not translate /v1/responses; the reasoning-replay exemption is off too")
			}
		})
	}
}

// concreteProvider strips the transparent decorators to reach the provider
// that actually talks to the backend.
func concreteProvider(p llm.Provider) llm.Provider {
	for {
		u, ok := p.(llm.Unwrapper)
		if !ok {
			return p
		}
		p = u.Unwrap()
	}
}

// TestBuildProvider_OpenAIFamilyBackends covers the four providers that share
// llm.openai.*, on the two things the dispatcher decides for each:
//
//   - Which concrete provider serves it. The runtime-aware subclasses are not
//     interchangeable — LM Studio reads /api/v1/models and llama.cpp reads
//     /props for the runtime metadata that feeds reserve sizing, and only
//     KronkProvider implements WeightsIntegrityReporter, so a branch building
//     the wrong one degrades model discovery or silences weights integrity
//     with no error anywhere.
//   - Whether /v1/responses is translated. Every branch now goes through one
//     predicate, so "wrap when the operator asked" and "always wrap" are one
//     character apart, and a backend with a native /v1/responses that gets
//     wrapped anyway loses previous_response_id continuity and reasoning
//     summaries — silently, because translation succeeds.
func TestBuildProvider_OpenAIFamilyBackends(t *testing.T) {
	providers := []struct {
		name     string
		wantType string
	}{
		{name: "openai_passthrough", wantType: "*llm.OpenAIPassthrough"},
		{name: "lmstudio", wantType: "*llm.LMStudioProvider"},
		{name: "llamacpp", wantType: "*llm.LlamaCppProvider"},
		{name: "kronk", wantType: "*llm.KronkProvider"},
	}
	for _, tc := range providers {
		for _, want := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/%v", tc.name, want), func(t *testing.T) {
				knob := want
				cfg := &config.Config{
					LLM: config.LLMConfig{
						Provider: tc.name,
						OpenAI: config.OpenAIConfig{
							BaseURL:                  "http://127.0.0.1:1/v1",
							TranslateResponsesToChat: &knob,
						},
					},
				}
				p, _, _, err := buildProvider(cfg, discardLogger(), nil)
				if err != nil {
					t.Fatalf("buildProvider: %v", err)
				}
				if got := fmt.Sprintf("%T", concreteProvider(p)); got != tc.wantType {
					t.Errorf("concrete provider = %s, want %s", got, tc.wantType)
				}
				if got := llm.TranslatesResponses(p); got != want {
					t.Errorf("TranslatesResponses = %v, want %v (translate_responses_to_chat: %v)", got, want, want)
				}
			})
		}
	}
}

// countingTransport answers every request with a canned response and counts the
// attempts, so a test can observe what buildProvider wired onto the shared
// transport without reaching the network or reading unexported fields.
type countingTransport struct {
	status int
	body   string
	header http.Header
	calls  atomic.Int64
	// authSeen is the Authorization header of the last request, so a test can
	// assert the configured api_key reached the wire.
	authSeen atomic.Value
	// bodySeen is the last request body, so a test can assert what the node
	// actually SENT rather than what a predicate says it would have sent.
	bodySeen atomic.Value
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	c.calls.Add(1)
	c.authSeen.Store(r.Header.Get("Authorization"))
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		c.bodySeen.Store(b)
	}
	h := c.header.Clone()
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: c.status,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(c.body)),
		Request:    r,
	}, nil
}

func (c *countingTransport) auth() string {
	s, _ := c.authSeen.Load().(string)
	return s
}

func (c *countingTransport) sentBody() []byte {
	b, _ := c.bodySeen.Load().([]byte)
	return b
}

// TestBuildProvider_SharedTransportWiring pins what openAIPassthroughFor
// attaches. Each of these was configured per-branch before and is now applied
// in one place, which is the improvement AND the risk: a single edit to the
// helper reconfigures all four providers at once, and every way it can go wrong
// is silent.
//
// Both directions matter, and they fail in opposite directions. The ZDR gate is
// unconditional for an xAI base_url by design (node/AGENTS.md: no opt-out knob),
// so losing it keeps the node serving while it has quietly stopped requiring the
// retention guarantee the operator's config demands — but a gate stuck ON
// refuses every completion from every non-xAI backend, which is a total outage.
// Same for retries: losing the wiring drops them, hardcoding a count keeps
// retrying for the operator who set max_retries: 0 precisely to stop it,
// tripling spend against a 429 and load against an upstream already shedding.
func TestBuildProvider_SharedTransportWiring(t *testing.T) {
	// Reach the transport of the passthrough underneath whatever subclass or
	// wrapper this provider ended up as.
	transportOf := func(t *testing.T, p llm.Provider) *http.Client {
		t.Helper()
		switch c := concreteProvider(p).(type) {
		case *llm.OpenAIPassthrough:
			return c.Client
		case *llm.LMStudioProvider:
			return c.Client
		case *llm.LlamaCppProvider:
			return c.Client
		case *llm.KronkProvider:
			return c.Client
		}
		t.Fatalf("no OpenAI-compatible transport under %T", p)
		return nil
	}

	// Each case asserts the setting's effect AND its absence, because the
	// failure this pins is not "the mechanism is gone" but "the mechanism
	// stopped reading the config": a hardcoded WithRequireZDR(true) refuses
	// every non-xAI backend, and a hardcoded retry count keeps retrying for an
	// operator who set max_retries: 0 to stop it.
	// The watermark gate rides the same rows: a hardcoded
	// WithRefuseWatermark(true) refuses the non-xAI watermarked row, and a
	// hardcoded false serves the xAI one.
	zdrCases := []struct {
		name        string
		baseURL     string
		confirmed   bool
		watermarked bool
		wantCode    string // "" = served
	}{
		// RequiresZeroDataRetention() keys off the URL, so the xAI rows need
		// xAI's real host; the stub transport keeps them off the wire.
		{name: "xAI, unconfirmed", baseURL: "https://api.x.ai/v1", wantCode: llm.ZeroDataRetentionCode},
		{name: "xAI, confirmed", baseURL: "https://api.x.ai/v1", confirmed: true},
		{name: "xAI, confirmed, watermarked", baseURL: "https://api.x.ai/v1", confirmed: true, watermarked: true, wantCode: llm.WatermarkedOutputCode},
		{name: "non-xAI, no header", baseURL: "https://api.openai.com/v1"},
		{name: "non-xAI, watermark header", baseURL: "https://api.openai.com/v1", watermarked: true},
	}
	retryCases := []struct {
		maxRetries   int
		wantAttempts int64
	}{
		{maxRetries: 0, wantAttempts: 1},
		{maxRetries: 1, wantAttempts: 2},
		{maxRetries: 2, wantAttempts: 3},
	}

	for _, provider := range []string{"openai_passthrough", "lmstudio", "llamacpp", "kronk"} {
		for _, tc := range zdrCases {
			t.Run(provider+"/zero-data-retention/"+tc.name, func(t *testing.T) {
				cfg := &config.Config{LLM: config.LLMConfig{
					Provider: provider,
					OpenAI:   config.OpenAIConfig{BaseURL: tc.baseURL, APIKey: "k"},
				}}
				p, _, _, err := buildProvider(cfg, discardLogger(), nil)
				if err != nil {
					t.Fatalf("buildProvider: %v", err)
				}
				// A perfectly good completion; only the header varies.
				tr := &countingTransport{status: 200, body: `{"choices":[{"message":{"content":"hi"}}]}`}
				tr.header = http.Header{}
				if tc.confirmed {
					tr.header.Set("X-Zero-Data-Retention", "true")
				}
				if tc.watermarked {
					tr.header.Set("X-Watermark", "true")
				}
				transportOf(t, p).Transport = tr

				body, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`))
				// The stub must be what answered — otherwise a wiring break
				// turns this into a real request to the public internet that
				// fails (or passes) for a network reason.
				if got := tr.calls.Load(); got != 1 {
					t.Fatalf("stub transport saw %d requests, want 1", got)
				}
				// The api_key travels on the same helper. Dropping it is loud
				// against a paid upstream (401) and silent against the local
				// backends this helper also serves, so it needs an assertion
				// rather than a first-inference failure someone will notice.
				if got := tr.auth(); got != "Bearer k" {
					t.Errorf("Authorization = %q, want %q — the configured api_key is not reaching the upstream", got, "Bearer k")
				}
				var refusal *llm.ProviderRefusalError
				switch {
				case tc.wantCode != "" && !errors.As(err, &refusal):
					t.Fatalf("err = %v (%T), want *llm.ProviderRefusalError %s — the gate is not wired", err, err, tc.wantCode)
				case tc.wantCode != "" && refusal.Code != tc.wantCode:
					t.Errorf("code = %q, want %q", refusal.Code, tc.wantCode)
				case tc.wantCode == "" && err != nil:
					t.Fatalf("err = %v, want the completion served — a gate is on where the config says off", err)
				case tc.wantCode == "" && !bytes.Contains(body, []byte("hi")):
					t.Errorf("body = %s, want the upstream completion", body)
				}
			})
		}

		for _, tc := range retryCases {
			t.Run(fmt.Sprintf("%s/retry/max_retries=%d", provider, tc.maxRetries), func(t *testing.T) {
				cfg := &config.Config{LLM: config.LLMConfig{
					Provider: provider,
					OpenAI: config.OpenAIConfig{
						BaseURL:        "http://127.0.0.1:1/v1",
						MaxRetries:     tc.maxRetries,
						RetryBaseDelay: time.Millisecond,
						RetryMaxDelay:  time.Millisecond,
						RetryTotalCap:  time.Second,
					},
				}}
				p, _, _, err := buildProvider(cfg, discardLogger(), nil)
				if err != nil {
					t.Fatalf("buildProvider: %v", err)
				}
				tr := &countingTransport{status: http.StatusServiceUnavailable, body: `{"error":{"message":"overloaded"}}`}
				transportOf(t, p).Transport = tr

				if _, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`)); err == nil {
					t.Fatal("want an error after the retries are exhausted")
				}
				if got := tr.calls.Load(); got != tc.wantAttempts {
					t.Errorf("upstream attempts = %d, want %d for max_retries: %d — the configured value is not what drives the retry policy",
						got, tc.wantAttempts, tc.maxRetries)
				}
			})
		}

		t.Run(provider+"/retry ceiling and budget come from their own fields", func(t *testing.T) {
			// The three rows above pin the retry COUNT, which leaves the three
			// duration arguments interchangeable — and they are adjacent
			// same-typed parameters, the classic swap. This turns their values
			// into a count difference, deterministically: a Retry-After hint
			// takes the un-jittered branch of retryPolicy.next, is clamped to
			// retry_max_delay, and retry_total_cap then stops the loop once the
			// accumulated delay would exceed it. Wired correctly that is a 20ms
			// ceiling against a 30ms budget — one retry, then stop. Swap
			// base/max and the ceiling becomes 1ms, which fits the budget twice.
			cfg := &config.Config{LLM: config.LLMConfig{
				Provider: provider,
				OpenAI: config.OpenAIConfig{
					BaseURL:        "http://127.0.0.1:1/v1",
					MaxRetries:     2,
					RetryBaseDelay: time.Millisecond,
					RetryMaxDelay:  20 * time.Millisecond,
					RetryTotalCap:  30 * time.Millisecond,
				},
			}}
			p, _, _, err := buildProvider(cfg, discardLogger(), nil)
			if err != nil {
				t.Fatalf("buildProvider: %v", err)
			}
			tr := &countingTransport{
				status: http.StatusServiceUnavailable,
				body:   `{"error":{"message":"overloaded"}}`,
				header: http.Header{"Retry-After": []string{"5"}},
			}
			transportOf(t, p).Transport = tr

			if _, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`)); err == nil {
				t.Fatal("want an error after the budget is exhausted")
			}
			if got := tr.calls.Load(); got != 2 {
				t.Errorf("upstream attempts = %d, want 2 — retry_max_delay and retry_total_cap are not in the slots they belong to", got)
			}
		})

		t.Run(provider+"/client timeout comes from config", func(t *testing.T) {
			// Not observable through a stub that answers instantly, but the
			// field is exported and the wiring is the whole question. Note 0
			// is the correct value for the streaming client (SSE is untimed by
			// design), which is exactly why a dropped timeout looks normal.
			const want = 17 * time.Second
			cfg := &config.Config{LLM: config.LLMConfig{
				Provider: provider,
				OpenAI:   config.OpenAIConfig{BaseURL: "http://127.0.0.1:1/v1", Timeout: want},
			}}
			p, _, _, err := buildProvider(cfg, discardLogger(), nil)
			if err != nil {
				t.Fatalf("buildProvider: %v", err)
			}
			if got := transportOf(t, p).Timeout; got != want {
				t.Errorf("client timeout = %v, want %v (llm.openai.timeout)", got, want)
			}
		})
	}
}

// TestBuildProvider_LocalReturnsLifecycleHooks pins the other half of that same
// return: the supervised llama-server child is reaped through stop, and the
// HTTP listener waits on waitReady. Both are bound to the concrete provider,
// not to the wrapper — which is exactly what a "just return the wrapper" edit
// would drop.
func TestBuildProvider_LocalReturnsLifecycleHooks(t *testing.T) {
	_, stop, waitReady, err := buildProvider(localProviderConfig(t), discardLogger(), nil)
	if err != nil {
		t.Fatalf("buildProvider: %v", err)
	}
	if stop == nil {
		t.Error("stop hook = nil; the supervised child would never be reaped on shutdown")
	} else if err := stop(); err != nil {
		t.Errorf("stop: %v", err)
	}
	if waitReady == nil {
		t.Error("waitReady hook = nil; the listener would accept traffic before the child is up")
	}
}
