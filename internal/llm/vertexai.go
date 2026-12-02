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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"

	"github.com/TxnLab/zs-node/internal/config"
)

// vertexAIScope is the OAuth scope Vertex AI requires for inference and
// model listing. Documented at
// https://cloud.google.com/vertex-ai/docs/start/client-libraries#authentication.
const vertexAIScope = "https://www.googleapis.com/auth/cloud-platform"

// VertexAIProvider implements Provider against Google Vertex AI's
// OpenAI-compatible surface (.../endpoints/openapi/). Auth is a
// short-lived OAuth access token from an oauth2.TokenSource — typically
// constructed from Application Default Credentials by NewVertexAIProvider,
// but tests can inject a stub via NewVertexAIProviderWithTokenSource.
//
// /v1/responses is not implemented natively — Vertex's compat layer
// only exposes Chat Completions and /v1/models. Wrap the provider with
// WrapWithResponsesTranslation in buildProvider so /v1/responses traffic
// is reshaped into chat completions and back.
type VertexAIProvider struct {
	baseURL string
	tokens  oauth2.TokenSource
	catalog []vertexAIModelDescriptor

	client  *http.Client
	log     *slog.Logger
	created int64
}

type vertexAIModelDescriptor struct {
	ID            string
	ContextWindow uint64
}

// NewVertexAIProvider constructs the provider using Application Default
// Credentials. Calls oauth2/google.DefaultTokenSource and verifies it
// can mint a token at startup so a missing/invalid ADC fails the boot
// rather than the first request.
func NewVertexAIProvider(ctx context.Context, cfg config.VertexAIConfig, log *slog.Logger) (*VertexAIProvider, error) {
	ts, err := google.DefaultTokenSource(ctx, vertexAIScope)
	if err != nil {
		return nil, fmt.Errorf("vertexai: ADC token source: %w", err)
	}
	if _, err := ts.Token(); err != nil {
		return nil, fmt.Errorf("vertexai: initial token fetch (is the runtime authenticated against GCP? try `gcloud auth application-default login` for local dev): %w", err)
	}
	return NewVertexAIProviderWithTokenSource(cfg, ts, log)
}

// NewVertexAIProviderWithTokenSource is the seam for tests and any
// caller that wants to supply a custom oauth2.TokenSource (e.g. a
// service-account JSON file outside GCP, or a static token in tests).
func NewVertexAIProviderWithTokenSource(cfg config.VertexAIConfig, ts oauth2.TokenSource, log *slog.Logger) (*VertexAIProvider, error) {
	if log == nil {
		log = slog.Default()
	}
	if ts == nil {
		return nil, errors.New("vertexai: nil token source")
	}
	if len(cfg.Models) == 0 {
		return nil, errors.New("vertexai: no models declared")
	}
	baseURL := strings.TrimRight(cfg.Endpoint, "/")
	if baseURL == "" {
		if cfg.Project == "" || cfg.Location == "" {
			return nil, errors.New("vertexai: project and location are required when endpoint is unset")
		}
		baseURL = fmt.Sprintf(
			"https://%s-aiplatform.googleapis.com/v1/projects/%s/locations/%s/endpoints/openapi",
			cfg.Location, cfg.Project, cfg.Location,
		)
	}
	catalog := make([]vertexAIModelDescriptor, 0, len(cfg.Models))
	for _, m := range cfg.Models {
		catalog = append(catalog, vertexAIModelDescriptor{
			ID:            m.ID,
			ContextWindow: m.ContextWindow,
		})
	}
	return &VertexAIProvider{
		baseURL: baseURL,
		tokens:  ts,
		catalog: catalog,
		client:  &http.Client{Timeout: cfg.Timeout},
		log:     log.With(slog.String("component", "vertexai-provider")),
		created: time.Now().Unix(),
	}, nil
}

func (p *VertexAIProvider) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	return p.postJSON(ctx, p.baseURL+"/chat/completions", req)
}

func (p *VertexAIProvider) ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	return p.postStream(ctx, p.baseURL+"/chat/completions", req, emit)
}

// Response is a stub: Vertex's compat layer has no /v1/responses, and the
// provider is meant to be wrapped with WrapWithResponsesTranslation in
// buildProvider so this method is never reached at runtime. The body is
// kept so a misconfigured wrapper-less deployment surfaces a clean
// OpenAI-shaped error instead of silently 404-ing.
func (p *VertexAIProvider) Response(_ context.Context, _ []byte) ([]byte, error) {
	return vertexAIResponsesStubError(), nil
}

func (p *VertexAIProvider) ResponseStream(_ context.Context, _ []byte, emit FrameEmitter) error {
	return emit(vertexAIResponsesStubError())
}

// ListModels synthesizes /v1/models from the operator-declared catalog.
// We don't proxy Vertex's own model listing because hayai pricing and
// per-model `context` blocks under zs.models are operator-declared
// too — the catalog is the single source of truth for what this node
// serves.
func (p *VertexAIProvider) ListModels(_ context.Context) ([]byte, error) {
	type modelEntry struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	type modelList struct {
		Object string       `json:"object"`
		Data   []modelEntry `json:"data"`
	}
	out := modelList{Object: "list", Data: make([]modelEntry, 0, len(p.catalog))}
	for _, m := range p.catalog {
		out.Data = append(out.Data, modelEntry{
			ID:      m.ID,
			Object:  "model",
			Created: p.created,
			OwnedBy: "google",
		})
	}
	return json.Marshal(out)
}

func (p *VertexAIProvider) GetModel(_ context.Context, id string) ([]byte, error) {
	for _, m := range p.catalog {
		if m.ID == id {
			type modelEntry struct {
				ID      string `json:"id"`
				Object  string `json:"object"`
				Created int64  `json:"created"`
				OwnedBy string `json:"owned_by"`
			}
			return json.Marshal(modelEntry{
				ID:      m.ID,
				Object:  "model",
				Created: p.created,
				OwnedBy: "google",
			})
		}
	}
	return vertexAIModelNotFoundError(id), nil
}

// DiscoveredModels returns nil — Vertex AI's compat surface
// (.../endpoints/openapi/) does not expose runtime-discoverable
// capability metadata, and the catalog declared in config is already
// the source of truth for /v1/models on this provider.
func (p *VertexAIProvider) DiscoveredModels(_ context.Context) (map[string]DiscoveredModel, error) {
	return nil, nil
}

// authHeader fetches a fresh-or-cached access token from the configured
// TokenSource. The standard oauth2.ReuseTokenSource Google's helpers
// wrap around DefaultTokenSource caches until ~1 minute before expiry,
// so per-request calls are near-zero-cost on the cache hit path.
func (p *VertexAIProvider) authHeader() (string, error) {
	tok, err := p.tokens.Token()
	if err != nil {
		return "", fmt.Errorf("vertexai: refresh token: %w", err)
	}
	return "Bearer " + tok.AccessToken, nil
}

// postJSON forwards a non-streaming POST with a fresh OAuth bearer token
// and returns the raw response bytes (including non-2xx error bodies, so
// the proxy can surface OpenAI-shaped errors verbatim — same posture as
// OpenAIPassthrough.postJSON).
func (p *VertexAIProvider) postJSON(ctx context.Context, url string, body []byte) ([]byte, error) {
	auth, err := p.authHeader()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", auth)

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read upstream body: %w", err)
	}
	if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, url); uerr != nil {
		return raw, uerr
	}
	return raw, nil
}

// postStream POSTs body with a fresh OAuth bearer token and pumps the SSE
// response through the shared framer (pumpSSEFrames). The transport differs
// from OpenAIPassthrough's only in the auth header and the absence of a retry
// loop.
func (p *VertexAIProvider) postStream(ctx context.Context, url string, body []byte, emit FrameEmitter) error {
	auth, err := p.authHeader()
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Authorization", auth)

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/event-stream") {
		raw, _ := io.ReadAll(resp.Body)
		if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, url); uerr != nil {
			uerr.Body = raw
			return uerr
		}
		if len(raw) == 0 {
			return fmt.Errorf("upstream returned non-SSE response (status %d) from POST %s", resp.StatusCode, url)
		}
		return emit(raw)
	}

	return pumpSSEFrames(ctx, resp.Body, emit)
}

func vertexAIResponsesStubError() []byte {
	return []byte(`{"error":{"type":"invalid_request_error","code":"unsupported_endpoint","message":"vertexai provider requires WrapWithResponsesTranslation for /v1/responses"}}`)
}

func vertexAIModelNotFoundError(id string) []byte {
	type errBody struct {
		Error struct {
			Type    string `json:"type"`
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	var b errBody
	b.Error.Type = "invalid_request_error"
	b.Error.Code = "model_not_found"
	b.Error.Message = fmt.Sprintf("model %q not found in vertexai catalog", id)
	out, _ := json.Marshal(b)
	return out
}
