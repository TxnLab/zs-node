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

	"github.com/TxnLab/zs-node/internal/config"
)

// LocalLlamaProvider implements Provider by talking to a supervised
// llama.cpp `llama-server` child over loopback HTTP. The Supervisor
// owns the process; this type only knows how to translate Provider
// calls into HTTP, frame the SSE response, and synthesize OpenAI
// `/v1/models` from the declared catalog.
//
// /v1/responses is emulated on top of /v1/chat/completions by wrapping
// this provider in WrapWithResponsesTranslation (buildProvider does it) —
// llama-server doesn't implement the Responses surface natively. The
// emulation is deliberately NOT re-implemented here: the wrapper is the one
// place that forces stream_options.include_usage on, and a second copy of
// that contract is a copy that can silently stop billing on measured usage.
//
// Concurrency: every Provider call POSTs through a single shared
// http.Client with no internal serialization. Effective parallelism
// is set by the supervised child via --parallel N --cont-batching;
// the resolved slot count is passed in by the caller and forwarded
// to SupervisorConfig. The catalog's ContextWindow surfaced on
// /v1/models is the **per-session** value — see LocalModelConfig.
//
// Remaining limits (tracked in node/internal/llm/LOCAL_PROVIDER.md):
//   - Single model only (Supervisor doesn't route).
//   - HuggingFace pull deferred — model_path must be a local GGUF.
type LocalLlamaProvider struct {
	sup     *Supervisor
	catalog []localModelDescriptor

	// client is held with Timeout=0 — long SSE streams are the entire
	// reason this transport exists. Matches OpenAIPassthrough.
	client *http.Client
	// created stamps the Unix timestamp surfaced on /v1/models
	// entries; pinned at construction so list output is stable
	// across restarts of the underlying child.
	created int64
}

type localModelDescriptor struct {
	ID            string
	ContextWindow uint64
}

// NewLocalLlamaProvider constructs the provider and its supervisor.
// Only the first declared model is spawned today; validate() in the
// config package guarantees exactly one entry, but we still iterate
// the slice to keep the catalog code agnostic to that invariant —
// a planned follow-up's router will lift the limit without rewriting
// this constructor.
//
// parallelSlots is the **resolved** llama-server slot count: callers
// must substitute the auto-default (Hayai.MaxActiveTickets) when the
// operator left LocalLLMConfig.ParallelSlots zero. The supervisor
// clamps to >= 1, but it's the caller's job to make the auto-vs-
// override decision so this constructor stays oblivious to the rest
// of the Config.
func NewLocalLlamaProvider(cfg config.LocalLLMConfig, parallelSlots int, log *slog.Logger) (*LocalLlamaProvider, error) {
	if log == nil {
		log = slog.Default()
	}
	if len(cfg.Models) == 0 {
		return nil, errors.New("local provider: no models declared")
	}
	catalog := make([]localModelDescriptor, 0, len(cfg.Models))
	for _, m := range cfg.Models {
		catalog = append(catalog, localModelDescriptor{
			ID:            m.ID,
			ContextWindow: m.ContextWindow,
		})
	}
	sup := NewSupervisor(SupervisorConfig{
		BinaryPath:     cfg.BinaryPath,
		Model:          cfg.Models[0],
		Host:           cfg.Host,
		Port:           cfg.Port,
		StartupTimeout: cfg.StartupTimeout,
		ParallelSlots:  parallelSlots,
		VerboseLlama:   cfg.VerboseLlama,
	}, log)
	return &LocalLlamaProvider{
		sup:     sup,
		catalog: catalog,
		client:  &http.Client{Timeout: 0},
		created: time.Now().Unix(),
	}, nil
}

// Start spawns the supervised child in the background. Returns once
// the child process is started; use WaitReady to block until traffic
// can be served.
func (p *LocalLlamaProvider) Start(ctx context.Context) error {
	return p.sup.Start(ctx)
}

// WaitReady blocks until the child reports /health 200 or ctx fires.
func (p *LocalLlamaProvider) WaitReady(ctx context.Context) error {
	return p.sup.WaitReady(ctx)
}

// Stop gracefully terminates the child (SIGTERM, ~5s grace, SIGKILL).
// Idempotent. Safe to call from a deferred cleanup chain.
func (p *LocalLlamaProvider) Stop() error {
	return p.sup.Stop()
}

func (p *LocalLlamaProvider) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	endpoint, err := p.endpointOrError()
	if err != nil {
		return nil, err
	}
	resp, err := p.postJSON(ctx, endpoint+"/v1/chat/completions", req)
	if err != nil {
		// Return the upstream body alongside the error, not nil: on a typed
		// *UpstreamError the handler forwards those bytes byte-identical as
		// the client-facing error. Matches OpenAIPassthrough.ChatCompletion.
		return resp, err
	}
	return maybeSynthesizeCachedTokens(resp), nil
}

func (p *LocalLlamaProvider) ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	endpoint, err := p.endpointOrError()
	if err != nil {
		return err
	}
	return p.postStream(ctx, endpoint+"/v1/chat/completions", req, emit)
}

// Response is a stub: llama-server has no /v1/responses, and buildProvider
// wraps this provider with WrapWithResponsesTranslation so the method is
// never reached at runtime. The body is kept so a misconfigured
// wrapper-less construction surfaces a clean OpenAI-shaped error instead of
// silently answering a Responses request with a chat body. Same shape as
// VertexAIProvider, the other chat-only backend.
func (p *LocalLlamaProvider) Response(_ context.Context, _ []byte) ([]byte, error) {
	return localResponsesStubError(), nil
}

func (p *LocalLlamaProvider) ResponseStream(_ context.Context, _ []byte, emit FrameEmitter) error {
	return emit(localResponsesStubError())
}

// ListModels synthesizes the OpenAI /v1/models response from the
// declared catalog. We never proxy the child's /v1/models because
// llama-server only knows about the currently-loaded model — the
// catalog is authoritative for hayai sizing.
func (p *LocalLlamaProvider) ListModels(_ context.Context) ([]byte, error) {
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
			OwnedBy: "local",
		})
	}
	return json.Marshal(out)
}

// DiscoveredModels surfaces the operator-declared catalog so models
// declared under llm.local.models are visible on /v1/zs/details and
// eligible for zs.default_pricing without requiring duplicate
// `context` blocks under zs.models. ContextWindow comes straight
// from the catalog (per-session value the supervisor sizes the slot
// for); modalities are pinned to text-in/text-out — the provider only
// supports plain GGUF text models today, and mmproj/vision is out of scope
// until the catalog grows a modality field. Returns nil only when no
// models are declared (validate() rejects this elsewhere, but defending
// here keeps the handler's "no discovery" branch happy).
func (p *LocalLlamaProvider) DiscoveredModels(_ context.Context) (map[string]DiscoveredModel, error) {
	if len(p.catalog) == 0 {
		return nil, nil
	}
	out := make(map[string]DiscoveredModel, len(p.catalog))
	for _, m := range p.catalog {
		// TODO: plumb a per-model modality field through
		// localModelDescriptor when the text-only constraint
		// lifts (mmproj/vision GGUFs). See
		// node/internal/llm/LOCAL_PROVIDER.md.
		out[m.ID] = DiscoveredModel{
			ContextWindow:    m.ContextWindow,
			InputModalities:  []string{"text"},
			OutputModalities: []string{"text"},
		}
	}
	return out, nil
}

// GetModel returns one entry from the catalog or an OpenAI-shaped
// 404 error body. The status-code distinction is the handler's
// concern; this method only returns bytes (matches OpenAIPassthrough's
// shape, which forwards upstream non-2xx bodies as-is).
func (p *LocalLlamaProvider) GetModel(_ context.Context, id string) ([]byte, error) {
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
				OwnedBy: "local",
			})
		}
	}
	return modelNotFoundError(id), nil
}

// endpointOrError returns the supervisor's current endpoint or an
// error matching what we want to surface to a client when the child
// is not currently serving (warming up or permanently failed).
func (p *LocalLlamaProvider) endpointOrError() (string, error) {
	if p.sup.PermanentlyFailed() {
		return "", errors.New("local provider: model permanently unavailable (llama-server failed to stay running; check node logs)")
	}
	endpoint := p.sup.Endpoint()
	if endpoint == "" {
		return "", errors.New("local provider: model_unavailable (llama-server is starting or restarting)")
	}
	return endpoint, nil
}

// postJSON forwards a non-streaming POST to the loopback endpoint
// and returns the raw response bytes. Mirrors OpenAIPassthrough but
// without an Authorization header (llama-server doesn't authenticate).
func (p *LocalLlamaProvider) postJSON(ctx context.Context, url string, body []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read upstream body: %w", err)
	}
	// Forward the upstream body even on a non-2xx, but surface a typed
	// *UpstreamError alongside it: the server's whole non-stream failure
	// taxonomy keys on that type to log the rejection, bump the metric and
	// pass the upstream status through. Without it a llama-server rejection —
	// a prompt over the runtime's real context window, say — took the happy
	// path and reached the client as an HTTP 200 whose body is an error.
	// Mirrors OpenAIPassthrough.postJSON minus its retry loop, which this
	// provider deliberately doesn't have (the upstream is a loopback child).
	if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, url); uerr != nil {
		return raw, uerr
	}
	return raw, nil
}

// postStream POSTs body and pumps the SSE response through the shared framer
// (pumpSSEFrames). The transport differs from OpenAIPassthrough's only in
// having no auth header and no retry loop; every emitted frame goes through
// maybeSynthesizeCachedTokens so an older llama.cpp build's timings.cache_n
// reaches the receipt path as prompt_tokens_details.cached_tokens.
func (p *LocalLlamaProvider) postStream(ctx context.Context, url string, body []byte, emit FrameEmitter) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")

	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()

	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/event-stream") {
		raw, _ := io.ReadAll(resp.Body)
		// A non-SSE answer to a streaming request is a rejection: surface it
		// typed so the handler reshapes it into the wire-correct error event
		// for the endpoint instead of letting an unframed `{"error":{…}}`
		// payload out as a frame no OpenAI client can classify.
		//
		// Typed off the STATUS, before the empty-body check — so a body that
		// isn't OpenAI-shaped, or isn't there at all (llama-server dying
		// mid-accept), still carries the taxonomy. Matches
		// VertexAIProvider.postStream. OpenAIPassthrough does one more thing
		// at this seam — upstreamErrorFromErrorFrame, for a 200 whose body is
		// an error object — because vLLM/SGLang answer some streaming
		// rejections that way; llama-server rejects with a real status.
		if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, url); uerr != nil {
			uerr.Body = raw
			return uerr
		}
		if len(raw) == 0 {
			return fmt.Errorf("upstream returned non-SSE response (status %d)", resp.StatusCode)
		}
		return emit(raw)
	}

	return pumpSSEFrames(ctx, resp.Body, func(frame []byte) error {
		return emit(maybeSynthesizeCachedTokens(frame))
	})
}

func localResponsesStubError() []byte {
	return []byte(`{"error":{"type":"invalid_request_error","code":"unsupported_endpoint","message":"local provider requires WrapWithResponsesTranslation for /v1/responses"}}`)
}

// maybeSynthesizeCachedTokens looks for a chat-completions usage block on the
// frame and, if it's a terminal usage chunk that lacks
// `prompt_tokens_details.cached_tokens` but has the older llama.cpp
// `timings.cache_n` field, synthesizes the cached count so downstream
// consumers (server.extractUsageChunk, the Responses translator) see a
// uniform shape regardless of the upstream's flavor. Frames without a usage
// block are returned unchanged via a fast prefix check.
//
// Pulls double duty for streaming and non-stream paths — both pass the
// raw upstream JSON through here. The helper is a no-op for any frame that
// already carries `prompt_tokens_details.cached_tokens` (modern OpenAI and
// recent llama.cpp builds emit it natively).
func maybeSynthesizeCachedTokens(frame []byte) []byte {
	// Fast reject: usage absent → nothing to do. Most stream frames are
	// content deltas that don't carry usage.
	if !bytes.Contains(frame, []byte(`"usage"`)) {
		return frame
	}
	var peek struct {
		Usage   *json.RawMessage `json:"usage"`
		Timings *struct {
			CacheN uint64 `json:"cache_n"`
		} `json:"timings"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil || peek.Usage == nil {
		return frame
	}
	// If the usage object already has prompt_tokens_details, leave it alone —
	// don't overwrite a richer split with our coarse cache_n synthesis.
	var usagePeek struct {
		PromptTokens        *uint64          `json:"prompt_tokens"`
		PromptTokensDetails *json.RawMessage `json:"prompt_tokens_details"`
	}
	if err := json.Unmarshal(*peek.Usage, &usagePeek); err != nil {
		return frame
	}
	if usagePeek.PromptTokensDetails != nil {
		return frame
	}
	if peek.Timings == nil {
		return frame
	}
	cached := peek.Timings.CacheN
	if usagePeek.PromptTokens != nil && cached > *usagePeek.PromptTokens {
		// llama.cpp counts cache_n against the prefix; clamp to prompt
		// length to maintain the cached <= prompt invariant downstream
		// consumers may rely on.
		cached = *usagePeek.PromptTokens
	}
	return injectCachedTokens(frame, cached)
}

// injectCachedTokens re-marshals the frame with a synthesized
// `usage.prompt_tokens_details.cached_tokens` field. Done as a generic
// map round-trip so we don't have to mirror llama.cpp's full usage
// schema. Returns the original frame on any marshal/unmarshal error —
// the synthesis is best-effort.
func injectCachedTokens(frame []byte, cached uint64) []byte {
	var obj map[string]any
	if err := json.Unmarshal(frame, &obj); err != nil {
		return frame
	}
	usage, ok := obj["usage"].(map[string]any)
	if !ok {
		return frame
	}
	usage["prompt_tokens_details"] = map[string]any{
		"cached_tokens": cached,
	}
	out, err := json.Marshal(obj)
	if err != nil {
		return frame
	}
	return out
}

func modelNotFoundError(id string) []byte {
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
	b.Error.Message = fmt.Sprintf("model %q not found in local catalog", id)
	out, _ := json.Marshal(b)
	return out
}
