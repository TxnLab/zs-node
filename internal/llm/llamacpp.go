/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
)

// LlamaCppProvider talks to an externally-running `llama-server`
// (llama.cpp's HTTP server). The chat / completion / responses /
// streaming hot path is unchanged from OpenAIPassthrough — llama-server
// implements those as OpenAI-compatible endpoints under /v1/*. The only
// override is DiscoveredModels, which combines `/v1/models` (training
// metadata) with `/props` (runtime context, modalities) to populate
// per-model capacity into /v1/zs/details so operators don't have to
// hand-author a `context` block under zs.models for every model.
//
// Like LMStudioProvider, ListModels / GetModel are NOT overridden:
// llama-server's `/v1/models` is already OpenAI-shaped and clients
// reading it directly should see the standard list. Runtime metadata
// (n_ctx, modalities.vision) is exposed via DiscoveredModels and
// surfaced on /v1/zs/details, where the proxy and TUI consume it.
//
// llama-server is single-model: it loads exactly one GGUF at startup
// and exposes only that one through `/v1/models`. Router mode (which
// can swap models) is out of scope here — operators who want
// model-switching should use the supervised LocalLlamaProvider or
// run multiple llama-server instances behind separate node configs.
type LlamaCppProvider struct {
	*OpenAIPassthrough

	log *slog.Logger
}

func NewLlamaCppProvider(base *OpenAIPassthrough, log *slog.Logger) *LlamaCppProvider {
	if log == nil {
		log = slog.Default()
	}
	return &LlamaCppProvider{
		OpenAIPassthrough: base,
		log:               log.With(slog.String("component", "llamacpp-provider")),
	}
}

// ChatCompletion forwards to the OpenAI-compatible passthrough, then normalizes
// the upstream usage: older external llama-server builds report the cached
// prefix length as `timings.cache_n` rather than
// `usage.prompt_tokens_details.cached_tokens`. maybeSynthesizeCachedTokens
// rewrites it into the canonical OpenAI shape (a no-op when the build already
// emits the field, or when no usage/timings are present), so the external
// llama.cpp path reports cached tokens to the observe-phase usage log just like
// the supervised LocalLlamaProvider. Responses requests reach this via
// translate_responses_to_chat, so the chat overrides cover both surfaces.
func (p *LlamaCppProvider) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	resp, err := p.OpenAIPassthrough.ChatCompletion(ctx, req)
	if err != nil {
		// The upstream's bytes ride out with the error — the handler forwards
		// them byte-identical on a non-transient *UpstreamError, so returning
		// nil here left the client with the right status and an empty body.
		// No synthesis on this path: an error body carries no usage.
		return resp, err
	}
	return maybeSynthesizeCachedTokens(resp), nil
}

// ChatCompletionStream wraps the passthrough's per-frame emitter to synthesize
// cached tokens on the terminal usage frame (see ChatCompletion). The wrapper
// is a cheap prefix-checked no-op on the content-delta frames that make up the
// bulk of the stream.
func (p *LlamaCppProvider) ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	return p.OpenAIPassthrough.ChatCompletionStream(ctx, req, func(frame []byte) error {
		return emit(maybeSynthesizeCachedTokens(frame))
	})
}

// DiscoveredModels populates a single-entry map (or empty when the
// upstream catalog is empty). Context window is taken from the
// runtime config in `/props` (`default_generation_settings.n_ctx`)
// when present, falling back to the model's training context length
// in `/v1/models[].meta.n_ctx_train`. Vision support is read from
// `/props.modalities.vision` (true when an mmproj is loaded).
//
// Plain fetch-and-parse with no internal caching — the server-side
// llm.HealthMonitor owns the discovery cadence and re-probes on its
// own tick, so a recovered (or shut-down) llama-server is reflected on
// the next probe. A `/v1/models` fetch failure returns the error (the
// monitor counts it as a failed probe); a `/props` failure stays a
// soft failure inside fetchModelsAndProps.
func (p *LlamaCppProvider) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	models, props, err := p.fetchModelsAndProps(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]DiscoveredModel, len(models))
	for _, m := range models {
		// An empty id is not a model, and on a confidential node it would
		// stop every mint: attest.HApp refuses an empty model_id.
		if m.ID == "" {
			continue
		}
		ctxWin := uint64(0)
		if props != nil && props.DefaultGenerationSettings != nil && props.DefaultGenerationSettings.NCtx > 0 {
			ctxWin = props.DefaultGenerationSettings.NCtx
		} else if m.Meta != nil {
			ctxWin = m.Meta.NCtxTrain
		}
		entry := DiscoveredModel{
			ContextWindow:    ctxWin,
			OutputModalities: []string{"text"},
		}
		if props != nil && props.Modalities != nil && props.Modalities.Vision {
			entry.InputModalities = []string{"text", "image"}
		} else {
			entry.InputModalities = []string{"text"}
		}
		out[m.ID] = entry
	}
	return out, nil
}

// fetchModelsAndProps issues `/v1/models` and `/props` in parallel and
// returns the parsed results. A `/props` failure is non-fatal — the
// model list is still useful without modalities/runtime-context, and
// older llama.cpp builds may return 404 on `/props`.
func (p *LlamaCppProvider) fetchModelsAndProps(ctx context.Context) ([]llamaCppModelEntry, *llamaCppProps, error) {
	type modelsResult struct {
		data []llamaCppModelEntry
		err  error
	}
	type propsResult struct {
		props *llamaCppProps
		err   error
	}
	var wg sync.WaitGroup
	var mr modelsResult
	var pr propsResult
	wg.Add(2)
	go func() {
		defer wg.Done()
		raw, err := p.OpenAIPassthrough.getJSON(ctx, "/models")
		if err != nil {
			mr.err = err
			return
		}
		mr.data, mr.err = parseLlamaCppModels(raw)
	}()
	go func() {
		defer wg.Done()
		raw, err := p.OpenAIPassthrough.getJSONAtHost(ctx, "/props")
		if err != nil {
			pr.err = err
			return
		}
		pr.props, pr.err = parseLlamaCppProps(raw)
	}()
	wg.Wait()
	if mr.err != nil {
		return nil, nil, mr.err
	}
	if pr.err != nil {
		// Soft-fail: continue with model list only.
		p.log.Debug("llamacpp: /props fetch/parse failed; proceeding without modalities",
			slog.Any("err", pr.err))
		return mr.data, nil, nil
	}
	return mr.data, pr.props, nil
}

// llamaCppModelEntry mirrors the relevant subset of `/v1/models data[]`
// from llama-server. Unknown fields are ignored.
type llamaCppModelEntry struct {
	ID   string `json:"id"`
	Meta *struct {
		NCtxTrain uint64 `json:"n_ctx_train"`
	} `json:"meta,omitempty"`
}

// llamaCppProps mirrors the relevant subset of `/props`.
type llamaCppProps struct {
	Modalities *struct {
		Vision bool `json:"vision"`
	} `json:"modalities,omitempty"`
	DefaultGenerationSettings *struct {
		NCtx uint64 `json:"n_ctx"`
	} `json:"default_generation_settings,omitempty"`
}

func parseLlamaCppModels(raw []byte) ([]llamaCppModelEntry, error) {
	var resp struct {
		Data []llamaCppModelEntry `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	if resp.Data == nil {
		return nil, errors.New("llamacpp: models list has no data array")
	}
	return resp.Data, nil
}

func parseLlamaCppProps(raw []byte) (*llamaCppProps, error) {
	var props llamaCppProps
	if err := json.Unmarshal(raw, &props); err != nil {
		return nil, err
	}
	return &props, nil
}
