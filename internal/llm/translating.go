/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"log/slog"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/llm/responsestochat"
)

// WrapWithResponsesTranslation returns a Provider that emulates /v1/responses
// against an upstream that only implements /v1/chat/completions. Response and
// ResponseStream route the request through responsestochat.RequestToChat and
// translate the upstream's chat output back into Responses-API shape; all
// other Provider methods pass through to the wrapped implementation.
//
// Use this for any provider whose upstream only speaks Chat Completions —
// LocalLlamaProvider always; OpenAIPassthrough only when the configured
// base URL points at an OpenAI-compatible backend without /v1/responses
// (LMStudio, llama.cpp's own server, some vLLM builds, etc.).
func WrapWithResponsesTranslation(p Provider, log *slog.Logger) Provider {
	if log == nil {
		log = slog.Default()
	}
	return &translatingProvider{
		inner: p,
		log:   log.With(slog.String("component", "responses-translator")),
	}
}

type translatingProvider struct {
	inner Provider
	log   *slog.Logger
}

// Unwrap preserves optional capabilities implemented by the concrete provider
// (notably Kronk's WeightsIntegrityReporter) through this transparent adapter.
func (t *translatingProvider) Unwrap() Provider { return t.inner }

func (t *translatingProvider) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	return t.inner.ChatCompletion(ctx, req)
}

func (t *translatingProvider) ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	return t.inner.ChatCompletionStream(ctx, req, emit)
}

func (t *translatingProvider) ListModels(ctx context.Context) ([]byte, error) {
	return t.inner.ListModels(ctx)
}

func (t *translatingProvider) GetModel(ctx context.Context, id string) ([]byte, error) {
	return t.inner.GetModel(ctx, id)
}

func (t *translatingProvider) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	return t.inner.DiscoveredModels(ctx)
}

// Response converts a /v1/responses non-stream request into a chat completion
// call against the wrapped provider, then re-shapes the chat completion body
// into the /v1/responses non-stream envelope.
func (t *translatingProvider) Response(ctx context.Context, req []byte) ([]byte, error) {
	chatReq, err := responsestochat.RequestToChat(req)
	if err != nil {
		t.log.Warn("translate request failed", slog.Any("err", err))
		return nil, err
	}
	chatResp, err := t.inner.ChatCompletion(ctx, chatReq)
	if err != nil {
		// Carry the upstream's bytes out with the error rather than nil: on a
		// non-transient *UpstreamError the handler forwards them byte-identical
		// as the client-facing error, and dropping them here left a rejection
		// on /v1/responses with the right status and an empty body.
		//
		// Deliberately NOT through ChatToResponse. An OpenAI error envelope is
		// the same shape on both endpoints, and ChatToResponse passes one
		// through unchanged anyway (its isChatError short-circuit) — so on the
		// bodies it recognizes, translating here would be a no-op. On the ones
		// it doesn't (a plain-text 4xx, an HTML error page from something in
		// front of the upstream) it fails to unmarshal and yields nothing,
		// silently emptying exactly the rejections that are hardest to debug.
		return chatResp, err
	}
	return responsestochat.ChatToResponse(chatResp)
}

// ResponseStream translates the request into a chat-stream call and pumps
// each chat SSE frame through a stateful translator that emits the
// Responses-API event sequence to the original emit callback.
//
// The chat body has stream_options.include_usage=true forced on so the
// terminal usage chunk arrives — that's the only way we can populate the
// `usage` block on the synthesized response.completed event, which the
// receipt path in node/internal/server pulls authoritative token counts
// from. Lossless when the client already opted in.
func (t *translatingProvider) ResponseStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	chatReq, err := responsestochat.RequestToChat(req)
	if err != nil {
		t.log.Warn("translate request failed", slog.Any("err", err))
		return err
	}

	if augmented, _, err := inject.InjectStreamOptionsIncludeUsage(chatReq); err == nil {
		chatReq = augmented
	} else {
		// Soft-fail: losing usage visibility is preferable to failing the
		// request. The receipt path will warn-log a zero-usage stream so
		// the operator notices.
		t.log.Warn("inject stream_options.include_usage failed; usage may be missing",
			slog.Any("err", err))
	}

	tr := responsestochat.NewStreamTranslator()
	chatEmit := func(frame []byte) error {
		return tr.Translate(frame, responsestochat.Emit(emit))
	}
	if err := t.inner.ChatCompletionStream(ctx, chatReq, chatEmit); err != nil {
		return err
	}
	return tr.Finish(responsestochat.Emit(emit))
}
