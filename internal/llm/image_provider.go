/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import "context"

// ImageProgress carries the optional in-flight callbacks an image backend
// invokes while rendering, delivered to the caller (the streaming built-in
// image-tool loop) via the request context. Both fire synchronously on the
// backend's goroutine, so neither must block or panic. A dedicated
// /v1/images/* request attaches none.
type ImageProgress struct {
	// OnProgress reports sampling progress. When the backend emits an
	// aggregated whole-workflow signal (ComfyUI progress_state) value/max are
	// the whole-prompt step totals; otherwise they're the active stage's.
	// node is the backend's stage label (advisory). Carries no content.
	OnProgress func(node string, value, max int)
	// OnPreview delivers an intermediate render frame (a low-res latent
	// preview): data is the raw image bytes, mime its sniffed content type.
	// This is image CONTENT — the caller MUST seal it like any response
	// frame. May fire many times; the backend throttles emission.
	OnPreview func(mime string, data []byte)
}

// imageProgressKey is the unexported context key carrying an *ImageProgress.
type imageProgressKey struct{}

// WithImageProgress returns a context that carries p as the image in-flight
// sink. It rides the context (rather than the ImageProvider method signature)
// deliberately: progress/preview are an OPTIONAL emit side-channel that must
// not alter the provider's stable bytes-in/bytes-out contract, and the
// dedicated /v1/images/* routes — which have no streaming surface — simply
// never set it, so those call sites and their tests stay untouched. Only the
// streaming built-in image-tool loop attaches a real sink. A nil p is a no-op.
func WithImageProgress(ctx context.Context, p *ImageProgress) context.Context {
	if p == nil {
		return ctx
	}
	return context.WithValue(ctx, imageProgressKey{}, p)
}

// ImageProgressFromContext returns the *ImageProgress attached by
// WithImageProgress, or nil when none is present (the dedicated-route case).
func ImageProgressFromContext(ctx context.Context) *ImageProgress {
	p, _ := ctx.Value(imageProgressKey{}).(*ImageProgress)
	return p
}

// ImageProvider abstracts one OpenAI-compatible image-generation backend.
// Sibling of Provider (text); a backend can implement either or both.
// Inputs/outputs are raw OpenAI /v1/images/generations JSON bytes for the
// same reasons Provider speaks bytes — the node is a transparent service
// and we avoid struct round-trips on the hot path.
//
// Request body shape (subset honored): {"model","prompt","n","size",
// "response_format","quality","style","user","output_format"}.
// output_format selects the returned encoding — png (default) / webp / jpeg.
//
// Response body shape: {"created": <unix>, "data": [{"b64_json": "..."},
// ...]}. The node always emits b64_json — there is nowhere to host URLs.
//
// No streaming: the OpenAI image API has no streaming surface, so backends
// buffer internally.
type ImageProvider interface {
	ImageGeneration(ctx context.Context, req []byte) ([]byte, error)

	// ImageEdit is the /v1/images/edits sibling — image-to-image /
	// inpainting. Unlike ImageGeneration the input arrives as
	// multipart/form-data (binary `image` + optional `mask` + form
	// fields), so the handler pre-parses into ImageEditRequest rather
	// than passing raw bytes through. The response shape matches
	// ImageGeneration exactly: {"created","data":[{"b64_json":"..."}]}.
	// Backends that don't serve edits return a wrapped ErrInvalidRequest
	// referencing the unknown model id (the operator simply doesn't
	// declare an edit template for that model).
	ImageEdit(ctx context.Context, req ImageEditRequest) ([]byte, error)

	// DiscoveredModels is the reachability probe the HealthMonitor
	// calls on a fixed cadence (see Prober). Implementations should hit
	// a cheap backend endpoint (e.g. ComfyUI's /system_stats) so a
	// non-nil error reliably signals "image backend down". The returned
	// map keys are the operator-declared image model ids — image
	// providers do not auto-discover ids the way text /v1/models does
	// because workflow templates determine model identity.
	DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error)
}

// ImageEditRequest is the typed input to ImageEdit, populated by the
// node's /v1/images/edits handler after parsing the inbound
// multipart/form-data body. Image / Mask are the raw decoded bytes
// from the request; ImageFilename / MaskFilename are the
// client-supplied original names (used as a hint for the upload step's
// filename and for log breadcrumbs only — the actual on-disk name is
// whatever the backend assigns).
type ImageEditRequest struct {
	Model         string
	Prompt        string
	N             *int
	Size          string
	Quality       string
	NegPrompt     string
	Seed          *int64
	Image         []byte
	ImageFilename string
	Mask          []byte
	MaskFilename  string
	// OutputFormat selects the returned image encoding — png (default) /
	// webp / jpeg. Empty/unknown ⇒ png.
	OutputFormat string
}
