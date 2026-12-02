/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math"
	"mime/multipart"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/imageprice"
	"github.com/TxnLab/zerosignal/go/inject"
)

// OpenAIImageProvider serves the dedicated image route (/v1/images/generations,
// /v1/images/edits) by forwarding to an upstream OpenAI-compatible image API —
// the openai_passthrough image backend. Its canonical target is xAI
// (https://api.x.ai/v1, grok-imagine-image-quality), but any upstream that
// speaks the OpenAI images API works.
//
// Unlike the ComfyUI backends there are no workflow templates: for a generic
// OpenAI upstream the request's prompt/size/n go straight through (xAI is
// reshaped — see below). The node's ImageProvider contract is
// "always emit b64_json — there is nowhere to host URLs", so this provider
// forces response_format=b64_json on the outbound request and rejects a
// url-only response (which it never gets from a compliant upstream).
//
// xAI's image API has diverged from OpenAI's — its /images/edits takes
// application/json (not multipart) with the image as a JSON object, and its
// /images/generations rejects OpenAI's size/quality/style/output_format
// (using aspect_ratio/resolution instead). So when the base_url resolves to
// xAI (WithDialect → isXAI) the outbound body is reshaped to xAI's form; every
// other upstream keeps the generic OpenAI shape byte-for-byte.
//
// The set of served model ids comes from operator config (the models with an
// image.backend = openai_passthrough block), NOT from upstream discovery — the
// same "image providers don't auto-discover ids" rule the ComfyUI provider
// follows.
type OpenAIImageProvider struct {
	baseURL    string
	apiKey     string
	client     *http.Client
	log        *slog.Logger
	models     map[string]ImageModelSpec
	requireZDR bool
	// refuseWatermark is the image twin of OpenAIPassthrough.refuseWatermark.
	refuseWatermark bool
	// allowUpstreamRetention releases the OpenRouter privacy pin on the image
	// route — the twin of OpenAIPassthrough.allowUpstreamRetention, and an
	// opt-OUT for the same reason: the zero value must enforce, so no
	// construction site can reach a weaker posture by omission.
	allowUpstreamRetention bool
	dialect                inject.Dialect
	retry                  retryPolicy
}

// ImageModelSpec is the per-model capability the openai_passthrough image
// provider carries. ServesGen/ServesEdit mirror the config's UsesRate/
// UsesEditRate (image_rate / image_edit_rate set); MaxN is the operator's
// per-request image cap (advisory here — the handler enforces it).
type ImageModelSpec struct {
	ServesGen  bool
	ServesEdit bool
	MaxN       int
}

// NewOpenAIImageProvider builds an openai_passthrough image provider. A nil
// client falls back to an http.Client with no timeout (image generation can
// run for tens of seconds; per-request deadlines ride the context).
func NewOpenAIImageProvider(baseURL, apiKey string, models map[string]ImageModelSpec, client *http.Client, log *slog.Logger) *OpenAIImageProvider {
	if client == nil {
		client = &http.Client{}
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &OpenAIImageProvider{
		baseURL: strings.TrimRight(baseURL, "/"),
		apiKey:  apiKey,
		client:  client,
		log:     log,
		models:  models,
	}
}

// WithRequireZDR enables the zero-data-retention guard and returns the receiver
// for chaining — the image-path parity of OpenAIPassthrough.WithRequireZDR.
// When on, every /images/* call refuses an otherwise-successful upstream
// response whose x-zero-data-retention header is not "true" (returns a
// *ProviderRefusalError). buildImageProvider wires it on unconditionally for a
// detected xAI base_url; there is no operator opt-out.
func (p *OpenAIImageProvider) WithRequireZDR(on bool) *OpenAIImageProvider {
	p.requireZDR = on
	return p
}

// WithRefuseWatermark is the image-path parity of
// OpenAIPassthrough.WithRefuseWatermark. xAI documents the header for text
// output only; checking it here costs nothing, and refuses the image route the
// day xAI reports one.
func (p *OpenAIImageProvider) WithRefuseWatermark(on bool) *OpenAIImageProvider {
	p.refuseWatermark = on
	return p
}

// RefusesWatermark reports whether the watermark guard is on, so a test can
// assert buildImageProvider passed the config through rather than a constant.
func (p *OpenAIImageProvider) RefusesWatermark() bool { return p.refuseWatermark }

// WithAllowUpstreamRetention releases the OpenRouter privacy pin on the image
// route — the twin of OpenAIPassthrough.WithAllowUpstreamRetention, and it takes
// the same input: config.ImageLLMConfig.PermitsUpstreamRetention(), never the
// raw field. Read that godoc for why the distinction matters.
func (p *OpenAIImageProvider) WithAllowUpstreamRetention(on bool) *OpenAIImageProvider {
	p.allowUpstreamRetention = on
	return p
}

// WithDialect records the upstream's wire dialect (from inject.InferDialect on
// the base_url) and returns the receiver for chaining. The only dialect that
// changes behavior today is xAI, whose image API diverges from OpenAI's; the
// zero value (empty Dialect) is treated as "generic OpenAI", so every existing
// construction site keeps the byte-for-byte generic path. buildImageProvider
// wires it from the configured base_url.
func (p *OpenAIImageProvider) WithDialect(d inject.Dialect) *OpenAIImageProvider {
	p.dialect = d
	return p
}

// Dialect reports what WithDialect recorded.
//
// It exists so the PRODUCTION wiring can be asserted. The text passthrough
// infers its dialect inside the constructor, so it cannot be mis-wired; the
// image provider is handed one by buildImageProvider, and every test in this
// package builds its own provider and passes InferDialect itself — which
// exercises a second, test-authored wiring and leaves the real one free to be
// replaced by DialectGeneric, silently disabling the image route's entire
// privacy pin with the whole suite green.
func (p *OpenAIImageProvider) Dialect() inject.Dialect { return p.dialect }

// AllowsUpstreamRetention reports what WithAllowUpstreamRetention recorded.
//
// It exists for the reason Dialect does, and the reason is sharper here: every
// test in this package builds its own provider and decides the flag itself, so
// the flag buildImageProvider actually passes is exercised by nothing. Left
// unasserted, a wiring that hardcoded `true` would release the image route's
// privacy pin with the whole suite green — and unlike a dropped dialect, that
// failure is invisible from outside (the request simply carries no `provider`
// object, which is also what a correct non-OpenRouter request looks like).
func (p *OpenAIImageProvider) AllowsUpstreamRetention() bool { return p.allowUpstreamRetention }

// isXAI reports whether the upstream is xAI, which needs the xAI-specific
// request shaping (JSON edits, aspect_ratio/resolution generation params).
func (p *OpenAIImageProvider) isXAI() bool { return p.dialect == inject.DialectXAI }

// xaiResolution2kMinAreaPx is the pixel-AREA threshold at/above which a
// requested size maps to xAI's "2k" resolution tier rather than "1k"; xAI
// offers only those two tiers, so anything larger still renders at "2k".
//
// Area, not long edge: the tiers are area tiers (1:1 2k is 2048×2048, 16:9 2k
// is 2816×1584), and a long-edge test mis-tiers wide sizes. A "21:9" request
// resolved against a 1024² default is 1536×640 — under a megapixel, plainly the
// 1k tier — but its 1536px long edge tripped the old threshold, so the operator
// paid xAI for a 2k render and then billed the caller for the 1k area they'd
// asked for.
const xaiResolution2kMinAreaPx = 1536 * 1536

// WithRetry enables bounded in-place retries of transient upstream failures
// (a pre-response transport error, or a 429/502/503/504 with Retry-After
// honored) and returns the receiver for chaining — the image-path parity of
// OpenAIPassthrough.WithRetry. The whole image POST is re-sent from the start
// (the body is buffered), so a retry only fires before any response has been
// consumed. maxRetries <= 0 is a no-op (retry-disabled zero-value policy).
func (p *OpenAIImageProvider) WithRetry(maxRetries int, base, maxDelay, totalCap time.Duration) *OpenAIImageProvider {
	if maxRetries < 0 {
		maxRetries = 0
	}
	p.retry = retryPolicy{maxRetries: maxRetries, baseDelay: base, maxDelay: maxDelay, totalCap: totalCap}
	return p
}

// ImageGeneration forwards a /v1/images/generations request to the upstream,
// forcing response_format=b64_json, and returns the {created,data:[{b64_json}]}
// bytes. For a generic OpenAI upstream the body passes through verbatim; for xAI
// it is reshaped (buildXAIGenerationBody) because xAI rejects OpenAI's
// size/quality/style/output_format, and the response is normalized
// (finalizeXAIImageResponse) so xAI's mime_type reaches downstream as
// output_format.
func (p *OpenAIImageProvider) ImageGeneration(ctx context.Context, req []byte) ([]byte, error) {
	var body []byte
	if p.isXAI() {
		body = buildXAIGenerationBody(req)
	} else {
		body = forceResponseFormatB64(req)
	}
	raw, err := p.postImage(ctx, "/images/generations", "application/json", body)
	if err != nil {
		return nil, err
	}
	if p.isXAI() {
		return p.finalizeXAIImageResponse(raw)
	}
	return p.ensureB64(raw)
}

// ImageEdit forwards to the upstream /v1/images/edits, forcing
// response_format=b64_json. A generic OpenAI upstream gets multipart/form-data
// (image + optional mask + form fields). xAI does NOT accept the OpenAI
// multipart edit — it requires application/json with the source image as a
// JSON object — so for xAI the body is rebuilt via buildXAIEditJSON.
func (p *OpenAIImageProvider) ImageEdit(ctx context.Context, req ImageEditRequest) ([]byte, error) {
	if p.isXAI() {
		body, err := buildXAIEditJSON(req)
		if err != nil {
			return nil, fmt.Errorf("build xAI image edit request: %w", err)
		}
		raw, err := p.postImage(ctx, "/images/edits", "application/json", body)
		if err != nil {
			return nil, err
		}
		return p.finalizeXAIImageResponse(raw)
	}
	buf, contentType, err := buildEditMultipart(req)
	if err != nil {
		return nil, fmt.Errorf("build image edit request: %w", err)
	}
	raw, err := p.postImage(ctx, "/images/edits", contentType, buf.Bytes())
	if err != nil {
		return nil, err
	}
	return p.ensureB64(raw)
}

// DiscoveredModels is the HealthMonitor reachability probe. It hits the cheap
// GET <base>/models (a non-nil error means "backend unreachable") and, on
// success, returns one entry per operator-declared image model id — output
// modality "image", input modality "text" (+ "image" when the model serves
// edits). The GET omits the ZDR header, so this does NOT confirm ZDR — that is
// enforced by the per-request guard and the startup image probe.
func (p *OpenAIImageProvider) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	if err := p.reach(ctx); err != nil {
		return nil, err
	}
	out := make(map[string]DiscoveredModel, len(p.models))
	for id, spec := range p.models {
		inputs := []string{"text"}
		if spec.ServesEdit {
			inputs = []string{"text", "image"}
		}
		out[id] = DiscoveredModel{
			InputModalities:  inputs,
			OutputModalities: []string{"image"},
		}
	}
	return out, nil
}

// reach GETs <base>/models purely to confirm the upstream is reachable.
func (p *OpenAIImageProvider) reach(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.baseURL+"/models", nil)
	if err != nil {
		return fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if p.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.apiKey)
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return fmt.Errorf("image backend unreachable at %s/models: %w", p.baseURL, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("image backend %s/models returned status %d", p.baseURL, resp.StatusCode)
	}
	return nil
}

// enforcePrivacy pins this upstream's mandatory privacy constraints onto an
// outbound image body, the image twin of OpenAIPassthrough.enforcePrivacy.
// Applied at postImage so it covers generation and edits together, and any
// future image verb by construction.
//
// The multipart edit path is the one shape that cannot carry the constraints:
// `provider` is a JSON field and OpenAI's /images/edits is form-data. On an
// enforced upstream that is a REFUSAL, not a pass — the whole point is that a
// prompt never reaches a retaining endpoint, and "we couldn't express it here"
// is not an exemption. In practice it costs nothing today, since OpenRouter
// serves images through the chat surface and has no OpenAI-shaped multipart
// edit endpoint to reach; the refusal is what keeps that an observation rather
// than an assumption.
//
// THE OPT-OUT IS CHECKED FIRST, ABOVE THE CONTENT-TYPE GUARD, and the order is
// load-bearing. That refusal exists only to stop an unconstrainable body
// reaching an upstream the node promised to constrain; once the operator has
// released the pin there is no promise and nothing to express, so refusing
// would leave an opted-out node still 403ing /images/edits for a constraint it
// no longer applies. Below the guard the early return is unreachable on exactly
// the shape it needs to cover.
func (p *OpenAIImageProvider) enforcePrivacy(contentType string, body []byte) ([]byte, error) {
	if p.allowUpstreamRetention {
		return body, nil
	}
	if p.dialect != inject.DialectOpenRouter {
		return body, nil
	}
	if !strings.HasPrefix(contentType, "application/json") {
		return nil, newUpstreamPrivacyRefusal()
	}
	shaped, err := inject.EnforceUpstreamPrivacy(body, p.dialect)
	if err != nil {
		return nil, newUpstreamPrivacyRefusal()
	}
	return shaped, nil
}

// postImage POSTs body to <base>+path, injects bearer auth (never the client's),
// applies the ZDR guard on a 2xx response, and returns the upstream bytes.
// Transient failures (a pre-response transport error, or a 429/502/503/504) are
// retried in place with bounded backoff (WithRetry, honoring Retry-After) — the
// body is buffered so each attempt re-sends it from the start. On a non-2xx it
// returns an *UpstreamError carrying the upstream's error body so the handler
// forwards the authoritative status + JSON.
func (p *OpenAIImageProvider) postImage(ctx context.Context, path, contentType string, body []byte) ([]byte, error) {
	shaped, err := p.enforcePrivacy(contentType, body)
	if err != nil {
		return nil, err
	}
	body = shaped

	fullURL := p.baseURL + path
	var slept time.Duration
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", "application/json")
		if p.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+p.apiKey)
		}
		resp, err := p.client.Do(req)
		if err != nil {
			// Transport failure before any response — retryable.
			if d, ok := p.retry.next(attempt, 0, slept); ok {
				if werr := sleepCtx(ctx, d); werr != nil {
					return nil, werr
				}
				slept += d
				continue
			}
			return nil, fmt.Errorf("upstream image request: %w", err)
		}
		raw, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read upstream image body: %w", readErr)
		}
		if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, fullURL); uerr != nil {
			if IsRetryableStatus(uerr.Status) {
				if d, ok := p.retry.next(attempt, uerr.RetryAfter, slept); ok {
					if werr := sleepCtx(ctx, d); werr != nil {
						return nil, werr
					}
					slept += d
					continue
				}
			}
			// The image handler surfaces uerr.Body to the client (unlike the
			// text tuple path), so carry the upstream's authoritative error JSON.
			uerr.Body = raw
			return nil, uerr
		}
		// Zero-data-retention guard: the call succeeded but must confirm ZDR or
		// we refuse to hand the (potentially retained) result back. Distinct type
		// from UpstreamError so the handler synthesizes a clean sealed 403 +
		// zero-cost receipt rather than forwarding upstream bytes.
		if refusal := HeaderRefusal(p.requireZDR, p.refuseWatermark, resp.Header); refusal != nil {
			return nil, refusal
		}
		return raw, nil
	}
}

// ensureB64 enforces the "always b64_json — nowhere to host URLs" contract.
// When the upstream honored response_format=b64_json (the universal case for a
// real OpenAI-compatible image API — we force it) the bytes are returned
// unchanged. A url-only entry is a contract violation the node cannot satisfy:
// rather than fetch an upstream-controlled URL (an SSRF surface — the URL is not
// the operator's configured endpoint), it errors so the operator sees the
// upstream isn't returning base64. It never happens for xAI.
func (p *OpenAIImageProvider) ensureB64(raw []byte) ([]byte, error) {
	var top struct {
		Data []struct {
			B64JSON string `json:"b64_json"`
			URL     string `json:"url"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &top); err != nil {
		// Not the shape we expect — forward verbatim rather than fail; the
		// proxy/client will surface a decode error if it truly can't parse.
		return raw, nil
	}
	for _, d := range top.Data {
		if d.B64JSON == "" && d.URL != "" {
			return nil, fmt.Errorf("upstream returned an image URL instead of b64_json (the node cannot host URLs); the backend must honor response_format=b64_json")
		}
	}
	return raw, nil // common path: byte-identical passthrough
}

// finalizeXAIImageResponse is the xAI counterpart of ensureB64. It applies the
// same url-only guard AND mirrors xAI's per-image `mime_type` onto
// `output_format` — the key downstream consumers (the client's image decode)
// actually read — so an xAI jpeg/webp result is labeled correctly instead of
// defaulting to png. Returns the upstream bytes unchanged when there is nothing
// to rewrite (or the body isn't the expected shape); fail-open on a marshal
// error. Only the JSON envelope is touched — the base64 payload is copied, not
// re-encoded.
func (p *OpenAIImageProvider) finalizeXAIImageResponse(raw []byte) ([]byte, error) {
	var top map[string]any
	if err := json.Unmarshal(raw, &top); err != nil {
		return raw, nil // not our shape → forward verbatim (matches ensureB64)
	}
	data, _ := top["data"].([]any)
	changed := false
	for _, item := range data {
		obj, ok := item.(map[string]any)
		if !ok {
			continue
		}
		b64, _ := obj["b64_json"].(string)
		if url, _ := obj["url"].(string); b64 == "" && url != "" {
			return nil, fmt.Errorf("upstream returned an image URL instead of b64_json (the node cannot host URLs); the backend must honor response_format=b64_json")
		}
		if _, has := obj["output_format"]; !has {
			if mt, ok := obj["mime_type"].(string); ok && mt != "" {
				obj["output_format"] = mt
				changed = true
			}
		}
	}
	if !changed {
		return raw, nil // no rewrite needed → original bytes
	}
	out, err := json.Marshal(top)
	if err != nil {
		return raw, nil // fail-open
	}
	return out, nil
}

// forceResponseFormatB64 best-effort injects response_format=b64_json into a
// JSON images/generations body so the upstream returns base64 (the node cannot
// host URLs) and strips any client `stream` field — the node's image path is
// always buffered (postImage io.ReadAlls a JSON body), so the node must not ask
// the upstream to stream (its own sealed SSE wrapper is added by the handler,
// not the upstream). On any parse failure it returns the original bytes
// unchanged — fail-open, matching the node's other inject sites; the upstream
// then applies its own default and ensureB64 still guards the url case.
func forceResponseFormatB64(body []byte) []byte {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return body
	}
	m["response_format"] = "b64_json"
	delete(m, "stream")
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// buildEditMultipart assembles the multipart/form-data body for
// /v1/images/edits from the handler-parsed ImageEditRequest. response_format is
// forced to b64_json.
func buildEditMultipart(req ImageEditRequest) (*bytes.Buffer, string, error) {
	buf := &bytes.Buffer{}
	w := multipart.NewWriter(buf)

	if len(req.Image) == 0 {
		return nil, "", fmt.Errorf("image bytes are required")
	}
	imgName := req.ImageFilename
	if imgName == "" {
		imgName = "image.png"
	}
	fw, err := w.CreateFormFile("image", imgName)
	if err != nil {
		return nil, "", err
	}
	if _, err := fw.Write(req.Image); err != nil {
		return nil, "", err
	}
	if len(req.Mask) > 0 {
		maskName := req.MaskFilename
		if maskName == "" {
			maskName = "mask.png"
		}
		mw, err := w.CreateFormFile("mask", maskName)
		if err != nil {
			return nil, "", err
		}
		if _, err := mw.Write(req.Mask); err != nil {
			return nil, "", err
		}
	}

	fields := map[string]string{
		"model":           req.Model,
		"prompt":          req.Prompt,
		"response_format": "b64_json",
	}
	if req.Size != "" {
		fields["size"] = req.Size
	}
	if req.Quality != "" {
		fields["quality"] = req.Quality
	}
	if req.N != nil {
		fields["n"] = strconv.Itoa(*req.N)
	}
	for k, v := range fields {
		if err := w.WriteField(k, v); err != nil {
			return nil, "", err
		}
	}
	if err := w.Close(); err != nil {
		return nil, "", err
	}
	return buf, w.FormDataContentType(), nil
}

// buildXAIGenerationBody reshapes an OpenAI-style /images/generations body for
// xAI's image API. xAI rejects OpenAI's size/quality/style/output_format
// ("Argument not supported: size"), so those are dropped; the requested `size`
// is first translated into xAI's aspect_ratio (+ resolution for pixel sizes).
// response_format is forced to b64_json and `stream` stripped (same reasons as
// forceResponseFormatB64). Fail-open on a parse error, matching the node's
// other inject sites.
func buildXAIGenerationBody(body []byte) []byte {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return body
	}
	// Translate size → aspect_ratio/resolution before dropping it. Don't clobber
	// an aspect_ratio/resolution a caller already set explicitly.
	if sz, ok := m["size"].(string); ok && sz != "" {
		if aspect, resolution := xaiAspectResolution(sz); aspect != "" {
			if _, present := m["aspect_ratio"]; !present {
				m["aspect_ratio"] = aspect
			}
			if resolution != "" {
				if _, present := m["resolution"]; !present {
					m["resolution"] = resolution
				}
			}
		}
	}
	// Drop the OpenAI-only fields xAI's image API does not accept.
	delete(m, "size")
	delete(m, "quality")
	delete(m, "style")
	delete(m, "output_format")
	delete(m, "stream")
	m["response_format"] = "b64_json"
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// buildXAIEditJSON assembles xAI's application/json /images/edits body from the
// handler-parsed ImageEditRequest. xAI does not support the OpenAI multipart
// edit shape: the source image rides as a JSON object
// {url:"data:<mime>;base64,<bytes>", type:"image_url"}. response_format is
// forced to b64_json.
//
// Sizing: xAI's edit endpoint rejects OpenAI's `size` outright
// (400 "Argument not supported: size") but DOES honor the same
// aspect_ratio/resolution pair its generation endpoint takes, so req.Size is
// translated rather than dropped. This matters for billing, not just output:
// the node prices the image from the size it resolved, so an untranslated
// request bills a resolution it never asked for. Live-verified against
// api.x.ai (grok-imagine-image-quality):
//
//	no size fields, 1024² source  → 1024×1024   (the 1k tier)
//	no size fields, 2048² source  → 1024×1024   (does NOT follow the source)
//	resolution:"2k", 1024² source → 2048×2048   (source aspect preserved)
//	aspect_ratio:"16:9"           → 1280×720    (1k tier for that aspect)
//	aspect_ratio:"16:9"+"2k"      → 2816×1584
//
// Two consequences worth keeping in mind: an omitted resolution renders the
// **1k** tier (not 2k), and the tier is not area-preserving across aspects —
// 16:9 at 2k is 4.46 MP, above a 2048² (4.19 MP) cap. Billing measures the
// delivered image and clamps to the operator cap rather than trusting either.
func buildXAIEditJSON(req ImageEditRequest) ([]byte, error) {
	if len(req.Image) == 0 {
		return nil, fmt.Errorf("image bytes are required")
	}
	// Content-sniff the MIME from the bytes themselves (authoritative over the
	// filename extension), so the data: URI declares what the image actually is.
	dataURL := "data:" + sniffImageMIME(req.Image) + ";base64," + base64.StdEncoding.EncodeToString(req.Image)
	payload := map[string]any{
		"model":  req.Model,
		"prompt": req.Prompt,
		"image": map[string]any{
			"url":  dataURL,
			"type": "image_url",
		},
		"response_format": "b64_json",
	}
	// Same translation the generation path uses — one helper, so the two can't
	// drift. A bare ratio yields aspect_ratio only (no pixel scale to map);
	// "auto"/empty/unparseable yields neither and xAI picks its 1k default.
	if aspect, resolution := xaiAspectResolution(req.Size); aspect != "" {
		payload["aspect_ratio"] = aspect
		if resolution != "" {
			payload["resolution"] = resolution
		}
	}
	// xAI's edit endpoint honors n (live-verified: n:2 returns two images);
	// omit it for the n==1 default.
	if req.N != nil && *req.N > 1 {
		payload["n"] = *req.N
	}
	// req.Mask is intentionally dropped: xAI's edit endpoint has no mask analog
	// (documented in the operator guide). A future multi-image edit field would
	// map to xAI's images[] array with <IMAGE_0>… prompt refs — not built here.
	return json.Marshal(payload)
}

// allowedImageMIMEs bounds sniffImageMIME to the raster formats an image
// backend can plausibly return (mirrors the comfyui backend's allow-set).
var allowedImageMIMEs = map[string]bool{
	"image/png":  true,
	"image/jpeg": true,
	"image/webp": true,
	"image/gif":  true,
}

// sniffImageMIME reports the content type of raw via http.DetectContentType
// (recognizes PNG/JPEG/GIF/WebP), constrained to allowedImageMIMEs, falling
// back to image/png. Kept local rather than reaching into the comfyui package's
// unexported equivalent.
func sniffImageMIME(raw []byte) string {
	if m := http.DetectContentType(raw); allowedImageMIMEs[m] {
		return m
	}
	return "image/png"
}

// xaiAspectRatios is the curated set of aspect_ratio enum values xAI's image
// generation accepts, with their decimal w/h. A requested size snaps to the
// nearest of these (nearestXAIAspect), so an arbitrary size can never produce
// an aspect_ratio xAI would reject.
var xaiAspectRatios = []struct {
	label string
	ratio float64
}{
	{"1:1", 1.0 / 1},
	{"3:4", 3.0 / 4},
	{"4:3", 4.0 / 3},
	{"9:16", 9.0 / 16},
	{"16:9", 16.0 / 9},
	{"2:3", 2.0 / 3},
	{"3:2", 3.0 / 2},
	{"1:2", 1.0 / 2},
	{"2:1", 2.0 / 1},
}

// xaiAspectResolution translates an OpenAI-style size into xAI's aspect_ratio
// (always a supported enum value) plus resolution ("1k"/"2k"). A pixel size
// ("1024x1024") yields both; a bare ratio ("16:9") yields aspect_ratio only
// (no pixel scale → let xAI pick the resolution); "auto"/empty/unparseable
// yields neither (aspect == "").
func xaiAspectResolution(size string) (aspect, resolution string) {
	if w, h, ok := imageprice.Dimensions(size); ok && w > 0 && h > 0 {
		if w*h >= xaiResolution2kMinAreaPx {
			resolution = "2k"
		} else {
			resolution = "1k"
		}
		return nearestXAIAspect(float64(w) / float64(h)), resolution
	}
	if a, b, ok := parseRatioToken(size); ok {
		return nearestXAIAspect(float64(a) / float64(b)), ""
	}
	return "", ""
}

// nearestXAIAspect returns the xaiAspectRatios label closest to r (positive),
// compared in log space so 2:1 and 1:2 are equidistant from 1:1.
func nearestXAIAspect(r float64) string {
	best := ""
	bestDiff := math.MaxFloat64
	target := math.Log(r)
	for _, ar := range xaiAspectRatios {
		if d := math.Abs(math.Log(ar.ratio) - target); d < bestDiff {
			bestDiff, best = d, ar.label
		}
	}
	return best
}

// parseRatioToken extracts the components of a "W:H" aspect-ratio size (via the
// shared imageprice parser so it can't drift from pricing), returning ok=false
// for a pixel size or anything unparseable.
func parseRatioToken(size string) (a, b int, ok bool) {
	norm, nok := imageprice.NormalizeSize(size)
	if !nok {
		return 0, 0, false
	}
	i := strings.IndexByte(norm, ':')
	if i < 0 {
		return 0, 0, false
	}
	aw, err1 := strconv.Atoi(norm[:i])
	bh, err2 := strconv.Atoi(norm[i+1:])
	if err1 != nil || err2 != nil || aw <= 0 || bh <= 0 {
		return 0, 0, false
	}
	return aw, bh, true
}
