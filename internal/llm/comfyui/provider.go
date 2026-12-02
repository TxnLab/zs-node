/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TxnLab/zs-node/internal/llm"
	// imagecommon owns the image.DecodeConfig peek and the blank decoder
	// imports that register PNG/JPEG/GIF/WebP for it — see inferEditSize.
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
)

// ModelSpec is the per-model config the provider needs at runtime —
// parsed templates plus the per-model defaults / clamps that
// ResolveRenderParams consumes. The token-billing factor lives outside
// the provider; only the server's pricing/receipt path cares about it.
//
// At least one of Template (text-to-image) or EditTemplate
// (image-to-image, for /v1/images/edits) must be non-nil; config
// validation enforces this. A nil Template causes ImageGeneration to
// return ErrInvalidRequest (the operator hasn't declared a gen
// workflow for this model id — useful for edit-only models). A nil
// EditTemplate causes ImageEdit to return ErrInvalidRequest the same
// way.
//
// EditDefaults overrides Defaults on the edit path field-by-field
// (zero fields inherit Defaults). Useful when gen and edit templates
// live on different sampler scales (e.g. KSampler cfg ~7 vs. Flux2's
// FluxGuidance ~3-5). Nil means "edit reuses Defaults verbatim".
type ModelSpec struct {
	Template     *Template
	EditTemplate *Template
	Defaults     Defaults
	EditDefaults *Defaults
	// MaxN clamps the request "n". Zero disables the clamp.
	MaxN int
}

// resolveEditDefaults merges EditDefaults onto Defaults field-by-field
// (any zero-valued EditDefaults field inherits from Defaults). The
// merge is non-destructive: ModelSpec.Defaults is left untouched.
func (s ModelSpec) resolveEditDefaults() Defaults {
	if s.EditDefaults == nil {
		return s.Defaults
	}
	out := s.Defaults
	if s.EditDefaults.Width > 0 {
		out.Width = s.EditDefaults.Width
	}
	if s.EditDefaults.Height > 0 {
		out.Height = s.EditDefaults.Height
	}
	if s.EditDefaults.Steps > 0 {
		out.Steps = s.EditDefaults.Steps
	}
	if s.EditDefaults.CFG > 0 {
		out.CFG = s.EditDefaults.CFG
	}
	if s.EditDefaults.Checkpoint != "" {
		out.Checkpoint = s.EditDefaults.Checkpoint
	}
	return out
}

// Provider is the llm.ImageProvider implementation that talks to a
// ComfyUI server. Holds a per-model spec map keyed by model id —
// requests for an unknown model id return an error before any I/O.
//
// One Provider is safe for concurrent use across requests. ComfyUI
// itself processes prompts serially per instance, so concurrent
// requests queue on the ComfyUI side.
type Provider struct {
	client *Client
	models map[string]ModelSpec
	log    *slog.Logger
	// dataDir is the ComfyUI base directory (containing input/, output/,
	// temp/) on a filesystem the node can write to. When non-empty and the
	// client is self-hosted, the provider deletes the input/output files it
	// generates after each request (see unlinkSelfHosted). Empty disables
	// node-side cleanup. Always empty on Comfy Cloud (asset DELETE is used
	// there; there is no shared filesystem).
	dataDir string
}

// NewProvider constructs a ComfyUI provider. log may be nil (a
// discarding logger is used). dataDir is the ComfyUI base directory for
// node-side file cleanup; pass "" to disable it (always "" for Cloud).
func NewProvider(client *Client, models map[string]ModelSpec, log *slog.Logger, dataDir string) *Provider {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Provider{
		client:  client,
		models:  models,
		log:     log,
		dataDir: dataDir,
	}
}

// imageRequest is the subset of /v1/images/generations we honor on the
// request side. Extension fields (negative_prompt, seed) follow OpenAI's
// own pattern of permissive extras.
type imageRequest struct {
	Model     string `json:"model"`
	Prompt    string `json:"prompt"`
	N         *int   `json:"n,omitempty"`
	Size      string `json:"size,omitempty"`
	Quality   string `json:"quality,omitempty"`
	NegPrompt string `json:"negative_prompt,omitempty"`
	Seed      *int64 `json:"seed,omitempty"`
	// OutputFormat selects the returned image encoding — png (default),
	// webp, or jpeg (OpenAI gpt-image-1 shape). Unknown/empty ⇒ png. See
	// normalizeOutputFormat; the node asks ComfyUI's /view to re-encode.
	OutputFormat string `json:"output_format,omitempty"`
	// response_format is ignored — we always emit b64_json (the node has
	// nowhere to host URLs).
}

// imageResponse is the /v1/images/generations response we synthesize.
type imageResponse struct {
	Created int64        `json:"created"`
	Data    []imageDatum `json:"data"`
}

type imageDatum struct {
	B64JSON string `json:"b64_json"`
	// OutputFormat is the sniffed content type of the image bytes (e.g.
	// "image/webp"). Carried so the hayai-tool path (imagecommon.DecodeImages)
	// and clients can label the image correctly; omitted when empty, in which
	// case consumers fall back to image/png.
	OutputFormat string `json:"output_format,omitempty"`
}

// ImageGeneration implements llm.ImageProvider.
func (p *Provider) ImageGeneration(ctx context.Context, req []byte) ([]byte, error) {
	var in imageRequest
	if err := json.Unmarshal(req, &in); err != nil {
		return nil, fmt.Errorf("%w: parse request: %s", ErrInvalidRequest, err.Error())
	}
	spec, ok := p.models[in.Model]
	if !ok {
		return nil, fmt.Errorf("%w: unknown model %q", ErrInvalidRequest, in.Model)
	}
	if spec.Template == nil {
		return nil, fmt.Errorf("%w: model %q does not serve image generation (no generation template configured — declare image.%s.template_internal or template_path)", ErrInvalidRequest, in.Model, "{comfyui|comfyui_cloud}")
	}

	params, err := ResolveRenderParams(RequestParams{
		Prompt:    in.Prompt,
		NegPrompt: in.NegPrompt,
		N:         in.N,
		Size:      in.Size,
		Quality:   in.Quality,
		Seed:      in.Seed,
	}, spec.Defaults, spec.MaxN)
	if err != nil {
		return nil, err
	}

	// Operator-side visibility into what's actually being generated. Logs
	// the requested size (empty ⇒ caller omitted it and the operator
	// default applied) alongside the resolved dimensions, plus the prompt
	// LENGTH only — never the prompt text (privacy invariant). Covers both
	// the dedicated /v1/images/generations route and the hayai image tool.
	p.log.LogAttrs(ctx, slog.LevelInfo, "comfyui image generation request",
		slog.String("model", in.Model),
		slog.String("size_requested", in.Size),
		slog.Int("width", params.Width),
		slog.Int("height", params.Height),
		slog.Int("n", params.BatchSize),
		slog.String("quality", in.Quality),
		slog.Int("prompt_chars", len(in.Prompt)),
	)

	workflow, err := spec.Template.Render(params)
	if err != nil {
		return nil, err
	}

	_, _, preview := normalizeOutputFormat(in.OutputFormat)
	data, err := p.runPrompt(ctx, in.Model, workflow, params.BatchSize, "generation", preview)
	if err != nil {
		return nil, err
	}

	out := imageResponse{Created: time.Now().Unix(), Data: data}
	return json.Marshal(out)
}

// ImageEdit implements llm.ImageProvider. Mirrors ImageGeneration but
// uploads the inbound image (and optional mask) to ComfyUI before
// submitting the workflow, splicing the assigned filenames into
// RequestParams.InputImageName / MaskImageName so the operator's edit
// template can render them into a LoadImage node.
//
// Cleanup: input + mask asset DELETEs are fired-and-forgotten after the
// workflow completes (Comfy Cloud only — self-hosted /upload/image
// returns no asset id, so the call is skipped). Output + temp asset
// cleanup is handled in runPrompt for both the edit and generation
// paths (ImageRef now carries the Cloud asset UUID).
func (p *Provider) ImageEdit(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
	if len(req.Image) == 0 {
		return nil, fmt.Errorf("%w: image bytes are required", ErrInvalidRequest)
	}
	spec, ok := p.models[req.Model]
	if !ok {
		return nil, fmt.Errorf("%w: unknown model %q", ErrInvalidRequest, req.Model)
	}
	if spec.EditTemplate == nil {
		return nil, fmt.Errorf("%w: model %q does not serve image edits (no edit template configured)", ErrInvalidRequest, req.Model)
	}

	uniq, err := newClientID()
	if err != nil {
		return nil, fmt.Errorf("comfyui: gen edit upload id: %w", err)
	}

	imageName := uploadFilename(uniq, req.ImageFilename, "input.png")
	inputUp, err := p.client.UploadImage(ctx, imageName, bytes.NewReader(req.Image))
	if err != nil {
		return nil, fmt.Errorf("comfyui: upload input image: %w", err)
	}
	// Best-effort delete after the call completes. Use Background ctx
	// because the request ctx is canceled on the success path before
	// the defer runs.
	defer p.deferDeleteAsset("input", inputUp.AssetID)
	defer p.unlinkSelfHosted("input", inputUp.Name, "", "input")

	var maskName string
	if len(req.Mask) > 0 {
		maskFilename := uploadFilename(uniq+"-mask", req.MaskFilename, "mask.png")
		maskUp, err := p.client.UploadImage(ctx, maskFilename, bytes.NewReader(req.Mask))
		if err != nil {
			return nil, fmt.Errorf("comfyui: upload mask image: %w", err)
		}
		maskName = maskUp.Name
		defer p.deferDeleteAsset("mask", maskUp.AssetID)
		defer p.unlinkSelfHosted("mask", maskUp.Name, "", "input")
	}

	// Edit-side size precedence: request.Size > spec edit defaults >
	// input-image dimensions. See resolveEditSize for the full table —
	// the short version is that an edit-only model may pin no default
	// area, in which case we sniff the uploaded image's WxH, either as
	// the size itself (no request size) or as the area an aspect-ratio
	// request reshapes.
	editDefaults := spec.resolveEditDefaults()
	editSize, editDefaults, err := resolveEditSize(req.Size, editDefaults, req.Image)
	if err != nil {
		return nil, err
	}

	params, err := ResolveRenderParams(RequestParams{
		Prompt:         req.Prompt,
		NegPrompt:      req.NegPrompt,
		N:              req.N,
		Size:           editSize,
		Quality:        req.Quality,
		Seed:           req.Seed,
		InputImageName: inputUp.Name,
		MaskImageName:  maskName,
	}, editDefaults, spec.MaxN)
	if err != nil {
		return nil, err
	}

	// Same operator-side visibility as the generation path. size_requested
	// is the caller's size; size_effective is what we resolved after edit
	// defaults / input-image inference. Prompt length only, never the text.
	p.log.LogAttrs(ctx, slog.LevelInfo, "comfyui image edit request",
		slog.String("model", req.Model),
		slog.String("size_requested", req.Size),
		slog.String("size_effective", editSize),
		slog.Int("width", params.Width),
		slog.Int("height", params.Height),
		slog.Int("n", params.BatchSize),
		slog.Bool("has_mask", len(req.Mask) > 0),
		slog.Int("prompt_chars", len(req.Prompt)),
	)

	workflow, err := spec.EditTemplate.Render(params)
	if err != nil {
		return nil, err
	}

	_, _, preview := normalizeOutputFormat(req.OutputFormat)
	data, err := p.runPrompt(ctx, req.Model, workflow, params.BatchSize, "edit", preview)
	if err != nil {
		return nil, err
	}

	out := imageResponse{Created: time.Now().Unix(), Data: data}
	return json.Marshal(out)
}

// runPrompt submits a rendered workflow, awaits the terminal executing
// frame, harvests output ImageRefs (preferring the WS stream over
// /history because Comfy Cloud doesn't expose /history), and pulls
// every output image via /view. The phase label feeds slog breadcrumbs
// so generation vs. edit timing is distinguishable in the logs.
//
// preview is the ComfyUI /view re-encode token (empty ⇒ original PNG;
// "webp"/"jpeg" ⇒ ask ComfyUI to re-encode). Each fetched image's actual
// content type is sniffed from its bytes (sniffImageMIME) and recorded on
// the datum, so the label is correct even when the backend ignores the
// re-encode request.
func (p *Provider) runPrompt(ctx context.Context, modelID string, workflow json.RawMessage, batchSize int, phase, preview string) ([]imageDatum, error) {
	clientID, err := newClientID()
	if err != nil {
		return nil, fmt.Errorf("comfyui: gen client id: %w", err)
	}
	p.log.Debug("comfyui "+phase+" start",
		slog.String("model", modelID),
		slog.Int("n", batchSize),
	)
	sub, err := p.client.Subscribe(ctx, clientID)
	if err != nil {
		return nil, err
	}
	defer sub.Close()

	t0 := time.Now()
	pr, err := p.client.SubmitPrompt(ctx, workflow, clientID)
	if err != nil {
		return nil, err
	}

	// Surface ComfyUI's in-flight progress + latent previews to any caller
	// that attached a sink via llm.WithImageProgress: the streaming built-in
	// image-tool loop, and the dedicated /v1/images/* routes when the caller
	// passes stream:true. A buffered caller attaches none, so both stay nil
	// and nothing extra is sent. The callbacks fire
	// synchronously on this goroutine inside Await — the caller's SSE writes
	// are serialized with the tool loop because it's parked in this call.
	// Progress is throttled to one emit per changed (stage, integer-percent)
	// so a high-step workflow doesn't spam sealed frames; previews are
	// already throttled at the WS reader. The node's receipt hash and the
	// proxy's verify hash still see exactly the frames the sink seals.
	var onProgress ProgressFn
	var onPreview PreviewFn
	if sink := llm.ImageProgressFromContext(ctx); sink != nil {
		if sink.OnProgress != nil {
			lastNode, lastPct := "", -1
			onProgress = func(node string, value, max int) {
				pct := 0
				if max > 0 {
					pct = value * 100 / max
				}
				if node == lastNode && pct == lastPct {
					return
				}
				lastNode, lastPct = node, pct
				sink.OnProgress(node, value, max)
			}
		}
		onPreview = sink.OnPreview
	}

	if err := sub.Await(ctx, pr.PromptID, onProgress, onPreview); err != nil {
		return nil, err
	}

	streamed := sub.Outputs()
	outputs := make(map[string][]ImageRef, len(streamed))
	for nid, refs := range streamed {
		outputs[nid] = refs
	}

	if len(outputs) == 0 {
		hist, err := p.client.History(ctx, pr.PromptID)
		if err != nil {
			return nil, err
		}
		if hist == nil {
			var lastErr error
			for attempt := 0; attempt < 5; attempt++ {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(50 * time.Millisecond):
				}
				hist, lastErr = p.client.History(ctx, pr.PromptID)
				if lastErr != nil {
					return nil, lastErr
				}
				if hist != nil {
					break
				}
			}
			if hist == nil {
				return nil, fmt.Errorf("comfyui: history not populated for prompt %s", pr.PromptID)
			}
		}
		for nid, nout := range hist.Outputs {
			outputs[nid] = nout.Images
		}
	}

	nodeIDs := make([]string, 0, len(outputs))
	for id := range outputs {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	var data []imageDatum
	for _, nid := range nodeIDs {
		for _, ref := range outputs[nid] {
			if ref.Type == "" || ref.Type == "output" {
				raw, err := p.client.View(ctx, ref, preview)
				if err != nil {
					return nil, err
				}
				data = append(data, imageDatum{
					B64JSON:      base64.StdEncoding.EncodeToString(raw),
					OutputFormat: sniffImageMIME(raw),
				})
			}
			// Best-effort Comfy Cloud cleanup of the harvested asset —
			// the output images we just /view'd plus any temp/preview refs
			// we skipped. Fired AFTER the View above so the bytes are
			// already in memory; a no-op when the id is "" (self-hosted
			// ComfyUI surfaces no asset id, and operators clean those via
			// their own cron — see node/docs/operator-guide.md "Disk cleanup").
			p.deferDeleteAsset("asset_id", ref.AssetID)
			p.unlinkSelfHosted("output", ref.Filename, ref.Subfolder, ref.Type)
		}
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("comfyui: no output images for prompt %s", pr.PromptID)
	}

	p.log.Debug("comfyui "+phase+" complete",
		slog.String("model", modelID),
		slog.Int("images", len(data)),
		slog.Duration("dur", time.Since(t0)),
	)
	return data, nil
}

// deferDeleteAsset fires a best-effort DELETE /api/assets/{id} on a
// fresh background context with a short deadline. The work always runs
// in its own goroutine, so cleanup latency never appears on the user
// response path — called both from defer in ImageEdit (input + mask)
// and inline from runPrompt (output + temp refs, after their bytes are
// fetched). label identifies which asset failed in the log (input, mask,
// asset_id). Empty assetID (the self-hosted case) is a no-op.
func (p *Provider) deferDeleteAsset(label, assetID string) {
	if assetID == "" {
		return
	}
	go func(label, id string) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := p.client.DeleteAsset(ctx, id); err != nil {
			p.log.Warn("comfyui asset cleanup failed",
				slog.String("asset", label),
				slog.String("id", id),
				slog.String("err", err.Error()),
			)
		}
	}(label, assetID)
}

// comfyTypeDirs is the whitelist of ComfyUI file "type" values and their
// subdirectory under the base data dir. ComfyUI tags every upload / output
// ref with exactly one of these (the same value /view takes as ?type=);
// resolveComfyPath rejects anything else so a malformed ref can't aim the
// delete at an arbitrary directory.
var comfyTypeDirs = map[string]string{
	"input":  "input",
	"output": "output",
	"temp":   "temp",
}

// resolveComfyPath maps a ComfyUI (type, subfolder, filename) tuple to an
// absolute path under dataDir, returning ok=false if the inputs are unsafe.
// Guards against path traversal: the type must be whitelisted, the filename
// must be a bare base name, and the fully-resolved path must stay inside
// dataDir/<type>. We do this ourselves because, unlike /view (where ComfyUI
// sanitizes server-side), the node is touching the filesystem directly.
func resolveComfyPath(dataDir, ftype, subfolder, filename string) (string, bool) {
	sub, ok := comfyTypeDirs[ftype]
	if !ok || filename == "" {
		return "", false
	}
	// filename must be a single path element (ComfyUI returns base names).
	if filename != filepath.Base(filename) || strings.ContainsRune(filename, '/') || strings.ContainsRune(filename, '\\') {
		return "", false
	}
	base := filepath.Join(dataDir, sub)
	full := filepath.Join(base, subfolder, filename)
	rel, err := filepath.Rel(base, full)
	// rel == "." means the tuple resolved back to the type dir itself
	// (e.g. filename "." or ".." + a subfolder that cancels it); deleting
	// that would unlink the whole input/output/temp directory. rel ==
	// ".." or "../…" means it escaped the type dir entirely. Reject both.
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", false
	}
	return full, true
}

// unlinkSelfHosted best-effort-deletes one file the node generated on a
// co-located self-hosted ComfyUI. No-op when no data dir is configured or
// on Comfy Cloud (IsSelfHosted false — Cloud uses asset DELETE and there is
// no shared filesystem). label identifies the file in the log (input, mask,
// output). A missing file is not an error (the operator may run their own
// cron, or ComfyUI may have already rotated it); other os.Remove failures
// log at WARN. Runs synchronously — a local unlink is microseconds, so it
// needs neither a goroutine nor a context (unlike the network DeleteAsset).
// The caveat is a network-backed data_dir (NFS/9p shared volume), where a
// slow/hung unlink would block the response path; the operator guide
// recommends a local mount for exactly this reason.
func (p *Provider) unlinkSelfHosted(label, filename, subfolder, ftype string) {
	if p.dataDir == "" || filename == "" || !p.client.IsSelfHosted() {
		return
	}
	full, ok := resolveComfyPath(p.dataDir, ftype, subfolder, filename)
	if !ok {
		p.log.Warn("comfyui local cleanup: refused unsafe path",
			slog.String("file", label),
			slog.String("type", ftype),
			slog.String("subfolder", subfolder),
			slog.String("name", filename),
		)
		return
	}
	// Logging the path/filename is safe under the no-prompt-in-logs
	// invariant: input names are random (zs-<rand>) and output names
	// come from the workflow's SaveImage filename_prefix, which the
	// bundled templates set to a static string + counter — never the
	// prompt. A future custom-template feature that derives filenames
	// from prompt text would need to revisit this.
	if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
		p.log.Warn("comfyui local cleanup failed",
			slog.String("file", label),
			slog.String("path", full),
			slog.String("err", err.Error()),
		)
	}
}

// resolveEditSize applies the edit-side size precedence — request.Size >
// spec edit defaults > input-image dimensions — and returns the size
// string to hand ResolveRenderParams together with the defaults that give
// it a base area. The image-to-image natural default is "edit at the
// source image's resolution," and an edit-only model is allowed to pin no
// default area (resolveEditDefaults leaves Width/Height zero), so two
// cases sniff the uploaded image's WxH via inferEditSize:
//
//   - No size at all → edit at the source resolution. Returns a concrete
//     "WxH".
//   - An aspect-ratio request ("16:9") with no default area → a ratio has
//     no inherent scale, so it needs an area to reshape; we use the input
//     image's. Without this, a ratio edit on an edit-only model would fail
//     "size unresolved" even though the source image gives a perfectly
//     good scale (the regression this guards against).
//
// When the model DID pin a default area, the input image is NOT consulted:
// a ratio reshapes that default area (not the source image's), and a bare
// "WxH" is honored verbatim — matching the generation path. Steps / CFG /
// Checkpoint on d are carried through untouched; only Width/Height may be
// filled in.
func resolveEditSize(reqSize string, d Defaults, img []byte) (string, Defaults, error) {
	isRatio := strings.Contains(reqSize, ":")
	// A concrete area is present, or the request carries explicit pixels
	// ResolveRenderParams can parse on its own — nothing to infer.
	if (d.Width > 0 && d.Height > 0) || (reqSize != "" && !isRatio) {
		return reqSize, d, nil
	}
	w, h, err := inferEditSize(img)
	if err != nil {
		return "", d, fmt.Errorf("%w: cannot infer edit size from input image (%v); set size in the request or in the model's edit defaults",
			ErrInvalidRequest, err)
	}
	d.Width, d.Height = w, h
	if isRatio {
		// Keep the ratio; the inferred dims are now the area it reshapes.
		return reqSize, d, nil
	}
	return fmt.Sprintf("%dx%d", w, h), d, nil
}

// inferEditSize peeks the input image's dimensions (header-only, no full
// decode). It delegates to imagecommon.ImageDimensions so this backend and the
// billing path agree on which formats are readable — a format one understands
// and the other doesn't would mean an image that renders but can't be priced.
// BMP / AVIF fall through with the registered-format error and callers surface
// a "set size" hint.
func inferEditSize(b []byte) (int, int, error) {
	return imagecommon.ImageDimensions(b)
}

// allowedImageMIMEs bounds what sniffImageMIME will label an output with —
// the formats a ComfyUI backend can actually emit. Anything else (e.g.
// application/octet-stream from an empty/short read) falls back to PNG, the
// historical default.
var allowedImageMIMEs = map[string]bool{
	"image/png":  true,
	"image/webp": true,
	"image/jpeg": true,
	"image/gif":  true,
}

// sniffImageMIME reports the content type of raw via the stdlib mimesniff
// algorithm (http.DetectContentType, which recognizes PNG/JPEG/GIF/WebP),
// constrained to allowedImageMIMEs. Unrecognized bytes fall back to
// "image/png". This is authoritative over any requested output_format: it
// reflects the bytes the backend actually returned, so a ComfyUI build that
// ignores the /view re-encode request is still labeled correctly.
func sniffImageMIME(raw []byte) string {
	if m := http.DetectContentType(raw); allowedImageMIMEs[m] {
		return m
	}
	return "image/png"
}

// normalizeOutputFormat maps a caller's output_format token to the canonical
// short token, the response MIME, and the ComfyUI /view "preview" re-encode
// token. png (the default for unknown/empty) needs no re-encode, so its
// preview token is empty; webp/jpeg map to ComfyUI's supported preview
// formats. Lenient by design — an unrecognized value degrades to png rather
// than failing the request (mirrors the edit route's ignore-unknown-fields
// posture).
func normalizeOutputFormat(s string) (token, mime, preview string) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "webp":
		return "webp", "image/webp", "webp"
	case "jpeg", "jpg":
		return "jpeg", "image/jpeg", "jpeg"
	default:
		return "png", "image/png", ""
	}
}

// uploadFilename builds a deterministic per-upload filename based on a
// per-request unique id and the caller-supplied original name. The
// extension is preserved (LoadImage in some custom workflows is
// extension-sensitive); when the caller supplies no name we fall back
// to a generic default.
func uploadFilename(uniq, original, fallback string) string {
	base := original
	if base == "" {
		base = fallback
	}
	ext := strings.ToLower(path.Ext(base))
	switch ext {
	case ".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif":
		// keep as-is
	default:
		ext = ".png"
	}
	return "zs-" + uniq + ext
}

// DiscoveredModels reports the operator-declared image models as visible
// to the HealthMonitor. The reachability probe is a /system_stats hit —
// a non-nil error here means the HealthMonitor treats the image
// backend as down. We do NOT auto-discover model ids from ComfyUI's
// loaded-checkpoints list because the workflow template determines
// model identity, not ComfyUI itself.
//
// Modality semantics: the (input_modalities, output_modalities) PAIR
// is what disambiguates model class — input_modalities=["text"] alone
// is shared by chat-completions text models and image-generation
// models. The output_modalities side carries the discriminator:
//   - [text]  output → chat / responses model
//   - [image] output → image model (gen-only or gen+edit; whether it
//     serves edits is signaled by input_modalities including "image"
//     AND the operator declaring an edit rate (ServesImageEdit), both of
//     which travel via inject.OperatorDetailsModel)
//
// Consumers MUST treat input_modalities in combination with
// output_modalities, never alone. The OperatorDetailsModel
// .ServesImageGen / .ServesImageEdit presence is the
// authoritative per-route capability signal — the proxy uses
// those for reserve-loop eligibility, not the modality strings.
func (p *Provider) DiscoveredModels(ctx context.Context) (map[string]llm.DiscoveredModel, error) {
	if _, err := p.client.SystemStats(ctx); err != nil {
		return nil, err
	}
	out := make(map[string]llm.DiscoveredModel, len(p.models))
	for id, spec := range p.models {
		inputs := []string{"text"}
		if spec.EditTemplate != nil {
			inputs = []string{"text", "image"}
		}
		out[id] = llm.DiscoveredModel{
			InputModalities:  inputs,
			OutputModalities: []string{"image"},
		}
	}
	return out, nil
}

// ModelIDs returns the sorted list of model ids the provider serves.
// Used by tests and by the server's startup eligibility check.
func (p *Provider) ModelIDs() []string {
	ids := make([]string, 0, len(p.models))
	for id := range p.models {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// newClientID returns a 32-character hex string used as ComfyUI's WS
// client_id. crypto/rand keeps it collision-resistant across operator
// processes without adding a uuid dep.
func newClientID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// compile-time interface check.
var _ llm.ImageProvider = (*Provider)(nil)
