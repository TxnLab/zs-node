/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package imagecommon holds the bits the zs_image_generation and
// zs_image_edit built-in tools share: decoding the provider's
// OpenAI-shaped image response, clamping n, and building the LLM-facing
// status string + the client-facing image marker + the model feed-back
// attachments.
//
// Nothing here logs — the base64 image is response content and the
// privacy invariant (node/AGENTS.md) forbids it in logs/traces/metrics.
// The tools themselves do operator-side logging of failures (without the
// image bytes).
package imagecommon

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"

	"github.com/TxnLab/zerosignal/go/imageprice"
	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// DefaultMIME is assumed when the provider response carries no explicit
// content type. ComfyUI (and the dedicated image routes) emit PNG.
const DefaultMIME = "image/png"

// NormalizeSize coerces a model-supplied size into a value the image
// backend understands. Models express size loosely, so it accepts:
//   - "WxH" / "W/H" / "W*H" / "W×H" / "W H" → canonical "WxH" (the form
//     comfyui.parseSize requires; case- and whitespace-insensitive)
//   - a bare positive integer N → NxN (square)
//   - "Nk" shorthand → (N×1024)² square (e.g. "2k" → 2048x2048,
//     "4k" → 4096x4096) — image generation is square-centric, so the K
//     shorthand maps to a square at N×1024 px rather than a video aspect.
//   - "W:H" aspect ratio → forwarded verbatim as a "W:H" ratio token. Turning
//     one into "WxH" needs an area to reshape against; ResolveRatio does that
//     when the operator declares a default_size, and otherwise the backend's
//     own default applies (comfyui.resolveAspectRatio reshapes against the
//     model's defaults; the xAI dialect maps it to aspect_ratio).
//
// It returns ok=false for anything else (e.g. "large") — callers then DROP
// the size and let the operator's per-model default apply, rather than
// forwarding a value the backend would reject and fail the whole request on.
//
// This delegates to imageprice.NormalizeSize so the string a backend renders
// and the string that gets priced can't diverge. It used to be a parallel
// implementation, and the two had already drifted: imageprice bounds a parsed
// integer at 1,000,000 while this one did not, so "2000000x100" priced as
// unparseable but was reported to the model as a valid request.
func NormalizeSize(s string) (string, bool) {
	return imageprice.NormalizeSize(s)
}

// ClampSize clamps a model-chosen size down to the operator's per-tool cap so
// the per-image charge can't exceed the reserved cap (imageprice.Factor of the
// result is always ≤ Factor(maxSize)). Returns a canonical backend size:
// "WxH" pixels, a "W:H" ratio (priced at the reference, always ≤ cap, forwarded
// as-is), or "" for the operator's per-model default. An empty maxSize means
// the 1024²-standard reference cap. Only meaningful on the rate basis — callers
// on the synthetic basis pass an empty maxSize AND skip the clamp.
func ClampSize(chosen, maxSize string) string {
	norm, ok := imageprice.NormalizeSize(chosen)
	if !ok {
		return "" // unparseable → operator default (reference, ≤ cap)
	}
	cw, ch, isPixels := imageprice.Dimensions(chosen)
	if !isPixels {
		return norm // aspect-ratio → no absolute area, prices at reference; forward
	}
	capArea := imageprice.RefWidth * imageprice.RefHeight
	mw, mh, capIsPixels := imageprice.Dimensions(maxSize)
	if capIsPixels {
		capArea = mw * mh
	}
	if cw*ch <= capArea {
		return norm // within cap
	}
	// Over cap → shrink to the cap's AREA, preserving the requested aspect
	// ratio. Substituting the cap string wholesale (the old behavior) turned an
	// over-cap "1920x1080" into a square, silently changing the shape rather
	// than the size — a cap bounds how many pixels the caller may buy, not what
	// shape they asked for. Only when the operator declared a real pixel cap:
	// with no cap there is no size to forward, so an over-reference request
	// still falls through to the backend's own default, as it always has.
	if capIsPixels {
		if reshaped := reshapeToArea(float64(cw)/float64(ch), float64(capArea), ""); reshaped != "" {
			return reshaped
		}
	}
	// Degenerate aspect, or the cap is the unset reference: fall back to the
	// cap string, else the operator's per-model default.
	if capNorm, capOK := imageprice.NormalizeSize(maxSize); capOK {
		return capNorm
	}
	return ""
}

// FloorSize raises a model-chosen size UP to the operator's default_size when
// it would otherwise render smaller, making default_size the tier this operator
// serves rather than a value the model may quietly undercut.
//
// Without it, default_size only filled an OMITTED size while ClampSize clamped
// down, so a model could ask for "1024x1024" against a 2k-pinned operator and
// be billed 1× — on a backend like xAI, which offers only coarse resolution
// tiers, for an image the operator has no way to render that small anyway.
//
// The floor is by AREA and preserves the chosen aspect ratio: an under-sized
// 16:9 request against a square default is scaled up to the default's area
// still 16:9, not replaced by the square. Substituting defaultSize wholesale
// would silently discard the shape the caller asked for.
//
// maxSize bounds the target area — see reshapeToArea for why that matters.
//
// A blank defaultSize is a no-op (operators who pin nothing keep the old
// behavior), as is a chosen or default size that isn't concrete pixels — an
// aspect ratio has no absolute area to compare (resolve it with ResolveRatio
// first if you want it floored).
func FloorSize(chosen, defaultSize, maxSize string) string {
	target, ok := targetArea(defaultSize, maxSize)
	if !ok {
		return chosen
	}
	cw, ch, cok := imageprice.Dimensions(chosen)
	if !cok {
		return chosen
	}
	if float64(cw)*float64(ch) >= target {
		return chosen
	}
	return reshapeToArea(float64(cw)/float64(ch), target, chosen)
}

// ResolveRatio turns an aspect-ratio size ("16:9") into concrete pixels covering
// defaultSize's area, so it can be priced and floored like any other size.
//
// A ratio otherwise prices at the 1024²-standard reference (imageprice.Factor
// has no area for it) while the backend renders whatever its own default tier
// is — a systematic mispricing in both directions. xAI is the worked example:
// "16:9" alone renders 1280×720 (0.88× the reference, an overbill) and "16:9"
// at its 2k tier renders 2816×1584 (4.25×, an underbill).
//
// Deliberately conditional on a pixel-valued defaultSize: with no operator
// default there is no principled area to reshape against, and the backends that
// accept a bare ratio (ComfyUI reshapes it against the model's own defaults,
// xAI maps it to aspect_ratio) already handle it. Non-ratio input is returned
// unchanged.
func ResolveRatio(size, defaultSize, maxSize string) string {
	a, b, isRatio := ratioComponents(size)
	if !isRatio {
		return size
	}
	target, ok := targetArea(defaultSize, maxSize)
	if !ok {
		return size // no area to reshape against — leave it to the backend
	}
	return reshapeToArea(float64(a)/float64(b), target, size)
}

// targetArea is the pixel area a reshape aims at: defaultSize's, but never
// above maxSize's. Bounding by the cap is what keeps the reshape from being
// undone — ClampSize substitutes the cap STRING when it sees an over-cap size,
// discarding the aspect ratio entirely, so a reshape that overshoots the cap
// turns every non-square request into a square. That is not hypothetical: with
// the pinned `default_size == max_size == "2048x2048"` config the operator guide
// recommends, rounding to the *nearest* 64 overshot for most ratios and every
// one of 16:9 / 9:16 / 4:3 / 3:4 / 21:9 came back 2048×2048.
//
// ok=false when defaultSize has no pixel area (nothing to reshape against).
func targetArea(defaultSize, maxSize string) (float64, bool) {
	dw, dh, dok := imageprice.Dimensions(defaultSize)
	if !dok {
		return 0, false
	}
	target := float64(dw) * float64(dh)
	if mw, mh, mok := imageprice.Dimensions(maxSize); mok {
		if m := float64(mw) * float64(mh); m < target {
			target = m
		}
	}
	return target, true
}

// reshapeToArea returns a 64-aligned "WxH" with aspect ratio r covering at most
// `target` pixels, or `fallback` unchanged if the result would be degenerate.
//
// Both dimensions round DOWN to a multiple of 64 (diffusion backends want
// 64-aligned dimensions — the same convention comfyui/template.go uses). Down,
// never nearest: the resulting area must not exceed the target, or ClampSize
// discards the shape (see targetArea).
//
// An extreme ratio is left alone rather than amplified. Reshaping "1x1024" to a
// 2048² area yields 64×65536, and imageprice.MaxDimension bounds PRICING only —
// NormalizeSize deliberately doesn't clamp, so that string would reach the
// backend and ask it to render 65536px. Since `size` is model-generated, a
// plausible tool call could otherwise OOM a self-hosted renderer.
func reshapeToArea(r, target float64, fallback string) string {
	w, h := floor64(math.Sqrt(target*r)), floor64(math.Sqrt(target/r))
	if w > imageprice.MaxDimension || h > imageprice.MaxDimension {
		return fallback
	}
	return fmt.Sprintf("%dx%d", w, h)
}

// ratioComponents reports the components of a "W:H" size, using the shared
// imageprice parser so it can't drift from pricing.
func ratioComponents(size string) (a, b int, ok bool) {
	norm, nok := imageprice.NormalizeSize(size)
	if !nok || !strings.Contains(norm, ":") {
		return 0, 0, false
	}
	w, h := 0, 0
	if _, err := fmt.Sscanf(norm, "%d:%d", &w, &h); err != nil || w <= 0 || h <= 0 {
		return 0, 0, false
	}
	return w, h, true
}

// sizeChangeReason explains, to the model, why the rendered size differs from
// what it asked for. Compares by AREA so a reshaped ratio (same area, different
// shape) isn't reported as a size change in either direction.
func sizeChangeReason(reqNorm, gotSize string) string {
	rw, rh, rok := imageprice.Dimensions(reqNorm)
	gw, gh, gok := imageprice.Dimensions(gotSize)
	switch {
	case !rok || !gok:
		// One side is a ratio or the operator default — the request had no
		// absolute scale to compare, so it was resolved rather than bounded.
		return "the operator renders at a fixed resolution"
	case gw*gh > rw*rh:
		return "the operator's per-image minimum size"
	case gw*gh < rw*rh:
		return fmt.Sprintf("your requested %s exceeds the operator's per-image size cap", reqNorm)
	default:
		return "reshaped to your requested aspect ratio at the operator's resolution"
	}
}

// floor64 rounds DOWN to a multiple of 64, with a floor of 64.
func floor64(x float64) int {
	if n := int(x/64.0) * 64; n >= 64 {
		return n
	}
	return 64
}

// ClampQuality clamps a model-chosen quality tier down to the cap by the pinned
// quality-multiplier ordering (low < medium < high). Empty / unrecognized
// chosen or cap map to the standard (1.0) tier.
func ClampQuality(chosen, maxQuality string) string {
	cn, cd := imageprice.QualityMult(chosen)
	mn, md := imageprice.QualityMult(maxQuality)
	if cn*md > mn*cd { // chosen tier costs more than the cap
		return maxQuality
	}
	return chosen
}

// ClampNote returns a short model-facing note when the rendered size/quality
// differs from what the model requested, or "" when it got what it asked for.
// The tool loop attaches it to the success result so the model doesn't claim a
// size it didn't get (and doesn't keep re-requesting an unattainable size in a
// multi-turn edit). reqSize / reqQuality are the model's raw request; gotSize /
// gotQuality are what ExecuteImage actually rendered (already resolved).
//
// The size difference is explained by DIRECTION rather than assumed to be a
// cap: EffectiveSizeQuality can raise a size to the operator's floor or reshape
// a ratio, not only clamp down, and telling the model its 512x512 request
// "exceeds the operator's per-image size cap" is simply false. Quality only
// ever clamps down, so its note is unconditional.
func ClampNote(reqSize, gotSize, reqQuality, gotQuality string) string {
	var parts []string
	if reqNorm, ok := imageprice.NormalizeSize(reqSize); ok && gotSize != reqNorm {
		got := gotSize
		if got == "" {
			got = "the operator's default size"
		}
		parts = append(parts, fmt.Sprintf("rendered at %s (%s)", got, sizeChangeReason(reqNorm, gotSize)))
	}
	if reqQuality != "" && gotQuality != reqQuality {
		got := gotQuality
		if got == "" {
			got = "standard"
		}
		parts = append(parts, fmt.Sprintf("quality reduced to %q (from your requested %q, the operator's quality cap)", got, reqQuality))
	}
	if len(parts) == 0 {
		return ""
	}
	return strings.Join(parts, "; ") + "."
}

// EffectiveSizeQuality resolves the size/quality an image request should bill
// and forward, applying the operator's per-model default + cap
// (default_size/max_size/default_quality/max_quality). It is the single
// resolver: the dedicated /v1/images/* routes, the in-chat image tools, and the
// reserve sizing all go through it, so the ceiling a ticket reserves and the
// size its request renders at can't drift.
//
// Four steps, in this order:
//
//  1. Fill an omitted size from default_size.
//  2. Resolve an aspect ratio to concrete pixels at the default's area
//     (ResolveRatio) — otherwise it prices at the 1024² reference while the
//     backend renders something else entirely.
//  3. Floor to default_size (FloorSize): the operator's default is the tier
//     they serve, not a number the model may undercut.
//  4. Clamp DOWN to max_size (ClampSize): the operator's ceiling still wins.
//
// Steps 2 and 3 are no-ops without a pixel-valued default_size, so an operator
// who pins nothing keeps the pre-existing behavior — including ComfyUI setups
// that let the backend reshape a bare ratio against its own model defaults.
func EffectiveSizeQuality(reqSize, reqQuality, defaultSize, maxSize, defaultQuality, maxQuality string) (size, quality string) {
	size = reqSize
	if size == "" {
		size = defaultSize
	}
	size = ResolveRatio(size, defaultSize, maxSize)
	size = FloorSize(size, defaultSize, maxSize)
	if maxSize != "" {
		size = ClampSize(size, maxSize) // normalizes, or "" if unrecognized
	} else if size != "" {
		// No cap to clamp against, but the backend still needs a canonical
		// size: models express it loosely ("1024/1024", "2K"). Same
		// normalize-or-drop contract ClampSize applies, so the capped and
		// uncapped paths agree on what reaches the provider.
		if norm, ok := imageprice.NormalizeSize(size); ok {
			size = norm
		} else {
			size = "" // unrecognized → operator's per-model default
		}
	}
	quality = reqQuality
	if quality == "" {
		quality = defaultQuality
	}
	if maxQuality != "" {
		quality = ClampQuality(quality, maxQuality)
	}
	return size, quality
}

// RewriteImageSizeQuality returns body with its top-level "size"/"quality" set
// to the given values (removed when empty). The dedicated generation route uses
// it to forward the operator-clamped size/quality (from EffectiveSizeQuality)
// to the provider, so the image rendered matches the one billed. Fail-open: a
// body that isn't a JSON object is returned unchanged (matching the node's
// other best-effort body mutators). Only the JSON envelope is touched.
func RewriteImageSizeQuality(body []byte, size, quality string) []byte {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil || m == nil {
		return body
	}
	if size != "" {
		m["size"] = size
	} else {
		delete(m, "size")
	}
	if quality != "" {
		m["quality"] = quality
	} else {
		delete(m, "quality")
	}
	out, err := json.Marshal(m)
	if err != nil {
		return body
	}
	return out
}

// ClampN bounds a requested image count to [1, maxN]. maxN <= 0 disables
// the upper clamp (no per-call ceiling). A requested value < 1 floors to 1.
func ClampN(requested, maxN int) int {
	if requested < 1 {
		requested = 1
	}
	if maxN > 0 && requested > maxN {
		return maxN
	}
	return requested
}

// DecodeImages parses an OpenAI-shaped image response
// ({"created":…,"data":[{"b64_json":"…"}]}) into attachments. It returns
// an error string (empty when ok) rather than a Go error so callers can
// hand it straight to the model as recoverable tool output. The b64 is
// never logged.
func DecodeImages(resp []byte) ([]prototools.ImageAttachment, string) {
	var parsed struct {
		Data []struct {
			B64JSON string `json:"b64_json"`
			// OutputFormat is the provider-sniffed MIME (e.g. "image/webp").
			// ComfyUI and the dedicated routes report it here.
			OutputFormat string `json:"output_format"`
			// MimeType is xAI's equivalent key on the /images response — read
			// it as a fallback so an xAI webp/jpeg result isn't mislabeled png.
			MimeType string `json:"mime_type"`
		} `json:"data"`
	}
	if err := json.Unmarshal(resp, &parsed); err != nil {
		return nil, "image backend returned an unparseable response"
	}
	out := make([]prototools.ImageAttachment, 0, len(parsed.Data))
	for _, d := range parsed.Data {
		if d.B64JSON == "" {
			continue
		}
		mime := d.OutputFormat
		if mime == "" {
			mime = d.MimeType
		}
		if mime == "" {
			mime = DefaultMIME
		}
		out = append(out, prototools.ImageAttachment{B64: d.B64JSON, MIME: mime})
	}
	if len(out) == 0 {
		return nil, "image backend returned no images"
	}
	return out, ""
}

// StripDataURL removes an optional "data:<mime>;base64," prefix from a
// base64 string the model may have echoed back from an input_image part,
// so the raw base64 can be decoded directly.
func StripDataURL(s string) string {
	if strings.HasPrefix(s, "data:") {
		if i := strings.IndexByte(s, ','); i >= 0 {
			return s[i+1:]
		}
	}
	return s
}

// EncodeError marshals a recoverable {"error": msg} payload for the model.
func EncodeError(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}

// SuccessResult builds the model-facing status string and the
// client-facing marker for a completed image round. The marker carries
// the first image's base64 in `result` (OpenAI-compatible) AND every
// produced image in `results` (a tool call can produce n>1) so clients
// render them all; the same images also flow back to the model via the
// returned attachments. markerType is MarkerTypeImageGenerationCall or
// MarkerTypeImageEditCall.
func SuccessResult(markerType string, imgs []prototools.ImageAttachment, sizeNote string) (string, prototools.ToolEffect) {
	statusMap := map[string]any{
		"status": "completed",
		"images": len(imgs),
		"note": "The image(s) were produced and have ALREADY been shown to the user. " +
			"They are attached below for your reference. Respond naturally (a brief caption is plenty); " +
			"do not ask the user to upload or describe the image, and only call an image tool again if " +
			"the user asks for another image or a change.",
	}
	// Tell the model when its requested size/quality was clamped to the
	// operator cap (see imagecommon.ClampNote), so it doesn't claim a size it
	// didn't get. Empty on the synthetic basis / when nothing was clamped.
	if sizeNote != "" {
		statusMap["size_note"] = sizeNote
	}
	status, _ := json.Marshal(statusMap)
	b64s := make([]string, 0, len(imgs))
	for _, img := range imgs {
		b64s = append(b64s, img.B64)
	}
	mime := DefaultMIME
	if len(imgs) > 0 && imgs[0].MIME != "" {
		mime = imgs[0].MIME
	}
	item, _ := prototools.MarshalImageMarkerItem(markerType, prototools.NewMarkerCallID(), prototools.MarkerStatusCompleted, b64s, mime)
	return string(status), prototools.ToolEffect{CallItem: item}
}

// FailedResult builds the model-facing error string + a status=failed
// marker (no image). msg is the recoverable, sanitized reason.
func FailedResult(markerType, msg string) (string, prototools.ToolEffect) {
	item, _ := prototools.MarshalImageMarkerItem(markerType, prototools.NewMarkerCallID(), prototools.MarkerStatusFailed, nil, "")
	return EncodeError(msg), prototools.ToolEffect{CallItem: item}
}

// BudgetExhaustedResult is the graceful refusal returned when a call's
// (clamped) requested n exceeds the request's remaining image budget.
// The model observes it and can continue; the request still completes
// with whatever already rendered (no abort).
func BudgetExhaustedResult(markerType string, requested, remaining int) (string, prototools.ToolEffect) {
	return FailedResult(markerType, fmt.Sprintf("image budget exhausted: requested %d but only %d remaining for this request", requested, remaining))
}
