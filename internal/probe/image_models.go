/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"encoding/json"
	"strconv"
	"strings"
)

// imagePriceDecimals is the fixed-point scale of xAI's image_price field: the
// integer value is USD × 1e10. So image_price / 1e10 is the per-image dollar
// cost the operator pays upstream. Only some upstreams populate it — the
// classifier keys on output modality first and treats a missing price as
// "unknown" (0), to be filled by the wizard or the operator.
const imagePriceDecimals = 1e10

// modelClass is the raw-/v1/models classification of one model that isn't a
// plain chat model: an image-generation model, or a model whose output is a
// modality the node can't serve (video/audio) and which should be excluded
// quietly rather than run through the chat provenance gate.
type modelClass struct {
	isImage      bool
	imageCostUSD float64 // per-image upstream cost (image_price/1e10); 0 = unknown
	unsupported  bool
	outputKind   string // the unsupported output modality, e.g. "video", for the note
	// incompatible marks an entry the node could never serve for a reason that
	// is not about modality: an async-only endpoint, or one with no quotable
	// price. Kept separate from unsupported so the operator-facing note can say
	// which, rather than claiming a modality problem that isn't there.
	incompatible       bool
	incompatibleReason string
}

// classifyModelsFromBody scans a raw /v1/models body and returns id ->
// modelClass for every entry that is NOT a plain chat model. xAI (and other
// rich gateways) decorate each entry with input_modalities / output_modalities;
// classification keys on OUTPUT modality:
//   - output includes "image" ⇒ image-generation model, EVEN when the entry
//     also advertises "text". OpenRouter declares every one of its image
//     models that way (google/gemini-3-pro-image, openai/gpt-5-image, …), and
//     the node has no chat route that can deliver an image, so the dedicated
//     image route is the only one that can serve them. Requiring !hasText here
//     matched xAI's pure ["image"] shape and nothing else.
//   - a present image_price with no text output ⇒ image model (pricing signal).
//   - output present, no "text" and no "image" (e.g. "video", "audio") ⇒
//     unsupported: the node has no route for it, so it's excluded quietly
//     instead of drawing a per-model provenance error.
//
// Modalities are read from the entry's TOP LEVEL or from a nested "architecture"
// object, because the two upstreams that publish them disagree: xAI puts them at
// the top level, OpenRouter nests them. Reading only the top level made this
// classifier inert against OpenRouter — no entry has a top-level
// output_modalities and none has image_price either, so every model fell through
// both arms and was classified as a plain chat model.
//
// Everything else (text output, or no modality info at all) is a chat model and
// is absent from the returned map. Each entry is decoded independently so one
// malformed entry is skipped, not fatal. A malformed top-level body yields nil.
func classifyModelsFromBody(body []byte) map[string]modelClass {
	var top struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &top); err != nil {
		return nil
	}
	out := make(map[string]modelClass)
	for _, raw := range top.Data {
		var e struct {
			ID           string   `json:"id"`
			ImagePrice   any      `json:"image_price"`
			OutputMods   []string `json:"output_modalities"`
			Architecture *struct {
				OutputMods []string `json:"output_modalities"`
			} `json:"architecture"`
			// RawMessage, not a typed struct: `pricing` is absent on most
			// upstreams and its member types vary (OpenRouter quotes strings,
			// others use numbers). A typed field would fail the whole entry's
			// decode on a shape mismatch and silently drop the model.
			Pricing json.RawMessage `json:"pricing"`
		}
		if err := json.Unmarshal(raw, &e); err != nil || e.ID == "" {
			continue
		}

		if reason, bad := incompatibleEntry(e.ID, e.Pricing); bad {
			out[e.ID] = modelClass{incompatible: true, incompatibleReason: reason}
			continue
		}
		// Top level wins; the nested object is the OpenRouter spelling. Only
		// fall back when the top level is absent, so an upstream that publishes
		// both can't have the two disagree behind our back.
		outputMods := e.OutputMods
		if len(outputMods) == 0 && e.Architecture != nil {
			outputMods = e.Architecture.OutputMods
		}
		var hasText, hasImage, hasOther bool
		var otherKind string
		for _, m := range outputMods {
			switch strings.ToLower(strings.TrimSpace(m)) {
			case "text":
				hasText = true
			case "image":
				hasImage = true
			case "":
				// ignore blank
			default:
				hasOther = true
				if otherKind == "" {
					otherKind = strings.ToLower(strings.TrimSpace(m))
				}
			}
		}
		price, hasPrice := coerceNumber(e.ImagePrice)

		switch {
		case hasImage || (hasPrice && !hasText):
			c := modelClass{isImage: true}
			if hasPrice && price >= 0 {
				c.imageCostUSD = price / imagePriceDecimals
			}
			out[e.ID] = c
		case hasOther && !hasText && !hasImage:
			out[e.ID] = modelClass{unsupported: true, outputKind: otherKind}
		}
		// else: chat model — not in the map.
	}
	return out
}

// batchVariantSuffix is OpenRouter's variant marker for a model's asynchronous
// batch endpoint (`google/gemini-3.7-flash:batch`). Those accept a job and
// return results later; there is no synchronous or streaming completion behind
// them, so the node can never serve one. Matched as a VARIANT suffix after the
// colon rather than as a substring, so `moonshotai/kimi-k2.7-code:batch` is
// dropped while a model merely named "…-batch-something" is not.
const batchVariantSuffix = ":batch"

// incompatibleEntry reports whether a /v1/models entry names something the node
// could never serve, independent of modality, and why.
//
// Two cases, both measured against the live OpenRouter catalog (416 entries):
//   - a `:batch` variant (60 entries) — asynchronous batch API, no live route.
//   - a negative quoted price (5 entries: openrouter/auto, fusion, pareto-code,
//     …) — meta-routers whose cost depends on whichever model they dispatch to,
//     so OpenRouter publishes "-1" as a sentinel. There is no rate to sign onto
//     a ticket, and pricing.USDRateToMicroUSDCPer1M rejects a negative outright.
//
// An absent or unparseable `pricing` is not a defect — most upstreams publish
// none — so it returns false and the entry classifies normally.
func incompatibleEntry(id string, pricing json.RawMessage) (string, bool) {
	if strings.HasSuffix(id, batchVariantSuffix) {
		return "asynchronous batch endpoint", true
	}
	if len(pricing) == 0 {
		return "", false
	}
	var p struct {
		Prompt any `json:"prompt"`
	}
	if err := json.Unmarshal(pricing, &p); err != nil {
		return "", false
	}
	if v, ok := coerceNumber(p.Prompt); ok && v < 0 {
		return "no fixed price (routes to a model chosen per request)", true
	}
	return "", false
}

// coerceNumber reads a JSON number (decoded as float64) or a numeric string, so
// a provider that stringifies a value still parses. Absent/null (nil) or any
// other shape returns ok=false.
func coerceNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		if err != nil {
			return 0, false
		}
		return f, true
	default:
		return 0, false
	}
}
