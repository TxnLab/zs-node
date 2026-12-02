/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strconv"
	"strings"
)

// LMStudioProvider talks to a local LM Studio server. The chat /
// completion / responses / streaming hot path is unchanged from
// OpenAIPassthrough — LM Studio implements those as OpenAI-compatible
// endpoints under /v1/*. The only override is DiscoveredModels, which
// reads LM Studio's native `/api/v1/models` to populate per-model
// metadata (training and runtime context length, vision support,
// loaded vs. not-loaded state) into /v1/zs/details so operators
// don't have to hand-author a `context` block under zs.models for
// every model.
//
// ListModels / GetModel are NOT overridden: the LM Studio-native
// payload uses different field names (`models[]` instead of `data[]`,
// `key` instead of `id`) and serving that shape under /v1/models would
// break OpenAI-compatible clients. The rich metadata is exposed via
// DiscoveredModels (consumed by /v1/zs/details), not /v1/models.
type LMStudioProvider struct {
	*OpenAIPassthrough

	log *slog.Logger
}

func NewLMStudioProvider(base *OpenAIPassthrough, log *slog.Logger) *LMStudioProvider {
	if log == nil {
		log = slog.Default()
	}
	return &LMStudioProvider{
		OpenAIPassthrough: base,
		log:               log.With(slog.String("component", "lmstudio-provider")),
	}
}

// DiscoveredModels parses `/api/v1/models` and returns
// runtime-discovered metadata keyed by model id (the LM Studio `key`
// field). Lists every model LM Studio knows about (loaded + not-loaded)
// and prefers the runtime-configured context length over the model's
// training-time max when present.
//
// Plain fetch-and-parse with no internal caching — the server-side
// llm.HealthMonitor owns the discovery cadence. A network failure
// returns the error (so the monitor counts it as a failed probe); a
// non-2xx or a parse failure (older LM Studio builds without /api/v1)
// is a soft failure — log once and return (nil, nil) so the node falls
// back to config-only metadata without flagging the backend down.
//
// The non-2xx and parse branches are one case on purpose: an LM Studio
// predating /api/v1 answers 404 with an HTML body, so which of the two
// fires is an accident of what the build serves. Only a TRANSPORT failure
// means the backend is actually unreachable, and only that may reach the
// monitor — chat lives on a different route and is still fine here.
func (p *LMStudioProvider) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	raw, err := p.OpenAIPassthrough.getJSONAtHost(ctx, "/api/v1/models")
	if isDiscoveryStatusError(err) {
		p.log.Warn("lmstudio: /api/v1/models unavailable; discovery skipped",
			slog.Any("err", err))
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	parsed, err := parseLMStudioModels(raw)
	if err != nil {
		p.log.Warn("lmstudio: parse /api/v1/models failed; discovery skipped",
			slog.Any("err", err))
		return nil, nil
	}
	return parsed, nil
}

// lmStudioModelEntry is the subset of `/api/v1/models models[]` fields
// we care about for discovery. Unknown fields are ignored — LM Studio
// adds keys (`architecture`, `quantization`, `params_string`, etc.)
// that are useful in a UI but not for sizing/modality decisions.
//
// Capabilities use json.RawMessage so a future schema flip (object →
// array of strings, or vice versa) on a given LM Studio version
// degrades to text-only modalities instead of a hard parse error;
// lmStudioInputModalities inspects the raw bytes to decide.
type lmStudioModelEntry struct {
	Key              string          `json:"key"`
	Type             string          `json:"type"`
	MaxContextLength uint64          `json:"max_context_length"`
	Capabilities     json.RawMessage `json:"capabilities"`
	// Runner-reported taxonomy (model_identity.md): the lean coordinate
	// signal LM Studio already exposes. Absent on older LM Studio builds → "".
	// (architecture is intentionally not read — see DiscoveredModel.)
	//
	// json.RawMessage for the same reason as Capabilities: LM Studio flipped
	// this field's shape between builds — REST API v0 / older builds emit a
	// bare string ("Q4_K_M"), newer /api/v1 builds emit an object
	// ({"name":"Q4_K_M","bits_per_weight":4}). A plain `string` field made the
	// object form fail the *entire* /api/v1/models unmarshal, so discovery was
	// skipped for every model. lmStudioQuantization decodes either shape.
	Quantization    json.RawMessage `json:"quantization"`
	ParamsString    string          `json:"params_string"`
	LoadedInstances []struct {
		Config struct {
			ContextLength uint64 `json:"context_length"`
		} `json:"config"`
	} `json:"loaded_instances"`
}

func parseLMStudioModels(raw []byte) (map[string]DiscoveredModel, error) {
	var resp struct {
		Models []lmStudioModelEntry `json:"models"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, err
	}
	out := make(map[string]DiscoveredModel, len(resp.Models))
	for _, m := range resp.Models {
		if m.Key == "" {
			continue
		}
		entry := DiscoveredModel{
			OutputModalities: []string{"text"},
		}
		// Prefer the runtime-configured context length (the slot the
		// loaded model actually serves at) over the model's training
		// max — operators commonly cap context lower than the GGUF's
		// trained ceiling for memory reasons.
		if len(m.LoadedInstances) > 0 && m.LoadedInstances[0].Config.ContextLength > 0 {
			entry.ContextWindow = m.LoadedInstances[0].Config.ContextLength
		} else {
			entry.ContextWindow = m.MaxContextLength
		}
		entry.InputModalities = lmStudioInputModalities(m.Type, m.Capabilities)
		entry.Reasoning, entry.ToolUse = lmStudioReasoningAndToolUse(m.Capabilities)
		// Runner-reported taxonomy (advisory): quantization + total params,
		// fed into the lean coordinates overlay (config wins).
		entry.Quantization = lmStudioQuantization(m.Quantization)
		entry.Parameters = parseParamsString(m.ParamsString)
		out[m.Key] = entry
	}
	return out, nil
}

// parseParamsString parses LM Studio's params_string ("4B", "26B", "30.5B",
// "512M") into an absolute parameter count. Case-insensitive on the B/M
// suffix; decimals are honored. Returns 0 for empty/unparseable input —
// coordinates are advisory, so a bad value is simply dropped, never an error.
func parseParamsString(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0
	}
	var mult float64
	switch s[len(s)-1] {
	case 'B', 'b':
		mult = 1e9
	case 'M', 'm':
		mult = 1e6
	default:
		return 0
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s[:len(s)-1]), 64)
	if err != nil || n <= 0 {
		return 0
	}
	return uint64(n*mult + 0.5)
}

// lmStudioQuantization resolves the quantization name across the two shapes
// LM Studio has shipped on /api/v1/models:
//   - REST API v0 / older builds: a bare string ("Q4_K_M")
//   - newer v1 builds: an object {"name":"Q4_K_M","bits_per_weight":4}
//
// Absent or any other / malformed shape degrades to "" — taxonomy is advisory,
// so a bad value is simply dropped, never an error. (The soft-degrade only
// works because lmStudioModelEntry.Quantization is json.RawMessage; a typed
// string field made the object form fail the whole /api/v1/models parse.)
func lmStudioQuantization(raw json.RawMessage) string {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return ""
	}
	switch raw[0] {
	case '"':
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return ""
		}
		return s
	case '{':
		var obj struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &obj) != nil {
			return ""
		}
		return obj.Name
	}
	return ""
}

// lmStudioInputModalities resolves vision support across the schema
// variations LM Studio has shipped:
//   - capabilities as an object: {"vision": true, ...}
//   - capabilities as an array of strings: ["vision", "tool_use"]
//   - capabilities absent / unknown: fall back to type=="vlm"
//
// Bad-shape capabilities (anything that's neither object nor array of
// strings) silently degrades to text-only — discovery is best-effort.
func lmStudioInputModalities(modelType string, caps json.RawMessage) []string {
	textOnly := []string{"text"}
	withImage := []string{"text", "image"}

	caps = bytes.TrimSpace(caps)
	switch {
	case len(caps) == 0:
		// No capabilities block — rely on type only.
	case caps[0] == '{':
		var obj struct {
			Vision *bool `json:"vision"`
		}
		if err := json.Unmarshal(caps, &obj); err == nil && obj.Vision != nil && *obj.Vision {
			return withImage
		}
	case caps[0] == '[':
		var arr []string
		if err := json.Unmarshal(caps, &arr); err == nil {
			for _, c := range arr {
				if strings.EqualFold(c, "vision") {
					return withImage
				}
			}
		}
	}
	if strings.EqualFold(modelType, "vlm") {
		return withImage
	}
	return textOnly
}

// lmStudioReasoningAndToolUse resolves reasoning + tool-use capability
// from an LM Studio model's `capabilities` field, across the schema
// variations LM Studio has shipped:
//   - object: {"trained_for_tool_use":true,"reasoning":{"allowed_options":[...],"default":"high"}}
//     (also tolerated: a bare-bool "reasoning":true / "trained_for_tool_use":false)
//   - array of strings: ["reasoning","tool_use"]
//   - absent / unknown: returns (nil, nil)
//
// Both returns are pointers so "the runner said nothing" (nil) stays
// distinct from an explicit false / unsupported — the details merge
// falls back to operator config only on nil. Bad-shape capabilities
// (neither object nor array of strings, or malformed) degrade to
// (nil, nil); discovery is best-effort. In the object form the two
// fields are decoded INDEPENDENTLY: an unexpected shape on `reasoning`
// must not discard a valid `trained_for_tool_use` (and vice-versa), as a
// single shared Unmarshal would have on the first type error.
func lmStudioReasoningAndToolUse(caps json.RawMessage) (*DiscoveredReasoning, *bool) {
	caps = bytes.TrimSpace(caps)
	if len(caps) == 0 {
		return nil, nil
	}
	switch caps[0] {
	case '{':
		// Hold each field as raw bytes and parse separately, so a
		// malformed/unexpected shape on one leaves the other intact.
		var obj struct {
			TrainedForToolUse json.RawMessage `json:"trained_for_tool_use"`
			Reasoning         json.RawMessage `json:"reasoning"`
		}
		if err := json.Unmarshal(caps, &obj); err != nil {
			return nil, nil
		}
		return lmStudioReasoningFromJSON(obj.Reasoning), lmStudioBoolCap(obj.TrainedForToolUse)
	case '[':
		var arr []string
		if err := json.Unmarshal(caps, &arr); err != nil {
			return nil, nil
		}
		var reasoning *DiscoveredReasoning
		var toolUse *bool
		for _, c := range arr {
			switch {
			case strings.EqualFold(c, "reasoning"):
				reasoning = &DiscoveredReasoning{Supported: true}
			case strings.EqualFold(c, "tool_use"), strings.EqualFold(c, "trained_for_tool_use"):
				t := true
				toolUse = &t
			}
		}
		return reasoning, toolUse
	}
	return nil, nil
}

// lmStudioReasoningFromJSON interprets the object-form `capabilities.reasoning`
// value: an object {allowed_options,default} → supported with that taxonomy; a
// bare bool → supported/unsupported with no taxonomy (mirrors the array form's
// "reasoning" token); absent or any other / malformed shape → nil ("unknown").
func lmStudioReasoningFromJSON(raw json.RawMessage) *DiscoveredReasoning {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	switch raw[0] {
	case '{':
		var rs struct {
			AllowedOptions []string `json:"allowed_options"`
			Default        string   `json:"default"`
		}
		if json.Unmarshal(raw, &rs) != nil {
			return nil
		}
		return &DiscoveredReasoning{Supported: true, AllowedEfforts: rs.AllowedOptions, DefaultEffort: rs.Default}
	case 't', 'f':
		var b bool
		if json.Unmarshal(raw, &b) != nil {
			return nil
		}
		return &DiscoveredReasoning{Supported: b}
	}
	return nil
}

// lmStudioBoolCap decodes a JSON bool capability flag, soft-degrading any
// absent / non-bool / malformed shape to nil ("unknown") rather than false.
func lmStudioBoolCap(raw json.RawMessage) *bool {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}
	var b bool
	if json.Unmarshal(raw, &b) != nil {
		return nil
	}
	return &b
}
