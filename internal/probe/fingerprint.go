/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"

	"github.com/TxnLab/zerosignal/go/inject"
)

// fingerprint is the passive identification pass: find the API root that
// actually answers, then decide what runtime is behind it. Every signal is
// soft-fail — a backend that answers only /v1/models still gets identified as
// a generic OpenAI-compatible endpoint.
type fingerprint struct {
	Runtime Runtime
	Version string
	// ModelsBody is the /v1/models response from the resolved root, kept so
	// the caller doesn't re-fetch it.
	ModelsBody []byte
	// Props is llama-server's /props, when present.
	Props *llamaProps
	// OllamaModels is the /api/tags + /api/show result, when present.
	Ollama map[string]ollamaModel
	// TotalSlots is the runtime's own concurrency figure, when it publishes
	// one (llama.cpp). 0 = no signal.
	TotalSlots int
}

// knownGateways maps a vendor's host to its display name. Matching a gateway
// doesn't change the provider (they're all openai_passthrough) — it tells the
// wizard this is a paid third-party endpoint, so active probes cost money and
// pricing should come from the catalog rather than being invented.
//
// Keys match on DNS label boundaries (inject.HostMatchesDomain), never by
// substring, so a lookalike such as api.x.ai.attacker.example is not labelled
// xAI in the wizard or in doctor's evidence — the same rule the node's
// privacy gates apply to the same URL.
var knownGateways = map[string]string{
	"api.openai.com":                    "OpenAI",
	"api.x.ai":                          "xAI",
	"api.z.ai":                          "Z.AI",
	"api.moonshot.cn":                   "Moonshot",
	"api.moonshot.ai":                   "Moonshot",
	"openrouter.ai":                     "OpenRouter",
	"api.deepseek.com":                  "DeepSeek",
	"api.mistral.ai":                    "Mistral",
	"api.groq.com":                      "Groq",
	"api.together.xyz":                  "Together",
	"api.fireworks.ai":                  "Fireworks",
	"api.anthropic.com":                 "Anthropic",
	"generativelanguage.googleapis.com": "Google AI Studio",
}

// classifyHost names the hosted vendor behind a hostname, if it is one we
// know. Vertex AI's regional endpoints fold the region into the first label
// (us-central1-aiplatform.googleapis.com), so that form is a "-aiplatform"
// label suffix rather than a subdomain.
func classifyHost(host string) (runtime Runtime, vendor string, ok bool) {
	host = strings.ToLower(host)
	if inject.HostMatchesDomain(host, "aiplatform.googleapis.com") ||
		strings.HasSuffix(host, "-aiplatform.googleapis.com") {
		return RuntimeVertexAI, "", true
	}
	for domain, vendor := range knownGateways {
		if inject.HostMatchesDomain(host, domain) {
			if domain == "api.openai.com" {
				return RuntimeOpenAI, vendor, true
			}
			return RuntimeGateway, vendor, true
		}
	}
	return "", "", false
}

// resolveBase finds the API root that returns an OpenAI-shaped model list,
// trying the operator's answer first and then the standard version-segment
// corrections. Returns the working root and its /v1/models body.
//
// When nothing answers with a model list, the operator's own base is returned
// with the last result so the caller can report a real status/error rather
// than a bare "unreachable".
func resolveBase(ctx context.Context, t Target, rep *Report) (string, []byte, bool) {
	cands := baseCandidates(t.BaseURL)
	var lastURL string
	var last httpResult
	for _, cand := range cands {
		u := joinURL(cand, "/models")
		res := t.at("base.resolve").get(ctx, u)
		lastURL, last = u, res
		if res.ok() && modelListLooksOpenAI(res.Body) {
			rep.addEvidence(Evidence{
				Signal: "openai_models_list",
				URL:    u,
				Status: res.Status,
				Detail: fmt.Sprintf("OpenAI-shaped model list (%d bytes)", len(res.Body)),
			})
			if cand != strings.TrimRight(t.BaseURL, "/") {
				rep.addFinding(Finding{
					Severity: SeverityWarn,
					Summary:  "base_url corrected",
					Detail: fmt.Sprintf("%s did not serve an OpenAI model list; %s did",
						strings.TrimRight(t.BaseURL, "/"), cand),
					Hint: "llm.openai.base_url is the API ROOT — it must include the version segment (usually /v1). The generated config uses the corrected value.",
				})
			}
			return cand, res.Body, true
		}
		rep.addEvidence(Evidence{
			Signal: "openai_models_list",
			URL:    u,
			Status: res.Status,
			Err:    res.errText(),
		})
	}
	_ = lastURL
	rep.addFinding(Finding{
		Severity: SeverityError,
		Summary:  "no OpenAI-compatible model list found",
		Detail:   fmt.Sprintf("tried %s; last result: %s", strings.Join(cands, ", "), last.errText()),
		Hint:     "check the backend is running and that base_url points at its API root (e.g. http://127.0.0.1:8000/v1)",
	})
	return strings.TrimRight(t.BaseURL, "/"), nil, false
}

// identify runs the native-metadata signals in parallel against the host root
// and folds them into a fingerprint. Ordering of the checks below is by
// specificity: a runtime with a unique native endpoint (llama.cpp, LM Studio,
// Ollama) is identified by that endpoint; the rest fall back to model-list
// decorations and the hostname.
func identify(ctx context.Context, t Target, base string, modelsBody []byte, rep *Report) fingerprint {
	fp := fingerprint{Runtime: RuntimeUnknown, ModelsBody: modelsBody}
	root := hostRoot(base)
	if root == "" {
		root = base
	}

	type signal struct {
		name string
		url  string
		res  httpResult
	}
	names := []string{"props", "lmstudio_models", "kronk_models", "ollama_tags", "vllm_version", "sglang_model_info", "tgi_info"}
	paths := map[string]string{
		"props":             "/props",
		"lmstudio_models":   "/api/v1/models",
		"kronk_models":      "/kronk/models",
		"ollama_tags":       "/api/tags",
		"vllm_version":      "/version",
		"sglang_model_info": "/get_model_info",
		"tgi_info":          "/info",
	}
	// Kronk is the one runtime whose native surface hangs off its API root
	// rather than the host root, so it resolves against base. Joining it onto
	// the host root would drop any path prefix and miss a Kronk behind a
	// path-prefixing reverse proxy — and llm.KronkProvider resolves /kronk/*
	// off BaseURL, so the two must agree or the wizard fingerprints
	// openai_passthrough and writes a config whose ids carry no usable
	// provenance — dropped wholesale by the identity gate on a Kronk serving
	// bare file stems, or admitted on a guessed nonexistent repo on one serving
	// canonical "<org>/<file stem>" ids.
	atAPIRoot := map[string]bool{"kronk_models": true}
	results := make([]signal, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func(i int, name string) {
			defer wg.Done()
			from := root
			if atAPIRoot[name] {
				from = base
			}
			u := joinURL(from, paths[name])
			results[i] = signal{name: name, url: u, res: t.at("fingerprint."+name).get(ctx, u)}
		}(i, name)
	}
	wg.Wait()

	byName := map[string]signal{}
	for _, s := range results {
		byName[s.name] = s
		if s.res.ok() {
			rep.addEvidence(Evidence{Signal: s.name, URL: s.url, Status: s.res.Status,
				Detail: fmt.Sprintf("%d bytes", len(s.res.Body))})
		}
	}

	// llama.cpp: /props with a generation-settings block. This is also the
	// only runtime that tells us its own concurrency (total_slots).
	if s := byName["props"]; s.res.ok() {
		if props := parseLlamaProps(s.res.Body); props != nil && props.hasSignal() {
			fp.Runtime = RuntimeLlamaCpp
			fp.Props = props
			fp.TotalSlots = props.TotalSlots
			fp.Version = props.BuildInfo
			return fp
		}
	}

	// LM Studio: /api/v1/models with a `models[].key` array.
	if s := byName["lmstudio_models"]; s.res.ok() {
		var shaped struct {
			Models []struct {
				Key string `json:"key"`
			} `json:"models"`
		}
		if json.Unmarshal(s.res.Body, &shaped) == nil && len(shaped.Models) > 0 && shaped.Models[0].Key != "" {
			fp.Runtime = RuntimeLMStudio
			return fp
		}
	}

	// Kronk: <base>/kronk/models, an OpenAI-shaped envelope whose entries carry
	// the models-directory layout (owned_by + model_family) that the kronk
	// provider turns back into a HuggingFace ref.
	if s := byName["kronk_models"]; s.res.ok() && looksLikeKronkNativeList(s.res.Body) {
		fp.Runtime = RuntimeKronk
		return fp
	}

	// Ollama: /api/tags, then a per-model /api/show for the capability list.
	// Ollama's OpenAI-compatible surface is thinner than its native one, so
	// this is where its tool/vision/thinking flags come from.
	if s := byName["ollama_tags"]; s.res.ok() {
		if tags := parseOllamaTags(s.res.Body); len(tags) > 0 {
			fp.Runtime = RuntimeOllama
			fp.Ollama = fetchOllamaDetails(ctx, t, root, tags)
			if v := byName["vllm_version"]; v.res.ok() {
				fp.Version = parseVersionField(v.res.Body)
			}
			return fp
		}
	}

	// SGLang publishes /get_model_info; TGI publishes /info with a
	// model_id + version. Both are served through openai_passthrough.
	if s := byName["sglang_model_info"]; s.res.ok() {
		var shaped struct {
			ModelPath string `json:"model_path"`
		}
		if json.Unmarshal(s.res.Body, &shaped) == nil && shaped.ModelPath != "" {
			fp.Runtime = RuntimeSGLang
			return fp
		}
	}
	if s := byName["tgi_info"]; s.res.ok() {
		var shaped struct {
			ModelID string `json:"model_id"`
			Version string `json:"version"`
		}
		if json.Unmarshal(s.res.Body, &shaped) == nil && shaped.ModelID != "" {
			fp.Runtime = RuntimeTGI
			fp.Version = shaped.Version
			return fp
		}
	}

	// vLLM: /version, corroborated by max_model_len on the model entries.
	// (SGLang also decorates max_model_len, but it was caught above.)
	if s := byName["vllm_version"]; s.res.ok() {
		if v := parseVersionField(s.res.Body); v != "" {
			fp.Runtime = RuntimeVLLM
			fp.Version = v
			return fp
		}
	}
	if modelsCarryMaxModelLen(modelsBody) {
		fp.Runtime = RuntimeVLLM
		rep.addEvidence(Evidence{Signal: "max_model_len", URL: joinURL(base, "/models"),
			Detail: "model entries carry max_model_len (vLLM/SGLang runtime decoration)"})
		return fp
	}

	// Hosted vendors, by hostname. Vertex AI is special-cased: its OpenAI
	// surface is ADC-authenticated and the node has a dedicated provider for
	// it, so there is nothing useful to probe over a bearer token.
	if u, err := url.Parse(base); err == nil {
		if runtime, vendor, ok := classifyHost(u.Hostname()); ok {
			fp.Runtime = runtime
			if runtime == RuntimeVertexAI {
				return fp
			}
			fp.Version = vendor
			rep.addEvidence(Evidence{Signal: "known_host", URL: base, Detail: vendor})
			return fp
		}
	}

	// Reachable, OpenAI-shaped, unidentified. Treated as a gateway: the
	// conservative assumption is that it costs money and publishes nothing.
	if modelsBody != nil {
		fp.Runtime = RuntimeGateway
	}
	return fp
}

// kronkNativeKeys are fields Kronk's native model list carries that an OpenAI
// /v1/models entry never does. PRESENCE is the signal, not the value: a GGUF
// dropped straight into the models root reports model_family "" and
// has_projection false, and that install is still a Kronk.
var kronkNativeKeys = []string{"model_family", "has_projection", "validated"}

// looksLikeKronkNativeList reports whether a 2xx from <base>/kronk/models is
// really Kronk's native list rather than something else answering that path.
//
// An OpenAI-shaped envelope with a non-empty id is NOT enough on its own, and
// the difference is not academic: any gateway or reverse proxy that resolves an
// unrecognized suffix under the API root to its own model list answers here with
// a body that passes that test. Fingerprinting it as Kronk makes the wizard
// write `provider: kronk` for a backend serving none of the native surface —
// every model then reaches the identity gate with no source and is dropped
// wholesale, the "config that loads and serves nothing" outcome this path exists
// to prevent. So key on a field only Kronk's list has.
func looksLikeKronkNativeList(body []byte) bool {
	var shaped struct {
		Data []map[string]json.RawMessage `json:"data"`
	}
	if json.Unmarshal(body, &shaped) != nil || len(shaped.Data) == 0 {
		return false
	}
	var id string
	if raw, ok := shaped.Data[0]["id"]; !ok || json.Unmarshal(raw, &id) != nil || id == "" {
		return false
	}
	for _, entry := range shaped.Data {
		for _, key := range kronkNativeKeys {
			if _, ok := entry[key]; ok {
				return true
			}
		}
	}
	return false
}

// parseVersionField reads {"version": "..."} — vLLM's /version shape, also
// used by several other runtimes.
func parseVersionField(body []byte) string {
	var shaped struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return ""
	}
	return shaped.Version
}

// modelsCarryMaxModelLen reports whether any /v1/models entry has the
// max_model_len decoration vLLM and SGLang add.
func modelsCarryMaxModelLen(body []byte) bool {
	var shaped struct {
		Data []struct {
			MaxModelLen uint64 `json:"max_model_len"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return false
	}
	for _, m := range shaped.Data {
		if m.MaxModelLen > 0 {
			return true
		}
	}
	return false
}

// llamaProps is the subset of llama-server's /props the probe reads. It
// mirrors llm.llamaCppProps plus total_slots (the concurrency signal, which
// the serving path has no use for but the wizard does) and build_info.
type llamaProps struct {
	Modalities *struct {
		Vision bool `json:"vision"`
		Audio  bool `json:"audio"`
	} `json:"modalities,omitempty"`
	DefaultGenerationSettings *struct {
		NCtx uint64 `json:"n_ctx"`
	} `json:"default_generation_settings,omitempty"`
	TotalSlots int    `json:"total_slots"`
	BuildInfo  string `json:"build_info"`
	ModelPath  string `json:"model_path"`
}

// hasSignal distinguishes a real llama-server /props from an unrelated 200
// (a catch-all reverse proxy, an SPA index). At least one llama-specific
// field must be populated.
func (p *llamaProps) hasSignal() bool {
	if p == nil {
		return false
	}
	return p.DefaultGenerationSettings != nil || p.TotalSlots > 0 || p.BuildInfo != "" || p.ModelPath != ""
}

func (p *llamaProps) contextWindow() uint64 {
	if p == nil || p.DefaultGenerationSettings == nil {
		return 0
	}
	return p.DefaultGenerationSettings.NCtx
}

func parseLlamaProps(body []byte) *llamaProps {
	var p llamaProps
	if json.Unmarshal(body, &p) != nil {
		return nil
	}
	return &p
}

// ollamaModel is the fold of Ollama's /api/tags entry and its /api/show
// detail. Ollama is the one self-hosted runtime that publishes a capability
// list, so it needs no active probing to fill tool_use / vision.
type ollamaModel struct {
	Name          string
	Capabilities  []string
	ParameterSize string
	Quantization  string
	Family        string
	ContextLength uint64
}

func (m ollamaModel) has(cap string) bool {
	for _, c := range m.Capabilities {
		if strings.EqualFold(c, cap) {
			return true
		}
	}
	return false
}

func parseOllamaTags(body []byte) []string {
	var shaped struct {
		Models []struct {
			Model string `json:"model"`
			Name  string `json:"name"`
		} `json:"models"`
	}
	if json.Unmarshal(body, &shaped) != nil {
		return nil
	}
	var out []string
	for _, m := range shaped.Models {
		name := m.Model
		if name == "" {
			name = m.Name
		}
		if name != "" {
			out = append(out, name)
		}
	}
	return out
}

// fetchOllamaDetails issues one /api/show per model, in parallel. A failure
// on any single model leaves that entry with just its name — the OpenAI
// passthrough still serves it, we just know less about it.
func fetchOllamaDetails(ctx context.Context, t Target, root string, names []string) map[string]ollamaModel {
	out := make(map[string]ollamaModel, len(names))
	var mu sync.Mutex
	var wg sync.WaitGroup
	// Bound the /api/show fan-out (see maxDiscoveryConcurrency) so a host
	// serving many models doesn't open one connection per model at once.
	sem := make(chan struct{}, maxDiscoveryConcurrency)
	for _, name := range names {
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()
			body, _ := json.Marshal(map[string]string{"model": name})
			res := t.at("fingerprint.ollama_show").post(ctx, joinURL(root, "/api/show"), body)
			m := ollamaModel{Name: name}
			if res.ok() {
				m = parseOllamaShow(name, res.Body)
			}
			mu.Lock()
			out[name] = m
			mu.Unlock()
		}(name)
	}
	wg.Wait()
	return out
}

// parseOllamaShow reads /api/show. `model_info` is a flat map whose context
// key is architecture-prefixed ("llama.context_length", "qwen2.context_length"),
// so it's found by suffix rather than by an exact key.
func parseOllamaShow(name string, body []byte) ollamaModel {
	var shaped struct {
		Capabilities []string `json:"capabilities"`
		Details      struct {
			Family            string `json:"family"`
			ParameterSize     string `json:"parameter_size"`
			QuantizationLevel string `json:"quantization_level"`
		} `json:"details"`
		ModelInfo map[string]json.RawMessage `json:"model_info"`
	}
	m := ollamaModel{Name: name}
	if json.Unmarshal(body, &shaped) != nil {
		return m
	}
	m.Capabilities = shaped.Capabilities
	m.Family = shaped.Details.Family
	m.ParameterSize = shaped.Details.ParameterSize
	m.Quantization = shaped.Details.QuantizationLevel
	for k, v := range shaped.ModelInfo {
		if !strings.HasSuffix(k, ".context_length") {
			continue
		}
		var n uint64
		if json.Unmarshal(v, &n) == nil && n > 0 {
			m.ContextLength = n
			break
		}
	}
	return m
}
