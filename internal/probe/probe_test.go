/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
)

// offlineOpts is the default test configuration: no catalog fetch, no
// HuggingFace, no on-disk cache — so a test never touches the network beyond
// its own httptest server.
func offlineOpts(mode Mode) Options {
	return Options{Mode: mode, Offline: true}
}

func interrogateT(t *testing.T, base string, o Options) *Report {
	t.Helper()
	rep, err := Interrogate(context.Background(), Target{BaseURL: base}, o, nil)
	if err != nil {
		t.Fatalf("Interrogate: %v", err)
	}
	return rep
}

// TestActiveProbes_DuplicateModelsDeduped guards the fix for the concurrent
// map-write crash: two identical --models ids resolve to the SAME *Model
// (Report.Model returns &r.Models[i]), so probing it from two goroutines raced
// its origin map — a fatal "concurrent map writes". Run under -race, the old
// code trips; the dedup in activeProbeTargets collapses them to one target.
func TestActiveProbes_DuplicateModelsDeduped(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	o := Options{Mode: ModeFull, Offline: true, Models: []string{"m", "m", "m"}}
	rep := interrogateT(t, f.URL(), o)
	if rep.Model("m") == nil {
		t.Fatalf("model m not probed; got %+v", rep.Models)
	}
}

func TestFingerprint_VLLM(t *testing.T) {
	f := vLLMBackend(t, "Qwen/Qwen2.5-7B-Instruct", 32768)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeVLLM {
		t.Errorf("runtime = %q, want %q", rep.Runtime, RuntimeVLLM)
	}
	if rep.Provider != "openai_passthrough" {
		t.Errorf("provider = %q, want openai_passthrough", rep.Provider)
	}
	if rep.Version != "0.11.0" {
		t.Errorf("version = %q, want 0.11.0", rep.Version)
	}
	m := rep.Model("Qwen/Qwen2.5-7B-Instruct")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	// max_model_len is the RUNTIME ceiling, which must win over any catalog
	// claim about the model's trained window.
	if m.ContextWindow != 32768 {
		t.Errorf("context window = %d, want 32768", m.ContextWindow)
	}
	if got := m.origin("context_window"); got != OriginRunner {
		t.Errorf("context_window origin = %q, want %q", got, OriginRunner)
	}
}

func TestFingerprint_LlamaCpp(t *testing.T) {
	f := llamaCppBackend(t, "qwen2.5-7b-instruct-q4_k_m", 8192, 4, true)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeLlamaCpp {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeLlamaCpp)
	}
	if rep.Provider != "llamacpp" {
		t.Errorf("provider = %q, want llamacpp", rep.Provider)
	}
	// The wizard's concurrency suggestion comes from the runtime's own slot
	// count, so admission capacity matches inference capacity.
	if rep.SuggestedMaxActiveTickets != 4 {
		t.Errorf("suggested max_active_tickets = %d, want 4", rep.SuggestedMaxActiveTickets)
	}
	m := rep.Model("qwen2.5-7b-instruct-q4_k_m")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	// /props.n_ctx (the loaded window) must beat meta.n_ctx_train.
	if m.ContextWindow != 8192 {
		t.Errorf("context window = %d, want 8192 (from /props, not n_ctx_train)", m.ContextWindow)
	}
	if !hasString(m.InputModalities, "image") {
		t.Errorf("input modalities = %v, want image (props.modalities.vision is true)", m.InputModalities)
	}
	// llama-server has no /v1/responses, so the emulation must be on even
	// though passive mode never probed the endpoint.
	if !rep.TranslateResponsesToChat() {
		t.Error("translate_responses_to_chat = false, want true for llamacpp")
	}
}

// Kronk must fingerprint as its own runtime, not openai_passthrough. Getting it
// wrong is worse than losing metadata: neither shape of its ids names the repo
// it serves, so the generated config would serve nothing once the identity gate
// ran (bare stems up to v1.31.3) or would name a repo that does not exist
// (canonical "<org>/<file stem>" from v1.31.4 — the repo is model_family).
func TestFingerprint_Kronk(t *testing.T) {
	f := kronkBackend(t, "Qwen3-8B-Q8_0", "unsloth", "Qwen3-8B-GGUF", 32768, 8)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeKronk {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeKronk)
	}
	if rep.Provider != "kronk" {
		t.Errorf("provider = %q, want kronk", rep.Provider)
	}
	m := rep.Model("Qwen3-8B-Q8_0")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	if m.ContextWindow != 32768 {
		t.Errorf("context window = %d, want 32768 (from the per-model detail)", m.ContextWindow)
	}
	// Kronk serves /v1/responses natively.
	if rep.TranslateResponsesToChat() {
		t.Error("translate_responses_to_chat = true, want false for kronk")
	}
	// Discovery must carry the ref reconstructed from the models-directory
	// layout; ResolveIdentity (wizard-level) then turns it into a `source:`.
	if m.Source != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("source = %q, want the ref reconstructed from the models-directory layout", m.Source)
	}
	if got := m.origin("source"); got != OriginRunner {
		t.Errorf("source origin = %q, want %q", got, OriginRunner)
	}
	// The wizard sizes zs.max_active_tickets off this; a node that admits more
	// than the backend will bills the payer for a refusal it caused itself.
	if m.MaxConcurrency != 8 {
		t.Errorf("max concurrency = %d, want 8 (from the per-model detail)", m.MaxConcurrency)
	}
	if got := m.origin("max_concurrency"); got != OriginRunner {
		t.Errorf("max_concurrency origin = %q, want %q", got, OriginRunner)
	}
}

// Everything the wizard reads off Kronk has to survive the v1.31.4 id
// canonicalization, and none of it is visible from the id: the source comes from
// the models-directory layout, the window and capacity from the per-model
// detail, all three keyed by whatever the model lists reported. The failure this
// pins was silent — the models kept being discovered, just stripped of the
// metadata the generated config is built from.
func TestFingerprint_Kronk_CanonicalIDs(t *testing.T) {
	f := kronkCanonicalBackend(t, "Qwen3-8B-Q8_0", "unsloth", "Qwen3-8B-GGUF", 32768, 8)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeKronk {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeKronk)
	}
	m := rep.Model("unsloth/Qwen3-8B-Q8_0")
	if m == nil {
		t.Fatalf("model not discovered under its canonical id; got %+v", rep.Models)
	}
	// The repo is model_family, so the canonical id is NOT the answer here even
	// though it looks like one — that is the whole reason this provider exists.
	if m.Source != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("source = %q, want the ref reconstructed from the models-directory layout", m.Source)
	}
	if got := m.origin("source"); got != OriginRunner {
		t.Errorf("source origin = %q, want %q", got, OriginRunner)
	}
	if m.ContextWindow != 32768 {
		t.Errorf("context window = %d, want 32768 (from the per-model detail)", m.ContextWindow)
	}
	if m.MaxConcurrency != 8 {
		t.Errorf("max concurrency = %d, want 8 (from the per-model detail)", m.MaxConcurrency)
	}
}

// A Kronk predating the concurrency keys must leave the field at zero rather
// than have a number invented for it — 0 is what the wizard reads as "no
// signal, keep the operator's own cap".
func TestFingerprint_Kronk_NoConcurrencySignal(t *testing.T) {
	f := kronkBackend(t, "Qwen3-8B-Q8_0", "unsloth", "Qwen3-8B-GGUF", 32768, 0)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	m := rep.Model("Qwen3-8B-Q8_0")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	if m.MaxConcurrency != 0 {
		t.Errorf("max concurrency = %d, want 0", m.MaxConcurrency)
	}
	if got := m.origin("max_concurrency"); got != "" {
		t.Errorf("max_concurrency origin = %q, want no recorded origin", got)
	}
	// The rest of the detail must still land — the two fields are independent.
	if m.ContextWindow != 32768 {
		t.Errorf("context window = %d, want 32768", m.ContextWindow)
	}
}

// Kronk's native surface hangs off its API root, not the host root, so a Kronk
// reached through a path-prefixing reverse proxy must still fingerprint. Probing
// it at the host root would drop the prefix and 404 — and since llm.KronkProvider
// resolves /kronk/* off base_url, the wizard would write provider:
// openai_passthrough for a backend the node can in fact read, leaving every
// bare-file-stem id to be dropped by the identity gate.
func TestFingerprint_Kronk_BehindPathPrefix(t *testing.T) {
	f := kronkBackend(t, "Qwen3-8B-Q8_0", "unsloth", "Qwen3-8B-GGUF", 32768, 8)
	f.apiRoot = "/gateway/v1"
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeKronk {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeKronk)
	}
	m := rep.Model("Qwen3-8B-Q8_0")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	if m.Source != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("source = %q, want the ref reconstructed from the models-directory layout", m.Source)
	}
	if m.ContextWindow != 32768 {
		t.Errorf("context window = %d, want 32768", m.ContextWindow)
	}
}

// A gateway that resolves any unrecognized suffix under its API root to its own
// model list answers <base>/kronk/models with a perfectly OpenAI-shaped body.
// Calling that Kronk is worse than calling it nothing: the wizard would write
// provider: kronk for a backend with no native surface, and every model would
// then reach the identity gate sourceless and be dropped wholesale.
func TestFingerprint_Kronk_NotAnOpenAIListAtTheSamePath(t *testing.T) {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": "gpt-4o", "object": "model", "owned_by": "openai"}}
	// Same body the OpenAI surface serves — no field only Kronk's list carries.
	f.kronkModels = map[string]any{"object": "list", "data": []any{
		map[string]any{"id": "gpt-4o", "object": "model", "owned_by": "openai"},
	}}

	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))
	if rep.Runtime == RuntimeKronk {
		t.Fatalf("runtime = %q; an OpenAI-shaped list at /kronk/models must not pass for Kronk", rep.Runtime)
	}
}

// The counterpart: a Kronk whose models all sit in the models root reports
// model_family "" and has_projection false, and must still fingerprint. The
// marker is the field's PRESENCE, never its value.
func TestFingerprint_Kronk_LayoutlessInstallStillIdentified(t *testing.T) {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": "Qwen3-8B-Q8_0", "object": "model"}}
	f.kronkModels = map[string]any{"object": "list", "data": []any{
		map[string]any{"id": "Qwen3-8B-Q8_0", "object": "model",
			"owned_by": "", "model_family": "", "has_projection": false},
	}}

	if rep := interrogateT(t, f.URL(), offlineOpts(ModePassive)); rep.Runtime != RuntimeKronk {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeKronk)
	}
}

// A bare GGUF file stem is not an org/model pair and is not whitelisted, so
// without the runner's ref the gate drops it — and offline there is no Hub
// lookup to fall back on. This is the case that makes a Kronk node serve
// nothing under a plain passthrough.
func TestResolveIdentity_UsesRunnerReportedSource(t *testing.T) {
	rep := &Report{Models: []Model{
		{ID: "Qwen3-8B-Q8_0", Source: "hf:unsloth/Qwen3-8B-GGUF@main"},
		{ID: "orphan-Q8_0"},
	}}
	ResolveIdentity(t.Context(), rep, nil, true /* offline */, nil)

	m := rep.Model("Qwen3-8B-Q8_0")
	if m.Provenance != ProvenanceSource {
		t.Errorf("provenance = %q, want %q", m.Provenance, ProvenanceSource)
	}
	if m.Source != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("source = %q, want it preserved", m.Source)
	}
	// The model the runner said nothing about still fails, loudly.
	if got := rep.Model("orphan-Q8_0"); got.Provenance != ProvenanceFails {
		t.Errorf("orphan provenance = %q, want %q", got.Provenance, ProvenanceFails)
	}
}

// A runtime id containing a slash is not automatically an org/model pair —
// Kronk's profile/extension ids are "<file stem>/<profile>". Treating one as a
// derivation would suppress the `source:` line and leave config.Load to infer
// "hf:<file stem>/<profile>", a well-formed ref naming a repo that does not
// exist: it passes the gate and buckets the model away from its peers. The
// runner's ref is exact, so it has to outrank the id-shape guess.
func TestResolveIdentity_RunnerSourceBeatsSlashedIDShape(t *testing.T) {
	rep := &Report{Models: []Model{
		{ID: "Qwen3-8B-Q8_0/FMC", Source: "hf:unsloth/Qwen3-8B-GGUF@main"},
	}}
	ResolveIdentity(t.Context(), rep, nil, true /* offline */, nil)

	m := rep.Model("Qwen3-8B-Q8_0/FMC")
	if m.Provenance != ProvenanceSource {
		t.Errorf("provenance = %q, want %q — the id-shape derivation must not win here",
			m.Provenance, ProvenanceSource)
	}
	// ProvenanceDerived emits no `source:`, which is what would leave the bogus
	// load-time inference in charge; ProvenanceSource writes the real ref.
	if m.Source != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("source = %q, want the runner's ref preserved", m.Source)
	}
}

// The id-shape derivation is still correct where nothing contradicts it: an
// org/model id on a runtime that reports no source of its own emits no
// redundant `source:`, since config.Load derives the identical value.
func TestResolveIdentity_OrgModelPairStaysDerivedWithoutARunnerSource(t *testing.T) {
	rep := &Report{Models: []Model{{ID: "google/gemma-3-27b"}}}
	ResolveIdentity(t.Context(), rep, nil, true, nil)

	if got := rep.Model("google/gemma-3-27b"); got.Provenance != ProvenanceDerived {
		t.Errorf("provenance = %q, want %q", got.Provenance, ProvenanceDerived)
	}
}

// An operator's declared source outranks the runner's.
func TestResolveIdentity_ConfigSourceBeatsRunner(t *testing.T) {
	rep := &Report{Models: []Model{{ID: "Qwen3-8B-Q8_0", Source: "hf:unsloth/Qwen3-8B-GGUF@main"}}}
	ResolveIdentity(t.Context(), rep, map[string]string{"Qwen3-8B-Q8_0": "hf:Qwen/Qwen3-8B"}, true, nil)

	m := rep.Model("Qwen3-8B-Q8_0")
	if m.Source != "hf:Qwen/Qwen3-8B" {
		t.Errorf("source = %q, want the operator-declared ref to win", m.Source)
	}
	if got := m.origin("source"); got != OriginConfig {
		t.Errorf("source origin = %q, want %q", got, OriginConfig)
	}
}

func TestFingerprint_LMStudio(t *testing.T) {
	f := lmStudioBackend(t, "qwen2.5-7b-instruct", 16384)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeLMStudio {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeLMStudio)
	}
	if rep.Provider != "lmstudio" {
		t.Errorf("provider = %q, want lmstudio", rep.Provider)
	}
	m := rep.Model("qwen2.5-7b-instruct")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	if m.ContextWindow != 16384 {
		t.Errorf("context window = %d, want 16384", m.ContextWindow)
	}
	if m.Quantization != "Q4_K_M" {
		t.Errorf("quantization = %q, want Q4_K_M", m.Quantization)
	}
}

func TestFingerprint_Ollama(t *testing.T) {
	f := ollamaBackend(t, "qwen3:8b", []string{"completion", "tools", "thinking"}, 40960)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.Runtime != RuntimeOllama {
		t.Fatalf("runtime = %q, want %q", rep.Runtime, RuntimeOllama)
	}
	// Ollama has no dedicated node provider — it is served as a passthrough.
	if rep.Provider != "openai_passthrough" {
		t.Errorf("provider = %q, want openai_passthrough", rep.Provider)
	}
	m := rep.Model("qwen3:8b")
	if m == nil {
		t.Fatalf("model not discovered; got %+v", rep.Models)
	}
	// Ollama's native capability list fills tool use / reasoning / modalities
	// with no active probing at all.
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("tool_use = %v, want true (capabilities include \"tools\")", m.ToolUse)
	}
	if m.Reasoning == nil || !m.Reasoning.Supported {
		t.Errorf("reasoning = %v, want supported (capabilities include \"thinking\")", m.Reasoning)
	}
	if hasString(m.InputModalities, "image") {
		t.Errorf("input modalities = %v, want text-only (no \"vision\" capability)", m.InputModalities)
	}
	if m.ContextWindow != 40960 {
		t.Errorf("context window = %d, want 40960 (from model_info suffix key)", m.ContextWindow)
	}
}

// TestResolveBase_MissingVersionSegment covers the classic misconfiguration
// config.warnIfBaseURLLacksAPIPath only warns about at startup: the operator
// gives the bare host and every upstream call would 404.
func TestResolveBase_MissingVersionSegment(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	rep := interrogateT(t, f.HostURL(), offlineOpts(ModePassive))

	want := f.HostURL() + "/v1"
	if rep.ResolvedBase != want {
		t.Errorf("resolved base = %q, want %q", rep.ResolvedBase, want)
	}
	if !hasFinding(rep, "base_url corrected") {
		t.Errorf("expected a base_url-corrected finding, got %+v", rep.Findings)
	}
}

// TestResolveBase_NonV1Root is the z.ai case: the API root is not /v1 and the
// operator supplies it in full. Nothing should be "corrected".
func TestResolveBase_NonV1Root(t *testing.T) {
	f := newFakeBackend(t)
	f.apiRoot = "/api/paas/v4"
	f.models = []map[string]any{{"id": "glm-4.6", "object": "model"}}

	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))
	if rep.ResolvedBase != f.URL() {
		t.Errorf("resolved base = %q, want %q", rep.ResolvedBase, f.URL())
	}
	if hasFinding(rep, "base_url corrected") {
		t.Error("an explicitly-correct non-/v1 root must not be reported as corrected")
	}
}

func TestResolveBase_Unreachable(t *testing.T) {
	// A port nothing listens on: the report must carry an error finding
	// rather than an error return, so the wizard can show what it tried.
	rep := interrogateT(t, "http://127.0.0.1:1/v1", offlineOpts(ModePassive))
	if !rep.HasErrors() {
		t.Fatalf("expected an error-severity finding, got %+v", rep.Findings)
	}
	if rep.Runtime != RuntimeUnknown {
		t.Errorf("runtime = %q, want unknown", rep.Runtime)
	}
}

// --- endpoint matrix -------------------------------------------------------

func TestEndpoints_NoNativeResponses(t *testing.T) {
	f := vLLMBackend(t, "m", 4096) // hasResponses defaults false
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Endpoints.Responses.OK {
		t.Error("responses reported OK against a backend that 404s it")
	}
	if !rep.TranslateResponsesToChat() {
		t.Error("translate_responses_to_chat = false, want true when /responses 404s")
	}
	if !hasFinding(rep, "no native /v1/responses") {
		t.Errorf("expected a no-native-responses finding, got %+v", rep.Findings)
	}
}

func TestEndpoints_NativeResponses(t *testing.T) {
	f := lmStudioBackend(t, "m", 4096) // hasResponses = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if !rep.Endpoints.Responses.OK {
		t.Fatalf("responses not OK: %+v", rep.Endpoints.Responses)
	}
	if rep.TranslateResponsesToChat() {
		t.Error("translate_responses_to_chat = true against a native /responses backend")
	}
	if !rep.Endpoints.ResponsesStream.OK {
		t.Errorf("responses streaming not OK: %+v", rep.Endpoints.ResponsesStream)
	}
}

func TestEndpoints_StreamUsageReported(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Endpoints.StreamUsage == nil || !*rep.Endpoints.StreamUsage {
		t.Errorf("stream usage = %v, want true", rep.Endpoints.StreamUsage)
	}
	if rep.Endpoints.ChatStreamDone == nil || !*rep.Endpoints.ChatStreamDone {
		t.Errorf("chat stream [DONE] = %v, want true", rep.Endpoints.ChatStreamDone)
	}
	if !rep.ReportsUsableStreamUsage() {
		t.Error("usable stream usage = false against a backend that reports usage")
	}
}

// A backend that 400s on stream_options is one the node's startup usage gate
// will reject — the node forces the field unconditionally and refuses to boot
// against a backend that can't report usage. The wizard flags it as unusable.
func TestEndpoints_StreamOptionsRejected(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectStreamOptions = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Endpoints.StreamOptionsAccepted == nil || *rep.Endpoints.StreamOptionsAccepted {
		t.Errorf("stream_options accepted = %v, want false", rep.Endpoints.StreamOptionsAccepted)
	}
	if rep.ReportsUsableStreamUsage() {
		t.Error("reported usable stream usage against a backend that rejects stream_options")
	}
	if !hasFinding(rep, "rejected stream_options") {
		t.Errorf("expected a boot-gate finding, got %+v", rep.Findings)
	}
}

// Accepting stream_options but never sending usage means the node's startup
// usage gate will reject the backend (it can't bill streaming work).
func TestEndpoints_StreamOmitsUsage(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.streamOmitsUsage = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Endpoints.StreamUsage == nil || *rep.Endpoints.StreamUsage {
		t.Errorf("stream usage = %v, want false", rep.Endpoints.StreamUsage)
	}
	if rep.ReportsUsableStreamUsage() {
		t.Error("reported usable stream usage against a backend that reports none")
	}
	if !hasFinding(rep, "no usage object") {
		t.Errorf("expected a boot-gate finding, got %+v", rep.Findings)
	}
}

// A backend that lists models but rejects every chat call (the classic bad
// API key) must fail loudly and stop — every downstream probe would just
// repeat the same rejection, and no config generated from it would work.
func TestEndpoints_ChatFailureStopsProbing(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.chatFails = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if !hasFinding(rep, "POST /chat/completions failed") {
		t.Fatalf("expected a chat-failure finding, got %+v", rep.Findings)
	}
	if !rep.HasErrors() {
		t.Error("a backend that cannot serve chat must produce an error-severity finding")
	}
	// Exactly one chat attempt: the streaming, responses, and per-model
	// probes must all be skipped.
	if n := f.callCount("/v1/chat/completions"); n != 1 {
		t.Errorf("%d chat requests sent, want 1 — probing should stop at the first failure", n)
	}
	if rep.Endpoints.Responses.Probed {
		t.Error("/responses was probed after chat completions failed")
	}
}

// --- capability probes -----------------------------------------------------

// The headline case: the model card says tool-capable, but THIS deployment
// rejects tools. The probe verdict must win, and the finding must name the
// serving flag rather than blaming the model.
func TestCapability_ToolsRejectedByDeployment(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectTools = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolUse == nil || *m.ToolUse {
		t.Fatalf("tool_use = %v, want false", m.ToolUse)
	}
	if got := m.origin("tool_use"); got != OriginProbe {
		t.Errorf("tool_use origin = %q, want %q", got, OriginProbe)
	}
	if !hasFinding(rep, "backend rejected tool calling") {
		t.Errorf("expected a tool-rejection finding, got %+v", rep.Findings)
	}
	if !hasHint(rep, "--enable-auto-tool-choice") {
		t.Error("the tool-rejection finding should point at the vLLM serving flag")
	}
}

// A transient overload during the tool probe must be retried, not read as
// "this deployment can't tool-call" — the failure mode that would bake a
// wrong tool_use: false into the config.
func TestCapability_TransientNotTreatedAsNegative(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolTransientBudget = 1 // first tool request 503s, retry succeeds
	f.toolCallInResponse = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("tool_use = %v, want true — a transient 503 must be retried, not read as a negative", m.ToolUse)
	}
}

// An HTTP 500 (HTML error page) during the tool probe — LM Studio's behavior
// when a model chokes on a forced tool call — must NOT be read as
// "tool_use: false". This is the exact real-world case: gemma supports tools
// but LM Studio 500'd the forced-tool probe.
func TestCapability_ServerErrorNotTreatedAsToolRejection(t *testing.T) {
	f := vLLMBackend(t, "org/gemma", 4096)
	f.toolHTML500 = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("org/gemma")
	if m == nil {
		t.Fatal("model missing")
	}
	// The probe must not have claimed tool_use at all — leaving it nil so the
	// catalog / runner (or a hand edit) decides, rather than a wrong false.
	if m.ToolUse != nil && !*m.ToolUse {
		t.Errorf("tool_use = false from an HTTP 500 — a server error must not be a capability verdict")
	}
	if m.origin("tool_use") == OriginProbe {
		t.Errorf("tool_use was claimed at probe origin from a server error: %v", m.ToolUse)
	}
	// And no scary HTML should have leaked into a finding.
	for _, fd := range rep.Findings {
		if strings.Contains(fd.Detail, "DOCTYPE") || strings.Contains(fd.Detail, "<html") {
			t.Errorf("an HTML error page leaked into a finding: %q", fd.Detail)
		}
	}

	// Withholding the verdict is right; withholding it SILENTLY is not. A nil
	// ToolsAccepted also means "never probed", so without a recorded reason the
	// model renders with no tool rows and the Responses A/B skips itself citing
	// a rejection nothing observed.
	if m.ToolsAccepted != nil {
		t.Errorf("tools_accepted = %v, want nil — a 500 is not a verdict", *m.ToolsAccepted)
	}
	if m.ToolUseUndetermined == "" {
		t.Error("no reason recorded for the missing verdict — this is indistinguishable from never probing the model")
	}
	if strings.Contains(m.ToolUseUndetermined, "DOCTYPE") || strings.Contains(m.ToolUseUndetermined, "<html") {
		t.Errorf("HTML error page leaked into the reason: %q", m.ToolUseUndetermined)
	}
	if !strings.Contains(m.ToolUseUndetermined, "500") {
		t.Errorf("reason = %q, want it to name the status the probe actually got", m.ToolUseUndetermined)
	}
}

// The A/B's skip note is read as a diagnosis, so it has to name the right one.
// "No probed model accepted tool calls" was printed even when the tool probe
// never got an answer — which reads as a backend that refuses tools and sends
// the operator to fix tool calling nothing observed failing.
func TestABSkipFinding_DistinguishesUndeterminedFromRejected(t *testing.T) {
	rejected := &Report{Models: []Model{{ID: "m", ToolsAccepted: boolPtr(false)}}}
	if f := abSkipFinding(rejected, ""); !strings.Contains(f.Hint, "fix tool calling") {
		t.Errorf("hint = %q — an observed rejection is exactly when that instruction belongs", f.Hint)
	}

	undetermined := &Report{Models: []Model{{ID: "m", ToolUseUndetermined: "HTTP 500"}}}
	f := abSkipFinding(undetermined, "")
	if strings.Contains(f.Hint, "fix tool calling") {
		t.Errorf("hint = %q — blames tool calling for a probe that got no answer", f.Hint)
	}
	if !strings.Contains(f.Detail, "ESTABLISHED") {
		t.Errorf("detail = %q, want it to say no verdict was reached rather than asserting a rejection", f.Detail)
	}

	// A named --ab-model that was never probed is a third case, and neither of
	// the above answers it.
	missing := abSkipFinding(&Report{Models: []Model{{ID: "m"}}}, "other")
	if !strings.Contains(missing.Detail, "other") {
		t.Errorf("detail = %q, want it to name the model that wasn't probed", missing.Detail)
	}
}

// An embedding model must be flagged and never chat-probed: a plain completion
// against it fails with a server error, and the node can't serve embeddings
// anyway.
func TestCapability_EmbeddingModelExcluded(t *testing.T) {
	// A working chat model alongside a mystery model that server-errors on
	// every completion (an embedding model reached via a non-embedding id, so
	// only the basic-chat probe — not the id heuristic — can catch it).
	f := newFakeBackend(t)
	f.models = []map[string]any{
		{"id": "org/chat-model", "object": "model", "max_model_len": 8192},
		{"id": "org/mystery-model", "object": "model", "max_model_len": 4096},
	}
	f.chatServerErrorFor = "org/mystery-model"
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("org/mystery-model")
	if m == nil {
		t.Fatal("model missing")
	}
	if !m.Embedding {
		t.Error("a model that server-errors on a basic completion should be flagged non-chat")
	}
	// No chat-capability verdicts should have been recorded from the failing
	// probes.
	if m.ToolUse != nil || m.Reasoning != nil {
		t.Errorf("capability verdicts recorded for a non-chat model: tools=%v reasoning=%v", m.ToolUse, m.Reasoning)
	}
	// The healthy model must be unaffected.
	if good := rep.Model("org/chat-model"); good == nil || good.Embedding {
		t.Errorf("the healthy chat model was wrongly flagged: %+v", good)
	}
}

// The id heuristic flags obvious embedding models before any probing, so
// passive mode excludes them too.
func TestEmbeddingIDHeuristic(t *testing.T) {
	embed := []string{
		"text-embedding-nomic-embed-text-v1.5",
		"nomic-ai/nomic-embed-text-v1.5",
		"BAAI/bge-large-en-v1.5",
		"intfloat/e5-mistral-7b-instruct",
		"jinaai/jina-embeddings-v3",
		"mixedbread-ai/mxbai-rerank-large",
	}
	for _, id := range embed {
		if !isEmbeddingID(id) {
			t.Errorf("isEmbeddingID(%q) = false, want true", id)
		}
	}
	chat := []string{"Qwen/Qwen3-8B", "google/gemma-2-9b-it", "meta-llama/Llama-3.1-8B-Instruct", "gpt-4o-mini"}
	for _, id := range chat {
		if isEmbeddingID(id) {
			t.Errorf("isEmbeddingID(%q) = true, want false (chat model)", id)
		}
	}
}

// The endpoint matrix must not pick an embedding model as its representative —
// that would fail the base chat probe and abort the whole matrix. A chat model
// alongside an embedding one must still get its endpoints mapped.
func TestEndpoints_SkipEmbeddingRepresentative(t *testing.T) {
	// "a-embed" sorts before "z/chat", so a naive targets[0] would pick the
	// embedding model.
	f := newFakeBackend(t)
	f.models = []map[string]any{
		{"id": "a-embed-model", "object": "model"},
		{"id": "z/chat-model", "object": "model", "max_model_len": 8192},
	}
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if !rep.Endpoints.ChatCompletions.OK {
		t.Fatalf("endpoint matrix aborted — it likely probed the embedding model: %+v", rep.Endpoints.ChatCompletions)
	}
}

// The vision probe only tests image acceptance, so it must not flatten a
// richer modality list a stronger-informed layer supplied. Here the catalog
// says text+image+audio and the deployment rejects image: audio must survive.
func TestCapability_VisionRejectPreservesOtherModalities(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectImages = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	// Simulate a catalog/runner that already reported audio by setting it and
	// re-running just the vision projection through the merge helper.
	got := withImageModality([]string{"text", "image", "audio"}, false)
	if hasString(got, "image") {
		t.Errorf("image survived a rejection: %v", got)
	}
	if !hasString(got, "audio") {
		t.Errorf("audio was dropped by an image-only probe: %v", got)
	}
	if got[0] != "text" {
		t.Errorf("text not first: %v", got)
	}
	// And the live probe must not have image on the model.
	if hasString(m.InputModalities, "image") {
		t.Errorf("input modalities = %v, want no image", m.InputModalities)
	}
}

func TestWithImageModality(t *testing.T) {
	cases := []struct {
		in       []string
		hasImage bool
		want     string
	}{
		{nil, true, "text,image"},
		{nil, false, "text"},
		{[]string{"text"}, true, "text,image"},
		{[]string{"text", "image"}, false, "text"},
		{[]string{"text", "audio"}, true, "text,audio,image"},
		{[]string{"text", "image", "audio"}, false, "text,audio"},
		{[]string{"image"}, true, "text,image"}, // text injected
	}
	for _, tc := range cases {
		got := strings.Join(withImageModality(tc.in, tc.hasImage), ",")
		if got != tc.want {
			t.Errorf("withImageModality(%v, %v) = %q, want %q", tc.in, tc.hasImage, got, tc.want)
		}
	}
}

func TestCapability_ToolsAccepted(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.ToolUse == nil || !*m.ToolUse {
		t.Fatalf("tool_use = %v, want true", m)
	}
}

func TestCapability_Reasoning(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.reasoningEfforts = map[string]bool{"low": true, "medium": true, "high": true}
	f.emitReasoning = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if !m.Reasoning.Supported {
		t.Error("reasoning.supported = false, want true")
	}
	if got := strings.Join(m.Reasoning.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed efforts = %q, want low,medium,high (off was rejected)", got)
	}
	if m.Reasoning.DefaultEffort != "medium" {
		t.Errorf("default effort = %q, want medium", m.Reasoning.DefaultEffort)
	}
}

func TestCapability_ReasoningUnsupported(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectReasoning = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if m.Reasoning.Supported {
		t.Error("reasoning.supported = true against a backend that rejects reasoning_effort")
	}
}

func TestCapability_VisionAndImageCap(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.imageLimit = 2 // accepts 1 image, rejects the 4-image batch naming the cap
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if !hasString(m.InputModalities, "image") {
		t.Errorf("input modalities = %v, want image", m.InputModalities)
	}
	if m.MaxInputImages != 2 {
		t.Errorf("max_input_images = %d, want 2", m.MaxInputImages)
	}
	if !hasFinding(rep, "per-prompt image cap is 2") {
		t.Errorf("expected an image-cap finding, got %+v", rep.Findings)
	}
}

func TestCapability_TextOnly(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectImages = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if hasString(m.InputModalities, "image") {
		t.Errorf("input modalities = %v, want text-only", m.InputModalities)
	}
	if m.MaxInputImages != 0 {
		t.Errorf("max_input_images = %d, want 0 for a text-only model", m.MaxInputImages)
	}
}

func TestCapability_CachedTokens(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reports  bool
		wantTrue bool
	}{
		{"reports cached tokens", true, true},
		{"never reports cached tokens", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			f.reportCachedTokens = tc.reports
			rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

			m := rep.Model("m")
			if m == nil || m.CachedTokens == nil {
				t.Fatalf("cached-token verdict missing: %+v", m)
			}
			if *m.CachedTokens != tc.wantTrue {
				t.Errorf("cached tokens = %v, want %v", *m.CachedTokens, tc.wantTrue)
			}
		})
	}
}

func TestCapability_MaxOutputCeiling(t *testing.T) {
	f := vLLMBackend(t, "m", 32768)
	f.maxOutputTokenCeil = 8192
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.MaxOutputTokens != 8192 {
		t.Errorf("max_output_tokens = %d, want 8192 (parsed from the rejection)", m.MaxOutputTokens)
	}
}

// A context-length rejection must NOT become max_output_tokens. This is the
// wording vLLM and SGLang actually use, so it is the common case on exactly the
// runtimes this probe runs against — and the number in it is the window. Writing
// it into max_output_tokens produces max_output == context_window, which makes
// selection.Fits evaluate input + window <= window (false for every non-empty
// request) and trips the node's own reserve gate: the operator silently stops
// being selected.
func TestCapability_ContextLengthRejectionIsNotAnOutputCap(t *testing.T) {
	f := vLLMBackend(t, "m", 0) // no max_model_len — the probe is the only window signal
	f.maxOutputTokenCeil = 32768
	f.maxOutputRejectsWithContextLen = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.MaxOutputTokens != 0 {
		t.Errorf("max_output_tokens = %d, want 0 — a context-length complaint says nothing about the output cap",
			m.MaxOutputTokens)
	}
	// The number is still useful, just in the other field.
	if m.ContextWindow != 32768 {
		t.Errorf("context_window = %d, want 32768 — the rejection names this deployment's real window",
			m.ContextWindow)
	}
}

// An output cap at or above the window is the same unroutable shape, however it
// was arrived at (a mis-parse, a typo, a backend quirk). Refuse to record it: an
// operator with no declared max_output_tokens still serves, one with this value
// serves nobody.
func TestCapability_MaxOutputAtOrAboveWindowIsRefused(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.maxOutputTokenCeil = 8192 // above the 4096 window
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.MaxOutputTokens != 0 {
		t.Errorf("max_output_tokens = %d, want 0 — %d >= the 4096 window is unroutable",
			m.MaxOutputTokens, m.MaxOutputTokens)
	}
}

// The ceiling probe is no longer gated to self-hosted runtimes: a hosted gateway
// used to get max_output_tokens only from the models.dev catalog, and nothing at
// all under --offline. It is safe to run there now because the request streams
// and is abandoned after the first frame.
func TestCapability_MaxOutputCeilingProbedOnHostedGateway(t *testing.T) {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": "m", "object": "model", "owned_by": "openai"}}
	f.maxOutputTokenCeil = 16384
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Runtime.SelfHosted() {
		t.Fatalf("fixture should fingerprint as a non-self-hosted runtime, got %s", rep.Runtime)
	}
	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.MaxOutputTokens != 16384 {
		t.Errorf("max_output_tokens = %d, want 16384 — the ceiling must be probed on hosted backends too",
			m.MaxOutputTokens)
	}
}

// The cost bound that makes the hosted probe acceptable: a backend that CLAMPS
// the absurd max_tokens instead of rejecting it starts generating, and the probe
// must hang up rather than read a full-length completion it would be billed for.
func TestCapability_MaxOutputProbeAbandonsAnAcceptedStream(t *testing.T) {
	f := newFakeBackend(t)
	f.models = []map[string]any{{"id": "m", "object": "model", "owned_by": "openai"}}
	f.maxOutputTokenCeil = 0       // never rejects the absurd value...
	f.clampsAbsurdMaxTokens = true // ...it clamps and generates, like a real gateway
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if m := rep.Model("m"); m == nil || m.MaxOutputTokens != 0 {
		t.Errorf("a clamping backend teaches nothing about the ceiling; got %+v", rep.Model("m"))
	}
	if !f.awaitStreamAbandoned() {
		t.Error("probe read the accepted stream to completion — on a metered gateway that is a " +
			"full-length billable completion, which is why this probe used to be skipped entirely")
	}
}

// Passive mode must send no chat requests at all — it is the "this costs
// nothing and touches nothing" guarantee.
func TestPassiveModeSendsNoInference(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if rep.ActiveCalls != 0 {
		t.Errorf("active calls = %d, want 0 in passive mode", rep.ActiveCalls)
	}
	if n := f.callCount("/v1/chat/completions"); n != 0 {
		t.Errorf("%d chat requests sent in passive mode, want 0", n)
	}
}

// TestActiveProbeTargets_NamedGatewayCatalogIsNotProbed: on a named commercial
// gateway advertising an entire inventory, probing the alphabetically-first few
// is money spent on models the operator almost certainly won't serve. The two
// negative cases matter as much as the positive one — this must not swallow the
// ordinary cap.
func TestActiveProbeTargets_NamedGatewayCatalogIsNotProbed(t *testing.T) {
	build := func(n int, runtime Runtime, version string) *Report {
		rep := &Report{Runtime: runtime, Version: version}
		for i := 0; i < n; i++ {
			rep.Models = append(rep.Models, Model{ID: fmt.Sprintf("vendor/m%03d", i)})
		}
		return rep
	}
	o := Options{MaxActiveModels: 3}

	// 20 > 4*3: a named gateway's inventory — probe nothing, explain why.
	rep := build(20, RuntimeGateway, "OpenRouter")
	if got := activeProbeTargets(rep, o); len(got) != 0 {
		t.Errorf("probed %d models against a named gateway catalog, want 0", len(got))
	}
	if !hasFinding(rep, "skipped per-model capability probing (20 models advertised)") {
		t.Errorf("no explanation for the skip: %+v", rep.Findings)
	}

	// Same size, but UNIDENTIFIED (Version ""): RuntimeGateway is also the
	// fallback for any reachable OpenAI-shaped backend, so the ordinary cap
	// must still apply rather than silently probing nothing.
	if got := activeProbeTargets(build(20, RuntimeGateway, ""), o); len(got) != 3 {
		t.Errorf("unidentified backend probed %d, want the normal cap of 3", len(got))
	}

	// Below the factor: a deployment serving more models than the cap still
	// gets its capped sample.
	if got := activeProbeTargets(build(10, RuntimeGateway, "OpenRouter"), o); len(got) != 3 {
		t.Errorf("10 models probed %d, want the normal cap of 3 (10 <= 4*3)", len(got))
	}

	// An explicit --models list is always honored, however big the catalog.
	named := Options{MaxActiveModels: 3, Models: []string{"vendor/m000", "vendor/m001"}}
	if got := activeProbeTargets(build(20, RuntimeGateway, "OpenRouter"), named); len(got) != 2 {
		t.Errorf("--models probed %d, want exactly the 2 named", len(got))
	}
}

// TestInterrogate_ClassifiesIncompatibleModels joins the classifier to the
// report. classifyModelsFromBody is well covered and Model.Incompatible is
// consumed downstream, but the single assignment between them can be deleted
// with every other test green — and then every :batch variant and every
// negative-priced meta-router reaches the wizard as an ordinary chat model.
func TestInterrogate_ClassifiesIncompatibleModels(t *testing.T) {
	f := newFakeBackend(t)
	f.models = []map[string]any{
		{"id": "vendor/chat", "object": "model",
			"architecture": map[string]any{"output_modalities": []string{"text"}},
			"pricing":      map[string]any{"prompt": "0.000001"}},
		{"id": "vendor/chat:batch", "object": "model",
			"architecture": map[string]any{"output_modalities": []string{"text"}},
			"pricing":      map[string]any{"prompt": "0.000001"}},
		{"id": "vendor/auto", "object": "model",
			"architecture": map[string]any{"output_modalities": []string{"text"}},
			"pricing":      map[string]any{"prompt": "-1"}},
	}
	rep := interrogateT(t, f.URL(), offlineOpts(ModePassive))

	if m := rep.Model("vendor/chat"); m == nil || m.Incompatible {
		t.Errorf("vendor/chat = %+v, want a servable chat model", m)
	}
	for _, id := range []string{"vendor/chat:batch", "vendor/auto"} {
		m := rep.Model(id)
		if m == nil {
			t.Fatalf("%s absent from the report", id)
		}
		if !m.Incompatible || m.IncompatibleReason == "" {
			t.Errorf("%s = {Incompatible:%v Reason:%q}, want flagged with a reason",
				id, m.Incompatible, m.IncompatibleReason)
		}
		if !m.UnservableAsChat() {
			t.Errorf("%s must be excluded from every chat gate", id)
		}
	}
}

// TestUnservableAsChat pins each term of the shared predicate independently.
// The predicate exists so a new exclusion reason lands at all four gates at
// once; without a direct table any single term can be dropped and every call
// site stays green.
func TestUnservableAsChat(t *testing.T) {
	for name, tc := range map[string]struct {
		m    Model
		want bool
	}{
		"plain chat":   {Model{ID: "m"}, false},
		"image model":  {Model{ID: "m", ImageModel: true}, true},
		"unsupported":  {Model{ID: "m", Unsupported: true}, true},
		"incompatible": {Model{ID: "m", Incompatible: true}, true},
		// Embedding is deliberately NOT part of it — callers still chat-probe
		// one to confirm the id-substring classification.
		"embedding": {Model{ID: "m", Embedding: true}, false},
	} {
		if got := tc.m.UnservableAsChat(); got != tc.want {
			t.Errorf("%s: UnservableAsChat = %v, want %v", name, got, tc.want)
		}
	}
}

// TestEndpointRepresentative_SkipsUnservable: the representative drives the
// whole endpoint matrix, so picking an image or batch-only entry aborts it.
// This is the --models path, where such ids aren't pre-excluded.
func TestEndpointRepresentative_SkipsUnservable(t *testing.T) {
	rep := &Report{Models: []Model{
		{ID: "img", ImageModel: true},
		{ID: "batch", Incompatible: true},
		{ID: "vid", Unsupported: true},
		{ID: "emb", Embedding: true},
		{ID: "chat"},
	}}
	targets := []string{"img", "batch", "vid", "emb", "chat"}
	if got := endpointRepresentative(targets, rep); got != "chat" {
		t.Errorf("representative = %q, want the only servable chat model", got)
	}
	// Every candidate unservable: fall back to the first rather than panic.
	if got := endpointRepresentative([]string{"img", "batch"}, rep); got != "img" {
		t.Errorf("all-unservable fallback = %q, want the first target", got)
	}
}

// TestActiveProbeTargets_SkipsUnservable: a chat/vision probe against an image
// or batch-only entry can only fail, and one picked as the endpoint
// representative aborts the whole matrix.
func TestActiveProbeTargets_SkipsUnservable(t *testing.T) {
	rep := &Report{Models: []Model{
		{ID: "chat-a"},
		{ID: "img", ImageModel: true},
		{ID: "vid", Unsupported: true},
		{ID: "batch", Incompatible: true},
		{ID: "chat-b"},
	}}
	got := activeProbeTargets(rep, Options{MaxActiveModels: 8})
	if !slices.Equal(got, []string{"chat-a", "chat-b"}) {
		t.Errorf("probing %v, want only the chat models", got)
	}
}

// TestActiveProbeTargets_SkipNeedsBothGateHalves: the skip keys on Runtime AND
// Version. Every other fixture sets both, so either half alone could be dropped
// unnoticed — and dropping the Runtime half would apply the skip to a
// self-hosted runtime whose probes are free.
func TestActiveProbeTargets_SkipNeedsBothGateHalves(t *testing.T) {
	build := func(rt Runtime, version string) *Report {
		rep := &Report{Runtime: rt, Version: version}
		for i := 0; i < 20; i++ {
			rep.Models = append(rep.Models, Model{ID: fmt.Sprintf("m%03d", i)})
		}
		return rep
	}
	o := Options{MaxActiveModels: 3}

	// A named SELF-HOSTED runtime: probes are free, so the ordinary cap applies.
	if got := activeProbeTargets(build(RuntimeVLLM, "0.8.1"), o); len(got) != 3 {
		t.Errorf("self-hosted probed %d, want the normal cap of 3 — its probes cost nothing", len(got))
	}
	// A named gateway: skip.
	if got := activeProbeTargets(build(RuntimeGateway, "OpenRouter"), o); len(got) != 0 {
		t.Errorf("named gateway probed %d, want 0", len(got))
	}
}

// TestSummary_TruncatesLongModelLists: the whole point of the cap is that a
// gateway's catalog can't scroll the findings off the operator's screen.
func TestSummary_TruncatesLongModelLists(t *testing.T) {
	rep := &Report{Runtime: RuntimeGateway}
	for i := 0; i < summaryModelLimit+10; i++ {
		rep.Models = append(rep.Models, Model{ID: fmt.Sprintf("vendor/m%03d", i)})
	}
	s := rep.Summary()
	if !strings.Contains(s, "...and 10 more") {
		t.Errorf("no truncation marker in summary:\n%s", s)
	}
	if strings.Contains(s, fmt.Sprintf("vendor/m%03d", summaryModelLimit)) {
		t.Error("a model past the limit was printed in full")
	}
	// A short list is never truncated. Literal sizes on both sides, so retuning
	// summaryModelLimit is observable — a fixture built from the constant holds
	// for any value of it.
	short := &Report{Models: []Model{{ID: "a"}, {ID: "b"}}}
	if strings.Contains(short.Summary(), "more") {
		t.Error("a two-model report must not be truncated")
	}
	big := &Report{Runtime: RuntimeGateway}
	for i := 0; i < 100; i++ {
		big.Models = append(big.Models, Model{ID: fmt.Sprintf("vendor/m%03d", i)})
	}
	if lines := strings.Count(big.Summary(), "\n"); lines > 80 {
		t.Errorf("a 100-model report printed %d lines; the cap exists so a catalog "+
			"cannot bury the findings", lines)
	}
}

func TestActiveProbeFanOutIsBounded(t *testing.T) {
	f := newFakeBackend(t)
	for i := 0; i < 20; i++ {
		f.models = append(f.models, map[string]any{"id": string(rune('a'+i)) + "-model", "object": "model"})
	}
	o := offlineOpts(ModeFull)
	o.MaxActiveModels = 3
	rep := interrogateT(t, f.URL(), o)

	if len(rep.Models) != 20 {
		t.Errorf("discovered %d models, want all 20 (passive discovery is never limited)", len(rep.Models))
	}
	if !hasFinding(rep, "active probing limited to 3 of 20 models") {
		t.Errorf("expected a truncation finding, got %+v", rep.Findings)
	}
	// Three models probed, plus the shared endpoint matrix — nowhere near the
	// ~300 calls 20 models would have cost. The per-model budget is dominated
	// by the reasoning-effort ladder (one 16-token request per tier), so this
	// ceiling moves when effortTiers grows; that is the intended signal, not a
	// nuisance — widening the taxonomy is a real cost increase on a metered
	// backend and should be a deliberate edit.
	if rep.ActiveCalls > 55 {
		t.Errorf("active calls = %d, expected the fan-out to stay bounded", rep.ActiveCalls)
	}
}

// Models is built by ranging a map, so it must be sorted at construction and
// not as a final presentation step. Every consumer that resolves "the first
// model matching X" reads it in between — abTarget most expensively, since a
// different A/B model per run means up to 6 billable requests answering a
// different question each time, and the two verdicts can legitimately differ:
// doctor then fails on one run and passes on the next against an unchanged
// backend. Repeated because a single run picks the right model by accident
// 1 time in 6 — measured at ~15% before the fix, so six runs put an escape
// around 1 in 100,000.
func TestModelOrderIsFixedBeforeAnyConsumerReadsIt(t *testing.T) {
	f := newFakeBackend(t)
	// Advertised in reverse so a naive "keep the /v1/models order" would fail
	// too, not only the map-order path.
	for _, id := range []string{"f-model", "e-model", "d-model", "c-model", "b-model", "a-model"} {
		f.models = append(f.models, map[string]any{"id": id, "object": "model"})
	}
	f.toolCallInResponse = true // every model accepts tools, so all six are A/B candidates

	o := offlineOpts(ModeFull)
	o.CompareResponsesPaths = true
	// Pinned, not left to defaultMaxActiveModels: only probed models get
	// ToolsAccepted, so the default silently sets the candidate pool this test's
	// odds depend on. All six probed → a wrong pick is 5-in-6 per run.
	o.MaxActiveModels = 6
	for i := range 6 {
		rep := interrogateT(t, f.URL(), o)

		// Not the ordering guard — the report was sorted by the end of the run
		// even before the sort moved. This catches the fragility sorting early
		// introduces: anything that appends to Models after this point breaks
		// the invariant silently.
		ids := make([]string, len(rep.Models))
		for j, m := range rep.Models {
			ids[j] = m.ID
		}
		if !slices.IsSorted(ids) {
			t.Fatalf("run %d: models = %v, want sorted", i, ids)
		}
		// abTarget reads Models in slice order and is the sole consumer with no
		// defense of its own, so this is the ordering guard.
		if rep.ResponsesPaths == nil {
			t.Fatalf("run %d: no A/B comparison ran; findings %+v", i, rep.Findings)
		}
		if rep.ResponsesPaths.Model != "a-model" {
			t.Fatalf("run %d: A/B ran against %q, want a stable a-model — the target must not depend on map order",
				i, rep.ResponsesPaths.Model)
		}
		// The endpoint matrix's representative comes from activeProbeTargets'
		// own sort. Pinned here so losing BOTH sorts is a deterministic failure
		// rather than a coin flip in whichever test happens to name a model.
		if rep.Endpoints.Model != "a-model" {
			t.Fatalf("run %d: endpoint matrix ran against %q, want a stable a-model", i, rep.Endpoints.Model)
		}
	}
}

// --- helpers ---------------------------------------------------------------

func hasString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

func hasFinding(rep *Report, summary string) bool {
	for _, f := range rep.Findings {
		if strings.Contains(f.Summary, summary) {
			return true
		}
	}
	return false
}

func hasHint(rep *Report, substr string) bool {
	for _, f := range rep.Findings {
		if strings.Contains(f.Hint, substr) {
			return true
		}
	}
	return false
}

// Only 404/405/501 is evidence that /v1/responses is unimplemented. A 5xx says
// nothing about the route, and must not silently flip
// translate_responses_to_chat on for a backend that implements it fine.
func TestEndpoints_ResponsesServerErrorIsInconclusive(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = true
	f.responsesStatus = 503

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if !rep.Endpoints.ResponsesInconclusive {
		t.Fatal("a 503 on /responses was recorded as a verdict, not as inconclusive")
	}
	// vLLM's runtime default is native Responses, so the fallback must not
	// recommend emulation off the back of a transient failure.
	if rep.TranslateResponsesToChat() {
		t.Error("an inconclusive probe flipped translate_responses_to_chat on")
	}
}

// A 404 remains a real verdict — the llama-server case translate exists for.
func TestEndpoints_ResponsesNotImplementedIsConclusive(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = false

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if rep.Endpoints.ResponsesInconclusive {
		t.Error("a 404 should be a conclusive not-implemented verdict")
	}
	if !rep.TranslateResponsesToChat() {
		t.Error("translate_responses_to_chat should be on when /responses 404s")
	}
}

// A gateway can serve /v1/responses for one model and not another (Tinfoil's
// llama3-3-70b), and the node's boot check asks every declared model, so the
// probe asks each one too and names the one without it.
func TestEndpoints_ResponsesMissingForOneModel(t *testing.T) {
	f := vLLMBackend(t, "a", 4096)
	f.models = append(f.models, map[string]any{"id": "b", "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	f.hasResponses = true
	f.responsesMissingFor = map[string]bool{"b": true}

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if rep.Endpoints.Model != "a" {
		t.Fatalf("representative = %q; this test needs the model WITH the route to be it", rep.Endpoints.Model)
	}
	if !slices.Equal(rep.Endpoints.ResponsesMissing, []string{"b"}) {
		t.Errorf("ResponsesMissing = %v, want [b]", rep.Endpoints.ResponsesMissing)
	}
	if !rep.TranslateResponsesToChat() {
		t.Error("a model the node cannot serve natively must turn translation on")
	}

	f.responsesMissingFor = nil
	rep = interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if len(rep.Endpoints.ResponsesMissing) != 0 {
		t.Errorf("every model serves the route, yet ResponsesMissing = %v", rep.Endpoints.ResponsesMissing)
	}
}

// ResponsesRoutes is doctor's copy of the boot check, so it must read statuses
// the way llm.VerifyResponsesRoute does and send its body: the model and no
// input, which costs no tokens and is why doctor sends it in a passive probe.
func TestResponsesRoutes_ReadsAndAsksLikeTheBootCheck(t *testing.T) {
	status := map[string]int{
		"ok": 200, "bad": 400, "unprocessable": 422,
		"gone": 404, "nomethod": 405, "unimplemented": 501,
		"server": 500, "auth": 401,
	}
	var mu sync.Mutex
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var req struct{ Model string }
		_ = json.Unmarshal(b, &req)
		mu.Lock()
		bodies[req.Model] = string(b)
		mu.Unlock()
		if r.URL.Path != "/v1/responses" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status[req.Model])
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	models := []string{"ok", "bad", "unprocessable", "gone", "nomethod", "unimplemented", "server", "auth"}
	base := srv.URL + "/v1"
	got := ResponsesRoutes(t.Context(), Target{BaseURL: base}, base, models)
	if want := []string{"gone", "nomethod", "unimplemented"}; !slices.Equal(got.Missing, want) {
		t.Errorf("Missing = %v, want %v", got.Missing, want)
	}
	if want := []string{"server", "auth"}; !slices.Equal(got.Inconclusive, want) {
		t.Errorf("Inconclusive = %v, want %v", got.Inconclusive, want)
	}
	if len(got.Unchecked) != 0 || got.Calls != len(models) {
		t.Errorf("Unchecked = %v, Calls = %d", got.Unchecked, got.Calls)
	}
	for _, id := range models {
		if want := `{"model":"` + id + `"}`; bodies[id] != want {
			t.Errorf("%s: body %q, want boot's %q", id, bodies[id], want)
		}
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got = ResponsesRoutes(ctx, Target{BaseURL: base}, base, []string{"ok", "gone"})
	if !slices.Equal(got.Unchecked, []string{"ok", "gone"}) || got.Calls != 0 || len(got.Missing) != 0 {
		t.Errorf("past the budget: %+v, want every model unchecked and nothing sent", got)
	}
}

// The boot check reads an inconclusive answer for one model as "present" and
// goes on to the next, so an inconclusive representative must not stop the
// other models being asked.
func TestEndpoints_InconclusiveRepresentativeStillAsksTheRest(t *testing.T) {
	f := vLLMBackend(t, "a", 4096)
	f.models = append(f.models, map[string]any{"id": "b", "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	f.hasResponses = true
	f.responsesFailWithInput = map[string]bool{"a": true}
	f.responsesMissingFor = map[string]bool{"b": true}

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if rep.Endpoints.Model != "a" || rep.Endpoints.Responses.OK {
		t.Fatalf("representative = %q, OK = %v; this test needs an inconclusive representative", rep.Endpoints.Model, rep.Endpoints.Responses.OK)
	}
	if !slices.Equal(rep.Endpoints.ResponsesMissing, []string{"b"}) {
		t.Errorf("ResponsesMissing = %v, want [b]", rep.Endpoints.ResponsesMissing)
	}
}

// The A/B runs on one model. Native for every model is not on offer when
// another lacks the route, so a missing route outranks its recommendation.
func TestTranslateResponsesToChat_AMissingModelOutranksTheAB(t *testing.T) {
	native := false
	r := &Report{ResponsesPaths: &ResponsesPathComparison{Recommend: &native}}
	r.Endpoints.Responses = EndpointResult{Probed: true, OK: true}
	r.Endpoints.ResponsesMissing = []string{"llama3-3-70b"}
	if !r.TranslateResponsesToChat() {
		t.Error("recommended native with a model that has no route")
	}
}

// SGLang answers an over-budget STREAMING request with HTTP 200 and the
// rejection in the first SSE frame rather than a pre-stream 4xx
// (sgl-project#19996). Since the ceiling probe streams, treating any 2xx as
// "accepted, clamped, nothing learned" would lose the signal on one of the very
// runtimes it most targets — and the frame is already inside the peeked bytes.
func TestCapability_InBandErrorFrameStillYieldsTheCeiling(t *testing.T) {
	f := vLLMBackend(t, "m", 0)
	f.maxOutputTokenCeil = 32768
	f.maxOutputRejectsInBand = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	// The wording names the context length, so it lands in the window — not as
	// an output cap, per TestCapability_ContextLengthRejectionIsNotAnOutputCap.
	if m.ContextWindow != 32768 {
		t.Errorf("context_window = %d, want 32768 read from the in-band error frame", m.ContextWindow)
	}
	if m.MaxOutputTokens != 0 {
		t.Errorf("max_output_tokens = %d, want 0 — that message describes the window", m.MaxOutputTokens)
	}
}
