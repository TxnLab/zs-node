/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/mnemonic"
	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/probe"
)

// fakeLLM is a minimal OpenAI-compatible backend for the wizard tests. The
// probe package has its own richer fake; this one only needs to be enough to
// drive a full init run end to end.
type fakeLLM struct {
	modelID     string
	maxModelLen uint64
	// extraModels are additional model ids advertised on /v1/models beyond
	// modelID, so a test can mix a serveable model with a provenance-failing
	// one.
	extraModels []string
	// imageModels are image-generation models advertised on /v1/models with an
	// image_price (a 10-decimal fixed-point USD int, xAI's shape) so a test can
	// exercise the image-model discovery path. Keyed by id -> image_price.
	imageModels map[string]int64
	// imageModelsNoPrice are image models advertised with output_modalities
	// ["image"] but NO image_price (xAI's grok-imagine-* shape) — classified as
	// image by modality, priced by the wizard prompt.
	imageModelsNoPrice []string
	// videoModels are advertised with output_modalities ["video"] — an output
	// the node can't serve, so they must be excluded (not chat-probed / gated).
	videoModels []string
	// rejectTools reproduces a vLLM started without --enable-auto-tool-choice.
	rejectTools bool
	// rejectForcedToolChoice reproduces a backend that takes tools[] with
	// tool_choice:"auto" and refuses "required" — tool calling works, but the
	// forced form doesn't.
	rejectForcedToolChoice bool
	// emitReasoning makes the model return reasoning content on every request,
	// with no reasoning_effort asked for.
	emitReasoning bool
	// rejectReasoning 400s any request carrying reasoning_effort.
	rejectReasoning bool
	// reasoningEfforts is the set of tiers this backend accepts; nil accepts
	// ANY tier, which is the permissive-gateway shape (xAI takes reasoning_effort
	// minimal and xhigh on grok-4.5 and ignores them).
	reasoningEfforts map[string]bool
	// effortServerError answers this one reasoning_effort tier with an HTML 500.
	// Unlike a reasoningEfforts rejection (a structured 400), that is a verdict
	// about nothing — the probe must not read it as "unsupported".
	effortServerError string
	// toolCallInResponse emits a tool call when tools[] are offered, so the
	// two-turn Responses comparison can complete.
	toolCallInResponse bool
	// streamOmitsUsage drops the usage chunk from the stream — a backend the
	// node's startup usage gate refuses to boot against.
	streamOmitsUsage bool
	// hasResponses toggles the native Responses API.
	hasResponses bool
	// onRequest, when set, sees every inbound request before it is handled, so
	// a test can assert on what the probe actually sent (headers especially).
	onRequest func(*http.Request)
	// kronkLayout, when non-nil, makes this a Kronk: it serves the native
	// /v1/kronk/* surface, mapping each served id to the "<org>/<repo>"
	// models-directory layout Kronk reports for it. An EMPTY value models a
	// GGUF dropped straight into the models root — Kronk names no repo for it,
	// so that model reaches the identity gate with nothing.
	kronkLayout map[string]string
	// kronkAdmission is the model_config.admission-capacity every Kronk model
	// reports. 0 omits the key, standing in for a build predating it.
	kronkAdmission uint64
	// kronkAdmissionFor overrides kronkAdmission for named models, so a test can
	// model a pool whose members are sized differently.
	kronkAdmissionFor map[string]uint64
	// totalSlots, when non-zero, serves llama.cpp's /props — which makes this
	// fingerprint as llamacpp rather than vLLM, and is the one server-wide
	// concurrency signal the probe collects.
	totalSlots int
	srv        *httptest.Server
}

func newFakeLLM(t *testing.T, modelID string, maxModelLen uint64) *fakeLLM {
	t.Helper()
	f := &fakeLLM{modelID: modelID, maxModelLen: maxModelLen}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeLLM) URL() string { return f.srv.URL + "/v1" }

// serveKronkNative answers Kronk's native surface — the list that names each
// model's models-directory layout, the catalog, and the per-model detail that
// carries the context window. Returns false for anything else so the OpenAI
// routes still run. The paths hang off the API root, not the host root.
func (f *fakeLLM) serveKronkNative(r *http.Request, writeJSON func(any)) bool {
	orgRepo := func(id string) (string, string) {
		org, repo, _ := strings.Cut(f.kronkLayout[id], "/")
		return org, repo
	}
	switch {
	case r.URL.Path == "/v1/kronk/models":
		data := make([]any, 0, len(f.kronkLayout))
		for id := range f.kronkLayout {
			org, repo := orgRepo(id)
			data = append(data, map[string]any{
				"id": id, "object": "model", "owned_by": org,
				"model_family": repo, "validated": true,
			})
		}
		writeJSON(map[string]any{"object": "list", "data": data})
	case r.URL.Path == "/v1/kronk/catalog":
		entries := make([]any, 0, len(f.kronkLayout))
		for id := range f.kronkLayout {
			org, repo := orgRepo(id)
			entries = append(entries, map[string]any{
				"id": org + "/" + id, "owned_by": org, "model_family": repo,
				"revision":     "main",
				"capabilities": map[string]any{"endpoint": "chat_completion", "streaming": true},
			})
		}
		writeJSON(entries)
	case strings.HasPrefix(r.URL.Path, "/v1/kronk/models/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/kronk/models/")
		admission := f.kronkAdmission
		if n, ok := f.kronkAdmissionFor[id]; ok {
			admission = n
		}
		modelConfig := map[string]any{"context-window": f.maxModelLen}
		if admission > 0 {
			modelConfig["nseq-max"] = admission / 2
			modelConfig["queue-depth"] = 2
			modelConfig["admission-capacity"] = admission
		}
		writeJSON(map[string]any{"model_config": modelConfig})
	default:
		return false
	}
	return true
}

func (f *fakeLLM) handle(w http.ResponseWriter, r *http.Request) {
	if f.onRequest != nil {
		f.onRequest(r)
	}
	writeJSON := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	if f.kronkLayout != nil && f.serveKronkNative(r, writeJSON) {
		return
	}
	switch r.URL.Path {
	case "/v1/models":
		data := []any{map[string]any{"id": f.modelID, "object": "model", "max_model_len": f.maxModelLen}}
		for _, id := range f.extraModels {
			data = append(data, map[string]any{"id": id, "object": "model", "max_model_len": f.maxModelLen})
		}
		for id, price := range f.imageModels {
			data = append(data, map[string]any{
				"id": id, "object": "model",
				"input_modalities": []string{"text"}, "output_modalities": []string{"image"},
				"image_price": price,
			})
		}
		for _, id := range f.imageModelsNoPrice {
			data = append(data, map[string]any{
				"id": id, "object": "model",
				"input_modalities": []string{"text"}, "output_modalities": []string{"image"},
			})
		}
		for _, id := range f.videoModels {
			data = append(data, map[string]any{
				"id": id, "object": "model",
				"input_modalities": []string{"text"}, "output_modalities": []string{"video"},
			})
		}
		writeJSON(map[string]any{"object": "list", "data": data})
	case "/props":
		// llama-server's native surface. Absent by default, so the fake keeps
		// fingerprinting as vLLM off /version unless a test asks for this.
		if f.totalSlots == 0 {
			http.NotFound(w, r)
			return
		}
		writeJSON(map[string]any{"total_slots": f.totalSlots})
	case "/version":
		writeJSON(map[string]any{"version": "0.11.0"})
	case "/v1/responses":
		if !f.hasResponses {
			http.NotFound(w, r)
			return
		}
		writeJSON(map[string]any{"id": "resp", "object": "response", "output": []any{}})
	case "/v1/chat/completions":
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Stream          bool              `json:"stream"`
			Tools           []json.RawMessage `json:"tools"`
			ToolChoice      string            `json:"tool_choice"`
			ReasoningEffort string            `json:"reasoning_effort"`
			Messages        []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		reject := func(msg string) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":{"message":"` + msg + `"}}`))
		}
		if len(req.Tools) > 0 && f.rejectTools {
			reject("tool calling is not enabled on this server")
			return
		}
		if f.rejectForcedToolChoice && req.ToolChoice == "required" {
			reject(`tool_choice \"required\" is not supported by this server`)
			return
		}
		if req.ReasoningEffort != "" {
			if f.rejectReasoning {
				reject("unrecognized request argument supplied: reasoning_effort")
				return
			}
			if f.effortServerError != "" && req.ReasoningEffort == f.effortServerError {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "<!DOCTYPE html>\n<html><body><pre>Internal Server Error</pre></body></html>\n")
				return
			}
			if f.reasoningEfforts != nil && !f.reasoningEfforts[req.ReasoningEffort] {
				reject("reasoning_effort " + req.ReasoningEffort + " is not supported")
				return
			}
		}
		if req.Stream {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"}}]}\n\n")
			if !f.streamOmitsUsage {
				fmt.Fprint(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":1}}\n\n")
			}
			fmt.Fprint(w, "data: [DONE]\n\n")
			return
		}
		msg := map[string]any{"role": "assistant", "content": "ok"}
		if f.emitReasoning {
			msg["reasoning_content"] = "thinking about it"
		}
		hasToolResult := false
		for _, m := range req.Messages {
			if m.Role == "tool" {
				hasToolResult = true
			}
		}
		if len(req.Tools) > 0 && f.toolCallInResponse && !hasToolResult {
			msg["tool_calls"] = []any{map[string]any{
				"id": "call_1", "type": "function",
				"function": map[string]any{"name": "zs_probe_weather", "arguments": `{"city":"Paris"}`},
			}}
			msg["content"] = nil
		}
		writeJSON(map[string]any{
			"id": "chatcmpl", "object": "chat.completion",
			"choices": []any{map[string]any{"index": 0,
				"message": msg, "finish_reason": "stop"}},
			"usage": map[string]any{"prompt_tokens": 7, "completion_tokens": 1},
		})
	default:
		http.NotFound(w, r)
	}
}

// TestMain gives every test the shell a configured operator would have.
// llm.provider: openai_passthrough refuses to load without a non-empty
// upstream key, and the wizard deliberately never writes one to the file — so
// the key has to come from the environment here exactly as it does in
// production. Individual tests override it with t.Setenv.
//
// No backend is a Tinfoil gateway unless a test stubs one (stubGateway), so an
// https backend in a test never sends a catalog read.
func TestMain(m *testing.M) {
	_ = os.Setenv(defaultAPIKeyEnv, "test-upstream-key")
	tinfoilGatewayFetcher = func(context.Context, string) (map[string]gatewayCatalogEntry, error) {
		return nil, errors.New("not a gateway")
	}
	tinfoilPlatformFetcher = func(context.Context, string, string) (error, error) {
		return nil, errors.New("no platform lookups in tests")
	}
	os.Exit(m.Run())
}

// baseFlags is a fully non-interactive run: no prompts, no chain reads, no
// outbound catalog/HF traffic, config to stdout.
func baseFlags(backend string) initFlags {
	return initFlags{
		out:            "-",
		baseURL:        backend,
		apiKeyEnv:      defaultAPIKeyEnv,
		probeMode:      "full",
		offline:        true,
		noChain:        true,
		nonInteractive: true,
		assumeYes:      true,
		network:        "testnet",
		operatorID:     7,
		nodeID:         1,
		margin:         20,
	}
}

// runInitT executes the wizard and returns the YAML it produced.
func runInitT(t *testing.T, f initFlags) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := runInit(context.Background(), f, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runInit: %v\n--- stderr ---\n%s", err, stderr.String())
	}
	return stdout.String()
}

// loadGenerated proves the generated YAML is a config the daemon accepts, by
// running it through the real loader — the same check the wizard makes, here
// asserted independently so a regression in one doesn't hide the other.
func loadGenerated(t *testing.T, yaml string) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("generated config failed to load: %v\n--- config ---\n%s", err, yaml)
	}
	return cfg
}

// The headline guarantee: whatever the wizard writes, the daemon can load.
func TestInit_GeneratedConfigLoads(t *testing.T) {
	f := newFakeLLM(t, "Qwen/Qwen2.5-7B-Instruct", 32768)
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if cfg.LLM.Provider != "openai_passthrough" {
		t.Errorf("provider = %q, want openai_passthrough", cfg.LLM.Provider)
	}
	if cfg.LLM.OpenAI.BaseURL != f.URL() {
		t.Errorf("base_url = %q, want %q", cfg.LLM.OpenAI.BaseURL, f.URL())
	}
	if cfg.Zs.OperatorID != 7 || cfg.Zs.NodeID != 1 {
		t.Errorf("ids = %d/%d, want 7/1", cfg.Zs.OperatorID, cfg.Zs.NodeID)
	}
	if cfg.Algod.Network != "testnet" {
		t.Errorf("network = %q, want testnet", cfg.Algod.Network)
	}
	mc, ok := cfg.Zs.Models["Qwen/Qwen2.5-7B-Instruct"]
	if !ok {
		t.Fatalf("model missing from generated catalog; have %v", cfg.Zs.Models)
	}
	if mc.Context == nil || mc.Context.ContextWindow != 32768 {
		t.Errorf("context window = %+v, want 32768 from max_model_len", mc.Context)
	}
}

// A generated config must never ship a RELEASED privacy pin.
//
// The template carries `allow_upstream_retention` as commented example prose, so
// the whole guard is one `#`. Lose it and every config `zs-node init` writes
// carries a live opt-out: no provider.zdr, no data_collection: "deny", no
// upstream_enforced tier, and both keys writable by any caller talking straight
// to the node — on every new operator, silently, because a config that opts out
// is still perfectly valid and loads without complaint.
//
// Asserted through the LOADED config, not the file text. A text search for
// "allow_upstream_retention" matches the comment and always passes; a search for
// the uncommented spelling is a negative pinned to a literal, so it goes stale
// the moment the key is renamed. Reading the predicate off `config.Load` asks the
// only question that matters — would a daemon started on this file release the
// pin — and it fails whichever way the key is spelled.
//
// The base_url here is an httptest server (127.0.0.1), so both predicates are
// false regardless; the fields are therefore read directly. That is the point:
// the wizard must not WRITE the key, whatever upstream it happens to have
// probed.
func TestInit_GeneratedConfigDoesNotReleaseThePrivacyPin(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	cfg := loadGenerated(t, runInitT(t, baseFlags(f.URL())))

	if cfg.LLM.AllowUpstreamRetention {
		t.Error("the generated config sets llm.allow_upstream_retention — every new operator would serve OpenRouter with the privacy pin released")
	}
	if cfg.ImageLLM.AllowUpstreamRetention {
		t.Error("the generated config sets image_llm.allow_upstream_retention")
	}
	// The sibling policy bool, same file, same one-character failure mode.
	if cfg.LLM.UpstreamZDRDeclared || cfg.ImageLLM.UpstreamZDRDeclared {
		t.Error("the generated config declares a zero-retention agreement on the operator's behalf")
	}
}

// A key must never reach the file — the node reads it from the environment.
// The assertion is on the file text, not on the loaded config: config.Load
// applies the NODE_* override, so the loaded value being the env value is
// exactly the behavior we want.
func TestInit_NeverWritesAPIKey(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	t.Setenv(defaultAPIKeyEnv, "sk-super-secret-value")

	out := runInitT(t, baseFlags(f.URL()))
	if strings.Contains(out, "sk-super-secret-value") {
		t.Fatal("the API key was written into the generated config")
	}
	if !strings.Contains(out, `api_key: ""`) {
		t.Errorf("expected an empty api_key field in the file:\n%s", out)
	}
	if !strings.Contains(out, defaultAPIKeyEnv) {
		t.Error("the generated config should name the env var to export")
	}
}

// An unauthenticated backend still has to satisfy the passthrough provider's
// non-empty-key rule. The wizard must say so rather than emit a config that
// mysteriously refuses to start.
func TestInit_NotesAPIKeyRequirement(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	t.Setenv(defaultAPIKeyEnv, "")
	os.Unsetenv(defaultAPIKeyEnv)

	out := runInitT(t, baseFlags(f.URL()))
	if !strings.Contains(out, "requires a non-empty") {
		t.Errorf("expected a note about the required key env var:\n%s", out)
	}
}

// The escrow app id has a canonical per-network preset, so pinning it in the
// file is noise. Omitting it must still resolve to the right contract.
func TestInit_OmitsPresetEscrowAppID(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	out := runInitT(t, baseFlags(f.URL()))

	if strings.Contains(out, "escrow_app_id: 765860477") {
		t.Error("the testnet preset app id should not be pinned in the file")
	}
	cfg := loadGenerated(t, out)
	if cfg.Zs.EscrowAppID != 765860477 {
		t.Errorf("escrow app id resolved to %d, want the testnet preset 765860477", cfg.Zs.EscrowAppID)
	}
}

// localnet ships no preset, so the wizard must write an explicit value.
func TestInit_PinsEscrowAppIDWithoutPreset(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	flags := baseFlags(f.URL())
	flags.network = "localnet"
	// Non-interactive keeps the plan's default of 0, which is the
	// test-isolation lever; the point here is that the field is emitted.
	out := runInitT(t, flags)
	if !strings.Contains(out, "escrow_app_id:") {
		t.Error("localnet has no preset app id, so the field must be written explicitly")
	}
}

// The endpoint probe, not a guess, decides whether the node emulates the
// Responses API.
func TestInit_TranslateResponsesFromProbe(t *testing.T) {
	for _, tc := range []struct {
		name   string
		native bool
		want   bool
	}{
		{"backend 404s /responses", false, true},
		{"backend implements /responses", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeLLM(t, "test-org/m", 4096)
			f.hasResponses = tc.native
			cfg := loadGenerated(t, runInitT(t, baseFlags(f.URL())))
			if got := cfg.LLM.OpenAI.ResolveTranslateResponsesToChat(); got != tc.want {
				t.Errorf("translate_responses_to_chat = %v, want %v", got, tc.want)
			}
		})
	}
}

// A deployment that rejects tools must be advertised as tool_use: false, and
// the file must say why.
func TestInit_ToolRejectionReachesConfig(t *testing.T) {
	// An org/model id, so the provenance gate keeps the model in the catalog
	// and the tool_use verdict actually reaches the file.
	f := newFakeLLM(t, "Qwen/Qwen2.5-7B-Instruct", 4096)
	f.rejectTools = true
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	mc := cfg.Zs.Models["Qwen/Qwen2.5-7B-Instruct"]
	if mc.Context == nil || mc.Context.ToolUse == nil {
		t.Fatalf("tool_use not declared: %+v", mc.Context)
	}
	if *mc.Context.ToolUse {
		t.Error("tool_use = true against a backend that rejects tools")
	}
	if !strings.Contains(out, "rejected tool calling") {
		t.Error("the generated file should carry a note explaining the tool verdict")
	}
}

// A relay carries no inference backend at all, so the llm block must be
// absent and relay_only must survive validation.
func TestInit_RelayOnly(t *testing.T) {
	flags := initFlags{
		out: "-", relayOnly: true, nonInteractive: true, assumeYes: true, noChain: true,
		offline: true, probeMode: "none", network: "mainnet", operatorID: 3, nodeID: 2,
		apiKeyEnv: defaultAPIKeyEnv, margin: 0,
	}
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	if !cfg.Zs.RelayOnly {
		t.Error("relay_only = false")
	}
	if cfg.LLM.OpenAI.BaseURL != "" && strings.Contains(out, "llm:") {
		t.Errorf("a relay config must not declare an llm backend:\n%s", out)
	}
}

// --from must preserve what the operator decided: their own rates and their
// own declared provenance sources survive a re-interrogation.
func TestInit_FromPreservesOperatorChoices(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
algod:
  network: "testnet"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  max_active_tickets: 3
  settlement_db_path: "/var/lib/zs-node/settlement.db"
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing:
        input_rate: 1.25
        output_rate: 4.5
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	flags := baseFlags(f.URL())
	flags.from = prior
	flags.operatorID = -1 // let --from supply it
	flags.nodeID = -1
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	if cfg.Zs.OperatorID != 42 || cfg.Zs.NodeID != 5 {
		t.Errorf("ids = %d/%d, want 42/5 carried over from --from", cfg.Zs.OperatorID, cfg.Zs.NodeID)
	}
	if cfg.Server.Listen != "0.0.0.0:9443" {
		t.Errorf("listen = %q, want the operator's 0.0.0.0:9443", cfg.Server.Listen)
	}
	if cfg.Zs.MaxActiveTickets != 3 {
		t.Errorf("max_active_tickets = %d, want the operator's 3", cfg.Zs.MaxActiveTickets)
	}
	if cfg.Zs.SettlementDBPath != "/var/lib/zs-node/settlement.db" {
		t.Errorf("settlement path = %q, want the operator's", cfg.Zs.SettlementDBPath)
	}
	mc := cfg.Zs.Models["my-local-model"]
	if mc.Source != "hf:my-org/my-model" {
		t.Errorf("source = %q, want the operator's declared source", mc.Source)
	}
	if mc.Pricing == nil || mc.Pricing.InputRate == nil || *mc.Pricing.InputRate != 1.25 {
		t.Errorf("input rate = %+v, want the operator's 1.25", mc.Pricing)
	}
	if mc.Pricing.OutputRate == nil || *mc.Pricing.OutputRate != 4.5 {
		t.Errorf("output rate = %+v, want the operator's 4.5", mc.Pricing)
	}
}

// A re-run over a Solana node's config must stay on its rail and cluster: one
// re-emitted as an Algorand node would run under ids that there can be
// someone else's. A --network naming another cluster drops the old one's RPC
// URL, and an Algorand --network leaves the Solana block behind.
func TestInit_FromKeepsTheSolanaRail(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	program := solana.PublicKey{8}
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
chain:
  rail: solana
  network: devnet
  rpc_url: "https://devnet.rpc.example"
  ws_url: "wss://devnet.ws.example"
  program_id: %q
  open_policy: strict
  payout_interval: 6h
  free_credit_issuers: []
  free_uncredited_share: 0.25
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing:
        input_rate: 1.25
        output_rate: 4.5
`, program.String(), f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	localnet, _ := zsescrow.ClusterPreset(zsescrow.ClusterLocalnet)
	for _, tc := range []struct {
		name, network, envRPC, envWS           string
		solana, issuersKept                    bool
		wantNetwork, wantRPC, wantWS, wantFile string
		wantProgram                            solana.PublicKey
	}{
		{name: "no flag", solana: true, issuersKept: true,
			wantNetwork: "devnet", wantRPC: "https://devnet.rpc.example", wantWS: "wss://devnet.ws.example", wantProgram: program},
		{name: "same cluster", network: "solana-devnet", solana: true, issuersKept: true,
			wantNetwork: "devnet", wantRPC: "https://devnet.rpc.example", wantWS: "wss://devnet.ws.example", wantProgram: program},
		// The old cluster's endpoints, program and issuers are its own.
		{name: "another cluster", network: "solana-localnet", solana: true,
			wantNetwork: "localnet", wantRPC: localnet.RPCEndpoint, wantWS: "ws://127.0.0.1:8900", wantProgram: localnet.Program},
		// A paid RPC's URLs carry its key; one from the environment
		// supplies itself at runtime and never lands in the file.
		{name: "rpc_url from the environment", envRPC: "https://paid.example/?api-key=SECRET", solana: true, issuersKept: true,
			wantNetwork: "devnet", wantRPC: "https://paid.example/?api-key=SECRET", wantWS: "wss://devnet.ws.example", wantProgram: program},
		{name: "ws_url from the environment", envWS: "wss://paid.example/?api-key=SECRET", solana: true, issuersKept: true,
			wantNetwork: "devnet", wantRPC: "https://devnet.rpc.example", wantWS: "wss://paid.example/?api-key=SECRET", wantProgram: program},
		{name: "algorand", network: "testnet"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.envRPC != "" {
				t.Setenv("NODE_CHAIN_RPC_URL", tc.envRPC)
			}
			if tc.envWS != "" {
				t.Setenv("NODE_CHAIN_WS_URL", tc.envWS)
			}
			flags := baseFlags(f.URL())
			flags.from = prior
			flags.network = tc.network
			flags.operatorID, flags.nodeID = -1, -1
			out := runInitT(t, flags)
			cfg := loadGenerated(t, out)
			if cfg.Zs.OperatorID != 42 || cfg.Zs.NodeID != 5 {
				t.Errorf("ids = %d/%d, want 42/5 carried over from --from", cfg.Zs.OperatorID, cfg.Zs.NodeID)
			}
			if cfg.Chain.Solana() != tc.solana {
				t.Fatalf("solana = %v, want %v:\n%s", cfg.Chain.Solana(), tc.solana, out)
			}
			if !tc.solana {
				if cfg.Algod.Network != tc.network || strings.Contains(out, "chain:") {
					t.Errorf("algod.network = %q, want %q and no chain block:\n%s", cfg.Algod.Network, tc.network, out)
				}
				return
			}
			if strings.Contains(out, "SECRET") {
				t.Errorf("the environment's URL was written to the file:\n%s", out)
			}
			c := cfg.Chain
			if c.Network != tc.wantNetwork || c.ResolvedRPCURL != tc.wantRPC || c.ResolvedWSURL != tc.wantWS || c.ResolvedProgram != tc.wantProgram {
				t.Errorf("chain = %s at %s (%s), program %s; want %s at %s (%s), program %s",
					c.Network, c.ResolvedRPCURL, c.ResolvedWSURL, c.ResolvedProgram, tc.wantNetwork, tc.wantRPC, tc.wantWS, tc.wantProgram)
			}
			if !c.ResolvedOpenStrict || c.ResolvedPayoutInterval != 6*time.Hour || c.ResolvedFreeUncreditedShare != 0.25 {
				t.Errorf("chain settings not carried: strict %v, payout %s, share %v",
					c.ResolvedOpenStrict, c.ResolvedPayoutInterval, c.ResolvedFreeUncreditedShare)
			}
			if kept := c.FreeCreditIssuers != nil && len(*c.FreeCreditIssuers) == 0; kept != tc.issuersKept {
				t.Errorf("free_credit_issuers: [] kept = %v, want %v:\n%s", kept, tc.issuersKept, out)
			}
		})
	}
}

// The wizard never asks about confidential mode, so a --from re-run must carry
// the tee block as the file writes it: dropping it brings the node back without
// its upstream appraisal and with no error anywhere, and a value NODE_TEE_*
// supplied must not be baked into the file.
func TestInit_FromKeepsTheTEEBlock(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing:
        input_rate: 1.25
        output_rate: 4.5
tee:
  # the operator's own note
  attestation:
    pccs_url: "https://pccs.file.example"
  upstream_attestation:
    protocol: tinfoil/v3
    require_model_repos: [tinfoilsh/confidential-my-model]
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_TEE_ATTESTATION_PCCS_URL", "https://pccs.env.example")

	flags := baseFlags(f.URL())
	flags.from = prior
	flags.operatorID, flags.nodeID = -1, -1
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	ua := cfg.TEE.UpstreamAttestation
	if ua.Protocol != config.TEEUpstreamProtocolTinfoilV3 || !slices.Equal(ua.RequireModelRepos, []string{"tinfoilsh/confidential-my-model"}) {
		t.Errorf("upstream_attestation = %+v, want the --from block:\n%s", ua, out)
	}
	if !strings.Contains(out, "pccs.file.example") || strings.Contains(out, "pccs.env.example") {
		t.Errorf("want the file's pccs_url and not the environment's:\n%s", out)
	}
	if !strings.Contains(out, "# the operator's own note") {
		t.Errorf("the block's comment was dropped:\n%s", out)
	}

	// No tee block in, none out.
	plain := strings.Split(priorYAML, "tee:")[0]
	if err := os.WriteFile(prior, []byte(plain), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := runInitT(t, flags); strings.Contains(out, "tee:") {
		t.Errorf("a tee block appeared from nowhere:\n%s", out)
	}
}

// An anchor defined inside the block and aliased inside it too must come out
// declared once: inlined copies that kept the anchor would declare it twice.
func TestTEEBlockFrom_AnAnchorInsideTheBlockIsDeclaredOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "existing.yaml")
	if err := os.WriteFile(path, []byte(`
tee:
  upstream_attestation:
    protocol: tinfoil/v3
    require_model_repos: &repos [tinfoilsh/confidential-my-model]
  x-copy: *repos
`), 0o600); err != nil {
		t.Fatal(err)
	}
	block, err := teeBlockFrom(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(block), "&repos"); n > 1 {
		t.Errorf("anchor declared %d times:\n%s", n, block)
	}
	var got struct {
		TEE struct {
			UA struct {
				Repos []string `yaml:"require_model_repos"`
			} `yaml:"upstream_attestation"`
			Copy []string `yaml:"x-copy"`
		} `yaml:"tee"`
	}
	if err := yaml.Unmarshal(block, &got); err != nil {
		t.Fatalf("the copied block does not parse: %v\n%s", err, block)
	}
	want := []string{"tinfoilsh/confidential-my-model"}
	if !slices.Equal(got.TEE.UA.Repos, want) || !slices.Equal(got.TEE.Copy, want) {
		t.Errorf("repos %v, copy %v, want both %v:\n%s", got.TEE.UA.Repos, got.TEE.Copy, want, block)
	}
}

// The copy is of one block, so an alias in it to an anchor elsewhere in the
// file must arrive as the value it names.
func TestInit_FromTEEBlockInlinesAnAliasFromOutsideIt(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
x-repos: &repos [tinfoilsh/confidential-my-model]
server:
  listen: "0.0.0.0:9443"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing: {input_rate: 1.25, output_rate: 4.5}
tee:
  upstream_attestation:
    protocol: tinfoil/v3
    require_model_repos: *repos
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags(f.URL())
	flags.from = prior
	flags.operatorID, flags.nodeID = -1, -1
	cfg := loadGenerated(t, runInitT(t, flags))
	if got := cfg.TEE.UpstreamAttestation.RequireModelRepos; !slices.Equal(got, []string{"tinfoilsh/confidential-my-model"}) {
		t.Errorf("require_model_repos = %v, want the anchor's value", got)
	}
}

// A serving node's block names an upstream and a dataflow, which a relay-only
// node refuses, so converting one leaves the block out, and says so, rather
// than failing as a wizard bug.
func TestInit_FromToRelayOnlyLeavesTheTEEBlockOut(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing: {input_rate: 1.25, output_rate: 4.5}
tee:
  upstream_attestation:
    protocol: tinfoil/v3
    require_model_repos: [tinfoilsh/confidential-my-model]
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags("")
	flags.from = prior
	flags.relayOnly = true
	flags.operatorID, flags.nodeID = -1, -1
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)
	if !cfg.Zs.RelayOnly || cfg.TEE.UpstreamAttestation.Enabled() {
		t.Errorf("relay_only = %v, upstream_attestation = %+v", cfg.Zs.RelayOnly, cfg.TEE.UpstreamAttestation)
	}
	if !strings.Contains(out, "left out") {
		t.Errorf("the dropped block is not mentioned:\n%s", out)
	}
}

// A refusal the carried block alone causes is the --from file's to fix, so
// init must say so rather than call it a wizard bug; any other refusal is not
// the block's.
func TestTEEBlockIsTheCause(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	if err := os.WriteFile(prior, []byte(fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing: {input_rate: 1.25, output_rate: 4.5}
`, f.URL())), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(defaultAPIKeyEnv, "k")
	cfg, err := loadEffectiveConfig(prior, defaultAPIKeyEnv, imageAPIKeyEnv)
	if err != nil {
		t.Fatal(err)
	}
	// A relay, so the plan validates with no models chosen.
	plan := newPlanFromPrior(cfg, probe.ModeFull, "-")
	plan.RelayOnly, plan.HasLLM = true, false
	if teeBlockIsTheCause(plan) {
		t.Error("no block, yet the block is the cause")
	}
	if out, err := renderConfig(plan); err != nil {
		t.Fatal(err)
	} else if _, err := validateRendered(out, plan.APIKeyEnv, imageAPIKeyEnv); err != nil {
		t.Fatalf("the fixture's own plan does not validate: %v\n%s", err, out)
	}

	plan.TEEBlock = []byte("tee:\n  upstream_attestation:\n    protocol: acme/9\n")
	if !teeBlockIsTheCause(plan) {
		t.Error("the block alone breaks validation, yet is not named the cause")
	}
	plan.OperatorID = 0 // the loader refuses an unassigned id
	if teeBlockIsTheCause(plan) {
		t.Error("the config fails without the block too, yet the block is named the cause")
	}
}

// The wizard never asks about rails.solana, so a re-run must carry it whole,
// and a key-bearing RPC URL the environment supplied must stay out of the file.
func TestInit_FromKeepsTheSolanaRailBesideAlgorand(t *testing.T) {
	f := newFakeLLM(t, "my-local-model", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9443"
algod:
  network: testnet
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    my-local-model:
      source: "hf:my-org/my-model"
      pricing:
        input_rate: 1.25
        output_rate: 4.5
rails:
  solana:
    base_path: /solana
    chain:
      network: devnet
      rpc_url: "https://devnet.rpc.example"
      open_policy: strict
    zs:
      operator_id: 7
      node_id: 3
      ticket_ttl: 20s
      min_charge:
        lamports: 5000
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, envRPC := range []string{"", "https://paid.example/?api-key=SECRET"} {
		t.Run("env rpc "+strconv.FormatBool(envRPC != ""), func(t *testing.T) {
			if envRPC != "" {
				t.Setenv("NODE_RAILS_SOLANA_CHAIN_RPC_URL", envRPC)
			}
			flags := baseFlags(f.URL())
			flags.from = prior
			flags.operatorID, flags.nodeID = -1, -1
			out := runInitT(t, flags)
			cfg := loadGenerated(t, out)
			sol := cfg.SolanaRail()
			if sol == nil {
				t.Fatalf("the Solana rail was dropped:\n%s", out)
			}
			if cfg.SolanaRailBasePath() != "/solana" || sol.Zs.OperatorID != 7 || sol.Zs.NodeID != 3 ||
				sol.Zs.TicketTTL != 20*time.Second || sol.Zs.MinCharge.Lamports != 5000 || !sol.Chain.ResolvedOpenStrict {
				t.Errorf("rail not carried: path %q, ids %d/%d, ttl %s, lamports %d, strict %v:\n%s",
					cfg.SolanaRailBasePath(), sol.Zs.OperatorID, sol.Zs.NodeID, sol.Zs.TicketTTL,
					sol.Zs.MinCharge.Lamports, sol.Chain.ResolvedOpenStrict, out)
			}
			if envRPC != "" && strings.Contains(out, "SECRET") {
				t.Errorf("the environment's rpc_url was written to the file:\n%s", out)
			}
			if envRPC == "" && sol.Chain.ResolvedRPCURL != "https://devnet.rpc.example" {
				t.Errorf("rail rpc %q, want the file's", sol.Chain.ResolvedRPCURL)
			}
		})
	}
}

// devnet is a Solana cluster's name in its config, so a bare --network=devnet
// is refused with the spelling that works rather than read as an algod
// network.
func TestInit_BareSolanaClusterNamesTheSolanaSpelling(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	flags := baseFlags(f.URL())
	flags.network = "devnet"
	var stdout, stderr bytes.Buffer
	err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "--network=solana-devnet") {
		t.Fatalf("err = %v, want solana-devnet suggested", err)
	}
}

// A written Solana config's next steps name its key forms and the
// fund-signer command against that file, quoted so it runs as shown.
func TestInit_SolanaNextSteps(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	flags := baseFlags(f.URL())
	flags.network = "solana-devnet"
	flags.out = filepath.Join(t.TempDir(), "my node", "config.yaml")
	var stdout, stderr bytes.Buffer
	if err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runInit: %v\n%s", err, stderr.String())
	}
	for _, want := range []string{"solana-keygen", "zs-node fund-signer --config '" + flags.out + "'"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("next steps lack %q:\n%s", want, stdout.String())
		}
	}
}

// Once the chain check found the signing key in this shell, the next steps
// say to keep it set rather than ask for a key that already loaded.
func TestInit_NextStepsWhenTheKeyLoaded(t *testing.T) {
	for _, tc := range []struct {
		solana, relayOnly, keyLoaded, wantFundSigner bool
	}{
		{solana: false, keyLoaded: true},
		{solana: false, keyLoaded: false},
		{solana: true, keyLoaded: true, wantFundSigner: true},
		{solana: true, keyLoaded: false, wantFundSigner: true},
		// A relay spends no SOL, so it is never sent to fund-signer.
		{solana: true, relayOnly: true, keyLoaded: true},
		{solana: true, relayOnly: true, keyLoaded: false},
	} {
		var out bytes.Buffer
		p := newPrompter(strings.NewReader(""), &out, true, true)
		f := initFlags{out: filepath.Join(t.TempDir(), "localnet.yaml")}
		plan := &configPlan{Solana: tc.solana, RelayOnly: tc.relayOnly, SigningKeyLoaded: tc.keyLoaded}
		if err := install(f, p, plan, []byte("# config\n"), &out); err != nil {
			t.Fatal(err)
		}
		asks := strings.Contains(out.String(), "_MNEMONIC=")
		if asks == tc.keyLoaded || tc.keyLoaded != strings.Contains(out.String(), "keep it set") {
			t.Errorf("%+v: asks for the key = %v:\n%s", tc, asks, out.String())
		}
		if got := strings.Contains(out.String(), "zs-node fund-signer"); got != tc.wantFundSigner {
			t.Errorf("%+v: fund-signer step = %v, want %v:\n%s", tc, got, tc.wantFundSigner, out.String())
		}
	}
}

// --network solana-<cluster> writes the chain block the node loads in place
// of the Algorand settings, for each cluster preset.
func TestInit_SolanaNetworkWritesTheChainBlock(t *testing.T) {
	for _, cluster := range zsescrow.Clusters() {
		t.Run(cluster, func(t *testing.T) {
			f := newFakeLLM(t, "test-org/m", 4096)
			flags := baseFlags(f.URL())
			flags.network = "solana-" + cluster
			out := runInitT(t, flags)
			cfg := loadGenerated(t, out)
			preset, _ := zsescrow.ClusterPreset(cluster)
			if !cfg.Chain.Solana() || cfg.Chain.Network != cluster || cfg.Chain.ResolvedRPCURL != preset.RPCEndpoint ||
				cfg.Chain.ResolvedProgram != preset.Program {
				t.Errorf("chain = %+v, want rail solana on the %s preset", cfg.Chain, cluster)
			}
			for _, algorandOnly := range []string{"algod:", "escrow_app_id:", "ZeroSignalEscrow"} {
				if strings.Contains(out, algorandOnly) {
					t.Errorf("a Solana config carries %q:\n%s", algorandOnly, out)
				}
			}
			if cfg.Zs.OperatorID != 7 || cfg.Zs.NodeID != 1 || cfg.Zs.EscrowAppID != 0 {
				t.Errorf("ids %d/%d, escrow app %d", cfg.Zs.OperatorID, cfg.Zs.NodeID, cfg.Zs.EscrowAppID)
			}
		})
	}
}

// A Solana relay needs no escrow_app_id: it reads the program its chain
// block names.
func TestInit_SolanaRelayOnly(t *testing.T) {
	flags := initFlags{
		out: "-", relayOnly: true, nonInteractive: true, assumeYes: true, noChain: true,
		offline: true, probeMode: "none", network: "solana-devnet", operatorID: 3, nodeID: 2,
		apiKeyEnv: defaultAPIKeyEnv, margin: 0,
	}
	cfg := loadGenerated(t, runInitT(t, flags))
	if !cfg.Zs.RelayOnly || !cfg.Chain.Solana() {
		t.Errorf("relay_only = %v, solana = %v", cfg.Zs.RelayOnly, cfg.Chain.Solana())
	}
}

// A --network that names no Solana preset is refused before any question,
// rather than written as a config the node refuses.
func TestInit_RefusesAnUnknownSolanaNetwork(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	flags := baseFlags(f.URL())
	flags.network = "solana-mainnet"
	var stdout, stderr bytes.Buffer
	err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr)
	if err == nil || !strings.Contains(err.Error(), "solana-devnet | solana-localnet") {
		t.Fatalf("err = %v, want the Solana networks named", err)
	}
	if stdout.Len() != 0 {
		t.Errorf("wrote a config:\n%s", stdout.String())
	}
}

// --from must not silently reset fields the wizard doesn't ask about but the
// operator customized: logging.format, the SSE keepalive interval, and the
// settlement lapse grace. A re-run that changed these would be a real
// regression on the "your settings survive" promise.
func TestInit_FromPreservesUnaskedFields(t *testing.T) {
	f := newFakeLLM(t, "Qwen/Qwen3-8B", 8192)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
server:
  listen: "0.0.0.0:9090"
  sse_keepalive_interval: "45s"
algod:
  network: "testnet"
logging:
  level: "debug"
  format: "json"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 1
  node_id: 1
  settlement_lapse_grace_seconds: 600
  default_pricing:
    input_rate: 0.5
    output_rate: 1.0
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	flags := baseFlags(f.URL())
	flags.from = prior
	flags.operatorID = -1
	flags.nodeID = -1
	cfg := loadGenerated(t, runInitT(t, flags))

	if cfg.Logging.Format != "json" {
		t.Errorf("logging.format = %q, want json (must survive --from)", cfg.Logging.Format)
	}
	if cfg.Logging.Level != "debug" {
		t.Errorf("logging.level = %q, want debug", cfg.Logging.Level)
	}
	if cfg.Server.SSEKeepAliveInterval.String() != "45s" {
		t.Errorf("sse_keepalive = %v, want 45s", cfg.Server.SSEKeepAliveInterval)
	}
	if cfg.Zs.SettlementLapseGraceSeconds != 600 {
		t.Errorf("settlement_lapse_grace = %d, want 600", cfg.Zs.SettlementLapseGraceSeconds)
	}
}

// A model named explicitly with --models but with no checkable identity must
// still be excluded — emitting it produces a catalog entry the provenance gate
// silently drops at runtime, i.e. a model that serves nobody. The serveable
// sibling keeps the catalog non-empty so the run completes.
func TestInit_ModelsFlagRespectsProvenance(t *testing.T) {
	f := newFakeLLM(t, "org/good-model", 4096)
	f.extraModels = []string{"my-private-finetune"}
	flags := baseFlags(f.URL())
	flags.models = "org/good-model,my-private-finetune"
	out := runInitT(t, flags)
	cfg := loadGenerated(t, out)

	if _, ok := cfg.Zs.Models["my-private-finetune"]; ok {
		t.Error("an explicitly-requested provenance-failing model was written into the catalog")
	}
	if _, ok := cfg.Zs.Models["org/good-model"]; !ok {
		t.Error("the serveable model should still be in the catalog")
	}
}

// An embedding model advertised alongside chat models must not land in the
// generated catalog — the node has no /v1/embeddings route, so it would serve
// nobody. The chat model beside it keeps the run going.
func TestInit_ExcludesEmbeddingModels(t *testing.T) {
	f := newFakeLLM(t, "org/good-chat-model", 8192)
	f.extraModels = []string{"text-embedding-nomic-embed-text-v1.5"}
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if _, ok := cfg.Zs.Models["text-embedding-nomic-embed-text-v1.5"]; ok {
		t.Error("an embedding model was written into the served catalog")
	}
	if _, ok := cfg.Zs.Models["org/good-chat-model"]; !ok {
		t.Error("the chat model should remain in the catalog")
	}
	if !strings.Contains(out, "embedding") {
		t.Errorf("the run should note the embedding exclusion:\n%s", out)
	}
}

// A backend that advertises no serveable model and has no default price gives
// an actionable error, not the "this is a wizard bug" internal message.
func TestInit_NoServeableModelActionableError(t *testing.T) {
	// A model id that fails the provenance gate (offline) leaves an empty
	// serve set, and offline means no catalog default either.
	f := newFakeLLM(t, "unserveable-local-name", 4096)
	flags := baseFlags(f.URL())
	var stdout, stderr bytes.Buffer
	err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected an error when no model is serveable and there's no default")
	}
	if strings.Contains(err.Error(), "wizard bug") {
		t.Errorf("got the internal wizard-bug error instead of an actionable one: %v", err)
	}
	if !strings.Contains(err.Error(), "empty catalog") {
		t.Errorf("error should explain the empty-catalog condition: %v", err)
	}
}

// Re-running against the config it just produced must change nothing.
func TestInit_IsIdempotent(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	first := runInitT(t, baseFlags(f.URL()))

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags(f.URL())
	flags.from = path
	flags.operatorID = -1
	flags.nodeID = -1
	second := runInitT(t, flags)

	if diff := diffText([]byte(first), []byte(second)); diff != "" {
		t.Errorf("re-running against its own output changed settings:\n%s", diff)
	}
}

// A model with no checkable identity is dropped by the always-on provenance
// gate at startup. Shipping one would produce a config that loads and serves
// nothing, so it must be excluded and called out instead.
func TestInit_ExcludesProvenanceFailures(t *testing.T) {
	f := newFakeLLM(t, "org/good-model", 4096)
	f.extraModels = []string{"my-private-finetune"}
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if _, ok := cfg.Zs.Models["my-private-finetune"]; ok {
		t.Error("a model the provenance gate would drop was written into the catalog")
	}
	if _, ok := cfg.Zs.Models["org/good-model"]; !ok {
		t.Error("the serveable model should remain in the catalog")
	}
	if !strings.Contains(out, "provenance gate") {
		t.Errorf("the generated file should explain the exclusion:\n%s", out)
	}
}

// An org/model id needs no explicit source — config.inferModelSources derives
// one at load — so emitting a redundant field would just be noise.
func TestInit_OmitsDerivableSource(t *testing.T) {
	f := newFakeLLM(t, "Qwen/Qwen2.5-7B-Instruct", 32768)
	out := runInitT(t, baseFlags(f.URL()))
	if strings.Contains(out, `source: "hf:Qwen/Qwen2.5-7B-Instruct"`) {
		t.Error("source was written for an id the node already derives it from")
	}
	// And the derived identity must actually hold up in the loader.
	cfg := loadGenerated(t, out)
	if _, ok := cfg.Zs.Models["Qwen/Qwen2.5-7B-Instruct"]; !ok {
		t.Error("the model was excluded despite having a derivable source")
	}
}

// A frontier-whitelisted open-weights id (GLM/Kimi) has its public HF repo
// attached at load by config.applyFrontierHFSources. --from re-reads a LOADED
// config, so that node-owned value must not come back out as an operator
// declaration: re-runs would keep re-emitting it, and an explicit source wins
// forever after — pinning the operator to whatever the curated map said the day
// they last ran the wizard.
func TestInit_FromOmitsFrontierDerivedSource(t *testing.T) {
	f := newFakeLLM(t, "glm-5.2", 128000)
	prior := filepath.Join(t.TempDir(), "existing.yaml")
	priorYAML := fmt.Sprintf(`
algod:
  network: "testnet"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    glm-5.2:
      pricing:
        input_rate: 0.6
        output_rate: 2.2
`, f.URL())
	if err := os.WriteFile(prior, []byte(priorYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	// The premise: loading that config DOES attach the repo.
	priorCfg, err := config.Load(prior)
	if err != nil {
		t.Fatalf("load prior: %v", err)
	}
	if got := priorCfg.Zs.Models["glm-5.2"].Source; got != "hf:zai-org/GLM-5.2" {
		t.Fatalf("prior load Source = %q, want the derived hf:zai-org/GLM-5.2", got)
	}

	flags := baseFlags(f.URL())
	flags.from = prior
	flags.operatorID = -1
	flags.nodeID = -1
	out := runInitT(t, flags)

	if strings.Contains(out, "source:") {
		t.Errorf("the node-derived frontier source leaked into the generated YAML:\n%s", out)
	}
	// It must still resolve to the same identity — derived again at load.
	cfg := loadGenerated(t, out)
	if got := cfg.Zs.Models["glm-5.2"].Source; got != "hf:zai-org/GLM-5.2" {
		t.Errorf("regenerated config Source = %q, want the derived hf:zai-org/GLM-5.2", got)
	}
}

func TestInit_ReportJSON(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	dir := t.TempDir()
	flags := baseFlags(f.URL())
	flags.report = filepath.Join(dir, "report.json")
	runInitT(t, flags)

	raw, err := os.ReadFile(flags.report)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	var rep struct {
		Runtime  string `json:"runtime"`
		Provider string `json:"llm_provider"`
		Models   []struct {
			ID      string            `json:"id"`
			Origins map[string]string `json:"origins"`
		} `json:"models"`
	}
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("parse report: %v", err)
	}
	if rep.Runtime != "vllm" {
		t.Errorf("report runtime = %q, want vllm", rep.Runtime)
	}
	if len(rep.Models) != 1 || rep.Models[0].Origins["context_window"] != "runner" {
		t.Errorf("report should record per-field origins, got %+v", rep.Models)
	}
}

// --dry-run must leave the target file untouched.
func TestInit_DryRunWritesNothing(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("# original\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags(f.URL())
	flags.out = path
	flags.dryRun = true

	var stdout, stderr bytes.Buffer
	if err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runInit: %v\n%s", err, stderr.String())
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != "# original\n" {
		t.Errorf("--dry-run modified the file: %q", after)
	}
	if !strings.Contains(stdout.String(), "llm:") {
		t.Error("--dry-run should still print the config it would have written")
	}
}

// The ledger path is relative to the working directory, so a second config
// written beside config.yaml (LOCALNET.md's localnet.yaml in node/) must get
// its own ledger: sharing one would have the localnet node open the real
// node's tickets. config.yaml keeps the name it always had.
func TestInit_SettlementLedgerNamedAfterTheConfig(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	dir := t.TempDir()
	for name, want := range map[string]string{
		"config.yaml":   "./settlement.db",
		"localnet.yaml": "./localnet.settlement.db",
	} {
		flags := baseFlags(f.URL())
		flags.out = filepath.Join(dir, name)
		runInitT(t, flags)
		written, err := os.ReadFile(flags.out)
		if err != nil {
			t.Fatal(err)
		}
		if got := loadGenerated(t, string(written)).Zs.SettlementDBPath; got != want {
			t.Errorf("%s: settlement_db_path = %q, want %q", name, got, want)
		}
	}
	if got := settlementDBPathFor("-"); got != "./settlement.db" {
		t.Errorf("stdout: settlement_db_path = %q, want ./settlement.db", got)
	}
}

func TestSettlementDBPathFor(t *testing.T) {
	for in, want := range map[string]string{
		"config.yaml":      "./settlement.db",
		"config.yml":       "./settlement.db",
		"/etc/zs/config":   "./settlement.db",
		"-":                "./settlement.db",
		".yaml":            "./settlement.db",
		"..":               "./settlement.db",
		"localnet.yaml":    "./localnet.settlement.db",
		"foo.bar.yaml":     "./foo.bar.settlement.db",
		"noext":            "./noext.settlement.db",
		"/etc/x/node.yaml": "./node.settlement.db",
	} {
		if got := settlementDBPathFor(in); got != want {
			t.Errorf("settlementDBPathFor(%q) = %q, want %q", in, got, want)
		}
	}
}

// Re-running init over a config without --from keeps its ledger. A new
// default would start the node on an empty ledger and strand the tickets it
// served but hasn't settled.
func TestInit_RerunKeepsTheLedger(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	path := filepath.Join(t.TempDir(), "node.yaml")
	if err := os.WriteFile(path, []byte("zs:\n  settlement_db_path: \"./settlement.db\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags(f.URL())
	flags.out = path
	runInitT(t, flags)
	written, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := loadGenerated(t, string(written)).Zs.SettlementDBPath; got != "./settlement.db" {
		t.Errorf("settlement_db_path = %q, want the overwritten config's ./settlement.db", got)
	}
}

// --from seeds the ledger path too, so a localnet config seeded from the
// operator's config.yaml would share its ledger. Init says so.
func TestInit_FromSharedLedgerIsNoted(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	dir := t.TempDir()
	flags := baseFlags(f.URL())
	flags.out = filepath.Join(dir, "config.yaml")
	runInitT(t, flags)

	flags.from = flags.out
	flags.out = filepath.Join(dir, "localnet.yaml")
	runInitT(t, flags)
	written, err := os.ReadFile(flags.out)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(written), "shares its ledger") {
		t.Errorf("no note on the shared ledger:\n%s", written)
	}

	// Re-running a config from itself shares nothing.
	for _, name := range []string{"config.yaml", "localnet.yaml"} {
		flags.from = filepath.Join(dir, name)
		flags.out = flags.from
		runInitT(t, flags)
		written, err := os.ReadFile(flags.out)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(written), "shares its ledger") {
			t.Errorf("%s re-run from itself is noted as sharing a ledger:\n%s", name, written)
		}
	}
}

// The Algorand chain check records a loaded signing key as the Solana one
// does, so the closing hint doesn't ask for a key the shell already holds.
func TestCheckKeystore_RecordsTheLoadedKey(t *testing.T) {
	acct := crypto.GenerateAccount()
	mn, err := mnemonic.FromPrivateKey(acct.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("INITKEYSTORETEST_MNEMONIC", mn)
	t.Setenv(keystore.MnemonicURLsEnv, "")
	for addr, want := range map[string]bool{
		acct.Address.String():                     true,
		crypto.GenerateAccount().Address.String(): false,
	} {
		plan := &configPlan{}
		p := newPrompter(strings.NewReader(""), &bytes.Buffer{}, true, true)
		checkKeystore(t.Context(), p, plan, addr)
		if plan.SigningKeyLoaded != want {
			t.Errorf("signing %s: SigningKeyLoaded = %v, want %v", addr, plan.SigningKeyLoaded, want)
		}
	}
}

// Writing over an existing config must keep a copy — a wizard that destroys a
// hand-tuned file is worse than no wizard.
func TestInit_BacksUpExistingConfig(t *testing.T) {
	f := newFakeLLM(t, "test-org/m", 4096)
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("# hand written\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := baseFlags(f.URL())
	flags.out = path

	var stdout, stderr bytes.Buffer
	if err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr); err != nil {
		t.Fatalf("runInit: %v\n%s", err, stderr.String())
	}
	backup, err := os.ReadFile(path + ".bak")
	if err != nil {
		t.Fatalf("no backup written: %v", err)
	}
	if string(backup) != "# hand written\n" {
		t.Errorf("backup = %q, want the original contents", backup)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("config not written: %v", err)
	}
}

// An unreachable backend must fail loudly rather than emit a config that
// cannot work.
func TestInit_UnreachableBackendFails(t *testing.T) {
	flags := baseFlags("http://127.0.0.1:1/v1")
	var stdout, stderr bytes.Buffer
	err := runInit(context.Background(), flags, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("expected an error for an unreachable backend")
	}
	if stdout.Len() != 0 {
		t.Errorf("a config was emitted despite the failure: %q", stdout.String())
	}
}

func TestInit_RejectsBadProbeMode(t *testing.T) {
	flags := baseFlags("http://127.0.0.1:1/v1")
	flags.probeMode = "aggressive"
	err := runInit(context.Background(), flags, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "invalid probe mode") {
		t.Errorf("err = %v, want an invalid-probe-mode error", err)
	}
}

// Non-interactive mode must never block on a prompt: a missing required value
// is an error, not a hang.
func TestInit_NonInteractiveRequiresBaseURL(t *testing.T) {
	flags := baseFlags("")
	err := runInit(context.Background(), flags, strings.NewReader(""), io.Discard, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "required in --non-interactive mode") {
		t.Errorf("err = %v, want a required-value error", err)
	}
}

// askSecret prompts for the upstream key when the env var is unset. On a
// non-terminal stdin (tests, pipes) it falls back to a normal line read, so a
// scripted key still reaches the probe.
func TestAskSecret_NonTerminalFallback(t *testing.T) {
	var out bytes.Buffer
	p := newPrompter(strings.NewReader("sk-typed-key\n"), &out, false, false)
	if got := p.askSecret("Key"); got != "sk-typed-key" {
		t.Errorf("askSecret = %q, want the typed key", got)
	}
}

// A blank answer is valid — a backend that needs no auth takes an empty key.
func TestAskSecret_BlankIsAllowed(t *testing.T) {
	var out bytes.Buffer
	p := newPrompter(strings.NewReader("\n"), &out, false, false)
	if got := p.askSecret("Key"); got != "" {
		t.Errorf("askSecret with blank input = %q, want empty", got)
	}
}

// Non-interactive runs never block on the secret prompt.
func TestAskSecret_SilentReturnsEmpty(t *testing.T) {
	var out bytes.Buffer
	p := newPrompter(strings.NewReader("ignored\n"), &out, true, false)
	if got := p.askSecret("Key"); got != "" {
		t.Errorf("askSecret in silent mode = %q, want empty", got)
	}
	if out.Len() != 0 {
		t.Errorf("silent mode should not prompt, wrote: %q", out.String())
	}
}

func TestApplyMargin(t *testing.T) {
	cr := 0.30
	got := applyMargin(&probe.Pricing{Input: 2, Output: 6, CacheRead: &cr}, 20)
	if got.Input != 2.4 || got.Output != 7.2 {
		t.Errorf("rates = %v/%v, want 2.4/7.2", got.Input, got.Output)
	}
	if got.CacheRead == nil || *got.CacheRead != 0.36 {
		t.Errorf("cache read = %v, want 0.36", got.CacheRead)
	}
	if applyMargin(nil, 20) != nil {
		t.Error("a nil upstream cost must produce no rate")
	}
}

// A long-context (surcharge) tier is grossed up by the SAME margin as the base
// rates (the threshold is never scaled), so a >threshold request covers the
// operator's higher upstream bill plus margin.
func TestApplyMargin_LongContextTier(t *testing.T) {
	cr, hcr := 0.3, 0.6
	got := applyMargin(&probe.Pricing{
		Input: 2, Output: 6, CacheRead: &cr,
		LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: &hcr},
	}, 20)
	if got.LongContext == nil {
		t.Fatal("tier not projected")
	}
	lc := got.LongContext
	if lc.ThresholdTokens != 200000 {
		t.Errorf("threshold = %d, want 200000 (never scaled)", lc.ThresholdTokens)
	}
	if lc.Input != 4.8 || lc.Output != 14.4 {
		t.Errorf("high rates = %v/%v, want 4.8/14.4 (base 20%% margin)", lc.Input, lc.Output)
	}
	if lc.CacheRead == nil || *lc.CacheRead != 0.72 {
		t.Errorf("high cache = %v, want 0.72", lc.CacheRead)
	}
}

// Both of these describe a node that will not work — one nobody can reach, one
// that will not boot — so neither may sit in the informational group where an
// operator scrolls past it. Pinned because the severity lives in a bare string
// prefix that is easy to drop while editing the wording.
func TestNoteSeverity_UnreachableAndUnbootableAreWarnings(t *testing.T) {
	for _, solana := range []bool{false, true} {
		note := baseURLNote("https://node.example", ":9090", solana, false)
		if note == "" {
			t.Fatal("setup: expected a port-mismatch note")
		}
		if sev, _ := noteSeverity(note); sev != "WARN" {
			t.Errorf("on-chain baseUrl mismatch severity (solana %v) = %s, want WARN: %s", solana, sev, note)
		}
		// A Solana operator has no updateNodeUrl or ip_sync to reach for.
		if solana {
			if !strings.Contains(note, "update_node_url") ||
				strings.Contains(note, "updateNodeUrl") || strings.Contains(note, "ip_sync") {
				t.Errorf("Solana note does not name Solana's fix alone: %s", note)
			}
		} else if !strings.Contains(note, "updateNodeUrl") {
			t.Errorf("Algorand note does not name updateNodeUrl: %s", note)
		}
	}
	// A matching port stays silent.
	if got := baseURLNote("https://node.example:9090", ":9090", false, false); got != "" {
		t.Errorf("matching port produced a note: %s", got)
	}

	// The missing-API-key note is built inline in runInit; assert the severity
	// on the emitted text so a reworded copy can't silently demote it.
	const keyNote = "WARN: llm.provider: openai_passthrough requires a non-empty NODE_LLM_OPENAI_API_KEY at startup"
	if sev, _ := noteSeverity(keyNote); sev != "WARN" {
		t.Errorf("missing-API-key severity = %s, want WARN", sev)
	}
}

// A wizard run that ends without showing its findings is how an operator
// misses that models were dropped or a rate came off a stale tier — the YAML
// header carrying them is a comment block nobody re-opens.
func TestPrintFindings(t *testing.T) {
	var out strings.Builder
	p := newPrompter(strings.NewReader(""), &out, false, false)
	printFindings(p, []string{
		"1 embedding model(s) excluded — this node serves chat and image models.",
		"WARN: grok-4.5: long_context.cache_read_rate (1.1) is a smaller discount.",
		"ERROR: mystery: dropped by the provenance gate hint: declare a source.",
	}, "config.yaml")
	got := out.String()

	// Worst first: an operator reading top-down hits the blocking problems
	// before the remarks.
	iErr := strings.Index(got, "ERROR")
	iWarn := strings.Index(got, "WARN")
	iInfo := strings.Index(got, "info")
	if iErr < 0 || iWarn < 0 || iInfo < 0 {
		t.Fatalf("missing a severity group:\n%s", got)
	}
	if !(iErr < iWarn && iWarn < iInfo) {
		t.Errorf("severities out of order (error %d, warn %d, info %d):\n%s", iErr, iWarn, iInfo, got)
	}
	// The severity prefix is consumed into the label, not repeated in the body.
	if strings.Contains(got, "WARN: grok-4.5") {
		t.Errorf("severity prefix leaked into the body:\n%s", got)
	}
	// The hint is the actionable half — it gets its own line, not a paragraph.
	if !strings.Contains(got, "\n         declare a source.") {
		t.Errorf("hint was not split onto its own line:\n%s", got)
	}
	if !strings.Contains(got, "All 3 findings are repeated in the header of config.yaml.") {
		t.Errorf("missing the pointer back to the file:\n%s", got)
	}

	// A silent (scripted) run still reports: an unattended regen that drops
	// models must not exit quietly.
	out.Reset()
	silent := newPrompter(strings.NewReader(""), &out, true, true)
	printFindings(silent, []string{"ERROR: mystery: dropped."}, "config.yaml")
	if !strings.Contains(out.String(), "ERROR") {
		t.Errorf("findings suppressed in non-interactive mode:\n%s", out.String())
	}

	// No findings, no section.
	out.Reset()
	printFindings(p, nil, "config.yaml")
	if out.String() != "" {
		t.Errorf("printed a header with no findings:\n%s", out.String())
	}
}

// The generated YAML's origin breadcrumb has to name WHICH models.dev provider
// supplied the numbers. A model resold by a dozen gateways has a dozen
// different rate cards under one id, so a bare "models.dev" doesn't let an
// operator tell a correct price from a wrong one at review time.
func TestDescribeOrigins_NamesCatalogProvider(t *testing.T) {
	m := probe.Model{
		CatalogID: "xai/grok-4.5",
		Origins: map[string]probe.Origin{
			"context_window": probe.OriginCatalog,
			"tool_use":       probe.OriginProbe,
		},
	}
	if got, want := describeOrigins(m), "models.dev (xai), probe"; got != want {
		t.Errorf("origins = %q, want %q", got, want)
	}

	// Non-catalog origins are untouched, and a catalog origin with no matched
	// entry degrades to the bare label rather than emitting empty parens.
	m.CatalogID = ""
	if got, want := describeOrigins(m), "models.dev, probe"; got != want {
		t.Errorf("origins without a catalog id = %q, want %q", got, want)
	}
}

// A cache-read rate that isn't below the input rate is the same as not
// declaring one, so writing it would look like a deliberate (and pointless)
// choice.
func TestApplyMargin_DropsNonDiscountCacheRate(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cacheRead float64
		wantSet   bool
	}{
		{"real discount", 0.05, true},
		{"free cached reads", 0, true},
		{"same as input", 0.2, false},
		{"above input", 0.5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cr := tc.cacheRead
			got := applyMargin(&probe.Pricing{Input: 0.2, Output: 0.2, CacheRead: &cr}, 0)
			if (got.CacheRead != nil) != tc.wantSet {
				t.Errorf("cache read set = %v (%v), want %v", got.CacheRead != nil, got.CacheRead, tc.wantSet)
			}
		})
	}
}

// The catalog's long-context tier is hand-curated upstream and drifts out of
// step with the base rates it was derived from. A tier whose cached reads are a
// relatively SMALLER discount than the base tier's is the signature of that
// drift; a tier that scales proportionally (or discounts harder) is not.
func TestSuspectLongContextCacheDiscount(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	for _, tc := range []struct {
		name string
		cost *probe.Pricing
		want bool
	}{
		{
			// grok-4.5 as models.dev served it: base cached reads are 15% of
			// input, the tier's are 25%.
			name: "tier discounts less than base",
			cost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(1)}},
			want: true,
		},
		{
			// The same model priced correctly: everything doubles above the
			// threshold, so the ratio is unchanged. This is what the check must
			// report once the upstream tier is corrected — the note has to go
			// quiet on its own, without a code change.
			name: "tier scales proportionally",
			cost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(0.6)}},
		},
		{
			// Why the check is not a substitute for reading the RIGHT provider's
			// card. A reseller quoting the same model at a worse base cached rate
			// (0.5 vs the vendor's 0.3) against the same stale 1.0 tier is exactly
			// proportional, so nothing fires — the run that overcharges cached
			// reads is also the run that stays silent about the tier.
			name: "proportional but off the wrong provider's card",
			cost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.5),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(1)}},
		},
		{
			// A provider that doubles input but holds the cached rate flat is
			// discounting HARDER above the threshold — legitimate, not drift.
			name: "tier discounts harder",
			cost: &probe.Pricing{Input: 3, Output: 15, CacheRead: ptr(0.3),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 6, Output: 30, CacheRead: ptr(0.3)}},
		},
		{"no cost", nil, false},
		{
			name: "flat pricing",
			cost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3)},
		},
		{
			name: "no base cache rate",
			cost: &probe.Pricing{Input: 2, Output: 6,
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(1)}},
		},
		{
			name: "no tier cache rate",
			cost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12}},
		},
		{
			// A free model has no ratio to compare — must not divide by zero.
			name: "zero rates",
			cost: &probe.Pricing{Input: 0, Output: 0, CacheRead: ptr(0),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 0, Output: 0, CacheRead: ptr(0)}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := suspectLongContextCacheDiscount(tc.cost); got != tc.want {
				t.Errorf("suspect = %v, want %v", got, tc.want)
			}
		})
	}
}

// pricedReport is a one-model report shaped like a catalog-priced chat model,
// for driving askModels without a live backend.
func pricedReport(id string, cost *probe.Pricing) *probe.Report {
	return &probe.Report{Models: []probe.Model{{
		ID:           id,
		Provenance:   probe.ProvenanceFrontier,
		UpstreamCost: cost,
	}}}
}

// A stale long-context tier in the catalog would otherwise become the
// operator's published rate with nothing said about it — the node's
// high >= base validator still passes, and so does applyMargin's discount test.
func TestAskModels_NotesSuspectLongContextCacheTier(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	stale := func() *probe.Pricing {
		return &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3),
			LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(1)}}
	}
	const want = "long_context.cache_read_rate"

	notesFor := func(t *testing.T, rep *probe.Report, prior *config.Config) string {
		t.Helper()
		plan := &configPlan{}
		p := newPrompter(strings.NewReader(""), io.Discard, true, true)
		askModels(initFlags{}, p, plan, rep, prior, nil)
		return strings.Join(plan.Notes, "\n")
	}

	t.Run("catalog-derived stale tier is flagged", func(t *testing.T) {
		notes := notesFor(t, pricedReport("grok-4.5", stale()), nil)
		if !strings.Contains(notes, want) {
			t.Errorf("no long-context note in:\n%s", notes)
		}
	})

	t.Run("correctly scaled tier is silent", func(t *testing.T) {
		cost := stale()
		cost.LongContext.CacheRead = ptr(0.6)
		notes := notesFor(t, pricedReport("grok-4.5", cost), nil)
		if strings.Contains(notes, want) {
			t.Errorf("unexpected long-context note in:\n%s", notes)
		}
	})

	t.Run("backend reporting no cached tokens is silent", func(t *testing.T) {
		// The cache-read rates are dropped entirely, so there is no rate left
		// to cast doubt on.
		rep := pricedReport("grok-4.5", stale())
		no := false
		rep.Models[0].CachedTokens = &no
		notes := notesFor(t, rep, nil)
		if strings.Contains(notes, want) {
			t.Errorf("unexpected long-context note in:\n%s", notes)
		}
	})

	t.Run("operator's own rate is not second-guessed", func(t *testing.T) {
		// --from preserved a hand-written rate, so the catalog never priced
		// this model on this run.
		prior := &config.Config{}
		prior.Zs.Models = map[string]config.ModelConfig{"grok-4.5": {Pricing: &config.ModelPricing{
			InputRate: ptr(2), OutputRate: ptr(6), CacheReadRate: ptr(0.3),
			LongContext: &config.LongContextPricing{
				ThresholdTokens: 200000, InputRate: ptr(4), OutputRate: ptr(12), CacheReadRate: ptr(1),
			},
		}}}
		notes := notesFor(t, pricedReport("grok-4.5", stale()), prior)
		if strings.Contains(notes, want) {
			t.Errorf("unexpected long-context note in:\n%s", notes)
		}
	})
}

func TestDiffText(t *testing.T) {
	old := []byte("# comment\nlisten: a\nport: 1\n")
	updated := []byte("# different comment\nlisten: b\nport: 1\n")
	diff := diffText(old, updated)

	if !strings.Contains(diff, "+ listen: b") || !strings.Contains(diff, "- listen: a") {
		t.Errorf("diff missing the changed line:\n%s", diff)
	}
	if strings.Contains(diff, "comment") {
		t.Errorf("comment churn should not appear in the diff:\n%s", diff)
	}
	if strings.Contains(diff, "port") {
		t.Errorf("unchanged lines should not appear in the diff:\n%s", diff)
	}
	if diffText(old, old) != "" {
		t.Error("identical inputs should produce an empty diff")
	}
}

// TestInit_DiscoversImageModel drives a full init run against a backend that
// advertises an image model (image_price on /v1/models) and asserts the
// generated config carries an openai_passthrough image_llm block plus a
// per-model image: block priced from image_price × margin — and that the daemon
// loads it.
func TestInit_DiscoversImageModel(t *testing.T) {
	f := newFakeLLM(t, "Qwen/Qwen2.5-7B-Instruct", 32768)
	f.imageModels = map[string]int64{"grok-2-image-1212": 700000000} // 7e8 / 1e10 = $0.07
	t.Setenv(imageAPIKeyEnv, "xai-key")

	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if cfg.ImageLLM.Provider != config.ImageBackendOpenAIPassthrough {
		t.Fatalf("image_llm.provider = %q, want openai_passthrough\n--- config ---\n%s", cfg.ImageLLM.Provider, out)
	}
	if cfg.ImageLLM.OpenAI.BaseURL != f.URL() {
		t.Errorf("image base_url = %q, want %q", cfg.ImageLLM.OpenAI.BaseURL, f.URL())
	}
	spec, ok := cfg.Zs.ImageModelFor("grok-2-image-1212")
	if !ok {
		t.Fatalf("image model missing from catalog; have %v", cfg.Zs.Models)
	}
	if spec.Backend != config.ImageBackendOpenAIPassthrough {
		t.Errorf("backend = %q, want openai_passthrough", spec.Backend)
	}
	// 0.07 * (1 + 20/100) = 0.084 → 84000 microUSDC.
	if spec.RateMicroUSDC() != 84000 {
		t.Errorf("image rate microUSDC = %d, want 84000", spec.RateMicroUSDC())
	}
	// The image model must carry no token pricing block (it is not a chat model).
	if mc := cfg.Zs.Models["grok-2-image-1212"]; mc.Pricing != nil {
		t.Error("image model should carry no token pricing block")
	}
	// The chat model still coexists.
	if _, ok := cfg.Zs.Models["Qwen/Qwen2.5-7B-Instruct"]; !ok {
		t.Error("chat model missing alongside the image model")
	}
}

// TestValidatePlan_ImageModelNeedsNoTokenPricing guards the fix for the case
// where an image model (priced via image_rate, so planModel.Pricing is nil) is
// present with no zs.default_pricing — validatePlan must NOT demand token
// pricing for it, or the wizard aborts before writing a valid xAI image config.
func TestValidatePlan_ImageModelNeedsNoTokenPricing(t *testing.T) {
	rate := 0.07
	p := &configPlan{
		HasLLM: true,
		Models: []planModel{{ID: "grok-2-image", Image: &planImage{Rate: &rate}}},
		// DefaultPricing nil; image model Pricing nil.
	}
	if err := validatePlan(p); err != nil {
		t.Fatalf("validatePlan rejected an image model needing no token pricing: %v", err)
	}
}

// A chat model with no pricing and no default is still rejected (the exemption
// is image-only, not a blanket skip).
func TestValidatePlan_ChatModelStillNeedsPricing(t *testing.T) {
	p := &configPlan{HasLLM: true, Models: []planModel{{ID: "gpt"}}}
	if err := validatePlan(p); err == nil {
		t.Fatal("chat model with nil pricing and no default should be rejected")
	}
}

// The YAML template emits a long_context: block for a tiered pricing entry, on
// both default_pricing and a per-model pricing block, and the rendered config
// loads through the real daemon validator.
func TestRenderConfig_LongContextTier(t *testing.T) {
	hcr := 0.72
	tier := func() *planLongContext {
		return &planLongContext{ThresholdTokens: 200000, Input: 4.8, Output: 14.4, CacheRead: &hcr}
	}
	p := &configPlan{
		HasLLM:         true,
		Provider:       "openai_passthrough",
		DefaultPricing: &planPricing{Input: 2.4, Output: 7.2, LongContext: tier()},
		Models: []planModel{{
			ID:      "grok-4.5",
			Pricing: &planPricing{Input: 2.4, Output: 7.2, LongContext: tier()},
			Context: &planContext{ContextWindow: 256000},
		}},
	}
	out, err := renderConfig(p)
	if err != nil {
		t.Fatalf("renderConfig: %v", err)
	}
	s := string(out)
	for _, want := range []string{
		"long_context:",
		"threshold_tokens: 200000",
		"input_rate: 4.8",
		"output_rate: 14.4",
		"cache_read_rate: 0.72",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("rendered config missing %q:\n%s", want, s)
		}
	}
	// The per-model tier renders one indent deeper than default_pricing's (10 vs 6
	// leading spaces on threshold_tokens) — proves both scopes emit, not just one.
	if !strings.Contains(s, "      threshold_tokens: 200000") {
		t.Errorf("default_pricing long_context not at the expected 6-space indent:\n%s", s)
	}
	if !strings.Contains(s, "          threshold_tokens: 200000") {
		t.Errorf("per-model long_context not at the expected 10-space indent:\n%s", s)
	}
}

// TestInit_XAIModelMix reproduces the real xAI /v1/models shape: chat models,
// an image model with a price, an image model WITHOUT a price (grok-imagine),
// and a video model. The video model must be excluded entirely (not a chat
// model, no route), both image models must land in the image_llm catalog, and
// the priceless image model must still get a rate (the non-interactive prompt
// default). The generated config must load.
func TestInit_XAIModelMix(t *testing.T) {
	f := newFakeLLM(t, "grok-4", 131072)
	f.imageModels = map[string]int64{"grok-2-image": 700000000} // $0.07
	f.imageModelsNoPrice = []string{"grok-imagine-image"}
	f.videoModels = []string{"grok-imagine-video"}
	t.Setenv(imageAPIKeyEnv, "xai-key")
	// grok-4 has no HF repo and offline probing, so give it a default price so
	// the run produces a loadable config focused on the image/video behavior.
	fl := baseFlags(f.URL())
	out := runInitT(t, fl)
	cfg := loadGenerated(t, out)

	// Video model excluded outright.
	if _, ok := cfg.Zs.Models["grok-imagine-video"]; ok {
		t.Errorf("video model should be excluded from the catalog\n%s", out)
	}
	// Both image models present with an image block and a non-zero rate.
	for _, id := range []string{"grok-2-image", "grok-imagine-image"} {
		spec, ok := cfg.Zs.ImageModelFor(id)
		if !ok {
			t.Errorf("image model %q missing from catalog", id)
			continue
		}
		if spec.RateMicroUSDC() == 0 {
			t.Errorf("image model %q has a zero image_rate (want the priced/prompted value)", id)
		}
	}
}

// TestInit_ImageToolsBinding verifies that when the operator opts in (--yes),
// the discovered image model is wired into the tool-capable chat model as
// built-in generation + edit tools, and the config loads.
func TestInit_ImageToolsBinding(t *testing.T) {
	f := newFakeLLM(t, "test-org/chat", 32768)
	f.imageModels = map[string]int64{"grok-2-image": 700000000}
	t.Setenv(imageAPIKeyEnv, "xai-key")

	out := runInitT(t, baseFlags(f.URL())) // assumeYes ⇒ confirm() returns true
	cfg := loadGenerated(t, out)

	mc, ok := cfg.Zs.Models["test-org/chat"]
	if !ok || mc.ImageTools == nil {
		t.Fatalf("chat model has no image_tools\n%s", out)
	}
	if g := mc.ImageTools.Generation; g == nil || g.Model != "grok-2-image" || !g.IsEnabled() {
		t.Errorf("generation tool = %+v, want enabled + bound to grok-2-image", g)
	}
	if e := mc.ImageTools.Edit; e == nil || e.Model != "grok-2-image" || !e.IsEnabled() {
		t.Errorf("edit tool = %+v, want enabled + bound to grok-2-image", e)
	}
	// The tool's image_rate must equal the bound image model's STANDALONE rate:
	// generation ← image_rate, edit ← image_edit_rate. (Regression guard for a
	// tool rate diverging from the model it dispatches into.)
	img, _ := cfg.Zs.ImageModelFor("grok-2-image")
	if g := mc.ImageTools.Generation; g.Rate == nil || img.Rate == nil || *g.Rate != *img.Rate {
		t.Errorf("generation tool image_rate = %v, want standalone image_rate %v", g.Rate, img.Rate)
	}
	if e := mc.ImageTools.Edit; e.Rate == nil || img.EditRate == nil || *e.Rate != *img.EditRate {
		t.Errorf("edit tool image_rate = %v, want standalone image_edit_rate %v", e.Rate, img.EditRate)
	}
}

// TestInit_RequiresNonZeroOperatorID verifies the identity gate runs first: an
// operator_id of 0 fails immediately with an actionable error, BEFORE the
// backend is interrogated, and no config is produced.
func TestInit_RequiresNonZeroOperatorID(t *testing.T) {
	f := newFakeLLM(t, "test-org/chat", 4096)
	fl := baseFlags(f.URL())
	fl.operatorID = 0 // the reserved / unset id

	var stdout, stderr bytes.Buffer
	err := runInit(context.Background(), fl, strings.NewReader(""), &stdout, &stderr)
	if err == nil {
		t.Fatal("want an error for operator_id 0, got nil")
	}
	if !strings.Contains(err.Error(), "operator_id") {
		t.Errorf("err = %v, want an operator_id message", err)
	}
	if strings.Contains(stdout.String(), "zs:") {
		t.Error("a config was produced despite the invalid id")
	}
	// Identity was asked; the model interrogation never ran (fails fast).
	if strings.Contains(stderr.String(), "Models") {
		t.Error("interrogation ran despite the invalid id — identity gate should precede it")
	}
}

// TestInit_MainnetCleanConfig verifies the convention-over-configuration
// cleanups: mainnet is the default (no algod block), the default timeouts /
// keepalive are omitted, the public listener binds all interfaces, and no
// reverse-proxy language leaks in.
func TestInit_MainnetCleanConfig(t *testing.T) {
	f := newFakeLLM(t, "test-org/chat", 8192)
	fl := baseFlags(f.URL())
	fl.network = "mainnet"
	out := runInitT(t, fl)

	for _, bad := range []string{"algod:", "sse_keepalive_interval", "write_timeout", `timeout: "0s"`, "reverse proxy"} {
		if strings.Contains(out, bad) {
			t.Errorf("mainnet fresh config should not contain %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, `listen: ":9090"`) {
		t.Errorf("public listener should bind all interfaces (dual-stack :9090):\n%s", out)
	}
	cfg := loadGenerated(t, out)
	if cfg.Algod.Network != "mainnet" {
		t.Errorf("network = %q, want mainnet (the omitted default)", cfg.Algod.Network)
	}
}

// TestInit_ImageToolsBinding_MultiModel guards the "tool rate matches the bound
// model" invariant with more than one image model: the operator picks which
// model each tool dispatches into (non-interactive ⇒ the first, sorted), and the
// tool's image_rate must be THAT model's standalone rate — never the other's.
func TestInit_ImageToolsBinding_MultiModel(t *testing.T) {
	f := newFakeLLM(t, "test-org/chat", 32768)
	f.imageModels = map[string]int64{
		"aaa-image": 200000000, // $0.02
		"zzz-image": 500000000, // $0.05
	}
	t.Setenv(imageAPIKeyEnv, "xai-key")

	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	mc := cfg.Zs.Models["test-org/chat"]
	if mc.ImageTools == nil || mc.ImageTools.Generation == nil {
		t.Fatalf("no image_tools.generation\n%s", out)
	}
	g := mc.ImageTools.Generation
	if g.Model != "aaa-image" {
		t.Errorf("generation tool model = %q, want aaa-image (first, default choice)", g.Model)
	}
	// The tool rate must be the BOUND model's image_rate, not the other model's.
	bound, _ := cfg.Zs.ImageModelFor(g.Model)
	if g.Rate == nil || bound.Rate == nil || *g.Rate != *bound.Rate {
		t.Errorf("tool rate %v != bound model %q image_rate %v", g.Rate, g.Model, bound.Rate)
	}
}

// --from re-runs the wizard over an existing config, and askDefaultPricing only
// PROMPTS for the input/output pair — everything else on the prior block has to
// be copied forward explicitly. Dropping the long-context tier there is a money
// bug, not a cosmetic one: the operator keeps paying the upstream's surcharge
// above the threshold while silently reverting to base billing.
func TestAskDefaultPricing_CarriesForwardUnpromptedFields(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	prior := &planPricing{
		Input: 2.0, Output: 6.0, CacheRead: ptr(0.30),
		LongContext: &planLongContext{ThresholdTokens: 200000, Input: 4.0, Output: 12.0, CacheRead: ptr(0.60)},
	}
	// Empty lines accept both prompted defaults.
	p := newPrompter(strings.NewReader("\n\n"), io.Discard, false, false)
	got := askDefaultPricing(p, prior)

	if got.CacheRead == nil || *got.CacheRead != 0.30 {
		t.Errorf("cache_read_rate = %v, want 0.30 carried forward", got.CacheRead)
	}
	if got.LongContext == nil {
		t.Fatalf("long_context dropped on re-run: %+v", got)
	}
	if got.LongContext.ThresholdTokens != 200000 || got.LongContext.Input != 4.0 || got.LongContext.Output != 12.0 {
		t.Errorf("long_context = %+v, want the prior tier carried forward verbatim", got.LongContext)
	}
	if got.LongContext.CacheRead == nil || *got.LongContext.CacheRead != 0.60 {
		t.Errorf("long_context.cache_read_rate = %v, want 0.60 carried forward", got.LongContext.CacheRead)
	}
	// The copy must be deep — mutating the result must not reach back into the
	// prior plan (which askModels still reads for the per-model decisions).
	*got.LongContext.CacheRead = 99
	if *prior.LongContext.CacheRead != 0.60 {
		t.Errorf("prior tier was aliased, not copied: %v", *prior.LongContext.CacheRead)
	}
}

// A threshold at or above the model's own context window can never be reached:
// reserve clamps input_count to context_window − max_output_count, and
// max_output_count is always >= 1. The catalog produces exactly this shape when
// its hand-curated tier outlives the limit.context it was written against, and
// config validation refuses it — so the wizard must drop the tier rather than
// write a config the daemon won't load.
func TestAskModels_DropsUnreachableLongContextTier(t *testing.T) {
	ptr := func(v float64) *float64 { return &v }
	report := func(window uint64) *probe.Report {
		return &probe.Report{Models: []probe.Model{{
			ID:            "grok-4.5",
			Provenance:    probe.ProvenanceFrontier,
			ContextWindow: window,
			UpstreamCost: &probe.Pricing{Input: 2, Output: 6, CacheRead: ptr(0.3),
				LongContext: &probe.LongContextPricing{ThresholdTokens: 200000, Input: 4, Output: 12, CacheRead: ptr(0.6)}},
		}}}
	}
	planFor := func(t *testing.T, window uint64) *configPlan {
		t.Helper()
		plan := &configPlan{}
		p := newPrompter(strings.NewReader(""), io.Discard, true, true)
		askModels(initFlags{}, p, plan, report(window), nil, nil)
		return plan
	}

	t.Run("threshold equal to the window is dropped with a note", func(t *testing.T) {
		plan := planFor(t, 200000)
		if len(plan.Models) != 1 {
			t.Fatalf("models = %d, want 1", len(plan.Models))
		}
		if lc := plan.Models[0].Pricing.LongContext; lc != nil {
			t.Errorf("long_context = %+v, want nil (unreachable at a 200000 window)", lc)
		}
		if !strings.Contains(strings.Join(plan.Notes, "\n"), "long_context omitted") {
			t.Errorf("no note explaining the drop; notes = %v", plan.Notes)
		}
	})

	t.Run("threshold below the window is kept", func(t *testing.T) {
		plan := planFor(t, 256000)
		lc := plan.Models[0].Pricing.LongContext
		if lc == nil || lc.ThresholdTokens != 200000 {
			t.Fatalf("long_context = %+v, want the 200000 tier kept at a 256000 window", lc)
		}
		if strings.Contains(strings.Join(plan.Notes, "\n"), "long_context omitted") {
			t.Errorf("reachable tier must not be dropped; notes = %v", plan.Notes)
		}
	})

	t.Run("an undeclared window leaves the tier alone", func(t *testing.T) {
		// context_window 0 = no declared cap; discovery supplies the ceiling at
		// runtime, so the tier may well be reachable and must not be second-guessed.
		if lc := planFor(t, 0).Models[0].Pricing.LongContext; lc == nil {
			t.Error("tier dropped with no declared window")
		}
	})
}

// The Sizing step exists because an absent context.max_output_tokens is not
// neutral: every caller that omits max_tokens then derives
// clamp(context_window/4, 256, DefaultMaxOutputCeiling), so a large-window model
// silently caps answers, and a caller that DOES ask for more meets no node-side
// cap at all and 400s at the backend after escrow is open. A non-interactive run
// takes the suggestion, so the field is never simply missing.
func TestAskSizing_SuggestsWhenNothingWasDiscovered(t *testing.T) {
	cases := []struct {
		name   string
		window uint64
		want   uint64
	}{
		// clamp(ctx/4, 256, 32768).
		{name: "mid window", window: 32768, want: 8192},
		{name: "large window clamps to the ceiling", window: 262144, want: 32768},
		{name: "tiny window floors at the minimum", window: 512, want: 256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plan := &configPlan{Models: []planModel{
				{ID: "m", Context: &planContext{ContextWindow: tc.window}},
			}}
			p := newPrompter(strings.NewReader(""), io.Discard, true, true)
			askSizing(p, plan, &probe.Report{}, nil)

			if got := plan.Models[0].Context.MaxOutputTokens; got != tc.want {
				t.Errorf("max_output_tokens = %d, want %d", got, tc.want)
			}
			if plan.Models[0].SizingWhy != originLabelSuggested {
				t.Errorf("SizingWhy = %q, want %q", plan.Models[0].SizingWhy, originLabelSuggested)
			}
		})
	}
}

// A discovered value is pre-filled rather than replaced by the suggestion, and
// the breadcrumb names the layer it came from.
func TestAskSizing_PrefersDiscoveredValue(t *testing.T) {
	plan := &configPlan{Models: []planModel{
		{ID: "m", Context: &planContext{ContextWindow: 262144, MaxOutputTokens: 65536}},
	}}
	rep := &probe.Report{Models: []probe.Model{{
		ID:      "m",
		Origins: map[string]probe.Origin{"max_output_tokens": probe.OriginProbe},
	}}}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	askSizing(p, plan, rep, nil)

	if got := plan.Models[0].Context.MaxOutputTokens; got != 65536 {
		t.Errorf("max_output_tokens = %d, want the discovered 65536 (not the ctx/4 suggestion)", got)
	}
	if plan.Models[0].SizingWhy != string(probe.OriginProbe) {
		t.Errorf("SizingWhy = %q, want %q", plan.Models[0].SizingWhy, probe.OriginProbe)
	}
}

// An operator's own declared cap outranks both discovery and the suggestion — a
// --from re-run must never silently overwrite a hand-set value.
func TestAskSizing_PriorConfigWins(t *testing.T) {
	prior := &config.Config{}
	prior.Zs.Models = map[string]config.ModelConfig{
		"m": {Context: &config.ModelContextConfig{ContextWindow: 262144, MaxOutputTokens: 4096}},
	}
	plan := &configPlan{Models: []planModel{
		{ID: "m", Context: &planContext{ContextWindow: 262144, MaxOutputTokens: 65536}},
	}}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	askSizing(p, plan, &probe.Report{}, prior)

	if got := plan.Models[0].Context.MaxOutputTokens; got != 4096 {
		t.Errorf("max_output_tokens = %d, want the operator's own 4096", got)
	}
}

// Zero is a real answer meaning "no separate cap beyond context_window", and the
// template must omit the key entirely rather than write `max_output_tokens: 0`.
func TestAskSizing_ZeroMeansNoCap(t *testing.T) {
	plan := &configPlan{Models: []planModel{
		{ID: "m", Context: &planContext{ContextWindow: 32768}},
	}}
	p := newPrompter(strings.NewReader("0\n"), io.Discard, false, false)
	askSizing(p, plan, &probe.Report{}, nil)

	if got := plan.Models[0].Context.MaxOutputTokens; got != 0 {
		t.Errorf("max_output_tokens = %d, want 0", got)
	}
	if plan.Models[0].SizingWhy != "" {
		t.Errorf("SizingWhy = %q, want empty — there is no value to annotate", plan.Models[0].SizingWhy)
	}
}

// Image models price and size by the image route; they have no token ceiling to
// ask about and must not be dragged into the Sizing loop.
func TestAskSizing_SkipsImageModels(t *testing.T) {
	plan := &configPlan{Models: []planModel{
		{ID: "sdxl", Image: &planImage{}},
	}}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	askSizing(p, plan, &probe.Report{}, nil)

	if plan.Models[0].Context != nil {
		t.Errorf("image model gained a context block: %+v", plan.Models[0].Context)
	}
}

// An interactive answer at or above the window is re-asked rather than accepted:
// a reservation covers input+output, so the fit check becomes
// input + window <= window and the node would never be selected.
func TestAskSizing_ReAsksOnAnAnswerThatWouldNeverFit(t *testing.T) {
	plan := &configPlan{Models: []planModel{
		{ID: "m", Context: &planContext{ContextWindow: 32768}},
	}}
	var out bytes.Buffer
	p := newPrompter(strings.NewReader("32768\n4096\n"), &out, false, false)
	askSizing(p, plan, &probe.Report{}, nil)

	if got := plan.Models[0].Context.MaxOutputTokens; got != 4096 {
		t.Errorf("max_output_tokens = %d, want the re-asked 4096", got)
	}
	if !strings.Contains(out.String(), "never be selected") {
		t.Errorf("no explanation of why the first answer was refused:\n%s", out.String())
	}
}

// The same shape must never survive to a written file, however it got there.
func TestValidatePlan_RejectsUnroutableOutputCap(t *testing.T) {
	base := func(maxOut, window uint64) *configPlan {
		return &configPlan{
			HasLLM:         true,
			DefaultPricing: &planPricing{Input: 1, Output: 2},
			Models: []planModel{{
				ID:      "m",
				Context: &planContext{ContextWindow: window, MaxOutputTokens: maxOut},
			}},
		}
	}
	if err := validatePlan(base(32768, 32768)); err == nil {
		t.Error("a cap equal to the window was accepted")
	}
	if err := validatePlan(base(40000, 32768)); err == nil {
		t.Error("a cap above the window was accepted")
	}
	if err := validatePlan(base(8192, 32768)); err != nil {
		t.Errorf("a cap below the window was rejected: %v", err)
	}
	// No window declared means no fit check to fail — leave it alone.
	if err := validatePlan(base(8192, 0)); err != nil {
		t.Errorf("a cap with no declared window was rejected: %v", err)
	}
}

// End-to-end: the generated config carries an output ceiling for every chat
// model, with a breadcrumb saying where it came from. A non-interactive run
// takes the suggestion, so even a backend that discloses nothing about its
// output cap produces a declared one rather than leaving callers to derive.
func TestInit_GeneratedConfigDeclaresMaxOutput(t *testing.T) {
	f := newFakeLLM(t, "Qwen/Qwen2.5-7B-Instruct", 32768)
	out := runInitT(t, baseFlags(f.URL()))

	if !strings.Contains(out, "# max_output_tokens from:") {
		t.Errorf("no breadcrumb explaining where the ceiling came from:\n%s", out)
	}
	cfg := loadGenerated(t, out)
	mc, ok := cfg.Zs.Models["Qwen/Qwen2.5-7B-Instruct"]
	if !ok || mc.Context == nil {
		t.Fatalf("model or context block missing: %+v", cfg.Zs.Models)
	}
	if mc.Context.MaxOutputTokens != 8192 { // clamp(32768/4, 256, 32768)
		t.Errorf("max_output_tokens = %d, want the 8192 suggestion", mc.Context.MaxOutputTokens)
	}
	if mc.Context.MaxOutputTokens >= mc.Context.ContextWindow {
		t.Errorf("generated an unroutable cap: %d >= window %d",
			mc.Context.MaxOutputTokens, mc.Context.ContextWindow)
	}
}

// The pre-filled default has to be one the wizard would accept. A --from re-run
// over a config the OLD probe wrote carries max_output_tokens == context_window
// verbatim — and that is precisely the config `zs-node doctor` tells operators
// to fix by re-running this wizard. Offering it back unchanged made Enter (and
// EOF, which askUint reads as Enter) re-trigger the refusal forever.
//
// Guarded by a timeout: a regression here is a hot spin, so a plain assertion
// would hang the suite instead of failing it.
func TestAskSizing_UnroutablePriorValueIsLoweredNotLooped(t *testing.T) {
	done := make(chan uint64, 1)
	go func() {
		prior := &config.Config{}
		prior.Zs.Models = map[string]config.ModelConfig{
			"m": {Context: &config.ModelContextConfig{ContextWindow: 32768, MaxOutputTokens: 32768}},
		}
		plan := &configPlan{Models: []planModel{
			{ID: "m", Context: &planContext{ContextWindow: 32768}},
		}}
		// Empty stdin: every read is EOF, i.e. "take the default".
		p := newPrompter(strings.NewReader(""), io.Discard, false, false)
		askSizing(p, plan, &probe.Report{}, prior)
		done <- plan.Models[0].Context.MaxOutputTokens
	}()

	select {
	case got := <-done:
		if got != 8192 { // clamp(32768/4, 256, 32768)
			t.Errorf("max_output_tokens = %d, want the lowered 8192", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("askSizing did not return — the re-ask loop is re-offering a default it rejects")
	}
}

// Same input non-interactively must self-correct rather than abort the whole
// run: the value flows straight into validatePlan, which would fail the wizard
// with numbers the operator never typed and write no file at all.
func TestAskSizing_NonInteractiveSelfCorrects(t *testing.T) {
	prior := &config.Config{}
	prior.Zs.Models = map[string]config.ModelConfig{
		"m": {Context: &config.ModelContextConfig{ContextWindow: 32768, MaxOutputTokens: 40000}},
	}
	plan := &configPlan{
		HasLLM:         true,
		DefaultPricing: &planPricing{Input: 1, Output: 2},
		Models:         []planModel{{ID: "m", Context: &planContext{ContextWindow: 32768}}},
	}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	askSizing(p, plan, &probe.Report{}, prior)

	if got := plan.Models[0].Context.MaxOutputTokens; got >= 32768 {
		t.Errorf("max_output_tokens = %d, want a value below the 32768 window", got)
	}
	if err := validatePlan(plan); err != nil {
		t.Errorf("a --non-interactive run must produce a valid plan, got: %v", err)
	}
}

// A degenerate window makes the proportionate suggestion (floored at
// MinDerivedMaxOutput = 256) equal to or above the window itself, so the
// suggestion the wizard offers would be rejected by its own validator.
func TestAskSizing_DegenerateWindowStillProducesAValidPlan(t *testing.T) {
	for _, window := range []uint64{128, 256, 300, 512} {
		t.Run(fmt.Sprintf("window_%d", window), func(t *testing.T) {
			plan := &configPlan{
				HasLLM:         true,
				DefaultPricing: &planPricing{Input: 1, Output: 2},
				Models:         []planModel{{ID: "m", Context: &planContext{ContextWindow: window}}},
			}
			p := newPrompter(strings.NewReader(""), io.Discard, true, true)
			askSizing(p, plan, &probe.Report{}, nil)

			got := plan.Models[0].Context.MaxOutputTokens
			if got >= window {
				t.Errorf("max_output_tokens = %d, want below the %d window", got, window)
			}
			if err := validatePlan(plan); err != nil {
				t.Errorf("wizard suggested a value its own validator rejects: %v", err)
			}
		})
	}
}

// An interactive operator who keeps entering a rejected value must not be stuck
// forever either — the re-ask is bounded like every other prompt in the wizard,
// and the value that survives is still a routable one.
func TestAskSizing_ReAskIsBounded(t *testing.T) {
	done := make(chan uint64, 1)
	go func() {
		plan := &configPlan{Models: []planModel{
			{ID: "m", Context: &planContext{ContextWindow: 32768}},
		}}
		// Every answer is rejected; stdin then runs out (EOF ⇒ default).
		p := newPrompter(strings.NewReader("40000\n40000\n40000\n40000\n40000\n"), io.Discard, false, false)
		askSizing(p, plan, &probe.Report{}, nil)
		done <- plan.Models[0].Context.MaxOutputTokens
	}()

	select {
	case got := <-done:
		if got >= 32768 {
			t.Errorf("max_output_tokens = %d, want a routable value below the window", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("askSizing did not return on repeated rejected answers")
	}
}

// --- --from and the reasoning block ---------------------------------------

// priorWithReasoning writes a --from config whose one model carries the given
// reasoning block verbatim.
func priorWithReasoning(t *testing.T, backend, modelID, reasoning string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "existing.yaml")
	yaml := fmt.Sprintf(`
algod:
  network: "testnet"
llm:
  provider: "openai_passthrough"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  models:
    %q:
      pricing:
        input_rate: 1.25
        output_rate: 4.5
      context:
        context_window: 8192
        reasoning:
%s`, backend, modelID, reasoning)
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func fromFlags(t *testing.T, backend, prior string) initFlags {
	t.Helper()
	f := baseFlags(backend)
	f.from = prior
	f.operatorID = -1
	f.nodeID = -1
	return f
}

// The gap: nothing in the wizard ever read reasoning back out of --from, so an
// operator who trimmed allowed_efforts by hand lost it on the next re-run. The
// node itself resolves the same conflict the other way — a declared context
// block replaces discovery wholesale — so the wizard was contradicting the
// daemon it writes configs for.
//
// The backend here accepts EVERY tier, which is what makes the probe's list
// wider than the operator's and reproduces the loss.
func TestInit_FromPreservesTrimmedEfforts(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	f.emitReasoning = true
	prior := priorWithReasoning(t, f.URL(), "my-org/my-model", `          supported: true
          allowed_efforts: ["low", "medium", "high"]
          default_effort: low
`)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	r := cfg.Zs.Models["my-org/my-model"].Context.Reasoning
	if r == nil {
		t.Fatal("no reasoning block in the generated config")
	}
	if got := strings.Join(r.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed_efforts = %q, want the operator's \"low,medium,high\" — "+
			"this backend accepts every tier, so the probe's list is wider", got)
	}
	if r.DefaultEffort != "low" {
		t.Errorf("default_effort = %q, want the operator's low (the probe would pick medium)", r.DefaultEffort)
	}
	// Preserved, but never silently: the operator has to be able to see that
	// the backend offers more than their config does.
	if !strings.Contains(out, "kept your allowed_efforts") {
		t.Errorf("no note explaining the divergence\n--- config ---\n%s", out)
	}
}

// A declared supported: false is the documented way to stop the Responses tool
// loop replaying "reasoning" from a backend whose reasoning is really plain
// text. It has to outlive a re-run too.
func TestInit_FromPreservesSupportedFalse(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	f.emitReasoning = true
	prior := priorWithReasoning(t, f.URL(), "my-org/my-model", "          supported: false\n")
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	r := cfg.Zs.Models["my-org/my-model"].Context.Reasoning
	if r == nil || r.Supported {
		t.Fatalf("reasoning = %+v, want the operator's supported: false", r)
	}
	// An empty field is "no preference expressed", not "offer nothing" — the
	// probe still fills the effort list.
	if len(r.AllowedEfforts) == 0 {
		t.Error("allowed_efforts is empty; declaring only supported: false must not suppress the probed list")
	}
	if !strings.Contains(out, "kept your reasoning.supported: false") {
		t.Errorf("no note explaining the divergence\n--- config ---\n%s", out)
	}
}

// The one thing --from must NOT preserve: a tier the probe actually sent and
// the backend refused. Keeping it is a guaranteed 400 for any client that
// selects it, and it is exactly what doctor reports as a hard failure. A tier
// the probe never sent is a different question and does survive (above) — so
// the two commands can't contradict each other.
func TestInit_FromDropsRejectedEffort(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	f.emitReasoning = true
	f.reasoningEfforts = map[string]bool{"low": true, "medium": true, "high": true}
	prior := priorWithReasoning(t, f.URL(), "my-org/my-model", `          supported: true
          allowed_efforts: ["low", "xhigh"]
          default_effort: xhigh
`)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	r := cfg.Zs.Models["my-org/my-model"].Context.Reasoning
	if r == nil {
		t.Fatal("no reasoning block in the generated config")
	}
	if got := strings.Join(r.AllowedEfforts, ","); got != "low" {
		t.Errorf("allowed_efforts = %q, want \"low\" — the backend refused xhigh when asked", got)
	}
	// The declared default went with it, so it falls back to the probe's pick
	// rather than advertising a tier the merged list no longer carries.
	if r.DefaultEffort == "xhigh" {
		t.Error("default_effort = xhigh, which is no longer in allowed_efforts")
	}
	if !strings.Contains(out, "dropped xhigh") {
		t.Errorf("no note explaining the drop\n--- config ---\n%s", out)
	}
}

// A --from config that already agrees with the probe must round-trip unchanged:
// no note, no "config" added to the capability breadcrumb, nothing. Preserving
// the operator's block is only safe if it is a no-op when there is nothing to
// preserve — otherwise every re-run of a wizard-generated config would grow a
// note about a divergence that doesn't exist. This is TestInit_IsIdempotent's
// guarantee, restated for a model the probe calls a reasoning model.
func TestInit_FromAgreeingReasoningIsSilent(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	f.emitReasoning = true
	first := runInitT(t, baseFlags(f.URL()))

	prior := filepath.Join(t.TempDir(), "existing.yaml")
	if err := os.WriteFile(prior, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	second := runInitT(t, fromFlags(t, f.URL(), prior))

	if strings.Contains(second, "kept your") || strings.Contains(second, "dropped ") {
		t.Errorf("a config that agrees with the probe produced a divergence note\n--- config ---\n%s", second)
	}
	// diffText ignores comments (the max_output_tokens breadcrumb legitimately
	// differs — "suggested" on a fresh run, the operator's own value on a
	// re-run), so pin the reasoning lines directly rather than trusting a
	// comment-blind comparison to notice a changed effort list.
	if a, b := reasoningLines(first), reasoningLines(second); a != b {
		t.Errorf("reasoning block changed on re-run:\n--- first ---\n%s\n--- second ---\n%s", a, b)
	}
	if diff := diffText([]byte(first), []byte(second)); diff != "" {
		t.Errorf("re-running against its own output changed settings:\n%s", diff)
	}
}

// reasoningLines extracts the generated reasoning block's lines, so a test can
// compare it independently of everything else in the file.
func reasoningLines(yaml string) string {
	var out []string
	in := false
	for _, line := range strings.Split(yaml, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case t == "reasoning:":
			in = true
			out = append(out, t)
		case in && (strings.HasPrefix(t, "supported:") ||
			strings.HasPrefix(t, "allowed_efforts:") ||
			strings.HasPrefix(t, "default_effort:")):
			out = append(out, t)
		case in:
			in = false
		}
	}
	return strings.Join(out, "\n")
}

// The other half of "dropped means refused": a tier whose probe request drew a
// 500 was never answered, so it must survive untouched. Without this, one
// transient upstream blip during a re-interrogation silently deletes a working
// tier from the operator's config — and the generated note tells them the
// backend rejected it, quoting a 400 that never happened.
func TestInit_FromKeepsTierTheProbeCouldNotJudge(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	f.emitReasoning = true
	f.reasoningEfforts = map[string]bool{"medium": true, "high": true}
	f.effortServerError = "low" // sent, never answered
	prior := priorWithReasoning(t, f.URL(), "my-org/my-model", `          supported: true
          allowed_efforts: ["low", "medium", "high"]
          default_effort: low
`)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	r := cfg.Zs.Models["my-org/my-model"].Context.Reasoning
	if r == nil {
		t.Fatal("no reasoning block in the generated config")
	}
	if got := strings.Join(r.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed_efforts = %q, want the operator's \"low,medium,high\" untouched — "+
			"a 500 is not a rejection", got)
	}
	if r.DefaultEffort != "low" {
		t.Errorf("default_effort = %q, want the operator's low", r.DefaultEffort)
	}
	if strings.Contains(out, "dropped low") {
		t.Errorf("claimed the backend rejected a tier it answered with a 500\n--- config ---\n%s", out)
	}
}

// The probe can reach no verdict at all — no reasoning in the baseline AND a
// ladder that fell over — in which case it claims nothing and the operator's
// block is the only claim there is. A refusal that DID land before the ladder
// broke still has to be honoured: it was its own answer, and the run failing
// afterwards doesn't retract it.
//
// This is the case a "the probe established nothing, so keep everything" early
// return got wrong, handing back a tier the backend had already said no to.
func TestInit_FromDropsRefusedTierEvenWithNoOverallVerdict(t *testing.T) {
	f := newFakeLLM(t, "my-org/my-model", 8192)
	// No baseline reasoning, every tier 400s except "minimal", which 500s and so
	// answers nothing — so no tier is accepted and nothing is claimed about
	// reasoning at all. (The ladder no longer stops at that 500; it asks the rest
	// and records their refusals, which is why "low" is now among them.)
	f.reasoningEfforts = map[string]bool{}
	f.effortServerError = "minimal"
	prior := priorWithReasoning(t, f.URL(), "my-org/my-model", `          supported: true
          allowed_efforts: ["off", "minimal", "low"]
          default_effort: off
`)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	r := cfg.Zs.Models["my-org/my-model"].Context.Reasoning
	if r == nil {
		t.Fatal("no reasoning block in the generated config")
	}
	if got := strings.Join(r.AllowedEfforts, ","); got != "minimal" {
		t.Errorf("allowed_efforts = %q, want \"minimal\" — off and low were refused outright, "+
			"minimal answered with a 500 and so was never answered at all", got)
	}
	// The declared default went with the tier it named, and there is no probe
	// verdict to fall back to.
	if r.DefaultEffort != "" {
		t.Errorf("default_effort = %q, want empty — off was refused", r.DefaultEffort)
	}
	if !strings.Contains(out, "dropped off") {
		t.Errorf("no note explaining the drop\n--- config ---\n%s", out)
	}
	// Nothing to have diverged from, so the note must not claim the probe
	// established a list it never reached.
	if strings.Contains(out, "kept your allowed_efforts") {
		t.Errorf("claimed a divergence from a probe verdict that was never reached\n--- config ---\n%s", out)
	}
}

// kronkCapacityLLM stands up a Kronk serving the given ids, all reporting the
// same admission capacity (0 = a build predating the keys).
func kronkCapacityLLM(t *testing.T, admission uint64, ids ...string) *fakeLLM {
	t.Helper()
	f := newFakeLLM(t, ids[0], 32768)
	f.extraModels = ids[1:]
	f.kronkAdmission = admission
	f.kronkLayout = map[string]string{}
	for _, id := range ids {
		f.kronkLayout[id] = "unsloth/" + id + "-GGUF"
	}
	return f
}

// One number for the whole pool belongs on the global, not repeated as an
// override on every model. The global is written unconditionally anyway, and it
// is what any id NOT under zs.models inherits — so leaving it at the wizard's
// 16 while overriding the enumerated models would keep the bug for exactly the
// models the operator didn't name.
func TestInit_KronkUniformCapacityCollapsesToGlobal(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0", "Llama-3-8B-Q8_0")
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if cfg.Zs.MaxActiveTickets != 8 {
		t.Errorf("zs.max_active_tickets = %d, want 8 (the backend's admission capacity)", cfg.Zs.MaxActiveTickets)
	}
	for id, mc := range cfg.Zs.Models {
		if mc.MaxActiveTickets != 0 {
			t.Errorf("%s carries a redundant per-model override of %d", id, mc.MaxActiveTickets)
		}
	}
	// The number is only actionable if the file says where it came from.
	if !strings.Contains(out, "says it will admit at once") {
		t.Errorf("the derived global carries no explanation\n--- config ---\n%s", out)
	}
}

// When the pool disagrees, the global takes the most common value and only the
// odd model out carries an override.
func TestInit_KronkDivergentCapacityWritesPerModelOverrides(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0", "Llama-3-8B-Q8_0", "Phi-4-Q8_0")
	// One model's pool is sized differently from the other two.
	f.kronkAdmissionFor = map[string]uint64{"Phi-4-Q8_0": 2}
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	// Assert through the resolver rather than the rendered text: what matters is
	// the number the ticket store will read, not where the key sits.
	want := map[string]int{"Qwen3-8B-Q8_0": 8, "Llama-3-8B-Q8_0": 8, "Phi-4-Q8_0": 2}
	for id, n := range want {
		if got := cfg.Zs.MaxActiveTicketsFor(id); got != n {
			t.Errorf("effective max_active_tickets for %s = %d, want %d", id, got, n)
		}
	}
	if cfg.Zs.MaxActiveTickets != 8 {
		t.Errorf("global = %d, want 8 — the value most of the pool uses, so an unlisted id inherits it", cfg.Zs.MaxActiveTickets)
	}
	if cfg.Zs.Models["Qwen3-8B-Q8_0"].MaxActiveTickets != 0 {
		t.Error("a model matching the global still got an override")
	}
	if !strings.Contains(out, "unlike the rest") {
		t.Errorf("the override carries no explanation of why this model differs\n--- config ---\n%s", out)
	}
}

// A Kronk predating the concurrency keys must leave the cap alone rather than
// have one invented for it.
func TestInit_KronkNoCapacitySignalLeavesTheDefault(t *testing.T) {
	f := kronkCapacityLLM(t, 0, "Qwen3-8B-Q8_0")
	out := runInitT(t, baseFlags(f.URL()))
	cfg := loadGenerated(t, out)

	if cfg.Zs.MaxActiveTickets != 16 {
		t.Errorf("zs.max_active_tickets = %d, want the wizard default 16", cfg.Zs.MaxActiveTickets)
	}
	if cfg.Zs.Models["Qwen3-8B-Q8_0"].MaxActiveTickets != 0 {
		t.Error("wrote a per-model override with no signal to base it on")
	}
}

// priorKronkConfig writes a --from config for a Kronk, with a global cap and an
// optional per-model override.
func priorKronkConfig(t *testing.T, backend string, global int, id string, perModel int) string {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, `server:
  listen: "0.0.0.0:9090"
algod:
  network: "testnet"
llm:
  provider: "kronk"
  openai:
    base_url: %q
zs:
  operator_id: 42
  node_id: 5
  max_active_tickets: %d
  models:
    %q:
      pricing: {input_rate: 0.5, output_rate: 1.5}
`, backend, global, id)
	if perModel > 0 {
		fmt.Fprintf(&b, "      max_active_tickets: %d\n", perModel)
	}
	path := filepath.Join(t.TempDir(), "existing.yaml")
	if err := os.WriteFile(path, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Under-admitting is a throughput choice doctor only warns about, so the wizard
// keeps it — the same "drop what doctor fails on, keep what it warns about"
// rule mergeReasoning follows.
func TestInit_FromKeepsAnOperatorsLowerPerModelCap(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0")
	prior := priorKronkConfig(t, f.URL(), 16, "Qwen3-8B-Q8_0", 2)
	cfg := loadGenerated(t, runInitT(t, fromFlags(t, f.URL(), prior)))

	if got := cfg.Zs.MaxActiveTicketsFor("Qwen3-8B-Q8_0"); got != 2 {
		t.Errorf("effective cap = %d, want the operator's 2 preserved", got)
	}
}

// Over-admitting is the direction doctor fails on — the escrow is already open
// when the backend refuses — so the wizard clamps it and says so.
func TestInit_FromClampsACapAboveWhatTheBackendAdmits(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0")
	prior := priorKronkConfig(t, f.URL(), 16, "Qwen3-8B-Q8_0", 32)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	if got := cfg.Zs.MaxActiveTicketsFor("Qwen3-8B-Q8_0"); got != 8 {
		t.Errorf("effective cap = %d, want 8 — the backend admits no more", got)
	}
	if !strings.Contains(out, "lowered max_active_tickets from 32 to 8") {
		t.Errorf("the clamp was silent\n--- config ---\n%s", out)
	}
}

// A global BELOW what the backend offers is the operator capping the whole node
// on purpose. Raising it would override that with no prompt, and the cost of
// leaving it is only throughput — which doctor warns about.
func TestInit_FromKeepsAGlobalBelowTheBackendsCapacity(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0")
	prior := priorKronkConfig(t, f.URL(), 4, "Qwen3-8B-Q8_0", 0)
	cfg := loadGenerated(t, runInitT(t, fromFlags(t, f.URL(), prior)))

	if cfg.Zs.MaxActiveTickets != 4 {
		t.Errorf("global = %d, want the operator's 4", cfg.Zs.MaxActiveTickets)
	}
	// And the ceiling must not be reintroduced through the back door.
	if got := cfg.Zs.MaxActiveTicketsFor("Qwen3-8B-Q8_0"); got != 4 {
		t.Errorf("effective cap = %d, want 4 — a per-model override raised it past the operator's global", got)
	}
}

// A re-run over the wizard's own output must be a no-op. Without the tie rule
// in modeCapacity, a two-model pool flips which model carries the override on
// every run.
func TestInit_KronkCapacityIsIdempotent(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0", "Phi-4-Q8_0")
	f.kronkAdmissionFor = map[string]uint64{"Phi-4-Q8_0": 2}

	first := runInitT(t, baseFlags(f.URL()))
	path := filepath.Join(t.TempDir(), "generated.yaml")
	if err := os.WriteFile(path, []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	second := runInitT(t, fromFlags(t, f.URL(), path))

	firstCaps, secondCaps := capacityLines(first), capacityLines(second)
	// Two lines: the global, and the one override for the differently-sized
	// model. Without this the comparison below passes on two empty slices.
	if len(firstCaps) != 2 {
		t.Fatalf("want a global plus one override, got %v\n--- config ---\n%s", firstCaps, first)
	}
	if !slices.Equal(firstCaps, secondCaps) {
		t.Errorf("a re-run moved the capacity settings:\nfirst:  %v\nsecond: %v", firstCaps, secondCaps)
	}
}

// With no majority in the pool, the global the operator already runs must hold.
// Breaking the tie by size instead would silently halve what every unlisted
// model inherits, on nothing more than a smaller model joining the pool.
func TestInit_FromKeepsTheIncumbentGlobalWhenThePoolTies(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0", "Phi-4-Q8_0")
	f.kronkAdmissionFor = map[string]uint64{"Phi-4-Q8_0": 2}
	prior := priorKronkConfig(t, f.URL(), 8, "Qwen3-8B-Q8_0", 0)
	cfg := loadGenerated(t, runInitT(t, fromFlags(t, f.URL(), prior)))

	if cfg.Zs.MaxActiveTickets != 8 {
		t.Errorf("global = %d, want the operator's 8 held through the tie", cfg.Zs.MaxActiveTickets)
	}
	if got := cfg.Zs.MaxActiveTicketsFor("Phi-4-Q8_0"); got != 2 {
		t.Errorf("Phi-4 effective cap = %d, want 2 — the model that differs carries the override", got)
	}
}

// A tie on a FRESH run has no incumbent to defer to — the number sitting in the
// plan is the wizard's own default, so a pool that happens to contain it would
// take the tie on a coincidence, and toward the larger value. That is the
// direction that bills a payer, so the smaller capacity has to win instead.
func TestInit_TieWithNoPriorTakesTheSmallerCapacity(t *testing.T) {
	f := kronkCapacityLLM(t, 16, "Qwen3-8B-Q8_0", "Phi-4-Q8_0") // 16 == the wizard default
	f.kronkAdmissionFor = map[string]uint64{"Phi-4-Q8_0": 8}
	cfg := loadGenerated(t, runInitT(t, baseFlags(f.URL())))

	if cfg.Zs.MaxActiveTickets != 8 {
		t.Errorf("global = %d, want 8 — with no --from, 16 is the wizard's default and not an operator choice", cfg.Zs.MaxActiveTickets)
	}
	// And the pool still resolves correctly around it.
	if got := cfg.Zs.MaxActiveTicketsFor("Qwen3-8B-Q8_0"); got != 16 {
		t.Errorf("Qwen effective cap = %d, want 16 via its own override", got)
	}
}

// A carried-over per-model value that equals the global states nothing the
// global doesn't. The case the collapse inside the signalled loop can't reach
// is a model the backend reported NOTHING for: its prior override is kept
// verbatim (there is nothing to check it against), and it can coincide with the
// number the rest of the pool just moved the global to.
func TestInit_FromDropsANoSignalCapThatMatchesTheGlobal(t *testing.T) {
	f := kronkCapacityLLM(t, 8, "Qwen3-8B-Q8_0", "Phi-4-Q8_0")
	f.kronkAdmissionFor = map[string]uint64{"Phi-4-Q8_0": 0} // publishes no concurrency keys
	prior := priorKronkConfig(t, f.URL(), 16, "Phi-4-Q8_0", 8)
	out := runInitT(t, fromFlags(t, f.URL(), prior))
	cfg := loadGenerated(t, out)

	if cfg.Zs.MaxActiveTickets != 8 {
		t.Fatalf("global = %d, want 8 from Qwen — the fixture no longer exercises the collapse", cfg.Zs.MaxActiveTickets)
	}
	if got := cfg.Zs.Models["Phi-4-Q8_0"].MaxActiveTickets; got != 0 {
		t.Errorf("per-model cap = %d, want it dropped as redundant with the global\n--- config ---\n%s", got, out)
	}
	if got := cfg.Zs.MaxActiveTicketsFor("Phi-4-Q8_0"); got != 8 {
		t.Errorf("effective cap = %d, want 8 — dropping the key changed the answer", got)
	}
}

// CapacityCeiling is what arms askServing's warning, and it is deliberately not
// the derived global: only the models that INHERIT the global are exposed to
// the operator raising it, and the smallest capacity among them is where the
// refusals start. A model carrying its own cap is out of the global's reach and
// must not set the line — otherwise an operator-capped node, where every model
// clamps down to one number, would warn off a raise that hurts nobody.
func TestResolveCapacity_CeilingIsTheSmallestInheritingCapacity(t *testing.T) {
	tests := []struct {
		name     string
		backends map[string]uint64
		global   int
		prior    *config.Config
		want     int
	}{
		{
			name:     "a smaller model carrying its own override doesn't set the line",
			backends: map[string]uint64{"a": 8, "b": 8, "c": 2},
			global:   16,
			want:     8, // c overrides to 2; a and b inherit
		},
		{
			name:     "nor does a larger one",
			backends: map[string]uint64{"a": 8, "b": 16, "c": 8},
			global:   16,
			want:     8, // b overrides to 16; a and c inherit
		},
		{
			name:     "an operator-capped global leaves room up to the smallest capacity",
			backends: map[string]uint64{"a": 8, "b": 16},
			global:   4, // a --from global below both; every model clamps to it
			prior:    &config.Config{},
			want:     8, // raising to 8 hurts nobody; past it, a starts refusing
		},
		{
			name:     "no signal, no ceiling",
			backends: map[string]uint64{"a": 0},
			global:   16,
			want:     0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := &configPlan{MaxActiveTickets: tc.global}
			rep := &probe.Report{}
			for _, id := range slices.Sorted(maps.Keys(tc.backends)) {
				plan.Models = append(plan.Models, planModel{ID: id})
				rep.Models = append(rep.Models, probe.Model{ID: id, MaxConcurrency: tc.backends[id]})
			}
			resolveCapacity(plan, rep, tc.prior)

			if plan.CapacityCeiling != tc.want {
				t.Errorf("CapacityCeiling = %d, want %d (global %d, models %+v)",
					plan.CapacityCeiling, tc.want, plan.MaxActiveTickets, plan.Models)
			}
		})
	}
}

// The wizard's LAST prompt can undo the derivation, and two things have to
// follow the operator's number: the explanation, which described the number
// they replaced, and a warning when they raise it past what the backend admits.
// Without the first the generated file attributes their answer to the backend.
func TestAskServing_OperatorAnswerReplacesTheDerivedExplanation(t *testing.T) {
	tests := []struct {
		name      string
		answer    string
		wantValue int
		wantWhy   bool
		wantWarn  bool
	}{
		{"Enter keeps the derived value and its explanation", "\n", 8, true, false},
		{"raising past the backend drops the why and warns", "32\n", 32, false, true},
		{"lowering drops the why but needs no warning", "4\n", 4, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			plan := &configPlan{
				Listen: "0.0.0.0:8080", PrivateListen: "127.0.0.1:9090",
				SettlementDBPath:    "/var/lib/zs-node/settlement.db",
				MaxActiveTickets:    8,
				MaxActiveTicketsWhy: "Matches what kronk says it will admit at once (running plus queued).",
				CapacityCeiling:     8,
				Models:              []planModel{{ID: "Qwen3-8B-Q8_0"}},
			}
			var out strings.Builder
			// Listen, private listen, the cap, the ledger path, built-in tools.
			p := newPrompter(strings.NewReader("\n\n"+tc.answer+"\n\n"), &out, false, false)
			askServing(initFlags{}, p, plan, nil)

			if plan.MaxActiveTickets != tc.wantValue {
				t.Errorf("max_active_tickets = %d, want %d", plan.MaxActiveTickets, tc.wantValue)
			}
			if got := plan.MaxActiveTicketsWhy != ""; got != tc.wantWhy {
				t.Errorf("explanation retained = %v, want %v (it describes the backend's number, not the operator's): %q",
					got, tc.wantWhy, plan.MaxActiveTicketsWhy)
			}
			warned := strings.Contains(strings.Join(plan.Notes, "\n"), "above the 8 the backend says it will admit")
			if warned != tc.wantWarn {
				t.Errorf("warning note = %v, want %v; notes = %v", warned, tc.wantWarn, plan.Notes)
			}
			if tc.wantWarn && !strings.Contains(out.String(), "above the 8 the backend") {
				t.Errorf("the warning never reached the operator's terminal:\n%s", out.String())
			}
		})
	}
}

// TestApplyGatewayPricing_WorstCaseBeatsCatalog is the revenue-leak fix at the
// wizard level: the catalog quotes an aggregator's cheapest endpoint, and the
// operator is billed by whichever endpoint actually served the request.
func TestApplyGatewayPricing_WorstCaseBeatsCatalog(t *testing.T) {
	const id = "google/gemini-3.7-flash"
	// What models.dev (and OpenRouter's own /v1/models) say for this model.
	rep := pricedReport(id, &probe.Pricing{Input: 0.375, Output: 1.875})
	rep.Models[0].ContextWindow = 1048576

	cr := 0.135
	gw := func(ids []string) map[string]probe.GatewayRates {
		if !slices.Equal(ids, []string{id}) {
			t.Errorf("fetched %v, want only the SELECTED models — one request each", ids)
		}
		return map[string]probe.GatewayRates{id: {
			Pricing:    probe.Pricing{Input: 1.35, Output: 6.75, CacheRead: &cr},
			Endpoints:  6,
			MinInput:   0.1875,
			MaxInput:   1.35,
			MinContext: 524288,
		}}
	}

	plan := &configPlan{}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	applyGatewayPricing(gw, p, plan, rep, []string{id})

	got := rep.Models[0].UpstreamCost
	if got == nil || got.Input != 1.35 || got.Output != 6.75 {
		t.Fatalf("upstream cost = %+v, want the worst endpoint 1.35/6.75, not the catalog 0.375/1.875", got)
	}
	// The smallest window wins — selling a reserve sized to a window the routed
	// endpoint doesn't have is a request the payer already paid for.
	if rep.Models[0].ContextWindow != 524288 {
		t.Errorf("context = %d, want the smallest endpoint's 524288", rep.Models[0].ContextWindow)
	}
	notes := strings.Join(plan.Notes, "\n")
	if !strings.Contains(notes, "worst case") || !strings.Contains(notes, "1.35") {
		t.Errorf("the operator was not told about the spread; notes:\n%s", notes)
	}
}

// TestAskModels_ExcludesIncompatible walks the whole Incompatible chain from a
// classified model to the emitted plan. Every other test in this area covers a
// single link, so the chain could be broken anywhere and stay green.
func TestAskModels_ExcludesIncompatible(t *testing.T) {
	rep := &probe.Report{Models: []probe.Model{
		{ID: "google/gemini-3.7-flash", Provenance: probe.ProvenanceFrontier,
			UpstreamCost: &probe.Pricing{Input: 1, Output: 2}},
		{ID: "google/gemini-3.7-flash:batch", Provenance: probe.ProvenanceFrontier,
			Incompatible: true, IncompatibleReason: "asynchronous batch endpoint"},
		{ID: "google/gemini-3.6-flash:batch", Provenance: probe.ProvenanceFrontier,
			Incompatible: true, IncompatibleReason: "asynchronous batch endpoint"},
		{ID: "openrouter/auto", Provenance: probe.ProvenanceFrontier,
			Incompatible: true, IncompatibleReason: "no fixed price (routes to a model chosen per request)"},
	}}
	plan := &configPlan{}
	var out strings.Builder
	p := newPrompter(strings.NewReader(""), &out, true, true)
	askModels(initFlags{margin: 10}, p, plan, rep, nil, nil)

	for _, m := range plan.Models {
		if strings.Contains(m.ID, ":batch") || m.ID == "openrouter/auto" {
			t.Errorf("%q reached the emitted catalog", m.ID)
		}
	}
	notes := strings.Join(plan.Notes, "\n")
	// Counted BY REASON, and the COUNTS must be per reason too — reporting the
	// total against each reason ("2 model(s) excluded — asynchronous batch
	// endpoint" when only one is) is the failure asserting the strings alone
	// cannot see. Two batch models here so the two counts differ.
	if !strings.Contains(notes, "2 model(s) excluded — asynchronous batch endpoint.") {
		t.Errorf("batch count wrong; notes:\n%s", notes)
	}
	if !strings.Contains(notes, "1 model(s) excluded — no fixed price") {
		t.Errorf("meta-router count wrong; notes:\n%s", notes)
	}
	// An incompatible entry must be excluded from the candidate list `all`, not
	// merely filtered later. `all` feeds both the picker's "all" answer and the
	// provenance-dropped arithmetic (len(all) - len(serviceable) - embeddings),
	// so leaving them in produces a phantom "no checkable identity" warning
	// about models that were dropped for an entirely different reason.
	if strings.Contains(out.String(), "no checkable identity") {
		t.Errorf("incompatible models leaked into the candidate list:\n%s", out.String())
	}
}

// TestDropUnserveable_RejectsAndPreservesInput covers both the new exclusion
// cases (which also apply to an explicit --models list) and the reason the
// filter allocates: filtering in place rewrites the caller's backing array,
// which is the same array the picker's candidate list uses.
func TestDropUnserveable_RejectsAndPreservesInput(t *testing.T) {
	rep := &probe.Report{Models: []probe.Model{
		{ID: "ok", Provenance: probe.ProvenanceFrontier},
		{ID: "x:batch", Provenance: probe.ProvenanceFrontier, Incompatible: true,
			IncompatibleReason: "asynchronous batch endpoint"},
		{ID: "img", Provenance: probe.ProvenanceFrontier, ImageModel: true},
		{ID: "emb", Provenance: probe.ProvenanceFrontier, Embedding: true},
	}}
	// The survivor is deliberately NOT first. With "ok" at index 0 the in-place
	// write all[0] = "ok" is a no-op and the later indices are never reached,
	// so the aliasing assertion below holds for the buggy implementation too.
	all := []string{"x:batch", "ok", "img", "emb"}
	chosen := all[:4]

	var out strings.Builder
	p := newPrompter(strings.NewReader(""), &out, true, true)
	got := dropUnserveable(chosen, rep, p)

	if !slices.Equal(got, []string{"ok"}) {
		t.Errorf("got %v, want only [ok]", got)
	}
	// The input slice must be untouched — an in-place filter would have
	// rewritten all[0] to "ok", corrupting the picker's candidate list.
	if !slices.Equal(all, []string{"x:batch", "ok", "img", "emb"}) {
		t.Errorf("the caller's slice was rewritten in place: %v", all)
	}
	if !strings.Contains(out.String(), "asynchronous batch endpoint") {
		t.Errorf("the batch exclusion gave no reason:\n%s", out.String())
	}
}

// TestNewGatewayPricer_BothGateHalves: each condition alone is enough to
// disable pricing, and each is unpinned by a test of IsOpenRouter itself —
// that pins the function, not the call site.
func TestNewGatewayPricer_BothGateHalves(t *testing.T) {
	ctx := context.Background()
	const or = "https://openrouter.ai/api/v1"

	if fn := newGatewayPricer(ctx, or, "", false, nil); fn == nil {
		t.Error("an online OpenRouter run must get a pricer")
	}
	// --offline must not reach the network, whatever the backend is.
	if fn := newGatewayPricer(ctx, or, "", true, nil); fn != nil {
		t.Error("--offline must disable gateway pricing")
	}
	// A non-OpenRouter backend has no /models/{id}/endpoints route; firing at
	// one would be a request per selected model against, say, a local Ollama.
	for _, base := range []string{"http://127.0.0.1:11434/v1", "https://api.openai.com/v1"} {
		if fn := newGatewayPricer(ctx, base, "", false, nil); fn != nil {
			t.Errorf("%s must not be gateway-priced", base)
		}
	}
}

// TestAskModels_GatewayPricingReachesThePlan joins the gateway fetch to the
// emitted catalog. Every other askModels test passes gw = nil and every
// applyGatewayPricing test calls it directly, so the call site itself can be
// deleted — or handed the wrong argument list — with the suite green.
func TestAskModels_GatewayPricingReachesThePlan(t *testing.T) {
	rep := &probe.Report{Models: []probe.Model{
		{ID: "google/gemini-3.7-flash", Provenance: probe.ProvenanceFrontier,
			UpstreamCost: &probe.Pricing{Input: 0.375, Output: 1.875}},
		// Not serveable, so it belongs to `all` but never to `chosen`.
		{ID: "vendor/embed", Provenance: probe.ProvenanceFrontier, Embedding: true,
			UpstreamCost: &probe.Pricing{Input: 0.1, Output: 0.2}},
	}}

	var sawIDs []string
	gw := func(ids []string) map[string]probe.GatewayRates {
		sawIDs = append([]string(nil), ids...)
		return map[string]probe.GatewayRates{"google/gemini-3.7-flash": {
			Pricing: probe.Pricing{Input: 1.35, Output: 6.75}, Endpoints: 6,
			MinInput: 0.1875, MaxInput: 1.35,
		}}
	}

	plan := &configPlan{}
	p := newPrompter(strings.NewReader(""), io.Discard, true, true)
	askModels(initFlags{margin: 0}, p, plan, rep, nil, gw)

	// One request per SELECTED model — never the whole catalog, which on a real
	// aggregator is hundreds of ids.
	if !slices.Equal(sawIDs, []string{"google/gemini-3.7-flash"}) {
		t.Errorf("gateway asked for %v, want only the chosen model", sawIDs)
	}
	if len(plan.Models) != 1 {
		t.Fatalf("plan has %d models, want 1", len(plan.Models))
	}
	pm := plan.Models[0]
	if pm.Pricing == nil {
		t.Fatal("no pricing emitted")
	}
	// The rate that reaches the config must be the worst endpoint's, not the
	// catalog's — which also pins that the fetch runs BEFORE pricing is applied.
	if got := pm.Pricing.InputRate(); got != "1.35" {
		t.Errorf("input_rate = %s, want 1.35 (worst endpoint), not 0.375 (catalog)", got)
	}
	if notes := strings.Join(plan.Notes, "\n"); !strings.Contains(notes, "$0.1875–$1.35") {
		t.Errorf("the spread was not recorded in the plan; notes:\n%s", notes)
	}
}

// TestApplyGatewayPricing_SoftFails: the gateway lookup is an improvement over
// the catalog price, never a precondition. An unreachable or changed endpoints
// API must leave the catalog price standing, not zero it or block the wizard.
func TestApplyGatewayPricing_SoftFails(t *testing.T) {
	const id = "google/gemini-3.7-flash"
	catalog := probe.Pricing{Input: 0.375, Output: 1.875}

	// wantMsg pins the operator-facing line, not just the surviving price: the
	// price survives whether the branch ran or was deleted, so asserting it
	// alone cannot tell the two apart.
	for name, tc := range map[string]struct {
		gw      gatewayPricingFn
		wantMsg string
	}{
		"not a gateway": {nil, ""},
		"fetch failed": {
			func([]string) map[string]probe.GatewayRates { return nil },
			"using catalog list prices",
		},
		"model missing": {
			func([]string) map[string]probe.GatewayRates { return map[string]probe.GatewayRates{"other": {}} },
			"",
		},
	} {
		t.Run(name, func(t *testing.T) {
			rep := pricedReport(id, &probe.Pricing{Input: catalog.Input, Output: catalog.Output})
			var out strings.Builder
			p := newPrompter(strings.NewReader(""), &out, true, true)
			applyGatewayPricing(tc.gw, p, &configPlan{}, rep, []string{id})
			if got := rep.Models[0].UpstreamCost; got == nil || got.Input != catalog.Input {
				t.Errorf("upstream cost = %+v, want the catalog price left intact", got)
			}
			if tc.wantMsg != "" && !strings.Contains(out.String(), tc.wantMsg) {
				t.Errorf("operator was not told %q; got:\n%s", tc.wantMsg, out.String())
			}
		})
	}
}

// bigCatalog builds a model list past largeListThreshold, shaped like an
// aggregator's: several vendors, similar names, so a filter has to actually
// discriminate rather than matching everything.
func bigCatalog() []string {
	var all []string
	for _, org := range []string{"google", "openai", "qwen", "anthropic", "mistralai", "meta-llama"} {
		for i := 1; i <= 6; i++ {
			all = append(all, fmt.Sprintf("%s/model-%d", org, i))
		}
	}
	all = append(all, "google/gemini-3.7-flash", "google/gemini-3.7-pro")
	return all
}

// TestAskListFiltered_SmallListKeepsOldPrompt pins that self-hosted backends —
// a handful of models — are untouched by the filter loop, defaults included.
func TestAskListFiltered_SmallListKeepsOldPrompt(t *testing.T) {
	var out strings.Builder
	p := newPrompter(strings.NewReader("\n"), &out, false, false)
	all := []string{"a", "b", "c"}
	got := p.askListFiltered("Serve which models?", all, []string{"a", "b"})
	if !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("got %v, want the default [a b] on a small list", got)
	}
}

// TestAskListFiltered_LargeListHasNoDefault is the footgun this replaced: the
// old prompt joined every id into its default, so a bare Enter onboarded the
// entire catalog. Enter must now select nothing.
func TestAskListFiltered_LargeListHasNoDefault(t *testing.T) {
	var out strings.Builder
	all := bigCatalog()
	// Enter on the filter, then "y" to the "finish anyway?" guard.
	p := newPrompter(strings.NewReader("\ny\n"), &out, false, false)
	got := p.askListFiltered("Serve which models?", all, all)
	if len(got) != 0 {
		t.Errorf("got %d models, want 0 — Enter must not accept the whole catalog", len(got))
	}
	if strings.Contains(out.String(), strings.Join(all, ",")) {
		t.Error("the prompt still renders every id into one line")
	}
}

// TestAskListFiltered_FilterThenSelect walks the happy path: narrow, pick by
// number, pick by id, finish.
func TestAskListFiltered_FilterThenSelect(t *testing.T) {
	var out strings.Builder
	all := bigCatalog()
	// "gemini" matches 2 -> pick 1; then type a full id from outside that page;
	// then Enter to finish (no confirm, since something is selected).
	in := "gemini\n1\nqwen/model-3\na\n\n"
	p := newPrompter(strings.NewReader(in), &out, false, false)
	got := p.askListFiltered("Serve which models?", all, nil)
	want := []string{"google/gemini-3.7-flash", "qwen/model-3"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v\n--- transcript ---\n%s", got, want, out.String())
	}
}

// TestAskListFiltered_AllStillWorks keeps the escape hatch for an operator who
// genuinely wants everything, under both spellings.
func TestAskListFiltered_AllStillWorks(t *testing.T) {
	all := bigCatalog()
	for _, answer := range []string{"all\n", "*\n"} {
		var out strings.Builder
		p := newPrompter(strings.NewReader(answer), &out, false, false)
		if got := p.askListFiltered("Serve which models?", all, nil); len(got) != len(all) {
			t.Errorf("%q selected %d, want all %d", answer, len(got), len(all))
		}
	}
}

// TestAskListFiltered_RejectsOutOfRangeNumbers: loosening the lower bound turns
// "0" into matches[-1] and panics the wizard mid-install.
func TestAskListFiltered_RejectsOutOfRangeNumbers(t *testing.T) {
	var out strings.Builder
	// 0, then -1, then 99 — all invalid; then a valid pick and finish.
	in := "gemini\n0\ngemini\n-1\ngemini\n99\ngemini\n1\n\n"
	p := newPrompter(strings.NewReader(in), &out, false, false)

	done := make(chan []string, 1)
	go func() { done <- p.askListFiltered("q", bigCatalog(), nil) }()
	select {
	case got := <-done:
		if !slices.Equal(got, []string{"google/gemini-3.7-flash"}) {
			t.Errorf("got %v, want only the valid pick\n%s", got, out.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("out-of-range input did not terminate")
	}
	if !strings.Contains(out.String(), "no option") {
		t.Errorf("out-of-range numbers gave no feedback:\n%s", out.String())
	}
}

// TestAskListFiltered_TerminatesOnEOF: readLine cannot distinguish EOF from a
// bare Enter, so a loop treating "" as "keep going" spins forever on a closed
// stdin — Ctrl-D, a closed pipe, or a scripted run that runs out of answers.
// The timeout IS the assertion here.
func TestAskListFiltered_TerminatesOnEOF(t *testing.T) {
	done := make(chan []string, 1)
	go func() {
		p := newPrompter(strings.NewReader("gemini\n1\n"), io.Discard, false, false)
		done <- p.askListFiltered("q", bigCatalog(), nil)
	}()
	select {
	case got := <-done:
		// Input ran out after the pick; what was selected is returned.
		if !slices.Equal(got, []string{"google/gemini-3.7-flash"}) {
			t.Errorf("got %v, want the selection made before EOF", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("askListFiltered did not terminate on EOF — it is spinning")
	}
}

// TestAskListFiltered_EOFWithNothingSelected is the same hang via the other
// branch: an empty filter with no selection consults confirm, which also
// returns its default on EOF.
func TestAskListFiltered_EOFWithNothingSelected(t *testing.T) {
	done := make(chan []string, 1)
	go func() {
		p := newPrompter(strings.NewReader(""), io.Discard, false, false)
		done <- p.askListFiltered("q", bigCatalog(), nil)
	}()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Errorf("got %v, want nothing selected", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("askListFiltered did not terminate on immediate EOF")
	}
}

// TestAskListFiltered_DedupsRepeatedPicks: the "*" marker exists because
// revisiting a page is expected, so selecting the same id twice must not
// duplicate it in the generated catalog.
func TestAskListFiltered_DedupsRepeatedPicks(t *testing.T) {
	var out strings.Builder
	// Pick the same id from two separate filter rounds.
	in := "gemini-3.7-flash\n1\ngemini\n1\n\n"
	p := newPrompter(strings.NewReader(in), &out, false, false)
	got := p.askListFiltered("q", bigCatalog(), nil)

	if !slices.Equal(got, []string{"google/gemini-3.7-flash"}) {
		t.Errorf("got %v, want the id once\n%s", got, out.String())
	}
}

// TestAskListFiltered_FinishesImmediatelyWithASelection: Enter after picking
// something must return, NOT ask "Nothing selected — finish anyway?".
//
// Every other test's reader ends at EOF right after the final "\n", which makes
// the short-circuit and its absence indistinguishable: confirm would hit EOF,
// take its false default, loop, hit EOF again and return the same value. The
// trailing sentinel is what separates them — it must still be unread.
func TestAskListFiltered_FinishesImmediatelyWithASelection(t *testing.T) {
	var out strings.Builder
	p := newPrompter(strings.NewReader("gemini\n1\n\nSENTINEL\n"), &out, false, false)
	got := p.askListFiltered("q", bigCatalog(), nil)

	if !slices.Equal(got, []string{"google/gemini-3.7-flash"}) {
		t.Fatalf("got %v\n%s", got, out.String())
	}
	if strings.Contains(out.String(), "Nothing selected") {
		t.Errorf("Enter with a selection must finish, not re-confirm:\n%s", out.String())
	}
	// Read through the prompter, not the underlying reader: bufio fills its
	// buffer eagerly, so the raw reader is drained either way.
	if next, ok := p.readLineOK(); !ok || next != "SENTINEL" {
		t.Errorf("next input = (%q, %v), want SENTINEL still unread — "+
			"the loop kept consuming past the finish", next, ok)
	}
}

// TestReadLineOK_HonorsAFinalLineWithoutNewline: a piped answer file with no
// trailing newline, or a final typed answer at EOF, must still be honored —
// dropping it silently substitutes the default for the operator's last answer,
// in every prompt in this file.
func TestReadLineOK_HonorsAFinalLineWithoutNewline(t *testing.T) {
	p := newPrompter(strings.NewReader("hello"), io.Discard, false, false)
	got, ok := p.readLineOK()
	if !ok || got != "hello" {
		t.Errorf("readLineOK() = (%q, %v), want (\"hello\", true)", got, ok)
	}
	// And the very next read is a clean EOF.
	if _, ok := p.readLineOK(); ok {
		t.Error("a second read past EOF must report !ok")
	}
}

// TestAskListFiltered_SilentSelectsNothing: non-interactive against an
// aggregator must not silently onboard hundreds of models nobody chose. None
// selected turns into validatePlan's actionable "empty catalog" error.
func TestAskListFiltered_SilentSelectsNothing(t *testing.T) {
	var out strings.Builder
	all := bigCatalog()
	p := newPrompter(strings.NewReader(""), &out, true, true)
	if got := p.askListFiltered("Serve which models?", all, all); len(got) != 0 {
		t.Errorf("got %d models, want 0 in non-interactive mode", len(got))
	}
	if !strings.Contains(out.String(), "--models") {
		t.Errorf("the operator was not told how to select; got:\n%s", out.String())
	}
}

func TestMatchIDs(t *testing.T) {
	all := []string{"google/gemini-3.7-flash", "google/gemini-3.7-pro", "openai/gpt-4.1-mini"}
	// Multiple terms are ANDed, so a two-word filter narrows instead of matching
	// nothing (the behavior a single-substring match would give).
	if got := matchIDs(all, "google pro"); !slices.Equal(got, []string{"google/gemini-3.7-pro"}) {
		t.Errorf(`matchIDs("google pro") = %v`, got)
	}
	if got := matchIDs(all, "GEMINI"); len(got) != 2 {
		t.Errorf("matching must be case-insensitive, got %v", got)
	}
	if got := matchIDs(all, "   "); len(got) != 0 {
		t.Errorf("a blank query must match nothing, got %v", got)
	}
}

// capacityLines extracts every max_active_tickets line, indentation included so
// a global and a per-model override stay distinguishable.
func capacityLines(yaml string) []string {
	var out []string
	for line := range strings.SplitSeq(yaml, "\n") {
		if strings.Contains(line, "max_active_tickets:") {
			out = append(out, strings.TrimRight(line, " "))
		}
	}
	return out
}
