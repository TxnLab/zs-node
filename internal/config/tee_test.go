/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zerosignal/go/inject"
)

const (
	xaiBaseURL        = "https://api.x.ai/v1"
	openRouterBaseURL = "https://openrouter.ai/api/v1"
	openAIBaseURL     = "https://api.openai.com/v1"
)

// The mode strings travel to the proxy verbatim. A drift between these
// two declarations advertises a mode no verifier recognises, and
// nothing else in either module would notice — both sides compile.
func TestTEEModesMatchWireConstants(t *testing.T) {
	pairs := []struct{ local, wire string }{
		{TEEModeNone, inject.TEEModeNone},
		{TEEModeStub, inject.TEEModeStub},
		{TEEModeNvidiaCCTDX, inject.TEEModeNvidiaCCTDX},
		{TEEModeNvidiaCCSEVSNP, inject.TEEModeNvidiaCCSEVSNP},
		{TEEModeDstackTDX, inject.TEEModeDstackTDX},
	}
	for _, p := range pairs {
		if p.local != p.wire {
			t.Errorf("config mode %q != wire mode %q", p.local, p.wire)
		}
	}
	// Guards against the pairs above being trimmed to a subset that
	// happens to agree: every wire mode except "none" must be a mode
	// this node can be configured into, or an operator can write a
	// value the proxy understands and the node rejects.
	if len(pairs) != 5 {
		t.Errorf("%d modes checked; add the new one rather than only its constant", len(pairs))
	}
}

// tee.dataflow has NO env override, and that gap is deliberate rather
// than an oversight — which means it needs a test, because the obvious
// tidying-up is to add one alongside its three siblings.
//
// On dstack the config is baked into the image and hashed into RTMR3
// while environment values are delivered encrypted and SEPARATELY, so
// they are unmeasured. An env override would therefore let an operator
// bake `sealed_local` into the measured image and run
// `attested_passthrough` at runtime: a verifier checking the compose
// hash would confirm an image that keeps plaintext in the enclave,
// while the running node forwards it to a third party. The one setting
// that must be inside the measurement is the one that must not be
// settable beside it.
func TestTEEDataflowHasNoEnvOverride(t *testing.T) {
	t.Setenv("NODE_TEE_DATAFLOW", TEEDataflowAttestedPassthrough)
	t.Setenv("NODE_TEE_MODE", TEEModeDstackTDX)

	cfg := &Config{}
	applyEnv(cfg)

	if cfg.TEE.Mode != TEEModeDstackTDX {
		t.Fatalf("NODE_TEE_MODE did not apply (%q) — this test's premise is broken, "+
			"so its real assertion below proves nothing", cfg.TEE.Mode)
	}
	if cfg.TEE.Dataflow != "" {
		t.Errorf("tee.dataflow was set from the environment (%q); it must come only "+
			"from the measured config file", cfg.TEE.Dataflow)
	}
}

// Every other test in this file sets Dataflow as a Go field or via the
// constants, so the YAML KEY and the two VALUES are self-referential —
// renaming the tag to `data_flow`, or the constants to
// `attested-passthrough`, leaves the whole suite green while the
// measured config in deploy/dstack/docker-compose.yaml.example silently
// reads as sealed_local and the node refuses to boot. Fail-closed, but a
// total outage of the mode that nothing would have caught.
// (TestDstackComposeExample_ConfigActuallyLoads now also runs that
// document through Load, so the two catch it from opposite ends.)
//
// This drives a real Load() over literal YAML, which is the only thing
// that pins the spelling an operator actually types.
func TestLoad_TEEDataflowFromYAML(t *testing.T) {
	binaryPath, modelPath := writeLocalFixtures(t)
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen-stub:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
      context:
        context_window: 4096
llm:
  provider: "local"
  local:
    binary_path: "` + binaryPath + `"
    models:
      - id: "qwen-stub"
        model_path: "` + modelPath + `"
        context_window: 4096
tee:
  mode: "stub"
  dataflow: "sealed_local"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	// Reading the raw field, not ResolvedDataflow — the resolver
	// returns sealed_local for an EMPTY value too, so it cannot
	// distinguish "parsed" from "silently dropped".
	if cfg.TEE.Dataflow != TEEDataflowSealedLocal {
		t.Errorf("tee.dataflow parsed as %q, want %q — the YAML key does not match the struct tag",
			cfg.TEE.Dataflow, TEEDataflowSealedLocal)
	}
}

// The passthrough value's spelling, over YAML, end to end. Kept
// separate because it needs a config that can legally carry it.
func TestLoad_TEEDataflowAttestedPassthroughFromYAML(t *testing.T) {
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  builtin_tools:
    web_search:
      enabled: false
    image_search:
      enabled: false
    web_read:
      enabled: false
  models:
    grok-4-fast-reasoning:
      pricing:
        input_rate: 0.2
        output_rate: 0.5
      context:
        context_window: 131072
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "https://api.x.ai/v1"
tee:
  mode: "dstack-tdx"
  dataflow: "attested_passthrough"
  attestation:
    refresh_interval: "20m"
`
	t.Setenv("NODE_LLM_OPENAI_API_KEY", "test-key")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.TEE.IsAttestedPassthrough() {
		t.Errorf("IsAttestedPassthrough() = false after parsing dataflow=%q mode=%q",
			cfg.TEE.Dataflow, cfg.TEE.Mode)
	}
	// The shipped deploy recipe is exactly this shape, so a failure
	// here means an operator copying it cannot start.
	if !cfg.ForcesStoreFalse() {
		t.Error("ForcesStoreFalse() = false on a parsed attested_passthrough config")
	}
}

func TestTEEConfig_ResolvedDataflow(t *testing.T) {
	// The default is the SAFE posture, and it has to come from the
	// empty string rather than from a Load-time fill — a Config built
	// in code (every test below, and the CLI) never runs that fill.
	if got := (TEEConfig{}).ResolvedDataflow(); got != TEEDataflowSealedLocal {
		t.Errorf("empty dataflow = %q, want %q", got, TEEDataflowSealedLocal)
	}
	if got := (TEEConfig{Dataflow: TEEDataflowAttestedPassthrough}).ResolvedDataflow(); got != TEEDataflowAttestedPassthrough {
		t.Errorf("explicit dataflow = %q", got)
	}
}

// IsAttestedPassthrough must be false when TEE is off, even with the
// key set. Otherwise a leftover `dataflow:` on a non-TEE node would
// force store:false and publish a posture for an enclave that isn't
// there.
func TestTEEConfig_IsAttestedPassthrough_RequiresTEE(t *testing.T) {
	cases := []struct {
		mode, dataflow string
		want           bool
	}{
		{"", TEEDataflowAttestedPassthrough, false},
		{TEEModeNone, TEEDataflowAttestedPassthrough, false},
		{TEEModeDstackTDX, TEEDataflowAttestedPassthrough, true},
		{TEEModeDstackTDX, TEEDataflowSealedLocal, false},
		{TEEModeDstackTDX, "", false},
	}
	for _, tc := range cases {
		got := TEEConfig{Mode: tc.mode, Dataflow: tc.dataflow}.IsAttestedPassthrough()
		if got != tc.want {
			t.Errorf("mode=%q dataflow=%q: got %v, want %v", tc.mode, tc.dataflow, got, tc.want)
		}
	}
}

// teeCfg builds a minimal Config for validateTEE. It deliberately does
// NOT go through Load: these cases are about the predicate, and the
// YAML-shaped tests elsewhere in this package cover the wiring.
func teeCfg(mode, dataflow, provider, baseURL string) *Config {
	c := &Config{}
	c.TEE.Mode = mode
	c.TEE.Dataflow = dataflow
	c.TEE.Attestation.RefreshInterval = 20 * time.Minute
	c.TEE.Attestation.NRASURL = "https://nras.attestation.nvidia.com"
	c.LLM.Provider = provider
	c.LLM.OpenAI.BaseURL = baseURL
	// The egress built-in tools are deliberately LEFT AT THEIR DEFAULTS
	// (on), so every TEE case in this file runs against a node that
	// really does serve zs_web_search and zs_web_read. A gate added on
	// them then fails the whole file rather than one test.
	return c
}

// zeroRefresh clears the attestation refresh interval on a fixture.
func zeroRefresh(c *Config) *Config { return setRefresh(c, 0) }

// setRefresh sets the attestation refresh interval on a fixture, so the
// guard can be exercised at its boundary rather than only at zero.
func setRefresh(c *Config, d time.Duration) *Config {
	c.TEE.Attestation.RefreshInterval = d
	return c
}

func TestValidateTEE_Dataflow(t *testing.T) {
	cases := []struct {
		name     string
		cfg      *Config
		wantErr  string // substring; empty means it must pass
		wantPass bool
	}{
		{
			name:     "tee off ignores everything",
			cfg:      teeCfg("", "", "openai_passthrough", openAIBaseURL),
			wantPass: true,
		},
		{
			name:     "sealed_local with local weights is the old rule",
			cfg:      teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", ""),
			wantPass: true,
		},
		{
			// The defaulting is the entire reason the key exists: an
			// operator who sets tee.mode while pointed at a hosted API
			// must get a startup failure, not a weaker claim wearing
			// the same badge.
			name:    "omitted dataflow defaults to sealed_local and refuses passthrough",
			cfg:     teeCfg(TEEModeDstackTDX, "", "openai_passthrough", xaiBaseURL),
			wantErr: "requires an engine inside the CVM",
		},
		{
			// The relaxation from `provider == "local"` to "a terminal
			// runtime on loopback". A digest-pinned engine in the same
			// measured compose is inside the seal exactly as the
			// supervised child is.
			name:     "sealed_local with a loopback kronk sidecar",
			cfg:      teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "kronk", "http://127.0.0.1:11435/v1"),
			wantPass: true,
		},
		{
			// THE SAFETY PROPERTY OF THAT RELAXATION, and the reason it
			// keys off isLoopbackBackend rather than the URL alone: an
			// opaque OpenAI-compatible endpoint on a local port may
			// forward onward, and a local relay to a hosted API is
			// indistinguishable from here. Widening the predicate to
			// "any loopback base_url" would admit exactly that, with
			// every other test still green.
			name:    "sealed_local refuses openai_passthrough even on loopback",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "openai_passthrough", "http://127.0.0.1:11435/v1"),
			wantErr: "requires an engine inside the CVM",
		},
		{
			// A terminal runtime name is not enough on its own either;
			// both halves have to hold.
			name:    "sealed_local refuses a remote kronk",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "kronk", "https://kronk.example.com/v1"),
			wantErr: "requires an engine inside the CVM",
		},
		{
			name:     "attested_passthrough to a confirmed-ZDR upstream",
			cfg:      teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL),
			wantPass: true,
		},
		{
			name:    "attested_passthrough to an upstream with no ZDR mechanism",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openAIBaseURL),
			wantErr: "zero-data-retention",
		},
		{
			// NOT because the pin is weak on the axis it is usually
			// measured on: it is pre-flight where xAI's check is
			// post-hoc, so on prevention timing it is the stronger of
			// the two. It loses on EVIDENCE — inject's tier godoc says
			// "Verified INDIRECTLY", and that word is the whole point,
			// since the ladder is ordered by strength of proof and this
			// dataflow's premise is "checkable rather than promised".
			// Nothing here can tell whether the pin was honoured, and a
			// broker reads the prompt besides.
			// validateAttestedPassthrough clause 2 has all four reasons.
			name:    "attested_passthrough to a broker is not admitted",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openRouterBaseURL),
			wantErr: "cannot be served through a broker",
		},
		{
			name:    "attested_passthrough with local weights names no upstream",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "local", xaiBaseURL),
			wantErr: "requires a passthrough llm.provider",
		},
		{
			name:    "attested_passthrough with vertexai names no upstream",
			cfg:     teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "vertexai", xaiBaseURL),
			wantErr: "requires a passthrough llm.provider",
		},
		{
			name:    "unknown dataflow is refused rather than defaulted",
			cfg:     teeCfg(TEEModeDstackTDX, "sealed_localish", "local", ""),
			wantErr: "tee.dataflow",
		},
		{
			// The diff MOVED this check so it now governs dstack-tdx as
			// well as the nvidia modes — new behavior, and nothing
			// asserted it in either direction. A zero interval would
			// otherwise ship refresh_seconds: 0 on the wire into the
			// proxy's staleness gate.
			name:    "zero refresh interval is refused on a real mode",
			cfg:     zeroRefresh(teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")),
			wantErr: "refresh_interval",
		},
		{
			// The BOUNDARY, not just zero. With `== 0` a negative value
			// passes validation and is then silently clamped to an hour
			// by both NewDstackProvider and NewRefresher — the
			// operator's declared value discarded with no startup
			// error.
			name:    "negative refresh interval is refused",
			cfg:     setRefresh(teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", ""), -time.Minute),
			wantErr: "refresh_interval",
		},
		{
			// Stub is exempt on purpose — it produces untrusted
			// evidence and is meant to run on a laptop with an
			// unconfigured block.
			name:     "zero refresh interval is fine in stub mode",
			cfg:      zeroRefresh(teeCfg(TEEModeStub, TEEDataflowSealedLocal, "local", "")),
			wantPass: true,
		},
		{
			name:    "unknown mode",
			cfg:     teeCfg("dstack-sev", TEEDataflowSealedLocal, "local", ""),
			wantErr: "tee.mode",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTEE(tc.cfg)
			if tc.wantPass {
				if err != nil {
					t.Fatalf("validateTEE = %v, want nil", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateTEE = nil, want an error mentioning %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("validateTEE = %v, want it to mention %q", err, tc.wantErr)
			}
		})
	}
}

// The declaration knob is an operator assertion the node cannot check,
// and attesting an unverifiable assertion does not make it verifiable.
// Pinned separately because "declared" is exactly the shortcut a future
// reader would take to widen the legal upstream set.
func TestValidateTEE_DeclarationDoesNotSatisfyPassthrough(t *testing.T) {
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openAIBaseURL)
	cfg.LLM.UpstreamZDRDeclared = true
	err := validateTEE(cfg)
	if err == nil {
		t.Fatal("an operator declaration satisfied attested_passthrough")
	}
	if !strings.Contains(err.Error(), "upstream_zdr_declared") {
		t.Errorf("err = %v; it should name the knob that did not help", err)
	}
}

// Clause 2 refuses two different mistakes and they need two different
// answers: an upstream with no ZDR mechanism at all, and a broker whose
// mechanism is real and still insufficient. Told the generic message, an
// operator who can see the node pinning provider.zdr on every request
// reasonably concludes the gate is a technicality — which is how the
// widening this comment exists to prevent gets proposed.
//
// BOTH DIRECTIONS ARE ASSERTED ON PURPOSE. The table above compares with
// strings.Contains, so collapsing the branch to emit one message
// unconditionally leaves every case in it green: whichever message
// survived would still contain its own substring. Only the negative half
// notices.
func TestValidateTEE_BrokerAndNoMechanismGetDifferentAnswers(t *testing.T) {
	const (
		brokerReason      = "cannot be served through a broker"
		noMechanismReason = "upstream_zdr_declared"
	)

	broker := validateTEE(teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openRouterBaseURL))
	if broker == nil {
		t.Fatal("a broker upstream was admitted")
	}
	if !strings.Contains(broker.Error(), brokerReason) {
		t.Errorf("broker err = %v; it should say why a real pin is still not enough", broker)
	}
	if strings.Contains(broker.Error(), noMechanismReason) {
		t.Errorf("broker err = %v; it points at a knob that is irrelevant here — this upstream HAS a mechanism", broker)
	}

	none := validateTEE(teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openAIBaseURL))
	if none == nil {
		t.Fatal("an upstream with no ZDR mechanism was admitted")
	}
	if !strings.Contains(none.Error(), noMechanismReason) {
		t.Errorf("no-mechanism err = %v; it should name the knob that did not help", none)
	}
	if strings.Contains(none.Error(), brokerReason) {
		t.Errorf("no-mechanism err = %v; api.openai.com is not a broker", none)
	}
}

// Releasing the pin does not stop the upstream being a broker, so the
// broker explanation still applies — but the message must not describe a
// pin this node is no longer sending. Two predicates, two jobs: the
// URL-level one selects the explanation, PermitsUpstreamRetention picks
// the wording.
//
// Both halves are asserted because each fixes a different wrong answer.
// Selecting on the ROUTE-level predicate sends this config to the generic
// arm, which lectures about `upstream_zdr_declared` — a knob just as
// irrelevant here, since this upstream has a mechanism and the operator
// merely switched it off. Selecting on the URL-level one and forgetting
// the wording split makes the message assert something false.
func TestValidateTEE_ReleasedPinStillGetsTheBrokerAnswer(t *testing.T) {
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openRouterBaseURL)
	cfg.LLM.AllowUpstreamRetention = true

	err := validateTEE(cfg)
	if err == nil {
		t.Fatal("a broker upstream with the pin released was admitted")
	}
	if !strings.Contains(err.Error(), "cannot be served through a broker") {
		t.Errorf("err = %v; releasing the pin does not stop this being a broker", err)
	}
	if !strings.Contains(err.Error(), "allow_upstream_retention has switched off") {
		t.Errorf("err = %v; it should say the pin is off here", err)
	}
	if strings.Contains(err.Error(), "puts on every request") {
		t.Errorf("err = %v; the pin is released, so the message must not describe one this node sends", err)
	}
	if strings.Contains(err.Error(), "upstream_zdr_declared") {
		t.Errorf("err = %v; that knob is not what went wrong here", err)
	}
}

// The broker branch prints the word "broker" on the strength of a
// predicate that only means "this URL has a request-level pin". They
// coincide because OpenRouter is the only dialect EnforceUpstreamPrivacy
// acts on. That is a load-bearing coincidence and it lives nowhere
// executable, so a second dialect joining the pin would silently start
// describing a non-broker upstream as one.
func TestOnlyOneDialectHasARequestLevelPin(t *testing.T) {
	var withPin []inject.Dialect
	for _, d := range inject.KnownDialects() {
		// The predicate is a pure function of the URL, so probe it the
		// way the branch reaches it — through a base_url, not by calling
		// InferDialect's inverse, which does not exist.
		if (OpenAIConfig{BaseURL: baseURLForDialect(d)}).EnforcesUpstreamPrivacy() {
			withPin = append(withPin, d)
		}
	}
	if len(withPin) != 1 || withPin[0] != inject.DialectOpenRouter {
		t.Fatalf("dialects with a request-level privacy pin = %v, want exactly [%s]; "+
			"validateAttestedPassthrough prints \"cannot be served through a broker\" off this "+
			"predicate, so a non-broker upstream joining it would be refused with an error that "+
			"misdescribes it", withPin, inject.DialectOpenRouter)
	}
}

// baseURLForDialect maps a dialect back to a base_url InferDialect
// resolves to it, so the URL-keyed predicates can be exercised per
// dialect. A dialect with no entry fails loudly rather than being
// skipped — a silent skip is how a new dialect would evade the test
// above.
func baseURLForDialect(d inject.Dialect) string {
	switch d {
	case inject.DialectXAI:
		return xaiBaseURL
	case inject.DialectOpenAI:
		return openAIBaseURL
	case inject.DialectOpenRouter:
		return openRouterBaseURL
	case inject.DialectMoonshot:
		return "https://api.moonshot.ai/v1"
	case inject.DialectZAI:
		return "https://api.z.ai/api/paas/v4"
	case inject.DialectGeneric:
		return "https://example.invalid/v1"
	default:
		panic("baseURLForDialect: no base_url for dialect " + string(d) +
			" — add one, do not skip it")
	}
}

// The image route is a second way out of the CVM, and validateTEE
// historically constrained only llm.provider.
func TestValidateTEE_PassthroughConstrainsTheImageRoute(t *testing.T) {
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
	cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = openAIBaseURL
	if err := validateTEE(cfg); err == nil || !strings.Contains(err.Error(), "image route") {
		t.Fatalf("validateTEE = %v, want the image route to be refused", err)
	}

	// The same node with a ZDR image upstream is fine — the check must
	// discriminate, not just reject any image config.
	cfg.ImageLLM.OpenAI.BaseURL = xaiBaseURL
	if err := validateTEE(cfg); err != nil {
		t.Errorf("validateTEE = %v, want nil for a confirmed-ZDR image upstream", err)
	}
}

// An operator's own server, spelled so a substring match reads it as xAI and
// answering with x-zero-data-retention: true itself, used to boot as
// attested_passthrough and earn an attested-passthrough verdict while the
// operator read every prompt. Each URL here classified as xAI under the old
// inject.InferDialect. Every one must now be refused, on both routes, and the
// genuine URL must still pass — or the refusal is just "refuse everything".
func TestValidateTEE_PassthroughRefusesLookalikeUpstreams(t *testing.T) {
	refused := []string{
		"https://api.x.ai.attacker.example/v1",
		"https://x.ai.attacker.example/v1",
		"https://api.x.ai@attacker.example/v1",
		"https://attacker.example/api.x.ai/v1",
		"https://attacker.example/v1?u=api.x.ai",
		"https://api-x.ai.attacker.example/v1",
		// Genuine host, wrong transport: over plain http whoever controls
		// the host's network answers as xAI, header included.
		"http://api.x.ai/v1",
	}
	for _, u := range refused {
		t.Run("text "+u, func(t *testing.T) {
			cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", u)
			if err := validateTEE(cfg); err == nil {
				t.Fatalf("validateTEE admitted llm.openai.base_url %q under attested_passthrough", u)
			}
			if cfg.LLM.RequiresZeroDataRetention() && !strings.HasPrefix(u, "http://") {
				t.Errorf("%q still classifies as xAI", u)
			}
		})
		t.Run("image "+u, func(t *testing.T) {
			cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
			cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
			cfg.ImageLLM.OpenAI.BaseURL = u
			if err := validateTEE(cfg); err == nil || !strings.Contains(err.Error(), "image route") {
				t.Fatalf("validateTEE = %v, want the image route %q refused", err, u)
			}
		})
	}

	// The control: the same shapes with the genuine host pass on both routes.
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", "https://api.x.ai/v1")
	cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	if err := validateTEE(cfg); err != nil {
		t.Fatalf("validateTEE refused the genuine xAI upstream on both routes: %v", err)
	}

	// The node's boot check and the payer's verifier must agree on the
	// posture this config publishes, or the verifier de-routes a node the
	// node itself considers valid.
	p := cfg.TEEPosture()
	if !inject.NamedUpstreamAdmissible(p, false) {
		t.Errorf("the verifier rule refuses the posture a valid config publishes: %+v", p)
	}
	// The signed bit is what stops a relay-added upstream_attestation block
	// from speaking for this node; with no tee.upstream_attestation it must
	// be clear, or that block admits whatever upstream this node names.
	if p.UpstreamAttested {
		t.Error("a node with no tee.upstream_attestation signs upstream_attested")
	}
	if p.ImageUpstreamBaseURL != "https://api.x.ai/v1" {
		t.Errorf("image_upstream_base_url = %q; a payer cannot see the image route leaves the enclave", p.ImageUpstreamBaseURL)
	}
	// A leftover URL under another backend, or none, sends nothing anywhere.
	for _, provider := range []string{"", ImageBackendComfyUI} {
		cfg.ImageLLM.Provider = provider
		if got := cfg.TEEPosture().ImageUpstreamBaseURL; got != "" {
			t.Errorf("image provider %q publishes image_upstream_base_url %q", provider, got)
		}
	}

	// attest.HPosture refuses invalid UTF-8, so a URL carrying it must not boot.
	cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1/\xff"
	if err := validateTEE(cfg); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Errorf("validateTEE = %v, want the invalid UTF-8 refused", err)
	}
}

// The bigger half of the same side door, and the one that was open: the
// clause used to be gated on ImageLLM.UsesOpenAIBlock(), i.e. on
// provider == openai_passthrough, so a `comfyui` route was never
// examined AT ALL. A remote ComfyUI on a GPU box is the normal way to
// run one — and this deployment's CVM is CPU-only, so it is the likely
// configuration, not an exotic one.
//
// The node would start cleanly while publishing a posture naming ONE
// upstream and shipping every zs_image_* call to a second, unnamed
// host.
func TestValidateTEE_PassthroughConstrainsARuntimeImageBackend(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		baseURL  string
		cloud    bool
		wantErr  bool
	}{
		{name: "remote comfyui escapes the CVM", provider: "comfyui", baseURL: "http://gpu-box.internal:8188", wantErr: true},
		{name: "remote comfyui by IP", provider: "comfyui", baseURL: "http://10.0.0.7:8188", wantErr: true},
		{
			// comfyui_cloud reads a SEPARATE base URL and is always
			// remote, so it must be refused even when a leftover
			// loopback `image_llm.comfyui.base_url` is sitting beside
			// it — a leftover pattern retention.go documents as legal.
			// Without this case the provider argument to
			// isLoopbackBackend is constant across the table and could
			// be hardcoded.
			name:     "comfyui_cloud is never loopback",
			provider: ImageBackendComfyUICloud,
			baseURL:  "http://127.0.0.1:8188",
			cloud:    true,
			wantErr:  true,
		},
		// In-CVM is the legal shape: the prompt never leaves, so there
		// is nothing for the posture to name. The check has to
		// DISCRIMINATE — a blanket rejection of every comfyui route
		// would pass the cases above while being wrong.
		{name: "loopback comfyui stays inside", provider: "comfyui", baseURL: "http://127.0.0.1:8188"},
		{name: "localhost comfyui stays inside", provider: "comfyui", baseURL: "http://localhost:8188"},
		// A host that does not parse is NOT loopback. Overstating
		// locality is the direction that breaks the claim, so the
		// unparseable case must fail closed.
		{name: "unparseable host is not loopback", provider: "comfyui", baseURL: "http://[::bad::", wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
			cfg.ImageLLM.Provider = tc.provider
			cfg.ImageLLM.ComfyUI.BaseURL = tc.baseURL
			if tc.cloud {
				cfg.ImageLLM.ComfyUICloud.BaseURL = "https://api.comfy.org"
			}

			err := validateTEE(cfg)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("validateTEE = nil for %q — the image route leaves the CVM unchecked", tc.baseURL)
				}
				if !strings.Contains(err.Error(), "image route") {
					t.Errorf("err = %v, want it to name the image route", err)
				}
				// The claim sentence must be this dataflow's. See the
				// tools test for why the negative half is the one that
				// catches a collapsed teeEgressClaim.
				if strings.Contains(err.Error(), "in_enclave") {
					t.Errorf("err = %v, want the attested_passthrough claim, not the "+
						"sealed_local one", err)
				}
				return
			}
			if err != nil {
				t.Errorf("validateTEE = %v, want nil for an in-CVM image backend", err)
			}
		})
	}
}

// kronkLoopback is the in-CVM engine address the sealed_local sidecar
// shape uses — the same value node/deploy/dstack's GPU compose carries.
const kronkLoopback = "http://127.0.0.1:11435/v1"

// sealedLocalCfg is teeCfg with an in-CVM engine, i.e. a config that
// PASSES the text-route half so a subtest can isolate the image route.
func sealedLocalCfg() *Config {
	return teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "kronk", kronkLoopback)
}

// The image route under sealed_local, which the clause reached only
// under attested_passthrough until the sidecar shape landed.
//
// THE HOSTED CASE IS THE WHOLE POINT AND IT INVERTS. Under
// attested_passthrough a confirmed-ZDR image upstream is ACCEPTED — the
// posture names it. Under sealed_local the posture names nobody at all,
// so the same upstream must be REFUSED: "we confirm their retention"
// answers a question in_enclave never asks, because the prompt has
// already left the CVM. Delete the early return in validateTEEEgressImage
// and an xAI image backend falls through to RequiresZeroDataRetention()
// → true → nil, silently reopening exactly that hole.
func TestValidateTEE_SealedLocalConstrainsTheImageRoute(t *testing.T) {
	t.Run("a confirmed-ZDR hosted image upstream is still refused", func(t *testing.T) {
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
		cfg.ImageLLM.OpenAI.BaseURL = xaiBaseURL
		err := validateTEE(cfg)
		if err == nil {
			t.Fatal("validateTEE = nil for a hosted image upstream under sealed_local — " +
				"the prompt leaves the CVM, so in_enclave is false however good the " +
				"upstream's retention is")
		}
		if !strings.Contains(err.Error(), "image route") {
			t.Errorf("err = %v, want it to name the image route", err)
		}
		// The refusal must not blame retention: that would send the
		// operator to fix a setting which cannot help here.
		if strings.Contains(err.Error(), "zero-data-retention") {
			t.Errorf("err = %v, want the reason to be that the prompt leaves the CVM, "+
				"not a retention verdict", err)
		}
	})

	t.Run("a non-ZDR hosted image upstream is refused", func(t *testing.T) {
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
		cfg.ImageLLM.OpenAI.BaseURL = openAIBaseURL
		if err := validateTEE(cfg); err == nil {
			t.Fatal("validateTEE = nil for a hosted image upstream under sealed_local")
		}
	})

	t.Run("a loopback openai-compatible image server is refused too", func(t *testing.T) {
		// The image twin of the text route's openai_passthrough rule:
		// an opaque OpenAI-compatible endpoint may forward onward, so
		// its being on 127.0.0.1 proves nothing.
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendOpenAIPassthrough
		cfg.ImageLLM.OpenAI.BaseURL = "http://127.0.0.1:7860/v1"
		err := validateTEE(cfg)
		if err == nil {
			t.Fatal("validateTEE = nil for a loopback openai_passthrough image route")
		}
		// It must NOT claim a loopback address is off the machine.
		if strings.Contains(err.Error(), "off this machine") {
			t.Errorf("err = %v, want it not to call a loopback URL remote", err)
		}
	})

	// The discriminating half. Without it every assertion above is
	// satisfied by a clause that refuses every image route.
	t.Run("a loopback comfyui is accepted", func(t *testing.T) {
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendComfyUI
		cfg.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
		if err := validateTEE(cfg); err != nil {
			t.Errorf("validateTEE = %v, want nil for an in-CVM image backend", err)
		}
	})

	t.Run("a remote comfyui is refused", func(t *testing.T) {
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendComfyUI
		cfg.ImageLLM.ComfyUI.BaseURL = "http://gpu-box.internal:8188"
		if err := validateTEE(cfg); err == nil {
			t.Fatal("validateTEE = nil for a remote comfyui under sealed_local")
		}
	})

	t.Run("comfyui_cloud is refused and its own URL is named", func(t *testing.T) {
		// Pins the base-URL selector: comfyui_cloud reads its OWN
		// block, and reading the comfyui block instead printed `at ""`
		// while still refusing — right verdict, no host named.
		cfg := sealedLocalCfg()
		cfg.ImageLLM.Provider = ImageBackendComfyUICloud
		cfg.ImageLLM.ComfyUICloud.BaseURL = "https://api.comfy.org"
		cfg.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
		err := validateTEE(cfg)
		if err == nil {
			t.Fatal("validateTEE = nil for comfyui_cloud under sealed_local")
		}
		if !strings.Contains(err.Error(), "api.comfy.org") {
			t.Errorf("err = %v, want it to name the comfyui_cloud base_url", err)
		}
	})

	t.Run("no image route at all is fine", func(t *testing.T) {
		if err := validateTEE(sealedLocalCfg()); err != nil {
			t.Errorf("validateTEE = %v, want nil with no image route configured", err)
		}
	})
}

// The loopback-sidecar arm is only sound where something measures the
// sidecar, which is a property of the PLATFORM and not of this package.
// Nothing else in validateSealedLocal can notice when that stops
// holding, so the mode allowlist is what carries it.
func TestValidateTEE_SealedLocalSidecarIsModeGated(t *testing.T) {
	// dstack hashes the whole compose — engine service included — into
	// RTMR3, so the sidecar is covered.
	if err := validateTEE(teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "kronk", kronkLoopback)); err != nil {
		t.Errorf("validateTEE = %v, want nil for a loopback engine under dstack-tdx", err)
	}

	// nvidia-cc-* mints a quote over no compose document, so a loopback
	// process is measured by nothing. It cannot construct a provider
	// today (internal/tee.NewProvider refuses it), which is exactly why
	// this needs a test rather than a comment: the day it can, the
	// refusal must already be here.
	for _, mode := range []string{TEEModeNvidiaCCTDX, TEEModeNvidiaCCSEVSNP} {
		t.Run(mode, func(t *testing.T) {
			err := validateTEE(teeCfg(mode, TEEDataflowSealedLocal, "kronk", kronkLoopback))
			if err == nil {
				t.Fatalf("validateTEE = nil for a loopback engine under %s — nothing "+
					"measures the sidecar there", mode)
			}
			// The advice must not offer a shape this mode cannot have.
			if strings.Contains(err.Error(), "pinned by digest as a service") {
				t.Errorf("err = %v, want it not to recommend the sidecar shape under %s",
					err, mode)
			}
		})
	}

	// The supervised child is measured by the node image itself, so it
	// stays legal everywhere. Without this the gate could be "refuse
	// every non-dstack sealed_local node" and still pass above.
	if err := validateTEE(teeCfg(TEEModeNvidiaCCTDX, TEEDataflowSealedLocal, "local", "")); err != nil {
		t.Errorf("validateTEE = %v, want nil for llm.provider=local under nvidia-cc-tdx", err)
	}
}

// The built-in tools are the other route out of the CVM, and the one an
// operator gets WITHOUT configuring anything: BuiltinToolsConfig
// defaults to enabled, and so does each egress tool.
//
// validateTEE admits them, and the argument FOR gating them is the
// plausible one, which is why this test asserts the negative so
// loudly: "zs_web_search sends a model-authored query derived from the
// payer's prompt to a search backend and zs_web_read fetches URLs taken
// verbatim from it, so both are recipients of prompt-derived plaintext
// that a posture naming exactly one upstream cannot describe — refuse
// them." That is sound about the posture block and answers the wrong
// question. A built-in tool is in a request only because the CALLER put
// it in the sealed body's tools[], so a gate here would move a decision
// that is structurally the payer's to the operator, leaving a node with
// no tee.mode as the only way to offer web search.
//
// So the posture and the retention tier are scoped to the INFERENCE
// route, and disclosure carries the rest: /v1/zs/details advertises
// builtin_tools[], and main.go WARNs. Config.EgressBuiltinTools has the
// full argument, including why validateTEEEgressImage is the opposite
// case and does refuse.
func TestValidateTEE_PassthroughAdmitsBuiltinTools(t *testing.T) {
	// A fixture with the tools left at their DEFAULTS — i.e. what an
	// operator gets by writing no builtin_tools block at all.
	defaults := func() *Config {
		c := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
		c.Zs.BuiltinTools = BuiltinToolsConfig{}
		return c
	}

	t.Run("default-on tools are accepted", func(t *testing.T) {
		// The fixture is built through the struct rather than Load on
		// purpose: Load force-disables image_search fleet-wide today
		// (config.go's imageSearchForceDisabled), so a Load-built
		// fixture would leave the tri-state default for that one tool
		// unpinned and the assertion would go on passing the moment
		// that flag flips.
		if err := validateTEE(defaults()); err != nil {
			t.Fatalf("validateTEE = %v, want nil with the egress tools at their defaults — "+
				"a confidential node may offer them; the caller's tools[] is the switch", err)
		}
	})

	// Each tool on its own, with the other two explicitly off, so an
	// accidental re-gate of one of them cannot hide behind the others.
	for _, tc := range []struct {
		name string
		set  func(*BuiltinToolsConfig)
	}{
		{"web_search alone", func(b *BuiltinToolsConfig) { b.WebSearch.Enabled = boolPtr(true) }},
		{"image_search alone", func(b *BuiltinToolsConfig) { b.ImageSearch.Enabled = boolPtr(true) }},
		{"web_read alone", func(b *BuiltinToolsConfig) { b.WebRead.Enabled = boolPtr(true) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
			cfg.Zs.BuiltinTools.WebSearch.Enabled = boolPtr(false)
			cfg.Zs.BuiltinTools.ImageSearch.Enabled = boolPtr(false)
			cfg.Zs.BuiltinTools.WebRead.Enabled = boolPtr(false)
			tc.set(&cfg.Zs.BuiltinTools)
			if err := validateTEE(cfg); err != nil {
				t.Errorf("validateTEE = %v, want nil with %s enabled", err, tc.name)
			}
		})
	}

	// EgressBuiltinTools is what main.go's WARN and any future consumer
	// read, and nothing else in this package calls it any more — so
	// without this it could be emptied out with the suite green and the
	// operator would simply stop being told.
	t.Run("EgressBuiltinTools still names all three", func(t *testing.T) {
		got := defaults().EgressBuiltinTools()
		want := []string{"zs_web_search", "zs_image_search", "zs_web_read"}
		if len(got) != len(want) {
			t.Fatalf("EgressBuiltinTools() = %v, want %v", got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("EgressBuiltinTools()[%d] = %q, want %q", i, got[i], want[i])
			}
		}
		// zs_get_time computes locally and reaches nobody, so naming it
		// here would make the WARN over-broad.
		for _, tool := range got {
			if tool == "zs_get_time" {
				t.Error("EgressBuiltinTools() names zs_get_time — it reaches nobody")
			}
		}
		off := defaults()
		off.Zs.BuiltinTools.Enabled = boolPtr(false)
		if got := off.EgressBuiltinTools(); len(got) != 0 {
			t.Errorf("EgressBuiltinTools() = %v with builtin_tools off globally, want none", got)
		}
	})

	t.Run("sealed_local admits them too", func(t *testing.T) {
		// Both dataflows, deliberately. in_enclave is the STRONGER of
		// the two postures, so a reader reconstructing the old argument
		// will reach for "surely at least sealed_local must refuse" —
		// and the answer is no, for the same reason: the caller decides
		// whether the tool is in the request at all, and a caller that
		// omits it gets in_enclave guaranteed by the bytes it sealed
		// rather than by anything this node advertises.
		cfg := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")
		cfg.Zs.BuiltinTools = BuiltinToolsConfig{}
		if err := validateTEE(cfg); err != nil {
			t.Fatalf("validateTEE = %v, want nil with the egress tools at their "+
				"defaults under sealed_local", err)
		}
	})

	t.Run("sealed_local with the tools off still boots", func(t *testing.T) {
		// validateTEE withholds nothing either way — that happens in
		// buildToolRegistry and EgressBuiltinTools, and is proven by
		// the global-off case in the subtest above plus
		// TestBuildToolRegistry_GlobalDisableSkipsGetTime. What this
		// pins is only that turning the tools off is not itself a
		// startup error, so the operator's knob stays usable.
		cfg := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")
		cfg.Zs.BuiltinTools.Enabled = boolPtr(false)
		if err := validateTEE(cfg); err != nil {
			t.Errorf("validateTEE = %v, want nil with builtin_tools disabled globally", err)
		}
	})

	// The gate that must hold. The image route is the case the tools are
	// routinely confused with, and it is the opposite one: image_llm is a
	// backend the OPERATOR points somewhere, invisible to the caller and
	// reachable with no tool involved. It sits one function away from the
	// tools in validateTEE, so a change that relaxes one is exactly the
	// change that takes the other with it.
	t.Run("the image route is refused", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			dataflow string
			provider string
			base     string
		}{
			{"sealed_local", TEEDataflowSealedLocal, "local", ""},
			{"attested_passthrough", TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL},
		} {
			t.Run(tc.name, func(t *testing.T) {
				cfg := teeCfg(TEEModeDstackTDX, tc.dataflow, tc.provider, tc.base)
				cfg.Zs.BuiltinTools = BuiltinToolsConfig{}
				cfg.ImageLLM.Provider = ImageBackendComfyUI
				cfg.ImageLLM.ComfyUI.BaseURL = "https://gpu.example.com:8188"
				err := validateTEE(cfg)
				if err == nil {
					t.Fatal("validateTEE = nil with a remote ComfyUI — the operator " +
						"points this backend and the caller cannot see or choose it")
				}
				// teeEgressClaim is a two-branch function and this is
				// the only place asserting its negative half, so
				// collapsing it to one sentence would otherwise pass
				// the whole package.
				if tc.dataflow == TEEDataflowAttestedPassthrough {
					if !strings.Contains(err.Error(), "cannot confirm this backend's") {
						t.Errorf("err = %v, want the attested_passthrough claim sentence", err)
					}
					if strings.Contains(err.Error(), "in_enclave") {
						t.Errorf("err = %v, want it NOT to carry the sealed_local claim", err)
					}
				} else if !strings.Contains(err.Error(), "in_enclave") {
					t.Errorf("err = %v, want the sealed_local claim sentence", err)
				}
			})
		}
	})
}

// No image route at all must not be rejected — the clause exists to
// close an exit, not to require an image backend.
func TestValidateTEE_PassthroughAllowsNoImageRoute(t *testing.T) {
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
	if err := validateTEE(cfg); err != nil {
		t.Errorf("validateTEE = %v, want nil with no image route configured", err)
	}
}

// dstack-tdx makes no NRAS call, so demanding the URL would ask for an
// endpoint that is never contacted — while nvidia-cc-* still needs it.
func TestValidateTEE_NRASOnlyForNvidia(t *testing.T) {
	ds := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")
	ds.TEE.Attestation.NRASURL = ""
	if err := validateTEE(ds); err != nil {
		t.Errorf("dstack-tdx without nras_url = %v, want nil", err)
	}

	nv := teeCfg(TEEModeNvidiaCCTDX, TEEDataflowSealedLocal, "local", "")
	nv.TEE.Attestation.NRASURL = ""
	if err := validateTEE(nv); err == nil || !strings.Contains(err.Error(), "nras_url") {
		t.Errorf("nvidia-cc-tdx without nras_url = %v, want a rejection", err)
	}
}

func TestConfig_TEEPosture(t *testing.T) {
	if p := (&Config{}).TEEPosture(); p != nil {
		t.Errorf("non-TEE node published a posture: %+v", p)
	}
	// An EXPLICIT "none" too, not just the empty string — that
	// tri-state is the whole reason Enabled() exists as a reader, and a
	// guard narrowed to `Mode == ""` publishes a posture block for an
	// enclave that is not there.
	if p := (&Config{TEE: TEEConfig{Mode: TEEModeNone}}).TEEPosture(); p != nil {
		t.Errorf("tee.mode=none published a posture: %+v", p)
	}

	// A LEFTOVER base_url, deliberately. retention.go documents that a
	// node migrated onto local weights legally keeps its old
	// llm.openai.base_url — so with an empty one here, the two
	// assertions below cannot fail and the property is unprotected.
	local := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", xaiBaseURL)
	got := local.TEEPosture()
	if got == nil || got.PlaintextTerminates != inject.PlaintextInEnclave {
		t.Fatalf("sealed_local posture = %+v", got)
	}
	// A named upstream on the in-enclave posture would name a party
	// that reads nothing, which is worse than naming none.
	if got.UpstreamBaseURL != "" || got.ZeroRetention {
		t.Errorf("in_enclave posture carried upstream fields: %+v", got)
	}

	pass := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
	got = pass.TEEPosture()
	if got == nil {
		t.Fatal("attested_passthrough published no posture")
	}
	if got.PlaintextTerminates != inject.PlaintextNamedUpstream {
		t.Errorf("plaintext_terminates = %q", got.PlaintextTerminates)
	}
	if got.UpstreamBaseURL != xaiBaseURL {
		t.Errorf("upstream_base_url = %q, want %q", got.UpstreamBaseURL, xaiBaseURL)
	}
	// validateAttestedPassthrough refuses to start a node where this
	// would be false, so it must be derived rather than hardcoded true
	// — otherwise the posture would still claim it if that gate moved.
	if !got.ZeroRetention {
		t.Error("zero_retention = false on an xAI upstream")
	}

	// THE OTHER SIDE OF THAT SENTENCE. With only the xAI fixture the
	// derived value is always true, so `if !got.ZeroRetention` passes
	// whether the field is computed or a literal — the assertion above
	// says nothing about the property it names. This config is
	// unstartable today, and that is exactly the point: TEEPosture is a
	// pure derivation, and "if that gate moved" is the scenario being
	// guarded against.
	nonZDR := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", openAIBaseURL)
	if p := nonZDR.TEEPosture(); p == nil || p.ZeroRetention {
		t.Errorf("posture = %+v; zero_retention must be DERIVED, not hardcoded true", p)
	}
}

func TestConfig_ForcesStoreFalse(t *testing.T) {
	// Everywhere but attested_passthrough, `store` stays
	// caller-controlled — a client needing previous_response_id
	// continuation opts in and the node has no business overruling.
	cases := []struct {
		name string
		cfg  *Config
		want bool
	}{
		{"tee off", teeCfg("", "", "openai_passthrough", xaiBaseURL), false},
		// The conjunct that matters: a stale `dataflow:` on a node with
		// no TEE must not force store:false, which would silently break
		// previous_response_id continuation on an ordinary node. With
		// only the dataflow-empty case above, the TEE.Enabled() half of
		// the predicate is unpinned at its consumer.
		{"tee off with a leftover dataflow", teeCfg("", TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL), false},
		{"tee none with a leftover dataflow", teeCfg(TEEModeNone, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL), false},
		{"sealed_local", teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", ""), false},
		{"stub", teeCfg(TEEModeStub, TEEDataflowSealedLocal, "local", ""), false},
		{"attested_passthrough", teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL), true},
	}
	for _, tc := range cases {
		if got := tc.cfg.ForcesStoreFalse(); got != tc.want {
			t.Errorf("%s: ForcesStoreFalse = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The retention tier is a claim about DESTINATION as well as evidence
// (inject.retentionStaysLocal), so a node that forwards to a third
// party must not advertise tee_attested — that would be a false
// destination claim AND would poison CombineRetention for any model
// whose image route also leaves.
func TestRetention_AttestedPassthroughIsNotTEEAttested(t *testing.T) {
	pass := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
	if got := pass.textRetention(); got != inject.RetentionUpstreamConfirmed {
		t.Errorf("attested_passthrough text retention = %q, want %q",
			got, inject.RetentionUpstreamConfirmed)
	}

	// The sealed_local half, so the test cannot pass by the TEE arm
	// having been deleted outright.
	local := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")
	if got := local.textRetention(); got != inject.RetentionTEEAttested {
		t.Errorf("sealed_local text retention = %q, want %q", got, inject.RetentionTEEAttested)
	}
}

// An in-CVM image backend keeps the prompt on the box regardless of
// where the TEXT route sends its own, so the image ladder's TEE arm is
// correct under either dataflow. Pinned because the text-side narrowing
// looks like it should be mirrored here, and mirroring it would
// understate a true claim.
func TestRetention_ImageLoopbackStaysTEEAttestedUnderPassthrough(t *testing.T) {
	cfg := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "openai_passthrough", xaiBaseURL)
	cfg.ImageLLM.Provider = "comfyui"
	cfg.ImageLLM.ComfyUI.BaseURL = "http://127.0.0.1:8188"
	if got := cfg.imageRetention(); got != inject.RetentionTEEAttested {
		t.Errorf("loopback image retention = %q, want %q", got, inject.RetentionTEEAttested)
	}
}

// The four `pccs_url` arms had no test at all, and one of them was wrong
// in the direction that matters: `url.Parse` reports an empty Fragment
// for a bare trailing `#` and an empty RawQuery for a bare trailing `?`,
// so a parsed-field check passed exactly the two typos the guard names.
//
// The consequence is remote from the typo and silent at every step. The
// four certification endpoints are appended by string concatenation, so
// `https://pccs.example#` sends every fetch to `/` with the endpoint
// swallowed into the fragment — and since the collateral fetch is
// deliberately never fatal, the node starts clean and the only symptom
// is collateral that never appears. Startup is the one place this is
// findable, which is why every rejecting case below asserts an error
// rather than a normalized URL.
func TestValidateTEE_PCCSURL(t *testing.T) {
	cases := []struct {
		name    string
		raw     string
		wantErr string // substring; empty means it must pass
	}{
		{name: "empty means the built-in default", raw: ""},
		{name: "a bare origin", raw: "https://pccs.example"},
		{name: "a trailing slash", raw: "https://pccs.example/"},
		{name: "a path prefix, for a mirror behind one", raw: "https://mirror.example/pccs"},
		{name: "plain http, for a PCCS on the LAN", raw: "http://10.0.0.4:8081"},

		// The two the old check let through.
		{name: "a bare trailing #", raw: "https://pccs.example#", wantErr: "no query or fragment"},
		{name: "a bare trailing ?", raw: "https://pccs.example?", wantErr: "no query or fragment"},
		{name: "a bare # after a slash", raw: "https://pccs.example/#", wantErr: "no query or fragment"},

		// ...and the two it already caught, kept so a fix that traded
		// one set for the other cannot pass.
		{name: "a real fragment", raw: "https://pccs.example#frag", wantErr: "no query or fragment"},
		{name: "a real query", raw: "https://pccs.example?a=b", wantErr: "no query or fragment"},

		{name: "no scheme", raw: "pccs.example", wantErr: "must be http:// or https://"},
		{name: "a non-HTTP scheme", raw: "ftp://pccs.example", wantErr: "must be http:// or https://"},
		{name: "no host", raw: "https:///sgx", wantErr: "has no host"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := teeCfg(TEEModeDstackTDX, TEEDataflowSealedLocal, "local", "")
			cfg.TEE.Attestation.PCCSURL = tc.raw
			err := validateTEE(cfg)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateTEE(%q) = %v, want nil", tc.raw, err)
				}
				return
			}
			if err == nil {
				t.Fatalf("validateTEE(%q) = nil, want an error mentioning %q", tc.raw, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("validateTEE(%q) = %v, want it to mention %q", tc.raw, err, tc.wantErr)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// tee.upstream_attestation
// ---------------------------------------------------------------------------

// aciCfg is an attested_passthrough node admitted on UPSTREAM ATTESTATION
// rather than on a retention header, with the egress tools off so the cases
// below fail for their own reasons.
//
// The base_url is Phala's ACI gateway, which has no ZDR signal at all — so
// every one of these fixtures is refused outright without the new block, which
// is what makes "the widening works" a real assertion rather than a tautology.
func aciCfg() *Config {
	c := teeCfg(TEEModeDstackTDX, TEEDataflowAttestedPassthrough,
		"openai_passthrough", "https://inference.phala.com/v1")
	c.Zs.BuiltinTools.WebSearch.Enabled = boolPtr(false)
	c.Zs.BuiltinTools.ImageSearch.Enabled = boolPtr(false)
	c.Zs.BuiltinTools.WebRead.Enabled = boolPtr(false)
	c.TEE.UpstreamAttestation = TEEUpstreamAttestationConfig{
		Protocol:                 TEEUpstreamProtocolACI1,
		RequireUpstreamProviders: []string{"phala"},
	}
	// One text model, because the catalog gate is what the block is FOR and a
	// node declaring none is refused. Leaving this empty made every test here
	// assert against a config the validator rejects for an unrelated reason.
	c.Zs.Models = map[string]ModelConfig{"z-ai/glm-5.3": {}}
	return c
}

// TestValidateTEE_UpstreamAttestationAdmitsANonZDRUpstream is the widening
// itself: an upstream xAI's header rule would refuse is admitted because this
// node verifies its enclave instead.
//
// The negative control is the same config with the block removed. Without it
// this test would pass on a build where the block is ignored entirely.
func TestValidateTEE_UpstreamAttestationAdmitsANonZDRUpstream(t *testing.T) {
	if err := validateTEE(aciCfg()); err != nil {
		t.Fatalf("an attested upstream was refused: %v", err)
	}

	without := aciCfg()
	without.TEE.UpstreamAttestation = TEEUpstreamAttestationConfig{}
	if err := validateTEE(without); err == nil {
		t.Fatal("the same upstream was admitted with NO attestation block — " +
			"the block is not what admitted it, so this test proves nothing")
	}
}

// The attestation block widens clause 2 (zero retention) and nothing else: the
// URL the posture names still has to be one the payer's verifier can read, so
// clause 1b holds on the ACI path too. The control above is the admitted twin.
func TestValidateTEE_UpstreamAttestationStillRequiresAnHTTPSHost(t *testing.T) {
	for _, u := range []string{
		"http://inference.phala.com/v1",
		"https://user@inference.phala.com/v1",
		"https://inference.phala.com/v1/\xff",
	} {
		cfg := aciCfg()
		cfg.LLM.OpenAI.BaseURL = u
		err := validateTEE(cfg)
		if err == nil {
			t.Errorf("validateTEE admitted %q with an upstream attestation block", u)
			continue
		}
		// url.Parse keeps a raw 0xff in the path, so only the UTF-8 clause can
		// refuse this one; without it the node boots and every mint fails.
		if strings.HasSuffix(u, "\xff") && !strings.Contains(err.Error(), "UTF-8") {
			t.Errorf("%q refused for the wrong reason: %v", u, err)
		}
	}
	if p := aciCfg().TEEPosture(); !inject.NamedUpstreamAdmissible(p, true) {
		t.Errorf("the verifier rule refuses the posture a valid ACI config publishes: %+v", p)
	}
}

// TestValidateTEE_UpstreamAttestationRequiresProviders. An ACI gateway is a
// router: verifying its enclave says which code read the prompt first, not
// which vendor ran the model. Measured 2026-09-24, inference.phala.com fanned
// out to four operators and one was serving with `tcb_up_to_date: refuted`.
//
// Empty must therefore refuse rather than mean "any", which is the reading a
// list usually gets.
func TestValidateTEE_UpstreamAttestationRequiresProviders(t *testing.T) {
	cfg := aciCfg()
	cfg.TEE.UpstreamAttestation.RequireUpstreamProviders = nil

	err := validateTEE(cfg)
	if err == nil {
		t.Fatal("an unrestricted upstream provider set was admitted")
	}
	if !strings.Contains(err.Error(), "require_upstream_providers") {
		t.Errorf("err = %v; it should name the key that was left empty", err)
	}
	// The message has to say WHY, or an operator's fix is to write the
	// first provider name they can think of.
	if !strings.Contains(err.Error(), "does not establish who runs the weights") {
		t.Errorf("err = %v; it should say what verifying the gateway leaves open", err)
	}
}

// TestValidateTEE_UpstreamAttestationRejectsAnInventedExemption.
// allow_root_backdoor_env exempts dstack root-shell channels and nothing
// else, because attest.VerifyUpstreamAppCompose ignores any other name.
// Accepting one here would let an operator write a concession broader than the
// one actually taken, in a file payers read out of the measurement.
func TestValidateTEE_UpstreamAttestationRejectsAnInventedExemption(t *testing.T) {
	cfg := aciCfg()
	cfg.TEE.UpstreamAttestation.AllowRootBackdoorEnv = []string{"HF_TOKEN"}

	err := validateTEE(cfg)
	if err == nil {
		t.Fatal("a non-backdoor env name was accepted as an exemption")
	}
	if !strings.Contains(err.Error(), "HF_TOKEN") {
		t.Errorf("err = %v; it should name the offending value", err)
	}

	// The real names are accepted, case-insensitively — dstack's own
	// documents spell them upper-case and an operator may not.
	for _, name := range []string{"DSTACK_AUTHORIZED_KEYS", "dstack_root_public_key"} {
		ok := aciCfg()
		ok.TEE.UpstreamAttestation.AllowRootBackdoorEnv = []string{name}
		if err := validateTEE(ok); err != nil {
			t.Errorf("%q was refused as an exemption: %v", name, err)
		}
	}
}

// TestTEEUpstreamAttestation_ComposePolicyCarriesTheConfiguredExemption is the
// one-resolver property. The policy the boot gate enforces and the concession
// the node publishes must both come from AllowRootBackdoorEnv; two readers
// would let a node verify under one concession and advertise another.
func TestTEEUpstreamAttestation_ComposePolicyCarriesTheConfiguredExemption(t *testing.T) {
	c := TEEUpstreamAttestationConfig{
		Protocol:             TEEUpstreamProtocolACI1,
		AllowRootBackdoorEnv: []string{"DSTACK_AUTHORIZED_KEYS"},
	}
	if got := c.ComposePolicy().AllowedRootBackdoorEnvs; !slices.Equal(got, c.AllowRootBackdoorEnv) {
		t.Fatalf("the upstream policy exempts %v, config says %v", got, c.AllowRootBackdoorEnv)
	}

	// And an unconfigured node concedes nothing.
	none := TEEUpstreamAttestationConfig{Protocol: TEEUpstreamProtocolACI1}
	if got := none.ComposePolicy().AllowedRootBackdoorEnvs; len(got) != 0 {
		t.Fatalf("a node that configured no exemption still concedes %v", got)
	}
}

// TestTEEUpstreamAttestationHasNoEnvOverride, for exactly the reason
// tee.dataflow has none: on dstack the config file is hashed into RTMR3 while
// env VALUES are delivered separately and unmeasured. An override here would
// let an operator bake `require_upstream_providers: [phala]` into the measured
// image and route to anyone at runtime, or bake no exemption and take one —
// while a verifier reading the compose confirms the strict document.
//
// It needs a test because the obvious tidying-up is to add one for symmetry
// with tee.attestation's four siblings.
func TestTEEUpstreamAttestationHasNoEnvOverride(t *testing.T) {
	t.Setenv("NODE_TEE_MODE", TEEModeDstackTDX)
	t.Setenv("NODE_TEE_UPSTREAM_ATTESTATION_PROTOCOL", TEEUpstreamProtocolACI1)
	t.Setenv("NODE_TEE_UPSTREAM_ATTESTATION_REQUIRE_UPSTREAM_PROVIDERS", "phala")
	t.Setenv("NODE_TEE_UPSTREAM_ATTESTATION_ALLOW_ROOT_BACKDOOR_ENV", "DSTACK_AUTHORIZED_KEYS")

	cfg := &Config{}
	applyEnv(cfg)

	if cfg.TEE.Mode != TEEModeDstackTDX {
		t.Fatalf("NODE_TEE_MODE did not apply (%q) — this test's premise is broken, "+
			"so its real assertions below prove nothing", cfg.TEE.Mode)
	}
	if ua := cfg.TEE.UpstreamAttestation; ua.Protocol != "" ||
		len(ua.RequireUpstreamProviders) != 0 || len(ua.AllowRootBackdoorEnv) != 0 {
		t.Errorf("tee.upstream_attestation was set from the environment (%+v); "+
			"it must come only from the measured config file", ua)
	}
}

// TestLoad_TEEUpstreamAttestationFromYAML pins the YAML KEYS an operator
// actually types.
//
// Every other test here sets these as Go fields, which is self-referential:
// renaming a yaml tag to `upstreamAttestation` leaves them all green while a
// real deployment silently loads an empty block — and an empty block means
// "not attested", so the node falls back to refusing the upstream. Fail-closed,
// but a total outage of this mode that nothing else would catch.
func TestLoad_TEEUpstreamAttestationFromYAML(t *testing.T) {
	var cfg Config
	const doc = `
mode: dstack-tdx
dataflow: attested_passthrough
upstream_attestation:
  protocol: aci/1
  require_upstream_providers: ["phala"]
  allow_root_backdoor_env: ["DSTACK_AUTHORIZED_KEYS"]
  refresh_interval: 15m
`
	if err := yaml.Unmarshal([]byte(doc), &cfg.TEE); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	ua := cfg.TEE.UpstreamAttestation
	if ua.Protocol != TEEUpstreamProtocolACI1 {
		t.Errorf("protocol = %q, want %q", ua.Protocol, TEEUpstreamProtocolACI1)
	}
	if !slices.Equal(ua.RequireUpstreamProviders, []string{"phala"}) {
		t.Errorf("require_upstream_providers = %v", ua.RequireUpstreamProviders)
	}
	if !slices.Equal(ua.AllowRootBackdoorEnv, []string{"DSTACK_AUTHORIZED_KEYS"}) {
		t.Errorf("allow_root_backdoor_env = %v", ua.AllowRootBackdoorEnv)
	}
	if ua.RefreshInterval != 15*time.Minute {
		t.Errorf("refresh_interval = %s, want 15m", ua.RefreshInterval)
	}
}

// TestTEEUpstreamAttestation_ZeroRefreshIsTheDefaultNotNever. Zero on a
// duration reads as "off" in most config, and here that would mean a verdict
// held forever against an upstream whose routing table is mutable at runtime.
func TestTEEUpstreamAttestation_ZeroRefreshIsTheDefaultNotNever(t *testing.T) {
	var c TEEUpstreamAttestationConfig
	if got := c.ResolvedRefreshInterval(); got != defaultUpstreamAttestationRefresh {
		t.Fatalf("unset refresh_interval resolved to %s, want %s",
			got, defaultUpstreamAttestationRefresh)
	}
	c.RefreshInterval = 5 * time.Minute
	if got := c.ResolvedRefreshInterval(); got != 5*time.Minute {
		t.Fatalf("an explicit interval was overridden: %s", got)
	}
}

// TestValidateTEE_UpstreamAttestationNeedsARemoteGateway.
//
// A locally-hosted runtime publishes no attestation, so every boot against one
// would fail at the first fetch — but it would fail as "the gateway did not
// answer", which reads as a network problem rather than as a configuration
// that can never work. The refusal names the actual mistake, at the one moment
// someone can act on it.
func TestValidateTEE_UpstreamAttestationNeedsARemoteGateway(t *testing.T) {
	for _, provider := range []string{"kronk", "lmstudio", "llamacpp", "local", "vertexai"} {
		t.Run(provider, func(t *testing.T) {
			c := aciCfg()
			c.LLM.Provider = provider
			err := validateUpstreamAttestation(c)
			if err == nil {
				t.Fatalf("llm.provider %q was accepted alongside an ACI upstream verifier", provider)
			}
			if !strings.Contains(err.Error(), "openai_passthrough") {
				t.Errorf("err = %v, want it to name the provider that works", err)
			}
		})
	}

	// The positive control: without it this passes on a build where the
	// check refuses everything.
	if err := validateUpstreamAttestation(aciCfg()); err != nil {
		t.Fatalf("the passthrough provider was refused: %v", err)
	}
}

// TestValidateTEE_UpstreamAttestationRefusesAnUnsupportedProtocol.
//
// The protocol names the verifier class, and it was the one clause in this
// function with neither a case nor a positive control — so `protocol: "aci/2"`
// passed config validation. It still failed closed one layer down, at the boot
// gate's own boundary assertion, but as a network-facing appraisal error rather
// than as the typo it is. Operator-facing diagnosis is the stated purpose of
// every refusal here.
//
// The case-sensitive row matters on its own: YAML invites `ACI/1`, and the
// comparison is exact.
func TestValidateTEE_UpstreamAttestationRefusesAnUnsupportedProtocol(t *testing.T) {
	for _, p := range []string{"aci/2", "ACI/1", "aci", "aci/1 ", "oci/1", "tinfoil/v2", "tinfoil"} {
		t.Run(p, func(t *testing.T) {
			c := aciCfg()
			c.TEE.UpstreamAttestation.Protocol = p
			err := validateUpstreamAttestation(c)
			if err == nil {
				t.Fatalf("protocol %q was accepted; the node would then appraise with a "+
					"verifier it does not have", p)
			}
			if !strings.Contains(err.Error(), TEEUpstreamProtocolACI1) {
				t.Errorf("err = %v, want it to name the one supported value", err)
			}
		})
	}

	// The positive control: without it this passes on a build that refuses
	// every protocol, including the supported one.
	c := aciCfg()
	c.TEE.UpstreamAttestation.Protocol = TEEUpstreamProtocolACI1
	if err := validateUpstreamAttestation(c); err != nil {
		t.Fatalf("the supported protocol was refused: %v", err)
	}
}

// tinfoilCfg is aciCfg for a Tinfoil router.
func tinfoilCfg() *Config {
	c := aciCfg()
	c.LLM.OpenAI.BaseURL = "https://inference.tinfoil.sh/v1"
	c.TEE.UpstreamAttestation = TEEUpstreamAttestationConfig{
		Protocol:          TEEUpstreamProtocolTinfoilV3,
		RequireModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"},
	}
	c.Zs.Models = map[string]ModelConfig{"gpt-oss-120b": {}}
	return c
}

// The Tinfoil widening, with the same negative control as the ACI one.
func TestValidateTEE_TinfoilUpstreamAdmitsANonZDRUpstream(t *testing.T) {
	if err := validateTEE(tinfoilCfg()); err != nil {
		t.Fatalf("an appraised Tinfoil router was refused: %v", err)
	}
	without := tinfoilCfg()
	without.TEE.UpstreamAttestation = TEEUpstreamAttestationConfig{}
	if err := validateTEE(without); err == nil {
		t.Fatal("the same upstream was admitted with no attestation block")
	}
	if p := tinfoilCfg().TEEPosture(); !inject.NamedUpstreamAdmissible(p, true) {
		t.Errorf("the verifier rule refuses the posture a valid Tinfoil config publishes: %+v", p)
	}
}

// The gateway takes the router's fields and the same widening, with its own
// message for the one field it cannot do without.
func TestValidateTEE_TinfoilGatewayUpstream(t *testing.T) {
	gw := func() *Config {
		c := tinfoilCfg()
		c.LLM.OpenAI.BaseURL = "https://inference-gateway.tinfoil.sh/v1"
		c.TEE.UpstreamAttestation.Protocol = TEEUpstreamProtocolTinfoilGatewayV1
		c.TEE.UpstreamAttestation.RequireModelRepos = []string{"tinfoil-inference/gpt-oss-120b"}
		return c
	}
	if err := validateTEE(gw()); err != nil {
		t.Fatalf("an appraised gateway was refused: %v", err)
	}
	if p := gw().TEEPosture(); !p.UpstreamAttested || !inject.NamedUpstreamAdmissible(p, true) {
		t.Errorf("the gateway's posture is not admissible: %+v", p)
	}
	c := gw()
	c.TEE.UpstreamAttestation.RequireModelRepos = nil
	if err := validateTEE(c); err == nil || !strings.Contains(err.Error(), TEEUpstreamProtocolTinfoilGatewayV1) {
		t.Fatalf("err = %v, want the gateway's own refusal of an empty require_model_repos", err)
	}
	c = gw()
	c.TEE.UpstreamAttestation.RequireUpstreamProviders = []string{"phala"}
	if err := validateTEE(c); err == nil || !strings.Contains(err.Error(), TEEUpstreamProtocolTinfoilGatewayV1+" ignores it") {
		t.Fatalf("err = %v", err)
	}
	c = gw()
	c.TEE.UpstreamAttestation.Protocol = "tinfoil-gateway/v2"
	if err := validateUpstreamAttestation(c); err == nil || !strings.Contains(err.Error(), TEEUpstreamProtocolTinfoilGatewayV1) {
		t.Fatalf("err = %v, want it to list the supported protocols", err)
	}
}

// Each protocol refuses the other's fields: a field the verifier ignores would
// read as a constraint to anyone checking this node's measured config.
func TestValidateTEE_UpstreamAttestationRefusesTheOtherProtocolsFields(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*Config)
		want string
	}{
		{"tinfoil/v3 with no repositories", func(c *Config) { c.TEE.UpstreamAttestation.RequireModelRepos = nil }, "require_model_repos"},
		{"tinfoil/v3 with an ACI provider list", func(c *Config) {
			c.TEE.UpstreamAttestation.RequireUpstreamProviders = []string{"phala"}
		}, "require_upstream_providers"},
		{"tinfoil/v3 with a dstack exemption", func(c *Config) {
			c.TEE.UpstreamAttestation.AllowRootBackdoorEnv = []string{"DSTACK_ROOT_PUBLIC_KEY"}
		}, "allow_root_backdoor_env"},
		{"tinfoil/v3 with a repository that is not owner/name", func(c *Config) {
			c.TEE.UpstreamAttestation.RequireModelRepos = []string{"https://github.com/tinfoilsh/confidential-gpt-oss-120b"}
		}, "owner/name"},
		{"tinfoil/v3 with text after the repository name", func(c *Config) {
			c.TEE.UpstreamAttestation.RequireModelRepos = []string{"tinfoilsh/confidential-gpt-oss-120b extra"}
		}, "owner/name"},
		{"aci/1 with a repository list", func(c *Config) {
			c.TEE.UpstreamAttestation.Protocol = TEEUpstreamProtocolACI1
			c.TEE.UpstreamAttestation.RequireUpstreamProviders = []string{"phala"}
		}, "require_model_repos"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tinfoilCfg()
			tc.edit(c)
			err := validateUpstreamAttestation(c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

// TestValidateTEE_UpstreamAttestationRefusesAnEmptyTextCatalog.
//
// The catalog gate is what the block is FOR — it is the check that holds each
// declared model to require_upstream_providers, i.e. the one deciding who reads
// the prompt. A node with no token-output models declares nothing for it to
// hold, so the boot gate reaches CheckModelProviders and fails with "an upstream
// verifier over an empty catalog asserts nothing" — from a network-facing
// appraisal, which reads as a gateway fault rather than as a configuration that
// can never work. Same diagnosis fix as the empty-providers refusal.
func TestValidateTEE_UpstreamAttestationRefusesAnEmptyTextCatalog(t *testing.T) {
	c := aciCfg()
	c.Zs.Models = nil
	err := validateUpstreamAttestation(c)
	if err == nil {
		t.Fatal("a node with no declared models was accepted alongside an upstream verifier")
	}
	if !strings.Contains(err.Error(), "no text models") {
		t.Errorf("err = %v, want it to name the missing catalog", err)
	}

	// An IMAGE-ONLY node is the real shape of this mistake, and it is why the
	// check reads TextModelIDs rather than Models: a dedicated image model is
	// excluded from the gate, so declaring only those leaves it with nothing.
	imageOnly := aciCfg()
	imageOnly.Zs.Models = map[string]ModelConfig{
		"sdxl": {Image: &ImageConfig{}},
	}
	if err := validateUpstreamAttestation(imageOnly); err == nil {
		t.Error("an image-only node was accepted; the catalog gate would have nothing to " +
			"check and would fail at the gateway instead of here")
	}

	// Positive control: one text model alongside the image one is enough.
	mixed := aciCfg()
	mixed.Zs.Models = map[string]ModelConfig{
		"sdxl":         {Image: &ImageConfig{}},
		"z-ai/glm-5.3": {},
	}
	if err := validateUpstreamAttestation(mixed); err != nil {
		t.Errorf("a node with one text model was refused: %v", err)
	}
}

// TestValidateTEE_UpstreamAttestationRefusesASharedImageRoute.
//
// tee.upstream_attestation covers the TEXT route only. image_llm gets no pinned
// transport, no §5.3 serving constraint and no receipt check, so a node pointing
// both at the gateway would send image prompts there unverified while publishing
// an appraisal. Nothing is mis-advertised today — Commit 1 adds no tier that
// names the block — and the refusal is here because the day a tier does, a
// config that was already legal is the hardest kind to close.
func TestValidateTEE_UpstreamAttestationRefusesASharedImageRoute(t *testing.T) {
	c := aciCfg()
	// A different path on the same host: the path is the API root and says
	// nothing about who answers, so host is what the check compares.
	c.ImageLLM.OpenAI.BaseURL = "https://inference.phala.com/v1/images"
	err := validateUpstreamAttestation(c)
	if err == nil {
		t.Fatal("the image route was allowed to ride the text route's appraisal")
	}
	if !strings.Contains(err.Error(), "TEXT route only") {
		t.Errorf("err = %v, want it to say what the block does not cover", err)
	}

	// A DIFFERENT host is fine — the refusal must not become "no image route
	// under an attested upstream", which would be a much broader rule than the
	// hole it closes.
	elsewhere := aciCfg()
	elsewhere.ImageLLM.OpenAI.BaseURL = "https://127.0.0.1:8188/v1"
	if err := validateUpstreamAttestation(elsewhere); err != nil {
		t.Errorf("an image route on another host was refused: %v", err)
	}
	// And no image route at all is the ordinary case.
	if err := validateUpstreamAttestation(aciCfg()); err != nil {
		t.Errorf("a node with no image route was refused: %v", err)
	}
}

// TestValidateTEE_UpstreamAttestationIsCheckedWithoutATEEMode.
//
// tee.upstream_attestation is the one block under tee.* that says nothing about
// THIS node's enclave — it constrains what the node forwards to, which a node
// with no TEE at all can do. main.go's boot gate agrees: it runs on
// UpstreamAttestation.Enabled() alone, with no mode condition.
//
// So the validation cannot live inside the mode switch, which returns nil
// immediately for none/unset. It did, and the consequence was narrow but real:
// such a node reached the FATAL boot gate with nothing checked. The gate itself
// fails closed (CheckModelProviders refuses an empty allow-list), so no weaker
// posture was reachable — the cost was the diagnosis. The operator met a
// network-facing appraisal error instead of a config error naming the field,
// and the protocol / dstack-env-name / provider refusals never ran at all.
//
// Every mode is exercised, because "it works under dstack-tdx" is exactly what
// was true before.
func TestValidateTEE_UpstreamAttestationIsCheckedWithoutATEEMode(t *testing.T) {
	for _, mode := range []string{"", TEEModeNone, TEEModeStub, TEEModeDstackTDX} {
		name := mode
		if name == "" {
			name = "unset"
		}
		t.Run(name, func(t *testing.T) {
			// An empty require_upstream_providers is the case that matters: it
			// is the field deciding who reads the prompt, and the only one whose
			// absence the runtime gate would otherwise report in network terms.
			c := aciCfg()
			c.TEE.Mode = mode
			c.TEE.UpstreamAttestation.RequireUpstreamProviders = nil

			err := validateTEE(c)
			if err == nil {
				t.Fatalf("tee.mode=%q admitted an upstream verifier with an empty "+
					"require_upstream_providers", mode)
			}
			if !strings.Contains(err.Error(), "require_upstream_providers") {
				t.Errorf("err = %v, want it to name the field the operator must set", err)
			}
			// The message must not cite a dataflow the operator never set.
			if mode == "" || mode == TEEModeNone {
				if strings.Contains(err.Error(), TEEDataflowAttestedPassthrough) {
					t.Errorf("err names tee.dataflow=%q on a node with no tee.mode: %v",
						TEEDataflowAttestedPassthrough, err)
				}
			}

			// Positive control per mode: the same config with the field set must
			// pass the block's own checks. Under a real mode the rest of
			// validateTEE also runs, so only the block-level call is asserted
			// here — the full-config path is TestValidateTEE_…AdmitsANonZDRUpstream.
			ok := aciCfg()
			ok.TEE.Mode = mode
			if err := validateUpstreamAttestation(ok); err != nil {
				t.Fatalf("a well-formed block was refused under tee.mode=%q: %v", mode, err)
			}
		})
	}
}
