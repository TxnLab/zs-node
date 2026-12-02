/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// gateServer builds a server advertising three models — one HF-linked, one
// frontier-whitelisted, one with no provenance — with the gate set to
// `require`. require=false exercises only the internal Go-level escape valve
// (config.ProvenanceConfig.Require set directly via struct literal, bypassing
// Load()) — it is not reachable from operator YAML/env; see
// TestLoad_ProvenanceGateAlwaysOn for the YAML-level guarantee that the gate
// can't be turned off in a real config.
func gateServer(t *testing.T, require bool) *Server {
	t.Helper()
	price := func() *config.ModelPricing {
		return &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Provenance:  config.ProvenanceConfig{Require: &require},
			Models: map[string]config.ModelConfig{
				"qwen-local": {Pricing: price(), Source: "hf:Qwen/Qwen2.5-7B-Instruct"},
				"gpt-4o":     {Pricing: price()}, // frontier-whitelisted, no source needed
				"mystery":    {Pricing: price()}, // no source, not whitelisted
			},
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"qwen-local": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"gpt-4o":     {ContextWindow: 128000, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"mystery":    {ContextWindow: 8192, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return New(cfg, log, &fakeProvider{discovered: disc}, emptyKS)
}

// TestProvenanceGate_DropsDiscoveredDefaultPriced covers the path the startup
// WARN can't see: with the gate ON and default_pricing set, upstream-DISCOVERED
// ids (no zs.models entry, so no source to declare) are gated exactly like
// configured ones — only frontier-whitelisted ones survive — and each dropped
// discovered id is named in a one-shot runtime WARN (warnGateDroppedDiscovered),
// deduped so a repeated advertise doesn't re-log it.
func TestProvenanceGate_DropsDiscoveredDefaultPriced(t *testing.T) {
	require := true
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Provenance:  config.ProvenanceConfig{Require: &require},
			// default_pricing on, no zs.models entries — every advertised id
			// comes purely from upstream discovery, so none can carry a source.
			DefaultPricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"gpt-4o":        {ContextWindow: 128000, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}, // frontier → kept
		"deepseek-chat": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},  // unlinked → dropped + WARN
	}
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, &fakeProvider{discovered: disc}, emptyKS)

	byID := advertisedByID(t, srv)
	if _, ok := byID["gpt-4o"]; !ok {
		t.Error("frontier-whitelisted discovered model was dropped; expected it advertised")
	}
	if _, ok := byID["deepseek-chat"]; ok {
		t.Error("unlinked discovered model was advertised; the gate should drop it like a configured one")
	}

	// A second advertise pass must NOT re-emit the WARN — it's one-shot per id.
	_ = advertisedByID(t, srv)
	if n := strings.Count(logBuf.String(), "deepseek-chat"); n != 1 {
		t.Errorf("dropped-discovered WARN count = %d, want exactly 1 across two advertise passes; log:\n%s", n, logBuf.String())
	}
}

// discoverySourceServer builds a gate-ON server whose models carry no config
// source at all, so the only provenance available is whatever the runner
// reports. It mirrors a Kronk node: bare file-stem ids that no config
// derivation can rescue.
func discoverySourceServer(t *testing.T, disc map[string]llm.DiscoveredModel, models map[string]config.ModelConfig) *Server {
	t.Helper()
	require := true
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Provenance:  config.ProvenanceConfig{Require: &require},
			Models:      models,
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return New(cfg, log, &fakeProvider{discovered: disc}, emptyKS)
}

func priced() *config.ModelPricing {
	return &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
}

// A runner-reported source must satisfy the gate. Without this a runtime
// serving bare GGUF file stems has every model silently dropped, which is the
// whole reason DiscoveredModel.Source exists.
func TestProvenanceGate_DiscoveredSourceRescuesBareStem(t *testing.T) {
	srv := discoverySourceServer(t,
		map[string]llm.DiscoveredModel{
			"Qwen3-8B-Q8_0": {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
			"orphan-Q8_0":   {ContextWindow: 8192}, // runner reported nothing
		},
		map[string]config.ModelConfig{
			"Qwen3-8B-Q8_0": {Pricing: priced()},
			"orphan-Q8_0":   {Pricing: priced()},
		})

	byID := advertisedByID(t, srv)
	if _, ok := byID["Qwen3-8B-Q8_0"]; !ok {
		t.Error("model with a runner-reported source was dropped by the gate")
	}
	// The gate and the advertised value must agree: admitting on a source the
	// details payload then omits would lose the cross-operator grouping key.
	if got := byID["Qwen3-8B-Q8_0"].Source; got != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("advertised source = %q, want the runner-reported ref", got)
	}
	if _, ok := byID["orphan-Q8_0"]; ok {
		t.Error("model with neither a config nor a runner source was advertised; the gate should drop it")
	}
}

// Config is operator intent and stays authoritative; discovery only fills gaps.
func TestProvenanceGate_ConfigSourceBeatsDiscovered(t *testing.T) {
	srv := discoverySourceServer(t,
		map[string]llm.DiscoveredModel{
			"Qwen3-8B-Q8_0": {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
		},
		map[string]config.ModelConfig{
			"Qwen3-8B-Q8_0": {Pricing: priced(), Source: "hf:Qwen/Qwen3-8B"},
		})

	byID := advertisedByID(t, srv)
	if got := byID["Qwen3-8B-Q8_0"].Source; got != "hf:Qwen/Qwen3-8B" {
		t.Errorf("advertised source = %q, want the operator-declared ref to win", got)
	}
}

// A default_pricing id has no config entry, so before this the gate could only
// ever pass it via the frontier whitelist.
func TestProvenanceGate_DiscoveredSourceRescuesDefaultPriced(t *testing.T) {
	require := true
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:     1,
			OwnerAddr:      "OWNER",
			SigningAddr:    "SIGNING",
			Oracle:         config.OracleConfig{Source: "coingecko"},
			Provenance:     config.ProvenanceConfig{Require: &require},
			DefaultPricing: priced(),
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"Qwen3-8B-Q8_0": {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
		"orphan-Q8_0":   {ContextWindow: 8192},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())

	byID := advertisedByID(t, New(cfg, log, &fakeProvider{discovered: disc}, emptyKS))
	if _, ok := byID["Qwen3-8B-Q8_0"]; !ok {
		t.Error("default_pricing model with a runner-reported source was dropped")
	}
	if _, ok := byID["orphan-Q8_0"]; ok {
		t.Error("default_pricing model with no source was advertised")
	}
}

// loadedServer builds a server from a config that went through config.Load, so
// the load-time source derivations (and the marker recording which of them were
// GUESSED) are real rather than hand-set.
func loadedServer(t *testing.T, disc map[string]llm.DiscoveredModel, yaml string) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return New(cfg, log, &fakeProvider{discovered: disc}, emptyKS)
}

// A slash in the wire id is not proof of an HF org/repo boundary. Kronk's
// profile/extension ids are "<file stem>/<profile>", so config.inferModelSources
// guesses "hf:<file stem>/<profile>" — a well-formed ref naming a repo that does
// not exist. Letting that guess outrank the runner's real ref is worse than
// having no source: it passes the gate (fails OPEN) and buckets the model away
// from every peer serving the same weights.
func TestProvenanceGate_RunnerSourceBeatsInferredIDShape(t *testing.T) {
	const id = "Qwen3-8B-Q8_0/FMC"
	srv := loadedServer(t,
		map[string]llm.DiscoveredModel{
			id: {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
		},
		fmt.Sprintf(`
zs:
  operator_id: 1
  node_id: 1
  models:
    %q:
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "kronk"
`, id))

	if got := advertisedByID(t, srv)[id].Source; got != "hf:unsloth/Qwen3-8B-GGUF@main" {
		t.Errorf("advertised source = %q, want the runner's ref — the inferred %q names no real repo",
			got, "hf:"+id)
	}
}

// The precedence flips back the moment the operator says something: a declared
// source is intent, not a guess, so it wins even against a runner that disagrees.
func TestProvenanceGate_DeclaredSourceBeatsRunnerOnSlashedID(t *testing.T) {
	const id = "Qwen3-8B-Q8_0/FMC"
	srv := loadedServer(t,
		map[string]llm.DiscoveredModel{
			id: {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
		},
		fmt.Sprintf(`
zs:
  operator_id: 1
  node_id: 1
  models:
    %q:
      source: "hf:Qwen/Qwen3-8B"
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "kronk"
`, id))

	if got := advertisedByID(t, srv)[id].Source; got != "hf:Qwen/Qwen3-8B" {
		t.Errorf("advertised source = %q, want the operator-declared ref to win", got)
	}
}

// The inference is still the right answer wherever no runner contradicts it —
// an org/model-shaped id on a provider that reports no source of its own.
func TestProvenanceGate_InferredSourceSurvivesWithoutARunnerSource(t *testing.T) {
	const id = "google/gemma-3-27b"
	srv := loadedServer(t,
		map[string]llm.DiscoveredModel{id: {ContextWindow: 8192}},
		fmt.Sprintf(`
zs:
  operator_id: 1
  node_id: 1
  models:
    %q:
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "http://127.0.0.1:9/v1"
    api_key: "k"
`, id))

	if got := advertisedByID(t, srv)[id].Source; got != "hf:"+id {
		t.Errorf("advertised source = %q, want the inferred %q", got, "hf:"+id)
	}
}

// A malformed runner value must not slip past — Gate re-parses it, so this
// pins that the fallback feeds the gate rather than bypassing it.
func TestProvenanceGate_MalformedDiscoveredSourceStillDropped(t *testing.T) {
	srv := discoverySourceServer(t,
		map[string]llm.DiscoveredModel{
			"Qwen3-8B-Q8_0": {Source: "not-a-ref", ContextWindow: 32768},
		},
		map[string]config.ModelConfig{
			"Qwen3-8B-Q8_0": {Pricing: priced()},
		})

	if _, ok := advertisedByID(t, srv)["Qwen3-8B-Q8_0"]; ok {
		t.Error("a malformed runner-reported source was accepted by the gate")
	}
}

func advertisedByID(t *testing.T, srv *Server) map[string]inject.OperatorDetailsModel {
	t.Helper()
	got := getDetails(t, srv, "/v1/zs/details")
	byID := map[string]inject.OperatorDetailsModel{}
	for _, m := range got.Models {
		byID[m.ID] = m
	}
	return byID
}

// TestProvenanceGate_DropsUnlinked: with the gate on, only the HF-linked and
// frontier-whitelisted models are advertised, and the no-provenance model is
// both dropped from the catalog and refused at reserve.
func TestProvenanceGate_DropsUnlinked(t *testing.T) {
	srv := gateServer(t, true)
	byID := advertisedByID(t, srv)

	if _, ok := byID["qwen-local"]; !ok {
		t.Error("HF-linked model was dropped; expected it advertised")
	}
	if _, ok := byID["gpt-4o"]; !ok {
		t.Error("frontier-whitelisted model was dropped; expected it advertised")
	}
	if _, ok := byID["mystery"]; ok {
		t.Error("unlinked model was advertised; the hard gate should drop it")
	}
	for _, id := range []string{"qwen-local", "gpt-4o", "mystery"} {
		_, reservable := srv.resolveReservePricing(context.Background(), id)
		if _, advertised := byID[id]; reservable != advertised {
			t.Errorf("%s: reservable = %v, advertised = %v — a gated model must be neither", id, reservable, advertised)
		}
	}

	// The declared source rides the hot list as the canonical identity key.
	if got := byID["qwen-local"].Source; got != "hf:Qwen/Qwen2.5-7B-Instruct" {
		t.Errorf("qwen-local source = %q, want the declared hf: pointer on the wire", got)
	}
}

// TestAdvertise_CanonicalIDForClosedFrontier: a closed-weights frontier model
// has no HF repo (so no Source), yet two operators may spell its wire id
// differently ("grok-4.5" vs "x-ai/grok-4.5"). Both must advertise the SAME
// CanonicalID (the whitelist canonical) so the client collapses them to one
// row — and the org-qualified spelling must NOT be mis-inferred into a bogus
// "hf:x-ai/grok-4.5" source. A sourced model carries no CanonicalID: its Source
// repo IS the canonical, so it is not duplicated on the wire.
func TestAdvertise_CanonicalIDForClosedFrontier(t *testing.T) {
	srv := loadedServer(t,
		map[string]llm.DiscoveredModel{
			"grok-4.5":        {ContextWindow: 256000},
			"x-ai/grok-4.5":   {ContextWindow: 256000},
			"glm-4.6":         {ContextWindow: 200000},
			"Qwen/Qwen2.5-7B": {ContextWindow: 32768},
		},
		`
zs:
  operator_id: 1
  node_id: 1
  models:
    "grok-4.5":
      pricing: {input_rate: 0.1, output_rate: 0.3}
    "x-ai/grok-4.5":
      pricing: {input_rate: 0.1, output_rate: 0.3}
    "glm-4.6":
      pricing: {input_rate: 0.1, output_rate: 0.3}
    "Qwen/Qwen2.5-7B":
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "openai_passthrough"
  openai:
    base_url: "http://127.0.0.1:9/v1"
    api_key: "k"
`)

	byID := advertisedByID(t, srv)
	for _, id := range []string{"grok-4.5", "x-ai/grok-4.5"} {
		m, ok := byID[id]
		if !ok {
			t.Fatalf("%s was dropped; a frontier id must pass the gate", id)
		}
		if m.Source != "" {
			t.Errorf("%s: Source = %q, want empty (closed frontier, no HF repo)", id, m.Source)
		}
		if m.CanonicalID != "xai/grok-4.5" {
			t.Errorf("%s: CanonicalID = %q, want xai/grok-4.5", id, m.CanonicalID)
		}
	}
	// The two spellings share one canonical → the client merges them to one row.
	if byID["grok-4.5"].CanonicalID != byID["x-ai/grok-4.5"].CanonicalID {
		t.Error("the grok spellings must advertise the same CanonicalID so the client can merge them")
	}
	// A sourced FRONTIER model exercises the source guard: Gate(id, "") would
	// also return a frontier canonical, so removing the guard would put both
	// identity fields on the wire. The curated public-repo mapping must win alone.
	glm := byID["glm-4.6"]
	if glm.Source != "hf:zai-org/GLM-4.6" {
		t.Errorf("GLM source = %q, want the curated hf: pointer", glm.Source)
	}
	if glm.CanonicalID != "" {
		t.Errorf("sourced frontier model must not duplicate its canonical; CanonicalID = %q", glm.CanonicalID)
	}
	// Keep the org/model-shaped inference case too: it covers the other source
	// derivation path, although the non-frontier id cannot exercise the guard.
	q := byID["Qwen/Qwen2.5-7B"]
	if q.Source != "hf:Qwen/Qwen2.5-7B" {
		t.Errorf("Qwen source = %q, want the inferred hf: pointer", q.Source)
	}
	if q.CanonicalID != "" {
		t.Errorf("sourced model must not duplicate its canonical; CanonicalID = %q", q.CanonicalID)
	}
}

// TestProvenanceGate_OffAdvertisesAll: with the gate off (via the internal
// Go-level escape valve only — see gateServer), the unlinked model is
// advertised too (old advisory behavior). Not reachable from operator config.
func TestProvenanceGate_OffAdvertisesAll(t *testing.T) {
	srv := gateServer(t, false)
	byID := advertisedByID(t, srv)
	for _, id := range []string{"qwen-local", "gpt-4o", "mystery"} {
		if _, ok := byID[id]; !ok {
			t.Errorf("gate off: model %q should be advertised", id)
		}
		if _, ok := srv.resolveReservePricing(context.Background(), id); !ok {
			t.Errorf("gate off: model %q should be reservable", id)
		}
	}
}

// gateReserveServer is a fully reservable server (signing key, oracle, seal
// identity) with the gate ON and a catalog spanning every way a model can pass
// or fail it: configured and default_pricing-discovered, sourced by config, by
// the runner, by the frontier whitelist, or not at all, plus an image route.
func gateReserveServer(t *testing.T) *Server {
	t.Helper()
	s, _, _ := newReserveServer(t, 32)
	require := true
	s.cfg.Zs.Provenance = config.ProvenanceConfig{Require: &require}
	s.cfg.Zs.DefaultPricing = priced()
	s.cfg.Zs.Models = map[string]config.ModelConfig{
		"qwen-local":    {Pricing: priced(), Source: "hf:Qwen/Qwen2.5-7B-Instruct"},
		"gpt-4o":        {Pricing: priced()},
		"mystery":       {Pricing: priced()},
		"Qwen3-8B-Q8_0": {Pricing: priced()}, // sourced only by the runner
		"bad-runner":    {Pricing: priced()}, // runner reports a malformed source
		"sdxl-comfy":    {Pricing: priced()},
	}
	setImageBackend(s, "sdxl-comfy", 100_000)
	text := func() llm.DiscoveredModel { return llm.DiscoveredModel{ContextWindow: 32768} }
	disc := map[string]llm.DiscoveredModel{
		"qwen-local":    text(),
		"gpt-4o":        text(),
		"mystery":       text(),
		"Qwen3-8B-Q8_0": {Source: "hf:unsloth/Qwen3-8B-GGUF@main", ContextWindow: 32768},
		"bad-runner":    {Source: "not-a-ref", ContextWindow: 32768},
		// Discovery-only: reachable solely through default_pricing.
		"deepseek-chat": text(),
		"gpt-4o-mini":   text(),
		"Qwen3-4B-Q8_0": {Source: "hf:unsloth/Qwen3-4B-GGUF@main", ContextWindow: 32768},
	}
	s.providerHealth = healthMonitorFor(disc, nil)
	s.imageProviderHealth = imageHealthMonitorFor(map[string]llm.DiscoveredModel{}, nil)
	return s
}

// A reserve naming a model the gate drops must be refused exactly as an
// unserved model is — otherwise the gate only hides the model, and anyone who
// knows the wire id buys it anyway. Each case also cross-checks the catalog, so
// the advertised set and the reservable set cannot drift apart.
func TestReserve_ProvenanceGate(t *testing.T) {
	cases := []struct {
		name, model string
		reservable  bool
	}{
		{"configured, no identity", "mystery", false},
		{"configured, malformed runner source", "bad-runner", false},
		{"configured, config source", "qwen-local", true},
		{"configured, frontier whitelist", "gpt-4o", true},
		{"configured, runner source", "Qwen3-8B-Q8_0", true},
		{"configured image route, no source", "sdxl-comfy", true},
		{"discovered, no identity", "deepseek-chat", false},
		{"discovered, frontier whitelist", "gpt-4o-mini", true},
		{"discovered, runner source", "Qwen3-4B-Q8_0", true},
	}
	s := gateReserveServer(t)
	byID := advertisedByID(t, s)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, advertised := byID[tc.model]; advertised != tc.reservable {
				t.Errorf("%s advertised = %v, want %v", tc.model, advertised, tc.reservable)
			}
			req := ticket.ReserveRequest{Model: tc.model, InputCount: 100, MaxOutputCount: 50}
			if s.cfg.Zs.IsImageModel(tc.model) {
				req = ticket.ReserveRequest{Model: tc.model, InputCount: 0, MaxOutputCount: 100_000}
			}
			rec := postReserve(t, s, req)
			if !tc.reservable {
				if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unsupported_model") {
					t.Fatalf("status = %d, body = %s; want 400 unsupported_model", rec.Code, rec.Body.String())
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s; want 200", rec.Code, rec.Body.String())
			}
		})
	}
}

// imageGateServer builds a server with the gate ON that mixes text and
// image-route models: a source-linked text model, an unlinked text model
// (should be dropped), an image model with NO source (should be advertised —
// exempt), and an image model that DOES declare a source (advertised, source
// rides the wire). A text + image provider are both wired so textAvailable and
// imageAvailable are true and every model enters the eligibility set.
func imageGateServer(t *testing.T) *Server {
	t.Helper()
	require := true
	price := func() *config.ModelPricing {
		return &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	}
	imageModel := func(source string) config.ModelConfig {
		return config.ModelConfig{
			Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0.5)},
			Source:  source,
			Image: &config.ImageConfig{
				Backend:  config.ImageBackendComfyUI,
				Rate:     config.Rate(0.10),
				MaxN:     4,
				Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
				ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
			},
		}
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Provenance:  config.ProvenanceConfig{Require: &require},
			Models: map[string]config.ModelConfig{
				"qwen-local": {Pricing: price(), Source: "hf:Qwen/Qwen2.5-7B-Instruct"},
				"mystery":    {Pricing: price()},                            // text, no source → dropped
				"sdxl-comfy": imageModel(""),                                // image, no source → exempt
				"gpt-5.2":    imageModel(""),                                // frontier-named image → exempt, no canonical
				"flux-hf":    imageModel("hf:black-forest-labs/FLUX.1-dev"), // image + source → exempt, source on wire
			},
		},
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"qwen-local": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"mystery":    {ContextWindow: 8192, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return NewWithOptions(cfg, log, &fakeProvider{discovered: disc}, emptyKS, Options{
		ImageProvider: &fakeImageProvider{},
	})
}

// TestProvenanceGate_ImageModelExempt: with the hard gate ON, image-route
// models are advertised whether or not they declare a source (a ComfyUI
// workflow maps to no single HF repo and isn't a frontier text LLM), while a
// non-image unlinked text model is still dropped. A source declared on an
// image model still rides the wire as the identity key.
func TestProvenanceGate_ImageModelExempt(t *testing.T) {
	byID := advertisedByID(t, imageGateServer(t))

	if _, ok := byID["sdxl-comfy"]; !ok {
		t.Error("image model with no source was dropped; image-route models are exempt from the gate")
	}
	if _, ok := byID["flux-hf"]; !ok {
		t.Error("image model with a source was dropped; image-route models are exempt from the gate")
	}
	if _, ok := byID["gpt-5.2"]; !ok {
		t.Error("frontier-named image model was dropped; image-route models are exempt from the gate")
	}
	if _, ok := byID["qwen-local"]; !ok {
		t.Error("HF-linked text model was dropped; expected it advertised")
	}
	if _, ok := byID["mystery"]; ok {
		t.Error("unlinked TEXT model was advertised; the gate still drops non-image unlinked models")
	}

	// A source declared on an image model still rides the hot list.
	if got := byID["flux-hf"].Source; got != "hf:black-forest-labs/FLUX.1-dev" {
		t.Errorf("flux-hf source = %q, want the declared hf: pointer on the wire", got)
	}
	// The exempt image model has no source and advertises the image route.
	if got := byID["sdxl-comfy"].Source; got != "" {
		t.Errorf("sdxl-comfy source = %q, want empty (none declared)", got)
	}
	if !byID["sdxl-comfy"].ServesImageGen {
		t.Error("sdxl-comfy should advertise serves_image_gen")
	}
	// A frontier-looking id does not turn an image workflow into a text-model
	// identity. This assertion catches canonical assignment that relies only on
	// Frontier/Gate without first excluding the image route.
	if got := byID["gpt-5.2"].CanonicalID; got != "" {
		t.Errorf("frontier-named image model canonical_id = %q, want empty", got)
	}
	if !byID["gpt-5.2"].ServesImageGen {
		t.Error("gpt-5.2 should advertise serves_image_gen")
	}
}
