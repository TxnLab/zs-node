/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// detailsByID fetches the discovery JSON at path and indexes the models by id.
func detailsByID(t *testing.T, s *Server, path string) map[string]inject.OperatorDetailsModel {
	t.Helper()
	got := getDetails(t, s, path)
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}
	return byID
}

// TestAdvertisedModels_Weights exercises the weights-integrity wiring
// end-to-end on /v1/zs/details: a file-backed model hashes to the hot
// weights_digest, a digest pin is advertised verbatim, a remote model is
// unverifiable with its reason riding ONLY the ?expand=digest deep path, and
// nothing is advertised before the background compute publishes.
func TestAdvertisedModels_Weights(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "model.gguf")
	content := []byte("tiny gguf weights\x00\x01")
	if err := os.WriteFile(gguf, content, 0o644); err != nil {
		t.Fatal(err)
	}
	wantDigest, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + strings.Repeat("cd", 32)

	price := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		LLM: config.LLMConfig{Provider: "openai_passthrough"},
		Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"local-file": {Pricing: price, Weights: &config.WeightsConfig{Files: []string{gguf}}},
				"pinned":     {Pricing: price, Weights: &config.WeightsConfig{Digest: pin}},
				"remote":     {Pricing: price},
			},
		},
	}
	disc := llm.DiscoveredModel{ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}
	discovered := map[string]llm.DiscoveredModel{"local-file": disc, "pinned": disc, "remote": disc}

	fp := &fakeProvider{discovered: discovered}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, ks)

	// Pre-feature: before ComputeWeightsDigests publishes, no weights fields.
	for id, m := range detailsByID(t, srv, "/v1/zs/details") {
		if m.WeightsDigest != "" || m.WeightsUnverifiable {
			t.Errorf("pre-feature %s: weights advertised %+v", id, m)
		}
	}

	// Publish synchronously, as main.go's background goroutine would.
	srv.ComputeWeightsDigests(context.Background())
	got := detailsByID(t, srv, "/v1/zs/details")

	// File-backed: hot digest == ComputeWeightsDigest, verifiable.
	if m := got["local-file"]; m.WeightsDigest != wantDigest || m.WeightsUnverifiable {
		t.Errorf("local-file = %q unverifiable=%v, want %q/false", m.WeightsDigest, m.WeightsUnverifiable, wantDigest)
	}
	// Pinned: hot digest == pin verbatim, verifiable.
	if m := got["pinned"]; m.WeightsDigest != pin || m.WeightsUnverifiable {
		t.Errorf("pinned = %q unverifiable=%v, want %q/false", m.WeightsDigest, m.WeightsUnverifiable, pin)
	}
	// Remote: unverifiable, no digest; reason ABSENT on the bare list (deep-only).
	if m := got["remote"]; m.WeightsDigest != "" || !m.WeightsUnverifiable {
		t.Errorf("remote = %q unverifiable=%v, want empty/true", m.WeightsDigest, m.WeightsUnverifiable)
	}
	if r := got["remote"].WeightsUnverifiableReason; r != "" {
		t.Errorf("remote bare-list reason = %q, want empty (deep-only)", r)
	}

	// Deep path: the unverifiable reason appears under ?expand=digest&model=remote.
	deep := detailsByID(t, srv, "/v1/zs/details?model=remote&expand=digest")
	if r := deep["remote"].WeightsUnverifiableReason; r != config.WeightsReasonNoLocalWeights {
		t.Errorf("remote deep reason = %q, want %q", r, config.WeightsReasonNoLocalWeights)
	}
	// A verifiable model carries no reason even on the deep path.
	deepLocal := detailsByID(t, srv, "/v1/zs/details?model=local-file&expand=digest")
	if r := deepLocal["local-file"].WeightsUnverifiableReason; r != "" {
		t.Errorf("local-file deep reason = %q, want empty (verifiable)", r)
	}
	// The hot digest still rides the deep-scoped entry (deep adds, never strips).
	if d := deepLocal["local-file"].WeightsDigest; d != wantDigest {
		t.Errorf("local-file deep digest = %q, want %q (hot field preserved)", d, wantDigest)
	}
}

// A declared weights file the node cannot read degrades that ONE model to
// unverifiable(hash_failed) and the node still serves — the digest is advisory
// and must never be able to block boot. The sibling model proves the pass
// carried on past the failure rather than aborting.
func TestComputeWeightsDigests_UnreadableFileDegradesAndServes(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.gguf")
	if err := os.WriteFile(good, []byte("real weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := weightsCfg(map[string]config.ModelConfig{
		"broken": {Pricing: priced(), Source: "hf:org/broken",
			Weights: &config.WeightsConfig{Files: []string{filepath.Join(dir, "absent.gguf")}}},
		"intact": {Pricing: priced(), Source: "hf:org/intact",
			Weights: &config.WeightsConfig{Files: []string{good}}},
	})
	srv := weightsTestServer(t, cfg, &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{"broken": {ContextWindow: 4096}, "intact": {ContextWindow: 4096}},
	}, nil)

	digest, trust, _, reason, unverifiable := deepDigest(t, srv, "broken")
	if !unverifiable || digest != "" {
		t.Errorf("broken: unverifiable = %v digest = %q, want true/empty", unverifiable, digest)
	}
	if reason != config.WeightsReasonHashFailed {
		t.Errorf("broken reason = %q, want %q", reason, config.WeightsReasonHashFailed)
	}
	if trust != "" {
		t.Errorf("broken trust = %q, want empty — nothing was hashed", trust)
	}
	if d, _, _, _, _ := deepDigest(t, srv, "intact"); d == "" {
		t.Error("the sibling model got no digest; the pass aborted on the failure instead of degrading")
	}
}

// weightsResult.unverifiable is keyed off Digest, deliberately and not off
// Reason: the point of deriving it is that a result with no digest can never
// read as verifiable, whatever else it carries. Every producer happens to set
// exactly one of the two, so a Reason-keyed predicate agrees on every input the
// end-to-end tests build — this asserts the two apart.
func TestWeightsResultUnverifiable(t *testing.T) {
	if !(weightsResult{}).unverifiable() {
		t.Error("a bare weightsResult is verifiable; a result with no digest must never be")
	}
	if !(weightsResult{Trust: config.WeightsTrustRuntimeAttested}).unverifiable() {
		t.Error("a trust tier with no digest behind it reads as verifiable")
	}
	if (weightsResult{Digest: "sha256:" + strings.Repeat("a", 64)}).unverifiable() {
		t.Error("a digest with no Reason reads as unverifiable")
	}
}

func TestWeightsFileSetKey(t *testing.T) {
	// File-backed sources key by root+files; distinct sets → distinct keys,
	// identical sets → identical keys (so they dedup).
	k1 := weightsFileSetKey(config.WeightsSource{Root: "/w", Files: []string{"a", "b"}})
	k2 := weightsFileSetKey(config.WeightsSource{Root: "/w", Files: []string{"a", "c"}})
	k3 := weightsFileSetKey(config.WeightsSource{Root: "/w", Files: []string{"a", "b"}})
	if k1 == "" || k2 == "" {
		t.Fatal("file-backed source must yield a non-empty key")
	}
	if k1 == k2 {
		t.Errorf("distinct file sets share a key: %q", k1)
	}
	if k1 != k3 {
		t.Errorf("identical file sets differ: %q vs %q", k1, k3)
	}
	// Pinned / unverifiable / empty sources do no I/O → no key (not deduped).
	if k := weightsFileSetKey(config.WeightsSource{PinnedDigest: "sha256:" + strings.Repeat("a", 64)}); k != "" {
		t.Errorf("pinned key = %q, want empty", k)
	}
	if k := weightsFileSetKey(config.WeightsSource{Unverifiable: true, Reason: config.WeightsReasonNoLocalWeights}); k != "" {
		t.Errorf("unverifiable key = %q, want empty", k)
	}
	if k := weightsFileSetKey(config.WeightsSource{}); k != "" {
		t.Errorf("empty source key = %q, want empty", k)
	}
}

// Two ids backed by the SAME file both advertise the correct digest — the first
// computes it, the second hits the startup memo (no re-hash), same result.
func TestComputeWeightsDigests_SharedFileSetSameDigest(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "shared.gguf")
	if err := os.WriteFile(gguf, []byte("shared weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	want, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	price := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		LLM: config.LLMConfig{Provider: "openai_passthrough"},
		Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "O", SigningAddr: "S",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"name-a": {Pricing: price, Weights: &config.WeightsConfig{Files: []string{gguf}}},
				"name-b": {Pricing: price, Weights: &config.WeightsConfig{Files: []string{gguf}}},
			},
		},
	}
	disc := llm.DiscoveredModel{ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}
	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{"name-a": disc, "name-b": disc}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, ks)
	srv.ComputeWeightsDigests(context.Background())

	got := detailsByID(t, srv, "/v1/zs/details")
	if got["name-a"].WeightsDigest != want || got["name-b"].WeightsDigest != want {
		t.Errorf("shared-file ids: a=%q b=%q, want both %q",
			got["name-a"].WeightsDigest, got["name-b"].WeightsDigest, want)
	}
}

// TestAdvertisedModels_Weights_TrustTiers exercises weights_digest_trust on the
// deep ?expand=digest path across all three verifiable provenance tiers: a
// provider:local model with no declared weights block (node_supervised — the
// node itself supervised the exec'd file), an operator-declared weights.files
// path (operator_declared), and an operator-pinned weights.digest (
// operator_pinned). Confirms the tiers are distinguishable on the wire even
// though two of them (local-file / pinned) can produce byte-identical
// weights_digest values.
func TestAdvertisedModels_Weights_TrustTiers(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "model.gguf")
	if err := os.WriteFile(gguf, []byte("tiny gguf weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + strings.Repeat("cd", 32)

	price := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		LLM: config.LLMConfig{
			Provider: "local",
			Local: config.LocalLLMConfig{
				Models: []config.LocalModelConfig{{ID: "supervised", ModelPath: gguf}},
			},
		},
		Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"supervised": {Pricing: price}, // no weights block — provider:local fallback
				"declared":   {Pricing: price, Weights: &config.WeightsConfig{Files: []string{gguf}}},
				"pinned":     {Pricing: price, Weights: &config.WeightsConfig{Digest: pin}},
			},
		},
	}
	disc := llm.DiscoveredModel{ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}
	discovered := map[string]llm.DiscoveredModel{"supervised": disc, "declared": disc, "pinned": disc}

	fp := &fakeProvider{discovered: discovered}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, ks)
	srv.ComputeWeightsDigests(context.Background())

	cases := []struct {
		id        string
		wantTrust string
	}{
		{"supervised", config.WeightsTrustNodeSupervised},
		{"declared", config.WeightsTrustOperatorDeclared},
		{"pinned", config.WeightsTrustOperatorPinned},
	}
	for _, c := range cases {
		deep := detailsByID(t, srv, "/v1/zs/details?model="+c.id+"&expand=digest")
		m, ok := deep[c.id]
		if !ok {
			t.Fatalf("%s: missing from deep response", c.id)
		}
		if m.WeightsDigest == "" || m.WeightsUnverifiable {
			t.Fatalf("%s: want verifiable digest, got digest=%q unverifiable=%v", c.id, m.WeightsDigest, m.WeightsUnverifiable)
		}
		if m.WeightsDigestTrust != c.wantTrust {
			t.Errorf("%s: weights_digest_trust = %q, want %q", c.id, m.WeightsDigestTrust, c.wantTrust)
		}
		// Trust is deep-only, mirroring WeightsUnverifiableReason — absent on
		// the bare list.
		bare := detailsByID(t, srv, "/v1/zs/details")
		if bare[c.id].WeightsDigestTrust != "" {
			t.Errorf("%s: weights_digest_trust leaked onto the bare list: %q", c.id, bare[c.id].WeightsDigestTrust)
		}
	}
}

// TestAdvertisedModels_Weights_ImageModelUnverifiable confirms an image-route
// model reports image_model on the deep path.
func TestAdvertisedModels_Weights_ImageModelUnverifiable(t *testing.T) {
	rate := 0.10
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"sdxl": {Image: &config.ImageConfig{Backend: "comfyui", Rate: &rate, MaxN: 1}},
			},
		},
	}
	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, ks)
	srv.ComputeWeightsDigests(context.Background())

	got := detailsByID(t, srv, "/v1/zs/details")
	if m, ok := got["sdxl"]; ok {
		if !m.WeightsUnverifiable {
			t.Errorf("image model should be unverifiable: %+v", m)
		}
	}
	deep := detailsByID(t, srv, "/v1/zs/details?model=sdxl&expand=digest")
	if m, ok := deep["sdxl"]; ok && m.WeightsUnverifiableReason != config.WeightsReasonImageModel {
		t.Errorf("image model deep reason = %q, want %q", m.WeightsUnverifiableReason, config.WeightsReasonImageModel)
	}
}
