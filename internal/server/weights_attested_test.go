/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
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

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// TestAttestedModels_TrustTiersCollapseOntoWireStates is the end-to-end pin on
// what the CPU actually signs, and it has to run through AttestedModels rather
// than call attestedWeightsState directly — the defect it exists to catch was
// in the CALLER, not the mapping.
//
// AttestedModels maps advertisedModels, and that bare list deliberately carries
// no weights_digest_trust (TestAdvertisedModels_Weights_TrustTiers asserts it
// does not leak there; only ?expand=digest fills it). So reading the trust off
// the advertised entry saw "" for every model, which is not operator_pinned,
// and every digest was attested as Measured — including an operator's
// hand-pasted pin that nothing verified. A table over (digest, trust) alone
// would have passed the whole time.
//
// Fixture mirrors TestAdvertisedModels_Weights_TrustTiers so the two read as
// one story: three verifiable tiers, of which only operator_pinned is Declared.
func TestAttestedModels_TrustTiersCollapseOntoWireStates(t *testing.T) {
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
			OperatorID: 1, NodeID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"supervised": {Pricing: price},
				"declared":   {Pricing: price, Weights: &config.WeightsConfig{Files: []string{gguf}}},
				"pinned":     {Pricing: price, Source: "hf:org/repo", Weights: &config.WeightsConfig{Digest: pin}},
			},
		},
	}
	disc := llm.DiscoveredModel{ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}
	discovered := map[string]llm.DiscoveredModel{"supervised": disc, "declared": disc, "pinned": disc}

	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(ctx)
	srv := New(cfg, log, &fakeProvider{discovered: discovered}, ks)
	srv.ComputeWeightsDigests(ctx)

	entries := srv.AttestedModels(ctx)
	byID := make(map[string]inject.ModelEntry, len(entries))
	for _, e := range entries {
		byID[e.ModelID] = e
	}

	want := map[string]inject.WeightsState{
		// node_supervised and operator_declared both mean some process hashed
		// real local bytes, so both are Measured; only the pin is a string a
		// human typed.
		"supervised": inject.WeightsMeasured,
		"declared":   inject.WeightsMeasured,
		"pinned":     inject.WeightsDeclared,
	}
	for id, wantState := range want {
		e, ok := byID[id]
		if !ok {
			t.Fatalf("%s: missing from the attested set", id)
		}
		if e.WeightsDigest == "" {
			t.Fatalf("%s: want a verifiable digest in the attested set, got none", id)
		}
		if e.State != wantState {
			t.Errorf("%s: attested weights_state = %v, want %v", id, e.State, wantState)
		}
	}
	// The signed list must match /v1/zs/details field for field. "pinned"
	// carries a source so a dropped Source cannot pass as an empty one.
	if byID["pinned"].Source == "" {
		t.Fatal("pinned: the fixture's source did not reach the attested set")
	}
	for _, m := range srv.advertisedModels(ctx) {
		e := byID[m.ID]
		if e.Source != m.Source || e.WeightsDigest != m.WeightsDigest {
			t.Errorf("%s: attested (source %q, digest %q), advertised (source %q, digest %q)",
				m.ID, e.Source, e.WeightsDigest, m.Source, m.WeightsDigest)
		}
	}

	// The mapping must never produce an entry attest.HApp refuses: a node that
	// cannot hash its own catalog cannot mint at all, and the failure would
	// surface as a refusal to attest rather than as anything naming this code.
	if _, err := attest.HApp(entries); err != nil {
		t.Fatalf("HApp refused the attested set: %v", err)
	}
}

// TestAttestedWeightsState_DigestIsTheDiscriminator covers the rows the
// end-to-end fixture cannot reach: a digest beside a missing or unknown trust
// tier, and the guarantee that an empty digest answers Unverifiable before
// trust is consulted at all.
func TestAttestedWeightsState_DigestIsTheDiscriminator(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		name   string
		digest string
		trust  string
		want   inject.WeightsState
	}{
		{"no digest, no trust", "", "", inject.WeightsUnverifiable},
		// An empty digest wins even when a trust tier somehow survives beside
		// it: HApp refuses an entry whose state and digest contradict, so the
		// digest has to be the discriminator.
		{"no digest, pinned trust", "", config.WeightsTrustOperatorPinned, inject.WeightsUnverifiable},
		// Measured is the strongest signed claim, so it is granted tier by
		// tier; an unknown or missing tier beside a digest gets Declared.
		{"digest, empty tier", digest, "", inject.WeightsDeclared},
		{"digest, a tier added later", digest, "future_tier", inject.WeightsDeclared},
		{"digest, node_supervised", digest, config.WeightsTrustNodeSupervised, inject.WeightsMeasured},
		{"digest, runtime_attested", digest, config.WeightsTrustRuntimeAttested, inject.WeightsMeasured},
		{"digest, operator_declared", digest, config.WeightsTrustOperatorDeclared, inject.WeightsMeasured},
		{"digest, operator_pinned", digest, config.WeightsTrustOperatorPinned, inject.WeightsDeclared},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := inject.OperatorDetailsModel{WeightsDigest: c.digest}
			if got := attestedWeightsState(m, c.trust); got != c.want {
				t.Errorf("attestedWeightsState(%q, %q) = %v, want %v", c.digest, c.trust, got, c.want)
			}
		})
	}
}

// TestComputeWeightsDigests_PokesTheReMintHook pins that each weights publish
// calls the hook exactly once, after the snapshot is stored. Without it the
// signed catalog lists no digests until the refresher's catalog poll
// notices, while /v1/zs/details already shows them.
func TestComputeWeightsDigests_PokesTheReMintHook(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "model.gguf")
	if err := os.WriteFile(gguf, []byte("tiny gguf weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	price := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		LLM: config.LLMConfig{
			Provider: "local",
			Local: config.LocalLLMConfig{
				Models: []config.LocalModelConfig{{ID: "supervised", ModelPath: gguf}},
			},
		},
		Zs: config.HayaiConfig{
			OperatorID: 1, NodeID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{"supervised": {Pricing: price}},
		},
	}
	disc := llm.DiscoveredModel{ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}}

	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(ctx)
	srv := New(cfg, log, &fakeProvider{discovered: map[string]llm.DiscoveredModel{"supervised": disc}}, ks)

	pokes := 0
	// The snapshot must already be published when the hook runs — poking first
	// would re-attest the catalog the pass just replaced.
	var sawSnapshot bool
	srv.SetOnWeightsPublished(func() {
		pokes++
		_, sawSnapshot = srv.weightsDigest("supervised")
	})

	srv.ComputeWeightsDigests(ctx)

	if pokes != 1 {
		t.Errorf("re-mint hook fired %d times, want exactly once", pokes)
	}
	if !sawSnapshot {
		t.Error("the hook ran before the weights snapshot was published; it would re-attest the catalog this pass replaced")
	}
}
