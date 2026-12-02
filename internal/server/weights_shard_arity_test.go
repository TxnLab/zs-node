/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// TestDropIncompleteShardSets is the regression that would have caught the real
// failure: a half-downloaded model advertising runtime_attested + matched.
//
// EVERY FIXTURE HERE IS A SHAPE parseKronkIntegrity ACTUALLY EMITS. An earlier
// version of this test set Split alongside a Filename, which no producer does —
// it passed, and it was evidence about nothing while the 2-of-3 case it looked
// like it covered went straight through. See llm.ModelWeightsIntegrity: the
// single-artifact branch fills Filename, the split branch fills Parts, and only
// DeclaredShards spans both.
func TestDropIncompleteShardSets(t *testing.T) {
	s := &Server{log: slog.New(slog.DiscardHandler)}

	t.Run("a lone shard of a larger set is dropped", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Digest:         "sha256:aa",
				Filename:       "model-00001-of-00002.gguf",
				Verified:       true,
				DeclaredShards: 2,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; still {
			t.Error("kept a report for a model missing half its weights — the node would " +
				"advertise an attested digest describing one shard of two")
		}
	})

	// THE CASE THE FIRST VERSION OF THIS GUARD COULD NOT SEE. Two verified
	// parts, both real, both published by the registry — so trust and
	// corroboration both come back clean, about a model that cannot load.
	t.Run("a split set shorter than its declared arity is dropped", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Verified:       true,
				Split:          true,
				Parts:          []string{"sha256:aa", "sha256:bb"},
				DeclaredShards: 3,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; still {
			t.Error("kept a split set holding 2 of 3 declared shards — every other signal " +
				"reads healthy here, so this arity check is the only thing that catches it")
		}
	})

	t.Run("a complete split set is kept", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Verified:       true,
				Split:          true,
				Parts:          []string{"sha256:aa", "sha256:bb"},
				DeclaredShards: 2,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; !still {
			t.Error("dropped a COMPLETE split set — this is the shape every model above " +
				"HuggingFace's 50GB file cap has, so dropping it disables the feature")
		}
	})

	t.Run("an ordinary single-file model is untouched", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Digest:   "sha256:aa",
				Filename: "Qwen3-0.6B-Q8_0.gguf",
				Verified: true,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; !still {
			t.Error("dropped a single-file model, which is the common case")
		}
	})

	// The comparison is EQUALITY, not "at least". A set holding MORE weights
	// artifacts than its own names declare is not a complete set with a bonus —
	// it is a directory holding files from two pulls, and which of them the
	// runtime actually loaded is exactly what nothing here can tell. Relaxing to
	// `held >= declared` keeps it and advertises a fold over the wrong bytes.
	t.Run("an over-complete set is dropped too", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Verified:       true,
				Split:          true,
				Parts:          []string{"sha256:aa", "sha256:bb", "sha256:cc"},
				DeclaredShards: 2,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; still {
			t.Error("kept 3 artifacts for a set declaring 2 — the extra file means the " +
				"digest folded here may describe bytes the runtime never loaded")
		}
	})

	// `declared <= 1` is deliberately looser than `declared == 0`, and the
	// difference only shows on this shape: a set whose names say "of 1" while a
	// suffixless sibling sits beside it. One shard of one is COMPLETE by its own
	// claim, so there is nothing to contradict — tightening the guard to `== 0`
	// drops a model holding every byte it declared.
	t.Run("an arity of one is complete by its own claim", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Verified:       true,
				Split:          true,
				Parts:          []string{"sha256:aa", "sha256:bb"},
				DeclaredShards: 1,
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; !still {
			t.Error("dropped a set declaring an arity of 1 — a single-shard claim cannot " +
				"be short, so this guard has no grounds to act on it")
		}
	})

	// A runtime that renames shards without preserving the suffix reports no
	// arity, and the guard is then inert rather than wrong. Pinned so the
	// fail-open direction is a decision on record, not an accident.
	t.Run("no declared arity means no opinion", func(t *testing.T) {
		report := map[string]llm.ModelWeightsIntegrity{
			"org/model": {
				Verified: true,
				Split:    true,
				Parts:    []string{"sha256:aa"},
			},
		}
		s.dropIncompleteShardSets(report)
		if _, still := report["org/model"]; !still {
			t.Error("dropped a set that declared no arity — with no claim to contradict, " +
				"this guard must say nothing rather than guess")
		}
	})
}

// TestWeights_LoneShardIsNotAdvertised drives the guard through the path that
// actually runs it, and it is the only test here that would notice the call
// site disappearing.
//
// Every case above invokes dropIncompleteShardSets directly. Deleting the one
// call in runtimeWeightsIntegrity therefore left the whole package green with
// the feature completely inert — and inert is not a neutral state here, it is
// the incident: the digest is real, HuggingFace publishes exactly those bytes,
// and the node advertises runtime_attested + matched for a model missing half
// of itself.
//
// So this asserts the OUTCOME on /v1/zs/details rather than the map, and it
// stubs the registry to publish the lone shard's digest, reproducing the part
// that made the original report look reassuring from every other angle.
func TestWeights_LoneShardIsNotAdvertised(t *testing.T) {
	loneShard := "sha256:" + strings.Repeat("ab", 32)

	cfg := weightsCfg(map[string]config.ModelConfig{
		"half-a-model": {Pricing: priced(), Source: "hf:org/repo"},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{
			discovered: map[string]llm.DiscoveredModel{"half-a-model": {ContextWindow: 4096}},
		},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"half-a-model": {
				Digest:         loneShard,
				Filename:       "half-a-model-00001-of-00002.gguf",
				Verified:       true,
				DeclaredShards: 2,
			},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, loneShard))

	digest, trust, registry, _, _ := deepDigest(t, srv, "half-a-model")
	if digest != "" {
		t.Errorf("advertised digest %q for a model holding 1 of 2 declared shards — "+
			"it describes half the weights and no peer serving the model can reproduce it", digest)
	}
	if trust == config.WeightsTrustRuntimeAttested {
		t.Error("trust = runtime_attested for an incomplete weight set — this is the exact " +
			"claim the guard exists to withhold")
	}
	if registry == config.WeightsRegistryMatched {
		t.Error("registry = matched — the registry really does publish these bytes, which is " +
			"why corroboration cannot be the thing that catches this")
	}
}
