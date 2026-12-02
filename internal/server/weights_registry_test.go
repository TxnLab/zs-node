/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/llm"
)

// attestingProvider is a fakeProvider that also reports runtime weights
// integrity. Kept as a distinct type rather than folding the method onto
// fakeProvider, so every other server test keeps exercising the
// provider-says-nothing path.
type attestingProvider struct {
	*fakeProvider
	integrity map[string]llm.ModelWeightsIntegrity
	err       error
	// sawDeadline records whether the context the fetch ran under carried one.
	sawDeadline bool
}

var _ llm.WeightsIntegrityReporter = (*attestingProvider)(nil)

func (a *attestingProvider) WeightsIntegrity(ctx context.Context) (map[string]llm.ModelWeightsIntegrity, error) {
	_, a.sawDeadline = ctx.Deadline()
	if a.err != nil {
		return nil, a.err
	}
	return a.integrity, nil
}

// hfTreeStub serves a repo listing publishing exactly the given digests.
func hfTreeStub(t *testing.T, published ...string) *hfhub.Client {
	t.Helper()
	entries := make([]string, 0, len(published))
	for i, d := range published {
		entries = append(entries, fmt.Sprintf(
			`{"type":"file","oid":"deadbeef","size":10,"lfs":{"oid":%q,"size":10},"path":"f%d.gguf"}`,
			strings.TrimPrefix(d, "sha256:"), i))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + strings.Join(entries, ",") + "]"))
	}))
	t.Cleanup(srv.Close)
	return hfhub.New(srv.URL, nil)
}

func mustEmptyKeystore(t *testing.T) *keystore.KeyStore {
	t.Helper()
	ks, err := keystore.New(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return ks
}

func weightsTestServer(t *testing.T, cfg *config.Config, provider llm.Provider, hub *hfhub.Client) *Server {
	t.Helper()
	srv := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider, mustEmptyKeystore(t))
	srv.hfHub = hub
	srv.ComputeWeightsDigests(t.Context())
	return srv
}

func weightsCfg(models map[string]config.ModelConfig) *config.Config {
	return &config.Config{
		LLM: config.LLMConfig{Provider: "kronk"},
		Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: models,
		},
	}
}

// deepDigest fetches one model's ?expand=digest entry.
func deepDigest(t *testing.T, srv *Server, id string) (digest, trust, registry, reason string, unverifiable bool) {
	t.Helper()
	m, ok := detailsByID(t, srv, "/v1/zs/details?expand=digest&model="+id)[id]
	if !ok {
		t.Fatalf("model %q absent from the advertised catalog", id)
	}
	return m.WeightsDigest, m.WeightsDigestTrust, m.WeightsRegistryMatch, m.WeightsUnverifiableReason, m.WeightsUnverifiable
}

// declarationConflict reads the deep-path conflict flag for a model.
func declarationConflict(t *testing.T, srv *Server, id string) bool {
	t.Helper()
	return detailsByID(t, srv, "/v1/zs/details?expand=digest&model="+id)[id].WeightsDeclarationConflict
}

// The attack this exists for: an operator pastes a frontier model's REAL digest
// (copied off its public registry page) into weights.digest while serving
// something else. The registry check alone endorses that — claim and
// corroboration come from the same page — so the operator's own runtime, which
// reports the artifact actually loaded, has to be the thing that contradicts
// them. The runtime's digest wins, because an assertion loses to evidence.
func TestWeights_PinContradictedByRuntimeLosesToTheRuntime(t *testing.T) {
	pinnedLie := "sha256:" + strings.Repeat("ab", 32) // the frontier model's real digest
	actuallyServed := "sha256:" + strings.Repeat("cd", 32)

	cfg := weightsCfg(map[string]config.ModelConfig{
		"frontier-ish": {
			Pricing: priced(), Source: "hf:org/frontier",
			Weights: &config.WeightsConfig{Digest: pinnedLie},
		},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"frontier-ish": {ContextWindow: 4096}}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"frontier-ish": {Digest: actuallyServed, Filename: "something-small.gguf", Verified: true},
		},
	}
	// The repo publishes the pinned digest — precisely why the pin was chosen.
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, pinnedLie))

	gotDigest, trust, registry, _, _ := deepDigest(t, srv, "frontier-ish")
	if gotDigest != actuallyServed {
		t.Fatalf("digest = %q, want the runtime's %q — the pin must not win over evidence", gotDigest, actuallyServed)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustRuntimeAttested)
	}
	if !declarationConflict(t, srv, "frontier-ish") {
		t.Error("weights_declaration_conflict = false; the operator's own runtime contradicts them")
	}
	// And now the registry check does its job on the REAL digest: the frontier
	// repo does not publish it. Reconciliation running before corroboration is
	// what makes this the answer rather than the pin's endorsed "matched".
	if registry != config.WeightsRegistryMismatch {
		t.Errorf("registry = %q, want %q for the artifact actually served", registry, config.WeightsRegistryMismatch)
	}
}

// The same reconciliation applies to a declared file set — the node hashed real
// bytes, but the backend loaded something else, which is exactly the gap
// operator_declared exists to name.
func TestWeights_DeclaredFilesContradictedByRuntime(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "decoy.gguf")
	if err := os.WriteFile(gguf, []byte("a real file that is not what is served"), 0o644); err != nil {
		t.Fatal(err)
	}
	declared, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	served := "sha256:" + strings.Repeat("cd", 32)

	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Files: []string{gguf}}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: served, Verified: true}},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, declared))

	gotDigest, trust, _, _, _ := deepDigest(t, srv, "m")
	if gotDigest != served {
		t.Fatalf("digest = %q, want the runtime's %q", gotDigest, served)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustRuntimeAttested)
	}
	if !declarationConflict(t, srv, "m") {
		t.Error("weights_declaration_conflict = false on a declared set the runtime contradicts")
	}
}

// Agreement is not a conflict, and it promotes: a pin the runtime independently
// confirms is worth more than a bare assertion, so it reports runtime_attested.
func TestWeights_DeclarationAgreeingWithRuntimePromotes(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Digest: digest}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: digest, Verified: true}},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, digest))

	gotDigest, trust, registry, _, _ := deepDigest(t, srv, "m")
	if gotDigest != digest || registry != config.WeightsRegistryMatched {
		t.Fatalf("digest = %q registry = %q, want %q / matched", gotDigest, registry, digest)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q — the runtime confirmed the operator's pin", trust, config.WeightsTrustRuntimeAttested)
	}
	if declarationConflict(t, srv, "m") {
		t.Error("weights_declaration_conflict = true when the two agree")
	}
}

// An UNVERIFIED runtime digest is not evidence — it is typically the runtime
// echoing a pointer it downloaded — so it must never override, or contradict, a
// deliberate operator declaration.
func TestWeights_UnverifiedRuntimeDoesNotOverrideADeclaration(t *testing.T) {
	pin := "sha256:" + strings.Repeat("ab", 32)
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Digest: pin}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"m": {Digest: "sha256:" + strings.Repeat("cd", 32), Verified: false},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, pin))

	gotDigest, trust, _, _, _ := deepDigest(t, srv, "m")
	if gotDigest != pin {
		t.Fatalf("digest = %q, want the operator's pin %q", gotDigest, pin)
	}
	if trust != config.WeightsTrustOperatorPinned {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustOperatorPinned)
	}
	if declarationConflict(t, srv, "m") {
		t.Error("weights_declaration_conflict = true off an unverified runtime digest")
	}
}

// Two ids sharing one declared file set can disagree with the runtime
// independently, so the conflict verdict must not ride the file-set memo.
func TestWeights_ConflictIsNotCopiedAcrossASharedFileSet(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "shared.gguf")
	if err := os.WriteFile(gguf, []byte("one file, two ids"), 0o644); err != nil {
		t.Fatal(err)
	}
	declared, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	weights := &config.WeightsConfig{Files: []string{gguf}}
	cfg := weightsCfg(map[string]config.ModelConfig{
		"honest":    {Pricing: priced(), Source: "hf:org/repo", Weights: weights},
		"conflicts": {Pricing: priced(), Source: "hf:org/repo", Weights: weights},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{
			"honest": {ContextWindow: 4096}, "conflicts": {ContextWindow: 4096},
		}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"honest":    {Digest: declared, Verified: true},
			"conflicts": {Digest: "sha256:" + strings.Repeat("cd", 32), Verified: true},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, declared))

	if declarationConflict(t, srv, "honest") {
		t.Error("honest id inherited a conflict from its file-set twin")
	}
	if !declarationConflict(t, srv, "conflicts") {
		t.Error("conflicting id lost its verdict to the memoized twin")
	}
	if d, _, _, _, _ := deepDigest(t, srv, "honest"); d != declared {
		t.Errorf("honest digest = %q, want %q", d, declared)
	}
}

// The Kronk path end to end: the node holds no local bytes, the runtime attests
// a digest, and the repo the model declares as its source publishes it.
func TestWeights_RuntimeAttestedAndRegistryMatched(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	cfg := weightsCfg(map[string]config.ModelConfig{
		"Qwen3-8B-Q8_0": {Pricing: priced(), Source: "hf:unsloth/Qwen3-8B-GGUF"},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{
			"Qwen3-8B-Q8_0": {ContextWindow: 4096, OutputModalities: []string{"text"}},
		}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			// Filename deliberately unlike anything the stub publishes: the
			// match is content-addressed.
			"Qwen3-8B-Q8_0": {Digest: digest, Filename: "local-rename.gguf", Verified: true},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, digest))

	gotDigest, trust, registry, _, unverifiable := deepDigest(t, srv, "Qwen3-8B-Q8_0")
	if unverifiable || gotDigest != digest {
		t.Fatalf("digest = %q unverifiable = %v, want the runtime's %q", gotDigest, unverifiable, digest)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustRuntimeAttested)
	}
	if registry != config.WeightsRegistryMatched {
		t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryMatched)
	}
	// The matched artifact's REPO path is advertised, and it must be the
	// published name — not the local one. It exists so a client can deep-link to
	// the artifact's registry page, which prints the same digest; linking to the
	// operator's local filename would 404, and the two legitimately differ (the
	// runtime here renamed on download, which is why the compare is
	// content-addressed in the first place).
	m := detailsByID(t, srv, "/v1/zs/details?expand=digest&model=Qwen3-8B-Q8_0")["Qwen3-8B-Q8_0"]
	if m.WeightsRegistryPath != "f0.gguf" {
		t.Errorf("registry path = %q, want the repo's published name %q", m.WeightsRegistryPath, "f0.gguf")
	}
	if m.WeightsRegistryPath == "local-rename.gguf" {
		t.Error("advertised the LOCAL filename as the registry path; that link would 404")
	}
}

// A digest the source repo does not publish is still ADVERTISED — it is a true
// statement about what this node serves, and cross-operator consensus needs it —
// but flagged. Suppressing it would remove the node from the very comparison
// that would expose a genuinely tampered peer.
func TestWeights_RegistryMismatchStillAdvertisesTheDigest(t *testing.T) {
	served := "sha256:" + strings.Repeat("ab", 32)
	other := "sha256:" + strings.Repeat("cd", 32)
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo"},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: served, Verified: true}},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, other))

	gotDigest, _, registry, _, unverifiable := deepDigest(t, srv, "m")
	if unverifiable {
		t.Error("unverifiable = true; a mismatch must not withhold the digest")
	}
	if gotDigest != served {
		t.Errorf("digest = %q, want the served %q", gotDigest, served)
	}
	if registry != config.WeightsRegistryMismatch {
		t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryMismatch)
	}
}

// The corroboration is NOT Kronk-specific: a provider:local node that hashed the
// GGUF it launched gets the same check, and that pairing (node_supervised +
// matched) is the strongest evidence the design produces.
func TestWeights_NodeSupervisedDigestIsAlsoCorroborated(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "model.gguf")
	if err := os.WriteFile(gguf, []byte("tiny gguf weights"), 0o644); err != nil {
		t.Fatal(err)
	}
	digest, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo"},
	})
	cfg.LLM = config.LLMConfig{
		Provider: "local",
		Local:    config.LocalLLMConfig{Models: []config.LocalModelConfig{{ID: "m", ModelPath: gguf}}},
	}
	provider := &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, digest))

	gotDigest, trust, registry, _, _ := deepDigest(t, srv, "m")
	if gotDigest != digest {
		t.Fatalf("digest = %q, want the hashed %q", gotDigest, digest)
	}
	if trust != config.WeightsTrustNodeSupervised {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustNodeSupervised)
	}
	if registry != config.WeightsRegistryMatched {
		t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryMatched)
	}
}

// Operator opt-ins decide the digest for a model the runtime says NOTHING about
// — the tier-3 / CVM-baked pin seam, and the declared-files path for backends
// (vLLM, LM Studio) that report no integrity at all. The runtime only enters the
// picture when it has something to say; when it does and it disagrees, it wins —
// see TestWeights_PinContradictedByRuntimeLosesToTheRuntime.
func TestWeights_OperatorOptInsDecideWhenTheRuntimeIsSilent(t *testing.T) {
	dir := t.TempDir()
	gguf := filepath.Join(dir, "model.gguf")
	if err := os.WriteFile(gguf, []byte("declared bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	declaredDigest, err := config.ComputeWeightsDigest("", []string{gguf})
	if err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + strings.Repeat("cd", 32)
	runtimeDigest := "sha256:" + strings.Repeat("ab", 32)

	cfg := weightsCfg(map[string]config.ModelConfig{
		"pinned":   {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Digest: pin}},
		"declared": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Files: []string{gguf}}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{
			"pinned": {ContextWindow: 4096}, "declared": {ContextWindow: 4096},
		}},
		// Reported for a DIFFERENT id: these two models get no runtime signal.
		integrity: map[string]llm.ModelWeightsIntegrity{
			"some-other-model": {Digest: runtimeDigest, Verified: true},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, pin, declaredDigest))

	for _, tc := range []struct{ id, wantDigest, wantTrust string }{
		{"pinned", pin, config.WeightsTrustOperatorPinned},
		{"declared", declaredDigest, config.WeightsTrustOperatorDeclared},
	} {
		gotDigest, trust, registry, _, _ := deepDigest(t, srv, tc.id)
		if gotDigest != tc.wantDigest {
			t.Errorf("%s: digest = %q, want the operator's %q", tc.id, gotDigest, tc.wantDigest)
		}
		if trust != tc.wantTrust {
			t.Errorf("%s: trust = %q, want %q", tc.id, trust, tc.wantTrust)
		}
		// Operator tiers are corroborated too — the pin is the weakest tier and
		// the one where an independent check adds the least, but it still runs.
		if registry != config.WeightsRegistryMatched {
			t.Errorf("%s: registry = %q, want %q", tc.id, registry, config.WeightsRegistryMatched)
		}
	}
}

// An unverifiable result gets NO registry verdict — there is no digest to
// corroborate, and "unchecked" alongside weights_unverifiable would describe a
// lookup of nothing. Asserted on corroborateWeights directly: the deep-path
// assertions below reach the same conclusion through enrichDigestDeep's own
// unverifiable branch, so either guard alone keeps them green.
func TestCorroborateWeights_UnverifiableGetsNoVerdict(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	srv := weightsTestServer(t, weightsCfg(nil), &fakeProvider{}, hfTreeStub(t, digest))

	got := srv.corroborateWeights(t.Context(), "m", "hf:org/repo",
		weightsResult{Reason: config.WeightsReasonNoLocalWeights})
	if got.RegistryMatch != "" || got.RegistryPath != "" {
		t.Errorf("registry = %q path = %q, want both empty with no digest to look up",
			got.RegistryMatch, got.RegistryPath)
	}
	// The verifiable half of the same call, so the assertion above can't pass
	// by the method having stopped corroborating anything at all.
	if got := srv.corroborateWeights(t.Context(), "m", "hf:org/repo",
		weightsResult{Digest: digest, Trust: config.WeightsTrustOperatorPinned}); got.RegistryMatch == "" {
		t.Error("a verifiable digest got no registry verdict")
	}
}

func TestWeights_UnverifiableRuntimeVerdicts(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	tests := []struct {
		name       string
		integrity  map[string]llm.ModelWeightsIntegrity
		wantReason string
	}{
		{
			name:       "runtime holds a digest it will not vouch for",
			integrity:  map[string]llm.ModelWeightsIntegrity{"m": {Digest: digest, Verified: false}},
			wantReason: config.WeightsReasonRuntimeUnverified,
		},
		{
			// A split set whose parts did not all come back verified. The
			// reason names the VERIFICATION failure, not the shape — blaming
			// the shape was correct only while every split set was
			// unverifiable, and it now sends an operator after the wrong thing.
			name:       "multi-part weight set the runtime will not vouch for",
			integrity:  map[string]llm.ModelWeightsIntegrity{"m": {Split: true}},
			wantReason: config.WeightsReasonRuntimeUnverified,
		},
		{
			// Verified, but only one part reached us: a "split" set of one is
			// not a split set, and folding a single content digest under the
			// split scheme would mint a value unequal to the single-file digest
			// of those same bytes — two operators serving one file would then
			// disagree because their runtimes described it differently.
			name: "verified split set with too few parts to composite",
			integrity: map[string]llm.ModelWeightsIntegrity{
				"m": {Split: true, Verified: true, Parts: []string{digest}},
			},
			wantReason: config.WeightsReasonSplitWeights,
		},
		{
			// One malformed part poisons the whole composite: a digest folded
			// from the usable subset describes weights nobody serves.
			name: "verified split set with a malformed part",
			integrity: map[string]llm.ModelWeightsIntegrity{
				"m": {Split: true, Verified: true, Parts: []string{digest, "not-a-digest"}},
			},
			wantReason: config.WeightsReasonSplitWeights,
		},
		{
			name:       "runtime says nothing about this model",
			integrity:  map[string]llm.ModelWeightsIntegrity{"other": {Digest: digest, Verified: true}},
			wantReason: config.WeightsReasonNoLocalWeights,
		},
		{
			// Malformed: only Split guarantees an empty digest, so a verified
			// report with none is a shape the contract permits and no producer
			// should send. It must degrade to what config already said, not
			// advertise a runtime_attested tier with nothing behind it.
			name:       "runtime vouches for a digest it did not send",
			integrity:  map[string]llm.ModelWeightsIntegrity{"m": {Verified: true}},
			wantReason: config.WeightsReasonNoLocalWeights,
		},
		{
			// The same defect in the shape a real runtime would emit it: the
			// artifact is named, only the digest is missing. A guard keyed on
			// the whole report being zero-valued would let this one through to
			// the attested rung — the case above cannot tell the two apart.
			name:       "runtime names the artifact but sends no digest",
			integrity:  map[string]llm.ModelWeightsIntegrity{"m": {Verified: true, Filename: "model.gguf"}},
			wantReason: config.WeightsReasonNoLocalWeights,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
			provider := &attestingProvider{
				fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
				integrity:    tc.integrity,
			}
			srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, digest))

			gotDigest, trust, registry, reason, unverifiable := deepDigest(t, srv, "m")
			if !unverifiable || gotDigest != "" {
				t.Fatalf("digest = %q unverifiable = %v, want no digest", gotDigest, unverifiable)
			}
			if reason != tc.wantReason {
				t.Errorf("reason = %q, want %q", reason, tc.wantReason)
			}
			if trust != "" || registry != "" {
				t.Errorf("trust = %q registry = %q, want both empty with no digest to describe", trust, registry)
			}
		})
	}
}

func TestWeights_RegistryUncheckedWithoutALookup(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	integrity := map[string]llm.ModelWeightsIntegrity{"m": {Digest: digest, Verified: true}}

	tests := []struct {
		name       string
		source     string
		hub        bool
		wantSource bool
	}{
		// A model with no source pointer has nothing to corroborate against.
		// It still reaches the catalog here because the id is org/model-shaped
		// only when a source exists — so this case uses a whitelisted spelling.
		{name: "no source pointer", source: "", hub: true},
		// The operator opted out of HF egress entirely.
		{name: "discovery disabled", source: "hf:org/repo", hub: false, wantSource: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mc := config.ModelConfig{Pricing: priced()}
			id := "m"
			if tc.wantSource {
				mc.Source = tc.source
			} else {
				// Needs a checkable identity to survive the provenance gate
				// without a source: a frontier-whitelisted wire id.
				id = "gpt-5"
			}
			cfg := weightsCfg(map[string]config.ModelConfig{id: mc})
			provider := &attestingProvider{
				fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{id: {ContextWindow: 4096}}},
				integrity:    map[string]llm.ModelWeightsIntegrity{id: integrity["m"]},
			}
			var hub *hfhub.Client
			if tc.hub {
				hub = hfTreeStub(t, digest)
			}
			srv := weightsTestServer(t, cfg, provider, hub)

			gotDigest, _, registry, _, _ := deepDigest(t, srv, id)
			if gotDigest != digest {
				t.Fatalf("digest = %q, want %q", gotDigest, digest)
			}
			if registry != config.WeightsRegistryUnchecked {
				t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryUnchecked)
			}
		})
	}
}

// An unreachable integrity surface (the expected state on an admin-gated Kronk)
// degrades to the pre-feature behavior rather than failing the pass.
func TestWeights_RuntimeIntegrityErrorDegrades(t *testing.T) {
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		err:          fmt.Errorf("401 Unauthorized"),
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t))

	gotDigest, _, _, reason, unverifiable := deepDigest(t, srv, "m")
	if !unverifiable || gotDigest != "" {
		t.Fatalf("digest = %q unverifiable = %v, want no digest", gotDigest, unverifiable)
	}
	if reason != config.WeightsReasonNoLocalWeights {
		t.Errorf("reason = %q, want the pre-feature %q", reason, config.WeightsReasonNoLocalWeights)
	}
}

// The provider's HTTP client carries NO timeout (llm.openai.timeout is 0 by
// design — the same client pumps unbounded SSE), and ComputeWeightsDigests runs
// under the daemon-lifetime context. Without a bounded child context a runtime
// that accepts the connection and never answers would block the pass before its
// first model, so the snapshot never publishes and the node advertises NO
// weights fields at all — worse than the pre-feature state this degrades to.
func TestWeights_RuntimeIntegrityFetchIsBounded(t *testing.T) {
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
	}
	// context.Background() explicitly, not t.Context(): the test's own context
	// carries a deadline, which would make this pass whether or not the code
	// adds one.
	srv := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider, mustEmptyKeystore(t))
	srv.ComputeWeightsDigests(context.Background())

	if !provider.sawDeadline {
		t.Fatal("the runtime integrity fetch ran under a context with no deadline; a hung " +
			"management endpoint would block the whole weights pass forever")
	}
}

// The boot-time trap: when the backend was unreachable at warm-up the discovery
// snapshot is empty for the whole pass, so a runner-sourced model falls through
// to config's own INFERENCE — a guess that fails OPEN. Corroborating a real
// digest against a guessed repo can only mislead, and here the guess would have
// "matched", publishing an endorsement of a repo the operator never claimed.
func TestWeights_InferredSourceIsNotCorroborated(t *testing.T) {
	// Kronk's "<file stem>/<profile>" shape: org/model-shaped, so config.Load
	// guesses "hf:Qwen3-8B-Q8_0/FMC" — a well-formed ref naming no real repo.
	const id = "Qwen3-8B-Q8_0/FMC"
	digest := "sha256:" + strings.Repeat("ab", 32)
	yaml := fmt.Sprintf(`
zs:
  operator_id: 1
  node_id: 1
  models:
    %q:
      pricing: {input_rate: 0.1, output_rate: 0.3}
llm:
  provider: "kronk"
`, id)

	t.Run("a guessed source yields unchecked even when the stub would match", func(t *testing.T) {
		// The runner reports no source, so the guess is all resolveModelSource has.
		srv := weightsLoadedServer(t, yaml,
			map[string]llm.DiscoveredModel{id: {ContextWindow: 4096}},
			map[string]llm.ModelWeightsIntegrity{id: {Digest: digest, Verified: true}},
			hfTreeStub(t, digest))

		gotDigest, _, registry, _, _ := deepDigest(t, srv, id)
		if gotDigest != digest {
			t.Fatalf("digest = %q, want %q — the guard must not suppress the digest itself", gotDigest, digest)
		}
		if registry != config.WeightsRegistryUnchecked {
			t.Errorf("registry = %q, want %q against a guessed repo", registry, config.WeightsRegistryUnchecked)
		}
	})

	t.Run("a runner-reported source is corroborated normally", func(t *testing.T) {
		// The control: the same config, but discovery is up and names a real repo,
		// so the guess never applies and corroboration must run.
		srv := weightsLoadedServer(t, yaml,
			map[string]llm.DiscoveredModel{id: {ContextWindow: 4096, Source: "hf:unsloth/Qwen3-8B-GGUF@main"}},
			map[string]llm.ModelWeightsIntegrity{id: {Digest: digest, Verified: true}},
			hfTreeStub(t, digest))

		if _, _, registry, _, _ := deepDigest(t, srv, id); registry != config.WeightsRegistryMatched {
			t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryMatched)
		}
	})
}

// weightsLoadedServer is weightsTestServer over a config that went through
// config.Load, so the marker recording which sources Load GUESSED is real
// rather than hand-set (a raw HayaiConfig{} reports every source as declared).
func weightsLoadedServer(
	t *testing.T,
	yaml string,
	disc map[string]llm.DiscoveredModel,
	integrity map[string]llm.ModelWeightsIntegrity,
	hub *hfhub.Client,
) *Server {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: disc},
		integrity:    integrity,
	}
	srv := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider, mustEmptyKeystore(t))
	srv.hfHub = hub
	srv.ComputeWeightsDigests(t.Context())
	return srv
}

func TestHFRepoRevision(t *testing.T) {
	tests := []struct{ source, wantRepo, wantRev string }{
		{"hf:org/model", "org/model", hfhub.DefaultRevision},
		{"hf:org/model@abc123", "org/model", "abc123"},
		{"hf:org/model@", "org/model", hfhub.DefaultRevision},
		{"", "", ""},
		{"org/model", "", ""}, // no scheme
		{"hf:model", "", ""},  // no org
		{"hf:a/b/c", "", ""},  // not an org/model pair
	}
	for _, tc := range tests {
		repo, rev := hfRepoRevision(tc.source)
		if repo != tc.wantRepo || rev != tc.wantRev {
			t.Errorf("hfRepoRevision(%q) = (%q, %q), want (%q, %q)", tc.source, repo, rev, tc.wantRepo, tc.wantRev)
		}
	}
}

// splitParts are three distinct, well-formed part digests — the shape a runtime
// reports for a GGUF above HuggingFace's 50GB per-file cap.
func splitParts() []string {
	return []string{
		"sha256:" + strings.Repeat("11", 32),
		"sha256:" + strings.Repeat("22", 32),
		"sha256:" + strings.Repeat("33", 32),
	}
}

// TestWeights_SplitSetIsAttestedAndCorroborated is the whole point of carrying
// the part digests instead of discarding them.
//
// Before this, a multi-part weight set advertised NO digest — and since
// HuggingFace caps a file at 50GB, every model above that size is split, so the
// runtime_attested tier structurally could not cover a single frontier-scale
// model. Nothing failed, which is exactly why it survived: the node degraded to
// the same "unverifiable" answer it gives a plain hosted passthrough.
func TestWeights_SplitSetIsAttestedAndCorroborated(t *testing.T) {
	parts := splitParts()
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"m": {Split: true, Verified: true, Parts: parts},
		},
	}
	// The stub publishes all three parts under names that are NOT the local
	// ones — the rename a runtime performs on download is why the compare is
	// content-addressed at every layer.
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, parts...))

	digest, trust, registry, reason, unverifiable := deepDigest(t, srv, "m")
	if unverifiable {
		t.Fatalf("split set is still unverifiable (reason %q) — the parts bought nothing", reason)
	}
	want, err := config.ComputeSplitWeightsDigest(parts)
	if err != nil {
		t.Fatalf("ComputeSplitWeightsDigest: %v", err)
	}
	if digest != want {
		t.Errorf("digest = %q, want the composite %q", digest, want)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustRuntimeAttested)
	}
	// Corroboration must run on the PARTS. The composite is minted here and
	// published by no registry, so a lookup keyed on it would answer mismatch
	// for every honest split model — an accusation manufactured by our own
	// digest scheme.
	if registry != config.WeightsRegistryMatched {
		t.Errorf("registry = %q, want %q — the repo publishes every part", registry, config.WeightsRegistryMatched)
	}
}

// A composite must not be corroborated on a majority: two of three parts
// published describes weights this repo does not contain, and "matched" there
// would corroborate a model nobody published.
func TestWeights_SplitSetNeedsEveryPartPublished(t *testing.T) {
	parts := splitParts()
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"m": {Split: true, Verified: true, Parts: parts},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, parts[0], parts[1]))

	digest, _, registry, _, unverifiable := deepDigest(t, srv, "m")
	if unverifiable || digest == "" {
		t.Fatal("corroboration does not gate the digest; it must still be advertised")
	}
	if registry != config.WeightsRegistryMismatch {
		t.Errorf("registry = %q, want %q — one part is absent from a COMPLETE listing",
			registry, config.WeightsRegistryMismatch)
	}
}

// The digest is a function of the SET of part contents and nothing else, so two
// operators whose runtimes enumerate the same parts in a different order — or
// under different local filenames, which never enter it — must agree.
//
// This is the property the scheme exists for: SPEC § 3c reads two distinct
// digests for one model as `weights_mismatch`, so an order-dependent composite
// would make honest peers accuse each other.
func TestWeights_SplitDigestIsOrderIndependent(t *testing.T) {
	parts := splitParts()
	forward, err := config.ComputeSplitWeightsDigest(parts)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	backward, err := config.ComputeSplitWeightsDigest([]string{parts[2], parts[1], parts[0]})
	if err != nil {
		t.Fatalf("reversed: %v", err)
	}
	if forward != backward {
		t.Errorf("order changed the digest: %q vs %q", forward, backward)
	}
	// ...and it must not collide with any single part, or a split model and a
	// lone file would read as the same weights.
	for _, p := range parts {
		if forward == p {
			t.Errorf("composite equals part %q", p)
		}
	}
}

// THE PROPERTY THE v1→v2 SCHEME BUMP WAS MADE FOR: an operator who declares a
// split set's parts as `weights.files` and an operator whose runtime reports
// those same parts arrive at the SAME digest, so the declaration is corroborated
// rather than contradicted.
//
// Under v1 the declared side folded each file's path and size into a manifest
// while the runtime side could only fold contents — runtimes rename on download
// — so the two disagreed on identical bytes. reconcileWithRuntime had to skip
// split reports outright to avoid reporting a conflict against an operator who
// had declared exactly what their runtime loaded, and § 3c's cross-operator rule
// still read the two published values as `weights_mismatch`.
func TestWeights_DeclaredPartsAgreeWithTheRuntimeSplitReport(t *testing.T) {
	dir := t.TempDir()
	var files, parts []string
	for _, body := range []string{"part one", "part two", "part three"} {
		p := filepath.Join(dir, strings.ReplaceAll(body, " ", "-")+".gguf")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
		// The runtime reports these under WHOLLY DIFFERENT local names, which
		// is the case the content-only fold exists to survive.
		d, err := config.ComputeWeightsDigest("", []string{p})
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, d)
	}

	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Files: files}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		integrity: map[string]llm.ModelWeightsIntegrity{
			"m": {Split: true, Verified: true, Parts: parts},
		},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, parts...))

	if declarationConflict(t, srv, "m") {
		t.Error("a declared file list and a runtime split report of the SAME bytes were " +
			"reported as a conflict; the two producers share one fold and must agree")
	}
	want, err := config.ComputeSplitWeightsDigest(parts)
	if err != nil {
		t.Fatal(err)
	}
	digest, trust, registry, _, _ := deepDigest(t, srv, "m")
	if digest != want {
		t.Errorf("digest = %q, want the shared fold %q", digest, want)
	}
	// Agreement PROMOTES: the declaration is now corroborated by the operator's
	// own runtime, which is more than either tier claims alone.
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q — the runtime confirmed the declaration",
			trust, config.WeightsTrustRuntimeAttested)
	}
	// ...and corroboration still asks about the parts, not the fold.
	if registry != config.WeightsRegistryMatched {
		t.Errorf("registry = %q, want %q", registry, config.WeightsRegistryMatched)
	}
}

// A declared MULTI-FILE set is corroborated by its parts too, not by the fold.
// The fold is minted here and published by no repository, so looking it up
// answered `mismatch` against every honest multi-file operator — a false
// accusation the split work made structurally identical and therefore visible.
func TestWeights_DeclaredMultiFileSetIsCorroboratedByItsParts(t *testing.T) {
	dir := t.TempDir()
	var files, parts []string
	for _, body := range []string{"shard one", "shard two"} {
		p := filepath.Join(dir, strings.ReplaceAll(body, " ", "-")+".safetensors")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		files = append(files, p)
		d, err := config.ComputeWeightsDigest("", []string{p})
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, d)
	}
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo", Weights: &config.WeightsConfig{Files: files}},
	})
	provider := &attestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
	}
	srv := weightsTestServer(t, cfg, provider, hfTreeStub(t, parts...))

	digest, trust, registry, _, _ := deepDigest(t, srv, "m")
	if digest == "" {
		t.Fatal("no digest for a declared file set")
	}
	if trust != config.WeightsTrustOperatorDeclared {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustOperatorDeclared)
	}
	if registry != config.WeightsRegistryMatched {
		t.Errorf("registry = %q, want %q — the repo publishes both shards; the FOLD is "+
			"ours and appears in no repository, so looking it up would accuse an honest "+
			"operator of a mismatch", registry, config.WeightsRegistryMatched)
	}
}
