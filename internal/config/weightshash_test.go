/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// goodDigest is a syntactically valid "sha256:<64 hex>" pin for tests.
var goodDigest = "sha256:" + strings.Repeat("ab", 32)

// sha256HexOf returns the bare lowercase hex sha256 of b — the exact string
// `sha256sum` prints (without the "sha256:" prefix), for golden comparison.
func sha256HexOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// writeWeightsFile writes content to dir/name (creating parent dirs) for tests.
func writeWeightsFile(t *testing.T, dir, name string, content []byte) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

// The single-file digest MUST equal `sha256sum file` exactly (with the sha256:
// prefix) so cross-operator compare and HF LFS oid compare share one primitive.
func TestComputeWeightsDigest_SingleFileEqualsSha256Sum(t *testing.T) {
	dir := t.TempDir()
	content := []byte("pretend GGUF weights\x00\x01\x02\xff")
	writeWeightsFile(t, dir, "model.gguf", content)

	got, err := ComputeWeightsDigest(dir, []string{"model.gguf"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if want := "sha256:" + sha256HexOf(content); got != want {
		t.Fatalf("single-file digest\n got %q\nwant %q (== sha256sum)", got, want)
	}
}

// Golden vector: an empty file hashes to the well-known sha256 of "", proving
// the single-file path is plain content sha256 with no domain tag or wrapper.
func TestComputeWeightsDigest_SingleFileEmptyGolden(t *testing.T) {
	dir := t.TempDir()
	writeWeightsFile(t, dir, "empty.gguf", nil)

	got, err := ComputeWeightsDigest(dir, []string{"empty.gguf"})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	const emptyGolden = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got != emptyGolden {
		t.Fatalf("empty-file digest\n got %q\nwant %q (known sha256 of \"\")", got, emptyGolden)
	}
}

// The multi-file manifest digest is "sha256:" + 64 hex and is stable across the
// order paths are passed in (Files are sorted by Path before hashing).
func TestComputeWeightsDigest_ManifestFormatAndOrderIndependent(t *testing.T) {
	dir := t.TempDir()
	writeWeightsFile(t, dir, "model-00001-of-00002.safetensors", []byte("shard one"))
	writeWeightsFile(t, dir, "model-00002-of-00002.safetensors", []byte("shard two longer"))
	writeWeightsFile(t, dir, "config.json", []byte(`{"a":1}`))

	files := []string{
		"model-00001-of-00002.safetensors",
		"model-00002-of-00002.safetensors",
		"config.json",
	}
	got, err := ComputeWeightsDigest(dir, files)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.HasPrefix(got, "sha256:") || len(got) != len("sha256:")+64 {
		t.Fatalf("manifest digest malformed: %q", got)
	}

	// Reverse the path order — the digest must not move.
	reversed := []string{files[2], files[1], files[0]}
	got2, err := ComputeWeightsDigest(dir, reversed)
	if err != nil {
		t.Fatalf("unexpected err (reversed): %v", err)
	}
	if got != got2 {
		t.Fatalf("manifest digest changed with path order:\n  %s\n  %s", got, got2)
	}
}

// The manifest digest flips on a content (byte) change, on a name (path) change,
// and differs from the single-file fast path — the properties cross-operator
// mismatch detection relies on.
func TestComputeWeightsDigest_ManifestFlipsOnChange(t *testing.T) {
	base := func() (string, string) {
		dir := t.TempDir()
		writeWeightsFile(t, dir, "a.safetensors", []byte("alpha"))
		writeWeightsFile(t, dir, "b.safetensors", []byte("beta"))
		d, err := ComputeWeightsDigest(dir, []string{"a.safetensors", "b.safetensors"})
		if err != nil {
			t.Fatalf("base digest err: %v", err)
		}
		return dir, d
	}
	_, baseDigest := base()

	// Byte change in one file → flips (also changes that file's Size).
	{
		dir := t.TempDir()
		writeWeightsFile(t, dir, "a.safetensors", []byte("alphaX"))
		writeWeightsFile(t, dir, "b.safetensors", []byte("beta"))
		d, err := ComputeWeightsDigest(dir, []string{"a.safetensors", "b.safetensors"})
		if err != nil {
			t.Fatalf("byte-change digest err: %v", err)
		}
		if d == baseDigest {
			t.Fatalf("digest unchanged after a byte change")
		}
	}

	// Name (path) change, identical bytes → the SAME digest, and this direction
	// is load-bearing rather than a relaxation. It used to flip, because the v1
	// manifest folded each file's path and size. That made the value
	// install-dependent, and the cost showed up once a serving runtime became a
	// second producer: a runtime reporting a split GGUF knows the parts'
	// contents and nothing trustworthy about their names — it renames on
	// download — so the two minted different digests for identical bytes and
	// § 3c's cross-operator rule read that as `weights_mismatch`. Restoring the
	// flip re-opens exactly that.
	{
		dir := t.TempDir()
		writeWeightsFile(t, dir, "a-renamed.safetensors", []byte("alpha"))
		writeWeightsFile(t, dir, "b.safetensors", []byte("beta"))
		d, err := ComputeWeightsDigest(dir, []string{"a-renamed.safetensors", "b.safetensors"})
		if err != nil {
			t.Fatalf("name-change digest err: %v", err)
		}
		if d != baseDigest {
			t.Fatalf("digest moved on a rename with identical bytes:\n  %s\n  %s\n"+
				"the multi-artifact digest folds CONTENT only, so an operator who renames a "+
				"declared file — or a runtime that renames on download — must still agree "+
				"with every peer serving those bytes", baseDigest, d)
		}
	}

	// A declared file list and a runtime's split report of the SAME bytes must
	// produce the same value. This is the property the v1→v2 scheme bump was
	// made for, and it is asserted across the two entry points rather than
	// inside either, because nothing else can see them diverge.
	{
		dir := t.TempDir()
		writeWeightsFile(t, dir, "a.safetensors", []byte("alpha"))
		writeWeightsFile(t, dir, "b.safetensors", []byte("beta"))
		declared, parts, err := ComputeWeightsDigestParts(dir, []string{"a.safetensors", "b.safetensors"})
		if err != nil {
			t.Fatalf("declared digest err: %v", err)
		}
		reported, err := ComputeSplitWeightsDigest(parts)
		if err != nil {
			t.Fatalf("split digest err: %v", err)
		}
		if declared != reported {
			t.Errorf("a declared file list and a runtime part report disagree on identical bytes:\n"+
				"  declared %s\n  reported %s\nthe two producers must share one fold", declared, reported)
		}
		if declared != baseDigest {
			t.Errorf("declared digest = %s, want %s", declared, baseDigest)
		}
	}
}

// A missing file returns ("", err) with no panic — callers degrade to
// "unverifiable" rather than failing startup.
func TestComputeWeightsDigest_MissingFile(t *testing.T) {
	dir := t.TempDir()
	writeWeightsFile(t, dir, "present.safetensors", []byte("x"))

	if got, err := ComputeWeightsDigest(dir, []string{"present.safetensors", "absent.safetensors"}); err == nil {
		t.Fatalf("want error for missing file, got digest %q", got)
	}
	// Single-file missing path too.
	if got, err := ComputeWeightsDigest(dir, []string{"nope.gguf"}); err == nil {
		t.Fatalf("want error for missing single file, got digest %q", got)
	}
}

// An empty path set returns ("", err) — nothing to hash.
func TestComputeWeightsDigest_NoPaths(t *testing.T) {
	if got, err := ComputeWeightsDigest(t.TempDir(), nil); err == nil {
		t.Fatalf("want error for empty path set, got digest %q", got)
	}
}

func TestIsWellFormedDigest(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"sha256:" + strings.Repeat("a", 64), true},
		{"sha256:" + strings.Repeat("0", 64), true},
		{"sha256:" + strings.Repeat("A", 64), false}, // uppercase hex not allowed
		{"sha256:" + strings.Repeat("a", 63), false}, // too short
		{"sha256:" + strings.Repeat("a", 65), false}, // too long
		{strings.Repeat("a", 64), false},             // no prefix
		{"sha256:", false},                           // empty hex
		{"", false},                                  // empty
		{"md5:" + strings.Repeat("a", 64), false},    // wrong scheme
		{"sha256:" + strings.Repeat("g", 64), false}, // non-hex char
	}
	for _, c := range cases {
		if got := IsWellFormedDigest(c.in); got != c.want {
			t.Errorf("IsWellFormedDigest(%q) = %v, want %v", c.in, got, c.want)
		}
	}
}

// WeightsSourceFor: an explicit digest pin is advertised verbatim, wins over a
// declared file set, requires no I/O, and is verifiable — at the weakest trust
// tier (operator_pinned), since nothing was actually hashed.
func TestWeightsSourceFor_DigestPinWins(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "local"
	cfg.LLM.Local.Models = []LocalModelConfig{{ID: "m", ModelPath: "/weights/m.gguf"}}
	cfg.Zs.Models["m"] = ModelConfig{Weights: &WeightsConfig{
		Digest: goodDigest,
		Files:  []string{"ignored.gguf"},
	}}
	got := cfg.WeightsSourceFor("m")
	if got.PinnedDigest != goodDigest {
		t.Fatalf("want pinned digest %q, got %+v", goodDigest, got)
	}
	if len(got.Files) != 0 {
		t.Fatalf("pinned digest must skip Files, got %v", got.Files)
	}
	if got.Unverifiable {
		t.Fatalf("pinned digest must be verifiable, got %+v", got)
	}
	if got.Trust != WeightsTrustOperatorPinned {
		t.Fatalf("want trust %q, got %q", WeightsTrustOperatorPinned, got.Trust)
	}
}

// WeightsSourceFor: a declared file set on a remote provider is still hashed
// (operator opt-in wins over the no_local_weights default), at the middle trust
// tier (operator_declared) — the node hashes real bytes but has no supervisory
// tie to what's actually serving requests.
func TestWeightsSourceFor_DeclaredFilesOptInOverRemote(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "openai_passthrough"
	cfg.Zs.Models["m"] = ModelConfig{Weights: &WeightsConfig{
		Root:  "/w",
		Files: []string{"a.safetensors", "b.safetensors"},
	}}
	got := cfg.WeightsSourceFor("m")
	if got.Unverifiable || got.Root != "/w" || len(got.Files) != 2 {
		t.Fatalf("want declared files hashed, got %+v", got)
	}
	if got.Trust != WeightsTrustOperatorDeclared {
		t.Fatalf("want trust %q, got %q", WeightsTrustOperatorDeclared, got.Trust)
	}
}

// WeightsSourceFor: provider:local with no declared weights falls back to the
// supervised GGUF at llm.local.models[].model_path, at the strongest trust tier
// (node_supervised) — the node itself constructed the exec argv that loaded it.
func TestWeightsSourceFor_LocalFallbackToModelPath(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "local"
	cfg.LLM.Local.Models = []LocalModelConfig{{ID: "m", ModelPath: "/weights/m.gguf"}}
	cfg.Zs.Models["m"] = ModelConfig{} // no weights block
	got := cfg.WeightsSourceFor("m")
	if got.Unverifiable || len(got.Files) != 1 || got.Files[0] != "/weights/m.gguf" {
		t.Fatalf("want local model_path fallback, got %+v", got)
	}
	if got.Trust != WeightsTrustNodeSupervised {
		t.Fatalf("want trust %q, got %q", WeightsTrustNodeSupervised, got.Trust)
	}
}

// WeightsSourceFor: an unverifiable source carries no trust tier — there's no
// digest to have provenance about.
func TestWeightsSourceFor_UnverifiableHasNoTrust(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "openai_passthrough"
	cfg.Zs.Models["m"] = ModelConfig{}
	got := cfg.WeightsSourceFor("m")
	if !got.Unverifiable {
		t.Fatalf("want unverifiable, got %+v", got)
	}
	if got.Trust != "" {
		t.Fatalf("unverifiable source must carry no trust tier, got %q", got.Trust)
	}
}

// WeightsSourceFor: a remote/HTTP provider with no opt-in is unverifiable
// (no_local_weights). (The public reference is ModelConfig.Source on the wire,
// not a weights-specific field.)
func TestWeightsSourceFor_RemoteUnverifiable(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "openai_passthrough"
	cfg.Zs.Models["m"] = ModelConfig{} // no weights, remote provider
	got := cfg.WeightsSourceFor("m")
	if !got.Unverifiable || got.Reason != WeightsReasonNoLocalWeights {
		t.Fatalf("want no_local_weights, got %+v", got)
	}
}

// WeightsSourceFor: an image-route model is unverifiable (image_model) in v1.
func TestWeightsSourceFor_ImageModelUnverifiable(t *testing.T) {
	cfg := defaults()
	cfg.LLM.Provider = "openai_passthrough"
	rate := 0.10
	cfg.Zs.Models["sdxl"] = ModelConfig{Image: &ImageConfig{Backend: "comfyui", Rate: &rate, MaxN: 1}}
	got := cfg.WeightsSourceFor("sdxl")
	if !got.Unverifiable || got.Reason != WeightsReasonImageModel {
		t.Fatalf("want image_model, got %+v", got)
	}
}

// weightsConfigYAML builds a minimal loadable node config whose single chat
// model carries the given (already-indented) weights block.
func weightsConfigYAML(weightsBlock string) string {
	return `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    qwen2.5-7b:
      source: "hf:Qwen/Qwen2.5-7B"
      pricing:
        input_rate: 0.10
        output_rate: 0.20
` + weightsBlock + `
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`
}

func loadWeightsYAML(t *testing.T, weightsBlock string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(weightsConfigYAML(weightsBlock)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// A malformed weights.digest pin is a hard startup error.
func TestValidate_RejectsMalformedWeightsDigest(t *testing.T) {
	_, err := loadWeightsYAML(t, "      weights:\n        digest: \"sha256:nothex\"")
	if err == nil || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("want malformed-digest error, got %v", err)
	}
}

// A well-formed digest pin loads fine.
func TestValidate_AcceptsDigestPin(t *testing.T) {
	cfg, err := loadWeightsYAML(t, "      weights:\n        digest: \""+goodDigest+"\"")
	if err != nil {
		t.Fatalf("valid digest pin should load: %v", err)
	}
	w, ok := cfg.Zs.WeightsFor("qwen2.5-7b")
	if !ok || w.Digest != goodDigest {
		t.Fatalf("WeightsFor did not round-trip the digest: %+v ok=%v", w, ok)
	}
}

// Missing weight files must NOT fail startup — the digest is advisory and
// degrades to "unverifiable" at advertise time, never blocking boot.
func TestValidate_MissingWeightFilesDoesNotFailStartup(t *testing.T) {
	block := "      weights:\n" +
		"        files:\n" +
		"          - \"/nonexistent/model.safetensors\""
	cfg, err := loadWeightsYAML(t, block)
	if err != nil {
		t.Fatalf("missing weight files must not fail startup: %v", err)
	}
	w, ok := cfg.Zs.WeightsFor("qwen2.5-7b")
	if !ok || len(w.Files) != 1 {
		t.Fatalf("weights block did not round-trip: %+v ok=%v", w, ok)
	}
}

// GOLDEN VECTOR for the split composite: a literal, computed OUTSIDE this
// package, so the preimage itself is pinned rather than merely its properties.
//
// It exists because every other assertion here derives its expectation by
// calling the function under test, which makes the preimage a self-referential
// constant — an adversary replaced the domain tag AND the separator (reverting
// to the shape the dstack probe originally proposed) and the whole module
// stayed green. That is not a cosmetic defect: this value is a CROSS-OPERATOR
// consensus field, so a one-character preimage edit silently splits released
// nodes into two camps advertising different digests for identical bytes,
// which SPEC § 3c reads as `weights_mismatch` and demotes. The single-file path
// has had this since day one (emptyGolden, above); the composite needed the
// same.
//
// Reproduce with:
//
//	python3 -c 'import hashlib; a="sha256:"+"11"*32; b="sha256:"+"22"*32; \
//	  print(hashlib.sha256(b"zs-weights-digest-v2\x00"+"\n".join(sorted([a,b])).encode()).hexdigest())'
func TestComputeSplitWeightsDigest_Golden(t *testing.T) {
	got, err := ComputeSplitWeightsDigest([]string{
		"sha256:" + strings.Repeat("11", 32),
		"sha256:" + strings.Repeat("22", 32),
	})
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	const golden = "sha256:2a865a7c7fc999f753f77c7c4c55ee33b83501d90d77467f30c1e12a4d5cb347"
	if got != golden {
		t.Fatalf("split composite preimage CHANGED\n got %q\nwant %q\n\n"+
			"This is a cross-operator consensus value. If the change is intentional, every "+
			"node in the fleet must ship it at once or peers will advertise different "+
			"digests for identical weights and demote each other; the domain tag carries a "+
			"version for exactly that reason. If it is not intentional, the preimage "+
			"(domain tag, separator, sort, de-dup, or normalization) has drifted.", got, golden)
	}
}

// The composite over a split set's parts must be a function of the SET of
// contents and nothing else. Anything else in the preimage — the order the
// runtime listed the parts in, or a duplicate it listed twice — makes two
// operators serving byte-identical weights advertise different digests, which
// SPEC § 3c reads as `weights_mismatch`.
func TestComputeSplitWeightsDigest_DependsOnlyOnTheContentSet(t *testing.T) {
	a := "sha256:" + strings.Repeat("11", 32)
	b := "sha256:" + strings.Repeat("22", 32)
	c := "sha256:" + strings.Repeat("33", 32)

	base, err := ComputeSplitWeightsDigest([]string{a, b, c})
	if err != nil {
		t.Fatalf("base: %v", err)
	}
	if !IsWellFormedDigest(base) {
		t.Fatalf("composite %q is not a well-formed digest", base)
	}
	for _, tc := range []struct {
		name  string
		parts []string
	}{
		{"reordered", []string{c, a, b}},
		{"upper-cased", []string{strings.ToUpper(a), b, c}},
		{"whitespace-padded", []string{"  " + a + "\n", b, c}},
		{"a part listed twice", []string{a, b, c, b}},
	} {
		got, err := ComputeSplitWeightsDigest(tc.parts)
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if got != base {
			t.Errorf("%s changed the digest: %q, want %q", tc.name, got, base)
		}
	}

	// ...and it MUST move when the contents actually differ, or the whole
	// mismatch signal is dead. Asserted here rather than trusted: a constant
	// function satisfies every invariant above.
	changed, err := ComputeSplitWeightsDigest([]string{a, b, "sha256:" + strings.Repeat("44", 32)})
	if err != nil {
		t.Fatalf("changed: %v", err)
	}
	if changed == base {
		t.Error("a different part set produced the same digest")
	}
}

// Fewer than two usable parts, or any malformed one, must ERROR rather than
// mint a value. A one-part "split" set is a single file, whose digest is its
// raw sha256 — folding it under the split scheme instead would make two
// operators serving one file disagree because their runtimes described it
// differently. And a composite over the usable subset of a broken set is a
// digest for weights nobody serves.
func TestComputeSplitWeightsDigest_RefusesWhatItCannotReproduce(t *testing.T) {
	a := "sha256:" + strings.Repeat("11", 32)
	b := "sha256:" + strings.Repeat("22", 32)
	for _, tc := range []struct {
		name  string
		parts []string
	}{
		{"no parts", nil},
		{"one part", []string{a}},
		{"one part listed twice is still one part", []string{a, a}},
		{"a malformed part", []string{a, b, "not-a-digest"}},
		{"an empty part", []string{a, ""}},
	} {
		if got, err := ComputeSplitWeightsDigest(tc.parts); err == nil {
			t.Errorf("%s: got %q, want an error", tc.name, got)
		}
	}
}

// The composite must not collide with the single-file digest of any part, or a
// split model and a lone file would advertise as the same weights.
func TestComputeSplitWeightsDigest_DoesNotCollideWithAPart(t *testing.T) {
	parts := []string{"sha256:" + strings.Repeat("11", 32), "sha256:" + strings.Repeat("22", 32)}
	got, err := ComputeSplitWeightsDigest(parts)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range parts {
		if got == p {
			t.Errorf("composite equals part %q", p)
		}
	}
}
