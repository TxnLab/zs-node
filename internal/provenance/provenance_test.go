/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package provenance

import (
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in       string
		wantRepo string
		wantOK   bool
	}{
		{"hf:Qwen/Qwen2.5-7B-Instruct", "Qwen/Qwen2.5-7B-Instruct", true},
		{"hf:Qwen/Qwen2.5-7B@abc123", "Qwen/Qwen2.5-7B", true}, // revision stripped
		{"  hf:meta-llama/Llama-3.1-8B  ", "meta-llama/Llama-3.1-8B", true},
		{"hf:org/model@", "org/model", true}, // trailing @ with no rev
		// rejects
		{"", "", false},
		{"Qwen/Qwen2.5-7B", "", false},  // no hf: scheme
		{"hf:qwen2.5-7b", "", false},    // no org/model slash
		{"hf:/model", "", false},        // empty org
		{"hf:org/", "", false},          // empty model
		{"hf:org/sub/model", "", false}, // extra slash
		{"oci:org/model", "", false},    // unknown scheme
	}
	for _, c := range cases {
		repo, ok := ParseRef(c.in)
		if ok != c.wantOK || repo != c.wantRepo {
			t.Errorf("ParseRef(%q) = (%q,%v), want (%q,%v)", c.in, repo, ok, c.wantRepo, c.wantOK)
		}
	}
}

func TestFrontier(t *testing.T) {
	// Case-insensitive alias resolution to a canonical id.
	if c, ok := Frontier("GPT-4o"); !ok || c != "openai/gpt-4o" {
		t.Errorf("Frontier(GPT-4o) = (%q,%v), want (openai/gpt-4o,true)", c, ok)
	}
	if c, ok := Frontier("gpt4o"); !ok || c != "openai/gpt-4o" {
		t.Errorf("Frontier(gpt4o) alias = (%q,%v), want (openai/gpt-4o,true)", c, ok)
	}
	if _, ok := Frontier("some-random-local-model"); ok {
		t.Errorf("Frontier(unknown) should not be whitelisted")
	}
	// Z.ai's GLM family whitelists the same way as the other closed-facing
	// vendors — no HF source pointer, the wire id alone is the identity.
	if c, ok := Frontier("GLM-4.5V"); !ok || c != "zai/glm-4.5v" {
		t.Errorf("Frontier(GLM-4.5V) = (%q,%v), want (zai/glm-4.5v,true)", c, ok)
	}
	if c, ok := Frontier("glm-5.2"); !ok || c != "zai/glm-5.2" {
		t.Errorf("Frontier(glm-5.2) = (%q,%v), want (zai/glm-5.2,true)", c, ok)
	}
	// Moonshot's Kimi family whitelists the same way — canonical org is the
	// HF org slug (moonshotai), and the point-release id is preserved.
	if c, ok := Frontier("kimi-k3"); !ok || c != "moonshotai/kimi-k3" {
		t.Errorf("Frontier(kimi-k3) = (%q,%v), want (moonshotai/kimi-k3,true)", c, ok)
	}
	if c, ok := Frontier("Kimi-K2.7-Code"); !ok || c != "moonshotai/kimi-k2.7-code" {
		t.Errorf("Frontier(Kimi-K2.7-Code) = (%q,%v), want (moonshotai/kimi-k2.7-code,true)", c, ok)
	}
	// xAI's Grok family whitelists the same way — closed-weights, no HF repo,
	// so the wire id alone is the identity. Aliases fold onto the base family.
	if c, ok := Frontier("Grok-4.5"); !ok || c != "xai/grok-4.5" {
		t.Errorf("Frontier(Grok-4.5) = (%q,%v), want (xai/grok-4.5,true)", c, ok)
	}
	if c, ok := Frontier("grok-4-0709"); !ok || c != "xai/grok-4" {
		t.Errorf("Frontier(grok-4-0709) = (%q,%v), want (xai/grok-4,true)", c, ok)
	}
}

func TestFrontierRepo(t *testing.T) {
	// Whitelisted open-weights GLMs return their real public HF repo
	// (case-insensitively) — this is what the node advertises as `source` so a
	// hosted-API spelling clusters with a self-hosted / passthrough operator.
	if r, ok := FrontierRepo("glm-5.2"); !ok || r != "zai-org/GLM-5.2" {
		t.Errorf("FrontierRepo(glm-5.2) = (%q,%v), want (zai-org/GLM-5.2,true)", r, ok)
	}
	if r, ok := FrontierRepo("GLM-4.5"); !ok || r != "zai-org/GLM-4.5" {
		t.Errorf("FrontierRepo(GLM-4.5) = (%q,%v), want (zai-org/GLM-4.5,true)", r, ok)
	}
	// Kimi's repos are mixed-case on the Hub ("moonshotai/Kimi-K2.6"); the
	// lowercase spelling only reaches them via a case-redirect, so the map must
	// carry the real one.
	if r, ok := FrontierRepo("kimi-k2.6"); !ok || r != "moonshotai/Kimi-K2.6" {
		t.Errorf("FrontierRepo(kimi-k2.6) = (%q,%v), want (moonshotai/Kimi-K2.6,true)", r, ok)
	}
	// Fully-closed vendors have NO public repo — they must stay sourceless.
	for _, id := range []string{"gpt-4o", "claude-opus-4-8", "gemini-2.5-pro", "grok-4"} {
		if r, ok := FrontierRepo(id); ok {
			t.Errorf("FrontierRepo(%q) = (%q,true), want (\"\",false) — closed vendor has no HF repo", id, r)
		}
	}
	// A whitelisted GLM variant with no public open-weights repo (hosted-only)
	// is absent from the repo map even though it IS on the frontier whitelist.
	if r, ok := FrontierRepo("glm-4-flash"); ok {
		t.Errorf("FrontierRepo(glm-4-flash) = (%q,true), want (\"\",false) — hosted-only, no public repo", r)
	}
	// Not whitelisted at all.
	if _, ok := FrontierRepo("some-random-local-model"); ok {
		t.Errorf("FrontierRepo(unknown) should return false")
	}
}

// TestFrontierHFRepoInvariants guards the curated repo map itself. Every entry
// is written into ModelConfig.Source at load (config.applyFrontierHFSources),
// which runs BEFORE validate() — so a malformed value doesn't fail here, it
// fails an operator's boot with a "zs.models[...].source is malformed" error
// naming a field they never wrote.
func TestFrontierHFRepoInvariants(t *testing.T) {
	for id, repo := range frontierHFRepo {
		// The map keys are looked up lowercased (FrontierRepo folds case), so a
		// mixed-case key would simply never match.
		if id != strings.ToLower(id) {
			t.Errorf("frontierHFRepo key %q must be lowercase — lookups fold case and would never hit it", id)
		}
		// Only whitelisted ids belong here: the map is the "…and its weights are
		// also public" annotation on the frontier list, not a second gate path.
		if _, whitelisted := frontier[id]; !whitelisted {
			t.Errorf("frontierHFRepo[%q] has no frontier whitelist entry — add it to frontier or drop it here", id)
		}
		// A typo'd repo becomes a hard startup error for every operator serving
		// the model, so reject it at build time instead.
		if !IsWellFormedRef(RefPrefix + repo) {
			t.Errorf("frontierHFRepo[%q] = %q is not a well-formed org/model repo", id, repo)
		}
		// The frontier canonical is a vendor pseudo-id ("zai/glm-4.6"), not a Hub
		// repo. They matched when the Kimi entries were pasted out of that column,
		// which shipped repo ids that only resolve via a case-redirect.
		if repo == frontier[id] {
			t.Errorf("frontierHFRepo[%q] = %q is the frontier canonical id, not a HuggingFace repo — look the real repo up on the Hub", id, repo)
		}
	}
}

// TestFrontierVendorPrefix covers the org-qualified spellings operators
// actually type (OpenRouter "x-ai/…", Vertex "google/…", z.ai's OpenRouter org
// "z-ai/…"). Each must fold onto the same canonical / repo as its bare form so
// two operators spelling a closed model differently resolve to one identity.
func TestFrontierVendorPrefix(t *testing.T) {
	// Closed-weights, org-qualified → same canonical as the bare id.
	for _, tc := range []struct{ id, want string }{
		{"x-ai/grok-4.5", "xai/grok-4.5"},
		{"xai/grok-4.5", "xai/grok-4.5"},
		{"X-AI/Grok-4.5", "xai/grok-4.5"}, // case-folded
		{"x-ai/grok-4.5-latest", "xai/grok-4.5"},
		{"openai/gpt-5.2", "openai/gpt-5.2"},
		{"anthropic/claude-opus-4-8", "anthropic/claude-opus-4-8"},
		{"google/gemini-2.5-pro", "google/gemini-2.5-pro"},
		{"google/gemini-3.1-pro-preview", "google/gemini-3.1-pro"},
		{"z-ai/glm-4.6", "zai/glm-4.6"},
	} {
		if c, ok := Frontier(tc.id); !ok || c != tc.want {
			t.Errorf("Frontier(%q) = (%q,%v), want (%q,true)", tc.id, c, ok, tc.want)
		}
	}
	// An org-qualified OPEN-weights frontier id resolves its real repo through
	// the same prefix strip, so an OpenRouter "z-ai/glm-5.2" still clusters with
	// a self-hosted "zai-org/GLM-5.2".
	if r, ok := FrontierRepo("z-ai/glm-5.2"); !ok || r != "zai-org/GLM-5.2" {
		t.Errorf("FrontierRepo(z-ai/glm-5.2) = (%q,%v), want (zai-org/GLM-5.2,true)", r, ok)
	}
	// A REAL HuggingFace "org/repo" id whose org is NOT a routing-vendor prefix
	// must not be misread as a frontier id — it stays sourceable open weights.
	for _, id := range []string{
		"zai-org/GLM-5.2",      // the actual HF org, must NOT strip to glm-5.2
		"meta-llama/Llama-3.1", // ordinary open-weights repo
		"someorg/grok-4.5",     // an unknown org's finetune, not the vendor's
	} {
		if _, ok := Frontier(id); ok {
			t.Errorf("Frontier(%q) should NOT be whitelisted — its org is not a routing-vendor prefix", id)
		}
	}
	// The vendor strip only fires when the BARE segment is itself a frontier id;
	// a vendor prefix on a non-frontier model stays unwhitelisted (so it falls
	// through to source inference on its real repo).
	if _, ok := Frontier("openai/gpt-oss-120b"); ok {
		t.Errorf("Frontier(openai/gpt-oss-120b) should NOT be whitelisted — gpt-oss is open weights, not a frontier id")
	}
}

func TestGate(t *testing.T) {
	// Passes on a well-formed ref, returning the repo as the canonical key.
	if k, ok := Gate("local-alias-name", "hf:Qwen/Qwen2.5-7B-Instruct"); !ok || k != "Qwen/Qwen2.5-7B-Instruct" {
		t.Errorf("Gate(ref) = (%q,%v), want (Qwen/Qwen2.5-7B-Instruct,true)", k, ok)
	}
	// Passes on a frontier whitelist match (no ref needed), canonical key.
	if k, ok := Gate("gpt-4o", ""); !ok || k != "openai/gpt-4o" {
		t.Errorf("Gate(frontier) = (%q,%v), want (openai/gpt-4o,true)", k, ok)
	}
	// A well-formed ref wins over the id even if the id is also whitelisted.
	if k, ok := Gate("gpt-4o", "hf:org/model"); !ok || k != "org/model" {
		t.Errorf("Gate(ref+frontier) = (%q,%v), want (org/model,true)", k, ok)
	}
	// Fails when neither a usable ref nor a whitelist entry is present.
	if _, ok := Gate("mystery-model", ""); ok {
		t.Errorf("Gate(no ref, not whitelisted) should fail")
	}
	// A malformed ref does NOT satisfy the gate (and isn't whitelisted).
	if _, ok := Gate("mystery-model", "hf:not-a-repo"); ok {
		t.Errorf("Gate(malformed ref) should fail")
	}
}
