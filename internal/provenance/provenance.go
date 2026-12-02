/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

// Package provenance is the node-side model-identity gate: it answers "does
// this advertised model carry a verifiable identity?" so the same underlying
// model resolves to a common canonical name across operators instead of
// fragmenting under each operator's free-typed wire id.
//
// Two ways a model satisfies the gate (Tier-1, deterministic, no network):
//
//   - It declares a well-formed source pointer
//     `source: hf:org/model[@revision]` (the open-weights case), OR
//   - Its wire id matches a curated FRONTIER whitelist entry (the closed-weights
//     case — gpt/claude/gemini etc. have no HF repo, so the whitelist *is* their
//     provenance and canonicalizes the notorious spelling drift).
//
// A model that satisfies neither has no checkable identity; the hard gate
// (always on — not operator-configurable, see config.ProvenanceConfig) drops it
// from the advertised catalog (and thus unreservable) with a startup WARN.
//
// Gate is intentionally modality-agnostic — a pure identity check. The node
// applies one policy exemption on top of it where modality is known: IMAGE-ROUTE
// models (a ComfyUI workflow, not a single HF repo and not a frontier text LLM)
// bypass the gate entirely (see advertisedModels / warnProvenanceGate in the
// node), so neither identity path needs to apply to them.
//
// TRUST CEILING — this is identity *linkage*, not identity *proof*. A declared
// source is operator-ATTESTED: the operator could point at one repo and
// serve different bytes (a quant, a finetune, or a lie). The HF-resolution step
// (server-side, fail-open, gated-repo-safe) only confirms the repo *exists*, and
// it can't even see gated repos. The real anti-lie enforcement is the weights
// digest (SPEC §3c, ?expand=digest): once the cross-check binding lands, the
// gate tightens to require weights_digest == the ref's published weights, so an
// operator can no longer declare a ref it does not serve. Until then this gate
// only guarantees *a* claimed identity is present and well-formed — never that
// it is true. Stays advisory in routing: the wire `model` string remains the
// opaque routing/billing/signing key; provenance only gates *advertising* and
// drives client grouping/display.
package provenance

import "strings"

// RefPrefix is the scheme marker on a HuggingFace source pointer. Only HF refs
// are recognized today; a future scheme (e.g. "oci:") would extend ParseRef.
const RefPrefix = "hf:"

// ParseRef validates a source pointer and returns its canonical "org/model" repo
// id (revision stripped) when well-formed. Accepts "hf:org/model" and
// "hf:org/model@revision"; rejects anything that isn't a single org/model pair
// (empty halves, missing/extra slash, bare id with no org). The returned repo is
// the grouping key — two operators declaring the same source (any revision) cluster.
//
// ok=false means "not a usable source pointer" — the caller treats it as no
// source at all (for validation: a malformed declared source is a hard config
// error; for the gate: it does not satisfy Tier-1).
func ParseRef(source string) (repo string, ok bool) {
	s := strings.TrimSpace(source)
	if s == "" {
		return "", false
	}
	rest, hadPrefix := strings.CutPrefix(s, RefPrefix)
	if !hadPrefix {
		return "", false
	}
	// Drop an optional @revision — grouping is by repo, not pinned commit.
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		rest = rest[:i]
	}
	org, model, hasSlash := strings.Cut(rest, "/")
	if !hasSlash || org == "" || model == "" || strings.Contains(model, "/") {
		return "", false
	}
	return org + "/" + model, true
}

// IsWellFormedRef reports whether a source pointer parses as a usable HF ref.
func IsWellFormedRef(source string) bool {
	_, ok := ParseRef(source)
	return ok
}

// frontier maps known closed-weights model ids (and their common aliases,
// lowercased) to a single canonical id, so an operator may advertise any
// accepted spelling and still pass the gate + cluster with peers. These models
// have no public HF repo, so the whitelist IS their provenance. Curated and
// intentionally small — the frontier set is slow-moving; extend deliberately.
//
// NOTE (starter list): seed the obvious families; the maintenance home and
// update cadence are still unsettled.
var frontier = map[string]string{
	// OpenAI — GPT-4 / o-series
	"gpt-4o":       "openai/gpt-4o",
	"gpt4o":        "openai/gpt-4o",
	"gpt-4o-mini":  "openai/gpt-4o-mini",
	"gpt-4.1":      "openai/gpt-4.1",
	"gpt-4.1-mini": "openai/gpt-4.1-mini",
	"o3":           "openai/o3",
	"o3-mini":      "openai/o3-mini",
	"o3-pro":       "openai/o3-pro",
	"o4-mini":      "openai/o4-mini",
	// OpenAI — GPT-5 generation (incl. point releases)
	"gpt-5":        "openai/gpt-5",
	"gpt-5-mini":   "openai/gpt-5-mini",
	"gpt-5-nano":   "openai/gpt-5-nano",
	"gpt-5-pro":    "openai/gpt-5-pro",
	"gpt-5.1":      "openai/gpt-5.1",
	"gpt-5.2":      "openai/gpt-5.2",
	"gpt-5.2-pro":  "openai/gpt-5.2-pro",
	"gpt-5.4":      "openai/gpt-5.4",
	"gpt-5.4-mini": "openai/gpt-5.4-mini",
	"gpt-5.4-nano": "openai/gpt-5.4-nano",
	"gpt-5.4-pro":  "openai/gpt-5.4-pro",
	"gpt-5.5":      "openai/gpt-5.5",
	"gpt-5.5-pro":  "openai/gpt-5.5-pro",
	// Anthropic — Claude 4.x / 5 (hyphen is the real API id)
	"claude-opus-4":     "anthropic/claude-opus-4",
	"claude-opus-4-1":   "anthropic/claude-opus-4-1",
	"claude-opus-4-5":   "anthropic/claude-opus-4-5",
	"claude-opus-4-6":   "anthropic/claude-opus-4-6",
	"claude-opus-4-7":   "anthropic/claude-opus-4-7",
	"claude-opus-4-8":   "anthropic/claude-opus-4-8",
	"claude-opus-5":     "anthropic/claude-opus-5",
	"claude-opus-5-5":   "anthropic/claude-opus-5-5",
	"claude-sonnet-4":   "anthropic/claude-sonnet-4",
	"claude-sonnet-4-5": "anthropic/claude-sonnet-4-5",
	"claude-sonnet-4-6": "anthropic/claude-sonnet-4-6",
	"claude-haiku-4-5":  "anthropic/claude-haiku-4-5",
	"claude-fable-5":    "anthropic/claude-fable-5",
	"claude-fable-5-1":  "anthropic/claude-fable-5-1",
	// Google — Gemini 2.5
	"gemini-2.5-pro":        "google/gemini-2.5-pro",
	"gemini-2.5-flash":      "google/gemini-2.5-flash",
	"gemini-2.5-flash-lite": "google/gemini-2.5-flash-lite",
	// Google — Gemini 3 (current preview wire ids canonicalize to the bare family id)
	"gemini-3-flash-preview": "google/gemini-3-flash",
	"gemini-3.1-pro-preview": "google/gemini-3.1-pro",
	"gemini-3.1-flash-lite":  "google/gemini-3.1-flash-lite",
	"gemini-3.5-flash":       "google/gemini-3.5-flash",
	"gemini-3.7-flash":       "google/gemini-3.7-flash",
	"gemini-3.8-flash":       "google/gemini-3.8-flash",
	// Z.ai — GLM family, reached via z.ai's hosted API (openai_passthrough
	// to .../api/paas/v4, see node/AGENTS.md). Operators don't declare a
	// source pointer for this upstream, so — like the other vendors above —
	// the whitelist entry is the identity. Unlike the fully-closed vendors,
	// several GLMs ALSO ship public open weights on HuggingFace; those get a
	// real hf: source advertised via frontierHFRepo below, so a z.ai-hosted
	// spelling aligns with a self-hosted / passthrough operator serving the
	// same HF repo.
	"glm-3-turbo":          "zai/glm-3-turbo",
	"glm-4":                "zai/glm-4",
	"glm-4v":               "zai/glm-4v",
	"glm-4-air":            "zai/glm-4-air",
	"glm-4-airx":           "zai/glm-4-airx",
	"glm-4-flash":          "zai/glm-4-flash",
	"glm-4-long":           "zai/glm-4-long",
	"glm-4.5":              "zai/glm-4.5",
	"glm-4.5-air":          "zai/glm-4.5-air",
	"glm-4.5-flash":        "zai/glm-4.5-flash",
	"glm-4.5v":             "zai/glm-4.5v",
	"glm-4.6":              "zai/glm-4.6",
	"glm-4.7":              "zai/glm-4.7",
	"glm-4.7-flash":        "zai/glm-4.7-flash",
	"glm-5":                "zai/glm-5",
	"glm-5-turbo":          "zai/glm-5-turbo",
	"glm-5.2":              "zai/glm-5.2",
	"glm-5.3":              "zai/glm-5.3",
	"glm-5.3-flash":        "zai/glm-5.3-flash",
	"glm-5.3-flashx":       "zai/glm-5.3-flashx",
	"glm-5.3-flashx-legal": "zai/glm-5.3-flashx-legal",
	// Kimi family
	// https://platform.kimi.ai/docs/api/list-models?playground=open
	"kimi-k2.6":                "moonshotai/kimi-k2.6",
	"kimi-k2.7-code":           "moonshotai/kimi-k2.7-code",
	"kimi-k2.7-code-highspeed": "moonshotai/kimi-k2.7-code-highspeed",
	"kimi-k3":                  "moonshotai/kimi-k3",
	"kimi-k3.1-pro":            "moonshotai/kimi-k3.1-pro",
	"kimi-k3.1-pro-highspeed":  "moonshotai/kimi-k3.1-pro-highspeed",
	// xAI — Grok family, reached via x.ai's hosted API (openai_passthrough to
	// https://api.x.ai/v1, see node/AGENTS.md). Closed-weights, no public HF
	// repo — the wire id alone is the identity, same as the GLM / Kimi vendors
	// above. Aliases fold onto the base family. https://docs.x.ai/developers/models
	"grok-4.7":        "xai/grok-4.7",
	"grok-4.7-latest": "xai/grok-4.7",
	"grok-4.6":        "xai/grok-4.6",
	"grok-4.6-latest": "xai/grok-4.6",
	"grok-4.5":        "xai/grok-4.5",
	"grok-4.5-latest": "xai/grok-4.5",
	"grok-4.3":        "xai/grok-4.3",
	"grok-4.3-latest": "xai/grok-4.3",
	"grok-4":          "xai/grok-4",
	"grok-4-0709":     "xai/grok-4",
	// The 4.20 generation. Reasoning and non-reasoning are DISTINCT models
	// here, not two settings of one, so they get distinct canonicals —
	// unlike grok-4-0709 above, which is a dated snapshot folding onto its
	// family. Verified against GET https://api.x.ai/v1/models on
	// 2026-08-28; every id below was returned by that call.
	"grok-4.20-0309-reasoning":     "xai/grok-4.20-reasoning",
	"grok-4.20-0309-non-reasoning": "xai/grok-4.20-non-reasoning",
	"grok-4.20-multi-agent-0309":   "xai/grok-4.20-multi-agent",
}

// frontierVendorPrefixes are the closed-vendor ROUTING namespaces operators
// commonly prepend to a frontier id — OpenRouter-style ("x-ai/grok-4.5"),
// Vertex-style ("google/gemini-3.1-pro"), z.ai's OpenRouter org ("z-ai/glm-4.6"),
// and each vendor's own canonical org. A slash-qualified id whose org is one of
// these is looked up again by its bare model segment (lookupFrontier), so the
// qualified spelling resolves to the same canonical / repo as the bare one.
//
// Deliberately does NOT include real HuggingFace ORGS that host open weights
// ("zai-org", "meta-llama", "Qwen", …): stripping those would misread a genuine
// "org/repo" HF id as a frontier id. The routing aliases here name closed models
// with no public repo (or, for the moonshotai/glm cases that DO have one,
// FrontierRepo re-derives the exact repo, so the strip is still consistent). New
// frontier entries get org-qualified matching for free — no per-alias map rows.
var frontierVendorPrefixes = map[string]struct{}{
	"openai":     {},
	"anthropic":  {},
	"google":     {},
	"xai":        {},
	"x-ai":       {},
	"zai":        {},
	"z-ai":       {},
	"moonshotai": {},
	"moonshot":   {},
}

// lookupFrontier resolves modelID against m (frontier or frontierHFRepo),
// case-insensitively, accepting both the bare id and a known-vendor-prefixed
// spelling. It tries the whole id first, then — only when the id is
// "org/model" with org in frontierVendorPrefixes — the bare model segment, so
// "x-ai/grok-4.5" folds onto the same entry as "grok-4.5". The org-strip is
// gated on the vendor set so a real HF "org/repo" id never collides with a
// frontier base id.
func lookupFrontier(m map[string]string, modelID string) (string, bool) {
	id := strings.ToLower(strings.TrimSpace(modelID))
	if v, ok := m[id]; ok {
		return v, true
	}
	if org, rest, hasSlash := strings.Cut(id, "/"); hasSlash {
		if _, isVendor := frontierVendorPrefixes[org]; isVendor {
			if v, ok := m[rest]; ok {
				return v, true
			}
		}
	}
	return "", false
}

// Frontier returns the canonical id for a whitelisted closed-weights model and
// whether the id (case-insensitively) is on the list. A whitelisted model needs
// no source pointer — the whitelist entry is its provenance. An org-qualified
// spelling under a known vendor prefix ("x-ai/grok-4.5", "google/gemini-2.5-pro")
// resolves to the same canonical as its bare form (see lookupFrontier).
func Frontier(modelID string) (canonical string, whitelisted bool) {
	return lookupFrontier(frontier, modelID)
}

// frontierHFRepo maps whitelisted ids whose weights are ALSO public on
// HuggingFace to their real "org/model" repo. The node advertises this as the
// model's `source` (hf:<repo>) so a hosted-API spelling (e.g. z.ai's "glm-5.2")
// aligns with a self-hosted / passthrough operator serving the same repo (e.g.
// "zai-org/GLM-5.2") and the two cluster as one model client-side.
//
// CURATED — only ids with a genuine public repo belong here; fully closed
// vendors (gpt/claude/gemini/grok) MUST be omitted (they have no HF repo and
// stay sourceless), and so must hosted-only variants whose weights were never
// published (glm-4.5-flash, glm-5-turbo — both 404 on the Hub). Re-check before
// citing that list: it ages. kimi-k3 was in it until Moonshot published the
// weights, and it is now a legitimate entry below.
// Values are the repo id EXACTLY as the Hub spells it: verify a new entry
// resolves (`GET https://huggingface.co/api/models/<repo>` → 200, not a 307
// case-redirect) before adding it. Do NOT copy the canonical value out of the
// `frontier` map above — those are vendor pseudo-ids ("zai/glm-4.6"), not repos,
// and TestFrontierHFRepoInvariants rejects the paste. Cross-operator grouping
// compares case-insensitively, so a wrong case still groups; it just surfaces a
// repo name that doesn't exist on the Hub in the client's merged-row label.
//
// The source this mints is operator-ATTESTED like any other (see the package
// TRUST CEILING): the node cannot know that z.ai's hosted "glm-5.2" serves the
// public repo's bytes rather than a private quant or finetune. When the weights
// digest cross-check binding lands, a hosted model has no digest to satisfy it —
// so that tightening has to keep the whitelist path open for these ids rather
// than treating the minted source as a claim to verify.
var frontierHFRepo = map[string]string{
	"kimi-k2.6":      "moonshotai/Kimi-K2.6",
	"kimi-k2.7-code": "moonshotai/Kimi-K2.7-Code",
	"kimi-k3":        "moonshotai/Kimi-K3",
	//
	"glm-4.5":       "zai-org/GLM-4.5",
	"glm-4.5-air":   "zai-org/GLM-4.5-Air",
	"glm-4.5v":      "zai-org/GLM-4.5V",
	"glm-4.6":       "zai-org/GLM-4.6",
	"glm-4.7":       "zai-org/GLM-4.7",
	"glm-4.7-flash": "zai-org/GLM-4.7-Flash",
	"glm-5":         "zai-org/GLM-5",
	"glm-5.2":       "zai-org/GLM-5.2",
}

// FrontierRepo returns the real HuggingFace repo for a whitelisted open-weights
// model (case-insensitively), and whether one is registered. Closed-weights
// frontier ids return ("", false) — they have no HF repo and stay sourceless.
// Like Frontier, an org-qualified spelling under a known vendor prefix
// ("z-ai/glm-4.6") resolves to the same repo as its bare form, so a hosted
// OpenRouter spelling still clusters with a self-hosted "zai-org/GLM-4.6".
func FrontierRepo(modelID string) (repo string, ok bool) {
	return lookupFrontier(frontierHFRepo, modelID)
}

// Gate is the Tier-1 decision for one advertised model. It passes when the model
// declares a well-formed source OR is on the frontier whitelist, and returns
// the canonical identity key for cross-operator grouping:
//   - source present  → its "org/model" repo
//   - whitelisted      → the canonical frontier id
//   - neither          → ("", false): no checkable identity
//
// A declared-but-malformed source is a config error caught earlier in
// validation, so by the time Gate runs a non-empty source is well-formed; Gate
// still re-parses (cheap) so it is safe to call on unvalidated input.
func Gate(modelID, source string) (canonical string, ok bool) {
	if repo, parsed := ParseRef(source); parsed {
		return repo, true
	}
	if c, w := Frontier(modelID); w {
		return c, true
	}
	return "", false
}
