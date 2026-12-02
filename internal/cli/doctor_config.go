/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"

	"github.com/TxnLab/zs-node/internal/config"
)

const secConfig = "Config"

// checkConfig runs the exam's offline half: everything answerable from the
// loaded config alone. It runs first and unconditionally, so a run against an
// unreachable backend still tells the operator whether their file is sound.
//
// The checks are chosen by one rule — each one is a thing that either fails at
// startup or silently degrades service, and that the operator has no other
// convenient way to see.
func checkConfig(rep *doctorReport, cfg *config.Config, f doctorFlags) {
	rep.ok(secConfig, "config loads", describeConfig(cfg))

	checkAPIKey(rep, cfg)
	checkBaseURLShape(rep, cfg)
	checkCatalog(rep, cfg)
	checkProvenance(rep, cfg)
	checkPricing(rep, cfg)
	checkRuntimePosture(rep, cfg)
	checkEnvOverrides(rep)
}

func describeConfig(cfg *config.Config) string {
	bits := []string{fmt.Sprintf("network=%s", cfg.Algod.Network)}
	if cfg.Chain.Solana() {
		bits = []string{"rail=solana", fmt.Sprintf("network=%s", orNone(cfg.Chain.Network)), fmt.Sprintf("program=%s", cfg.Chain.ResolvedProgram)}
	}
	if cfg.Zs.OperatorID != 0 || cfg.Zs.NodeID != 0 {
		bits = append(bits, fmt.Sprintf("operator=%d/%d", cfg.Zs.OperatorID, cfg.Zs.NodeID))
	}
	if cfg.Zs.EscrowAppID != 0 {
		bits = append(bits, fmt.Sprintf("escrow_app=%d", cfg.Zs.EscrowAppID))
	}
	if cfg.Zs.RelayOnly {
		bits = append(bits, "relay_only")
	} else {
		bits = append(bits, fmt.Sprintf("provider=%s", orNone(cfg.LLM.Provider)))
	}
	bits = append(bits, fmt.Sprintf("listen=%s", cfg.Server.Listen))
	if sol := cfg.SolanaRail(); sol != nil {
		bits = append(bits, fmt.Sprintf("solana_rail=%s(network=%s operator=%d/%d)",
			cfg.SolanaRailBasePath(), orNone(sol.Chain.Network), sol.Zs.OperatorID, sol.Zs.NodeID))
	}
	return strings.Join(bits, "  ")
}

// checkAPIKey establishes whether the daemon would find an upstream key, and
// says where it came from.
//
// The key has two equally valid sources — `llm.openai.api_key` in the file, or
// the env var, which wins when set. Reporting which one supplied it matters
// because the env var overriding the file is silent: an exported
// NODE_LLM_OPENAI_API_KEY="" clobbers a perfectly good YAML key and the node
// then refuses to start, with nothing pointing at the shell as the cause.
//
// A resolved value of apiKeyPlaceholder means the config carries no key at all:
// loadDoctorConfig only falls back to the placeholder when a plain config.Load
// failed, and it does that solely so the rest of the exam can still run.
func checkAPIKey(rep *doctorReport, cfg *config.Config) {
	if cfg.Zs.RelayOnly || cfg.LLM.Provider == "" {
		return
	}
	const label = "upstream API key present"
	key := cfg.LLM.OpenAI.APIKey

	if key != apiKeyPlaceholder {
		rep.ok(secConfig, label, apiKeySource(defaultAPIKeyEnv, "llm.openai.api_key"))
		return
	}

	// No key anywhere. Name both remedies — config.Load's own error does.
	hint := fmt.Sprintf("set llm.openai.api_key in the config, or export %s.", defaultAPIKeyEnv)
	if v, set := os.LookupEnv(defaultAPIKeyEnv); set && v == "" {
		// The nastier shape: the file may well have a key, and an empty
		// exported variable is overwriting it.
		hint = fmt.Sprintf("%s is exported but EMPTY, which overrides any llm.openai.api_key in the file. Unset it, or give it the real key.", defaultAPIKeyEnv)
	}
	if requiresAPIKeyEnv(cfg.LLM.Provider) {
		rep.fail(secConfig, label,
			hint+" llm.provider: openai_passthrough refuses to start without a non-empty key even for a backend that needs no authentication — any placeholder value satisfies it.",
			"(not set in the config or the environment)")
		return
	}
	rep.warn(secConfig, label,
		fmt.Sprintf("%s Optional for llm.provider: %s, but the live checks below will probe without an Authorization header.", hint, cfg.LLM.Provider),
		"(not set in the config or the environment)")
}

// apiKeySource names where the resolved key came from. The env var wins
// whenever it is set, which is what makes it worth stating.
func apiKeySource(envName, configKey string) string {
	if v, ok := os.LookupEnv(envName); ok && v != "" {
		return "(from $" + envName + ", overriding the config)"
	}
	return "(from " + configKey + ")"
}

// checkBaseURLShape mirrors config.warnIfBaseURLLacksAPIPath, which only ever
// reaches an operator as a startup log line they've likely scrolled past.
// OpenAIPassthrough appends bare paths (/chat/completions), so a base_url with
// no version segment 404s every request.
func checkBaseURLShape(rep *doctorReport, cfg *config.Config) {
	if cfg.Zs.RelayOnly || cfg.LLM.Provider == "" {
		return
	}
	raw := cfg.LLM.OpenAI.BaseURL
	if raw == "" {
		rep.fail(secConfig, "base_url is set",
			"llm.openai.base_url names the backend's OpenAI API ROOT, including the version segment (usually /v1).")
		return
	}
	u, err := url.Parse(raw)
	if err != nil {
		rep.fail(secConfig, "base_url parses", err.Error(), raw)
		return
	}
	if path := strings.Trim(u.Path, "/"); path == "" {
		rep.warn(secConfig, "base_url has an API path segment",
			"the node appends bare paths (/chat/completions, /models) — a bare host usually needs /v1 appended. The backend checks below resolve the real root and will say so.",
			raw)
		return
	}
	rep.ok(secConfig, "base_url has an API path segment", raw)
}

func checkCatalog(rep *doctorReport, cfg *config.Config) {
	if cfg.Zs.RelayOnly {
		return
	}
	chat := configuredChatModels(cfg)
	images := cfg.Zs.ImageModelIDs()
	detail := fmt.Sprintf("%d chat", len(chat))
	if len(images) > 0 {
		detail += fmt.Sprintf(", %d image", len(images))
	}
	if len(chat) == 0 && len(images) == 0 {
		rep.warn(secConfig, "models declared",
			"a node with an empty catalog advertises nothing and is never selected. Declare the models you serve under zs.models, or set zs.relay_only: true if this is a transport relay.",
			"(none)")
		return
	}
	rep.ok(secConfig, "models declared", detail)
}

// checkProvenance reports the always-on identity gate's would-drop set. A
// dropped model is not a startup failure — the node boots and serves its other
// models — so an operator can run for a long time wondering why one model is
// never selected.
//
// This section is offline by contract, so on a provider that reports its own
// source (config.ProviderReportsModelSource) the would-drop set is only a
// superset: the runner rescues an unknown subset of it at advertise time. That
// downgrades the check from fail to warn rather than resolving it — asserting
// "silently withheld" about a model the node does advertise sends an operator
// hunting a problem they don't have, and the residual risk is real (the runner's
// native endpoints can require an admin token, and it names nothing without them).
//
// The backend section resolves it in the same run: checkRunnerSourcedProvenance
// asks the live backend which of these it sources and names the remainder. Keep
// the two in step — this one is the answer when the backend can't be reached.
func checkProvenance(rep *doctorReport, cfg *config.Config) {
	if cfg.Zs.RelayOnly {
		return
	}
	dropped := config.GateDroppedModels(&cfg.Zs)
	if len(dropped) == 0 {
		rep.ok(secConfig, "models pass the provenance gate")
		return
	}
	detail := fmt.Sprintf("%d dropped: %s", len(dropped), strings.Join(dropped, ", "))
	if config.ProviderReportsModelSource(cfg.LLM.Provider) {
		rep.warn(secConfig, "models pass the provenance gate",
			fmt.Sprintf(`llm.provider: %s reports a source per model, so these are advertised if it names them — the backend check below says which. A model it does not name loads fine and is then silently withheld from /v1/models and /v1/zs/details. Declare source: "hf:org/model" on each to be certain.`, cfg.LLM.Provider),
			detail)
		return
	}
	rep.fail(secConfig, "models pass the provenance gate",
		`add source: "hf:org/model" to each. The identity gate has no off-switch: these models load fine and are then silently withheld from /v1/models and /v1/zs/details, so clients never select them.`,
		detail)
}

// checkPricing catches a model whose rates would make the node refuse to start
// (a placeholder with no default_pricing to inherit) and, separately, notes a
// deliberately free one so "why am I earning nothing" is answerable here.
func checkPricing(rep *doctorReport, cfg *config.Config) {
	if cfg.Zs.RelayOnly {
		return
	}
	var unpriced, free []string
	for _, id := range configuredChatModels(cfg) {
		p, ok := cfg.Zs.ResolveModelPricing(id)
		if !ok {
			unpriced = append(unpriced, id)
			continue
		}
		if p.InputRate == 0 && p.OutputRate == 0 {
			free = append(free, id)
		}
	}
	sort.Strings(unpriced)
	sort.Strings(free)

	if len(unpriced) > 0 {
		rep.fail(secConfig, "every model has a rate",
			"set pricing.input_rate / output_rate on each, or a zs.default_pricing block for them to inherit. The node refuses to start otherwise.",
			strings.Join(unpriced, ", "))
	} else {
		rep.ok(secConfig, "every model has a rate")
	}
	if len(free) > 0 {
		rep.warn(secConfig, "models priced at zero",
			"a 0/0 rate is treated as deliberately free and never inherits zs.default_pricing. If that wasn't the intent, the rates are the fix.",
			strings.Join(free, ", "))
	}
}

// checkRuntimePosture covers the knobs whose wrong value costs the operator
// money or privacy rather than availability.
func checkRuntimePosture(rep *doctorReport, cfg *config.Config) {
	if cfg.LLM.OpenAI.DebugDumpErrors {
		rep.warn(secConfig, "llm.openai.debug_dump_errors is off",
			"it is ON. On any upstream error this writes the decrypted request and the upstream response to stderr — real payer prompts. It is a development aid; turn it off before serving.",
			"(on)")
	} else {
		rep.ok(secConfig, "llm.openai.debug_dump_errors is off")
	}

	if cfg.Zs.RelayOnly {
		return
	}
	if cfg.Zs.Reserve.EnforceInputBudget {
		rep.ok(secConfig, "zs.reserve.enforce_input_budget is on")
	} else {
		rep.warn(secConfig, "zs.reserve.enforce_input_budget is off",
			"it defaults ON. Callers can then submit more input than they reserved, and the node serves work it cannot bill for.",
			"(off)")
	}

	if cfg.LLM.RequiresZeroDataRetention() {
		rep.ok(secConfig, "xAI zero-data-retention enforced",
			"(base_url is xAI — the node refuses any response without x-zero-data-retention: true)")
	}
	if cfg.LLM.RefusesWatermarkedOutput() {
		rep.ok(secConfig, "xAI output watermarking refused",
			"(base_url is xAI — the node refuses any response with x-watermark: true; turn watermarking off per model under Team settings → Model output watermarking)")
	}
	if cfg.LLM.EnforcesUpstreamPrivacy() {
		rep.ok(secConfig, "OpenRouter zero-data-retention enforced on the text route",
			"(base_url is OpenRouter — every request pins provider.zdr and data_collection: deny; your dashboard toggles cannot weaken it)")
	}
	if cfg.ImageLLM.EnforcesUpstreamPrivacy() {
		rep.ok(secConfig, "OpenRouter zero-data-retention enforced on the image route",
			"(image_llm.openai.base_url is OpenRouter)")
	}

	// The ok rows above stop firing on their own once the opt-out flips the
	// predicate, so without these the section goes SILENT about a knob that is
	// on — indistinguishable from a node that never had a pin to release.
	checkAllowedUpstreamRetention(rep, cfg)

	// The declaration is the one retention tier an operator sets themselves, so
	// it is worth showing back to them: it is unverifiable by construction, and
	// a stale one left over from a previous upstream advertises a promise
	// nobody is keeping.
	checkDeclaredRetention(rep, cfg)
}

// checkAllowedUpstreamRetention reports the OpenRouter privacy opt-out on both
// routes — as a warning where it is live, and as a different warning where it is
// set but inert.
//
// It mirrors checkDeclaredRetention's shape because it is the same class of
// finding: a policy bool the operator set by hand, which a later base_url change
// can silently strip of meaning. The two differ in which direction is dangerous.
// A stale declaration over-claims; a stale opt-out under-claims, and a LIVE one
// is the only thing in this section that weakens what payers get.
//
// The live hint names the training half deliberately. `allow_upstream_retention`
// reads as "ZDR off" and an operator who stops there will miss that
// data_collection: deny went with it, re-enabling OpenRouter's free endpoints
// that TRAIN on request data — a separate control that ships permissive. That
// word is asserted by TestCheckAllowedUpstreamRetention for exactly that reason.
func checkAllowedUpstreamRetention(rep *doctorReport, cfg *config.Config) {
	for _, r := range []struct {
		key   string
		set   bool
		live  bool
		route string
	}{
		{"llm.allow_upstream_retention", cfg.LLM.AllowUpstreamRetention, cfg.LLM.PermitsUpstreamRetention(), "text"},
		{"image_llm.allow_upstream_retention", cfg.ImageLLM.AllowUpstreamRetention, cfg.ImageLLM.PermitsUpstreamRetention(), "image"},
	} {
		if !r.set {
			continue
		}
		if !r.live {
			rep.warn(secConfig, r.key+" has no effect here",
				"this route's base_url is not OpenRouter (or the route does not use the openai block), so there is no privacy pin to release. It is usually a leftover from a previous base_url — remove it.",
				"(set, ignored)")
			continue
		}
		rep.warn(secConfig, r.key+" releases the OpenRouter privacy pin on the "+r.route+" route",
			"requests no longer pin provider.zdr or data_collection: deny. Zero data retention is no longer required, your OpenRouter Data Training settings govern again (they ship with free endpoints that TRAIN on request data switched on), this route advertises no upstream_enforced retention tier, and a client talking straight to this node can now set both keys itself. Remove the key to restore the pin.",
			"(retention and training allowed)")
	}
}

// checkDeclaredRetention reports an operator-declared zero-retention claim, and
// escalates when the node would have derived a tier anyway — the declaration is
// then inert, which usually means it was meant for an upstream the config no
// longer points at.
// It asks the RESOLVER rather than re-deriving the ladder, and that is the whole
// point of the shape. The hand-written predicate this replaced listed three of
// the resolver's arms and omitted `TEE.Enabled()` and `isLoopbackBackend`, so a
// llamacpp-on-loopback node with a declaration was told its declaration was live
// while config.RetentionForModel already resolved `no_upstream` — the doctor and
// the node asserting different tiers about the same config, which is worse than
// no check at all.
func checkDeclaredRetention(rep *doctorReport, cfg *config.Config) {
	for _, r := range []struct {
		name     string
		declared bool
		derived  bool
	}{
		{"llm.upstream_zdr_declared", cfg.LLM.UpstreamZDRDeclared, derivesWithoutDeclaration(cfg, false)},
		{"image_llm.upstream_zdr_declared", cfg.ImageLLM.UpstreamZDRDeclared, derivesWithoutDeclaration(cfg, true)},
	} {
		if !r.declared {
			continue
		}
		if r.derived {
			rep.warn(secConfig, r.name+" has no effect here",
				"the node already derives a stronger, checkable retention tier for this upstream, so the declaration is ignored. It is usually a leftover from a previous base_url — remove it.",
				"(set, ignored)")
			continue
		}
		rep.ok(secConfig, r.name+" is set",
			"(advertised as retention: operator_declared — the weakest tier, and the node cannot check it. Make sure the agreement it refers to is still in force.)")
	}
}

// derivesWithoutDeclaration reports whether the route already resolves to a
// checkable tier on its own — asked by resolving with BOTH declarations switched
// off, so the answer comes from config.RetentionForModel rather than from a copy
// of its ladder that can drift out of step with it.
//
// Both flags are cleared, not just this route's: the resolver reads whichever
// one matches the model id, and clearing only one would let the other answer for
// a route it does not describe.
//
// No declared model on the route means nothing advertises a tier either way, so
// there is no derived tier to be displaced — the declaration is reported as
// live, which is what the config says.
func derivesWithoutDeclaration(cfg *config.Config, image bool) bool {
	id := representativeModel(cfg, image)
	if id == "" {
		return false
	}
	probe := *cfg
	probe.LLM.UpstreamZDRDeclared = false
	probe.ImageLLM.UpstreamZDRDeclared = false
	return probe.RetentionForModel(id) != ""
}

// representativeModel names any declared model on the given route.
//
// WHICH one is currently immaterial: RetentionForModel branches on
// IsImageModel(id) and nothing finer, and this already filters to one side of
// that split, so every candidate resolves to the identical tier. The sort is
// insurance against that stopping being true — a finer per-model rule would
// otherwise make this row depend on Go's map iteration order — and not, as an
// earlier comment here claimed, something the current code depends on. Don't
// restore that claim: a justification for a dependency that does not exist is
// indistinguishable from one that does.
func representativeModel(cfg *config.Config, image bool) string {
	var ids []string
	for id := range cfg.Zs.Models {
		if cfg.Zs.IsImageModel(id) == image {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return ""
	}
	sort.Strings(ids)
	return ids[0]
}

// checkEnvOverrides is informational, but it is the difference between reading
// this exam as "my config says X" and "my running node does X".
func checkEnvOverrides(rep *doctorReport) {
	overrides := nodeEnvOverrides()
	if len(overrides) == 0 {
		rep.ok(secConfig, "no NODE_* env overrides in this shell")
		return
	}
	rep.warn(secConfig, "no NODE_* env overrides in this shell",
		"these override the file at runtime, so the daemon may not be running what this file says. This exam checks the merged result, which is what the daemon would use from THIS shell.",
		strings.Join(overrides, ", "))
}

func orNone(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}
