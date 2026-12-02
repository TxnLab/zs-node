/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package config

import (
	"fmt"
	"math"
	"strings"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/tools"
)

// dialectChoices renders the accepted values of tool_pricing.vendor.dialect for
// an error message, straight off inject's set so the message can never advertise
// a stale one.
func dialectChoices() []string {
	known := inject.KnownDialects()
	out := make([]string, 0, len(known)+1)
	out = append(out, "auto")
	for _, d := range known {
		out = append(out, string(d))
	}
	return out
}

// DefaultVendorToolCallCap is the per-request cap on vendor server-side tool
// calls used when tool_pricing is configured with vendor tools but no explicit
// vendor.call_cap. It bounds the fee reserve (call_cap × rate) and is injected
// as the upstream cap knob (max_tool_calls / max_turns).
const DefaultVendorToolCallCap = 16

// ToolPricingConfig is the unified per-call tool-pricing surface (SPEC.md
// "Per-call tool pricing"). ONE block prices BOTH:
//
//   - vendor server-side tools — the upstream LLM executes and bills the
//     operator per call (web_search, x_search, code_interpreter, file_search,
//     ...); and
//   - the node's own zs_ built-ins the operator opts into charging for
//     (zs_web_search, zs_web_read, zs_image_search).
//
// It lives at zs.tool_pricing (provider-wide default) and may be overridden per
// model at zs.models[id].tool_pricing (deep-merged by Config.ResolveToolPricing).
// Absent entirely ⇒ vendor server-side tools are stripped (default-deny — the
// operator is never billed for something it didn't price) and zs_ tools stay
// free, byte-identical to pre-feature behavior.
type ToolPricingConfig struct {
	// Tools maps a canonical tool name (inject.NormalizeToolName — web_search,
	// x_search, code_interpreter, ...; or a zs_ built-in name) to its per-call
	// price. A zs_-prefixed key prices that node built-in; any other key prices a
	// vendor server-side tool. Every entry MUST set usd_per_1k_calls (0 is a
	// deliberately-free tool; a missing rate is a startup error — free is
	// explicit, mirroring the token rate card's nil-vs-zero discipline).
	Tools map[string]ToolRate `yaml:"tools,omitempty"`

	// DefaultUSDPer1kCalls is the CATCH-ALL per-call price for any VENDOR
	// server-side tool with no explicit Tools entry — the blanket rate that lets
	// a harness use a vendor tool the operator didn't enumerate and still be
	// billed rather than stripped. nil ⇒ no catch-all (an unnamed vendor tool is
	// stripped). It NEVER applies to zs_ tools: setting a vendor catch-all can't
	// accidentally start charging for the node's own search (zs_ tools are free
	// unless explicitly named in Tools).
	DefaultUSDPer1kCalls *float64 `yaml:"default_usd_per_1k_calls,omitempty"`

	// Vendor holds vendor-only sizing / enforcement knobs.
	Vendor VendorToolConfig `yaml:"vendor,omitempty"`
}

// ToolRate is one tool's per-call price. USDPer1kCalls is USD per 1,000 calls —
// the unit vendors quote (xAI web search $5/1k) — converted to microUSDC per
// call as ceil(usd × 1000). Pointer so "unset" (a config error on an enabled
// tool) is distinct from an explicit 0 (free).
type ToolRate struct {
	USDPer1kCalls *float64 `yaml:"usd_per_1k_calls"`
}

// VendorToolConfig holds knobs that apply only to vendor server-side tools.
type VendorToolConfig struct {
	// Enabled tri-states vendor handling. nil ⇒ on (strip-unpriced + price +
	// cap). Explicit false ⇒ the node does NOT sanitize/price vendor tools —
	// they pass through unbilled (an advanced opt-out for an operator with its
	// own billing arrangement with the upstream). It does not affect zs_ pricing.
	Enabled *bool `yaml:"enabled,omitempty"`

	// Dialect selects the upstream's server-side-tool conventions. "" or "auto"
	// infers from llm.openai.base_url; an unknown host falls back to generic.
	//
	// The accepted set is inject.KnownDialects() — deliberately NOT restated
	// here, because a hand-written copy forks the moment a dialect is added and
	// this comment is what a reader trusts. dialectChoices() renders the live
	// set into the validation error.
	Dialect string `yaml:"dialect,omitempty"`

	// CallCap is the per-request cap on vendor server-side tool calls. It sizes
	// the fee reserve (call_cap × rate) and is injected as the upstream cap knob.
	// 0 ⇒ DefaultVendorToolCallCap when any vendor pricing is configured.
	CallCap int `yaml:"call_cap,omitempty"`

	// TokensPerCall is the operator's estimate of input-token inflation each
	// vendor call adds (search results re-prefilled into context — see
	// node/xai.json where 17 calls turned 34k context into 112k billed input).
	// Sizes extra input headroom on the reserve (call_cap × this × input_rate).
	// 0 ⇒ no extra token headroom reserved.
	TokensPerCall int `yaml:"tokens_per_call,omitempty"`

	// ChatServerTools controls what happens to a PRICED vendor server-side tool on
	// /v1/chat/completions, where its call count can't be capped upstream
	// (max_tool_calls / max_turns are Responses-API only):
	//   - "" / "strip" (default): strip vendor server-side tools on chat even when
	//     priced, so the operator can't be forced to eat uncapped vendor calls.
	//     Offer paid server-side tools on the Responses API, where CallCap is
	//     enforced. Unpriced vendor tools are stripped on both endpoints regardless.
	//   - "allow": keep priced vendor tools on chat (uncapped) — the operator
	//     accepts that a chat request may run more than CallCap vendor calls and eat
	//     the overage beyond the reserve.
	// Does not affect the Responses API or zs_ tools.
	ChatServerTools string `yaml:"chat_server_tools,omitempty"`
}

// ResolvedToolPricing is the concrete, merged per-call tool-pricing view the
// reserve / receipt / sanitize / advertise paths consume. Rates are microUSDC
// per call.
type ResolvedToolPricing struct {
	// RatesMicroUSDCPerCall maps canonical tool name → per-call microUSDC price
	// (0 only when explicitly free). Holds both vendor and zs_ named rates; use
	// VendorRate / ZsRate to look up with the right catch-all / free semantics.
	RatesMicroUSDCPerCall map[string]uint64

	// VendorCatchAll / HasVendorCatchAll express the catch-all vendor rate.
	VendorCatchAll    uint64
	HasVendorCatchAll bool

	// VendorActive is false only when the operator explicitly set
	// vendor.enabled: false (pass vendor tools through unpriced). When false the
	// server skips vendor sanitize/price entirely.
	VendorActive bool

	// AllowChatServerTools is false (default, "strict chat") unless the operator
	// set vendor.chat_server_tools: allow. When false, priced vendor server-side
	// tools are stripped on /v1/chat/completions (they can't be capped there).
	AllowChatServerTools bool

	Dialect       inject.Dialect
	CallCap       int
	TokensPerCall int
}

// VendorRate returns the per-call microUSDC price for a vendor server-side tool
// by canonical name and whether it is priced at all (named rate → else catch-all
// → else not priced). A zs_-prefixed name is never a vendor tool. This is the
// single authority for the sanitizer's strip decision (ok=false ⇒ strip; rate 0
// ⇒ survives strict chat), for promoting a normally not-billed tool, and for the
// metering surcharge. Its signature matches inject.VendorRateFunc, so it is
// passed to SanitizeToolPricing directly.
func (r ResolvedToolPricing) VendorRate(canonical string) (uint64, bool) {
	if !r.VendorActive {
		return 0, false
	}
	// A zs_ name is a node built-in, never a vendor tool — it must NOT fall
	// through to the vendor catch-all (that would price a node tool at the
	// vendor rate). Callers only ever pass vendor-classified names here, so this
	// is a defensive guard against future misuse.
	if tools.IsBuiltinToolType(canonical) {
		return 0, false
	}
	// A caller-executed tool (custom, local_shell, apply_patch, computer_use,
	// Anthropic's bash / text_editor) can never be vendor-billed: the CALLER ran
	// it, so CountServerSideToolCalls correctly refuses to count it and the fee
	// would always be zero. Pricing one would only inflate the reserve against a
	// charge that can never land, so refuse it here too. validateToolPricing
	// rejects it at startup; this is the defensive twin of that check.
	if inject.IsClientExecutedToolName(canonical) {
		return 0, false
	}
	if rate, ok := r.RatesMicroUSDCPerCall[canonical]; ok {
		return rate, true
	}
	// A tool no upstream charges per call for must NOT inherit the vendor
	// catch-all: the catch-all exists to bill an unnamed BILLABLE vendor tool,
	// and applying it here would charge the payer for something the upstream
	// billed nothing for. An operator whose upstream does charge names it
	// explicitly — the branch above, which therefore wins over this default.
	if inject.IsNotBilledToolName(canonical) {
		return 0, false
	}
	if r.HasVendorCatchAll {
		return r.VendorCatchAll, true
	}
	return 0, false
}

// ZsRate returns the per-call microUSDC price for a node zs_ built-in by name
// and whether it is priced. zs_ tools are free unless explicitly named — the
// vendor catch-all deliberately does NOT apply here.
func (r ResolvedToolPricing) ZsRate(zsName string) (uint64, bool) {
	if !tools.IsBuiltinToolType(zsName) {
		return 0, false
	}
	if rate, ok := r.RatesMicroUSDCPerCall[zsName]; ok {
		return rate, true
	}
	return 0, false
}

// MaxVendorRateMicroUSDC is the largest per-call vendor rate (named or
// catch-all), used to size the worst-case fee reserve (call_cap × this).
func (r ResolvedToolPricing) MaxVendorRateMicroUSDC() uint64 {
	var max uint64
	if r.HasVendorCatchAll {
		max = r.VendorCatchAll
	}
	for name, rate := range r.RatesMicroUSDCPerCall {
		if tools.IsBuiltinToolType(name) {
			continue
		}
		if rate > max {
			max = rate
		}
	}
	return max
}

// MaxZsRateMicroUSDC is the largest per-call zs_ rate, used to size the
// worst-case zs_ fee reserve (max_tool_iterations × this).
func (r ResolvedToolPricing) MaxZsRateMicroUSDC() uint64 {
	var max uint64
	for name, rate := range r.RatesMicroUSDCPerCall {
		if !tools.IsBuiltinToolType(name) {
			continue
		}
		if rate > max {
			max = rate
		}
	}
	return max
}

// ResolveToolPricing merges the provider-wide zs.tool_pricing default with the
// per-model zs.models[model].tool_pricing override (per-model wins field-by-
// field / entry-by-entry) into a concrete ResolvedToolPricing. Returns a zero-
// value (nothing priced, VendorActive=true so unpriced vendor tools are still
// stripped) when neither is configured.
func (c *Config) ResolveToolPricing(model string) ResolvedToolPricing {
	base := c.Zs.ToolPricing
	var override *ToolPricingConfig
	if m, ok := c.Zs.Models[model]; ok {
		override = m.ToolPricing
	}

	res := ResolvedToolPricing{
		RatesMicroUSDCPerCall: map[string]uint64{},
		VendorActive:          true,
	}

	apply := func(tp *ToolPricingConfig) {
		if tp == nil {
			return
		}
		for name, r := range tp.Tools {
			if r.USDPer1kCalls == nil {
				continue // validated elsewhere; skip defensively
			}
			res.RatesMicroUSDCPerCall[inject.NormalizeToolName(name)] = usdPer1kToMicroUSDCPerCall(*r.USDPer1kCalls)
		}
		if tp.DefaultUSDPer1kCalls != nil {
			res.VendorCatchAll = usdPer1kToMicroUSDCPerCall(*tp.DefaultUSDPer1kCalls)
			res.HasVendorCatchAll = true
		}
		if tp.Vendor.Enabled != nil {
			res.VendorActive = *tp.Vendor.Enabled
		}
		if tp.Vendor.CallCap > 0 {
			res.CallCap = tp.Vendor.CallCap
		}
		if tp.Vendor.TokensPerCall > 0 {
			res.TokensPerCall = tp.Vendor.TokensPerCall
		}
		// "" inherits (default strip); an explicit value wins so a per-model
		// override can flip either way.
		switch tp.Vendor.ChatServerTools {
		case "allow":
			res.AllowChatServerTools = true
		case "strip":
			res.AllowChatServerTools = false
		}
	}
	apply(base)
	apply(override)

	// Dialect: per-model override wins, else base, else auto-infer.
	dialectStr := ""
	if base != nil {
		dialectStr = base.Vendor.Dialect
	}
	if override != nil && override.Vendor.Dialect != "" {
		dialectStr = override.Vendor.Dialect
	}
	if dialectStr == "" || dialectStr == "auto" {
		res.Dialect = inject.InferDialect(c.LLM.OpenAI.BaseURL)
	} else {
		res.Dialect = inject.Dialect(dialectStr)
	}

	// Default the cap when vendor pricing exists but no explicit cap was set.
	// Deliberately NOT applied when nothing is priced: a never-billed hosted tool
	// (mcp) passes through on a stock node, and capping it by default would
	// truncate a legitimate long remote-MCP session to protect an operator cost
	// the reserve's tool headroom already covers (the payer pays up to max_price
	// either way). An operator who wants that bound sets vendor.call_cap.
	if res.CallCap == 0 && (res.HasVendorCatchAll || res.MaxVendorRateMicroUSDC() > 0) {
		res.CallCap = DefaultVendorToolCallCap
	}
	return res
}

// usdPer1kToMicroUSDCPerCall converts a USD-per-1,000-calls rate to microUSDC
// per call: ceil(usd × 1000). USDC is dollar-pegged with 6 decimals, so
// $X per 1k calls = $X/1000 per call = X×1000 microUSDC per call.
func usdPer1kToMicroUSDCPerCall(usdPer1k float64) uint64 {
	if usdPer1k <= 0 {
		return 0
	}
	return uint64(math.Ceil(usdPer1k * 1000))
}

// validateToolPricing rejects a tool_pricing block whose enabled entries omit a
// rate (free must be explicit). Called from validate() for the provider default
// and every per-model override.
func validateToolPricing(where string, tp *ToolPricingConfig) error {
	if tp == nil {
		return nil
	}
	for name, r := range tp.Tools {
		if r.USDPer1kCalls == nil {
			return fmt.Errorf("%s: tool_pricing.tools[%q] has no usd_per_1k_calls — set it (0 for free); a missing rate is not allowed", where, name)
		}
		if *r.USDPer1kCalls < 0 {
			return fmt.Errorf("%s: tool_pricing.tools[%q].usd_per_1k_calls is negative", where, name)
		}
		// A caller-executed tool is run by the client, never by the upstream, so
		// the node can never count a call to bill against. Silently accepting a
		// rate here would inflate every reserve for this model against a charge
		// that can never land, so fail loudly instead.
		if canonical := inject.NormalizeToolName(name); inject.IsClientExecutedToolName(canonical) && !tools.IsBuiltinToolType(name) {
			return fmt.Errorf("%s: tool_pricing.tools[%q] prices a caller-executed tool — the client runs it, so the node can never meter or bill it; remove the entry (it is already passed through free)", where, name)
		}
	}
	if tp.DefaultUSDPer1kCalls != nil && *tp.DefaultUSDPer1kCalls < 0 {
		return fmt.Errorf("%s: tool_pricing.default_usd_per_1k_calls is negative", where)
	}
	// Enumerated from inject, never spelled out here: a hand-maintained copy of
	// the dialect set forks silently the moment a dialect is added, and the
	// break lands on the override an operator only reaches for when
	// auto-inference is already wrong.
	if d := tp.Vendor.Dialect; d != "" && d != "auto" && !inject.IsKnownDialect(d) {
		return fmt.Errorf("%s: tool_pricing.vendor.dialect %q is not one of %s",
			where, d, strings.Join(dialectChoices(), "|"))
	}
	switch tp.Vendor.ChatServerTools {
	case "", "strip", "allow":
	default:
		return fmt.Errorf("%s: tool_pricing.vendor.chat_server_tools %q is not one of strip|allow", where, tp.Vendor.ChatServerTools)
	}
	return nil
}
