/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package config

import (
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
)

func f(v float64) *float64 { return &v }

func TestResolveToolPricing_ResolutionRule(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools: map[string]ToolRate{
			"web_search":    {USDPer1kCalls: f(6.0)},
			"zs_web_search": {USDPer1kCalls: f(4.0)},
		},
		DefaultUSDPer1kCalls: f(5.0), // vendor catch-all
	}
	cfg.Zs.Models = map[string]ModelConfig{
		"grok-4.5": {ToolPricing: &ToolPricingConfig{
			Tools:  map[string]ToolRate{"web_search": {USDPer1kCalls: f(8.0)}}, // per-model override
			Vendor: VendorToolConfig{CallCap: 12},
		}},
	}

	r := cfg.ResolveToolPricing("grok-4.5")

	// Dialect auto-inferred from base_url.
	if r.Dialect != inject.DialectXAI {
		t.Errorf("dialect = %q, want xai", r.Dialect)
	}
	// Per-model override wins: web_search = $8/1k → 8000 microUSDC/call.
	if rate, ok := r.VendorRate("web_search"); !ok || rate != 8000 {
		t.Errorf("web_search rate = %d ok=%v, want 8000 true", rate, ok)
	}
	// Catch-all (from provider default) covers an unnamed vendor tool: x_search.
	if rate, ok := r.VendorRate("x_search"); !ok || rate != 5000 {
		t.Errorf("x_search (catch-all) = %d ok=%v, want 5000 true", rate, ok)
	}
	// zs_ named tool is priced from provider default.
	if rate, ok := r.ZsRate("zs_web_search"); !ok || rate != 4000 {
		t.Errorf("zs_web_search rate = %d ok=%v, want 4000 true", rate, ok)
	}
	// Catch-all NEVER applies to an unnamed zs_ tool: zs_web_read stays free.
	if _, ok := r.ZsRate("zs_web_read"); ok {
		t.Error("unnamed zs_web_read must be free (catch-all excluded)")
	}
	// Per-model cap override.
	if r.CallCap != 12 {
		t.Errorf("call_cap = %d, want 12", r.CallCap)
	}
	if r.MaxVendorRateMicroUSDC() != 8000 {
		t.Errorf("max vendor rate = %d, want 8000", r.MaxVendorRateMicroUSDC())
	}
}

func TestResolveToolPricing_DefaultsAndEmpty(t *testing.T) {
	// No tool_pricing at all: nothing priced, vendor still active (strip unpriced),
	// cap 0 (no vendor pricing to size). A never-billed hosted tool (mcp) is
	// therefore forwarded uncapped by default — deliberate: capping it would
	// truncate a legitimate remote-MCP session, and the payer pays up to
	// max_price regardless. Operators who want the bound set vendor.call_cap.
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	r := cfg.ResolveToolPricing("gpt-5.5")
	if _, ok := r.VendorRate("web_search"); ok {
		t.Error("no config ⇒ web_search must be unpriced (stripped)")
	}
	if !r.VendorActive {
		t.Error("VendorActive should default true (strip-unpriced posture)")
	}
	if r.CallCap != 0 {
		t.Errorf("no vendor pricing ⇒ call_cap 0, got %d", r.CallCap)
	}
	if r.Dialect != inject.DialectOpenAI {
		t.Errorf("dialect = %q, want openai", r.Dialect)
	}

	// Catch-all only ⇒ default cap kicks in.
	cfg.Zs.ToolPricing = &ToolPricingConfig{DefaultUSDPer1kCalls: f(6.0)}
	r = cfg.ResolveToolPricing("gpt-5.5")
	if r.CallCap != DefaultVendorToolCallCap {
		t.Errorf("catch-all set ⇒ default cap %d, got %d", DefaultVendorToolCallCap, r.CallCap)
	}
	if rate, ok := r.VendorRate("anything"); !ok || rate != 6000 {
		t.Errorf("catch-all rate = %d ok=%v, want 6000 true", rate, ok)
	}
}

func TestResolveToolPricing_VendorDisabled(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	no := false
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools:  map[string]ToolRate{"web_search": {USDPer1kCalls: f(6.0)}},
		Vendor: VendorToolConfig{Enabled: &no},
	}
	r := cfg.ResolveToolPricing("grok-4.5")
	if r.VendorActive {
		t.Error("vendor.enabled:false ⇒ VendorActive false (pass-through)")
	}
	if _, ok := r.VendorRate("web_search"); ok {
		t.Error("vendor disabled ⇒ VendorRate must report unpriced (no sanitize/bill)")
	}
}

func TestVendorRate_ZsNameNeverCatchAll(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{DefaultUSDPer1kCalls: f(5.0)} // vendor catch-all only
	r := cfg.ResolveToolPricing("m")
	// A zs_ name must NEVER resolve to the vendor catch-all (it would price a node
	// built-in at the vendor rate).
	if rate, ok := r.VendorRate("zs_web_search"); ok {
		t.Errorf("zs_ name must not resolve via VendorRate, got %d", rate)
	}
	// A vendor name still gets the catch-all.
	if rate, ok := r.VendorRate("web_search"); !ok || rate != 5000 {
		t.Errorf("vendor name should get catch-all 5000, got %d ok=%v", rate, ok)
	}
	// zs_ is free (unnamed) via ZsRate.
	if _, ok := r.ZsRate("zs_web_search"); ok {
		t.Error("unnamed zs_ tool must be free")
	}
}

func TestResolveToolPricing_ChatServerTools(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools: map[string]ToolRate{"web_search": {USDPer1kCalls: f(6.0)}},
	}
	// Default: strict chat (priced vendor tools stripped on chat).
	if cfg.ResolveToolPricing("m").AllowChatServerTools {
		t.Error("default should be strict chat (AllowChatServerTools=false)")
	}
	// allow.
	cfg.Zs.ToolPricing.Vendor.ChatServerTools = "allow"
	if !cfg.ResolveToolPricing("m").AllowChatServerTools {
		t.Error("chat_server_tools: allow should set AllowChatServerTools=true")
	}
	// Per-model override wins back to strip.
	cfg.Zs.Models = map[string]ModelConfig{
		"m": {ToolPricing: &ToolPricingConfig{Vendor: VendorToolConfig{ChatServerTools: "strip"}}},
	}
	if cfg.ResolveToolPricing("m").AllowChatServerTools {
		t.Error("per-model chat_server_tools: strip should override the provider allow")
	}
}

func TestValidateToolPricing(t *testing.T) {
	// Missing rate on an entry is an error.
	err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Tools: map[string]ToolRate{"web_search": {}},
	})
	if err == nil {
		t.Error("expected error for tool entry without usd_per_1k_calls")
	}
	// Explicit 0 (free) is fine.
	if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Tools: map[string]ToolRate{"zs_web_search": {USDPer1kCalls: f(0)}},
	}); err != nil {
		t.Errorf("explicit 0 rate should be valid: %v", err)
	}
	// Bad dialect.
	if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Vendor: VendorToolConfig{Dialect: "bogus"},
	}); err == nil {
		t.Error("expected error for bad dialect")
	}
	// Bad chat_server_tools.
	if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Vendor: VendorToolConfig{ChatServerTools: "bogus"},
	}); err == nil {
		t.Error("expected error for bad chat_server_tools")
	}
}

// Every dialect the protocol defines has to be a legal value of the override,
// and the error has to name the whole set. Enumerated from inject rather than
// listed here, so adding a dialect without teaching validation about it fails
// HERE — not at an operator's boot, on the knob they only reach for when
// auto-inference already went wrong.
func TestValidateToolPricing_AcceptsEveryKnownDialect(t *testing.T) {
	known := inject.KnownDialects()
	// A table supplied by the code under test's own source of truth: if it came
	// back short, the loop below would run zero subtests and still report PASS.
	if len(known) < 6 {
		t.Fatalf("KnownDialects() returned %d dialects; the loop below proves nothing", len(known))
	}

	// "auto" and "" are operator-written values (see docs/operator-guide.md) and
	// ResolveToolPricing branches on both, so validation must accept them and the
	// error must offer "auto" as a choice.
	for _, v := range []string{"", "auto"} {
		if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
			Vendor: VendorToolConfig{Dialect: v},
		}); err != nil {
			t.Errorf("dialect %q rejected: %v", v, err)
		}
	}
	// Acceptance is half the claim. "auto" is not a Dialect — IsKnownDialect
	// rejects it — so something must turn it into one, and if that branch goes
	// away the operator is told a value is valid that then matches no branch
	// anywhere (xAI silently loses its max_turns cap).
	for _, spelling := range []string{"", "auto"} {
		cfg := &Config{}
		cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
		cfg.Zs.ToolPricing = &ToolPricingConfig{Vendor: VendorToolConfig{Dialect: spelling}}
		if got := cfg.ResolveToolPricing("m").Dialect; got != inject.DialectXAI {
			t.Errorf("dialect %q resolved to %q, want the inferred %q", spelling, got, inject.DialectXAI)
		}
	}

	bad := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Vendor: VendorToolConfig{Dialect: "bogus"},
	})
	if bad == nil {
		t.Fatal("expected error for bad dialect")
	}
	if !strings.Contains(bad.Error(), "auto") {
		t.Errorf("error omits the auto choice: %v", bad)
	}

	for _, d := range known {
		t.Run(string(d), func(t *testing.T) {
			if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
				Vendor: VendorToolConfig{Dialect: string(d)},
			}); err != nil {
				t.Errorf("dialect %q rejected: %v", d, err)
			}
			// The rejection message doubles as the operator's list of valid
			// values, so a dialect missing from it is the same defect wearing a
			// different hat.
			err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
				Vendor: VendorToolConfig{Dialect: "bogus"},
			})
			if err == nil {
				t.Fatal("expected error for bad dialect")
			}
			if !strings.Contains(err.Error(), string(d)) {
				t.Errorf("error omits the valid dialect %q: %v", d, err)
			}
		})
	}
}

func TestVendorRate_NotBilledNamesNeverInheritCatchAll(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{DefaultUSDPer1kCalls: f(5.0)}
	r := cfg.ResolveToolPricing("gpt-5")

	// The catch-all exists to bill an unnamed BILLABLE vendor tool. It must not
	// reach a tool the upstream charges nothing per call for.
	for _, name := range []string{"mcp", "custom", "local_shell", "apply_patch", "computer_use"} {
		if rate, ok := r.VendorRate(name); ok {
			t.Errorf("%s must not inherit the catch-all, got rate=%d ok=true", name, rate)
		}
	}
	// ...but the catch-all itself still works for a genuinely billable tool.
	if rate, ok := r.VendorRate("x_search"); !ok || rate != 5000 {
		t.Errorf("x_search (catch-all) = %d ok=%v, want 5000 true", rate, ok)
	}
}

func TestVendorRate_NamedRateBeatsNotBilledDefault(t *testing.T) {
	// An operator whose upstream really does bill for MCP names it explicitly;
	// that must win over the not-billed default.
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools:                map[string]ToolRate{"mcp": {USDPer1kCalls: f(5.0)}},
		DefaultUSDPer1kCalls: f(9.0),
	}
	r := cfg.ResolveToolPricing("gpt-5")
	if rate, ok := r.VendorRate("mcp"); !ok || rate != 5000 {
		t.Errorf("explicitly named mcp = %d ok=%v, want 5000 true", rate, ok)
	}
}

func TestVendorRate_ExplicitZeroIsPriced(t *testing.T) {
	// An explicit 0 is "priced, at no charge" — distinct from unpriced, and the
	// invariant strict-chat survival rests on.
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools: map[string]ToolRate{"web_search": {USDPer1kCalls: f(0)}},
	}
	r := cfg.ResolveToolPricing("grok-4.5")
	rate, ok := r.VendorRate("web_search")
	if !ok || rate != 0 {
		t.Errorf("web_search = %d ok=%v, want 0 true (priced-at-zero, not unpriced)", rate, ok)
	}
}

func TestValidateToolPricing_RejectsClientExecutedRate(t *testing.T) {
	// Pricing a tool the CLIENT runs would inflate every reserve for the model
	// against a fee the node can never meter, so it must fail at startup rather
	// than silently over-lock the payer.
	for _, name := range []string{"custom", "local_shell", "apply_patch", "computer_use", "bash"} {
		err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
			Tools: map[string]ToolRate{name: {USDPer1kCalls: f(5.0)}},
		})
		if err == nil {
			t.Errorf("pricing caller-executed %q should be rejected", name)
		}
	}
	// A hosted-but-free tool IS priceable — some upstreams do bill for MCP.
	if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Tools: map[string]ToolRate{"mcp": {USDPer1kCalls: f(5.0)}},
	}); err != nil {
		t.Errorf("pricing mcp must stay allowed: %v", err)
	}
	// zs_ built-ins are the node's own and stay priceable.
	if err := validateToolPricing("zs.tool_pricing", &ToolPricingConfig{
		Tools: map[string]ToolRate{"zs_web_search": {USDPer1kCalls: f(4.0)}},
	}); err != nil {
		t.Errorf("pricing a zs_ built-in must stay allowed: %v", err)
	}
}

func TestMaxVendorRateCoversEveryBillableRate(t *testing.T) {
	// The reserve is sized from MaxVendorRateMicroUSDC while the receipt bills
	// via VendorRate. If any name could bill above the max the reserve was sized
	// with, the operator eats the difference — so pin the invariant directly.
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Tools: map[string]ToolRate{
			"web_search": {USDPer1kCalls: f(6.0)},
			"mcp":        {USDPer1kCalls: f(9.0)},
		},
		DefaultUSDPer1kCalls: f(5.0),
	}
	r := cfg.ResolveToolPricing("grok-4.5")
	max := r.MaxVendorRateMicroUSDC()
	for _, name := range []string{
		"web_search", "mcp", "x_search", "code_interpreter", "shell",
		"custom", "local_shell", "apply_patch", "computer_use", "unknown_tool",
	} {
		if rate, ok := r.VendorRate(name); ok && rate > max {
			t.Errorf("%s bills %d above the reserved max %d", name, rate, max)
		}
	}
	if max != 9000 {
		t.Errorf("max vendor rate = %d, want 9000 (the named mcp rate)", max)
	}
}
