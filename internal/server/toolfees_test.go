/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
)

func fp(v float64) *float64 { return &v }

// resolvedXAIPricing builds a ResolvedToolPricing for an xAI upstream that
// prices web_search + x_search named, a vendor catch-all, and zs_web_search.
func resolvedXAIPricing(t *testing.T) config.ResolvedToolPricing {
	t.Helper()
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &config.ToolPricingConfig{
		Tools: map[string]config.ToolRate{
			"web_search":    {USDPer1kCalls: fp(6.0)}, // 6000 microUSDC/call
			"x_search":      {USDPer1kCalls: fp(6.0)},
			"zs_web_search": {USDPer1kCalls: fp(4.0)}, // 4000 microUSDC/call
		},
		DefaultUSDPer1kCalls: fp(5.0), // catch-all 5000
	}
	return cfg.ResolveToolPricing("grok-4.5")
}

func TestExtractUsageAndOutput(t *testing.T) {
	// Non-stream body: top-level usage + output.
	body := `{"usage":{"web_search_calls":2},"output":[{"type":"web_search_call"}]}`
	u, o := extractUsageAndOutput([]byte(body))
	if len(u) == 0 || len(o) != 1 {
		t.Errorf("non-stream: usage=%s output_len=%d", u, len(o))
	}
	// Responses terminal frame: nested under response.
	frame := `{"type":"response.completed","response":{"usage":{"server_side_tool_usage_details":{"web_search_calls":3}},"output":[{"type":"web_search_call"}]}}`
	u, o = extractUsageAndOutput([]byte(frame))
	if len(u) == 0 || len(o) != 1 {
		t.Errorf("responses frame: usage=%s output_len=%d", u, len(o))
	}
	// Chat usage chunk: usage only, no output.
	chunk := `{"choices":[],"usage":{"server_side_tool_usage_details":{"x_search_calls":9}}}`
	u, o = extractUsageAndOutput([]byte(chunk))
	if len(u) == 0 || len(o) != 0 {
		t.Errorf("chat chunk: usage=%s output_len=%d", u, len(o))
	}
}

func TestMeterVendorToolCalls_SumsAcrossResponses(t *testing.T) {
	rc := &requestContext{toolPricing: resolvedXAIPricing(t)}
	s := &Server{}
	// Two upstream responses (as in a node tool loop): meter each once, sum.
	s.meterVendorToolCalls(rc, []byte(`{"usage":{"server_side_tool_usage_details":{"web_search_calls":8,"x_search_calls":9}}}`))
	s.meterVendorToolCalls(rc, []byte(`{"usage":{"server_side_tool_usage_details":{"web_search_calls":2}}}`))
	if rc.vendorToolCounts["web_search"] != 10 {
		t.Errorf("web_search summed = %d, want 10", rc.vendorToolCounts["web_search"])
	}
	if rc.vendorToolCounts["x_search"] != 9 {
		t.Errorf("x_search = %d, want 9", rc.vendorToolCounts["x_search"])
	}
}

func TestToolFeeMicroUSDC(t *testing.T) {
	rc := &requestContext{toolPricing: resolvedXAIPricing(t)}
	// 8 web_search × 6000 + 9 x_search × 6000 = 48000 + 54000 = 102000.
	rc.vendorToolCounts = map[string]int{"web_search": 8, "x_search": 9}
	// An unnamed vendor tool (code_interpreter) bills at the catch-all 5000.
	rc.vendorToolCounts["code_interpreter"] = 1 // +5000
	// 3 zs_web_search × 4000 = 12000.
	rc.zsToolCounts = map[string]int{"zs_web_search": 3}
	// zs_web_read is unpriced (free) → contributes nothing.
	rc.zsToolCounts["zs_web_read"] = 5

	got := (&Server{}).toolFeeMicroUSDC(rc)
	want := uint64(102000 + 5000 + 12000)
	if got != want {
		t.Errorf("toolFeeMicroUSDC = %d, want %d", got, want)
	}
}

// P2 regression: tool fees are billed via applyToolBilling on SUCCESS paths and
// never leak into a failed-inference zeroCostInputs receipt (which must bill $0
// even when zs_/vendor fees already accrued before the failure).
func TestApplyToolBilling_SuccessVsFailure(t *testing.T) {
	rc := &requestContext{toolPricing: resolvedXAIPricing(t)}
	rc.zsToolCounts = map[string]int{"zs_web_search": 3}  // 3 × 4000 = 12000
	rc.vendorToolCounts = map[string]int{"web_search": 2} // 2 × 6000 = 12000
	s := &Server{}

	in := receiptInputs{}
	s.applyToolBilling(&in, rc)
	if in.ExtraMicroUSDC != 24000 {
		t.Errorf("success path: ExtraMicroUSDC = %d, want 24000", in.ExtraMicroUSDC)
	}

	// The failure path builds inputs via zeroCostInputs and never calls
	// applyToolBilling, so the accrued fees are NOT billed.
	fail := zeroCostInputs([]byte(`{}`))
	if fail.ExtraMicroUSDC != 0 {
		t.Errorf("failure path: ExtraMicroUSDC must be 0, got %d", fail.ExtraMicroUSDC)
	}
}

func TestMeterVendorToolCalls_InactiveVendor(t *testing.T) {
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	no := false
	cfg.Zs.ToolPricing = &config.ToolPricingConfig{Vendor: config.VendorToolConfig{Enabled: &no}}
	rc := &requestContext{toolPricing: cfg.ResolveToolPricing("grok-4.5")}
	(&Server{}).meterVendorToolCalls(rc, []byte(`{"usage":{"server_side_tool_usage_details":{"web_search_calls":8}}}`))
	if len(rc.vendorToolCounts) != 0 {
		t.Errorf("vendor disabled ⇒ no metering, got %v", rc.vendorToolCounts)
	}
}

// vendor.enabled:false passes vendor tools through UNBILLED, so the reserve must
// fold in NO vendor headroom even when the config names a vendor rate: the
// receipt never charges vendor fees (VendorRate is inactive) and the node
// advertises no vendor sizing fields, so any headroom here would over-lock the
// payer AND desync the proxy/client verifier (which reproduces 0 from the
// gated-out advertisement) into a C1 false-reject. Reserve == advertise == bill.
func TestToolFeeReserve_VendorDisabledNoHeadroom(t *testing.T) {
	rate := 6.0 // $6/1k calls = 6000 microUSDC/call; ×default cap 16 = 96000 if leaked
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	no := false
	cfg.Zs.ToolPricing = &config.ToolPricingConfig{
		Tools:  map[string]config.ToolRate{"web_search": {USDPer1kCalls: &rate}},
		Vendor: config.VendorToolConfig{Enabled: &no},
	}
	s := &Server{cfg: cfg} // s.tools nil ⇒ no zs_ term either
	got, err := s.toolFeeReserveMicroUSDC("m", effectiveRates{InputMicroUSDCPer1M: 2_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if got != 0 {
		t.Errorf("vendor.enabled:false must add no reserve headroom, got %d", got)
	}
}

// Sanity companion: the SAME named rate WITH vendor active does fold in headroom
// (call_cap default 16 × 6000), so the test above is proving the gate, not a
// generally-zero function.
func TestToolFeeReserve_VendorActiveHasHeadroom(t *testing.T) {
	rate := 6.0
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &config.ToolPricingConfig{
		Tools: map[string]config.ToolRate{"web_search": {USDPer1kCalls: &rate}},
	}
	s := &Server{cfg: cfg}
	got, err := s.toolFeeReserveMicroUSDC("m", effectiveRates{InputMicroUSDCPer1M: 2_000_000})
	if err != nil {
		t.Fatal(err)
	}
	if want := uint64(config.DefaultVendorToolCallCap) * 6000; got != want {
		t.Errorf("vendor active headroom = %d, want %d", got, want)
	}
}

func TestToolFeeMicroUSDC_NotBilledToolsNeverInheritCatchAll(t *testing.T) {
	rc := &requestContext{toolPricing: resolvedXAIPricing(t)}
	// The upstream reported these — mcp/computer_use really do run server-side —
	// but nobody charges per call for them, so the catch-all must not bill them.
	rc.vendorToolCounts = map[string]int{
		"mcp":          4,
		"computer_use": 2,
		"web_search":   1, // named at 6000
	}
	if got, want := (&Server{}).toolFeeMicroUSDC(rc), uint64(6000); got != want {
		t.Errorf("toolFeeMicroUSDC = %d, want %d (only web_search bills)", got, want)
	}
}

func TestToolFeeMicroUSDC_NamedMcpRateBills(t *testing.T) {
	// An operator whose upstream does charge for MCP names it; then it bills.
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.Zs.ToolPricing = &config.ToolPricingConfig{
		Tools: map[string]config.ToolRate{"mcp": {USDPer1kCalls: fp(5.0)}},
	}
	rc := &requestContext{toolPricing: cfg.ResolveToolPricing("grok-4.5")}
	rc.vendorToolCounts = map[string]int{"mcp": 4}
	if got, want := (&Server{}).toolFeeMicroUSDC(rc), uint64(20000); got != want {
		t.Errorf("toolFeeMicroUSDC = %d, want %d", got, want)
	}
}

func TestWarnStrippedVendorTools(t *testing.T) {
	newServer := func(buf *bytes.Buffer) *Server {
		return &Server{log: slog.New(slog.NewTextHandler(buf, nil))}
	}

	t.Run("dedupes per name for the process lifetime", func(t *testing.T) {
		var buf bytes.Buffer
		s := newServer(&buf)
		s.warnStrippedVendorTools("grok-4.5", []inject.StrippedTool{{Name: "web_search"}})
		s.warnStrippedVendorTools("grok-4.5", []inject.StrippedTool{{Name: "web_search"}})
		s.warnStrippedVendorTools("other-model", []inject.StrippedTool{{Name: "web_search"}, {Name: "x_search"}})
		if got := strings.Count(buf.String(), "tool=web_search"); got != 1 {
			t.Errorf("web_search warned %d times, want 1", got)
		}
		if got := strings.Count(buf.String(), "tool=x_search"); got != 1 {
			t.Errorf("x_search warned %d times, want 1", got)
		}
	})

	t.Run("nothing stripped logs nothing", func(t *testing.T) {
		var buf bytes.Buffer
		newServer(&buf).warnStrippedVendorTools("m", nil)
		if buf.Len() != 0 {
			t.Errorf("expected no log output, got %q", buf.String())
		}
	})

	t.Run("caller-supplied name is truncated and scrubbed", func(t *testing.T) {
		var buf bytes.Buffer
		s := newServer(&buf)
		s.warnStrippedVendorTools("m", []inject.StrippedTool{{Name: strings.Repeat("A", 100) + "\ninjected=1 x=\"y\""}})
		line := buf.String()
		if strings.Contains(line, "injected=1") {
			t.Error("caller-controlled text must not survive into the log line")
		}
		if strings.Contains(line, strings.Repeat("a", 65)) {
			t.Error("name must be truncated to 64 characters")
		}
		if !strings.Contains(line, "tool="+strings.Repeat("a", 64)) {
			t.Errorf("expected a 64-char lowercased name, got %q", line)
		}
	})

	t.Run("dedupe map is capped against caller-supplied keys", func(t *testing.T) {
		var buf bytes.Buffer
		s := newServer(&buf)
		for i := range strippedToolWarnCap * 2 {
			s.warnStrippedVendorTools("m", []inject.StrippedTool{{Name: fmt.Sprintf("tool_%d", i)}})
		}
		if got := s.strippedToolWarnN.Load(); got > strippedToolWarnCap {
			t.Errorf("dedupe map grew to %d, want it capped at %d", got, strippedToolWarnCap)
		}
		// The cap must RESET, not freeze: a caller flooding junk names must not be
		// able to mute the operator's diagnostic for the life of the process.
		buf.Reset()
		s.warnStrippedVendorTools("m", []inject.StrippedTool{{Name: "web_search"}})
		if !strings.Contains(buf.String(), "tool=web_search") {
			t.Error("a real strip must still be warned after the cap was exhausted")
		}
	})

	t.Run("one request cannot churn the whole cap", func(t *testing.T) {
		var buf bytes.Buffer
		s := newServer(&buf)
		many := make([]inject.StrippedTool, 300)
		for i := range many {
			many[i] = inject.StrippedTool{Name: fmt.Sprintf("junk_%d", i)}
		}
		s.warnStrippedVendorTools("m", many)
		if got := s.strippedToolWarnN.Load(); got > strippedToolWarnPerCall {
			t.Errorf("one request added %d names, want at most %d", got, strippedToolWarnPerCall)
		}
	})

	t.Run("advice matches the reason", func(t *testing.T) {
		var buf bytes.Buffer
		s := newServer(&buf)
		s.warnStrippedVendorTools("m", []inject.StrippedTool{
			{Name: "web_search", Reason: inject.StripStrictChat},
			{Name: "search_parameters", Reason: inject.StripChatSearchField},
			{Name: "x_search", Reason: inject.StripUnpriced},
		})
		out := buf.String()
		// A tool the operator ALREADY priced must not be told to price it.
		if !strings.Contains(out, "chat_server_tools: allow") {
			t.Error("a strict-chat strip must point at chat_server_tools")
		}
		// A top-level field can never appear in tool_pricing.tools.
		if !strings.Contains(out, "not a tools[] entry") {
			t.Error("a chat search field must be identified as a non-tool")
		}
		if !strings.Contains(out, "default_usd_per_1k_calls") {
			t.Error("a genuinely unpriced tool must still get the pricing advice")
		}
		if got := strings.Count(out, "tool pricing stripped a vendor server-side tool from a request"); got != 3 {
			t.Errorf("all three lines must share the grep prefix, got %d", got)
		}
	})
}

// Composed behavior of the node's resolved pricing and the shared sanitizer —
// the seam where the config's catch-all rules meet the request rewrite.
func TestResolvedPricingDrivesSanitize(t *testing.T) {
	sanitize := func(t *testing.T, tp config.ResolvedToolPricing, body string, isChat bool) (map[string]json.RawMessage, []inject.StrippedTool) {
		t.Helper()
		out, stripped, err := inject.SanitizeToolPricing([]byte(body), tp.VendorRate, inject.SanitizeOpts{
			Dialect:              tp.Dialect,
			IsChat:               isChat,
			AllowChatServerTools: tp.AllowChatServerTools,
			CallCap:              tp.CallCap,
		})
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(out, &obj); err != nil {
			t.Fatalf("sanitized body is not JSON: %v", err)
		}
		return obj, stripped
	}
	surviving := func(t *testing.T, obj map[string]json.RawMessage) map[string]bool {
		t.Helper()
		var arr []json.RawMessage
		if raw, ok := obj["tools"]; ok {
			_ = json.Unmarshal(raw, &arr)
		}
		names := map[string]bool{}
		for _, e := range arr {
			n, _ := inject.ClassifyToolEntry(e)
			names[n] = true
		}
		return names
	}

	const mixedTools = `{"model":"m","tools":[{"type":"mcp"},{"type":"custom","name":"c"},{"type":"web_search"}]}`

	t.Run("no tool_pricing block keeps free tools and strips the billable one", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		obj, stripped := sanitize(t, cfg.ResolveToolPricing("gpt-5"), mixedTools, false)
		names := surviving(t, obj)
		if !names["mcp"] || !names["custom"] {
			t.Errorf("free tools must reach the upstream, survivors = %v", names)
		}
		if names["web_search"] {
			t.Error("an unpriced billable tool must still be stripped by default")
		}
		if len(stripped) != 1 || stripped[0].Name != "web_search" {
			t.Errorf("stripped = %v, want [web_search]", stripped)
		}
	})

	t.Run("a catch-all does not resurrect billing for the free tools", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
		cfg.Zs.ToolPricing = &config.ToolPricingConfig{DefaultUSDPer1kCalls: fp(6.0)}
		tp := cfg.ResolveToolPricing("gpt-5")
		obj, stripped := sanitize(t, tp, mixedTools, false)
		if len(stripped) != 0 {
			t.Errorf("a catch-all prices web_search, so nothing should be stripped: %v", stripped)
		}
		// web_search is billable under the catch-all, so the cap applies...
		if string(obj["max_tool_calls"]) != "16" {
			t.Errorf("max_tool_calls = %s, want the default cap 16", obj["max_tool_calls"])
		}
		// ...but the free tools still bill nothing even if the upstream reports them.
		rc := &requestContext{toolPricing: tp}
		rc.vendorToolCounts = map[string]int{"mcp": 3, "custom": 3, "web_search": 1}
		if got, want := (&Server{}).toolFeeMicroUSDC(rc), uint64(6000); got != want {
			t.Errorf("fee = %d, want %d (only web_search bills)", got, want)
		}
	})

	t.Run("a zero catch-all passes everything through and bills nothing", func(t *testing.T) {
		cfg := &config.Config{}
		cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
		cfg.Zs.ToolPricing = &config.ToolPricingConfig{DefaultUSDPer1kCalls: fp(0)}
		tp := cfg.ResolveToolPricing("grok-4.5")
		// Strict chat is the default, and a zero rate survives it.
		obj, stripped := sanitize(t, tp, mixedTools, true)
		names := surviving(t, obj)
		for _, want := range []string{"mcp", "custom", "web_search"} {
			if !names[want] {
				t.Errorf("%q should survive a zero catch-all, survivors = %v", want, names)
			}
		}
		if len(stripped) != 0 {
			t.Errorf("nothing should be stripped, got %v", stripped)
		}
		rc := &requestContext{toolPricing: tp}
		rc.vendorToolCounts = map[string]int{"web_search": 12}
		if got := (&Server{}).toolFeeMicroUSDC(rc); got != 0 {
			t.Errorf("fee = %d, want 0", got)
		}
	})
}
