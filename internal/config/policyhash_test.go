/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// basePolicyConfig returns a fresh, representative *Config each call so two
// independent constructions can be compared for hash determinism. It layers a
// small model catalog + a non-zero minimum charge on top of defaults() so the
// policy view exercises every branch (pricing, context/modalities/reasoning,
// image-model billing, image tools, built-in tools, rate limits). PolicyHash
// runs no validation, so it's fine that this catalog wouldn't all pass Load()
// (e.g. a chat model carrying both context and image_tools).
func basePolicyConfig() *Config {
	cfg := defaults()
	cfg.Zs.MaxActiveTickets = 12
	cfg.Zs.TicketTTL = 30 * time.Second
	cfg.Zs.MinCharge = MinChargeConfig{OutputTokens: 1000, AlgoTxns: 9}
	cfg.Zs.Oracle.Source = "coingecko"
	cfg.Zs.Models = map[string]ModelConfig{
		"gpt-4o-mini": {
			Pricing: &ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.60)},
			Context: &ModelContextConfig{
				ContextWindow:    128000,
				MaxOutputTokens:  16384,
				InputModalities:  []string{"text", "image"},
				OutputModalities: []string{"text"},
				Tags:             []string{"general"},
				ToolUse:          boolPtr(true),
				Reasoning: &ModelReasoningConfig{
					Supported:      true,
					AllowedEfforts: []string{"low", "high"},
					DefaultEffort:  "low",
				},
			},
			// A chat model that also offers the hayai image tools, dispatching
			// into the "sdxl" image-route model below — so the image_tools
			// branch of policyView is exercised.
			ImageTools: &ImageToolsConfig{
				Generation: &ImageToolConfig{Enabled: boolPtr(true), Model: "sdxl", Rate: Rate(0.08), MaxN: 2},
				Edit:       &ImageToolConfig{Enabled: boolPtr(true), Model: "sdxl", Rate: Rate(0.09), MaxN: 1},
			},
		},
		"llama-free": {
			// Explicitly free (always free, never inherits the default).
			Pricing: &ModelPricing{InputRate: Rate(0), OutputRate: Rate(0)},
		},
		"sdxl": {
			// An image-route model. Backend + the image rates +
			// max_n are policy (they govern capability and price); the comfyui
			// template paths are deployment-specific and excluded from the
			// fingerprint — see TestPolicyHash_InsensitiveToNonPolicy.
			Image: &ImageConfig{
				Backend:  "comfyui",
				Rate:     Rate(0.10),
				EditRate: Rate(0.15),
				MaxN:     4,
				ComfyUI: &ImageComfyUIBlock{
					TemplatePath:     "/srv/workflows/sdxl-gen.json",
					EditTemplatePath: "/srv/workflows/sdxl-edit.json",
				},
			},
		},
	}
	return cfg
}

// TestPolicyHash_LongContextTierOmittedWhenAbsent pins the no-churn property: a
// config WITHOUT a long_context tier canonicalizes with no long_context key, so
// its PolicyHash stays byte-identical to a pre-tier binary's — shipping the
// feature doesn't churn every operator's config_hash on upgrade. Adding a tier
// DOES change the hash and emits the key.
// An Algorand node can't set lamports, so emitting the key at zero would move
// every existing node's config_hash.
func TestPolicyHash_LamportsOmittedWhenUnset(t *testing.T) {
	b, err := json.Marshal(basePolicyConfig().Zs.policyView())
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(b), "lamports") {
		t.Fatalf("a config without lamports must not emit the key: %s", b)
	}
}

func TestPolicyHash_LongContextTierOmittedWhenAbsent(t *testing.T) {
	base := basePolicyConfig()
	b, err := json.Marshal(base.Zs.policyView())
	if err != nil {
		t.Fatalf("marshal base: %v", err)
	}
	if strings.Contains(string(b), "long_context") {
		t.Fatalf("a tier-less config must not emit a long_context key (config_hash would churn on upgrade): %s", b)
	}

	tiered := basePolicyConfig()
	m := tiered.Zs.Models["gpt-4o-mini"]
	p := *m.Pricing // gpt-4o-mini base is $0.15/$0.60; a $0.30/$1.20 tier is a valid surcharge
	p.LongContext = &LongContextPricing{ThresholdTokens: 200000, InputRate: Rate(0.30), OutputRate: Rate(1.20), CacheReadRate: Rate(0.075)}
	m.Pricing = &p
	tiered.Zs.Models["gpt-4o-mini"] = m

	if base.PolicyHash() == tiered.PolicyHash() {
		t.Fatal("adding a long_context tier must change the policy hash")
	}
	tv, err := json.Marshal(tiered.Zs.policyView())
	if err != nil {
		t.Fatalf("marshal tiered: %v", err)
	}
	if !strings.Contains(string(tv), "long_context") {
		t.Fatalf("a tiered config should emit a long_context key: %s", tv)
	}
}

func TestPolicyHash_Format(t *testing.T) {
	h := basePolicyConfig().PolicyHash()
	if !strings.HasPrefix(h, "sha256:") {
		t.Fatalf("want sha256: prefix, got %q", h)
	}
	if got := len(h); got != len("sha256:")+64 {
		t.Fatalf("want %d chars (sha256: + 64 hex), got %d: %q", len("sha256:")+64, got, h)
	}
}

func TestPolicyHash_Deterministic(t *testing.T) {
	a := basePolicyConfig()
	b := basePolicyConfig()
	if a.PolicyHash() != b.PolicyHash() {
		t.Fatalf("two independently-built identical configs hashed differently:\n  %s\n  %s",
			a.PolicyHash(), b.PolicyHash())
	}
	// Stable across repeated calls on the same config (map iteration order
	// is randomized per range, so this also guards the sort).
	if a.PolicyHash() != a.PolicyHash() {
		t.Fatalf("PolicyHash not stable across repeated calls")
	}
}

// Reordering a set-like string field (modalities here; same applies to tags
// and allowed_efforts) must not change the hash — the lists are sorted before
// hashing.
func TestPolicyHash_OrderIndependentSets(t *testing.T) {
	a := basePolicyConfig()
	b := basePolicyConfig()
	mb := b.Zs.Models["gpt-4o-mini"]
	ctx := *mb.Context
	ctx.InputModalities = []string{"image", "text"} // reversed vs base
	mb.Context = &ctx
	b.Zs.Models["gpt-4o-mini"] = mb
	if a.PolicyHash() != b.PolicyHash() {
		t.Fatalf("reordering a model's input modalities changed the hash")
	}
}

func TestPolicyHash_SensitiveToPolicy(t *testing.T) {
	base := basePolicyConfig().PolicyHash()
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"model output rate", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			m.Pricing = &ModelPricing{InputRate: Rate(0.15), OutputRate: Rate(0.99)}
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"model context window", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			ctx := *m.Context
			ctx.ContextWindow = 64000
			m.Context = &ctx
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"add a model", func(c *Config) {
			c.Zs.Models["new"] = ModelConfig{Pricing: &ModelPricing{InputRate: Rate(1), OutputRate: Rate(1)}}
		}},
		{"default pricing", func(c *Config) {
			c.Zs.DefaultPricing = &ModelPricing{InputRate: Rate(0.5), OutputRate: Rate(0.5)}
		}},
		{"min charge output tokens", func(c *Config) { c.Zs.MinCharge.OutputTokens = 2000 }},
		{"min charge algo txns", func(c *Config) { c.Zs.MinCharge.AlgoTxns = 0 }},
		{"min charge lamports", func(c *Config) { c.Zs.MinCharge.Lamports = 20_000 }},
		{"global max active tickets", func(c *Config) { c.Zs.MaxActiveTickets = 99 }},
		{"ticket ttl", func(c *Config) { c.Zs.TicketTTL = 99 * time.Second }},
		{"toggle web search tool", func(c *Config) { c.Zs.BuiltinTools.WebSearch.Enabled = boolPtr(false) }},
		{"builtin max iterations", func(c *Config) { c.Zs.BuiltinTools.MaxIterations = 3 }},
		{"web read max bytes", func(c *Config) { c.Zs.BuiltinTools.WebRead.MaxBytes = 32 * 1024 }},
		{"reserve rate-limit bucket", func(c *Config) { c.Zs.RateLimits.ReservePerIP.RPS = 999 }},
		{"oracle source", func(c *Config) { c.Zs.Oracle.Source = "other" }},
		{"relay only", func(c *Config) { c.Zs.RelayOnly = true }},
		{"model tool_use", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			ctx := *m.Context
			ctx.ToolUse = boolPtr(false)
			m.Context = &ctx
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"model reasoning default effort", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			ctx := *m.Context
			r := *ctx.Reasoning
			r.DefaultEffort = "high"
			ctx.Reasoning = &r
			m.Context = &ctx
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"model tags", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			ctx := *m.Context
			ctx.Tags = []string{"general", "vision"}
			m.Context = &ctx
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"image backend", func(c *Config) {
			m := c.Zs.Models["sdxl"]
			img := *m.Image
			img.Backend = "comfyui_cloud"
			m.Image = &img
			c.Zs.Models["sdxl"] = m
		}},
		{"image rate", func(c *Config) {
			m := c.Zs.Models["sdxl"]
			img := *m.Image
			img.Rate = Rate(0.20)
			m.Image = &img
			c.Zs.Models["sdxl"] = m
		}},
		{"image max_n", func(c *Config) {
			m := c.Zs.Models["sdxl"]
			img := *m.Image
			img.MaxN = 8
			m.Image = &img
			c.Zs.Models["sdxl"] = m
		}},
		{"image tool generation rate", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			it := *m.ImageTools
			gen := *it.Generation
			gen.Rate = Rate(0.012345)
			it.Generation = &gen
			m.ImageTools = &it
			c.Zs.Models["gpt-4o-mini"] = m
		}},
		{"image tool edit disabled", func(c *Config) {
			m := c.Zs.Models["gpt-4o-mini"]
			it := *m.ImageTools
			edit := *it.Edit
			edit.Enabled = boolPtr(false)
			it.Edit = &edit
			m.ImageTools = &it
			c.Zs.Models["gpt-4o-mini"] = m
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := basePolicyConfig()
			tc.mut(c)
			if got := c.PolicyHash(); got == base {
				t.Fatalf("hash unchanged after mutating policy field %q", tc.name)
			}
		})
	}
}

// The allow-list guard: mutating a deployment / identity / infra / secret /
// operational-tuning field must NOT move the hash. This is what makes the
// fingerprint portable across a fleet and is the regression guard against
// accidentally widening the policy view.
func TestPolicyHash_InsensitiveToNonPolicy(t *testing.T) {
	base := basePolicyConfig().PolicyHash()
	cases := []struct {
		name string
		mut  func(*Config)
	}{
		{"server listen", func(c *Config) { c.Server.Listen = ":9999" }},
		{"server private listen", func(c *Config) { c.Server.PrivateListen = ":9998" }},
		{"openai api key (secret)", func(c *Config) { c.LLM.OpenAI.APIKey = "sk-secret" }},
		{"openai base url", func(c *Config) { c.LLM.OpenAI.BaseURL = "https://example.com/v1" }},
		{"algod token (secret)", func(c *Config) { c.Algod.Token = "tok" }},
		{"algod network", func(c *Config) { c.Algod.Network = "mainnet" }},
		{"operator id", func(c *Config) { c.Zs.OperatorID = 4242 }},
		{"owner addr", func(c *Config) { c.Zs.OwnerAddr = "AAAAOWNER" }},
		{"signing addr", func(c *Config) { c.Zs.SigningAddr = "BBBBSIGN" }},
		{"escrow app id", func(c *Config) { c.Zs.EscrowAppID = 777 }},
		{"settlement db path", func(c *Config) { c.Zs.SettlementDBPath = "/tmp/s.db" }},
		{"inject safety identifier", func(c *Config) { c.Zs.InjectSafetyIdentifier = !c.Zs.InjectSafetyIdentifier }},
		{"oracle refresh interval (tuning)", func(c *Config) { c.Zs.Oracle.RefreshInterval = 99 * time.Second }},
		{"oracle max staleness (tuning)", func(c *Config) { c.Zs.Oracle.MaxStaleness = 99 * time.Minute }},
		{"allow private relay targets (dev opt-out)", func(c *Config) { c.Zs.AllowPrivateRelayTargets = true }},
		// The web_read SSRF opt-out is a localnet dev knob, like its relay
		// counterpart above: a dev node must fingerprint identically to the
		// production node whose policy it mirrors.
		{"web read allow private targets (dev opt-out)", func(c *Config) {
			c.Zs.BuiltinTools.WebRead.AllowPrivateTargets = true
		}},
		// max_download is a resource budget, not a rate card. Two nodes serving
		// an identical catalogue at identical prices must not fingerprint
		// differently because one has less RAM — otherwise the documented
		// fleet-uniformity check (`jq -r .config_hash` across nodes) reads
		// heterogeneous hardware as policy drift. Keeping it out also means
		// adding this knob needed no policyHashScheme bump, so no node's
		// advertised hash moved.
		{"web read max download (resource budget)", func(c *Config) {
			c.Zs.BuiltinTools.WebRead.MaxDownload = 1 << 20
		}},
		// Same call: how many pages a node converts at once is a memory/latency
		// tradeoff sized to its box, not part of what it serves.
		{"web read max concurrent (resource budget)", func(c *Config) {
			c.Zs.BuiltinTools.WebRead.MaxConcurrent = 1
		}},
		// Deployment-specific: the comfyui workflow template paths are
		// intentionally excluded from the policy view (see policyModelFor's
		// image branch), so moving them must not move the fingerprint.
		{"image gen template path (deployment-specific)", func(c *Config) {
			m := c.Zs.Models["sdxl"]
			img := *m.Image
			cu := *img.ComfyUI
			cu.TemplatePath = "/var/lib/other/sdxl-gen.json"
			img.ComfyUI = &cu
			m.Image = &img
			c.Zs.Models["sdxl"] = m
		}},
		{"image edit template path (deployment-specific)", func(c *Config) {
			m := c.Zs.Models["sdxl"]
			img := *m.Image
			cu := *img.ComfyUI
			cu.EditTemplatePath = "/var/lib/other/sdxl-edit.json"
			img.ComfyUI = &cu
			m.Image = &img
			c.Zs.Models["sdxl"] = m
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := basePolicyConfig()
			tc.mut(c)
			if got := c.PolicyHash(); got != base {
				t.Fatalf("hash changed after mutating non-policy field %q", tc.name)
			}
		})
	}
}

// A minimal config (nil Models map, nil pricing/context pointers) must not
// panic and must produce a well-formed hash.
func TestPolicyHash_NilSafe(t *testing.T) {
	cfg := &Config{}
	h := cfg.PolicyHash()
	if !strings.HasPrefix(h, "sha256:") || len(h) != len("sha256:")+64 {
		t.Fatalf("nil-safe hash malformed: %q", h)
	}
}
