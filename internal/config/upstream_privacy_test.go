/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"gopkg.in/yaml.v3"
)

// The operator-facing YAML key, pinned literally. The JSON keys in this feature
// are pinned (`retention` on the wire, on the policy hash); this one was not,
// so a rename would leave the operator's `upstream_zdr_declared: true` bound to
// nothing — the knob silently inert, the node quietly advertising no tier, and
// the key still printed in the config template and the operator guide.
func TestUpstreamZDRDeclared_YAMLKey(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("llm:\n  upstream_zdr_declared: true\nimage_llm:\n  upstream_zdr_declared: true\n"), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !cfg.LLM.UpstreamZDRDeclared {
		t.Error("llm.upstream_zdr_declared did not bind")
	}
	if !cfg.ImageLLM.UpstreamZDRDeclared {
		t.Error("image_llm.upstream_zdr_declared did not bind")
	}
}

func TestEnforcesUpstreamPrivacy(t *testing.T) {
	cases := map[string]bool{
		"https://openrouter.ai/api/v1":     true,
		"https://OpenRouter.ai/api/v1":     true,
		"https://api.x.ai/v1":              false,
		"https://api.openai.com/v1":        false,
		"https://api.z.ai/api/paas/v4":     false,
		"http://127.0.0.1:8000/v1":         false,
		"https://openrouter.example.com/v": false,
		"":                                 false,
	}
	for base, want := range cases {
		t.Run(base, func(t *testing.T) {
			if got := (OpenAIConfig{BaseURL: base}).EnforcesUpstreamPrivacy(); got != want {
				t.Errorf("text: EnforcesUpstreamPrivacy() = %v, want %v", got, want)
			}
			if got := (OpenAIImageConfig{BaseURL: base}).EnforcesUpstreamPrivacy(); got != want {
				t.Errorf("image: EnforcesUpstreamPrivacy() = %v, want %v", got, want)
			}
		})
	}
}

// tool_pricing.vendor.dialect is an operator override that WINS over the
// inferred dialect, so a gate reading the resolved value would make
// `dialect: generic` a way to release the privacy pin — reachable by an operator
// tuning tool prices who never intended to touch privacy at all.
//
// There IS exactly one key that releases the pin, and it is
// `allow_upstream_retention` (see the route-level tests below). This is about
// the OTHER one: a second, undocumented path to the same outcome, which is the
// thing that must not exist. Note what this asserts on — the URL-level
// OpenAIConfig predicate, which the opt-out deliberately does not live on, so
// this test says the same thing after the opt-out as before it.
func TestEnforcesUpstreamPrivacy_DialectOverrideCannotDisableIt(t *testing.T) {
	cfg := &Config{}
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	cfg.Zs.ToolPricing = &ToolPricingConfig{
		Vendor: VendorToolConfig{Dialect: string(inject.DialectGeneric)},
	}

	// Half one: the override is genuinely live. Without this the test below
	// could pass because the knob does nothing at all, which would prove
	// nothing about the gate.
	if got := cfg.ResolveToolPricing("m").Dialect; got != inject.DialectGeneric {
		t.Fatalf("precondition failed: the dialect override is not in effect (resolved %q) — this test cannot say anything about the gate", got)
	}

	// Half two: the gate is unmoved by it.
	if !cfg.LLM.OpenAI.EnforcesUpstreamPrivacy() {
		t.Error("tool_pricing.vendor.dialect disabled the upstream-privacy gate; it must key off inject.InferDialect(base_url)")
	}

	// Half three: and it stays unmoved beside the REAL knob, in both of that
	// knob's positions. The two mechanisms must be independent — a dialect
	// override that only fails to disable the gate while the opt-out happens to
	// be off would be no guarantee at all.
	for _, allow := range []bool{false, true} {
		cfg.LLM.Provider = "openai_passthrough"
		cfg.LLM.AllowUpstreamRetention = allow
		if !cfg.LLM.OpenAI.EnforcesUpstreamPrivacy() {
			t.Errorf("allow=%v: the dialect override reached the URL-level gate", allow)
		}
		if got, want := cfg.LLM.EnforcesUpstreamPrivacy(), !allow; got != want {
			t.Errorf("allow=%v: route-level EnforcesUpstreamPrivacy() = %v, want %v — only allow_upstream_retention may move this", allow, got, want)
		}
	}
}

// The operator-facing YAML key for the opt-out, pinned literally — the twin of
// TestUpstreamZDRDeclared_YAMLKey and for the same failure. A rename leaves the
// operator's `allow_upstream_retention: true` bound to nothing: the node keeps
// pinning, keeps refusing to boot on a model with no ZDR endpoint, and keeps
// advertising `upstream_enforced` — while the key sits in their config file and
// in the operator guide looking as though it did something.
func TestAllowUpstreamRetention_YAMLKey(t *testing.T) {
	var cfg Config
	if err := yaml.Unmarshal([]byte("llm:\n  allow_upstream_retention: true\nimage_llm:\n  allow_upstream_retention: true\n"), &cfg); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !cfg.LLM.AllowUpstreamRetention {
		t.Error("llm.allow_upstream_retention did not bind")
	}
	if !cfg.ImageLLM.AllowUpstreamRetention {
		t.Error("image_llm.allow_upstream_retention did not bind")
	}

	// It must NOT be under `llm.openai:`. The key's placement is what gives it
	// UsesOpenAIBlock() narrowing, and an operator following a doc that put it
	// one level too deep would get silence rather than an error.
	var nested Config
	if err := yaml.Unmarshal([]byte("llm:\n  openai:\n    allow_upstream_retention: true\n"), &nested); err != nil {
		t.Fatalf("unmarshal nested: %v", err)
	}
	if nested.LLM.AllowUpstreamRetention {
		t.Error("llm.openai.allow_upstream_retention bound to the route-level field — the key has two homes")
	}
}

// The route-level predicates, on BOTH axes.
//
// Both, deliberately: a table over the flag alone would leave the base_url
// gating unobserved, and an implementation that ignored the URL entirely — and
// so claimed to release a pin on upstreams that never had one — would pass it.
// The complementarity assertion is the other half: the two predicates must
// partition the OpenRouter case rather than merely disagree somewhere.
func TestRouteLevelUpstreamPrivacy(t *testing.T) {
	for _, base := range []string{
		"https://openrouter.ai/api/v1",
		"https://api.openai.com/v1",
		"https://api.x.ai/v1",
		"",
	} {
		for _, allow := range []bool{false, true} {
			isOpenRouter := base == "https://openrouter.ai/api/v1"

			t.Run("text/"+base+"/allow="+boolStr(allow), func(t *testing.T) {
				c := LLMConfig{
					Provider:               "openai_passthrough",
					AllowUpstreamRetention: allow,
					OpenAI:                 OpenAIConfig{BaseURL: base},
				}
				checkRoutePrivacy(t, c.EnforcesUpstreamPrivacy(), c.PermitsUpstreamRetention(), isOpenRouter, allow)
			})

			t.Run("image/"+base+"/allow="+boolStr(allow), func(t *testing.T) {
				c := ImageLLMConfig{
					Provider:               ImageBackendOpenAIPassthrough,
					AllowUpstreamRetention: allow,
					OpenAI:                 OpenAIImageConfig{BaseURL: base},
				}
				checkRoutePrivacy(t, c.EnforcesUpstreamPrivacy(), c.PermitsUpstreamRetention(), isOpenRouter, allow)
			})
		}
	}
}

// A route that does not use the openai block answers NO to both questions,
// however its stale base_url reads.
//
// This is the UsesOpenAIBlock() narrowing the key's placement buys, and it is
// the case the knob is most likely to meet in the wild: validateLocalLLM neither
// reads nor clears llm.openai.base_url, so an operator migrating off a hosted
// passthrough onto local weights legally leaves the old URL behind — and, now,
// possibly an old opt-out with it. Neither may speak for a route whose prompts
// never reach that upstream: the pin is not "released" on a route that never
// sends, and a stale flag must not make the doctor and the startup WARN report a
// live weakening that is not happening.
func TestRouteLevelUpstreamPrivacy_InertOffTheOpenAIBlock(t *testing.T) {
	for _, provider := range []string{"", "local", "vertexai"} {
		t.Run("text/"+provider, func(t *testing.T) {
			c := LLMConfig{
				Provider:               provider,
				AllowUpstreamRetention: true,
				OpenAI:                 OpenAIConfig{BaseURL: "https://openrouter.ai/api/v1"},
			}
			if c.EnforcesUpstreamPrivacy() {
				t.Error("EnforcesUpstreamPrivacy() on a route that never posts to llm.openai")
			}
			if c.PermitsUpstreamRetention() {
				t.Error("PermitsUpstreamRetention() on a route that never posts to llm.openai — a stale flag is reported as a live weakening")
			}
		})
	}
	for _, provider := range []string{"", "comfyui", "comfyui_cloud"} {
		t.Run("image/"+provider, func(t *testing.T) {
			c := ImageLLMConfig{
				Provider:               provider,
				AllowUpstreamRetention: true,
				OpenAI:                 OpenAIImageConfig{BaseURL: "https://openrouter.ai/api/v1"},
			}
			if c.EnforcesUpstreamPrivacy() || c.PermitsUpstreamRetention() {
				t.Error("an image route that never posts to image_llm.openai answered one of the two privacy questions")
			}
		})
	}
}

func checkRoutePrivacy(t *testing.T, enforces, permits, isOpenRouter, allow bool) {
	t.Helper()
	if want := isOpenRouter && !allow; enforces != want {
		t.Errorf("EnforcesUpstreamPrivacy() = %v, want %v", enforces, want)
	}
	if want := isOpenRouter && allow; permits != want {
		t.Errorf("PermitsUpstreamRetention() = %v, want %v", permits, want)
	}
	// Complementary exactly where there is a pin, and both false everywhere
	// else. Stated as its own check because the two predicates are separate
	// expressions that could drift into overlapping (a route both enforcing and
	// permitting) or into a gap (an OpenRouter route doing neither, which is
	// what a `&&`/`||` slip in one of them produces).
	if isOpenRouter && enforces == permits {
		t.Errorf("on OpenRouter the two predicates must partition; got enforces=%v permits=%v", enforces, permits)
	}
	if !isOpenRouter && (enforces || permits) {
		t.Errorf("off OpenRouter both must be false; got enforces=%v permits=%v", enforces, permits)
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// The startup WARN, which is the only thing that tells an operator at RUN time
// that they weakened their posture — doctor is opt-in, and a config written once
// is read at every boot by someone who may not have written it.
//
// Two things are pinned beyond "a warning exists". The LEVEL, because diag
// carries it through to the daemon's logger and an INFO here would put a privacy
// weakening in the same stream as routine startup noise. And the word TRAIN,
// because `allow_upstream_retention` reads as "ZDR off": an operator who stops
// at the name misses that data_collection: deny went with it, re-enabling
// OpenRouter's free endpoints that train on request data. That clause is one
// copy-edit from vanishing and nothing else in the suite would notice.
func TestWarnUpstreamRetentionAllowed(t *testing.T) {
	warnings := func(mutate func(*Config)) []Diagnostic {
		cfg := &Config{}
		cfg.LLM.Provider = "openai_passthrough"
		cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		mutate(cfg)
		warnUpstreamRetentionAllowed(cfg)
		return cfg.Diagnostics()
	}
	find := func(t *testing.T, ds []Diagnostic, substr string) Diagnostic {
		t.Helper()
		for _, d := range ds {
			if strings.Contains(d.Msg, substr) {
				return d
			}
		}
		t.Fatalf("no diagnostic containing %q; got %+v", substr, ds)
		return Diagnostic{}
	}

	t.Run("live", func(t *testing.T) {
		d := find(t, warnings(func(c *Config) { c.LLM.AllowUpstreamRetention = true }),
			"llm.allow_upstream_retention is ENABLED")
		if d.Level != slog.LevelWarn {
			t.Errorf("Level = %v, want WARN — a privacy weakening must not log at the level of routine startup noise", d.Level)
		}
		if !strings.Contains(d.Msg, "TRAIN") {
			t.Errorf("the warning does not mention training, so half of what this knob does goes unsaid: %q", d.Msg)
		}
	})

	t.Run("inert", func(t *testing.T) {
		ds := warnings(func(c *Config) {
			c.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
			c.LLM.AllowUpstreamRetention = true
		})
		d := find(t, ds, "llm.allow_upstream_retention is set but has no effect")
		if d.Level != slog.LevelWarn {
			t.Errorf("Level = %v, want WARN", d.Level)
		}
		for _, x := range ds {
			if strings.Contains(x.Msg, "is ENABLED") {
				t.Errorf("an inert flag was announced as a live weakening: %q", x.Msg)
			}
		}
	})

	// The image route warns on its own. Without this a single warning keyed off
	// the text route passes both cases above while leaving an image-only opt-out
	// completely silent.
	t.Run("image route", func(t *testing.T) {
		ds := warnings(func(c *Config) {
			c.ImageLLM.Provider = ImageBackendOpenAIPassthrough
			c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
			c.ImageLLM.AllowUpstreamRetention = true
		})
		find(t, ds, "image_llm.allow_upstream_retention is ENABLED")
		for _, d := range ds {
			if strings.Contains(d.Msg, "llm.allow_upstream_retention is ENABLED") &&
				!strings.Contains(d.Msg, "image_llm.") {
				t.Errorf("the image opt-out produced a text-route warning: %q", d.Msg)
			}
		}
	})

	// Unset says nothing. Without this the cases above are satisfied by a
	// warning emitted unconditionally, which would tell every operator on every
	// boot that their pin was released.
	t.Run("unset is silent", func(t *testing.T) {
		if ds := warnings(func(*Config) {}); len(ds) != 0 {
			t.Errorf("want silence on a config that never set the flag, got %+v", ds)
		}
	})

	// …and Load() actually REACHES it.
	//
	// Every case above drives the leaf directly, so together they pin what the
	// warning says and nothing whatever about whether anything says it. Drop the
	// call site and a node boots with the pin released and no runtime signal at
	// all, leaving `zs-node doctor` — which is opt-in — as the only surface.
	// That is exactly the case the warning exists for: a config written once is
	// read at every boot by someone who may not have written it.
	//
	// Through Load and a real file, not validate() on a hand-built struct. Load
	// is what the daemon calls, and it applies the defaults validate demands
	// before it — a bare struct dies on `logging.level` long before the warning,
	// so a validate()-level test would have to keep a growing list of unrelated
	// fields alive just to reach the line it is checking. This also makes the
	// test sensitive to the warning being reordered behind ANY earlier return.
	t.Run("Load reaches it", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		yaml := "zs:\n  operator_id: 1\n  node_id: 1\n  models:\n    m:\n      pricing:\n        input_rate: 1\n        output_rate: 2\n" +
			"llm:\n  provider: openai_passthrough\n  allow_upstream_retention: true\n  openai:\n    base_url: \"https://openrouter.ai/api/v1\"\n    api_key: \"k\"\n"
		if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg, err := Load(path)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		// Precondition: the opt-out is actually live on this config. Without it
		// a typo in the YAML above turns the assertion into a test of nothing.
		if !cfg.LLM.PermitsUpstreamRetention() {
			t.Fatalf("precondition: the fixture did not release the pin")
		}
		for _, d := range cfg.Diagnostics() {
			if strings.Contains(d.Msg, "llm.allow_upstream_retention is ENABLED") {
				return
			}
		}
		t.Fatalf("Load() never emitted the opt-out warning; a node would boot with the pin released and say nothing. got %+v", cfg.Diagnostics())
	})
}
