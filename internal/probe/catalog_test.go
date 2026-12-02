/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// loadTestCatalog returns the fixture pinned to xAI, which is what a node
// pointed at api.x.ai gets. The fixture deliberately lists grok-4.5 under
// three providers at the same richness (see TestCatalog_PrefersConfiguredProvider*),
// so without a pin the grok assertions below would be reading a reseller's
// rate card instead of xAI's.
func loadTestCatalog(t *testing.T) *Catalog {
	t.Helper()
	cat := loadTestCatalogUnpinned(t)
	cat.PreferProvider("https://api.x.ai/v1", "")
	return cat
}

// loadTestCatalogUnpinned returns the fixture with no provider preference, for
// the tests that exercise the fallback ordering itself.
func loadTestCatalogUnpinned(t *testing.T) *Catalog {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "models.dev.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	cat, err := parseCatalog(raw)
	if err != nil {
		t.Fatalf("parseCatalog: %v", err)
	}
	return cat
}

// The catalog's `cost` is already USD per 1M — the same unit
// zs.models[].pricing uses — so a matched value must land in the config
// unconverted. config.example.yaml documents grok-4.5 at exactly these rates.
func TestCatalog_PricingUnitsMatchConfig(t *testing.T) {
	e := loadTestCatalog(t).Lookup("grok-4.5")
	if e == nil {
		t.Fatal("grok-4.5 not found")
	}
	p := e.pricing()
	if p == nil {
		t.Fatal("no pricing")
	}
	if p.Input != 2.0 || p.Output != 6.0 {
		t.Errorf("rates = %v/%v, want 2/6 USD per 1M", p.Input, p.Output)
	}
	if p.CacheRead == nil || *p.CacheRead != 0.30 {
		t.Errorf("cache_read = %v, want 0.30", p.CacheRead)
	}
}

// The catalog carries xAI/Grok's context-size cliff under cost.tiers (a
// "context"-typed tier whose `size` is the threshold). pricing() must project it
// onto the long-context surcharge, reading the structured `tiers` — NOT the
// redundant `context_over_200k` convenience mirror.
func TestCatalog_ProjectsLongContextTier(t *testing.T) {
	e := loadTestCatalog(t).Lookup("grok-4.5")
	if e == nil {
		t.Fatal("grok-4.5 not found")
	}
	p := e.pricing()
	if p == nil || p.LongContext == nil {
		t.Fatalf("no long-context tier projected: %+v", p)
	}
	lc := p.LongContext
	if lc.ThresholdTokens != 200000 {
		t.Errorf("threshold = %d, want 200000", lc.ThresholdTokens)
	}
	if lc.Input != 4.0 || lc.Output != 12.0 {
		t.Errorf("high rates = %v/%v, want 4/12 USD per 1M", lc.Input, lc.Output)
	}
	if lc.CacheRead == nil || *lc.CacheRead != 0.6 {
		t.Errorf("high cache_read = %v, want 0.6", lc.CacheRead)
	}
}

// A flat-priced model (no cost.tiers) projects no tier.
func TestCatalog_NoTierWhenAbsent(t *testing.T) {
	cat := loadTestCatalog(t)
	for _, id := range []string{"gpt-4o-mini", "claude-sonnet-4"} {
		if e := cat.Lookup(id); e != nil {
			if p := e.pricing(); p != nil && p.LongContext != nil {
				t.Errorf("%s: unexpected long-context tier %+v", id, p.LongContext)
			}
		}
	}
}

func TestCatalog_ProjectsOntoModel(t *testing.T) {
	m := &Model{ID: "grok-4.5"}
	applyCatalog(m, loadTestCatalog(t).Lookup("grok-4.5"))

	if m.ContextWindow != 200000 {
		t.Errorf("context window = %d, want 200000", m.ContextWindow)
	}
	if m.MaxOutputTokens != 64000 {
		t.Errorf("max output = %d, want 64000", m.MaxOutputTokens)
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Errorf("tool_use = %v, want true", m.ToolUse)
	}
	if m.Reasoning == nil || !m.Reasoning.Supported {
		t.Fatalf("reasoning = %v, want supported", m.Reasoning)
	}
	if got := strings.Join(m.Reasoning.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed efforts = %q", got)
	}
	// "pdf" is a catalog modality the node's config has no meaning for and
	// must not leak into input_modalities.
	if hasString(m.InputModalities, "pdf") {
		t.Errorf("input modalities = %v, want no pdf", m.InputModalities)
	}
	if !hasString(m.InputModalities, "image") || m.InputModalities[0] != "text" {
		t.Errorf("input modalities = %v, want text first plus image", m.InputModalities)
	}
}

// The same model appears under several providers with different amounts of
// detail; the flattener must keep the richest entry.
func TestCatalog_KeepsRichestDuplicate(t *testing.T) {
	e := loadTestCatalog(t).Lookup("Qwen/Qwen2.5-7B-Instruct")
	if e == nil {
		t.Fatal("Qwen2.5 not found")
	}
	if e.Provider != "together" {
		t.Errorf("provider = %q, want together (the entry with limits and cost)", e.Provider)
	}
	if e.Limit.Context != 32768 {
		t.Errorf("context = %d, want 32768", e.Limit.Context)
	}
}

// A locally-served model is spelled with the org stripped and a quant suffix
// bolted on; it still has to find its upstream card.
func TestCatalog_LookupNormalization(t *testing.T) {
	cat := loadTestCatalog(t)
	for _, id := range []string{
		"Qwen/Qwen2.5-7B-Instruct",
		"qwen2.5-7b-instruct",
		"Qwen2.5-7B-Instruct-Q4_K_M",
		"qwen2.5-7b-instruct-awq",
		"qwen2.5-7b-instruct:latest",
		"Qwen/Qwen2.5-7B-Instruct-GPTQ-Int4",
	} {
		t.Run(id, func(t *testing.T) {
			if cat.Lookup(id) == nil {
				t.Errorf("%q did not match the catalog entry", id)
			}
		})
	}
}

func TestCatalog_LookupMiss(t *testing.T) {
	if e := loadTestCatalog(t).Lookup("some-private-finetune-v3"); e != nil {
		t.Errorf("unexpected match: %+v", e)
	}
}

// A probe verdict must beat the catalog: the catalog describes the model, the
// probe describes this deployment.
func TestCatalog_LosesToProbe(t *testing.T) {
	m := &Model{ID: "grok-4.5"}
	applyCatalog(m, loadTestCatalog(t).Lookup("grok-4.5"))
	if m.ToolUse == nil || !*m.ToolUse {
		t.Fatal("setup: catalog should have claimed tool_use true")
	}

	// A later probe says this deployment rejects tools.
	if !m.claim("tool_use", OriginProbe) {
		t.Fatal("probe could not claim tool_use over the catalog")
	}
	m.ToolUse = boolPtr(false)

	if *m.ToolUse {
		t.Error("catalog value survived a probe verdict")
	}
	// And the catalog's claim is remembered, so the finding can say "this is
	// a deployment setting, not a model limitation".
	if !m.catalogSaidToolUse {
		t.Error("the catalog's tool_call claim was lost, so the disagreement can't be explained")
	}
}

// The catalog must never overwrite what the runtime itself reported: a vLLM
// --max-model-len of 8192 is the real ceiling even when the card says 32768.
func TestCatalog_LosesToRunner(t *testing.T) {
	m := &Model{ID: "Qwen/Qwen2.5-7B-Instruct"}
	if !m.claim("context_window", OriginRunner) {
		t.Fatal("runner could not claim context_window")
	}
	m.ContextWindow = 8192

	applyCatalog(m, loadTestCatalog(t).Lookup("Qwen/Qwen2.5-7B-Instruct"))
	if m.ContextWindow != 8192 {
		t.Errorf("context window = %d, want the runtime's 8192", m.ContextWindow)
	}
}

func TestLoadCatalog_FetchAndCache(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "models.dev.json"))
	if err != nil {
		t.Fatal(err)
	}
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	}))
	defer srv.Close()

	dir := t.TempDir()
	cat, err := LoadCatalog(context.Background(), srv.URL, dir, srv.Client())
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	if cat.Lookup("grok-4.5") == nil {
		t.Error("fetched catalog is missing grok-4.5")
	}
	if hits != 1 {
		t.Fatalf("server hits = %d, want 1", hits)
	}

	// A second load inside the freshness window must be served from disk.
	if _, err := LoadCatalog(context.Background(), srv.URL, dir, srv.Client()); err != nil {
		t.Fatalf("cached LoadCatalog: %v", err)
	}
	if hits != 1 {
		t.Errorf("server hits = %d after a cached load, want 1", hits)
	}
}

// An unavailable catalog is never fatal — it is an enrichment layer.
func TestLoadCatalog_UnavailableIsNotFatal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	if _, err := LoadCatalog(context.Background(), srv.URL, t.TempDir(), srv.Client()); err == nil {
		t.Error("expected an error from a 503 catalog")
	}

	// And the interrogation itself still completes with the catalog pointed
	// at a dead endpoint.
	f := vLLMBackend(t, "m", 4096)
	rep := interrogateT(t, f.URL(), Options{Mode: ModePassive, CatalogURL: srv.URL})
	if rep.Runtime != RuntimeVLLM {
		t.Errorf("runtime = %q; a failed catalog fetch must not break the probe", rep.Runtime)
	}
}

// A popular model is listed by its first-party vendor AND by every reseller
// that fronts it, at DIFFERENT prices, and indexKeys strips the org prefix so
// they all collide on one key. The provider whose API this node actually calls
// is the one whose rate card it is billed against, so that entry must win.
//
// Without this, the wizard priced a grok-4.5 node off a reseller's card: it
// wrote cache_read_rate 0.55 (0.5 + 10% margin) where xAI's own rate is 0.30.
func TestCatalog_PrefersConfiguredProviderByAPIHost(t *testing.T) {
	cat := loadTestCatalogUnpinned(t)
	if got := cat.PreferProvider("https://api.x.ai/v1", ""); got != "xai" {
		t.Fatalf("preferred provider = %q, want xai", got)
	}
	e := cat.Lookup("grok-4.5")
	if e == nil {
		t.Fatal("grok-4.5 not found")
	}
	if e.Provider != "xai" {
		t.Errorf("provider = %q, want xai", e.Provider)
	}
	if p := e.pricing(); p == nil || p.CacheRead == nil || *p.CacheRead != 0.3 {
		t.Errorf("cache_read = %v, want xAI's 0.30 (a reseller's card says 0.50)", p.CacheRead)
	}

	// And a node that really is fronted by a reseller gets that reseller's
	// card, not the vendor's — the operator is billed by whoever they call.
	cat = loadTestCatalogUnpinned(t)
	if got := cat.PreferProvider("https://opencode.ai/zen/v1", ""); got != "opencode" {
		t.Fatalf("preferred provider = %q, want opencode", got)
	}
	if p := cat.Lookup("grok-4.5").pricing(); p == nil || p.CacheRead == nil || *p.CacheRead != 0.5 {
		t.Errorf("cache_read = %v, want the reseller's 0.50", p.CacheRead)
	}
}

// The production case for xAI: models.dev publishes NO `api` field for several
// first-party vendors — xai's live entry is only {id, env, npm, name, doc} — so
// host matching can never resolve it. The vendor display name identify()
// derives from knownGateways ("api.x.ai" -> "xAI") is the fallback that does.
//
// This uses its own fixture on purpose: the shipped testdata gives xai an `api`
// field, which would let the host path answer and hide the gap.
func TestCatalog_PrefersConfiguredProviderByVendorName(t *testing.T) {
	const noAPIField = `{
	  "xai": {
	    "id": "xai", "name": "xAI",
	    "models": { "grok-4.5": {
	      "id": "grok-4.5", "family": "grok", "tool_call": true,
	      "modalities": { "input": ["text"], "output": ["text"] },
	      "limit": { "context": 500000, "output": 64000 },
	      "cost": { "input": 2, "output": 6, "cache_read": 0.3 }
	    }}
	  },
	  "opencode": {
	    "id": "opencode", "name": "OpenCode Zen", "api": "https://opencode.ai/zen/v1",
	    "models": { "grok-4.5": {
	      "id": "grok-4.5", "family": "grok", "tool_call": true,
	      "modalities": { "input": ["text"], "output": ["text"] },
	      "limit": { "context": 500000, "output": 64000 },
	      "cost": { "input": 2, "output": 6, "cache_read": 0.5 }
	    }}
	  }
	}`
	cat, err := parseCatalog([]byte(noAPIField))
	if err != nil {
		t.Fatalf("parseCatalog: %v", err)
	}
	// Host matching alone cannot resolve xai here — that is the point.
	if got := cat.PreferProvider("https://api.x.ai/v1", ""); got != "" {
		t.Fatalf("host match resolved %q; the fixture gives xai no api field", got)
	}
	// identify() sets fp.Version to the knownGateways vendor name for api.x.ai.
	if got := cat.PreferProvider("https://api.x.ai/v1", knownGateways["api.x.ai"]); got != "xai" {
		t.Fatalf("preferred provider = %q, want xai via the vendor name", got)
	}
	if p := cat.Lookup("grok-4.5").pricing(); p == nil || p.CacheRead == nil || *p.CacheRead != 0.3 {
		t.Errorf("cache_read = %v, want xAI's 0.30", p.CacheRead)
	}
}

// With nothing to prefer, the winner must still be the same on every run.
// Ranging over the decoded provider/model maps let Go's randomized iteration
// order decide, so identical input produced a different rate card per run —
// and a rerun of the wizard silently repriced the node.
func TestCatalog_DeterministicWithoutPreference(t *testing.T) {
	first := loadTestCatalogUnpinned(t).Lookup("grok-4.5")
	if first == nil {
		t.Fatal("grok-4.5 not found")
	}
	for i := 0; i < 50; i++ {
		e := loadTestCatalogUnpinned(t).Lookup("grok-4.5")
		if e == nil {
			t.Fatalf("run %d: grok-4.5 not found", i)
		}
		if e.Provider != first.Provider {
			t.Fatalf("run %d: provider = %q, want a stable %q", i, e.Provider, first.Provider)
		}
	}
	// Ties break on provider id so the choice is explainable, not incidental.
	if first.Provider != "opencode" {
		t.Errorf("tie-break provider = %q, want the lowest id (opencode)", first.Provider)
	}
}

// An unmatched preference must not suppress the fallback — a node fronted by a
// provider models.dev doesn't list still gets the richest available card.
func TestCatalog_UnmatchedPreferenceFallsBack(t *testing.T) {
	cat := loadTestCatalogUnpinned(t)
	if got := cat.PreferProvider("https://llm.internal.example/v1", "Some Private Gateway"); got != "" {
		t.Fatalf("preferred provider = %q, want no match", got)
	}
	if e := cat.Lookup("grok-4.5"); e == nil {
		t.Error("an unmatched preference dropped the entry entirely")
	}
	// The richest-entry rule still governs where providers differ in detail.
	if e := cat.Lookup("Qwen/Qwen2.5-7B-Instruct"); e == nil || e.Provider != "together" {
		t.Errorf("provider = %v, want together (the entry with limits and cost)", e)
	}
}

func TestNormalizeModalities(t *testing.T) {
	got := normalizeModalities([]string{"image", "pdf", "text", "audio", "image"})
	want := []string{"text", "image", "audio"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
	if normalizeModalities([]string{"pdf"}) != nil {
		t.Error("a list with no node-meaningful modality should normalize to nil")
	}
}
