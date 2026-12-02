/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// TestDetails_ModelCapsOverlay exercises the reasoning / tool_use / tags merge
// in advertisedModels: discovery flows through, config overrides discovery, and
// config-only caps (notably tags, which have no discovery source) reach the
// wire. Mirrors the harness of TestDetails_DiscoveredModelsOverlay.
func TestDetails_ModelCapsOverlay(t *testing.T) {
	cfgTrue := true
	discFalse := false
	discTrue := true
	priced := func() *config.ModelPricing {
		return &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				// Discovery supplies reasoning + tool_use; config declares neither.
				"flow-through": {Pricing: priced()},
				// Config tool_use:true must override discovery's false.
				"override": {Pricing: priced(), Context: &config.ModelContextConfig{ToolUse: &cfgTrue}},
				// Config-only reasoning + tags (tags have no discovery source).
				"config-only": {Pricing: priced(), Context: &config.ModelContextConfig{
					Reasoning: &config.ModelReasoningConfig{Supported: true, AllowedEfforts: []string{"on", "off"}},
					Tags:      []string{"nsfw", "uncensored"},
				}},
			},
		},
	}

	fp := &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{
			"flow-through": {
				ContextWindow: 8192,
				Reasoning:     &llm.DiscoveredReasoning{Supported: true, AllowedEfforts: []string{"low", "high"}, DefaultEffort: "low"},
				ToolUse:       &discTrue,
			},
			"override":    {ContextWindow: 8192, ToolUse: &discFalse},
			"config-only": {ContextWindow: 8192},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}

	// flow-through: discovered reasoning + tool_use surface verbatim.
	ft := byID["flow-through"]
	if ft.Reasoning == nil || !ft.Reasoning.Supported || ft.Reasoning.DefaultEffort != "low" {
		t.Errorf("flow-through reasoning = %+v (want discovered, default low)", ft.Reasoning)
	}
	if ft.ToolUse == nil || !*ft.ToolUse {
		t.Errorf("flow-through tool_use = %v, want *true from discovery", ft.ToolUse)
	}

	// override: config tool_use:true wins over discovery's false.
	ov := byID["override"]
	if ov.ToolUse == nil || !*ov.ToolUse {
		t.Errorf("override tool_use = %v, want *true (config wins over discovery false)", ov.ToolUse)
	}

	// config-only: reasoning + tags come from config alone.
	co := byID["config-only"]
	if co.Reasoning == nil || !co.Reasoning.Supported {
		t.Errorf("config-only reasoning = %+v, want supported", co.Reasoning)
	}
	if len(co.Tags) != 2 || co.Tags[0] != "nsfw" {
		t.Errorf("config-only tags = %v, want [nsfw uncensored]", co.Tags)
	}
}

// TestDetails_CacheReadRateAdvert verifies the cache-read discount is
// advertised on /v1/zs/details ONLY when it is a genuine discount (strictly
// below the input rate): a positive discount and free cached reads (rate 0)
// both surface; an unset cache_read_rate (resolves to the input rate) is
// elided so no cache-read line reaches the client.
func TestDetails_CacheReadRateAdvert(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				// Positive discount: cache_read (0.02) < input (0.10).
				"discounted": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
					CacheReadRate: config.Rate(0.02),
				}},
				// Free cached reads: explicit 0, the maximum discount — must
				// still be advertised (non-nil), not elided.
				"free-cache": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
					CacheReadRate: config.Rate(0),
				}},
				// No discount: cache_read unset → resolves to input rate →
				// must NOT be advertised.
				"flat": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
				}},
			},
		},
	}
	fp := &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{
			"discounted": {ContextWindow: 8192},
			"free-cache": {ContextWindow: 8192},
			"flat":       {ContextWindow: 8192},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}

	// discounted: advertised at the configured discount rate.
	if d := byID["discounted"].CacheReadRateUSDPer1M; d == nil || *d != 0.02 {
		t.Errorf("discounted cache_read_rate = %v, want *0.02", d)
	}
	// free-cache: advertised, non-nil, value 0 (not elided).
	if f := byID["free-cache"].CacheReadRateUSDPer1M; f == nil || *f != 0 {
		t.Errorf("free-cache cache_read_rate = %v, want *0 (free, not elided)", f)
	}
	// flat: no discount → field absent.
	if fl := byID["flat"].CacheReadRateUSDPer1M; fl != nil {
		t.Errorf("flat cache_read_rate = %v, want nil (no discount, elided)", fl)
	}

	// The elision must be true on the wire too, not just after decode: the
	// "flat" model's raw JSON must not carry the cache_read key.
	var raw struct {
		Models []map[string]json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("raw unmarshal: %v", err)
	}
	for _, m := range raw.Models {
		if string(m["id"]) == `"flat"` {
			if _, present := m["cache_read_rate_usd_per_1m"]; present {
				t.Errorf("flat model carries cache_read_rate_usd_per_1m on the wire, want elided")
			}
		}
	}
}

// TestDetails_LongContextAdvert pins the long-context (surcharge) tier emission on
// /v1/zs/details: a configured tier advertises long_context_threshold_tokens plus
// the high input/output rates (present even at 0, as *float64), and the high
// cache-read rate follows the same strict-< only-when-discounted rule as the base
// cache-read. A model with no tier emits none of the four keys.
func TestDetails_LongContextAdvert(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				// Tier with a genuine high-tier cache discount (0.10 < high input 0.20).
				"tiered-cache": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
					LongContext: &config.LongContextPricing{
						ThresholdTokens: 200000,
						InputRate:       config.Rate(0.20),
						OutputRate:      config.Rate(0.60),
						CacheReadRate:   config.Rate(0.10),
					},
				}},
				// Tier without a high-tier cache discount (unset → high input → NOT advertised).
				"tiered-flat-cache": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
					LongContext: &config.LongContextPricing{
						ThresholdTokens: 200000,
						InputRate:       config.Rate(0.20),
						OutputRate:      config.Rate(0.60),
					},
				}},
				// No tier at all → none of the long_context_* keys.
				"no-tier": {Pricing: &config.ModelPricing{
					InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30),
				}},
			},
		},
	}
	fp := &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{
			"tiered-cache":      {ContextWindow: 8192},
			"tiered-flat-cache": {ContextWindow: 8192},
			"no-tier":           {ContextWindow: 8192},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}

	// tiered-cache: threshold + high rates + a discounted high cache-read.
	tc := byID["tiered-cache"]
	if tc.LongContextThresholdTokens != 200000 {
		t.Errorf("tiered-cache threshold = %d, want 200000", tc.LongContextThresholdTokens)
	}
	if tc.LongContextInputRateUSDPer1M == nil || *tc.LongContextInputRateUSDPer1M != 0.20 {
		t.Errorf("tiered-cache high input = %v, want *0.20", tc.LongContextInputRateUSDPer1M)
	}
	if tc.LongContextOutputRateUSDPer1M == nil || *tc.LongContextOutputRateUSDPer1M != 0.60 {
		t.Errorf("tiered-cache high output = %v, want *0.60", tc.LongContextOutputRateUSDPer1M)
	}
	if tc.LongContextCacheReadRateUSDPer1M == nil || *tc.LongContextCacheReadRateUSDPer1M != 0.10 {
		t.Errorf("tiered-cache high cache_read = %v, want *0.10", tc.LongContextCacheReadRateUSDPer1M)
	}

	// tiered-flat-cache: threshold + high rates, but NO high cache-read (unset → high input).
	tf := byID["tiered-flat-cache"]
	if tf.LongContextThresholdTokens != 200000 {
		t.Errorf("tiered-flat-cache threshold = %d, want 200000", tf.LongContextThresholdTokens)
	}
	if tf.LongContextInputRateUSDPer1M == nil || *tf.LongContextInputRateUSDPer1M != 0.20 {
		t.Errorf("tiered-flat-cache high input = %v, want *0.20", tf.LongContextInputRateUSDPer1M)
	}
	if tf.LongContextCacheReadRateUSDPer1M != nil {
		t.Errorf("tiered-flat-cache high cache_read = %v, want nil (no high-tier discount)", tf.LongContextCacheReadRateUSDPer1M)
	}

	// no-tier: none of the four fields.
	nt := byID["no-tier"]
	if nt.LongContextThresholdTokens != 0 || nt.LongContextInputRateUSDPer1M != nil || nt.LongContextOutputRateUSDPer1M != nil || nt.LongContextCacheReadRateUSDPer1M != nil {
		t.Errorf("no-tier model advertised a tier: threshold=%d in=%v out=%v cache=%v",
			nt.LongContextThresholdTokens, nt.LongContextInputRateUSDPer1M, nt.LongContextOutputRateUSDPer1M, nt.LongContextCacheReadRateUSDPer1M)
	}

	// Wire elision: the no-tier model must carry none of the long_context_* keys.
	var raw struct {
		Models []map[string]json.RawMessage `json:"models"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatalf("raw unmarshal: %v", err)
	}
	for _, m := range raw.Models {
		if string(m["id"]) != `"no-tier"` {
			continue
		}
		for _, k := range []string{"long_context_threshold_tokens", "long_context_input_rate_usd_per_1m", "long_context_output_rate_usd_per_1m", "long_context_cache_read_rate_usd_per_1m"} {
			if _, present := m[k]; present {
				t.Errorf("no-tier model carries %s on the wire, want elided", k)
			}
		}
	}
}
