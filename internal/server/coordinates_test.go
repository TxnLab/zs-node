/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/llm"
)

func TestLeanCoordinates(t *testing.T) {
	d := llm.DiscoveredModel{Quantization: "Q4_K_M", Parameters: 7_000_000_000}

	// Runner-only: quant + params flow from discovery; Family stays empty (the
	// runner contributes no family signal).
	c := leanCoordinates(config.CoordinatesConfig{}, false, d)
	if c == nil || c.Quantization != "Q4_K_M" || c.Parameters != 7_000_000_000 {
		t.Fatalf("runner-only = %+v", c)
	}
	if c.Family != "" {
		t.Errorf("family = %q, want empty (runner contributes no family)", c.Family)
	}

	// Config wins over the runner; config-only fields fill in.
	cc := config.CoordinatesConfig{Family: "qwen/qwen2.5-7b", Quantization: "Q5_K_M", Variant: "instruct", Parameters: 7_620_000_000}
	c = leanCoordinates(cc, true, d)
	if c.Family != "qwen/qwen2.5-7b" || c.Quantization != "Q5_K_M" || c.Variant != "instruct" || c.Parameters != 7_620_000_000 {
		t.Errorf("config-wins = %+v", c)
	}

	// Nothing declared on either side → nil (field stays absent on the wire).
	if c := leanCoordinates(config.CoordinatesConfig{}, false, llm.DiscoveredModel{}); c != nil {
		t.Errorf("empty = %+v, want nil", c)
	}

	// Config-only (no discovery): family + active params from config.
	c = leanCoordinates(config.CoordinatesConfig{Family: "google/gemma-4-26b", ActiveParameters: 4_000_000_000}, true, llm.DiscoveredModel{})
	if c == nil || c.Family != "google/gemma-4-26b" || c.ActiveParameters != 4_000_000_000 {
		t.Errorf("config-only = %+v", c)
	}
}

// TestAdvertisedModels_LeanCoordinates exercises the overlay end-to-end on the
// bare /v1/zs/details list: runner-reported quant/params flow through, and a
// declared coordinates block wins over the runner.
func TestAdvertisedModels_LeanCoordinates(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"runner-only": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}},
				"declared": {
					Pricing:     &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
					Coordinates: &config.CoordinatesConfig{Family: "google/gemma-4-26b", ActiveParameters: 4_000_000_000, Variant: "uncensored"},
				},
			},
		},
	}
	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
		"runner-only": {ContextWindow: 131072, Quantization: "Q4_K_M", Parameters: 7_000_000_000, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"declared":    {ContextWindow: 32768, Quantization: "Q8_0", Parameters: 26_000_000_000, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	got := getDetails(t, srv, "/v1/zs/details")
	byID := map[string]inject.OperatorDetailsModel{}
	for _, m := range got.Models {
		byID[m.ID] = m
	}

	// Runner-only: quant + params observed; no family/variant (no config, and
	// architecture must not seed family on the lean list).
	ro := byID["runner-only"].Coordinates
	if ro == nil || ro.Quantization != "Q4_K_M" || ro.Parameters != 7_000_000_000 {
		t.Fatalf("runner-only coordinates = %+v", ro)
	}
	if ro.Family != "" || ro.Variant != "" {
		t.Errorf("runner-only family/variant = %q/%q, want empty", ro.Family, ro.Variant)
	}

	// Declared: config wins on family/variant/active; runner fills quant/params.
	dec := byID["declared"].Coordinates
	if dec == nil {
		t.Fatal("declared coordinates = nil")
	}
	if dec.Family != "google/gemma-4-26b" || dec.Variant != "uncensored" || dec.ActiveParameters != 4_000_000_000 {
		t.Errorf("declared config fields = %+v", dec)
	}
	if dec.Quantization != "Q8_0" || dec.Parameters != 26_000_000_000 {
		t.Errorf("declared runner-filled fields = quant %q params %d", dec.Quantization, dec.Parameters)
	}
}

func TestHFRepoRef(t *testing.T) {
	cases := []struct {
		ref, id, want string
	}{
		{"", "Qwen/Qwen2.5-7B", "Qwen/Qwen2.5-7B"},      // raw id is a repo
		{"hf:org/model@abc123", "wire-id", "org/model"}, // source wins, @rev dropped
		{"hf:org/model", "wire-id", "org/model"},
		{"", "gpt-4o-mini", ""}, // no slash → not a repo
		{"", "a/b/c", ""},       // multi-segment
		{"", "/model", ""},      // empty org
		{"", "org/", ""},        // empty model
	}
	for _, tc := range cases {
		m := &inject.OperatorDetailsModel{ID: tc.id, Source: tc.ref}
		if got := hfRepoRef(m); got != tc.want {
			t.Errorf("hfRepoRef(ref=%q,id=%q) = %q, want %q", tc.ref, tc.id, got, tc.want)
		}
	}
}

// TestEnrichCoordinatesDeep_HFHub exercises the deep path end-to-end against a
// stub HF API: HF fills coordinates, config wins over HF, and disabled HF is a
// no-op.
func TestEnrichCoordinatesDeep_HFHub(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/models/Qwen/Qwen2.5-7B" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tags":["base_model:finetune:Qwen/Qwen2.5-7B"],"cardData":{"base_model":"Qwen/Qwen2.5-7B"},"safetensors":{"total":7615616512,"parameters":{"BF16":7615616512}}}`))
	}))
	defer stub.Close()

	newSrv := func(coord *config.CoordinatesConfig, withHF bool, runnerQuant string) *Server {
		cfg := &config.Config{Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"Qwen/Qwen2.5-7B": {
					Pricing:     &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
					Coordinates: coord,
				},
			},
		}}
		fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
			"Qwen/Qwen2.5-7B": {ContextWindow: 131072, Quantization: runnerQuant, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		}}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		ks, _ := keystore.New(context.Background())
		s := New(cfg, log, fp, ks)
		if withHF {
			s.hfHub = hfhub.New(stub.URL, stub.Client())
		}
		return s
	}

	deepCoords := func(s *Server) *inject.ModelCoordinates {
		got := getDetails(t, s, "/v1/zs/details?model=Qwen/Qwen2.5-7B&expand=coordinates")
		if len(got.Models) != 1 {
			t.Fatalf("scoped models = %d, want 1", len(got.Models))
		}
		return got.Models[0].Coordinates
	}

	// 1. HF fills coordinates (no config, runner has no taxonomy).
	c := deepCoords(newSrv(nil, true, ""))
	if c == nil {
		t.Fatal("HF-enabled deep coordinates = nil")
	}
	if c.Family != "Qwen/Qwen2.5-7B" || c.Parameters != 7_615_616_512 || c.Quantization != "BF16" || c.Variant != "finetune" {
		t.Errorf("HF coordinates = %+v", c)
	}

	// 2. Config wins over HF on declared fields; HF fills the rest.
	c = deepCoords(newSrv(&config.CoordinatesConfig{Family: "custom/fam", Variant: "uncensored"}, true, ""))
	if c.Family != "custom/fam" || c.Variant != "uncensored" {
		t.Errorf("config should win: %+v", c)
	}
	if c.Parameters != 7_615_616_512 || c.Quantization != "BF16" {
		t.Errorf("HF should fill undeclared fields: %+v", c)
	}

	// 3. HF disabled (nil client): deep path is a no-op; with no config and no
	// runner taxonomy, coordinates stay absent.
	if c := deepCoords(newSrv(nil, false, "")); c != nil {
		t.Errorf("HF-disabled deep coordinates = %+v, want nil", c)
	}

	// 4. The RUNNER-observed quant wins over HF's repo storage dtype: a node
	// serving a Q4 GGUF must keep "Q4_K_M", not be overwritten by HF's "BF16".
	// HF still fills the runner-absent fields (family, exact params, variant).
	c = deepCoords(newSrv(nil, true, "Q4_K_M"))
	if c.Quantization != "Q4_K_M" {
		t.Errorf("quantization = %q, want runner-observed Q4_K_M (not HF BF16)", c.Quantization)
	}
	if c.Family != "Qwen/Qwen2.5-7B" || c.Parameters != 7_615_616_512 {
		t.Errorf("HF should still fill family/params: %+v", c)
	}
}

func TestCoordinatesFor_Resolver(t *testing.T) {
	h := config.HayaiConfig{Models: map[string]config.ModelConfig{
		"with":    {Coordinates: &config.CoordinatesConfig{Family: "f"}},
		"without": {},
	}}
	if cc, ok := h.CoordinatesFor("with"); !ok || cc.Family != "f" {
		t.Errorf("CoordinatesFor(with) = %+v, %v", cc, ok)
	}
	if _, ok := h.CoordinatesFor("without"); ok {
		t.Errorf("CoordinatesFor(without) ok = true, want false")
	}
	if _, ok := h.CoordinatesFor("missing"); ok {
		t.Errorf("CoordinatesFor(missing) ok = true, want false")
	}
}
