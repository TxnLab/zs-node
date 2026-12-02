/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// The resolver has its own exhaustive table in internal/config. What is asserted
// here is the hop between it and the wire: that /v1/zs/details actually CARRIES
// the value. Without it the whole feature can go dark end-to-end — a resolver
// returning "" unconditionally, or an advertisedModels that stops populating the
// field, leaves every config test green and every payer with no signal.
func TestAdvertisedModels_Retention(t *testing.T) {
	pricing := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}

	cases := map[string]struct {
		baseURL string
		want    string
	}{
		"enforced upstream":  {"https://openrouter.ai/api/v1", inject.RetentionUpstreamEnforced},
		"confirmed upstream": {"https://api.x.ai/v1", inject.RetentionUpstreamConfirmed},
		// The honest state of a plain hosted passthrough: the field is ABSENT,
		// not some "unknown" placeholder. A consumer reads absence as unknown.
		"no signal": {"https://api.openai.com/v1", ""},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{
				Zs: config.HayaiConfig{
					OperatorID:  1,
					OwnerAddr:   "OWNER",
					SigningAddr: "SIGNING",
					Oracle:      config.OracleConfig{Source: "coingecko"},
					Models:      map[string]config.ModelConfig{"m": {Pricing: pricing}},
				},
			}
			cfg.LLM.Provider = "openai_passthrough"
			cfg.LLM.OpenAI.BaseURL = tc.baseURL

			fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
				"m": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
			}}
			log := slog.New(slog.NewTextHandler(io.Discard, nil))
			emptyKS, _ := keystore.New(context.Background())
			srv := New(cfg, log, fp, emptyKS)

			got := getDetails(t, srv, "/v1/zs/details")
			if len(got.Models) != 1 {
				t.Fatalf("want 1 model, got %d", len(got.Models))
			}
			if got.Models[0].Retention != tc.want {
				t.Errorf("retention = %q, want %q", got.Models[0].Retention, tc.want)
			}
		})
	}
}

// Every case above declares ONE model, so resolveRetention's `id` argument is
// unobserved on the wire path — passing "" instead runs the TEXT ladder for
// every model, and an image route pointed at a different upstream would
// advertise the text route's tier. The policy hash pins this per-model already,
// so the node would hash one posture while advertising another.
func TestAdvertisedModels_RetentionIsPerModelNotPerNode(t *testing.T) {
	pricing := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"chat": {Pricing: pricing},
				"pic": {
					Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0.5)},
					Image: &config.ImageConfig{
						Backend:  config.ImageBackendOpenAIPassthrough,
						Rate:     config.Rate(0.10),
						MaxN:     4,
						Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
					},
				},
			},
		},
	}
	// Two routes, two upstreams, two DIFFERENT tiers.
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	cfg.ImageLLM.Provider = config.ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"

	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
		"chat": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, fp, emptyKS, Options{
		ImageProvider: &fakeImageProvider{
			gen: func(context.Context, []byte) ([]byte, error) {
				return nil, errors.New("unused in this test")
			},
		},
	})

	byID := map[string]string{}
	for _, m := range getDetails(t, srv, "/v1/zs/details").Models {
		byID[m.ID] = m.Retention
	}
	if got := byID["chat"]; got != inject.RetentionUpstreamConfirmed {
		t.Errorf("chat retention = %q, want %q", got, inject.RetentionUpstreamConfirmed)
	}
	if got := byID["pic"]; got != inject.RetentionUpstreamEnforced {
		t.Errorf("pic retention = %q, want %q — the image route resolves against its OWN upstream", got, inject.RetentionUpstreamEnforced)
	}
}

// The deep path scopes the already-built advertised list rather than rebuilding
// it, so the tier must survive an ?expand= drill-in. A rebuild that forgot the
// field would be invisible to the bare-list test above.
func TestAdvertisedModels_RetentionSurvivesExpand(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"m": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}},
			},
		},
	}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"

	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
		"m": {ContextWindow: 32768, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	got := getDetails(t, srv, "/v1/zs/details?expand=digest&model=m")
	if len(got.Models) != 1 {
		t.Fatalf("want 1 model, got %d", len(got.Models))
	}
	if got.Models[0].Retention != inject.RetentionUpstreamEnforced {
		t.Errorf("retention = %q on the deep path, want %q", got.Models[0].Retention, inject.RetentionUpstreamEnforced)
	}
}
