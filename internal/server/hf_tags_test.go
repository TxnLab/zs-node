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
	"slices"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/llm"
)

func TestMergeModelTags(t *testing.T) {
	cases := []struct {
		name       string
		config, hf []string
		want       []string
	}{
		{"both empty → nil", nil, nil, nil},
		{"config only", []string{"nsfw"}, nil, []string{"nsfw"}},
		{"hf only", nil, []string{"medical", "code"}, []string{"medical", "code"}},
		{"union, config order first then hf", []string{"nsfw"}, []string{"medical", "code"}, []string{"nsfw", "medical", "code"}},
		{"case-insensitive dedupe (config spelling wins)", []string{"Code"}, []string{"medical", "code"}, []string{"Code", "medical"}},
		{"trim + empties dropped", []string{" nsfw ", ""}, []string{"  ", "medical"}, []string{"nsfw", "medical"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := mergeModelTags(tc.config, tc.hf); !slices.Equal(got, tc.want) {
				t.Errorf("mergeModelTags(%v,%v) = %v, want %v", tc.config, tc.hf, got, tc.want)
			}
		})
	}

	// Fresh-slice guarantee: the result must NOT alias the config backing array,
	// so mutating it cannot corrupt the shared catalog/config slice (the
	// deepEnrichModels aliasing hazard).
	cfgTags := []string{"nsfw", "code"}
	out := mergeModelTags(cfgTags, []string{"medical"})
	out[0] = "MUTATED"
	if cfgTags[0] != "nsfw" {
		t.Errorf("mergeModelTags result aliases config slice: cfgTags[0] = %q", cfgTags[0])
	}
}

// TestAdvertisedModels_HFTags exercises the lean /v1/zs/details list: after a
// background warm, a model with an hf: source carries cardData.tags unioned with
// its operator-config tags; a model with no source carries config tags only; and
// with discovery disabled every model is config-only.
func TestAdvertisedModels_HFTags(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/google/medgemma-27b-it" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"cardData":{"tags":["medical","radiology","code"]}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stub.Close()

	newSrv := func(withHF bool) *Server {
		cfg := &config.Config{Zs: config.HayaiConfig{
			OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
			Oracle: config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				// HF source + config tags → union; "code" dedupes against HF's.
				"medgemma": {
					Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
					Source:  "hf:google/medgemma-27b-it",
					Context: &config.ModelContextConfig{Tags: []string{"nsfw", "code"}},
				},
				// No source → config tags only (and the warm/cache never touches it).
				"frontier": {
					Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
					Context: &config.ModelContextConfig{Tags: []string{"uncensored"}},
				},
			},
		}}
		fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
			"medgemma": {ContextWindow: 131072, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
			"frontier": {ContextWindow: 131072, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		}}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		ks, _ := keystore.New(context.Background())
		s := New(cfg, log, fp, ks)
		if withHF {
			s.hfHub = hfhub.New(stub.URL, stub.Client())
		}
		return s
	}

	tagsByID := func(s *Server) map[string][]string {
		got := getDetails(t, s, "/v1/zs/details")
		out := map[string][]string{}
		for _, m := range got.Models {
			out[m.ID] = m.Tags
		}
		return out
	}

	// Discovery on: warm the served set, then the lean list serves HF tags from cache.
	s := newSrv(true)
	s.WarmHuggingFaceTags(context.Background())
	tags := tagsByID(s)
	if want := []string{"nsfw", "code", "medical", "radiology"}; !slices.Equal(tags["medgemma"], want) {
		t.Errorf("medgemma tags = %v, want %v (config first, HF appended, deduped)", tags["medgemma"], want)
	}
	if want := []string{"uncensored"}; !slices.Equal(tags["frontier"], want) {
		t.Errorf("frontier (no source) tags = %v, want %v (config-only)", tags["frontier"], want)
	}

	// Discovery off (hfHub nil): config-only, no HF egress, no merge.
	off := tagsByID(newSrv(false))
	if want := []string{"nsfw", "code"}; !slices.Equal(off["medgemma"], want) {
		t.Errorf("medgemma tags (HF disabled) = %v, want %v", off["medgemma"], want)
	}
}

// TestWarmHuggingFaceTags_RefDerivation confirms the warm collects refs from
// config sources (and only those that resolve to an org/model repo), populating
// the cache so cachedHFTags can serve them.
func TestWarmHuggingFaceTags_RefDerivation(t *testing.T) {
	var hits int
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/google/medgemma-27b-it" {
			hits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"cardData":{"tags":["medical"]}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stub.Close()

	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
		Oracle: config.OracleConfig{Source: "coingecko"},
		Models: map[string]config.ModelConfig{
			"medgemma": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}, Source: "hf:google/medgemma-27b-it"},
			"local":    {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}}, // no source → not warmed
			"weird-id": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}}, // id has no slash → no ref
		},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	s := New(cfg, log, &fakeProvider{}, ks)
	s.hfHub = hfhub.New(stub.URL, stub.Client())

	s.WarmHuggingFaceTags(context.Background())

	if got := s.cachedHFTags(&inject.OperatorDetailsModel{ID: "medgemma", Source: "hf:google/medgemma-27b-it"}); !slices.Equal(got, []string{"medical"}) {
		t.Errorf("cachedHFTags(medgemma) = %v, want [medical]", got)
	}
	if hits != 1 {
		t.Errorf("HF hits = %d, want 1 (only the one model with a resolvable hf: source)", hits)
	}
}

// TestEnrichCoordinatesDeep_TagsOnlyRepo guards the deep-path merge ordering: a
// repo that declares cardData.tags but NO usable coordinates must still surface
// its tags on ?expand=coordinates — i.e. the tag merge runs BEFORE the
// `if hf == nil { return }` early-return in enrichCoordinatesDeep. It also covers
// the cold-cache case (no startup warm): the deep fetch self-heals the tags.
func TestEnrichCoordinatesDeep_TagsOnlyRepo(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/models/google/medgemma-27b-it" {
			w.Header().Set("Content-Type", "application/json")
			// cardData.tags present, but no safetensors/base_model → coordinates nil.
			_, _ = w.Write([]byte(`{"cardData":{"tags":["medical","radiology"]}}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer stub.Close()

	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID: 1, OwnerAddr: "OWNER", SigningAddr: "SIGNING",
		Oracle: config.OracleConfig{Source: "coingecko"},
		Models: map[string]config.ModelConfig{
			"medgemma": {
				Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)},
				Source:  "hf:google/medgemma-27b-it",
				Context: &config.ModelContextConfig{Tags: []string{"nsfw"}},
			},
		},
	}}
	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
		"medgemma": {ContextWindow: 131072, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks, _ := keystore.New(context.Background())
	s := New(cfg, log, fp, ks)
	s.hfHub = hfhub.New(stub.URL, stub.Client())
	// NOTE: deliberately NOT warming — the deep fetch must populate tags itself.

	got := getDetails(t, s, "/v1/zs/details?model=medgemma&expand=coordinates")
	if len(got.Models) != 1 {
		t.Fatalf("scoped models = %d, want 1", len(got.Models))
	}
	m := got.Models[0]
	if m.Coordinates != nil {
		t.Errorf("coordinates = %+v, want nil (tags-only repo)", m.Coordinates)
	}
	if want := []string{"nsfw", "medical", "radiology"}; !slices.Equal(m.Tags, want) {
		t.Errorf("deep-path tags = %v, want %v (merge must run despite nil coordinates)", m.Tags, want)
	}
}
