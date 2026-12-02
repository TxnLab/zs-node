/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

func TestParseDetailsExpand(t *testing.T) {
	cases := []struct {
		name string
		raw  string // raw query string
		want detailsExpand
	}{
		{"empty", "", detailsExpand{}},
		{"coordinates", "expand=coordinates", detailsExpand{Coordinates: true}},
		{"digest", "expand=digest", detailsExpand{Digest: true}},
		{"composed csv", "expand=coordinates,digest", detailsExpand{Coordinates: true, Digest: true}},
		{"composed repeated", "expand=coordinates&expand=digest", detailsExpand{Coordinates: true, Digest: true}},
		{"whitespace tolerated", "expand=coordinates,%20digest", detailsExpand{Coordinates: true, Digest: true}},
		{"unknown ignored", "expand=coordinates,bogus,tee", detailsExpand{Coordinates: true}},
		{"only unknown", "expand=bogus", detailsExpand{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			vals, err := url.ParseQuery(tc.raw)
			if err != nil {
				t.Fatalf("ParseQuery(%q): %v", tc.raw, err)
			}
			got := parseDetailsExpand(vals)
			if got != tc.want {
				t.Errorf("parseDetailsExpand(%q) = %+v, want %+v", tc.raw, got, tc.want)
			}
			if got.any() != (tc.want.Coordinates || tc.want.Digest) {
				t.Errorf("any() = %v, want %v", got.any(), tc.want.Coordinates || tc.want.Digest)
			}
		})
	}
}

func TestScopeModels(t *testing.T) {
	models := []inject.OperatorDetailsModel{{ID: "a"}, {ID: "b"}, {ID: "c"}}

	if got := scopeModels(models, "b"); len(got) != 1 || got[0].ID != "b" {
		t.Errorf("scopeModels(_, b) = %+v, want single [b]", got)
	}
	if got := scopeModels(models, "missing"); len(got) != 0 {
		t.Errorf("scopeModels(_, missing) = %+v, want empty (SPEC: unserved id yields empty models[])", got)
	}
	if got := scopeModels(nil, "b"); len(got) != 0 {
		t.Errorf("scopeModels(nil, b) = %+v, want empty", got)
	}
}

// detailsModelScopeServer builds a minimal Server advertising two priced
// models, for the handler-level scope/expand rail tests.
func detailsModelScopeServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"alpha": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}},
				"beta":  {Pricing: &config.ModelPricing{InputRate: config.Rate(0.20), OutputRate: config.Rate(0.40)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	fp := &fakeProvider{discovered: map[string]llm.DiscoveredModel{
		"alpha": {ContextWindow: 8192, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"beta":  {ContextWindow: 4096, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}}
	return New(cfg, log, fp, emptyKS)
}

func getDetails(t *testing.T, srv *Server, target string) inject.OperatorDetails {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, target, nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s status = %d, body = %s", target, w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	return got
}

func modelIDs(got inject.OperatorDetails) map[string]bool {
	ids := make(map[string]bool, len(got.Models))
	for _, m := range got.Models {
		ids[m.ID] = true
	}
	return ids
}

func TestHandleDetails_BareListUnchanged(t *testing.T) {
	// No ?model= → the full lean catalog, exactly as before the rail.
	srv := detailsModelScopeServer(t)
	got := getDetails(t, srv, "/v1/zs/details")
	ids := modelIDs(got)
	if len(got.Models) != 2 || !ids["alpha"] || !ids["beta"] {
		t.Errorf("bare list = %v, want both alpha+beta", ids)
	}
}

func TestHandleDetails_ModelScope(t *testing.T) {
	srv := detailsModelScopeServer(t)

	// ?model=beta scopes to a single entry; identity envelope still present.
	got := getDetails(t, srv, "/v1/zs/details?model=beta")
	if len(got.Models) != 1 || got.Models[0].ID != "beta" {
		t.Fatalf("?model=beta models = %v, want single [beta]", modelIDs(got))
	}
	if got.OperatorID != 1 || got.SigningAddr != "SIGNING" {
		t.Errorf("scoped response dropped identity envelope: %+v", got)
	}

	// Unserved id → empty models (SPEC §3c).
	got = getDetails(t, srv, "/v1/zs/details?model=nope")
	if len(got.Models) != 0 {
		t.Errorf("?model=nope models = %v, want empty", modelIDs(got))
	}
}

func TestHandleDetails_ExpandWithoutModel_ServedLean(t *testing.T) {
	// SPEC §3c: expand without model MAY be served lean — we serve the full
	// list and never trigger per-model deep enrichment (which would defeat
	// the lean-by-default purpose of the parameter).
	//
	// TODO(deep-enrichers): this asserts only the returned list shape, not that
	// deepEnrichModels was skipped — once the enrichers carry real egress /
	// compute cost, add a call-counter/spy so a guard regression (enriching on
	// every poll) actually fails here rather than passing silently.
	srv := detailsModelScopeServer(t)
	got := getDetails(t, srv, "/v1/zs/details?expand=coordinates,digest")
	ids := modelIDs(got)
	if len(got.Models) != 2 || !ids["alpha"] || !ids["beta"] {
		t.Errorf("expand without model = %v, want full lean list", ids)
	}
}

func TestHandleDetails_DeepScopedDoesNotError(t *testing.T) {
	// The deep-path rail: ?expand=…&model= routes through deepEnrichModels
	// (no-op enrichers until the taxonomy / integrity tracks land) and returns
	// the scoped entry cleanly. The deep field groups stay absent until their
	// tracks land.
	srv := detailsModelScopeServer(t)
	got := getDetails(t, srv, "/v1/zs/details?expand=coordinates,digest&model=alpha")
	if len(got.Models) != 1 || got.Models[0].ID != "alpha" {
		t.Fatalf("deep scoped models = %v, want single [alpha]", modelIDs(got))
	}
	m := got.Models[0]
	// The deep-enriched groups (HF coordinates; the digest's verbose
	// unverifiable-reason/manifest) stay absent until the taxonomy / integrity
	// enrichers land. `source` is NOT a deep field — it rides the hot list as
	// the identity key — so it isn't asserted here (it's empty anyway: this
	// model declares none).
	if m.Coordinates != nil || m.WeightsUnverifiableReason != "" {
		t.Errorf("deep fields should be absent (no enrichers yet): coords=%v reason=%q", m.Coordinates, m.WeightsUnverifiableReason)
	}
}
