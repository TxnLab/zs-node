/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// healthMonitorFor builds a HealthMonitor over a fakeProvider with the
// given discovery behavior, warms it up once synchronously, and returns
// it. failureThreshold 1 means a single failed warm-up probe leaves the
// backend Unavailable, which is what the "vllm is down" tests want.
func healthMonitorFor(discovered map[string]llm.DiscoveredModel, discoveredErr error) *llm.HealthMonitor {
	fp := &fakeProvider{discovered: discovered, discoveredErr: discoveredErr}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hm := llm.NewHealthMonitor(fp, time.Hour, time.Second, 1, log)
	_ = hm.WarmUp(context.Background())
	return hm
}

// imageHealthMonitorFor is the image-backend twin of healthMonitorFor.
// fakeImageProvider satisfies the Prober interface via its
// DiscoveredModels method (mirrors comfyui.Provider's /system_stats
// probe).
func imageHealthMonitorFor(discovered map[string]llm.DiscoveredModel, discoveredErr error) *llm.HealthMonitor {
	fp := &fakeImageProvider{
		gen: func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("unused")
		},
		discovered: func(context.Context) (map[string]llm.DiscoveredModel, error) {
			return discovered, discoveredErr
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	hm := llm.NewHealthMonitor(fp, time.Hour, time.Second, 1, log)
	_ = hm.WarmUp(context.Background())
	return hm
}

func TestDetails_UpstreamUnavailable_AdvertisesNoModels(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"qwen-coder":   {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}},
				"llava-vision": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.20), OutputRate: config.Rate(0.60)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, &fakeProvider{}, emptyKS)
	srv.providerHealth = healthMonitorFor(nil, errors.New("connection refused"))

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	if len(got.Models) != 0 {
		t.Errorf("Models = %+v, want empty when the upstream backend is unreachable", got.Models)
	}
	// The endpoint itself must still be healthy — operator identity etc.
	// are unaffected by the upstream being down.
	if got.OperatorID != 1 || got.OwnerAddr != "OWNER" {
		t.Errorf("details degraded beyond the model list: %+v", got)
	}
}

// TestDetails_UpstreamHealthy_PricedModelsAdvertised verifies that all
// explicitly priced models are advertised when the backend is healthy,
// independent of whether the upstream's discovery list includes them.
// (Many third-party OpenAI-compatible upstreams ship incomplete /v1/models
// — z.ai is the canonical case — so the operator's pricing declaration
// is authoritative.) The previous behavior intersected with the live
// discovery set, which incorrectly hid models the upstream omitted; that
// rule has been removed.
func TestDetails_UpstreamHealthy_PricedModelsAdvertised(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"served-model":   {Pricing: &config.ModelPricing{InputRate: config.Rate(0.15), OutputRate: config.Rate(0.60)}},
				"unloaded-model": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.15), OutputRate: config.Rate(0.60)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, &fakeProvider{}, emptyKS)
	srv.providerHealth = healthMonitorFor(map[string]llm.DiscoveredModel{
		"served-model": {ContextWindow: 8192},
	}, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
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
	// Both priced models advertise, even though the upstream's discovery
	// snapshot only contains served-model. unloaded-model lacks the
	// discovery-derived ContextWindow but is otherwise present with its
	// configured pricing.
	if _, ok := byID["unloaded-model"]; !ok {
		t.Errorf("unloaded-model should be advertised — operator priced it; got %+v", got.Models)
	}
	served, ok := byID["served-model"]
	if !ok {
		t.Fatalf("served-model missing from %+v", got.Models)
	}
	if served.ContextWindow != 8192 {
		t.Errorf("served-model context_window = %d, want 8192 from discovery", served.ContextWindow)
	}
	if served.InputRateUSDPer1M != 0.15 || served.OutputRateUSDPer1M != 0.60 {
		t.Errorf("served-model pricing = %v / %v, want the configured rates", served.InputRateUSDPer1M, served.OutputRateUSDPer1M)
	}
	unloaded := byID["unloaded-model"]
	if unloaded.InputRateUSDPer1M != 0.15 || unloaded.OutputRateUSDPer1M != 0.60 {
		t.Errorf("unloaded-model pricing = %v / %v, want the configured rates", unloaded.InputRateUSDPer1M, unloaded.OutputRateUSDPer1M)
	}
}

func TestReserve_UpstreamUnavailable_503(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.providerHealth = healthMonitorFor(nil, errors.New("vllm down"))

	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "provider_unavailable") {
		t.Errorf("missing provider_unavailable error code: %s", rec.Body.String())
	}
	// No ticket should have been allocated.
	if n := s.tickets.Active(); n != 0 {
		t.Errorf("active tickets = %d, want 0 — a 503'd reserve must not allocate a slot", n)
	}
}

// TestReserve_TextModelUnaffectedByImageBackendDown — per-backend
// gating means an image-backend outage must not 503 text reserves.
// Inverse: TestReserve_ImageBackendUnavailable_503 covers the opposite.
func TestReserve_TextModelUnaffectedByImageBackendDown(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.providerHealth = healthMonitorFor(map[string]llm.DiscoveredModel{"gpt-test": {}}, nil)
	s.imageProviderHealth = imageHealthMonitorFor(nil, errors.New("comfyui down"))

	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

// TestReserve_ImageBackendUnavailable_503 — image reserves 503 when
// the image HealthMonitor reports unavailable. Mirrors
// TestReserve_UpstreamUnavailable_503 for the image backend.
func TestReserve_ImageBackendUnavailable_503(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 100_000)
	// Text up, image down — a request for the image-flagged model
	// must 503 on the image gate, not slip through the text gate.
	s.providerHealth = healthMonitorFor(map[string]llm.DiscoveredModel{"gpt-test": {}}, nil)
	s.imageProviderHealth = imageHealthMonitorFor(nil, errors.New("comfyui down"))

	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 0, MaxOutputCount: 100_000})
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "provider_unavailable") {
		t.Errorf("missing provider_unavailable error code: %s", rec.Body.String())
	}
	if n := s.tickets.Active(); n != 0 {
		t.Errorf("active tickets = %d, want 0", n)
	}
}

// TestReserve_PricedButNotInDiscovery_Reservable verifies that a model
// explicitly priced by the operator is reservable even when the
// upstream's discovery snapshot doesn't list it. This is the z.ai shape:
// the upstream's /v1/models is incomplete (or unrelated) yet the
// operator knows the upstream serves the model — and priced it to
// advertise that. The previous rule intersected priced with discovered
// and refused this case; that rule has been removed (operator pricing is
// authoritative). Backend reachability is still required — see
// TestReserve_UpstreamUnavailable_503 for that path.
func TestReserve_PricedButNotInDiscovery_Reservable(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	// Backend is up, but its discovery list contains a different id.
	// The reserve must still succeed for the priced "gpt-test".
	s.providerHealth = healthMonitorFor(map[string]llm.DiscoveredModel{"other-model": {}}, nil)

	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}

func TestReserve_PricedAndServed_OK(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.providerHealth = healthMonitorFor(map[string]llm.DiscoveredModel{"gpt-test": {}}, nil)

	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
}
