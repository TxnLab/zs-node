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
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zs-node/internal/config"
)

// detailsResponse is read off /v1/zs/details so tests can assert on
// which models survived advertisedModels' eligibility filter.
func decodeDetails(t *testing.T, w *httptest.ResponseRecorder) inject.OperatorDetails {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode details: %v\nbody: %s", err, w.Body.String())
	}
	return got
}

// imageModelsServer wires a Server with one text model and one image
// model. Mirrors the provider_health_test setup so the assertions key
// off the same advertising path.
func imageModelsServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"gpt-text": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0.10),
						OutputRate: config.Rate(0.30),
					},
				},
				"sdxl-image": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.50),
					},
					Image: &config.ImageConfig{
						Backend: config.ImageBackendComfyUI,
						Rate:    config.Rate(0.10),
						MaxN:    4,
						Defaults: config.ImageDefaults{
							Width: 1024, Height: 1024, Steps: 20, CFG: 7,
						},
						ComfyUI: &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
					},
				},
			},
		},
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	// Wire an image provider so imageUpstreamDiscovered can fall through
	// to a direct probe in tests that don't set imageProviderHealth.
	// fakeImageProvider's default DiscoveredModels returns a non-empty
	// map, so imageAvailable defaults to true unless the test wires an
	// imageProviderHealth that reports unavailable.
	img := &fakeImageProvider{
		gen: func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("unused in details tests")
		},
	}
	return NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{
		ImageProvider: img,
	})
}

// TestAdvertise_ImageModelSurvivesTextBackendDown — the image backend
// is not gated by the text-LLM HealthMonitor. Even when the monitor
// reports the text upstream unavailable, advertisedModels keeps any
// model that has an Image config so /v1/images/generations stays
// callable. The text-only model drops out of the catalog in the same
// breath.
func TestAdvertise_ImageModelSurvivesTextBackendDown(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, errors.New("connection refused"))

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	got := decodeDetails(t, w)
	var sawImage, sawText bool
	var imageEntry inject.OperatorDetailsModel
	for _, m := range got.Models {
		switch m.ID {
		case "sdxl-image":
			sawImage = true
			imageEntry = m
		case "gpt-text":
			sawText = true
		}
	}
	if !sawImage {
		t.Errorf("sdxl-image dropped while text backend down; advertised models = %+v", got.Models)
	}
	if sawText {
		t.Errorf("gpt-text advertised while text backend down; advertised models = %+v", got.Models)
	}
	// Image-model entry must carry the modality + rate fields the
	// proxy reads to size reserves.
	if got, want := imageEntry.OutputModalities, []string{"image"}; len(got) != len(want) || got[0] != want[0] {
		t.Errorf("OutputModalities = %v, want %v", got, want)
	}
	if imageEntry.ImageRateMicroUSDC != 100_000 {
		t.Errorf("ImageRateMicroUSDC = %d, want 100000", imageEntry.ImageRateMicroUSDC)
	}
	if !imageEntry.ServesImageGen {
		t.Error("ServesImageGen = false, want true")
	}
}

// TestAdvertise_ImageModelAlongsideTextWhenHealthy — the eligibility
// composition runs the other way too: when the text backend is up, both
// model classes appear, each with their own modality envelope.
func TestAdvertise_ImageModelAlongsideTextWhenHealthy(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil) // (nil, nil) = backend available, no discovery list

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	got := decodeDetails(t, w)
	if len(got.Models) != 2 {
		t.Fatalf("advertised = %d models, want 2: %+v", len(got.Models), got.Models)
	}
	for _, m := range got.Models {
		switch m.ID {
		case "sdxl-image":
			if m.ImageRateMicroUSDC != 100_000 {
				t.Errorf("sdxl-image ImageRateMicroUSDC = %d", m.ImageRateMicroUSDC)
			}
			if len(m.OutputModalities) != 1 || m.OutputModalities[0] != "image" {
				t.Errorf("sdxl-image OutputModalities = %v", m.OutputModalities)
			}
		case "gpt-text":
			if m.ServesImageGen {
				t.Error("gpt-text ServesImageGen = true, want false (not an image-route model)")
			}
		default:
			t.Errorf("unexpected advertised model %q", m.ID)
		}
	}
}

// TestAdvertise_TextModelSurvivesImageBackendDown — the mirror of
// TestAdvertise_ImageModelSurvivesTextBackendDown. Per-backend gating
// means an image-backend outage must not lock out text inference: the
// text model stays advertised while the image model drops.
func TestAdvertise_TextModelSurvivesImageBackendDown(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil)
	srv.imageProviderHealth = imageHealthMonitorFor(nil, errors.New("comfyui down"))

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	got := decodeDetails(t, w)
	var sawImage, sawText bool
	for _, m := range got.Models {
		switch m.ID {
		case "sdxl-image":
			sawImage = true
		case "gpt-text":
			sawText = true
		}
	}
	if sawImage {
		t.Errorf("sdxl-image advertised while image backend down; advertised models = %+v", got.Models)
	}
	if !sawText {
		t.Errorf("gpt-text dropped while image backend down; advertised models = %+v", got.Models)
	}
}

// An image-only node with NO token pricing anywhere (no per-model `pricing`,
// no `default_pricing`) must still advertise its model, carrying the image rate
// and zero token rates. This is the byte-shape an explicit
// `pricing: {input_rate: 0, output_rate: 0}` used to produce, which is why the
// advertisement needed no change when the pricing block became optional.
func TestAdvertise_ImageOnly_NoTokenPricing(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			// No DefaultPricing, and the model carries no Pricing block.
			Models: map[string]config.ModelConfig{
				"sdxl-image": {
					Image: &config.ImageConfig{
						Backend:  config.ImageBackendComfyUI,
						Rate:     config.Rate(0.10),
						MaxN:     4,
						Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
						ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
					},
				},
			},
		},
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	img := &fakeImageProvider{gen: func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("unused in details tests")
	}}
	s := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{ImageProvider: img})

	models := s.advertisedModels(context.Background())
	if len(models) != 1 || models[0].ID != "sdxl-image" {
		t.Fatalf("advertised = %+v, want exactly sdxl-image", models)
	}
	m := models[0]
	if m.ImageRateMicroUSDC != 100_000 {
		t.Errorf("image_rate_micro_usdc = %d, want 100000", m.ImageRateMicroUSDC)
	}
	if !m.ServesImageGen {
		t.Error("serves_image_gen should be true")
	}
	if m.InputRateUSDPer1M != 0 || m.OutputRateUSDPer1M != 0 {
		t.Errorf("token rates = (%v, %v), want (0, 0) on an unpriced image model",
			m.InputRateUSDPer1M, m.OutputRateUSDPer1M)
	}
}

// TestAdvertise_DedicatedRouteDefaultAndCap — the dedicated route's display
// companions to the per-1024²-standard rate. An operator who pins the route to
// a tier (default_size == max_size == 2k, the xAI shape) prices image_rate at
// the 2k price ÷ 4, so the raw rate alone understates every real request by 4×;
// image_default_micro_usdc carries what a caller who sends no size actually
// pays and image_cap_micro_usdc the ceiling, letting a client show one honest
// price (or a range when the ceiling sits above the default).
func TestAdvertise_DedicatedRouteDefaultAndCap(t *testing.T) {
	srv := imageModelsServer(t)

	img := srv.cfg.Zs.Models["sdxl-image"].Image
	img.Rate = config.Rate(0.0055) // 5500 microUSDC per 1024²-standard
	img.EditRate = config.Rate(0.0055)
	img.ComfyUI.EditTemplatePath = "/tmp/edit"
	img.DefaultSize = "2048x2048"
	img.MaxSize = "2048x2048"
	img.MaxQuality = "medium"

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	const want = 22_000 // 5500 × Factor(2048x2048) = 5500 × 4
	for _, e := range decodeDetails(t, w).Models {
		if e.ID != "sdxl-image" {
			continue
		}
		// The rate stays the per-1024² base — reserve sizing and cross-operator
		// price ordering key off it, so rescaling it would be a routing change.
		if e.ImageRateMicroUSDC != 5_500 {
			t.Errorf("ImageRateMicroUSDC = %d, want 5500 (per-1024²-standard base, unrescaled)", e.ImageRateMicroUSDC)
		}
		if e.ImageDefaultMicroUSDC != want {
			t.Errorf("ImageDefaultMicroUSDC = %d, want %d (price at default_size)", e.ImageDefaultMicroUSDC, want)
		}
		if e.ImageCapMicroUSDC != want {
			t.Errorf("ImageCapMicroUSDC = %d, want %d (pinned ⇒ cap == default)", e.ImageCapMicroUSDC, want)
		}
		if e.ImageEditDefaultMicroUSDC != want {
			t.Errorf("ImageEditDefaultMicroUSDC = %d, want %d", e.ImageEditDefaultMicroUSDC, want)
		}
		if e.ImageEditCapMicroUSDC != want {
			t.Errorf("ImageEditCapMicroUSDC = %d, want %d", e.ImageEditCapMicroUSDC, want)
		}
		return
	}
	t.Fatal("sdxl-image not advertised")
}

// TestAdvertise_DedicatedRouteNoKnobs_OmitsDisplayFields — a route with no
// default/cap knobs advertises exactly what it did before the display fields
// existed: the rate alone. The default field is redundant there (the base IS
// the representative price) and there is genuinely NO cap — the caller picks
// the size and the charge scales without bound — so quoting one would be a lie.
func TestAdvertise_DedicatedRouteNoKnobs_OmitsDisplayFields(t *testing.T) {
	srv := imageModelsServer(t)
	if srv.cfg.Zs.Models["sdxl-image"].Image.HasSizeCaps() {
		t.Fatal("fixture unexpectedly declares size caps")
	}

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	for _, e := range decodeDetails(t, w).Models {
		if e.ID != "sdxl-image" {
			continue
		}
		if e.ImageRateMicroUSDC != 100_000 {
			t.Errorf("ImageRateMicroUSDC = %d, want 100000", e.ImageRateMicroUSDC)
		}
		if e.ImageDefaultMicroUSDC != 0 || e.ImageCapMicroUSDC != 0 {
			t.Errorf("default/cap = %d/%d, want 0/0 (omitted with no knobs configured)",
				e.ImageDefaultMicroUSDC, e.ImageCapMicroUSDC)
		}
		return
	}
	t.Fatal("sdxl-image not advertised")
}

// TestAdvertise_DedicatedRouteCapWithoutDefault — max_size alone still yields a
// cap, and the default resolves to the 1024²-standard reference (nothing fills
// an omitted size), so the pair reads as a genuine base→cap range.
func TestAdvertise_DedicatedRouteCapWithoutDefault(t *testing.T) {
	srv := imageModelsServer(t)
	img := srv.cfg.Zs.Models["sdxl-image"].Image
	img.MaxSize = "2048x2048"

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	for _, e := range decodeDetails(t, w).Models {
		if e.ID != "sdxl-image" {
			continue
		}
		if e.ImageDefaultMicroUSDC != 100_000 {
			t.Errorf("ImageDefaultMicroUSDC = %d, want 100000 (1024² reference — no default_size)", e.ImageDefaultMicroUSDC)
		}
		if e.ImageCapMicroUSDC != 400_000 {
			t.Errorf("ImageCapMicroUSDC = %d, want 400000 (rate × Factor(2048x2048))", e.ImageCapMicroUSDC)
		}
		return
	}
	t.Fatal("sdxl-image not advertised")
}
