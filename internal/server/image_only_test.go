/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zs-node/internal/config"
)

// newImageOnlyServer constructs a Server with provider==nil — the
// production shape of an operator who set llm.provider: "" and runs an
// image-only node. Image provider is wired; text routes should 404.
func newImageOnlyServer(t *testing.T) *Server {
	t.Helper()
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:       1,
			OwnerAddr:        "OWNER",
			SigningAddr:      "SIGNING",
			MaxActiveTickets: 4,
			TicketTTL:        30 * time.Second,
			Oracle:           config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"sdxl-image": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.5),
					},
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
	img := &fakeImageProvider{
		gen: func(context.Context, []byte) ([]byte, error) {
			return nil, errors.New("unused in these tests")
		},
	}
	return NewWithOptions(cfg, log, nil, emptyKS, Options{
		ImageProvider: img,
	})
}

// TestImageOnly_ChatCompletions404 — image-only node returns
// text_inference_not_supported on POST /v1/chat/completions instead of
// nil-panicking on s.provider.
func TestImageOnly_ChatCompletions404(t *testing.T) {
	srv := newImageOnlyServer(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		bytes.NewReader([]byte(`{"model":"sdxl-image","messages":[]}`)))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
	if !strings.Contains(w.Body.String(), "text_inference_not_supported") {
		t.Errorf("body = %s", w.Body.String())
	}
}

// TestImageOnly_Responses404 — same shape for /v1/responses.
func TestImageOnly_Responses404(t *testing.T) {
	srv := newImageOnlyServer(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/responses",
		bytes.NewReader([]byte(`{"model":"sdxl-image","input":""}`)))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
	if !strings.Contains(w.Body.String(), "text_inference_not_supported") {
		t.Errorf("body = %s", w.Body.String())
	}
}

// TestImageOnly_DetailsAdvertisesOnlyImageModels — /v1/zs/details on
// an image-only node lists only the operator's image models. The text
// HealthMonitor is nil (production image-only shape: main.go skips
// constructing the text monitor when provider==nil), so the text
// branch in advertisedModels falls through to upstreamDiscovered's
// nil-provider guard and reports unavailable.
func TestImageOnly_DetailsAdvertisesOnlyImageModels(t *testing.T) {
	srv := newImageOnlyServer(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	got := decodeDetails(t, w)
	if len(got.Models) != 1 {
		t.Fatalf("advertised = %d models, want exactly the one image model: %+v", len(got.Models), got.Models)
	}
	if got.Models[0].ID != "sdxl-image" {
		t.Errorf("model id = %q, want sdxl-image", got.Models[0].ID)
	}
	if got.Models[0].ImageRateMicroUSDC != 100_000 {
		t.Errorf("ImageRateMicroUSDC = %d, want 100000", got.Models[0].ImageRateMicroUSDC)
	}
}
