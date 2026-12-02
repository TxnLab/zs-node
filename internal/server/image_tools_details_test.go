/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
)

// TestAdvertise_ChatModelImageToolFactor — a chat model that offers the
// hayai image tools advertises the synthetic-token factor on the
// dedicated ImageToolRateMicroUSDC discovery field (separate from the dedicated route),
// WITHOUT claiming OutputModalities=["image"] (it still emits text). The
// proxy reads this factor to size reserves from tool_budgets.
func TestAdvertise_ChatModelImageToolFactor(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil) // text backend available

	// Give gpt-text an image-tool offering bound to the sdxl-image model.
	m := srv.cfg.Zs.Models["gpt-text"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl-image", Rate: config.Rate(0.08), MaxN: 2},
	}
	srv.cfg.Zs.Models["gpt-text"] = m

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	var gpt inject.OperatorDetailsModel
	var found bool
	for _, e := range decodeDetails(t, w).Models {
		if e.ID == "gpt-text" {
			gpt = e
			found = true
		}
	}
	if !found {
		t.Fatal("gpt-text not advertised")
	}
	if gpt.ImageToolRateMicroUSDC != 80_000 {
		t.Errorf("gpt-text ImageToolRateMicroUSDC = %d, want 80000", gpt.ImageToolRateMicroUSDC)
	}
	// Default 1024²/medium cap ⇒ Factor == 1 ⇒ base == cap.
	if gpt.ImageToolBaseMicroUSDC != 80_000 {
		t.Errorf("gpt-text ImageToolBaseMicroUSDC = %d, want 80000 (== cap at default ceiling)", gpt.ImageToolBaseMicroUSDC)
	}
	// Regression guard: the chat model must NOT advertise ServesImageGen
	// (the dedicated /v1/images/generations "serves this" signal) — doing
	// so makes the proxy route bare image-gen reserves to it, which the
	// node rejects with invalid_reserve (input_tokens=0).
	if gpt.ServesImageGen {
		t.Error("gpt-text ServesImageGen = true, want false (must not look like an image-route model)")
	}
	// A chat model offering image tools is still a text model.
	for _, mod := range gpt.OutputModalities {
		if mod == "image" {
			t.Errorf("chat model with image tools must not claim image output modality: %v", gpt.OutputModalities)
		}
	}
}

// TestAdvertise_ChatModelImageEditToolFactor mirrors the gen case for the
// edit tool's ImageEditToolRateMicroUSDC.
func TestAdvertise_ChatModelImageEditToolFactor(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil)

	m := srv.cfg.Zs.Models["gpt-text"]
	m.ImageTools = &config.ImageToolsConfig{
		Edit: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl-image", Rate: config.Rate(0.12)},
	}
	srv.cfg.Zs.Models["gpt-text"] = m

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	for _, e := range decodeDetails(t, w).Models {
		if e.ID == "gpt-text" {
			if e.ImageEditToolRateMicroUSDC != 120_000 {
				t.Errorf("gpt-text ImageEditToolRateMicroUSDC = %d, want 120000", e.ImageEditToolRateMicroUSDC)
			}
			if e.ImageEditToolBaseMicroUSDC != 120_000 {
				t.Errorf("gpt-text ImageEditToolBaseMicroUSDC = %d, want 120000 (== cap at default ceiling)", e.ImageEditToolBaseMicroUSDC)
			}
			if e.ServesImageEdit {
				t.Error("gpt-text ServesImageEdit = true, want false (must not look like an image-edit-route model)")
			}
			return
		}
	}
	t.Fatal("gpt-text not advertised")
}

// TestAdvertise_ChatModelImageToolBaseVsCap — when an operator raises the tool's
// max_size/max_quality above the 1024²/medium default, the advertised CAP
// (ImageToolRateMicroUSDC) exceeds the per-1024²-standard BASE
// (ImageToolBaseMicroUSDC), and the base is the dedicated-route-equivalent
// price. A client uses base for the headline and base→cap as the range.
func TestAdvertise_ChatModelImageToolBaseVsCap(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil)

	// Rate $0.08 / 1024²-std, but allow up to 2048²/high → Factor = area(4) ×
	// quality(4) = 16 ⇒ cap = 16 × base.
	m := srv.cfg.Zs.Models["gpt-text"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{
			Enabled:    bptr(true),
			Model:      "sdxl-image",
			Rate:       config.Rate(0.08),
			MaxSize:    "2048x2048",
			MaxQuality: "high",
			MaxN:       2,
		},
	}
	srv.cfg.Zs.Models["gpt-text"] = m

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	for _, e := range decodeDetails(t, w).Models {
		if e.ID == "gpt-text" {
			if e.ImageToolBaseMicroUSDC != 80_000 {
				t.Errorf("base = %d, want 80000 (per-1024²-standard)", e.ImageToolBaseMicroUSDC)
			}
			if e.ImageToolRateMicroUSDC != 1_280_000 {
				t.Errorf("cap = %d, want 1280000 (base × Factor(2048²,high)=16)", e.ImageToolRateMicroUSDC)
			}
			return
		}
	}
	t.Fatal("gpt-text not advertised")
}

// TestAdvertise_ChatModelImageToolBaseAtDefaultSize — an operator that pins the
// tool to a tier (default_size == max_size == 2k, the xAI shape) advertises the
// price of THAT image as the base, not the per-1024²-standard rate it was
// derived from. base == cap, so a client shows one honest price instead of a
// range whose low end is the ÷4 figure no image is ever billed at.
func TestAdvertise_ChatModelImageToolBaseAtDefaultSize(t *testing.T) {
	srv := imageModelsServer(t)
	srv.providerHealth = healthMonitorFor(nil, nil)

	// $0.0055 per 1024²-standard — the operator's 2k price ÷ 4.
	m := srv.cfg.Zs.Models["gpt-text"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{
			Enabled:     bptr(true),
			Model:       "sdxl-image",
			Rate:        config.Rate(0.0055),
			DefaultSize: "2048x2048",
			MaxSize:     "2048x2048",
			MaxQuality:  "medium",
			MaxN:        2,
		},
		Edit: &config.ImageToolConfig{
			Enabled:     bptr(true),
			Model:       "sdxl-image",
			Rate:        config.Rate(0.0055),
			DefaultSize: "2048x2048",
			MaxSize:     "2048x2048",
			MaxQuality:  "medium",
		},
	}
	srv.cfg.Zs.Models["gpt-text"] = m

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	const want = 22_000 // 5500 × Factor(2048x2048) = 5500 × 4
	for _, e := range decodeDetails(t, w).Models {
		if e.ID != "gpt-text" {
			continue
		}
		if e.ImageToolBaseMicroUSDC != want {
			t.Errorf("gen base = %d, want %d (priced at default_size, not the ÷4 rate)", e.ImageToolBaseMicroUSDC, want)
		}
		if e.ImageToolRateMicroUSDC != want {
			t.Errorf("gen cap = %d, want %d", e.ImageToolRateMicroUSDC, want)
		}
		if e.ImageEditToolBaseMicroUSDC != want {
			t.Errorf("edit base = %d, want %d", e.ImageEditToolBaseMicroUSDC, want)
		}
		if e.ImageEditToolRateMicroUSDC != want {
			t.Errorf("edit cap = %d, want %d", e.ImageEditToolRateMicroUSDC, want)
		}
		return
	}
	t.Fatal("gpt-text not advertised")
}
