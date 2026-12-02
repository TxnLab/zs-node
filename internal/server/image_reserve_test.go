/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"net/http"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/imageprice"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/config"
)

// setImageBackend layers an Image config onto an existing model
// declaration so reserve tests can flip a model into image-mode without
// rebuilding the whole Server.
func setImageBackend(s *Server, model string, factor uint64) {
	entry := s.cfg.Zs.Models[model]
	entry.Image = &config.ImageConfig{
		Backend:  config.ImageBackendComfyUI,
		Rate:     config.Rate(float64(factor) / 1_000_000),
		MaxN:     4,
		Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
		ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
	}
	s.cfg.Zs.Models[model] = entry
	// Sibling ImageLLM block must also be set so IsImageModel reads
	// consistently. Validation runs at config-load time, not here.
	s.cfg.ImageLLM = config.ImageLLMConfig{
		Provider: config.ImageBackendComfyUI,
		ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
	}
}

// TestReserve_ImageModel_AllowsZeroInputTokens — image-gen reserves
// carry input_tokens=0 by construction (image work is priced in
// all the billable count under max_output_tokens). validateReserveRequest
// must accept that shape for image models even though it still rejects
// it for text models.
func TestReserve_ImageModel_AllowsZeroInputTokens(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 100_000)
	// A declared window routes the count through the context cap, which must
	// leave 0 at 0 rather than lift it to some "non-degenerate" minimum.
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1_000_000})

	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     0,
		MaxOutputCount: 200_000, // chat ceiling; image is priced via the rate
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.InputCount != 0 {
		t.Errorf("ticket input_tokens = %d, want 0", resp.Ticket.InputCount)
	}
	if resp.Ticket.MaxOutputCount != 200_000 {
		t.Errorf("ticket max_output_tokens = %d, want 200000", resp.Ticket.MaxOutputCount)
	}
}

// TestReserve_TextModel_StillRejectsZeroInputTokens — defensive: the
// gate-relaxation must only fire for image models. A buggy proxy that
// sends input_tokens=0 for a chat reserve would otherwise have its
// max_price underestimated, leaving the operator under-paid on input.
func TestReserve_TextModel_StillRejectsZeroInputTokens(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	// No image backend on the model — it's still a normal chat model.

	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     0,
		MaxOutputCount: 50,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", rec.Code)
	}
	// JSON-encoded body escapes `>` as >; match on the leading
	// substring instead.
	if !strings.Contains(rec.Body.String(), "input_count must be") {
		t.Errorf("body = %s, want input_count error", rec.Body.String())
	}
}

// clearPricing removes a model's token pricing block entirely, leaving the
// entry itself in place. This is the shape an image-only operator now writes:
// an `image:` block and nothing else.
func clearPricing(s *Server, model string) {
	entry := s.cfg.Zs.Models[model]
	entry.Pricing = nil
	s.cfg.Zs.Models[model] = entry
}

// A dedicated image-route model needs no token pricing at all: it is priced by
// image_rate, and the token rates pinned on the ticket are vestigial. Before
// the route exemption this reserve 400'd with unsupported_model.
func TestReserve_ImageModel_NoTokenPricing_Servable(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 100_000) // $0.10 per 1024²-standard image
	clearPricing(s, "gpt-test")
	if s.cfg.Zs.DefaultPricing != nil {
		t.Fatal("precondition: newReserveServer must not set default_pricing")
	}

	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     0,
		MaxOutputCount: 200_000,
		ImageN:         2,
		ImageSize:      "1024x1024",
		ImageQuality:   "medium",
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	if resp.Ticket.InputRate != 0 || resp.Ticket.OutputRate != 0 {
		t.Errorf("token rates = (%d, %d), want (0, 0) on an image ticket",
			resp.Ticket.InputRate, resp.Ticket.OutputRate)
	}
	want := imageprice.CostMicroUSDC(100_000, 2, "1024x1024", "medium")
	if resp.Ticket.MaxPrice != want {
		t.Errorf("max_price = %d, want %d (imageprice cost)", resp.Ticket.MaxPrice, want)
	}
	if resp.Ticket.OutputUsageType != ticket.UsageTypeImages {
		t.Errorf("output usage type = %v, want images", resp.Ticket.OutputUsageType)
	}
}

// The µALGO min-charge floor must survive on an image ticket. It keys off the
// image rate, not the (zero) token rates — deriving `paid` from token rates
// reported every image model free and silently forfeited fee recovery.
func TestReserve_ImageModel_MinPriceRecoversAlgoFloor(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 100_000)
	clearPricing(s, "gpt-test")
	s.cfg.Zs.MinCharge.AlgoTxns = 9

	req := ticket.ReserveRequest{
		Model: "gpt-test", InputCount: 0, MaxOutputCount: 200_000,
		ImageN: 1, ImageSize: "1024x1024", ImageQuality: "medium",
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// ceil(9 txns * 1000 µALGO * testAlgoUSD=1.0) = 9000 microUSDC.
	if resp.Ticket.MinPrice != 9000 {
		t.Errorf("min_price = %d, want 9000 (µALGO floor on a paid image route)", resp.Ticket.MinPrice)
	}
}

// A deliberately-free image route (image_rate: 0) stays free: paid=false, so
// the µALGO floor is disabled exactly as it is for a free token model.
func TestReserve_ImageModel_FreeRoute_NoFloor(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 0)
	clearPricing(s, "gpt-test")
	s.cfg.Zs.MinCharge.AlgoTxns = 9

	req := ticket.ReserveRequest{
		Model: "gpt-test", InputCount: 0, MaxOutputCount: 200_000,
		ImageN: 1, ImageSize: "1024x1024", ImageQuality: "medium",
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MinPrice != 0 || resp.Ticket.MaxPrice != 0 {
		t.Errorf("free image route: min=%d max=%d, want 0/0", resp.Ticket.MinPrice, resp.Ticket.MaxPrice)
	}
}

// The token floor (min_charge.output_tokens × output_rate) must NOT apply to an
// image ticket even when the operator left token rates on the model — the
// ticket produces zero output tokens, so the floor would bill against nothing.
func TestReserve_ImageModel_SkipsTokenFloor(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setImageBackend(s, "gpt-test", 100_000)
	// Leave the seeded token pricing in place (output rate 500_000 µUSDC/1M).
	// A chat reserve here would floor at ceil(1000 * 500_000 / 1M) = 500.
	s.cfg.Zs.MinCharge.OutputTokens = 1000
	s.cfg.Zs.MinCharge.AlgoTxns = 0

	req := ticket.ReserveRequest{
		Model: "gpt-test", InputCount: 0, MaxOutputCount: 200_000,
		ImageN: 1, ImageSize: "1024x1024", ImageQuality: "medium",
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MinPrice != 0 {
		t.Errorf("min_price = %d, want 0 (token floor must not apply to an image ticket)", resp.Ticket.MinPrice)
	}
}

// A CHAT model with zero token rates that offers PAID in-loop image tools still
// bills real microUSDC (Σ image_rate, via the receipt's ExtraMicroUSDC), so its
// ticket is "paid" and must recover the operator's per-request µALGO floor.
// Deriving `paid` from the token rates alone reported it free and forfeited the
// recovery.
func TestReserve_ImageTools_FreeChatModel_RecoversAlgoFloor(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setPricing(s, "gpt-test", config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)})
	entry := s.cfg.Zs.Models["gpt-test"]
	entry.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(0.10)},
	}
	s.cfg.Zs.Models["gpt-test"] = entry
	s.cfg.Zs.MinCharge.AlgoTxns = 9

	req := ticket.ReserveRequest{
		Model: "gpt-test", InputCount: 100, MaxOutputCount: 50, ImageToolBudget: 2,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// ceil(9 txns * 1000 µALGO * testAlgoUSD=1.0) = 9000 microUSDC.
	if resp.Ticket.MinPrice != 9000 {
		t.Errorf("min_price = %d, want 9000 (µALGO floor on a free chat model with paid image tools)", resp.Ticket.MinPrice)
	}
	// The floor must fit inside the ceiling the contract escrows against.
	if resp.Ticket.MinPrice > resp.Ticket.MaxPrice {
		t.Errorf("min_price %d > max_price %d; the reserve invariant is broken", resp.Ticket.MinPrice, resp.Ticket.MaxPrice)
	}
}

// Control: the same free chat model with NO image-tool budget reserved has
// nothing billable, so it stays free — the µALGO floor must not appear.
func TestReserve_ImageTools_FreeChatModel_NoBudget_StaysFree(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setPricing(s, "gpt-test", config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)})
	entry := s.cfg.Zs.Models["gpt-test"]
	entry.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(0.10)},
	}
	s.cfg.Zs.Models["gpt-test"] = entry
	s.cfg.Zs.MinCharge.AlgoTxns = 9

	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MinPrice != 0 || resp.Ticket.MaxPrice != 0 {
		t.Errorf("free chat model, no image budget: min=%d max=%d, want 0/0",
			resp.Ticket.MinPrice, resp.Ticket.MaxPrice)
	}
}

// A PAID chat model with an image-tool budget keeps its token floor — the
// image-tool branch must not clobber the token component the way the dedicated
// image route does (that ticket really does produce output tokens).
func TestReserve_ImageTools_PaidChatModel_KeepsTokenFloor(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	entry := s.cfg.Zs.Models["gpt-test"] // seeded with output rate 500_000 µUSDC/1M
	entry.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(0.10)},
	}
	s.cfg.Zs.Models["gpt-test"] = entry
	s.cfg.Zs.MinCharge.OutputTokens = 1000
	s.cfg.Zs.MinCharge.AlgoTxns = 0

	req := ticket.ReserveRequest{
		Model: "gpt-test", InputCount: 100, MaxOutputCount: 50, ImageToolBudget: 2,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// ceil(1000 * 500_000 / 1M) = 500 — unchanged by the image-tool budget.
	if resp.Ticket.MinPrice != 500 {
		t.Errorf("min_price = %d, want 500 (token floor preserved on a chat ticket)", resp.Ticket.MinPrice)
	}
}
