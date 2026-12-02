/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// newImageEditAdmissionServer mirrors newImageAdmissionServer but
// additionally declares an edit template + image_edit_rate on the
// "sdxl" model so /v1/images/edits is reachable. The uint params are
// treated as microUSDC rates (0 edit => edit route not served).
// editRateOrNil maps a microUSDC edit rate to a *float64 USD rate, returning
// nil (edit route not served) when 0.
func editRateOrNil(microUSDC uint64) *float64 {
	if microUSDC == 0 {
		return nil
	}
	return config.Rate(float64(microUSDC) / 1_000_000)
}

func newImageEditAdmissionServer(t *testing.T, img llm.ImageProvider, rateMicroUSDC, editRateMicroUSDC uint64) (*Server, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	signingAddr, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OwnerAddr:        ownerAddr,
			SigningAddr:      signingAddr,
			MaxActiveTickets: 4,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"sdxl": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.5),
					},
					Image: &config.ImageConfig{
						Backend:  config.ImageBackendComfyUI,
						Rate:     config.Rate(float64(rateMicroUSDC) / 1_000_000),
						EditRate: editRateOrNil(editRateMicroUSDC),
						MaxN:     4,
						Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
						ComfyUI: &config.ImageComfyUIBlock{
							TemplatePath:     "/tmp/x",
							EditTemplatePath: "/tmp/y",
						},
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
	ks := testKeystoreFromPrivKey(t, priv)
	srv := NewWithOptions(cfg, log, &fakeProvider{}, ks, Options{
		Oracle:        newFakeOracle(testAlgoUSD),
		ImageProvider: img,
		Ephemeral:     newSealOnlyEphemeral(id),
		Deployment:    testDeployment(t, 1),
	})
	return srv, id
}

// buildEditMultipart returns the bytes of a multipart/form-data body
// plus the boundary token. Callers paste the boundary into the outer
// Content-Type when posting plaintext, or strip it (node sniffs from
// the body itself) when sealing.
func buildEditMultipart(t *testing.T, model, prompt string, n *int, imageBytes, maskBytes []byte) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	if imageBytes != nil {
		fw, err := mw.CreateFormFile("image", "input.png")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(imageBytes); err != nil {
			t.Fatal(err)
		}
	}
	if maskBytes != nil {
		fw, err := mw.CreateFormFile("mask", "mask.png")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := fw.Write(maskBytes); err != nil {
			t.Fatal(err)
		}
	}
	if model != "" {
		if err := mw.WriteField("model", model); err != nil {
			t.Fatal(err)
		}
	}
	if prompt != "" {
		if err := mw.WriteField("prompt", prompt); err != nil {
			t.Fatal(err)
		}
	}
	if n != nil {
		if err := mw.WriteField("n", fmt.Sprintf("%d", *n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes(), mw.Boundary()
}

func TestParseImageEditMultipart_Basic(t *testing.T) {
	body, _ := buildEditMultipart(t, "sdxl", "make it red", nil, []byte("PNGBYTES"), nil)
	got, _, err := parseImageEditMultipart(body)
	if err != nil {
		t.Fatalf("parseImageEditMultipart: %v", err)
	}
	if got.Model != "sdxl" {
		t.Errorf("Model = %q, want sdxl", got.Model)
	}
	if got.Prompt != "make it red" {
		t.Errorf("Prompt = %q", got.Prompt)
	}
	if string(got.Image) != "PNGBYTES" {
		t.Errorf("Image = %q", got.Image)
	}
	if got.ImageFilename != "input.png" {
		t.Errorf("ImageFilename = %q", got.ImageFilename)
	}
	if len(got.Mask) != 0 {
		t.Errorf("Mask should be empty, got %d bytes", len(got.Mask))
	}
}

func TestParseImageEditMultipart_WithMaskAndN(t *testing.T) {
	n := 2
	body, _ := buildEditMultipart(t, "sdxl", "edit", &n, []byte("IMG"), []byte("MASK"))
	got, _, err := parseImageEditMultipart(body)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if string(got.Mask) != "MASK" {
		t.Errorf("Mask = %q", got.Mask)
	}
	if got.MaskFilename != "mask.png" {
		t.Errorf("MaskFilename = %q", got.MaskFilename)
	}
	if got.N == nil || *got.N != 2 {
		t.Errorf("N = %v, want 2", got.N)
	}
}

func TestParseImageEditMultipart_OutputFormat(t *testing.T) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("image", "input.webp")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write([]byte("IMG")); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"model": "sdxl", "prompt": "edit", "output_format": "webp"} {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	got, _, err := parseImageEditMultipart(buf.Bytes())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got.OutputFormat != "webp" {
		t.Errorf("OutputFormat = %q, want webp", got.OutputFormat)
	}
	if got.ImageFilename != "input.webp" {
		t.Errorf("ImageFilename = %q, want input.webp", got.ImageFilename)
	}
}

func TestParseImageEditMultipart_MissingImage(t *testing.T) {
	body, _ := buildEditMultipart(t, "sdxl", "p", nil, nil, nil)
	_, _, err := parseImageEditMultipart(body)
	if err == nil || !strings.Contains(err.Error(), "image part is required") {
		t.Errorf("err = %v, want image-required", err)
	}
}

func TestParseImageEditMultipart_MissingModel(t *testing.T) {
	body, _ := buildEditMultipart(t, "", "p", nil, []byte("X"), nil)
	_, _, err := parseImageEditMultipart(body)
	if err == nil || !strings.Contains(err.Error(), "model field is required") {
		t.Errorf("err = %v, want model-required", err)
	}
}

func TestParseImageEditMultipart_NoBoundary(t *testing.T) {
	_, _, err := parseImageEditMultipart([]byte("not multipart"))
	if err == nil {
		t.Errorf("expected error on non-multipart body")
	}
}

func TestImageEdit_NotConfigured_404(t *testing.T) {
	srv, _ := newAdmissionServer(t, 4, &fakeProvider{})
	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader([]byte("--x--")))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
}

func TestImageEdit_HappyPath(t *testing.T) {
	canned := []byte(`{"created":1700000000,"data":[{"b64_json":"iVBORw0KGgo="}]}`)
	var gotEdit llm.ImageEditRequest
	provider := &fakeImageProvider{
		edit: func(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
			gotEdit = req
			return canned, nil
		},
	}
	const genFactor uint64 = 100_000
	const editFactor uint64 = 200_000
	srv, node := newImageEditAdmissionServer(t, provider, genFactor, editFactor)

	n := 1
	tkt := mustReserveImageRate(t, srv, "sdxl", n, "1024x1024", "", true)

	inner, _ := buildEditMultipart(t, "sdxl", "add a hat", &n, []byte("PNGINPUT"), nil)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-EDIT", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	if gotEdit.Model != "sdxl" {
		t.Errorf("provider Model = %q", gotEdit.Model)
	}
	if gotEdit.Prompt != "add a hat" {
		t.Errorf("provider Prompt = %q", gotEdit.Prompt)
	}
	if string(gotEdit.Image) != "PNGINPUT" {
		t.Errorf("provider Image = %q", gotEdit.Image)
	}

	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	key, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := wire.DecryptBody(w.Body.Bytes(), key, "TX-EDIT", tkt.TicketID)
	if err != nil {
		t.Fatalf("DecryptBody: %v", err)
	}
	if !bytes.Equal(pt, canned) {
		t.Errorf("decrypted body = %s", pt)
	}

	receiptHdr := w.Header().Get(wire.ReceiptHeader)
	if receiptHdr == "" {
		t.Fatal("no receipt header attached")
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-EDIT", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	wantOut := uint64(n) // image count → ActualOutputCount on the rate basis
	if receipt.ActualOutputCount != wantOut {
		t.Errorf("receipt completion_tokens = %d, want %d", receipt.ActualOutputCount, wantOut)
	}

	if got := srv.tickets.Active(); got != 0 {
		t.Errorf("tickets.Active() = %d, want 0", got)
	}
}

func TestImageEdit_ProviderError_ZeroCostReceipt(t *testing.T) {
	provider := &fakeImageProvider{
		edit: func(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
			return nil, errors.New("comfyui: execution failed")
		},
	}
	const genFactor uint64 = 100_000
	const editFactor uint64 = 200_000
	srv, node := newImageEditAdmissionServer(t, provider, genFactor, editFactor)

	n := 1
	tkt := mustReserveImageRate(t, srv, "sdxl", n, "1024x1024", "", true)
	inner, _ := buildEditMultipart(t, "sdxl", "x", &n, []byte("BYTES"), nil)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-EDIT-ERR", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}
	receiptHdr := w.Header().Get(wire.ReceiptHeader)
	if receiptHdr == "" {
		t.Fatal("no receipt header on failure path")
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-EDIT-ERR", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ActualOutputCount != 0 {
		t.Errorf("receipt completion_tokens = %d, want 0", receipt.ActualOutputCount)
	}
}

// TestImageEdit_DefaultSize_ReserveMatchesCharge is the edit sibling of
// TestImageGeneration_DefaultSize_ReserveMatchesCharge: an edit request that
// carries no `size` form field renders and bills at the operator's
// default_size, so the reserve must price the default too. Pricing the raw
// empty size here reserved 1×edit_rate against a 4×edit_rate charge and the
// edit died on the image_budget_exceeded gate.
func TestImageEdit_DefaultSize_ReserveMatchesCharge(t *testing.T) {
	canned := []byte(`{"created":1,"data":[{"b64_json":"iVBORw0KGgo="}]}`)
	var gotEdit llm.ImageEditRequest
	provider := &fakeImageProvider{
		edit: func(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
			gotEdit = req
			return canned, nil
		},
	}
	const editRate uint64 = 15_000 // microUSDC per 1024²-standard; 2048² is ×4
	srv, node := newImageEditAdmissionServer(t, provider, 15_000, editRate)
	srv.cfg.Zs.Models["sdxl"].Image.DefaultSize = "2048x2048"
	srv.cfg.Zs.Models["sdxl"].Image.MaxSize = "2048x2048"
	srv.cfg.Zs.Models["sdxl"].Image.MaxQuality = "medium"

	const want = 60_000
	n := 1
	tkt := mustReserveImageRate(t, srv, "sdxl", n, "", "", true)
	if tkt.MaxPrice != want {
		t.Fatalf("ticket MaxPrice=%d, want %d (priced at default_size)", tkt.MaxPrice, want)
	}

	inner, _ := buildEditMultipart(t, "sdxl", "add a hat", &n, []byte("PNGINPUT"), nil)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-EDIT-DEF", tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s (want 200, not image_budget_exceeded)", w.Code, w.Body.String())
	}
	if gotEdit.Size != "2048x2048" {
		t.Errorf("provider Size=%q, want 2048x2048 (filled from default_size)", gotEdit.Size)
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-EDIT-DEF", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.AmountCharged != want {
		t.Errorf("AmountCharged=%d, want %d", receipt.AmountCharged, want)
	}
	if receipt.AmountCharged != tkt.MaxPrice {
		t.Errorf("AmountCharged=%d != ticket MaxPrice=%d; the dedicated route reserves exactly",
			receipt.AmountCharged, tkt.MaxPrice)
	}
}

func TestImageEdit_EditNotEnabled_400(t *testing.T) {
	// Model declares image generation but no edit factor — edits route
	// must reject for that model id with 400. The rejection happens
	// post-admission so the response is sealed; we decrypt to verify
	// the error code.
	provider := &fakeImageProvider{
		edit: func(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
			t.Fatal("provider invoked despite missing image_edit_rate")
			return nil, nil
		},
	}
	const genFactor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, genFactor) // edit factor = 0

	n := 1
	tkt := mustReserveImageRate(t, srv, "sdxl", n, "1024x1024", "", false)
	inner, _ := buildEditMultipart(t, "sdxl", "x", &n, []byte("B"), nil)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-NOEDIT", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (image_edit_not_supported)", w.Code)
	}
	// Post-admission rejection → sealed body. Decrypt and inspect.
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("expected sealed body (post-admission rejection)")
	}
	key, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := wire.DecryptBody(w.Body.Bytes(), key, "TX-NOEDIT", tkt.TicketID)
	if err != nil {
		t.Fatalf("DecryptBody: %v", err)
	}
	if !bytes.Contains(pt, []byte("image_edit_not_supported")) {
		t.Errorf("plaintext body did not mention image_edit_not_supported: %s", pt)
	}
}
