/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/png"
	"io"
	"log/slog"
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
	"github.com/TxnLab/zs-node/internal/llm/comfyui"
)

// fakeImageProvider implements llm.ImageProvider for handler tests.
// gen is invoked instead of any real backend; callers can substitute
// happy-path bytes or an error. discovered (optional) drives the
// HealthMonitor probe; when nil, DiscoveredModels mirrors the
// operator-declared model id used in test fixtures.
type fakeImageProvider struct {
	gen        func(ctx context.Context, req []byte) ([]byte, error)
	edit       func(ctx context.Context, req llm.ImageEditRequest) ([]byte, error)
	discovered func(ctx context.Context) (map[string]llm.DiscoveredModel, error)
}

func (f *fakeImageProvider) ImageGeneration(ctx context.Context, req []byte) ([]byte, error) {
	return f.gen(ctx, req)
}

func (f *fakeImageProvider) ImageEdit(ctx context.Context, req llm.ImageEditRequest) ([]byte, error) {
	if f.edit == nil {
		return nil, fmt.Errorf("fakeImageProvider: edit not configured")
	}
	return f.edit(ctx, req)
}

// cannedImages is a fakeImageProvider.gen that returns as many images as the
// request asked for (defaulting to one). Billing counts and prices the images
// actually delivered, so a fake that ignores n would make any n-scaling
// assertion vacuous.
func cannedImages(_ context.Context, req []byte) ([]byte, error) {
	var parsed struct {
		N int `json:"n"`
	}
	_ = json.Unmarshal(req, &parsed)
	if parsed.N < 1 {
		parsed.N = 1
	}
	items := make([]string, 0, parsed.N)
	for range parsed.N {
		items = append(items, `{"b64_json":"iVBORw0KGgo="}`)
	}
	return []byte(`{"created":1,"data":[` + strings.Join(items, ",") + `]}`), nil
}

func (f *fakeImageProvider) DiscoveredModels(ctx context.Context) (map[string]llm.DiscoveredModel, error) {
	if f.discovered != nil {
		return f.discovered(ctx)
	}
	return map[string]llm.DiscoveredModel{
		"sdxl": {InputModalities: []string{"text"}, OutputModalities: []string{"image"}},
	}, nil
}

// newImageAdmissionServer wires an admission-capable Server with an
// image provider, a declared image model, and a signing keystore for
// receipts. Mirrors newAdmissionServer but for the image-gen path.
func newImageAdmissionServer(t *testing.T, img llm.ImageProvider, rateMicroUSDC uint64) (*Server, *age.X25519Identity) {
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
	ks := testKeystoreFromPrivKey(t, priv)
	srv := NewWithOptions(cfg, log, &fakeProvider{}, ks, Options{
		Oracle:        newFakeOracle(testAlgoUSD),
		ImageProvider: img,
		Ephemeral:     newSealOnlyEphemeral(id),
		Deployment:    testDeployment(t, 1),
	})
	return srv, id
}

// mustReserveImage reserves a ticket sized as the proxy would for a
// dedicated-route image-gen request on the microUSDC rate basis:
// input_tokens=0, image_n=n. (rateMicroUSDC is retained for caller compat and
// only sets the model's rate via the server helper; it is unused here.)
func mustReserveImage(t *testing.T, s *Server, model string, n int, rateMicroUSDC uint64) ticket.Ticket {
	_ = rateMicroUSDC
	t.Helper()
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ticket.ReserveRequest{
		Model:          model,
		InputCount:     0,
		ImageN:         uint64(n),
		ProxyRecipient: proxyID.Recipient().String(),
		Deployment:     s.deployment,
	})
	sealed, err := wire.SealReserveRequest(b, nodeSealRecipient(s))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/zs/reserve", bytes.NewReader(sealed))
	req.Header.Set("Content-Type", wire.SealedReserveContentType)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reserve: status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, proxyID)
	registerReplyIdentity(resp.Ticket.TicketID, proxyID)
	return resp.Ticket
}

func TestImageGeneration_NotConfigured_404(t *testing.T) {
	srv, _ := newAdmissionServer(t, 4, &fakeProvider{})
	// admission server doesn't set ImageProvider — route should 404.
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations",
		bytes.NewReader([]byte("{}")))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("status = %d, want 404", w.Code)
	}
	if !strings.Contains(w.Body.String(), "image_generation_not_supported") {
		t.Errorf("body = %s", w.Body.String())
	}
}

func TestImageGeneration_HappyPath(t *testing.T) {
	// Two images, matching the n:2 request below: the receipt's
	// ActualOutputCount is the count actually DELIVERED, so a one-image
	// response to an n:2 request would (correctly) report 1.
	canned := []byte(`{"created":1700000000,"data":[{"b64_json":"iVBORw0KGgo="},{"b64_json":"iVBORw0KGgo="}]}`)
	var gotReq []byte
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			gotReq = append([]byte(nil), req...)
			return canned, nil
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 2, factor)

	inner := []byte(`{"model":"sdxl","prompt":"a cat","n":2,"size":"512x512"}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	// Provider saw the decrypted body.
	if !bytes.Equal(gotReq, inner) {
		t.Errorf("provider got body %s, want %s", gotReq, inner)
	}

	// Sealed body decrypts to the canned response.
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	key, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	pt, err := wire.DecryptBody(w.Body.Bytes(), key, "TX-IMG", tkt.TicketID)
	if err != nil {
		t.Fatalf("DecryptBody: %v", err)
	}
	if !bytes.Equal(pt, canned) {
		t.Errorf("decrypted body = %s", pt)
	}

	// Receipt should reflect the delivered image count as ActualOutputCount.
	receiptHdr := w.Header().Get(wire.ReceiptHeader)
	if receiptHdr == "" {
		t.Fatal("no receipt header attached")
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-IMG", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	wantOut := uint64(2) // image count
	if receipt.ActualOutputCount != wantOut {
		t.Errorf("receipt completion_tokens = %d, want %d", receipt.ActualOutputCount, wantOut)
	}
	if receipt.ActualInputCount != 0 {
		t.Errorf("receipt prompt_tokens = %d, want 0", receipt.ActualInputCount)
	}

	// Slot released after inflight.
	if got := srv.tickets.Active(); got != 0 {
		t.Errorf("tickets.Active() = %d, want 0", got)
	}
}

// TestImageGeneration_StreamsProgressPreviewAndReceipt drives the dedicated
// generations route with stream:true and asserts the sealed SSE stream carries,
// in order: a progress frame, a preview (partial) frame, the terminal completed
// frame with the final image, then the sealed zs-receipt frame + [DONE]. The
// receipt bills the image count as ActualOutputCount.
func TestImageGeneration_StreamsProgressPreviewAndReceipt(t *testing.T) {
	canned := []byte(`{"created":1700000000,"data":[{"b64_json":"iVBORw0KGgo="}]}`)
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, _ []byte) ([]byte, error) {
			if sink := llm.ImageProgressFromContext(ctx); sink != nil {
				if sink.OnProgress != nil {
					sink.OnProgress("KSampler", 10, 20)
				}
				if sink.OnPreview != nil {
					sink.OnPreview("image/jpeg", []byte{0xff, 0xd8, 0xff})
				}
			}
			return canned, nil
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)
	inner := []byte(`{"model":"sdxl","prompt":"a cat","n":1,"stream":true}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("content-type = %q, want text/event-stream", ct)
	}
	key, err := wire.UnwrapResponseKey(w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	if err != nil {
		t.Fatal(err)
	}

	var idx uint64
	var types []string
	var completedB64 string
	var sawReceipt, sawDone bool
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		switch f["event"] {
		case "zs":
			pt := decryptSSE(t, f["data"], key, "TX-IMG", tkt.TicketID, idx)
			idx++
			var probe struct {
				Type     string `json:"type"`
				Response struct {
					Data []struct {
						B64JSON string `json:"b64_json"`
					} `json:"data"`
				} `json:"response"`
			}
			if err := json.Unmarshal(pt, &probe); err != nil {
				t.Fatalf("unmarshal frame: %v", err)
			}
			types = append(types, probe.Type)
			if probe.Type == "response.zs_image.completed" && len(probe.Response.Data) > 0 {
				completedB64 = probe.Response.Data[0].B64JSON
			}
		case "zs-receipt":
			pt := decryptSSE(t, f["data"], key, "TX-IMG", tkt.TicketID, idx)
			idx++
			var rcpt ticket.UsageReceipt
			if err := json.Unmarshal(pt, &rcpt); err != nil {
				t.Fatalf("unmarshal receipt: %v", err)
			}
			if rcpt.ActualOutputCount != 1 {
				t.Errorf("receipt ActualOutputCount = %d, want 1", rcpt.ActualOutputCount)
			}
			sawReceipt = true
		default:
			if f["data"] == "[DONE]" {
				sawDone = true
			}
		}
	}

	wantTypes := []string{"response.zs_image.progress", "response.zs_image.partial", "response.zs_image.completed"}
	if len(types) != len(wantTypes) {
		t.Fatalf("content frame types = %v, want %v", types, wantTypes)
	}
	for i := range wantTypes {
		if types[i] != wantTypes[i] {
			t.Errorf("frame %d type = %q, want %q", i, types[i], wantTypes[i])
		}
	}
	if completedB64 != "iVBORw0KGgo=" {
		t.Errorf("completed frame b64 = %q, want the canned image", completedB64)
	}
	if !sawReceipt {
		t.Error("no zs-receipt frame emitted")
	}
	if !sawDone {
		t.Error("no [DONE] sentinel emitted")
	}
	if got := srv.tickets.Active(); got != 0 {
		t.Errorf("tickets.Active() = %d, want 0", got)
	}
}

// TestImageGeneration_Stream_ProviderRefusal_ZDR verifies the streaming path
// handles a ProviderRefusalError in-band: the 200 is already committed, so the
// refusal rides as a sealed error frame carrying the ZDR code, followed by a
// zero-cost receipt and [DONE].
func TestImageGeneration_Stream_ProviderRefusal_ZDR(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, _ []byte) ([]byte, error) {
			return nil, &llm.ProviderRefusalError{
				Status:  http.StatusForbidden,
				Type:    "permission_error",
				Code:    llm.ZeroDataRetentionCode,
				Message: "upstream did not confirm zero data retention",
			}
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)
	inner := []byte(`{"model":"sdxl","prompt":"a cat","n":1,"stream":true}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG-ZDR-STREAM", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (refusal is in-band once the stream opened)", w.Code)
	}
	key, err := wire.UnwrapResponseKey(w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	if err != nil {
		t.Fatal(err)
	}

	var idx uint64
	var sawZDRError, sawReceipt, sawDone bool
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		switch f["event"] {
		case "zs":
			pt := decryptSSE(t, f["data"], key, "TX-IMG-ZDR-STREAM", tkt.TicketID, idx)
			idx++
			if strings.Contains(string(pt), llm.ZeroDataRetentionCode) {
				sawZDRError = true
			}
		case "zs-receipt":
			pt := decryptSSE(t, f["data"], key, "TX-IMG-ZDR-STREAM", tkt.TicketID, idx)
			idx++
			var rcpt ticket.UsageReceipt
			if err := json.Unmarshal(pt, &rcpt); err != nil {
				t.Fatalf("unmarshal receipt: %v", err)
			}
			if rcpt.AmountCharged != 0 || rcpt.ActualOutputCount != 0 {
				t.Errorf("receipt not zero-cost: charged=%d out=%d", rcpt.AmountCharged, rcpt.ActualOutputCount)
			}
			sawReceipt = true
		default:
			if f["data"] == "[DONE]" {
				sawDone = true
			}
		}
	}
	if !sawZDRError {
		t.Error("no sealed frame carrying the ZDR error code")
	}
	if !sawReceipt {
		t.Error("no zero-cost zs-receipt frame")
	}
	if !sawDone {
		t.Error("no [DONE] sentinel")
	}
}

// newImageRateAdmissionServer mirrors newImageAdmissionServer but takes the
// rate as explicit USD values (gen + optional edit) rather than a microUSDC
// (image_rate) as explicit microUSDC.
// tweak (variadic) adjusts the image model config before the server is built —
// used to add size caps without a second near-identical helper.
func newImageRateAdmissionServer(t *testing.T, img llm.ImageProvider, rateUSD, editRateUSD *float64, tweak ...func(*config.ImageConfig)) (*Server, *age.X25519Identity) {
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
	imgCfg := &config.ImageConfig{
		Backend:  config.ImageBackendComfyUI,
		Rate:     rateUSD,
		MaxN:     4,
		Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
		ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
	}
	if editRateUSD != nil {
		imgCfg.EditRate = editRateUSD
		imgCfg.ComfyUI.EditTemplatePath = "/tmp/edit"
	}
	for _, fn := range tweak {
		fn(imgCfg)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OwnerAddr:        ownerAddr,
			SigningAddr:      signingAddr,
			MaxActiveTickets: 4,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"sdxl": {
					Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0.5)},
					Image:   imgCfg,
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

// mustReserveImageRate reserves a ticket sized as the proxy would for a
// microUSDC-rate dedicated image request: input_tokens=0, max_output_tokens=0,
// and the image params the node prices MaxPrice from.
func mustReserveImageRate(t *testing.T, s *Server, model string, n int, size, quality string, edit bool) ticket.Ticket {
	t.Helper()
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(ticket.ReserveRequest{
		Model:          model,
		InputCount:     0,
		MaxOutputCount: 0,
		ImageN:         uint64(n),
		ImageSize:      size,
		ImageQuality:   quality,
		ImageEdit:      edit,
		ProxyRecipient: proxyID.Recipient().String(),
		Deployment:     s.deployment,
	})
	sealed, err := wire.SealReserveRequest(b, nodeSealRecipient(s))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/zs/reserve", bytes.NewReader(sealed))
	req.Header.Set("Content-Type", wire.SealedReserveContentType)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reserve: status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, proxyID)
	registerReplyIdentity(resp.Ticket.TicketID, proxyID)
	return resp.Ticket
}

// TestImageGeneration_RatePath_MicroUSDC asserts the dedicated route on the
// microUSDC rate bills imageprice.CostMicroUSDC directly (size-aware, no
// synthetic tokens) and tags the receipt OutputUsageType=Images with the image
// count as ActualOutputCount. $0.04 → 40000 microUSDC for a 1024²-standard
// image; 2048² is ~4×; n scales linearly.
func TestImageGeneration_RatePath_MicroUSDC(t *testing.T) {
	provider := &fakeImageProvider{
		// Echo back as many images as were requested. Billing sums the images
		// actually DELIVERED, so a fake that always returns one would make the
		// n-scaling cases vacuous. The b64 is a truncated PNG header on
		// purpose: it exercises the undecodable-bytes fallback, which prices at
		// the resolved size.
		gen: cannedImages,
	}
	rate := 0.04 // USD per 1024²-standard image → 40000 microUSDC
	srv, node := newImageRateAdmissionServer(t, provider, &rate, nil)

	cases := []struct {
		size string
		n    int
		want uint64
	}{
		{"1024x1024", 1, 40000},
		{"2048x2048", 1, 160000},
		{"1024x1024", 2, 80000},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%s_n%d", tc.size, tc.n), func(t *testing.T) {
			tkt := mustReserveImageRate(t, srv, "sdxl", tc.n, tc.size, "", false)
			if tkt.MaxPrice < tc.want {
				t.Fatalf("ticket MaxPrice=%d does not cover charge %d", tkt.MaxPrice, tc.want)
			}
			if tkt.OutputUsageType != ticket.UsageTypeImages {
				t.Errorf("ticket OutputUsageType=%d, want Images(2)", tkt.OutputUsageType)
			}
			inner := []byte(fmt.Sprintf(`{"model":"sdxl","prompt":"x","n":%d,"size":%q}`, tc.n, tc.size))
			tx := "TX-IMG-RATE-" + tc.size + fmt.Sprintf("-%d", tc.n)
			envelope, ephemeral := wrapWithTicket(t, srv, inner, tx, tkt.TicketID, node.Recipient())
			req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
			receipt, err := unwrapReceiptForTest(t, w, ephemeral, tx, tkt.TicketID)
			if err != nil {
				t.Fatal(err)
			}
			if receipt.AmountCharged != tc.want {
				t.Errorf("AmountCharged=%d, want %d (microUSDC-direct)", receipt.AmountCharged, tc.want)
			}
			if receipt.OutputUsageType != ticket.UsageTypeImages {
				t.Errorf("receipt OutputUsageType=%d, want Images(2)", receipt.OutputUsageType)
			}
			if receipt.InputUsageType != ticket.UsageTypeNone {
				t.Errorf("receipt InputUsageType=%d, want None(0)", receipt.InputUsageType)
			}
			if receipt.ActualOutputCount != uint64(tc.n) {
				t.Errorf("receipt ActualOutputCount=%d, want %d (image count)", receipt.ActualOutputCount, tc.n)
			}
		})
	}
}

// TestImageGeneration_SizeCap_ClampsAndBills verifies the dedicated route's
// default_size/max_size/max_quality caps: a request over the cap is clamped
// DOWN before both dispatch and billing, so the caller can't be charged for a
// larger/higher-quality image than the operator serves (the "pin xAI to the 2k
// tier" case). The provider must see the clamped size/quality, and the receipt
// must bill the clamped tier, not the requested one.
func TestImageGeneration_SizeCap_ClampsAndBills(t *testing.T) {
	canned := []byte(`{"created":1,"data":[{"b64_json":"iVBORw0KGgo="}]}`)
	var gotReq []byte
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			gotReq = append([]byte(nil), req...)
			return canned, nil
		},
	}
	rate := 0.04 // 40000 microUSDC per 1024²-standard
	srv, node := newImageRateAdmissionServer(t, provider, &rate, nil)
	// Operator pins the model to the 1024²/standard tier.
	srv.cfg.Zs.Models["sdxl"].Image.MaxSize = "1024x1024"
	srv.cfg.Zs.Models["sdxl"].Image.MaxQuality = "medium"

	// Reserve as the proxy would for a 2048²/high request (well above the cap).
	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "2048x2048", "high", false)
	inner := []byte(`{"model":"sdxl","prompt":"x","n":1,"size":"2048x2048","quality":"high"}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG-CAP", tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	// Provider received the CLAMPED size/quality, not the requested 2048²/high.
	var got map[string]any
	if err := json.Unmarshal(gotReq, &got); err != nil {
		t.Fatalf("provider body not JSON: %v", err)
	}
	if got["size"] != "1024x1024" {
		t.Errorf("provider size=%v, want 1024x1024 (clamped from 2048x2048)", got["size"])
	}
	if got["quality"] != "medium" {
		t.Errorf("provider quality=%v, want medium (clamped from high)", got["quality"])
	}
	// Billed at the clamped 1024²-standard tier (40000), not 16× (2048²×high).
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-IMG-CAP", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.AmountCharged != 40000 {
		t.Errorf("AmountCharged=%d, want 40000 (clamped to 1024²-standard, not the requested tier)", receipt.AmountCharged)
	}
	// The reserve resolved the SAME clamp, so the ceiling is exact rather than
	// over-locking the payer's escrow at the requested 2048²/high tier.
	if tkt.MaxPrice != 40000 {
		t.Errorf("ticket MaxPrice=%d, want 40000 (reserve clamps like the charge)", tkt.MaxPrice)
	}
}

// TestImageGeneration_DefaultSize_ReserveMatchesCharge covers the fill-UP
// direction of the size knobs, the mirror of the clamp-DOWN case above. A
// caller that omits `size` renders (and bills) at the operator's default_size,
// so the reserve must price the DEFAULT, not the 1024²-standard reference —
// sizing it from the raw empty size reserved 1×rate while the serve path billed
// 4×rate, and every default-sized request died on the image_budget_exceeded
// gate before reaching the provider.
func TestImageGeneration_DefaultSize_ReserveMatchesCharge(t *testing.T) {
	canned := []byte(`{"created":1,"data":[{"b64_json":"iVBORw0KGgo="}]}`)
	var gotReq []byte
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			gotReq = append([]byte(nil), req...)
			return canned, nil
		},
	}
	rate := 0.015 // 15000 microUSDC per 1024²-standard; 2048² is ×4 by area
	srv, node := newImageRateAdmissionServer(t, provider, &rate, nil)
	// Operator pins the model to the 2k tier (the xAI shape): an omitted size
	// renders at 2048², and the cap forbids anything larger.
	srv.cfg.Zs.Models["sdxl"].Image.DefaultSize = "2048x2048"
	srv.cfg.Zs.Models["sdxl"].Image.MaxSize = "2048x2048"
	srv.cfg.Zs.Models["sdxl"].Image.MaxQuality = "medium"

	const want = 60000 // 15000 × Factor(2048x2048) = 15000 × 4
	// Reserve exactly as the client does: no size, no quality.
	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "", "", false)
	if tkt.MaxPrice != want {
		t.Fatalf("ticket MaxPrice=%d, want %d (priced at default_size, not the 1024² reference)", tkt.MaxPrice, want)
	}

	inner := []byte(`{"model":"sdxl","prompt":"x","n":1}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG-DEF", tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s (want 200, not image_budget_exceeded)", w.Code, w.Body.String())
	}
	// Provider rendered at the default the reserve priced.
	var got map[string]any
	if err := json.Unmarshal(gotReq, &got); err != nil {
		t.Fatalf("provider body not JSON: %v", err)
	}
	if got["size"] != "2048x2048" {
		t.Errorf("provider size=%v, want 2048x2048 (filled from default_size)", got["size"])
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-IMG-DEF", tkt.TicketID)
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

// TestImageGeneration_NoSizeCaps_ReserveUnchanged pins the backward-compatible
// case: a model declaring none of the size/quality knobs prices an omitted size
// at the 1024²-standard reference, exactly as before the resolution moved into
// the reserve.
func TestImageGeneration_NoSizeCaps_ReserveUnchanged(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			return []byte(`{"data":[{"b64_json":"x"}]}`), nil
		},
	}
	rate := 0.015
	srv, _ := newImageRateAdmissionServer(t, provider, &rate, nil)
	if srv.cfg.Zs.Models["sdxl"].Image.HasSizeCaps() {
		t.Fatal("fixture unexpectedly declares size caps")
	}
	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "", "", false)
	if tkt.MaxPrice != 15000 {
		t.Errorf("ticket MaxPrice=%d, want 15000 (1024²-standard reference)", tkt.MaxPrice)
	}
}

// TestImageGeneration_RatePath_BudgetExceeded asserts a serve-time request
// costlier than the reserved ticket (bigger size than reserved) is rejected
// with image_budget_exceeded rather than overcharging past MaxPrice.
func TestImageGeneration_RatePath_BudgetExceeded(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			return []byte(`{"data":[{"b64_json":"x"}]}`), nil
		},
	}
	rate := 0.04
	srv, node := newImageRateAdmissionServer(t, provider, &rate, nil)
	// Reserve for a 1024² image (40000), then submit a 2048² body (160000).
	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "1024x1024", "", false)
	inner := []byte(`{"model":"sdxl","prompt":"x","n":1,"size":"2048x2048"}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-IMG-OVER", tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	// 400 rejection — the error body is sealed (post-admit errors are encrypted),
	// so the status is the assertable signal that the gate fired.
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d, want 400 (image_budget_exceeded)", w.Code)
	}
}

func TestImageGeneration_ProviderError_ZeroCostReceipt(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			return nil, errors.New("comfyui: execution_error in node \"6\" (KSampler): RuntimeError")
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)

	inner := []byte(`{"model":"sdxl","prompt":"x","n":1}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG-ERR", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Errorf("status = %d, want 502", w.Code)
	}

	receiptHdr := w.Header().Get(wire.ReceiptHeader)
	if receiptHdr == "" {
		t.Fatal("no receipt attached on failure path")
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-IMG-ERR", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.ActualOutputCount != 0 || receipt.ActualInputCount != 0 {
		t.Errorf("receipt should be zero-cost: in=%d out=%d",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0 on failure", receipt.AmountCharged)
	}
}

// TestImageGeneration_ProviderRefusal_ZDR verifies that a *llm.ProviderRefusalError
// (the xAI zero-data-retention gate) is synthesized into a clean 403 +
// zero-cost receipt, not forwarded as upstream bytes and not billed.
func TestImageGeneration_ProviderRefusal_ZDR(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			return nil, &llm.ProviderRefusalError{
				Status:  http.StatusForbidden,
				Type:    "permission_error",
				Code:    llm.ZeroDataRetentionCode,
				Message: "upstream did not confirm zero data retention",
			}
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)

	inner := []byte(`{"model":"sdxl","prompt":"x","n":1}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, "TX-IMG-ZDR", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, "TX-IMG-ZDR", tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if receipt.AmountCharged != 0 || receipt.ActualOutputCount != 0 {
		t.Errorf("receipt should be zero-cost: charged=%d out=%d", receipt.AmountCharged, receipt.ActualOutputCount)
	}
}

// TestImageGeneration_EditOnlyModel_RejectsGeneration guards the fix for a
// model that serves only edits (image_edit_rate set, image_rate absent): a
// generation request must be rejected up front (400) and never reach the
// provider — otherwise the payer is billed $0 for a real image the operator
// pays the upstream for.
func TestImageGeneration_EditOnlyModel_RejectsGeneration(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			t.Fatal("provider.ImageGeneration must not be called for an edit-only model")
			return nil, nil
		},
	}
	editRate := 0.05
	// rateUSD nil ⇒ UsesRate() == false ⇒ generation not served.
	srv, node := newImageRateAdmissionServer(t, provider, nil, &editRate)

	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "1024x1024", "", false)

	inner := []byte(`{"model":"sdxl","prompt":"x","n":1}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-EDITONLY", tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400 (generation not served)", w.Code)
	}
}

func TestImageGeneration_BadRequest_BillingParse(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			t.Fatal("provider should not be called on a malformed billing parse")
			return nil, nil
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)

	// Empty model — fails parseImageRequestBilling.
	inner := []byte(`{"prompt":"x"}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-BAD", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
}

func TestImageGeneration_UnknownModelRejected(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			t.Fatal("provider should not be called for unknown model")
			return nil, nil
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	// Reserve under the configured model (so the ticket is valid)…
	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)

	// …but the body asks for a different model. Handler should 400.
	inner := []byte(`{"model":"not-declared","prompt":"x"}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-UNK", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want 400", w.Code)
	}
	// Body is sealed (the handler writes the OpenAI-shape error through
	// writeBufferedResponse like every other ticket-admitted reply). The
	// status code is the contract that the handler rejected the request
	// before calling the provider — the t.Fatal inside fakeImageProvider
	// already asserts the call never happened.
}

// TestImageGeneration_BudgetExceeded — a client that reserves for
// n=1 and submits n=4 would otherwise burn the operator's GPU on
// extra images while AmountCharged is clamped to MaxPrice. The
// handler must reject the request before the provider runs.
func TestImageGeneration_BudgetExceeded(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			t.Fatal("provider should not run when the image charge exceeds the reserved budget")
			return nil, nil
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	// Reserve budget for 1 image (image_n = 1).
	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)

	// Submit for 4 images — exceeds the reserved budget.
	inner := []byte(`{"model":"sdxl","prompt":"x","n":4}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-OVER", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (image_budget_exceeded)", w.Code)
	}
}

// TestImageGeneration_ProviderClientErrorIs400 — when the image
// provider returns comfyui.ErrInvalidRequest (e.g. prompt empty,
// n past operator MaxN, malformed size), the handler maps to 400
// rather than the default 502. Otherwise a client-side mistake
// would look like an operator-side failure on the wire.
func TestImageGeneration_ProviderClientErrorIs400(t *testing.T) {
	provider := &fakeImageProvider{
		gen: func(ctx context.Context, req []byte) ([]byte, error) {
			// Synthesize the same shape ResolveRenderParams would.
			return nil, fmt.Errorf("%w: n=7 exceeds operator max of 4", comfyui.ErrInvalidRequest)
		},
	}
	const factor uint64 = 100_000
	srv, node := newImageAdmissionServer(t, provider, factor)

	tkt := mustReserveImage(t, srv, "sdxl", 1, factor)
	inner := []byte(`{"model":"sdxl","prompt":"x","n":1}`)
	envelope, _ := wrapWithTicket(t, srv, inner, "TX-CLIENT-ERR", tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 (client-validation error from provider)", w.Code)
	}
}

// unwrapReceiptForTest decodes the base64-encoded receipt header into a
// UsageReceipt, matching the assertion pattern in receipt_test.go.
// unwrapReceiptForTest opens the X-Zs-Receipt header. Since 8.0 its value is
// sealed under K_response with the receipt header AAD, so a relay forwarding
// the response can't read the ticket_id inside it.
func unwrapReceiptForTest(t *testing.T, w *httptest.ResponseRecorder, ephemeral age.Identity, txID, ticketID string) (*ticket.UsageReceipt, error) {
	t.Helper()
	key, err := wire.UnwrapResponseKey(w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	if err != nil {
		return nil, err
	}
	plaintext, err := wire.OpenSealedHeader(w.Header().Get(wire.ReceiptHeader), key, txID, ticketID, wire.SealedHeaderReceipt)
	if err != nil {
		return nil, err
	}
	r, err := ticket.DecodeReceiptHeader(string(plaintext))
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// pngB64 returns a real PNG of the given dimensions, base64'd for an
// OpenAI-shaped image response. Measured billing reads the delivered bytes, so
// a test that asserts a charge needs decodable images of a known size.
func pngB64(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// TestImageRoutes_BillDeliveredPixels covers the dedicated /v1/images/* routes'
// half of measured billing — the buffered generation path, the buffered edit
// path, and the streaming path all price from the image that came back rather
// than the size the operator resolved.
//
// It exists because reverting Server.measuredImageCharge to return the reserved
// figure used to pass the entire suite: the other image tests all arrange
// delivered == resolved (or hand the decoder undecodable bytes, which takes the
// fallback branch), so none of them can tell the two apart.
//
// Setup is the operator config the guide recommends for xAI — rate $0.015 per
// 1024²-standard image, pinned to the 2k tier — against a backend that renders
// 1024². That is exactly the live mischarge this change fixes: 60000 µUSDC
// billed for a 15000 µUSDC image.
func TestImageRoutes_BillDeliveredPixels(t *testing.T) {
	const (
		rateUSD    = 0.015
		wantPinned = uint64(60_000) // what the resolved 2048² would have billed
		wantActual = uint64(15_000) // what the delivered 1024² must bill
	)
	pin := func(c *config.ImageConfig) {
		c.DefaultSize = "2048x2048"
		c.MaxSize = "2048x2048"
	}

	cases := []struct {
		name   string
		edit   bool
		stream bool
	}{
		{name: "generation", edit: false},
		{name: "edit", edit: true},
		{name: "generation_streaming", edit: false, stream: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			delivered := []byte(`{"created":1,"data":[{"b64_json":"` + pngB64(t, 1024, 1024) + `"}]}`)
			rate := rateUSD
			provider := &fakeImageProvider{
				gen:  func(context.Context, []byte) ([]byte, error) { return delivered, nil },
				edit: func(context.Context, llm.ImageEditRequest) ([]byte, error) { return delivered, nil },
			}
			var editRate *float64
			if tc.edit {
				editRate = &rate
			}
			srv, node := newImageRateAdmissionServer(t, provider, &rate, editRate, pin)

			tkt := mustReserveImageRate(t, srv, "sdxl", 1, "", "", tc.edit)
			if tkt.MaxPrice < wantPinned {
				t.Fatalf("ticket MaxPrice=%d, want >= %d (reserve sizes at the pinned 2k tier)", tkt.MaxPrice, wantPinned)
			}

			tx := "TX-DELIVERED-" + tc.name
			n := 1
			var inner []byte
			path := "/v1/images/generations"
			switch {
			case tc.edit:
				path = "/v1/images/edits"
				inner, _ = buildEditMultipart(t, "sdxl", "make it red", &n, []byte("BYTES"), nil)
			case tc.stream:
				inner = []byte(`{"model":"sdxl","prompt":"a cat","n":1,"stream":true}`)
			default:
				inner = []byte(`{"model":"sdxl","prompt":"a cat","n":1}`)
			}
			envelope, ephemeral := wrapWithTicket(t, srv, inner, tx, tkt.TicketID, node.Recipient())

			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(envelope))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}

			var receipt ticket.UsageReceipt
			if tc.stream {
				receipt = streamReceipt(t, w, ephemeral, tx, tkt.TicketID)
			} else {
				r, err := unwrapReceiptForTest(t, w, ephemeral, tx, tkt.TicketID)
				if err != nil {
					t.Fatal(err)
				}
				receipt = *r
			}

			if receipt.AmountCharged == wantPinned {
				t.Errorf("AmountCharged=%d — billed the RESOLVED 2048² size for a delivered 1024² image", receipt.AmountCharged)
			}
			if receipt.AmountCharged != wantActual {
				t.Errorf("AmountCharged=%d, want %d (delivered 1024²)", receipt.AmountCharged, wantActual)
			}
			if receipt.ActualOutputCount != 1 {
				t.Errorf("ActualOutputCount=%d, want 1", receipt.ActualOutputCount)
			}
		})
	}
}

// streamReceipt walks a sealed image SSE stream and returns the zs-receipt
// frame's decoded receipt. Frame indices advance across every sealed frame, so
// the whole stream has to be walked in order to decrypt the receipt at the end.
func streamReceipt(t *testing.T, w *httptest.ResponseRecorder, ephemeral *age.X25519Identity, txID, ticketID string) ticket.UsageReceipt {
	t.Helper()
	key, err := wire.UnwrapResponseKey(w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	if err != nil {
		t.Fatalf("unwrap response key: %v", err)
	}
	var idx uint64
	var got ticket.UsageReceipt
	found := false
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		switch f["event"] {
		case "zs":
			decryptSSE(t, f["data"], key, txID, ticketID, idx)
			idx++
		case "zs-receipt":
			pt := decryptSSE(t, f["data"], key, txID, ticketID, idx)
			idx++
			if err := json.Unmarshal(pt, &got); err != nil {
				t.Fatalf("unmarshal receipt: %v", err)
			}
			found = true
		}
	}
	if !found {
		t.Fatal("no zs-receipt frame in stream")
	}
	return got
}
