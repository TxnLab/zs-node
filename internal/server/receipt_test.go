/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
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
)

// newReceiptTestServer spins up a node configured like the reserve
// tests but with a caller-supplied provider so the test can shape the
// upstream response.
// Returns the server + age identity + signing pubkey so callers can
// wrap envelopes and verify receipts.
func newReceiptTestServer(t *testing.T, provider llm.Provider) (*Server, *age.X25519Identity, string) {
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
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)
	srv := NewWithOptions(cfg, log, provider, ks, Options{Deployment: testDeployment(t, 1)})
	srv.ephemeral = newSealOnlyEphemeral(id)
	return srv, id, signingAddr
}

func reserveSlot(t *testing.T, s *Server) (ticketID string, key [wire.ResponseKeySize]byte, maxPrice uint64) {
	t.Helper()
	// Directly reserve in the store — bypasses the HTTP handler so
	// receipt tests aren't coupled to reserve.go's request shape.
	// Rates here are microUSDC per 1,000,000 tokens. max_price is set
	// generously so the receipt tests below don't hit the clamp.
	var k [wire.ResponseKeySize]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	const mp = uint64(100_000) // generous ceiling; receipts never clamp in these tests
	ticketID = "dGlja2V0LXJlY2VpcHQwMA=="
	if _, err := s.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key:        k,
		MaxPrice:   mp,
		BaseMax:    mp, // no fee gross-up in this helper; base ceiling == max_price
		InputRate:  testInputRateMicroPer1M,
		OutputRate: testOutputRateMicroPer1M,
		Model:      "gpt-test",
	})); err != nil {
		t.Fatal(err)
	}
	return ticketID, k, mp
}

type receiptFakeProvider struct {
	chatResp   []byte
	chatFrames [][]byte
	chatErr    error
	// chatErrBody is returned alongside chatErr, the way OpenAIPassthrough
	// hands back the upstream's raw error body with its *llm.UpstreamError.
	chatErrBody   []byte
	streamErr     error
	respFrames    [][]byte
	respStreamErr error
	// chatStreamErrNoDone, when set, makes ChatCompletionStream emit the
	// chatFrames and then return this error WITHOUT a trailing [DONE] — the
	// shape a client disconnect (proxy cancels upstream → context.Canceled)
	// produces mid-generation. Distinct from streamErr, which returns AFTER a
	// [DONE] (clean terminator, then error).
	chatStreamErrNoDone error
	// chatTruncateNoDone, when set, makes ChatCompletionStream emit the
	// chatFrames and return nil WITHOUT a trailing [DONE] — an upstream
	// truncation (the runtime closed the stream mid-generation, e.g. context
	// overflow), which the node detects as upstreamTruncated. Distinct from
	// chatStreamErrNoDone (which returns an error).
	chatTruncateNoDone bool
	modelsResp         []byte
	modelResp          []byte
	lastRequest        []byte
	// sleepBeforeRest, when > 0, pauses after the first streamed frame so a
	// test can open a measurable decode window between the first token
	// (which stamps firstTokenAt) and stream end. Default 0 = no pause, so
	// existing tests are unaffected.
	sleepBeforeRest time.Duration
	// sleepBeforeFirst, when > 0, pauses BEFORE the first streamed frame —
	// the upstream accepted the request and then said nothing. It is the only
	// way to open a measurable gap between requestStart and the first frame,
	// which is what separates the whole-service-window fallback from the
	// measured decode window. Default 0 = no pause.
	sleepBeforeFirst time.Duration
}

func (f *receiptFakeProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	f.lastRequest = append(f.lastRequest[:0], req...)
	if f.chatErr != nil {
		return f.chatErrBody, f.chatErr
	}
	return f.chatResp, nil
}

func (f *receiptFakeProvider) ChatCompletionStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	f.lastRequest = append(f.lastRequest[:0], req...)
	if f.sleepBeforeFirst > 0 {
		time.Sleep(f.sleepBeforeFirst)
	}
	for i, frame := range f.chatFrames {
		if err := emit(frame); err != nil {
			return err
		}
		if i == 0 && f.sleepBeforeRest > 0 {
			time.Sleep(f.sleepBeforeRest)
		}
	}
	// Client-disconnect shape: error out mid-stream, no [DONE].
	if f.chatStreamErrNoDone != nil {
		return f.chatStreamErrNoDone
	}
	// Upstream-truncation shape: stream ends with no [DONE] and no error.
	if f.chatTruncateNoDone {
		return nil
	}
	if err := emit([]byte("[DONE]")); err != nil {
		return err
	}
	return f.streamErr
}

func (f *receiptFakeProvider) Response(_ context.Context, _ []byte) ([]byte, error) {
	return nil, nil
}

func (f *receiptFakeProvider) ResponseStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	f.lastRequest = append(f.lastRequest[:0], req...)
	if f.sleepBeforeFirst > 0 {
		time.Sleep(f.sleepBeforeFirst)
	}
	// Mirrors ChatCompletionStream's pause so the two endpoints' timing can be
	// tested the same way — without it a Responses timing test cannot open a
	// window at all, which is exactly why the lifecycle-ack bug went unnoticed.
	for i, frame := range f.respFrames {
		if err := emit(frame); err != nil {
			return err
		}
		if i == 0 && f.sleepBeforeRest > 0 {
			time.Sleep(f.sleepBeforeRest)
		}
	}
	// Intentionally no [DONE] — the Responses API terminates on the
	// `response.completed` event (mirrors LM Studio and OpenAI itself).
	return f.respStreamErr
}

func (f *receiptFakeProvider) ListModels(_ context.Context) ([]byte, error) {
	return f.modelsResp, nil
}

func (f *receiptFakeProvider) GetModel(_ context.Context, _ string) ([]byte, error) {
	return f.modelResp, nil
}

func (f *receiptFakeProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return nil, nil
}

func TestReceipt_NonStream_AttachesAndVerifies(t *testing.T) {
	canned := []byte(`{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":42,"completion_tokens":7,"total_tokens":49}}`)
	fp := &receiptFakeProvider{chatResp: canned}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, maxPrice := reserveSlot(t, srv)

	// Build an encrypted request bound to ticketID.
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-receipt", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if w.Header().Get(wire.ReceiptHeader) == "" {
		t.Fatalf("missing %s header", wire.ReceiptHeader)
	}

	receiptPtr, err := unwrapReceiptForTest(t, w, ephemeral, "txid-receipt", ticketID)
	if err != nil {
		t.Fatalf("open receipt header: %v", err)
	}
	receipt := *receiptPtr
	if receipt.TicketID != ticketID {
		t.Errorf("receipt ticket_id = %q, want %q", receipt.TicketID, ticketID)
	}
	if receipt.ActualInputCount != 42 {
		t.Errorf("actual_input_count = %d, want 42", receipt.ActualInputCount)
	}
	if receipt.ActualOutputCount != 7 {
		t.Errorf("actual_output_count = %d, want 7", receipt.ActualOutputCount)
	}
	// Non-stream path never stamps firstTokenAt, so TtftMs = total service
	// time, DecodeMs = 0 — and TokensPerSec() reports no throughput signal
	// (the contract excludes it from the EWMA).
	if receipt.DecodeMs != 0 {
		t.Errorf("non-stream decode_ms = %d, want 0", receipt.DecodeMs)
	}
	if receipt.TokensPerSec() != 0 {
		t.Errorf("non-stream tokens_per_sec = %d, want 0 (no decode window)", receipt.TokensPerSec())
	}
	// Both legs billed exactly per token: ceil(42 * 100_000 / 1M) = 5,
	// ceil(7 * 500_000 / 1M) = 4 (3.5 → 4). reserveSlot pins min_price=0,
	// so no clamp-up here (the per-request floor is exercised separately).
	wantCharged := uint64(5 + 4)
	if receipt.AmountCharged != wantCharged {
		t.Errorf("amount_charged = %d, want %d", receipt.AmountCharged, wantCharged)
	}
	if receipt.AmountCharged > maxPrice {
		t.Errorf("amount_charged %d exceeds max_price %d", receipt.AmountCharged, maxPrice)
	}

	// Signature verifies against the operator's signing pubkey.
	pub, err := ticket.DecodeAlgorandAddress(signingAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}

	// body_hash matches the sealed plaintext.
	wantHash := wire.BodyHashOfBody(canned)
	gotHash, err := receipt.BodyHashBytes()
	if err != nil {
		t.Fatal(err)
	}
	if gotHash != wantHash {
		t.Errorf("body_hash mismatch")
	}
}

func TestReceipt_NonStream_InferenceFailure_ZeroCost(t *testing.T) {
	fp := &receiptFakeProvider{chatErr: errFakeUpstream{}}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)

	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-receipt-err", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", w.Code)
	}
	if w.Header().Get(wire.ReceiptHeader) == "" {
		t.Fatalf("missing %s header on inference-failure path", wire.ReceiptHeader)
	}
	receiptPtr, err := unwrapReceiptForTest(t, w, ephemeral, "txid-receipt-err", ticketID)
	if err != nil {
		t.Fatal(err)
	}
	receipt := *receiptPtr
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0 (zero-cost receipt)", receipt.AmountCharged)
	}
	if receipt.ActualInputCount != 0 || receipt.ActualOutputCount != 0 {
		t.Errorf("usage counts should be zero on failure, got in=%d out=%d",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("zero-cost receipt must still verify: %v", err)
	}
}

func TestReceipt_Stream_AttachesFinalHayaiReceiptFrame(t *testing.T) {
	// Stream: 2 content frames + a usage chunk the node strips before
	// forwarding. Receipt frame must come right before [DONE].
	usageChunk := []byte(`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":3,"total_tokens":13}}`)
	frames := [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"he"}}]}`),
		[]byte(`{"choices":[{"delta":{"content":"llo"}}]}`),
		usageChunk,
	}
	fp := &receiptFakeProvider{chatFrames: frames}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)

	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-stream-receipt", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	parsed := parseSSEFrames(t, w.Body.Bytes())
	// Expect: 2 hayai content frames + 1 zs-receipt frame + [DONE].
	receiptIdx := -1
	doneIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
		if f["data"] == "[DONE]" {
			doneIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream: %v", wire.StreamEventReceipt, parsed)
	}
	if doneIdx == -1 || doneIdx < receiptIdx {
		t.Fatalf("[DONE] must follow receipt frame; receipt=%d done=%d", receiptIdx, doneIdx)
	}

	// Decrypt the receipt frame. The FrameAAD index continues the
	// sequence from the content frames — 2 data frames preceded it, so
	// receipt is at frameIndex=2.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key,
		"txid-stream-receipt",
		ticketID,
		2, // two data frames before the receipt
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}

	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.TicketID != ticketID {
		t.Errorf("stream receipt ticket_id = %q, want %q", receipt.TicketID, ticketID)
	}
	if receipt.ActualInputCount != 10 || receipt.ActualOutputCount != 3 {
		t.Errorf("stream receipt usage: in=%d out=%d, want 10/3",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	// Exact per token: ceil(10 * 100_000 / 1M) = 1; ceil(3 * 500_000 / 1M) = 2.
	if want := uint64(1 + 2); receipt.AmountCharged != want {
		t.Errorf("stream receipt amount_charged = %d, want %d", receipt.AmountCharged, want)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("stream receipt Verify: %v", err)
	}

	// body_hash covers the two content-frame plaintexts in order.
	wantHash := wire.BodyHashFromFrames([][]byte{frames[0], frames[1]})
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("stream body_hash mismatch")
	}
}

// TestReceipt_ChatStream_ClientAskedForUsage verifies that a client that
// sets `stream_options.include_usage=true` itself still produces a receipt
// with real token counts. The node's injector returns injected=false in
// that case (the key is already present), so the earlier capture logic —
// which was gated on rc.usageFrameInjected — would have silently billed
// zero for every such request while still holding an admission slot.
// Nothing admitted should bill zero just because the client set a flag
// the node would otherwise have set itself.
func TestReceipt_ChatStream_ClientAskedForUsage(t *testing.T) {
	usageChunk := []byte(`{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":4,"total_tokens":12}}`)
	frames := [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
		usageChunk,
	}
	fp := &receiptFakeProvider{chatFrames: frames}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)

	// Client-supplied include_usage=true: InjectStreamOptionsIncludeUsage
	// returns injected=false, so the usage frame must be forwarded to the
	// client AND captured into the receipt.
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"stream_options":{"include_usage":true}}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-client-usage", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	// Client asked for the usage frame — it must still reach the client.
	// Expect 2 hayai-marker content frames (delta + usage), 1 receipt, and
	// a plaintext [DONE] terminator.
	var hayaiFrames int
	receiptIdx := -1
	doneIdx := -1
	for i, f := range parsed {
		switch f["event"] {
		case wire.StreamEventMarker:
			hayaiFrames++
		case wire.StreamEventReceipt:
			receiptIdx = i
		}
		if f["data"] == "[DONE]" {
			doneIdx = i
		}
	}
	if hayaiFrames != 2 {
		t.Errorf("expected 2 forwarded hayai content frames (delta + usage), got %d: %v", hayaiFrames, parsed)
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream: %v", wire.StreamEventReceipt, parsed)
	}
	if doneIdx == -1 || doneIdx < receiptIdx {
		t.Fatalf("[DONE] must follow receipt; receipt=%d done=%d", receiptIdx, doneIdx)
	}

	// Decrypt the receipt frame. Two forwarded content frames preceded it,
	// so receipt lives at frameIndex=2.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key,
		"txid-client-usage",
		ticketID,
		2,
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.ActualInputCount != 8 || receipt.ActualOutputCount != 4 {
		t.Errorf("receipt usage: in=%d out=%d, want 8/4 — zero would mean the client's include_usage silently disabled billing",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	// Exact per token: ceil(8 * 100_000 / 1M) = 1; ceil(4 * 500_000 / 1M) = 2.
	if want := uint64(1 + 2); receipt.AmountCharged != want {
		t.Errorf("amount_charged = %d, want %d", receipt.AmountCharged, want)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestReceipt_ChatStream_NoUsageChunk_BillsEstimate is the billing-integrity
// backstop: a completed chat stream that delivered content frames but never
// carried a usage chunk (a strict/older backend, or a usage shape the node
// doesn't parse) must bill the produced-output estimate — NOT zero. Billing
// valid work for free would break the economic model.
func TestReceipt_ChatStream_NoUsageChunk_BillsEstimate(t *testing.T) {
	// Two content deltas and a clean [DONE] — but no usage chunk at all.
	fp := &receiptFakeProvider{chatFrames: [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"Hel"}}]}`),
		[]byte(`{"choices":[{"delta":{"content":"lo"}}]}`),
	}}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-noUsage", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame: %v", parsed)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, "txid-noUsage", ticketID, uint64(receiptIdx))
	if err != nil {
		t.Fatalf("decrypt receipt: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// The estimate bills one output token per streamed content frame (2 here) —
	// crucially NONZERO, so real work isn't served for free.
	if receipt.ActualOutputCount != 2 {
		t.Errorf("actual_output_count = %d, want 2 (one per streamed content frame)", receipt.ActualOutputCount)
	}
	if receipt.AmountCharged == 0 {
		t.Fatal("amount_charged = 0 — a completed stream with output must never bill zero")
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestReceipt_ChatStream_UpstreamTruncated_BillsZero is the boundary of the
// never-bill-zero rule: a stream that ended with NO terminal event (an
// operator-side failure — the runtime's real context window is smaller than
// advertised) is a FAILURE, not valid work, so it must refund in full even
// though partial content frames were streamed. The estimate fallback applies
// only to CLEANLY completed streams.
func TestReceipt_ChatStream_UpstreamTruncated_BillsZero(t *testing.T) {
	fp := &receiptFakeProvider{
		chatFrames: [][]byte{
			[]byte(`{"choices":[{"delta":{"content":"par"}}]}`),
			[]byte(`{"choices":[{"delta":{"content":"tial"}}]}`),
		},
		chatTruncateNoDone: true, // ends without [DONE], without error, without usage
	}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-trunc", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame: %v", parsed)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, "txid-trunc", ticketID, uint64(receiptIdx))
	if err != nil {
		t.Fatalf("decrypt receipt: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0 — an upstream-truncated (failed) stream must refund in full, not bill the partial estimate", receipt.AmountCharged)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestReceipt_ChatStream_NoOutput_BillsZero is the complementary case: a stream
// that completes without producing ANY output frame legitimately bills zero
// (nothing was generated, so the payer is refunded in full) — the estimate
// fallback only fires when real output was produced.
func TestReceipt_ChatStream_NoOutput_BillsZero(t *testing.T) {
	fp := &receiptFakeProvider{chatFrames: [][]byte{}} // clean terminator, no content, no usage
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-noOut", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame: %v", parsed)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, "txid-noOut", ticketID, uint64(receiptIdx))
	if err != nil {
		t.Fatalf("decrypt receipt: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.ActualOutputCount != 0 || receipt.AmountCharged != 0 {
		t.Errorf("output=%d charged=%d, want 0/0 — a stream that produced no output must refund in full",
			receipt.ActualOutputCount, receipt.AmountCharged)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestReceipt_ResponseStream_NoDoneTerminator exercises the /v1/responses
// streaming path, which terminates on the `response.completed` event
// *without* emitting a [DONE] sentinel (this matches OpenAI's Responses API
// and LM Studio's implementation of it). Regression test for a silent bug
// where the node's emitStreamReceipt was wired to fire only from inside the
// isDoneFrame branch; streams ending on `response.completed` therefore
// closed without a receipt, and the proxy's paid-request log never fired.
func TestReceipt_ResponseStream_NoDoneTerminator(t *testing.T) {
	// Representative slice of what LM Studio actually sends:
	// reasoning event, content frames, and a terminal `response.completed`
	// carrying the authoritative usage.
	completed := []byte(`{"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","model":"gpt-test","usage":{"input_tokens":17,"output_tokens":56,"total_tokens":73}}}`)
	frames := [][]byte{
		[]byte(`{"type":"response.created","response":{"id":"resp_1"}}`),
		[]byte(`{"type":"response.output_text.delta","delta":"Hi"}`),
		[]byte(`{"type":"response.output_text.delta","delta":"!"}`),
		completed,
	}
	fp := &receiptFakeProvider{respFrames: frames}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)

	body := []byte(`{"model":"gpt-test","input":"say hi","stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-resp-stream", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	// Expect: 4 hayai-marker content frames + 1 zs-receipt frame. No [DONE]
	// — the Responses API doesn't use that sentinel, and synthesizing one here
	// would change the stream shape the client observes.
	receiptIdx := -1
	for i, f := range parsed {
		if f["data"] == "[DONE]" {
			t.Errorf("unexpected [DONE] frame at index %d in /v1/responses stream", i)
		}
		if f["event"] == wire.StreamEventReceipt {
			if receiptIdx != -1 {
				t.Fatalf("duplicate %s frame at %d and %d", wire.StreamEventReceipt, receiptIdx, i)
			}
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in /v1/responses stream: %v", wire.StreamEventReceipt, parsed)
	}
	if receiptIdx != len(parsed)-1 {
		t.Errorf("receipt frame should be last; receiptIdx=%d len=%d", receiptIdx, len(parsed))
	}

	// Decrypt + verify the receipt carries the usage from response.completed.
	// 4 content frames preceded the receipt (indices 0..3); receipt is at
	// frameIndex=4 per the protocol's monotonic index.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key,
		"txid-resp-stream",
		ticketID,
		uint64(len(frames)),
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.TicketID != ticketID {
		t.Errorf("receipt ticket_id = %q, want %q", receipt.TicketID, ticketID)
	}
	if receipt.ActualInputCount != 17 {
		t.Errorf("actual_input_count = %d, want 17", receipt.ActualInputCount)
	}
	if receipt.ActualOutputCount != 56 {
		t.Errorf("actual_output_count = %d, want 56", receipt.ActualOutputCount)
	}
	// Exact per token: ceil(17 * 100_000 / 1M) = 2; ceil(56 * 500_000 / 1M) = 28.
	if want := uint64(2 + 28); receipt.AmountCharged != want {
		t.Errorf("amount_charged = %d, want %d", receipt.AmountCharged, want)
	}

	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}

	// body_hash covers every forwarded frame in order — including
	// response.completed, which the client does see (unlike the chat
	// stream's stripped usage chunk).
	wantHash := wire.BodyHashFromFrames(frames)
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("body_hash mismatch")
	}
}

// TestReceipt_ResponseStream_ProviderError_BodyHashCoversErrorFrame is
// the regression for the spurious-Protest bug in runStream's provErr
// branch. When the upstream LLM rejects a streaming /v1/responses
// request after admission — e.g. vLLM's native Responses surface
// throwing a pydantic ValidationError — the node reshapes the failure
// into a sealed Responses-API error event and signs a zero-cost
// receipt so the proxy can drive escrow.settle(0). The receipt's
// body_hash MUST cover every plaintext frame the node has put on the
// wire: any real content frames upstream streamed before erroring
// AND the synthetic error frame the node emits at the end. Pre-fix,
// the branch passed nil to emitStreamReceipt — body_hash =
// SHA-256("") while the proxy independently computed
// SHA-256(content || error) — so every post-admit provider failure
// got classified as a body_hash violation and fired Protest, freezing
// the operator's ticket. This test exercises the generic
// provider-error sub-branch (non-*llm.UpstreamError).
func TestReceipt_ResponseStream_ProviderError_BodyHashCoversErrorFrame(t *testing.T) {
	// Two real content frames before the upstream fails — covers the
	// "streamed some output then errored" case in addition to the
	// "rejected before any content" case. Without `response.completed`
	// / response.failed there's no terminal event from upstream, but
	// because respStreamErr fires we hit the provErr branch and not
	// the upstreamTruncated branch.
	frames := [][]byte{
		[]byte(`{"type":"response.created","response":{"id":"resp_err"}}`),
		[]byte(`{"type":"response.output_text.delta","delta":"par"}`),
	}
	fp := &receiptFakeProvider{respFrames: frames, respStreamErr: errFakeUpstream{}}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	txID := "txid-resp-stream-err"

	body := []byte(`{"model":"gpt-test","input":"hi","stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			if receiptIdx != -1 {
				t.Fatalf("duplicate receipt frames at %d and %d", receiptIdx, i)
			}
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream — provErr branch must emit a zero-cost receipt", wire.StreamEventReceipt)
	}

	// Walk sealed `event: zs` frames in order, decrypting the same
	// way the SDK's buildFrameFactory (proto/go/zs/dispatch.go) does. Anything that ends
	// up in the proxy's contentFrames accumulator must also end up in
	// the receipt's body_hash.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		f := parsed[i]
		if f["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, ticketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		idx++
	}
	// Two real content frames + one synthetic error frame = three sealed
	// plaintexts; the receipt is at frameIndex=3.
	if len(preReceiptPlaintext) != 3 {
		t.Fatalf("expected 3 sealed pre-receipt frames (2 content + 1 error), got %d", len(preReceiptPlaintext))
	}

	receiptPlain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key, txID, ticketID, idx,
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// Post-admit provider failure → zero-cost receipt.
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0 (zero-cost on provider failure)", receipt.AmountCharged)
	}
	if receipt.ActualInputCount != 0 || receipt.ActualOutputCount != 0 {
		t.Errorf("usage = %d/%d, want 0/0", receipt.ActualInputCount, receipt.ActualOutputCount)
	}

	// The whole point of this test: the receipt's body_hash must equal
	// what the proxy independently computes from the same wire bytes.
	// Pre-fix, this would be SHA-256("") and the line below would log
	// the exact mismatch the proxy's warning showed in production.
	wantHash := wire.BodyHashFromFrames(preReceiptPlaintext)
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("receipt body_hash mismatch — would fire Protest in production\n  want %x (over %d emitted frames)\n   got %x",
			wantHash, len(preReceiptPlaintext), gotHash)
	}

	// Sanity: the receipt must verify under the operator's signing key
	// (the build path must not have left it unsigned in the error
	// branch).
	pub, err := ticket.DecodeAlgorandAddress(signingAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}

	// Confirm the third sealed frame is in fact the synthetic
	// provider_error event the branch under test emits — otherwise the
	// test might be passing because both sides agree on the wrong
	// thing.
	if !strings.Contains(string(preReceiptPlaintext[2]), "provider_error") {
		t.Errorf("expected synthetic provider_error frame, got %q", string(preReceiptPlaintext[2]))
	}
}

// TestReceipt_ResponseStream_UpstreamError_BodyHashCoversErrorFrame
// covers the sibling sub-branch in runStream: when the provider error
// is a typed *llm.UpstreamError (the parsed shape for non-2xx upstream
// responses with an OpenAI-style error envelope), the node emits a
// reshaped Responses error event carrying uerr.Code / uerr.Message
// instead of the raw provErr string. Same body_hash invariant: the
// emitted frame must participate in the receipt hash. Both sub-
// branches shared the nil-frames bug, so both need a regression test.
func TestReceipt_ResponseStream_UpstreamError_BodyHashCoversErrorFrame(t *testing.T) {
	uerr := &llm.UpstreamError{
		Status:  400,
		Type:    "invalid_request_error",
		Code:    "context_length_exceeded",
		Message: "prompt is too long for this model",
	}
	fp := &receiptFakeProvider{respStreamErr: uerr}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	txID := "txid-resp-stream-uerr"

	body := []byte(`{"model":"gpt-test","input":"hi","stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream", wire.StreamEventReceipt)
	}

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		if parsed[i]["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(parsed[i]["data"]), key, txID, ticketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		idx++
	}
	if len(preReceiptPlaintext) != 1 {
		t.Fatalf("expected 1 sealed error frame, got %d", len(preReceiptPlaintext))
	}

	receiptPlain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key, txID, ticketID, idx,
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	wantHash := wire.BodyHashFromFrames(preReceiptPlaintext)
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("receipt body_hash mismatch — would fire Protest in production\n  want %x\n   got %x",
			wantHash, gotHash)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0", receipt.AmountCharged)
	}

	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}

	// The Responses error event must carry the parsed uerr.Code so a
	// TUI / client can render a typed error rather than an opaque
	// blob. This also confirms we're on the UpstreamError sub-branch
	// (the generic branch hard-codes code="provider_error").
	emitted := string(preReceiptPlaintext[0])
	if !strings.Contains(emitted, "context_length_exceeded") {
		t.Errorf("expected upstream error code in emitted frame, got %q", emitted)
	}
}

// TestReceipt_ResponseStream_TransientOverload_NormalizesToProviderOverloaded
// is the overload sibling of the context_length_exceeded test above: a
// transient *llm.UpstreamError (503 here, vendor code "1305") must surface to
// the client as the normalized provider_overloaded code, NOT the unmappable
// vendor code — while still participating in the receipt body_hash.
func TestReceipt_ResponseStream_TransientOverload_NormalizesToProviderOverloaded(t *testing.T) {
	uerr := &llm.UpstreamError{
		Status:  http.StatusServiceUnavailable,
		Code:    "1305",
		Message: "The service may be temporarily overloaded, please try again later",
	}
	fp := &receiptFakeProvider{respStreamErr: uerr}
	srv, nodeID, _ := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	txID := "txid-resp-stream-overload"

	body := []byte(`{"model":"gpt-test","input":"hi","stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream", wire.StreamEventReceipt)
	}

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		if parsed[i]["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(parsed[i]["data"]), key, txID, ticketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		idx++
	}
	if len(preReceiptPlaintext) != 1 {
		t.Fatalf("expected 1 sealed error frame, got %d", len(preReceiptPlaintext))
	}
	emitted := string(preReceiptPlaintext[0])
	if !strings.Contains(emitted, "provider_overloaded") {
		t.Errorf("expected provider_overloaded in emitted frame, got %q", emitted)
	}
	if strings.Contains(emitted, "1305") {
		t.Errorf("vendor code 1305 leaked to the client frame: %q", emitted)
	}

	// body_hash still covers the emitted error frame (no false Protest).
	receiptPlain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, ticketID, idx)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wire.BodyHashFromFrames(preReceiptPlaintext) {
		t.Errorf("receipt body_hash does not cover the emitted overload frame")
	}
}

// TestReceipt_NonStream_TransientOverload_SynthesizesProviderOverloaded
// covers the non-stream divergence: for a transient overload the node does
// NOT forward the upstream body verbatim — it synthesizes a clean
// provider_overloaded body, and the receipt's body_hash is computed over that
// synthesized body (so the proxy's end-to-end hash stays consistent). The
// upstream's HTTP status is still preserved.
func TestReceipt_NonStream_TransientOverload_SynthesizesProviderOverloaded(t *testing.T) {
	uerr := &llm.UpstreamError{Status: http.StatusServiceUnavailable, Code: "1305", Message: "busy"}
	fp := &receiptFakeProvider{chatErr: uerr}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-nonstream-overload", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (upstream status preserved)", w.Code)
	}
	receiptPtr, err := unwrapReceiptForTest(t, w, ephemeral, "txid-nonstream-overload", ticketID)
	if err != nil {
		t.Fatalf("open receipt header: %v", err)
	}
	receipt := *receiptPtr
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0 (failure → zero-cost)", receipt.AmountCharged)
	}
	// body_hash must match the SYNTHESIZED provider_overloaded body, not the
	// upstream's verbatim "1305" body.
	wantBody := marshalOpenAIError("server_error", "provider_overloaded", "busy")
	wantHash := wire.BodyHashOfBody(wantBody)
	gotHash, err := receipt.BodyHashBytes()
	if err != nil {
		t.Fatal(err)
	}
	if gotHash != wantHash {
		t.Errorf("body_hash does not match synthesized provider_overloaded body — synthesize branch broken")
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

func TestIsFirstOutputFrame(t *testing.T) {
	cases := []struct {
		name  string
		kind  streamKind
		frame string
		want  bool
	}{
		{"chat content delta", streamChat, `{"choices":[{"delta":{"content":"He"}}]}`, true},
		{"chat tool_call delta", streamChat, `{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"f"}}]}}]}`, true},
		// Reasoning is "first response from the LLM" → stamps TTFT.
		{"chat reasoning_content delta", streamChat, `{"choices":[{"delta":{"reasoning_content":"Let me"}}]}`, true},
		{"chat reasoning string delta", streamChat, `{"choices":[{"delta":{"reasoning":"Let me"}}]}`, true},
		{"chat reasoning object delta", streamChat, `{"choices":[{"delta":{"reasoning":{"text":"Let me"}}}]}`, true},
		{"chat reasoning null", streamChat, `{"choices":[{"delta":{"reasoning":null,"content":""}}]}`, false},
		{"chat reasoning empty string", streamChat, `{"choices":[{"delta":{"reasoning":"","content":""}}]}`, false},
		{"chat reasoning_content empty", streamChat, `{"choices":[{"delta":{"reasoning_content":""}}]}`, false},
		{"chat role-only prelude", streamChat, `{"choices":[{"delta":{"role":"assistant","content":""}}]}`, false},
		{"chat empty delta", streamChat, `{"choices":[{"delta":{}}]}`, false},
		{"chat usage chunk", streamChat, `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`, false},
		{"chat garbage", streamChat, `not-json`, false},
		{"responses output_text.delta", streamResponses, `{"type":"response.output_text.delta","delta":"Hi"}`, true},
		// Reasoning and tool-call argument deltas also start the TTFT clock.
		{"responses reasoning_text.delta", streamResponses, `{"type":"response.reasoning_text.delta","delta":"Let"}`, true},
		{"responses reasoning_summary_text.delta", streamResponses, `{"type":"response.reasoning_summary_text.delta","delta":"Let"}`, true},
		{"responses function_call_arguments.delta", streamResponses, `{"type":"response.function_call_arguments.delta","delta":"{\"a\":1}"}`, true},
		{"responses created ack", streamResponses, `{"type":"response.created","response":{"id":"r"}}`, false},
		{"responses in_progress", streamResponses, `{"type":"response.in_progress","response":{"id":"r"}}`, false},
		{"responses output_item.added", streamResponses, `{"type":"response.output_item.added","item":{"type":"reasoning"}}`, false},
		{"responses completed", streamResponses, `{"type":"response.completed","response":{"usage":{}}}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := isFirstOutputFrame([]byte(c.frame), c.kind); got != c.want {
				t.Errorf("isFirstOutputFrame(%s) = %v, want %v", c.frame, got, c.want)
			}
		})
	}
}

func TestMarkFirstToken_StampsOnceOnFirstOutput(t *testing.T) {
	rc := &requestContext{}
	// Role-only prelude must not stamp.
	rc.markFirstToken([]byte(`{"choices":[{"delta":{"role":"assistant","content":""}}]}`), streamChat)
	if !rc.firstTokenAt.IsZero() {
		t.Fatal("role-only prelude should not stamp firstTokenAt")
	}
	// First content frame stamps.
	rc.markFirstToken([]byte(`{"choices":[{"delta":{"content":"He"}}]}`), streamChat)
	first := rc.firstTokenAt
	if first.IsZero() {
		t.Fatal("content frame should stamp firstTokenAt")
	}
	// Idempotent: a later frame must not move the timestamp.
	rc.markFirstToken([]byte(`{"choices":[{"delta":{"content":"llo"}}]}`), streamChat)
	if !rc.firstTokenAt.Equal(first) {
		t.Error("firstTokenAt should not change after the first output frame")
	}
}

func TestSplitTiming(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }

	cases := []struct {
		name                     string
		start, first, decodeFrom time.Time
		end                      time.Time
		toolExec                 time.Duration
		wantTtft, wantDecode     uint64
	}{
		{
			name:  "streamed split",
			start: at(0), first: at(120), decodeFrom: at(120), end: at(3120),
			wantTtft: 120, wantDecode: 3000,
		},
		{
			// The case the split exists for: the provider opened the stream at
			// 40ms with a role-only prelude, then thought until 2120ms before
			// emitting its first output token. TTFT still reports what the
			// caller waited to SEE (2120ms), but the 2080ms of hidden
			// generation belongs to decode, because the reasoning tokens it
			// produced are in the count decode divides.
			name:  "decode starts at the upstream prelude, not the first token",
			start: at(0), first: at(2120), decodeFrom: at(40), end: at(3120),
			wantTtft: 2120, wantDecode: 3080,
		},
		{
			// No upstream stamp (a path that bypassed markUpstreamFrame):
			// degrade to firstTokenAt, the pre-split behaviour — never to
			// requestStart, which would silently widen every such window.
			name:  "unstamped decode start degrades to the first token",
			start: at(0), first: at(120), decodeFrom: time.Time{}, end: at(3120),
			wantTtft: 120, wantDecode: 3000,
		},
		{
			// Nonsensical stamp (after the first output token): same degrade.
			name:  "decode start after first token degrades to the first token",
			start: at(0), first: at(120), decodeFrom: at(500), end: at(3120),
			wantTtft: 120, wantDecode: 3000,
		},
		{
			// Tool-loop: 3000ms raw decode window, 1200ms of it was tool
			// execution → 1800ms of node generation counts toward throughput.
			name:  "tool-exec subtracted from decode",
			start: at(0), first: at(120), decodeFrom: at(120), end: at(3120),
			toolExec: 1200 * time.Millisecond,
			wantTtft: 120, wantDecode: 1800,
		},
		{
			// Pathological: measured tool time exceeds the raw window (clock
			// skew / overlap). Decode clamps to 0, never negative.
			name:  "tool-exec exceeds window clamps to zero",
			start: at(0), first: at(120), decodeFrom: at(120), end: at(1120),
			toolExec: 5 * time.Second,
			wantTtft: 120, wantDecode: 0,
		},
		{
			// Non-stream / no first token: total service time as TTFT,
			// decode 0 (excluded from throughput).
			name:  "no first token",
			start: at(0), first: time.Time{}, decodeFrom: time.Time{}, end: at(4200),
			wantTtft: 4200, wantDecode: 0,
		},
		{
			// A stream that opened but never produced a token: the upstream
			// stamp alone must not manufacture a decode window.
			name:  "upstream frame but no first token",
			start: at(0), first: time.Time{}, decodeFrom: at(40), end: at(4200),
			wantTtft: 4200, wantDecode: 0,
		},
		{
			// firstTokenAt not strictly after start → treated as no signal split.
			name:  "first token equals start",
			start: at(50), first: at(50), decodeFrom: at(50), end: at(4200),
			wantTtft: 4150, wantDecode: 0,
		},
		{
			// Bypassed constructor: requestStart zero → no signal at all.
			name:  "zero request start",
			start: time.Time{}, first: at(120), decodeFrom: at(40), end: at(3120),
			wantTtft: 0, wantDecode: 0,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ttft, decode := splitTiming(c.start, c.first, c.decodeFrom, c.end, c.toolExec)
			if ttft != c.wantTtft || decode != c.wantDecode {
				t.Errorf("splitTiming = (ttft %d, decode %d), want (%d, %d)", ttft, decode, c.wantTtft, c.wantDecode)
			}
		})
	}
}

// TestReceipt_Stream_CapturesDecodeWindow proves end-to-end first-token
// capture: a streamed chat response stamps firstTokenAt on the first
// content frame, and the pause before stream end lands in the receipt's
// decode half (so TokensPerSec() reports a real throughput signal).
func TestReceipt_Stream_CapturesDecodeWindow(t *testing.T) {
	usageChunk := []byte(`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":900,"total_tokens":910}}`)
	frames := [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"he"}}]}`),
		[]byte(`{"choices":[{"delta":{"content":"llo"}}]}`),
		usageChunk,
	}
	// Pause after the first token so the decode window rounds to non-zero ms.
	fp := &receiptFakeProvider{chatFrames: frames, sleepBeforeRest: 12 * time.Millisecond}
	srv, nodeID, _ := newReceiptTestServer(t, fp)

	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-stream-ttft", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame: %v", wire.StreamEventReceipt, parsed)
	}
	// Node-injected include_usage strips the usage chunk, so two content
	// frames precede the receipt (frameIndex=2).
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, "txid-stream-ttft", ticketID, 2)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.DecodeMs == 0 {
		t.Errorf("decode_ms = 0, want > 0 — first-token capture or decode measurement is broken")
	}
	if receipt.TokensPerSec() == 0 {
		t.Errorf("tokens_per_sec = 0, want > 0 (900 output tokens over a non-zero decode window)")
	}
}

// driveStreamReceipt drives one sealed streaming request end to end and
// returns the receipt off the wire. The three timing tests below need the
// WHOLE path — the unit tests around splitTiming and buildReceipt pass with
// the stamps unwired entirely, because they construct requestContext literals.
func driveStreamReceipt(t *testing.T, srv *Server, nodeID *age.X25519Identity, path, txid, body string) ticket.UsageReceipt {
	t.Helper()
	ticketID, _, _ := reserveSlot(t, srv)
	env, ephemeral := wrapWithTicket(t, srv, []byte(body), txid, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame: %v", wire.StreamEventReceipt, parsed)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]), key, txid, ticketID, uint64(receiptIdx))
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	return receipt
}

// streamTimingGapMs is the pause these tests open in the upstream stream. Large
// enough that scheduling jitter cannot close it, small enough to keep the suite
// quick; the assertions use a fraction of it as the threshold.
const streamTimingGapMs = 60

// A role-only prelude opens the decode window END TO END.
//
// This is the wiring test: markUpstreamFrame can be deleted from both provider
// callbacks and every OTHER test in this package still passes, because they all
// build a requestContext literal rather than driving a stream. Here the prelude
// arrives, the upstream then goes quiet for the gap, and the first real token
// lands after it — so a receipt that reports no decode window is one where
// nothing stamped firstUpstreamFrameAt.
func TestReceipt_Stream_PreludeOpensTheDecodeWindow(t *testing.T) {
	fp := &receiptFakeProvider{
		chatFrames: [][]byte{
			[]byte(`{"choices":[{"delta":{"role":"assistant","content":""}}]}`),
			[]byte(`{"choices":[{"delta":{"content":"hello"}}]}`),
			[]byte(`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":900,"total_tokens":910}}`),
		},
		sleepBeforeRest: streamTimingGapMs * time.Millisecond,
	}
	srv, nodeID, _ := newReceiptTestServer(t, fp)

	receipt := driveStreamReceipt(t, srv, nodeID, "/v1/chat/completions", "txid-prelude-window",
		`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)

	if receipt.DecodeMs < streamTimingGapMs*2/3 {
		t.Errorf("decode_ms = %d, want >= %d — the window must open at the prelude, "+
			"so the upstream's quiet period counts as generation. A near-zero value "+
			"means markUpstreamFrame is not wired into the provider callback",
			receipt.DecodeMs, streamTimingGapMs*2/3)
	}
	// The caller still waited the whole gap to see anything.
	if receipt.TtftMs < streamTimingGapMs*2/3 {
		t.Errorf("ttft_ms = %d, want >= %d — a prelude the caller cannot see must "+
			"not shorten the reported wait", receipt.TtftMs, streamTimingGapMs*2/3)
	}
}

// The Responses lifecycle acks must NOT open the window.
//
// response.created is emitted when the upstream ACCEPTS the request — before
// prefill, and before a queued request has started at all. Anchoring there
// would charge every Responses request's prefill to its decode window, and
// would make decodeWindowAnchored unconditionally true on the endpoint that
// serves the models the hidden-reasoning fallback exists for.
//
// The gap sits between the ack and the first item event, and the assertions
// pin BOTH halves: it must land in TTFT (positive evidence the pause happened
// and was attributed to prefill) and must NOT land in decode.
func TestReceipt_ResponseStream_LifecycleAckDoesNotOpenTheDecodeWindow(t *testing.T) {
	fp := &receiptFakeProvider{
		respFrames: [][]byte{
			[]byte(`{"type":"response.created","response":{"id":"resp_1"}}`),
			[]byte(`{"type":"response.output_item.added","item":{"type":"message","id":"msg_1"}}`),
			[]byte(`{"type":"response.output_text.delta","delta":"Hi"}`),
			[]byte(`{"type":"response.completed","response":{"id":"resp_1","object":"response","status":"completed","model":"gpt-test","usage":{"input_tokens":17,"output_tokens":900,"total_tokens":917}}}`),
		},
		sleepBeforeRest: streamTimingGapMs * time.Millisecond,
	}
	srv, nodeID, _ := newReceiptTestServer(t, fp)

	receipt := driveStreamReceipt(t, srv, nodeID, "/v1/responses", "txid-resp-ack",
		`{"model":"gpt-test","input":"say hi","stream":true}`)

	if receipt.TtftMs < streamTimingGapMs*2/3 {
		t.Fatalf("ttft_ms = %d, want >= %d — the pause after response.created did not "+
			"happen, so this test proves nothing about where it was counted",
			receipt.TtftMs, streamTimingGapMs*2/3)
	}
	if receipt.DecodeMs >= streamTimingGapMs/2 {
		t.Errorf("decode_ms = %d, want < %d — response.created is an acceptance ack, "+
			"not the start of generation; anchoring there folds prefill into decode",
			receipt.DecodeMs, streamTimingGapMs/2)
	}
}

// Reasoning billed but never streamed falls back to the whole service window,
// END TO END.
//
// Two separate pieces of wiring are load-bearing and both can be deleted with
// the rest of the suite green: the ReasoningTokens assignment in
// emitStreamReceipt, and the fallback branch in buildReceipt. The upstream
// here accepts and then thinks silently for the gap before emitting its answer
// in one frame, so the measured window is ~0 and only the fallback can produce
// a decode figure at all.
func TestReceipt_Stream_HiddenReasoningUsesTheWholeServiceWindow(t *testing.T) {
	fp := &receiptFakeProvider{
		chatFrames: [][]byte{
			[]byte(`{"choices":[{"delta":{"content":"the answer"}}]}`),
			[]byte(`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":900,"total_tokens":910,` +
				`"completion_tokens_details":{"reasoning_tokens":800}}}`),
		},
		sleepBeforeFirst: streamTimingGapMs * time.Millisecond,
	}
	srv, nodeID, _ := newReceiptTestServer(t, fp)

	receipt := driveStreamReceipt(t, srv, nodeID, "/v1/chat/completions", "txid-hidden-reasoning",
		`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)

	if receipt.DecodeMs < streamTimingGapMs*2/3 {
		t.Errorf("decode_ms = %d, want >= %d — 800 of the 900 billed tokens were "+
			"produced during the silence, so the window must span the whole service "+
			"time. A near-zero value means the reasoning count never reached "+
			"buildReceipt, or the fallback is gone", receipt.DecodeMs, streamTimingGapMs*2/3)
	}
}

type errFakeUpstream struct{}

func (errFakeUpstream) Error() string { return "fake upstream down" }

func TestChargeFor(t *testing.T) {
	const (
		rateIn   = uint64(100_000) // microUSDC per 1,000,000 input tokens (= $0.10/1M)
		rateOut  = uint64(500_000) // microUSDC per 1,000,000 output tokens (= $0.50/1M)
		maxPrice = uint64(100_000)
	)
	// minPrice passed as 0 here — the per-request minimum charge is
	// exercised separately (TestChargeFor_FloorAppliedOnSmallUsage et al.).
	// chargeFor itself just bills both legs exactly per token.
	tests := []struct {
		name         string
		actualInput  uint64
		actualOutput uint64
		want         uint64
		description  string
	}{
		{
			name:        "zero_zero_bypass",
			actualInput: 0, actualOutput: 0,
			want:        0,
			description: "zero-cost shortcut for the inference-failure path",
		},
		{
			name:        "input_1_output_1",
			actualInput: 1, actualOutput: 1,
			want:        1 + 1, // both legs ceil(1*rate/1M) = 1 μUSDC
			description: "tiny request bills exactly per token, both legs ceil to 1",
		},
		{
			name:        "input_100_output_999",
			actualInput: 100, actualOutput: 999,
			want:        10 + 500, // ceil(100*100_000/1M)=10; ceil(999*500_000/1M)=500 (499.5→500)
			description: "exact per-token; 999*0.5/1M = 499.5 µUSDC ceils to 500",
		},
		{
			name:        "input_100_output_1000",
			actualInput: 100, actualOutput: 1000,
			want:        10 + 500, // ceil(1000*500_000/1M)=500
			description: "exact per-token at 1000 output tokens",
		},
		{
			name:        "input_100_output_1001",
			actualInput: 100, actualOutput: 1001,
			want:        10 + 501, // ceil(1001*500_000/1M)=501 (500.5→501)
			description: "exact per-token above 1000 output tokens",
		},
		{
			name:        "input_1000_output_1000",
			actualInput: 1000, actualOutput: 1000,
			want:        100 + 500,
			description: "clean 1K each — no ceil artefacts",
		},
		{
			name:        "large_under_maxprice",
			actualInput: 5000, actualOutput: 10000,
			want:        500 + 5000, // ceil(5000*100_000/1M) + ceil(10000*500_000/1M)
			description: "large counts under max_price → no clamp",
		},
		{
			name:        "overflow_clamps_to_maxprice",
			actualInput: ^uint64(0), actualOutput: 1,
			want:        maxPrice,
			description: "multiply overflow → clamp to max_price rather than wrap",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// cached=0, cacheReadRate=rateIn (the resolved default for an unset
			// cache_read_rate) — the cache split is a no-op, so these pin the
			// byte-identical pre-cache behavior.
			got := chargeFor(tc.actualInput, 0, tc.actualOutput, rateIn, rateIn, rateOut, 0, maxPrice)
			if got != tc.want {
				t.Errorf("%s: chargeFor(in=%d, out=%d) = %d, want %d",
					tc.description, tc.actualInput, tc.actualOutput, got, tc.want)
			}
		})
	}
}

func TestChargeFor_ClampedToMaxPrice(t *testing.T) {
	// Raw charge exceeds max_price → return max_price, never more.
	const (
		rateIn   = uint64(1_000_000)  // microUSDC/1M ($1.00/1M)
		rateOut  = uint64(10_000_000) // microUSDC/1M ($10.00/1M)
		maxPrice = uint64(100)
	)
	got := chargeFor(100, 0, 100, rateIn, rateIn, rateOut, 0, maxPrice)
	if got != maxPrice {
		t.Errorf("clamp failed: chargeFor returned %d, want %d (the max_price)", got, maxPrice)
	}
}

func TestChargeFor_FreeModel(t *testing.T) {
	// Both pinned rates 0 (a free model): amount_charged is 0 for any
	// token counts — the 1K output floor multiplies by a 0 rate, so it
	// never produces a non-zero bill. max_price is also 0 here, so
	// amount_charged ≤ max_price holds trivially.
	for _, tc := range []struct{ in, out uint64 }{
		{0, 0}, {1, 1}, {100, 999}, {1000, 1000}, {5000, 1_000_000},
	} {
		if got := chargeFor(tc.in, 0, tc.out, 0, 0, 0, 0, 0); got != 0 {
			t.Errorf("chargeFor(in=%d, out=%d, rates 0/0) = %d, want 0", tc.in, tc.out, got)
		}
	}
}

// TestChargeFor_FloorAppliedOnSmallUsage: when the per-request minimum-
// charge floor is set and the rate-based charge falls below it, the
// returned amount is clamped UP to minPrice.
func TestChargeFor_FloorAppliedOnSmallUsage(t *testing.T) {
	const (
		rateIn   = uint64(100_000) // microUSDC/1M ($0.10/1M)
		rateOut  = uint64(500_000) // microUSDC/1M ($0.50/1M)
		minPrice = uint64(9_000)
		maxPrice = uint64(9_000)
	)
	// Rate-based charge: ceil(100*100_000/1M) + ceil(1000*500_000/1M)
	// = 10 + 500 = 510 microUSDC, well under the 9_000 floor.
	got := chargeFor(100, 0, 50, rateIn, rateIn, rateOut, minPrice, maxPrice)
	if got != minPrice {
		t.Errorf("chargeFor = %d, want %d (clamped up to minPrice)", got, minPrice)
	}
}

// TestChargeFor_FloorBypassedOnZeroUsage: (0,0) is the refund-in-full
// short-circuit. The floor must NOT apply even when a non-zero minPrice
// was pinned on the ticket.
func TestChargeFor_FloorBypassedOnZeroUsage(t *testing.T) {
	const minPrice = uint64(9_000)
	const maxPrice = uint64(9_000)
	if got := chargeFor(0, 0, 0, 100_000, 100_000, 500_000, minPrice, maxPrice); got != 0 {
		t.Errorf("chargeFor(0,0) = %d, want 0 (failed inference must refund)", got)
	}
}

// TestChargeFor_FloorIgnoredAboveRate: when the rate-based charge
// already exceeds the floor, the returned value is the rate-based
// amount — the floor is a minimum, not a fixed price.
func TestChargeFor_FloorIgnoredAboveRate(t *testing.T) {
	const (
		rateIn   = uint64(100_000)
		rateOut  = uint64(500_000)
		minPrice = uint64(500)
		maxPrice = uint64(100_000)
	)
	// rate_based = 10 + 5000 = 5010 microUSDC > 500 floor.
	got := chargeFor(100, 0, 10_000, rateIn, rateIn, rateOut, minPrice, maxPrice)
	const wantRateBased = 5010
	if got != wantRateBased {
		t.Errorf("chargeFor = %d, want %d (rate-based, floor ignored)", got, wantRateBased)
	}
}

// TestChargeFor_FloorDefensiveClampUnderMaxPrice: the reserve-time
// invariant is min_price <= max_price. The chargeFor defense-in-depth
// clamp must hold even when a buggy ticket would slip a floor that
// exceeds max_price — the operator never collects more than escrow.
func TestChargeFor_FloorDefensiveClampUnderMaxPrice(t *testing.T) {
	const (
		rateIn   = uint64(0)
		rateOut  = uint64(0)
		minPrice = uint64(50_000)
		maxPrice = uint64(30_000)
	)
	got := chargeFor(100, 0, 100, rateIn, rateIn, rateOut, minPrice, maxPrice)
	if got != maxPrice {
		t.Errorf("chargeFor = %d, want %d (clamped to maxPrice when minPrice > maxPrice)", got, maxPrice)
	}
}

// TestChargeFor_CachedTokenDiscount covers the Option-A cached-read split:
// a real discount lowers the charge, an unset cache_read_rate (== inputRate)
// is byte-identical to the flat charge even with cached > 0, cached == 0 is a
// no-op, cached is clamped to the input total, and a cached-leg overflow clamps
// to baseMax.
func TestChargeFor_CachedTokenDiscount(t *testing.T) {
	const big = uint64(1) << 40 // baseMax high enough that no case clamps

	t.Run("discount_lowers_charge", func(t *testing.T) {
		const (
			rateIn    = uint64(150_000) // $0.15/1M
			cacheRate = uint64(37_500)  // $0.0375/1M — 25% of input
			rateOut   = uint64(600_000) // $0.60/1M
		)
		flat := chargeFor(1_000_000, 0, 100_000, rateIn, cacheRate, rateOut, 0, big)
		disc := chargeFor(1_000_000, 800_000, 100_000, rateIn, cacheRate, rateOut, 0, big)
		// input: 200k@0.15 + 800k@0.0375 = 30_000 + 30_000 = 60_000; output 60_000.
		if disc != 120_000 {
			t.Fatalf("discounted charge = %d, want 120000", disc)
		}
		// flat: 150_000 input + 60_000 output.
		if flat != 210_000 {
			t.Fatalf("flat charge = %d, want 210000", flat)
		}
		if disc >= flat {
			t.Fatalf("discount did not lower charge: disc=%d flat=%d", disc, flat)
		}
	})

	t.Run("unset_rate_equals_input_rate_byte_identical", func(t *testing.T) {
		// The critical Option-A guarantee: cacheReadRate == inputRate must bill
		// EXACTLY the flat charge even when cached > 0 and the per-leg math would
		// otherwise round twice. input=2 tokens @1.5 microUSDC each, 1 cached.
		// Flat: ceil(2*1.5)=ceil(3.0)=3. Three separate ceils would give
		// ceil(1.5)+ceil(1.5)=4 — this pins that we DON'T do that.
		const rateIn = uint64(1_500_000) // 1.5 microUSDC/token
		withCache := chargeFor(2, 1, 0, rateIn, rateIn, 0, 0, big)
		noCache := chargeFor(2, 0, 0, rateIn, rateIn, 0, 0, big)
		if withCache != 3 {
			t.Fatalf("cacheReadRate==inputRate with cached>0 = %d, want 3 (single ceil)", withCache)
		}
		if withCache != noCache {
			t.Fatalf("cache split not byte-identical to flat: withCache=%d noCache=%d", withCache, noCache)
		}
	})

	t.Run("cached_zero_is_noop", func(t *testing.T) {
		const (
			rateIn    = uint64(200_000)
			cacheRate = uint64(1) // deep discount, but cached==0 so it never applies
			rateOut   = uint64(400_000)
		)
		withRate := chargeFor(500_000, 0, 50_000, rateIn, cacheRate, rateOut, 0, big)
		flat := chargeFor(500_000, 0, 50_000, rateIn, rateIn, rateOut, 0, big)
		if withRate != flat {
			t.Fatalf("cached==0 not a no-op: got %d, flat %d", withRate, flat)
		}
	})

	t.Run("cached_clamped_to_input_total", func(t *testing.T) {
		const (
			rateIn    = uint64(150_000)
			cacheRate = uint64(37_500)
			rateOut   = uint64(600_000)
		)
		// cached far exceeds input → treated as if the whole input were cached.
		over := chargeFor(1_000_000, 5_000_000, 100_000, rateIn, cacheRate, rateOut, 0, big)
		allCached := chargeFor(1_000_000, 1_000_000, 100_000, rateIn, cacheRate, rateOut, 0, big)
		if over != allCached {
			t.Fatalf("cached not clamped to input: over=%d allCached=%d", over, allCached)
		}
	})

	t.Run("cached_leg_overflow_clamps_to_basemax", func(t *testing.T) {
		const baseMax = uint64(9_000)
		// input == cached == MaxUint64 → nonCached 0, cached leg cached*cacheRate
		// overflows uint64 → baseMax.
		got := chargeFor(^uint64(0), ^uint64(0), 1, 150_000, 37_500, 600_000, 0, baseMax)
		if got != baseMax {
			t.Fatalf("cached-leg overflow = %d, want baseMax %d", got, baseMax)
		}
	})
}

func TestExtractResponsesUsage(t *testing.T) {
	cases := []struct {
		name       string
		frame      string
		wantOK     bool
		wantIn     uint64
		wantOut    uint64
		wantCached uint64
	}{
		{
			name:   "completed without details",
			frame:  `{"type":"response.completed","response":{"usage":{"input_tokens":10,"output_tokens":3,"total_tokens":13}}}`,
			wantOK: true,
			wantIn: 10, wantOut: 3, wantCached: 0,
		},
		{
			name:   "completed with cached_tokens",
			frame:  `{"type":"response.completed","response":{"usage":{"input_tokens":10,"output_tokens":3,"total_tokens":13,"input_tokens_details":{"cached_tokens":7}}}}`,
			wantOK: true,
			wantIn: 10, wantOut: 3, wantCached: 7,
		},
		{
			// response.incomplete carries the same usage shape — the
			// operator did real work generating the partial output (e.g.
			// hit max_output_tokens) and must be billed for it.
			name:   "incomplete with usage",
			frame:  `{"type":"response.incomplete","response":{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"usage":{"input_tokens":12,"output_tokens":4,"total_tokens":16}}}`,
			wantOK: true,
			wantIn: 12, wantOut: 4, wantCached: 0,
		},
		{
			// response.failed with usage — same logic as incomplete: the
			// model generated tokens before the failure was reported.
			name:   "failed with usage",
			frame:  `{"type":"response.failed","response":{"status":"failed","error":{"code":"server_error","message":"x"},"usage":{"input_tokens":5,"output_tokens":2,"total_tokens":7}}}`,
			wantOK: true,
			wantIn: 5, wantOut: 2, wantCached: 0,
		},
		{
			name:   "non-terminal event",
			frame:  `{"type":"response.in_progress","response":{}}`,
			wantOK: false,
		},
		{
			name:   "missing usage",
			frame:  `{"type":"response.completed","response":{}}`,
			wantOK: false,
		},
		{
			name:   "garbage",
			frame:  `not-json`,
			wantOK: false,
		},
	}
	for _, c := range cases {
		got, ok := extractResponsesUsage([]byte(c.frame))
		if ok != c.wantOK {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if got.PromptTokens != c.wantIn || got.CompletionTokens != c.wantOut {
			t.Errorf("%s: in/out = %d/%d, want %d/%d", c.name, got.PromptTokens, got.CompletionTokens, c.wantIn, c.wantOut)
		}
		if got.CachedTokens() != c.wantCached {
			t.Errorf("%s: cached = %d, want %d", c.name, got.CachedTokens(), c.wantCached)
		}
	}
}

// The "zero-cost receipt" WARN is an anomaly signal — a ticket that COULD have
// billed and didn't (post-admit failure, or a stream that never captured
// usage). A free ticket's ceiling is 0, so its charge is clamped to 0 by
// arithmetic and every single receipt it ever produces is zero-cost; warning
// there fires on wholly successful requests and, because this exact message
// string backs the `zsnode_zero_cost_receipts` log-based metric, turns that
// metric's "requests that failed to bill" panel into a total-traffic counter on
// a free-model node.
func TestBuildReceipt_ZeroCostWarn_OnlyForTicketsThatCouldHaveBilled(t *testing.T) {
	for _, tc := range []struct {
		name     string
		baseMax  uint64
		wantWarn bool
	}{
		{name: "paid ticket billed to zero is an anomaly", baseMax: 100_000, wantWarn: true},
		{name: "free ticket billing zero is arithmetic", baseMax: 0, wantWarn: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var logs bytes.Buffer
			srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})
			srv.log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

			// (0, 0) tokens — the inference-failure shape, which bills zero on
			// both a paid and a free ticket. Only the basis for "could this have
			// billed?" differs.
			rc := &requestContext{
				ticketID:     "dGlja2V0LXJlY2VpcHQwMA==",
				requestStart: time.Now(),
				admitted: &ConsumedTicket{
					BaseMax:    tc.baseMax,
					MaxPrice:   tc.baseMax,
					InputRate:  0,
					OutputRate: 0,
					Model:      "gpt-test",
				},
			}
			receipt, err := srv.buildReceipt(context.Background(), rc, receiptInputs{})
			if err != nil {
				t.Fatalf("buildReceipt: %v", err)
			}
			if receipt.AmountCharged != 0 {
				t.Fatalf("amount_charged = %d, want 0 in both cases", receipt.AmountCharged)
			}

			// Match the exact string the log-based metric filters on — a reword
			// here silently breaks zsnode_zero_cost_receipts.
			got := strings.Contains(logs.String(), "receipt: zero-cost receipt (will settle for 0 microUSDC)")
			if got != tc.wantWarn {
				t.Errorf("zero-cost warn logged = %v, want %v\nlogs: %s", got, tc.wantWarn, logs.String())
			}
		})
	}
}

// Silence unused-import linter — time.Second is referenced via the
// TicketTTL config field but unused for any direct test logic; retain
// the import so future receipt tests that need time math don't have
// to re-add it.
var _ = time.Second

// _ = bytes.Buffer unused but kept; receipt tests decode straight
// from the http.Recorder body without needing a buffer helper.
var _ bytes.Buffer

// Estimated usage must never become an on-chain throughput measurement.
//
// When a stream ends without an authoritative usage chunk, fallbackUsage bills
// rc.outputFramesSeen — a streamed-FRAME count — as ActualOutputCount. That value
// then feeds receipt.TokensPerSec() = ActualOutputCount*1000/DecodeMs, and settle
// folds the result into BOTH NodeRecord.tokensPerSecEwma and
// OperatorRecord.tokensPerSecEwma, which payers rank targets by (the proxy's
// bandByResponsiveness / the client's mirror). A client that abandons streams
// would therefore make this node look permanently slower to the whole network,
// off a number with no physical meaning.
//
// The fix zeroes DecodeMs on the estimated path, which the contract's existing
// `decodeMs > 0 && outputCount > 0` guard already excludes. TtftMs is genuinely
// measured and must survive, since latencyEwmaMs is a real signal.
func TestBuildReceipt_EstimatedUsage_ExcludedFromThroughputMetric(t *testing.T) {
	for _, tc := range []struct {
		name          string
		estimated     bool
		wantDecodeMs  bool // want a non-zero decode window
		wantTokensSec bool // want a non-zero tokens/sec
	}{
		{name: "authoritative usage keeps its throughput", estimated: false, wantDecodeMs: true, wantTokensSec: true},
		{name: "estimated usage reports no throughput", estimated: true, wantDecodeMs: false, wantTokensSec: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

			// A real streaming timeline: admission, first token 1.4s later, and a
			// decode window after it — the shape of the observed disconnect.
			start := time.Now().Add(-9 * time.Second)
			rc := &requestContext{
				ticketID:       "dGlja2V0LXJlY2VpcHQwMA==",
				requestStart:   start,
				firstTokenAt:   start.Add(1400 * time.Millisecond),
				usageEstimated: tc.estimated,
				admitted: &ConsumedTicket{
					BaseMax:    1_000_000,
					MaxPrice:   1_000_000,
					InputRate:  2_000_000,
					OutputRate: 6_000_000,
					Model:      "gpt-test",
				},
			}
			receipt, err := srv.buildReceipt(context.Background(), rc, receiptInputs{
				InputTokens:  21289,
				OutputTokens: 35,
			})
			if err != nil {
				t.Fatalf("buildReceipt: %v", err)
			}

			if gotNonZero := receipt.DecodeMs > 0; gotNonZero != tc.wantDecodeMs {
				t.Errorf("DecodeMs = %d (non-zero=%v), want non-zero=%v",
					receipt.DecodeMs, gotNonZero, tc.wantDecodeMs)
			}
			if gotNonZero := receipt.TokensPerSec() > 0; gotNonZero != tc.wantTokensSec {
				t.Errorf("TokensPerSec() = %d (non-zero=%v), want non-zero=%v — an estimated "+
					"receipt must contribute nothing to the on-chain throughput EWMA",
					receipt.TokensPerSec(), gotNonZero, tc.wantTokensSec)
			}
			// TtftMs is measured either way and must always survive: it is the
			// latency EWMA's input, and suppressing it would lose a real signal.
			if receipt.TtftMs == 0 {
				t.Errorf("TtftMs = 0; the measured first-token latency must survive on both paths")
			}
		})
	}
}

// The decode window must cover every token it divides.
//
// ActualOutputCount is the provider's completion count with reasoning folded in
// (normalizeOutputTokens). A provider that streams its thinking puts that work
// inside the measured window and needs nothing; one that thinks silently and
// opens the stream with the answer bills the same tokens against the visible
// tail alone, and outputCount*1000/decodeMs then reports a decode rate the
// hardware never reached — on mainnet, three nodes sitting at 1800-2300 tok/s
// against upstreams that top out in the low hundreds, folded straight into the
// tokensPerSecEwma both routers rank targets by.
//
// The two cases are indistinguishable from usage alone — identical timings,
// identical counts — so sawReasoningFrame is the whole discriminator, and that
// is what this pins.
func TestBuildReceipt_ReasoningNeverStreamed_WidensTheDecodeWindow(t *testing.T) {
	for _, tc := range []struct {
		name string
		// reasoningTokens > 0 with sawReasoning false is the hidden-thinking
		// shape; everything else must take the measured window.
		reasoningTokens uint64
		sawReasoning    bool
		wantWholeWindow bool
	}{
		{name: "thinking was streamed: measured window", reasoningTokens: 800, sawReasoning: true},
		{name: "no reasoning at all: measured window", reasoningTokens: 0, sawReasoning: false},
		{name: "reasoning billed but never streamed", reasoningTokens: 800, sawReasoning: false, wantWholeWindow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

			// The hidden-thinking timeline: admission at -9s, nothing on the
			// wire for 7s, then the answer. firstUpstreamFrameAt == firstTokenAt
			// because the provider said nothing at all until it answered — that
			// equality is the shape, not an oversight.
			start := time.Now().Add(-9 * time.Second)
			first := start.Add(7 * time.Second)
			rc := &requestContext{
				ticketID:             "dGlja2V0LXJlY2VpcHQwMA==",
				requestStart:         start,
				firstTokenAt:         first,
				firstUpstreamFrameAt: first,
				sawReasoningFrame:    tc.sawReasoning,
				admitted: &ConsumedTicket{
					BaseMax:    1_000_000,
					MaxPrice:   1_000_000,
					InputRate:  2_000_000,
					OutputRate: 6_000_000,
					Model:      "gpt-test",
				},
			}
			receipt, err := srv.buildReceipt(context.Background(), rc, receiptInputs{
				InputTokens:     21289,
				OutputTokens:    900,
				ReasoningTokens: tc.reasoningTokens,
			})
			if err != nil {
				t.Fatalf("buildReceipt: %v", err)
			}

			// ~2s visible tail vs ~9s whole service window. Generous bounds:
			// `end` is time.Now() inside buildReceipt.
			const visibleMs, wholeMs = 2000, 9000
			want := uint64(visibleMs)
			if tc.wantWholeWindow {
				want = wholeMs
			}
			if receipt.DecodeMs < want-300 || receipt.DecodeMs > want+300 {
				t.Errorf("DecodeMs = %d, want ~%d", receipt.DecodeMs, want)
			}

			// Assert the number the CONTRACT computes, not just the window: a
			// decode-only assertion passes whichever direction the arithmetic
			// went, and the direction is the point. 900 tokens over 2s is
			// 450 tok/s; over 9s it is 100.
			wantTps := uint64(450)
			if tc.wantWholeWindow {
				wantTps = 100
			}
			if got := receipt.TokensPerSec(); got < wantTps-30 || got > wantTps+30 {
				t.Errorf("TokensPerSec() = %d, want ~%d — the rate the contract "+
					"folds into tokensPerSecEwma", got, wantTps)
			}

			// TTFT is the caller's perceived latency and must be untouched by
			// any of this: widening decode must not also relabel the wait.
			if receipt.TtftMs < 6700 || receipt.TtftMs > 7300 {
				t.Errorf("TtftMs = %d, want ~7000 — the decode split must not move TTFT", receipt.TtftMs)
			}
		})
	}
}

// The upstream stamp exists to catch the thinking a provider covers with a
// prelude: it opens the stream immediately, generates silently, then sends the
// answer. Measuring decode from the first OUTPUT frame charges that generation
// to prefill; measuring from the first frame of any kind counts it as the
// decode it is.
func TestBuildReceipt_PreludeThenSilentThinking_CountsAsDecode(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	start := time.Now().Add(-9 * time.Second)
	rc := &requestContext{
		ticketID:     "dGlja2V0LXJlY2VpcHQwMA==",
		requestStart: start,
		// Role-only prelude at +200ms; first visible token at +7s.
		firstUpstreamFrameAt: start.Add(200 * time.Millisecond),
		firstTokenAt:         start.Add(7 * time.Second),
		admitted: &ConsumedTicket{
			BaseMax: 1_000_000, MaxPrice: 1_000_000,
			InputRate: 2_000_000, OutputRate: 6_000_000, Model: "gpt-test",
		},
	}
	receipt, err := srv.buildReceipt(context.Background(), rc, receiptInputs{
		InputTokens: 21289, OutputTokens: 900,
	})
	if err != nil {
		t.Fatalf("buildReceipt: %v", err)
	}
	// ~8.8s, not the ~2s the first-output-frame split would have produced.
	if receipt.DecodeMs < 8500 || receipt.DecodeMs > 9100 {
		t.Errorf("DecodeMs = %d, want ~8800 — the silent generation after the "+
			"prelude belongs to decode, since its tokens are in the count", receipt.DecodeMs)
	}
	if receipt.TtftMs < 6700 || receipt.TtftMs > 7300 {
		t.Errorf("TtftMs = %d, want ~7000 — a prelude the caller cannot see "+
			"must not shorten the reported wait", receipt.TtftMs)
	}
}

// The same provider as above, now also reporting the reasoning tokens it never
// streamed — which satisfies the hidden-thinking fallback's antecedent word for
// word. It must NOT fire: the prelude already anchored the window, so that
// window covers the thinking AND excludes prefill, and widening it to the whole
// service window would swap a right answer for a merely safe one.
//
// The two shapes are indistinguishable from usage alone. Only the prelude
// separates them, which is what makes this the case a reviewer catches and a
// usage-driven predicate does not.
func TestBuildReceipt_PreludeAnchorsAgainstTheHiddenReasoningFallback(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	start := time.Now().Add(-9 * time.Second)
	rc := &requestContext{
		ticketID:             "dGlja2V0LXJlY2VpcHQwMA==",
		requestStart:         start,
		firstUpstreamFrameAt: start.Add(200 * time.Millisecond),
		firstTokenAt:         start.Add(7 * time.Second),
		sawReasoningFrame:    false, // thinking was billed but never streamed
		admitted: &ConsumedTicket{
			BaseMax: 1_000_000, MaxPrice: 1_000_000,
			InputRate: 2_000_000, OutputRate: 6_000_000, Model: "gpt-test",
		},
	}
	receipt, err := srv.buildReceipt(context.Background(), rc, receiptInputs{
		InputTokens: 21289, OutputTokens: 900, ReasoningTokens: 800,
	})
	if err != nil {
		t.Fatalf("buildReceipt: %v", err)
	}
	// ~8.8s (prelude-anchored), NOT ~9.0s (whole service window). The two are
	// only 200ms apart, so assert the boundary rather than a loose band.
	if receipt.DecodeMs < 8700 || receipt.DecodeMs > 8950 {
		t.Errorf("DecodeMs = %d, want ~8800 — the prelude anchored this window, "+
			"so the hidden-reasoning fallback must not widen it to the whole "+
			"service window (~9000)", receipt.DecodeMs)
	}
}

func TestDecodeWindowAnchored(t *testing.T) {
	base := time.Unix(1_700_000_000, 0)
	at := func(ms int) time.Time { return base.Add(time.Duration(ms) * time.Millisecond) }

	for _, tc := range []struct {
		name           string
		upstream, tokn time.Time
		want           bool
	}{
		{"prelude before the first token", at(40), at(2000), true},
		{"provider silent until the answer", at(2000), at(2000), false},
		{"no upstream stamp", time.Time{}, at(2000), false},
		{"no first token", at(40), time.Time{}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := &requestContext{firstUpstreamFrameAt: tc.upstream, firstTokenAt: tc.tokn}
			if got := rc.decodeWindowAnchored(); got != tc.want {
				t.Errorf("decodeWindowAnchored() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestMarkUpstreamFrame(t *testing.T) {
	t.Run("a prelude starts decode but not TTFT", func(t *testing.T) {
		rc := &requestContext{}
		prelude := []byte(`{"choices":[{"delta":{"role":"assistant","content":""}}]}`)
		rc.markFirstToken(prelude, streamChat)
		rc.markUpstreamFrame(prelude, streamChat)
		if !rc.firstTokenAt.IsZero() {
			t.Error("a role-only prelude must not stamp firstTokenAt — it shows the caller nothing")
		}
		if rc.firstUpstreamFrameAt.IsZero() {
			t.Fatal("a role-only prelude must stamp firstUpstreamFrameAt — the provider has begun")
		}
		// Idempotent.
		firstAt := rc.firstUpstreamFrameAt
		rc.markUpstreamFrame([]byte(`{"choices":[{"delta":{"content":"He"}}]}`), streamChat)
		if !rc.firstUpstreamFrameAt.Equal(firstAt) {
			t.Error("firstUpstreamFrameAt moved after the first frame")
		}
	})

	for _, tc := range []struct {
		name  string
		kind  streamKind
		frame string
		want  bool
	}{
		{"chat reasoning_content", streamChat, `{"choices":[{"delta":{"reasoning_content":"hmm"}}]}`, true},
		{"chat reasoning string", streamChat, `{"choices":[{"delta":{"reasoning":"hmm"}}]}`, true},
		{"chat reasoning object", streamChat, `{"choices":[{"delta":{"reasoning":{"text":"hmm"}}}]}`, true},
		{"chat reasoning null is not reasoning", streamChat, `{"choices":[{"delta":{"content":"hi","reasoning":null}}]}`, false},
		{"chat empty reasoning is not reasoning", streamChat, `{"choices":[{"delta":{"content":"hi","reasoning_content":""}}]}`, false},
		{"chat content only", streamChat, `{"choices":[{"delta":{"content":"hi"}}]}`, false},
		{"responses reasoning delta", streamResponses, `{"type":"response.reasoning_text.delta","delta":"hmm"}`, true},
		{"responses reasoning summary", streamResponses, `{"type":"response.reasoning_summary_text.delta","delta":"hmm"}`, true},
		{"responses text delta", streamResponses, `{"type":"response.output_text.delta","delta":"hi"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := &requestContext{}
			rc.markUpstreamFrame([]byte(tc.frame), tc.kind)
			if rc.sawReasoningFrame != tc.want {
				t.Errorf("sawReasoningFrame = %v, want %v", rc.sawReasoningFrame, tc.want)
			}
			// Whatever the frame carried, it was still a frame.
			if rc.firstUpstreamFrameAt.IsZero() {
				t.Error("firstUpstreamFrameAt unstamped")
			}
		})
	}
}

// A reasoning frame is output as far as TTFT is concerned — a thinking model's
// leading thought starts the clock. chatDeltaSignals serves both questions off
// one peek, so this pins that folding them didn't lose the first answer.
func TestChatDeltaSignals_ReasoningIsAlsoOutput(t *testing.T) {
	for _, tc := range []struct {
		name                   string
		frame                  string
		wantOutput, wantReason bool
	}{
		{"reasoning is output", `{"choices":[{"delta":{"reasoning_content":"hmm"}}]}`, true, true},
		{"content is output, not reasoning", `{"choices":[{"delta":{"content":"hi"}}]}`, true, false},
		{"tool call is output", `{"choices":[{"delta":{"tool_calls":[{"index":0}]}}]}`, true, false},
		{"prelude is neither", `{"choices":[{"delta":{"role":"assistant","content":""}}]}`, false, false},
		{"no delta at all", `{"choices":[{"finish_reason":"stop"}]}`, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, reasoning := chatDeltaSignals([]byte(tc.frame))
			if output != tc.wantOutput || reasoning != tc.wantReason {
				t.Errorf("chatDeltaSignals = (output %v, reasoning %v), want (%v, %v)",
					output, reasoning, tc.wantOutput, tc.wantReason)
			}
		})
	}
}

// The long-context surcharge is chosen at RESERVE from the reserved input_count,
// which is deliberately an upper bound — the caller folds tool-loop headroom into
// it, and a previous_response_id chain reserves the model's whole worst case. The
// upstream, meanwhile, tiers each API call on that call's own prompt. These tests
// pin settleTokenRates: the measured prompt is ground truth at settle, and a
// ticket signed into the high tier whose real prompt never reached the threshold
// bills at the base rates instead.
//
// The base tier rides the ticket (ConsumedTicket.BaseTier), captured at reserve —
// so these build it directly rather than through config, which is what the
// production path reads. TestReserve_LongContext_Tier2 pins that reserve actually
// populates it; without that pairing these would pass against a field nothing
// fills in.

// tierBase mirrors what reserve records for tierPricing(): the 5000-token
// threshold plus the BASE rates ($0.1 in / $0.5 out, with an unset base
// cache_read collapsing to the base input rate).
func tierBase() BaseTierRates {
	return BaseTierRates{
		ThresholdTokens: 5000,
		InputRate:       testInputRateMicroPer1M,
		OutputRate:      testOutputRateMicroPer1M,
		CacheReadRate:   testInputRateMicroPer1M,
	}
}

// tieredRC is a request context whose ticket was signed into the HIGH tier
// ($0.2 in / $1.0 out / $0.15 cache) over a padded 10_000-token input_count.
func tieredRC() *requestContext {
	return &requestContext{
		ticketID:     "dGlja2V0LXJlY2VpcHQwMA==",
		requestStart: time.Now(),
		admitted: &ConsumedTicket{
			Model: "gpt-test", InputCount: 10_000,
			InputRate: 200_000, OutputRate: 1_000_000, CacheReadRate: 150_000,
			BaseMax: 1_000_000, MaxPrice: 1_000_000,
			BaseTier: tierBase(),
		},
	}
}

func TestSettleTokenRates_StepsDownWhenMeasuredPromptBelowThreshold(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	// The classic chain / tool-headroom shape: input_count was padded to 10_000
	// (>= the 5000 threshold) so the ticket carries the HIGH rates, but the real
	// prompt was only 900 tokens.
	in, cache, out := srv.settleTokenRates(tieredRC(), 900)
	if in != testInputRateMicroPer1M || out != testOutputRateMicroPer1M {
		t.Errorf("rates = (%d,%d), want the base (%d,%d) — a 900-token prompt never reached the 5000 threshold",
			in, out, testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
	// The base cache-read rate is unset in tierPricing, so it resolved to the base
	// input rate — still a step DOWN from the signed high-tier 150_000.
	if cache != testInputRateMicroPer1M {
		t.Errorf("cache_read rate = %d, want %d", cache, testInputRateMicroPer1M)
	}
}

func TestSettleTokenRates_KeepsHighTierWhenMeasuredPromptReachesThreshold(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	in, cache, out := srv.settleTokenRates(tieredRC(), 6000)
	if in != 200_000 || out != 1_000_000 || cache != 150_000 {
		t.Errorf("(in,cache,out) = (%d,%d,%d), want the signed high tier (200000,150000,1000000)", in, cache, out)
	}
}

// A tool loop bills the cross-iteration AGGREGATE input, but the upstream priced
// each iteration on its own prompt. The peak — not the aggregate — is what decides
// the tier, so three 2000-token rounds aggregating to 6000 stay in the base tier
// against a 5000 threshold.
func TestSettleTokenRates_ToolLoopTiersOnPeakNotAggregate(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	rc := tieredRC()
	for _, n := range []uint64{1800, 2000, 1900} {
		rc.notePromptTokens(n)
	}
	if rc.peakPromptTokens != 2000 {
		t.Fatalf("peak = %d, want 2000", rc.peakPromptTokens)
	}
	// actualInput is the 5700-token aggregate — above the threshold — but the peak
	// iteration never was, so the base rates apply.
	in, _, out := srv.settleTokenRates(rc, 5700)
	if in != testInputRateMicroPer1M || out != testOutputRateMicroPer1M {
		t.Errorf("rates = (%d,%d), want the base (%d,%d) — tier the PEAK iteration, not the aggregate",
			in, out, testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
}

// settleTokenRates only ever LOWERS a rate. A ticket signed BELOW its own
// recorded base tier must keep its cheaper signed rates — the step-down is a min
// against the signed value, never an assignment.
func TestSettleTokenRates_NeverRaisesRates(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	rc := tieredRC()
	// All three signed rates are below the recorded base tier (100_000 / 500_000).
	rc.admitted.InputRate, rc.admitted.OutputRate, rc.admitted.CacheReadRate = 10, 20, 5

	// Sub-threshold measured prompt, so the step-down path runs — and finds
	// nothing to lower.
	in, cache, out := srv.settleTokenRates(rc, 900)
	if in != 10 || cache != 5 || out != 20 {
		t.Errorf("(in,cache,out) = (%d,%d,%d), want the cheaper signed rates untouched (10,5,20)", in, cache, out)
	}
}

// A model with no long_context tier is untouched. The zero BaseTier is what a
// reserve for an untiered model records, so this is the common path.
func TestSettleTokenRates_NoTierIsANoOp(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})

	rc := &requestContext{
		ticketID:     "dGlja2V0LXJlY2VpcHQwMA==",
		requestStart: time.Now(),
		admitted: &ConsumedTicket{
			Model: "gpt-test", InputCount: 100,
			InputRate: 777, OutputRate: 888, CacheReadRate: 999,
			BaseMax: 1_000_000, MaxPrice: 1_000_000,
		},
	}
	in, cache, out := srv.settleTokenRates(rc, 50_000)
	if in != 777 || out != 888 || cache != 999 {
		t.Errorf("rates = (%d,%d,%d), want the signed rates verbatim (777,999,888)", in, cache, out)
	}
}

// The step-down must not depend on anything resolvable only at settle, because
// its absence is invisible: no payer-side check recomputes amount_charged, so a
// rebate that silently stops happening looks exactly like a request that was
// legitimately over the threshold.
//
// The model here is deliberately NOT in cfg.Zs.Models. That is the population at
// risk — resolveReservePricing short-circuits for a listed model and never
// consults discovery, so a config-reading step-down would keep working for those
// and fail only for models served via default_pricing + discovery. Draining on
// top reproduces the second half: upstreamDiscovered reports unavailable for the
// whole drain, and prompt-carrying endpoints deliberately keep serving through
// drain_grace, so requests admitted just before SIGTERM settle inside exactly
// that window.
func TestSettleTokenRates_DoesNotReResolvePricingAtSettle(t *testing.T) {
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})
	if _, listed := srv.cfg.Zs.Models["discovered-model"]; listed {
		t.Fatal("setup: the model must be absent from config, or resolveReservePricing short-circuits and this proves nothing")
	}
	srv.StartDrain(time.Minute)

	rc := tieredRC()
	rc.admitted.Model = "discovered-model"

	in, cache, out := srv.settleTokenRates(rc, 900)
	if in != testInputRateMicroPer1M || out != testOutputRateMicroPer1M || cache != testInputRateMicroPer1M {
		t.Errorf("(in,cache,out) = (%d,%d,%d), want the base tier off the ticket (%d,%d,%d) — "+
			"the step-down must not re-resolve pricing at settle",
			in, cache, out, testInputRateMicroPer1M, testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
}
