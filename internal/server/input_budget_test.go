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
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/tokenize"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

func TestInputBudget_Tolerance(t *testing.T) {
	cases := []struct {
		reserved uint64
		tol      float64
		want     uint64
	}{
		{1000, 0, 1000},
		{1000, 0.10, 1100},
		{1000, 0.5, 1500},
		{0, 0.10, 0},
	}
	for _, c := range cases {
		if got := inputBudget(c.reserved, c.tol); got != c.want {
			t.Errorf("inputBudget(%d, %v) = %d, want %d", c.reserved, c.tol, got, c.want)
		}
	}
}

func TestForceFinalAnswer(t *testing.T) {
	out := forceFinalAnswer([]byte(`{"model":"m","messages":[],"tools":[{"type":"function"}]}`))
	var m map[string]json.RawMessage
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if string(m["tool_choice"]) != `"none"` {
		t.Errorf("tool_choice = %s, want \"none\"", m["tool_choice"])
	}
	// Malformed body is returned unchanged.
	bad := []byte(`not json`)
	if got := forceFinalAnswer(bad); string(got) != string(bad) {
		t.Errorf("forceFinalAnswer(bad) mutated a non-JSON body")
	}
	// So is a null one, which decodes to a nil map.
	if got := forceFinalAnswer([]byte(`null`)); string(got) != "null" {
		t.Errorf("forceFinalAnswer(null) = %s, want it unchanged", got)
	}
}

func TestOverOutcome(t *testing.T) {
	if overOutcome(false, false) != "monitored" {
		t.Error("enforce off should be monitored")
	}
	if overOutcome(true, false) != "rejected" {
		t.Error("enforce on, no cutoff should be rejected")
	}
	if overOutcome(true, true) != "tool_cutoff" {
		t.Error("enforce on, cutoff should be tool_cutoff")
	}
}

// admittedRC builds a minimal admitted requestContext for the enforcement
// unit tests — no envelope machinery, just the fields the budget helpers read.
func admittedRC(inputCount, maxOut, preBound uint64, chain bool) *requestContext {
	return &requestContext{
		ticketID:         "t",
		preMutationBound: preBound,
		hasResponseChain: chain,
		admitted: &ConsumedTicket{
			Model:          "gpt-test",
			InputCount:     inputCount,
			MaxOutputCount: maxOut,
		},
	}
}

func TestCheckInitialInputBudget_Plain(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.InputBudgetTolerance = 0.10

	// Under budget → never rejects (enforce on or off).
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	if reject, _, _ := s.checkInitialInputBudget(context.Background(), admittedRC(1000, 50, 900, false)); reject {
		t.Error("under-budget request rejected")
	}

	// Over budget, enforce OFF → monitored, not rejected.
	s.cfg.Zs.Reserve.EnforceInputBudget = false
	if reject, _, _ := s.checkInitialInputBudget(context.Background(), admittedRC(1000, 50, 5000, false)); reject {
		t.Error("monitor mode rejected an over-budget request")
	}

	// Over budget, enforce ON → rejected with input_budget_exceeded.
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	reject, code, _ := s.checkInitialInputBudget(context.Background(), admittedRC(1000, 50, 5000, false))
	if !reject || code != "input_budget_exceeded" {
		t.Errorf("over-budget enforce: reject=%v code=%q, want true/input_budget_exceeded", reject, code)
	}
}

func TestCheckInitialInputBudget_Chain(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1000})

	// Chain that reserved worst-case (ceil = 1000 − 50 = 950) → allowed even
	// though its own body bound is tiny (the history it can't see is covered).
	if reject, _, _ := s.checkInitialInputBudget(context.Background(), admittedRC(950, 50, 10, true)); reject {
		t.Error("chain that reserved worst-case was rejected")
	}

	// Chain that under-reserved (100 < 950) → rejected on the chain rule.
	reject, code, _ := s.checkInitialInputBudget(context.Background(), admittedRC(100, 50, 10, true))
	if !reject || code != "chain_reserve_insufficient" {
		t.Errorf("under-reserved chain: reject=%v code=%q, want true/chain_reserve_insufficient", reject, code)
	}

	// Same under-reserve but monitor mode → not rejected.
	s.cfg.Zs.Reserve.EnforceInputBudget = false
	if reject, _, _ := s.checkInitialInputBudget(context.Background(), admittedRC(100, 50, 10, true)); reject {
		t.Error("monitor mode rejected an under-reserved chain")
	}
}

// TestCheckInitialInputBudget_FitVerdict pins the 9.11 split between the
// pricing bound and the fit verdict. Window 1000, max output 50, so the ceiling
// is 950, the 10% budget at the ceiling is 1045, and the forward cap is
// 3 × 1045 = 3135. The bound runs ~2-2.6x a real tokenizer, so a body over
// budget at the ceiling goes to the upstream up to the cap; below the ceiling
// the bound still catches an under-declaration.
func TestCheckInitialInputBudget_FitVerdict(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.InputBudgetTolerance = 0.10
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1000})

	cases := []struct {
		name          string
		reserved      uint64
		bound         uint64
		wantReject    bool
		wantCode      string
		wantForwarded bool
	}{
		// The bug: an honest caller's reserve is clamped to the ceiling and its
		// bound is ~2x real, so it used to be refused here at under half the window.
		{"at ceiling, over budget: forwarded", 950, 2000, false, "", true},
		{"at ceiling, bound at the cap: forwarded", 950, 3135, false, "", true},
		{"at ceiling, bound one past the cap: refused", 950, 3136, true, "context_length_exceeded", false},
		// One token under the ceiling is a reserve the node did not clamp, so
		// the caller sized it from something else: no forwarding.
		{"one under ceiling, past it: refused", 949, 2000, true, "context_length_exceeded", false},
		{"above ceiling (old ticket): forwarded", 1000, 2000, false, "", true},
		{"under ceiling, under it: under-declared", 100, 500, true, "input_budget_exceeded", false},
		// A bound exactly at the ceiling fits it, so it is not a window miss.
		{"under ceiling, bound at it: under-declared", 100, 950, true, "input_budget_exceeded", false},
		{"within budget at ceiling: not over at all", 950, 1045, false, "", false},
	}
	forwarded := func() float64 {
		return testutil.ToFloat64(s.pm.inputBudgetOver.WithLabelValues("gpt-test", "initial_prompt", "forwarded"))
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			s.cfg.Zs.Reserve.EnforceInputBudget = true
			rc := admittedRC(c.reserved, 50, c.bound, false)
			before := forwarded()
			reject, code, _ := s.checkInitialInputBudget(context.Background(), rc)
			if reject != c.wantReject || code != c.wantCode {
				t.Errorf("reject=%v code=%q, want %v/%q", reject, code, c.wantReject, c.wantCode)
			}
			if rc.forwardedAtCeiling != c.wantForwarded {
				t.Errorf("forwardedAtCeiling=%v, want %v", rc.forwardedAtCeiling, c.wantForwarded)
			}
			if got := forwarded() - before; (got == 1) != c.wantForwarded {
				t.Errorf("forwarded metric moved by %v, want forwarded=%v", got, c.wantForwarded)
			}
			// Monitor mode never rejects, whatever the cause.
			s.cfg.Zs.Reserve.EnforceInputBudget = false
			if reject, _, _ := s.checkInitialInputBudget(context.Background(), admittedRC(c.reserved, 50, c.bound, false)); reject {
				t.Error("monitor mode rejected")
			}
		})
	}

	// A window no larger than the reserved output leaves no ceiling. The reserve
	// refuses that shape, so this is a window that shrank between reserve and
	// inference; forwarding there would admit every under-declaration.
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 50})
	if reject, code, _ := s.checkInitialInputBudget(context.Background(), admittedRC(100, 50, 300, false)); !reject || code != "input_budget_exceeded" {
		t.Errorf("zero ceiling: reject=%v code=%q, want true/input_budget_exceeded", reject, code)
	}

	// With no declared window there is no ceiling to defer at, so an
	// over-budget body is an under-declaration however large it is.
	setContext(s, "gpt-test", config.ModelContextConfig{})
	if reject, code, _ := s.checkInitialInputBudget(context.Background(), admittedRC(950, 50, 2000, false)); !reject || code != "input_budget_exceeded" {
		t.Errorf("no window: reject=%v code=%q, want true/input_budget_exceeded", reject, code)
	}
}

func TestOffersBuiltinToolsAtCeiling(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	rc := admittedRC(950, 50, 0, false)
	if !s.offersBuiltinToolsAtCeiling(rc) {
		t.Error("withheld tools from a request that was not forwarded at the ceiling")
	}
	rc.forwardedAtCeiling = true
	if s.offersBuiltinToolsAtCeiling(rc) {
		t.Error("offered tools to a request forwarded at the ceiling")
	}
	s.cfg.Zs.Reserve.EnforceInputBudget = false
	if !s.offersBuiltinToolsAtCeiling(rc) {
		t.Error("monitor mode withheld tools")
	}
}

func TestSaturatingMulU64(t *testing.T) {
	max := ^uint64(0)
	for _, c := range []struct{ a, b, want uint64 }{
		{3, 1045, 3135},
		{0, max, 0},
		{3, max / 3, max / 3 * 3},
		{3, max/3 + 1, max},
		{3, max, max},
	} {
		if got := saturatingMulU64(c.a, c.b); got != c.want {
			t.Errorf("saturatingMulU64(%d, %d) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestToolLoopBudgetForceFinal(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function"}]}`)
	bound := tokenize.InputTokenBound(body)

	// Reserve comfortably above aggIn + bound → no force.
	rc := admittedRC(bound+10_000, 50, 0, false)
	if _, forced := s.toolLoopBudgetForceFinal(rc, body, 0); forced {
		t.Error("forced a final answer while under budget")
	}

	// aggIn pushes it over budget; enforce OFF → monitored, not forced.
	s.cfg.Zs.Reserve.EnforceInputBudget = false
	rc = admittedRC(bound, 50, 0, false)
	if _, forced := s.toolLoopBudgetForceFinal(rc, body, bound); forced {
		t.Error("monitor mode forced a final answer")
	}

	// enforce ON, over budget → forced, and the returned body has
	// tool_choice:"none".
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	out, forced := s.toolLoopBudgetForceFinal(rc, body, bound)
	if !forced {
		t.Fatal("did not force a final answer when over budget with enforcement on")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("unmarshal forced body: %v", err)
	}
	if string(m["tool_choice"]) != `"none"` {
		t.Errorf("forced body tool_choice = %s, want \"none\"", m["tool_choice"])
	}
}

// TestInputBudget_Reject_Stream_ZeroCostReceiptBeforeDone drives an over-budget
// streaming request all the way through the real sealer + SSE writer + receipt
// machinery, asserting the wire sequence: a sealed error frame, then a
// zero-cost zs-receipt frame, then [DONE] — and that the upstream provider was
// never called. This is the economic hot path (a receipt-after-[DONE] or a
// non-zero charge on a reject would be a silent bug).
func TestInputBudget_Reject_Stream_ZeroCostReceiptBeforeDone(t *testing.T) {
	fp := &receiptFakeProvider{chatFrames: [][]byte{[]byte(`{"choices":[{"delta":{"content":"x"}}]}`)}}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)
	srv.cfg.Zs.Reserve.EnforceInputBudget = true
	srv.cfg.Zs.Reserve.InputBudgetTolerance = 0.10

	// Reserve a ticket with a tiny input_count (10 → budget 11) directly, so a
	// normal-size body's bound exceeds it and enforcement fires.
	var k [wire.ResponseKeySize]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	ticketID := base64.StdEncoding.EncodeToString([]byte("budgetreject_16b"))
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: 100_000, BaseMax: 100_000,
		InputRate: testInputRateMicroPer1M, OutputRate: testOutputRateMicroPer1M,
		Model: "gpt-test", InputCount: 10,
	})); err != nil {
		t.Fatal(err)
	}

	// ~600-byte body ⇒ InputTokenBound ≈ ceil(600/2)+32 ≈ 332 ≫ 11.
	body := []byte(`{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"` +
		strings.Repeat("a", 600) + `"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, "txid-budget-reject", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if len(fp.lastRequest) != 0 {
		t.Errorf("provider was called on an over-budget reject (should reject before upstream)")
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx, doneIdx, dataBeforeReceipt := -1, -1, uint64(0)
	for i, f := range parsed {
		if receiptIdx == -1 && f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
		}
		if f["data"] == "[DONE]" {
			doneIdx = i
		}
		// Count sealed data frames preceding the receipt — that count is the
		// receipt frame's AAD index.
		if receiptIdx == -1 && f["data"] != "" && f["data"] != "[DONE]" {
			dataBeforeReceipt++
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in reject stream: %v", wire.StreamEventReceipt, parsed)
	}
	if doneIdx == -1 || doneIdx < receiptIdx {
		t.Fatalf("[DONE] must follow the receipt frame; receipt=%d done=%d", receiptIdx, doneIdx)
	}

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]), key, "txid-budget-reject", ticketID, dataBeforeReceipt)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("reject receipt amount_charged = %d, want 0 (zero-cost)", receipt.AmountCharged)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("reject receipt Verify: %v", err)
	}
}

// TestInputBudget_Reject_Buffered_ZeroCostReceipt is the buffered analog of the
// streaming reject test: an over-budget NON-streaming request must come back as
// a sealed input_budget_exceeded body (400) with a zero-cost, signed X-Zs-Receipt
// header, and the upstream provider must never be called. The buffered zero-cost
// path is economically identical to the streaming one and must not silently charge.
func TestInputBudget_Reject_Buffered_ZeroCostReceipt(t *testing.T) {
	fp := &receiptFakeProvider{}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)
	srv.cfg.Zs.Reserve.EnforceInputBudget = true
	srv.cfg.Zs.Reserve.InputBudgetTolerance = 0.10

	var k [wire.ResponseKeySize]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	ticketID := base64.StdEncoding.EncodeToString([]byte("budgetrejectbuf1"))
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: 100_000, BaseMax: 100_000,
		InputRate: testInputRateMicroPer1M, OutputRate: testOutputRateMicroPer1M,
		Model: "gpt-test", InputCount: 10,
	})); err != nil {
		t.Fatal(err)
	}

	const txID = "txid-budget-reject-buf"
	// ~600-byte body, no stream flag ⇒ InputTokenBound ≈ ceil(600/2)+32 ≈ 332 ≫ budget 11.
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"` +
		strings.Repeat("a", 600) + `"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	if len(fp.lastRequest) != 0 {
		t.Errorf("provider was called on an over-budget reject (should reject before upstream)")
	}

	// The sealed body carries the input_budget_exceeded error (bound < ceiling,
	// so it's an under-declaration, not context_length_exceeded).
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain := decryptBody(t, w.Body.Bytes(), key, txID, ticketID)
	var errResp struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(plain, &errResp); err != nil {
		t.Fatalf("unmarshal sealed error body: %v (%s)", err, plain)
	}
	if errResp.Error.Code != "input_budget_exceeded" {
		t.Errorf("error code = %q, want input_budget_exceeded", errResp.Error.Code)
	}

	// Zero-cost, signed receipt in the X-Zs-Receipt header.
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("unwrap receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("reject receipt amount_charged = %d, want 0 (zero-cost)", receipt.AmountCharged)
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("reject receipt Verify: %v", err)
	}
}

// postAtCeiling reserves a ticket at the model's ceiling (window 1000, max
// output 50, so input 950: what reserve.go clamps an honest long chat to) and
// posts a non-streaming body whose bound is over the 1045 budget and under the
// 3x forward cap.
func postAtCeiling(t *testing.T, fp *receiptFakeProvider, ticketSeed, txID string) (*httptest.ResponseRecorder, *Server, string, age.Identity, string) {
	t.Helper()
	return postAtCeilingLen(t, fp, ticketSeed, txID, 2400)
}

// postAtCeilingLen is postAtCeiling with the prompt length chosen by the
// caller: 2400 bytes is a bound of ~1250 (over the 1045 budget, under the 3135
// forward cap); 7000 is ~3550 (over the cap).
func postAtCeilingLen(t *testing.T, fp *receiptFakeProvider, ticketSeed, txID string, contentLen int) (*httptest.ResponseRecorder, *Server, string, age.Identity, string) {
	t.Helper()
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)
	ticketID := reserveAtCeiling(t, srv, ticketSeed)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"` +
		strings.Repeat("a", contentLen) + `"}]}`)
	if b := tokenize.InputTokenBound(body); b <= 1045 {
		t.Fatalf("premise: bound %d must exceed the 1045 budget", b)
	}
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w, srv, ticketID, ephemeral, signingAddr
}

// reserveAtCeiling configures window 1000 for gpt-test with enforcement on and
// reserves a ticket at its ceiling: input 950 with max output 50, which is what
// reserve.go clamps an honest long chat to.
func reserveAtCeiling(t *testing.T, srv *Server, ticketSeed string) string {
	t.Helper()
	srv.cfg.Zs.Reserve.EnforceInputBudget = true
	srv.cfg.Zs.Reserve.InputBudgetTolerance = 0.10
	setContext(srv, "gpt-test", config.ModelContextConfig{ContextWindow: 1000})
	var k [wire.ResponseKeySize]byte
	for i := range k {
		k[i] = byte(i + 1)
	}
	ticketID := base64.StdEncoding.EncodeToString([]byte(ticketSeed))
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: 100_000, BaseMax: 100_000,
		InputRate: testInputRateMicroPer1M, OutputRate: testOutputRateMicroPer1M,
		Model: "gpt-test", InputCount: 950, MaxOutputCount: 50,
	})); err != nil {
		t.Fatal(err)
	}
	return ticketID
}

// TestInputBudget_AtCeiling_OverForwardCap_RefusedZeroCost pins the cap end to
// end: past 3x the budget the node refuses before any upstream call, so a
// declared window smaller than the backend's cannot be used to make the
// operator serve unbounded input.
func TestInputBudget_AtCeiling_OverForwardCap_RefusedZeroCost(t *testing.T) {
	fp := &receiptFakeProvider{}
	const txID = "txid-ceiling-overcap"
	w, _, ticketID, ephemeral, _ := postAtCeilingLen(t, fp, "ceilingovercap16", txID, 7000)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if len(fp.lastRequest) != 0 {
		t.Error("the upstream was called past the forward cap")
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	if plain := decryptBody(t, w.Body.Bytes(), key, txID, ticketID); !strings.Contains(string(plain), `"code":"context_length_exceeded"`) {
		t.Errorf("sealed body = %s, want context_length_exceeded", plain)
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("unwrap receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0", receipt.AmountCharged)
	}
}

// TestInputBudget_AtCeiling_ForwardsAndBills is the end-to-end form of the fix:
// the honest long chat reaches the upstream and is billed from its usage,
// where before 9.11 it was refused before any upstream call.
func TestInputBudget_AtCeiling_ForwardsAndBills(t *testing.T) {
	canned := []byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":620,"completion_tokens":5,"total_tokens":625}}`)
	fp := &receiptFakeProvider{chatResp: canned}
	const txID = "txid-ceiling-forward"
	w, _, ticketID, ephemeral, _ := postAtCeiling(t, fp, "ceilingforward16", txID)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if len(fp.lastRequest) == 0 {
		t.Fatal("the upstream was not called; the bound refused a prompt the upstream would judge")
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("unwrap receipt: %v", err)
	}
	if receipt.ActualInputCount != 620 || receipt.AmountCharged == 0 {
		t.Errorf("receipt input=%d charged=%d, want the upstream's 620 input tokens billed",
			receipt.ActualInputCount, receipt.AmountCharged)
	}
}

// TestInputBudget_AtCeiling_UpstreamTooLong_NormalizedZeroCost covers the other
// outcome of forwarding: the upstream refuses in its own shape (vLLM's numeric
// code, message only), and the caller still gets context_length_exceeded at
// zero cost, with body_hash over the bytes it received. The fake returns the
// upstream's raw body alongside the error, as OpenAIPassthrough does, so this
// reaches the synthesis through the context-length match and not the
// empty-body fallback.
func TestInputBudget_AtCeiling_UpstreamTooLong_NormalizedZeroCost(t *testing.T) {
	uerr := &llm.UpstreamError{
		Status:  http.StatusBadRequest,
		Type:    "BadRequestError",
		Message: "This model's maximum context length is 1000 tokens. However, you requested 1300 tokens.",
	}
	fp := &receiptFakeProvider{chatErr: uerr, chatErrBody: []byte(
		`{"error":{"message":"This model's maximum context length is 1000 tokens. However, you requested 1300 tokens.","type":"BadRequestError","param":null,"code":400}}`)}
	const txID = "txid-ceiling-toolong"
	w, srv, ticketID, ephemeral, signingAddr := postAtCeiling(t, fp, "ceilingtoolong16", txID)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	// Operators filter one label for too-long, whatever the runtime's code.
	if got := testutil.ToFloat64(srv.pm.upstreamRejections.WithLabelValues("gpt-test", "context_length_exceeded")); got != 1 {
		t.Errorf("upstream rejection metric under context_length_exceeded = %v, want 1", got)
	}
	if len(fp.lastRequest) == 0 {
		t.Fatal("the upstream was not called")
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain := decryptBody(t, w.Body.Bytes(), key, txID, ticketID)
	want := marshalOpenAIError("invalid_request_error", "context_length_exceeded", uerr.Message)
	if !bytes.Equal(plain, want) {
		t.Errorf("sealed body = %s, want %s", plain, want)
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("unwrap receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0", receipt.AmountCharged)
	}
	if got, _ := receipt.BodyHashBytes(); got != wire.BodyHashOfBody(want) {
		t.Error("body_hash does not cover the synthesized body the caller received")
	}
	pub, _ := ticket.DecodeAlgorandAddress(signingAddr)
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestNonStream_UpstreamErrorWithNoBody_IsSynthesized pins the empty-body
// branch on its own. The non-streaming tool loops return no bytes on a provider
// error, as this fake does, and forwarding those sealed an empty body: the
// caller got a status with no code to act on.
func TestNonStream_UpstreamErrorWithNoBody_IsSynthesized(t *testing.T) {
	uerr := &llm.UpstreamError{Status: http.StatusBadRequest, Type: "invalid_request_error",
		Code: "invalid_tool_schema", Message: "tool schema rejected"}
	fp := &receiptFakeProvider{chatErr: uerr}
	srv, nodeID, _ := newReceiptTestServer(t, fp)
	ticketID, _, _ := reserveSlot(t, srv)
	const txID = "txid-empty-upstream-body"
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain := decryptBody(t, w.Body.Bytes(), key, txID, ticketID)
	want := marshalOpenAIError("invalid_request_error", "invalid_tool_schema", "tool schema rejected")
	if !bytes.Equal(plain, want) {
		t.Errorf("sealed body = %q, want %s", plain, want)
	}
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("unwrap receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("amount_charged = %d, want 0", receipt.AmountCharged)
	}
	if got, _ := receipt.BodyHashBytes(); got != wire.BodyHashOfBody(want) {
		t.Error("body_hash does not cover the synthesized body")
	}
}

// TestNonStreamFailureInputs pins the buffered path's billing split, which the
// non-streaming tool loops share with billStreamFailure: a rejection after
// completed rounds bills them; an operator-side failure, or one with nothing
// measured, is zero-cost.
func TestNonStreamFailureInputs(t *testing.T) {
	body := []byte(`{"error":{}}`)
	reject := &llm.UpstreamError{Status: http.StatusBadRequest}
	overload := &llm.UpstreamError{Status: http.StatusServiceUnavailable}

	in := nonStreamFailureInputs(withPartialUsage(reject, 400, 30, 500), body)
	if in.InputTokens != 400 || in.OutputTokens != 30 || in.CachedInputTokens != 400 {
		t.Errorf("rejection after rounds: in=%+v, want 400/30 with cached clamped to 400", in)
	}
	if in.BodyHash != wire.BodyHashOfBody(body) {
		t.Error("body_hash must cover the body sent")
	}
	if in := nonStreamFailureInputs(withPartialUsage(overload, 400, 30, 0), body); in.InputTokens != 0 || in.OutputTokens != 0 {
		t.Errorf("operator-side failure billed %+v, want zero", in)
	}
	// One measured count is still measured work.
	if in := nonStreamFailureInputs(withPartialUsage(reject, 400, 0, 0), body); in.InputTokens != 400 {
		t.Errorf("input-only rounds billed %+v, want 400 input", in)
	}
	if in := nonStreamFailureInputs(withPartialUsage(reject, 0, 30, 0), body); in.OutputTokens != 30 {
		t.Errorf("output-only rounds billed %+v, want 30 output", in)
	}
	if in := nonStreamFailureInputs(withPartialUsage(reject, 0, 0, 0), body); in.InputTokens != 0 {
		t.Errorf("first-round failure billed %+v, want zero", in)
	}
	if in := nonStreamFailureInputs(reject, body); in.InputTokens != 0 {
		t.Errorf("plain-path failure billed %+v, want zero", in)
	}
	// The wrapper must stay transparent to the handler's type switch.
	if _, ok := errors.AsType[*llm.UpstreamError](withPartialUsage(reject, 1, 1, 0)); !ok {
		t.Error("withPartialUsage hid the UpstreamError from errors.As")
	}
}

// TestToolLoop_NonStream_LaterRoundRejection_BillsCompletedRounds is the end to
// end of the same rule on both endpoints: round one runs a tool and reports
// usage, round two is rejected as too long, and the caller pays for round one
// rather than nothing.
func TestToolLoop_NonStream_LaterRoundRejection_BillsCompletedRounds(t *testing.T) {
	tooLong := &llm.UpstreamError{Status: http.StatusBadRequest,
		Message: "This model's maximum context length is 1000 tokens."}
	cases := []struct {
		name  string
		path  string
		body  string
		prov  *scriptedProvider
		calls func(p *scriptedProvider) int
	}{
		{"chat", "/v1/chat/completions",
			`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`,
			&scriptedProvider{
				chatResps: [][]byte{[]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"q\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":400,"completion_tokens":30,"total_tokens":430}}`)},
				chatErrs:  []error{nil, tooLong},
			},
			func(p *scriptedProvider) int { return p.chatCalls }},
		{"responses", "/v1/responses",
			`{"model":"gpt-test","input":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`,
			&scriptedProvider{
				respondResps: [][]byte{[]byte(`{"status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"q\"}"}],"usage":{"input_tokens":400,"output_tokens":30,"total_tokens":430}}`)},
				respondErrs:  []error{nil, tooLong},
			},
			func(p *scriptedProvider) int { return p.respondCalls }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
			srv := newToolLoopServer(t, c.prov, reg)
			tk := mustReserve(t, srv)
			txID := "TX-" + tk.TicketID[:8]
			env, ephemeral := wrapWithTicket(t, srv, []byte(c.body), txID, tk.TicketID, nodeSealRecipient(srv))
			req := httptest.NewRequest(http.MethodPost, c.path, bytes.NewReader(env))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			w := httptest.NewRecorder()
			srv.Handler().ServeHTTP(w, req)

			if calls := c.calls(c.prov); w.Code != http.StatusBadRequest || calls != 2 {
				t.Fatalf("status=%d calls=%d, want 400 after 2 upstream calls", w.Code, calls)
			}
			receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, tk.TicketID)
			if err != nil {
				t.Fatalf("unwrap receipt: %v", err)
			}
			if receipt.ActualInputCount != 400 || receipt.ActualOutputCount != 30 || receipt.AmountCharged == 0 {
				t.Errorf("receipt input=%d output=%d charged=%d, want round one's 400/30 billed",
					receipt.ActualInputCount, receipt.ActualOutputCount, receipt.AmountCharged)
			}
		})
	}
}

// TestBuiltinTools_AtCeiling_NotOffered drives each endpoint with a request
// forwarded at the ceiling that names a built-in tool and a client function
// tool. The upstream must see only the client's tool, and the node must not run
// a tool round even when the model calls the built-in by name anyway. Monitor
// mode keeps the built-in. The predicate's unit test cannot see whether the
// handler calls it.
func TestBuiltinTools_AtCeiling_NotOffered(t *testing.T) {
	long := strings.Repeat("a", 2400)
	clientTool := `{"type":"function","function":{"name":"lookup","parameters":{"type":"object"}}}`
	respClientTool := `{"type":"function","name":"lookup","parameters":{"type":"object"}}`
	// The upstream answers with a call to zs_web_search, which the node must
	// hand back as the model's output rather than dispatch.
	chatCall := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"q\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":600,"completion_tokens":5,"total_tokens":605}}`)
	cases := []struct {
		name    string
		path    string
		body    string
		prov    func() *scriptedProvider
		sent    func(p *scriptedProvider) [][]byte
		enforce bool
	}{
		{"chat non-stream", "/v1/chat/completions",
			`{"model":"gpt-test","messages":[{"role":"user","content":"` + long + `"}],"tools":[{"type":"zs_web_search"},` + clientTool + `]}`,
			func() *scriptedProvider { return &scriptedProvider{chatResps: [][]byte{chatCall, chatCall}} },
			func(p *scriptedProvider) [][]byte { return p.lastChatBodies }, true},
		{"chat stream", "/v1/chat/completions",
			`{"model":"gpt-test","stream":true,"messages":[{"role":"user","content":"` + long + `"}],"tools":[{"type":"zs_web_search"},` + clientTool + `]}`,
			func() *scriptedProvider {
				return &scriptedProvider{chatStreamResps: [][][]byte{{[]byte(`{"choices":[{"index":0,"delta":{"content":"done"},"finish_reason":"stop"}]}`), []byte("[DONE]")}}}
			},
			func(p *scriptedProvider) [][]byte { return p.lastChatBodies }, true},
		{"responses non-stream", "/v1/responses",
			`{"model":"gpt-test","input":"` + long + `","tools":[{"type":"zs_web_search"},` + respClientTool + `]}`,
			func() *scriptedProvider {
				return &scriptedProvider{respondResps: [][]byte{[]byte(`{"id":"r","status":"completed","output":[{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":600,"output_tokens":5,"total_tokens":605}}`)}}
			},
			func(p *scriptedProvider) [][]byte { return p.lastRespBodies }, true},
		{"monitor mode keeps the built-in", "/v1/chat/completions",
			`{"model":"gpt-test","messages":[{"role":"user","content":"` + long + `"}],"tools":[{"type":"zs_web_search"},` + clientTool + `]}`,
			func() *scriptedProvider {
				return &scriptedProvider{chatResps: [][]byte{[]byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":600,"completion_tokens":5,"total_tokens":605}}`)}}
			},
			func(p *scriptedProvider) [][]byte { return p.lastChatBodies }, false},
	}
	for i, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
			prov := c.prov()
			srv := newToolLoopServer(t, prov, reg)
			ticketID := reserveAtCeiling(t, srv, "ceilingtoolloop"+string(rune('a'+i)))
			srv.cfg.Zs.Reserve.EnforceInputBudget = c.enforce
			txID := "txid-ceiling-toolloop"
			env, _ := wrapWithTicket(t, srv, []byte(c.body), txID, ticketID, nodeSealRecipient(srv))
			req := httptest.NewRequest(http.MethodPost, c.path, bytes.NewReader(env))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			srv.Handler().ServeHTTP(httptest.NewRecorder(), req)

			sent := c.sent(prov)
			if len(sent) != 1 {
				t.Fatalf("upstream calls = %d, want 1 (no tool round)", len(sent))
			}
			if !strings.Contains(string(sent[0]), `"lookup"`) {
				t.Errorf("the client's own tool was dropped: %.300s", sent[0])
			}
			if got := strings.Contains(string(sent[0]), `zs_web_search`); got != !c.enforce {
				t.Errorf("zs_web_search offered=%v, want %v: %.300s", got, !c.enforce, sent[0])
			}
		})
	}
}

// TestInputBudget_BoundVersionCompatMatrix is the regression the
// input_bound_version handshake exists to prevent.
//
// Bound v2 is NOT uniformly smaller than v1. It reads an image's true
// dimensions instead of charging v1's flat 2048x2048 fallback, so a small image
// costs LESS under v2 and an image larger than the fallback costs MORE. A node
// that simply measured every body with its newest bound would therefore reject
// correctly-sized requests from older callers whose images happen to be large —
// an outage caused purely by upgrading the node. Measuring with the version the
// caller DECLARED is what makes both generations work against one node.
func TestInputBudget_BoundVersionCompatMatrix(t *testing.T) {
	smallImage := pngDataURLBody(t, 512, 512)   // v2 < v1
	largeImage := pngDataURLBody(t, 4096, 4096) // v2 > v1

	if tokenize.InputTokenBoundV2(smallImage) >= tokenize.InputTokenBound(smallImage) {
		t.Fatal("a 512px image must cost LESS under v2 than v1's fallback")
	}
	if tokenize.InputTokenBoundV2(largeImage) <= tokenize.InputTokenBound(largeImage) {
		t.Fatal("a 4096px image must cost MORE under v2 — otherwise this doesn't exercise the risky direction")
	}

	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.EnforceInputBudget = true
	s.cfg.Zs.Reserve.InputBudgetTolerance = 0

	// Every caller generation sizes its reserve honestly with its own bound; a
	// 9.2 node must admit all of them.
	for _, tc := range []struct {
		name    string
		body    []byte
		version uint8
	}{
		{"v1 caller, small image", smallImage, tokenize.BoundVersion1},
		{"v1 caller, large image", largeImage, tokenize.BoundVersion1},
		{"v2 caller, small image", smallImage, tokenize.BoundVersion2},
		{"v2 caller, large image", largeImage, tokenize.BoundVersion2},
		{"unspecified version defaults to v1", largeImage, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reserved := tokenize.InputTokenBoundVersion(tc.body, tc.version)
			rc := admittedRC(reserved, 50, 0, false)
			rc.admitted.InputBoundVersion = tc.version
			rc.preMutationBound = tokenize.InputTokenBoundVersion(tc.body, rc.admitted.InputBoundVersion)
			if reject, code, _ := s.checkInitialInputBudget(context.Background(), rc); reject {
				t.Errorf("honestly-sized reserve rejected: code=%q reserved=%d measured=%d",
					code, reserved, rc.preMutationBound)
			}
		})
	}

	// The bug this guards: a v1 caller's LARGE-image reserve measured with v2.
	// v2 charges ~4x more for that image, so it would be rejected.
	t.Run("measuring a v1 caller with v2 would reject", func(t *testing.T) {
		reserved := tokenize.InputTokenBound(largeImage)
		rc := admittedRC(reserved, 50, tokenize.InputTokenBoundV2(largeImage), false)
		reject, code, _ := s.checkInitialInputBudget(context.Background(), rc)
		if !reject || code != "input_budget_exceeded" {
			t.Fatalf("expected the mismeasured case to reject (that is why the version is on the wire); got reject=%v code=%q", reject, code)
		}
	})

	// And the real under-declaration it must still catch.
	t.Run("genuine under-declaration still rejects", func(t *testing.T) {
		rc := admittedRC(10, 50, tokenize.InputTokenBoundV2(smallImage), false)
		rc.admitted.InputBoundVersion = tokenize.BoundVersion2
		reject, code, _ := s.checkInitialInputBudget(context.Background(), rc)
		if !reject || code != "input_budget_exceeded" {
			t.Fatalf("under-declared v2 reserve must reject; got reject=%v code=%q", reject, code)
		}
	})
}

// pngDataURLBody builds a request body carrying one PNG of the given size as a
// data URL. Real bytes are needed because v1 and v2 differ only where v2 can
// READ the dimensions out of the header: v1 charges its flat 2048x2048 fallback
// (2805 tokens) for any image the caller didn't annotate, so a small image makes
// v2 smaller and an image above 2048x2048 makes v2 LARGER.
func pngDataURLBody(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.Set(x, y, color.RGBA{uint8(x % 256), uint8(y % 256), 128, 255})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return []byte(`{"model":"m","messages":[{"role":"user","content":[{"type":"image_url",` +
		`"image_url":{"url":"data:image/png;base64,` +
		base64.StdEncoding.EncodeToString(buf.Bytes()) + `"}}]}]}`)
}

// TestValidateReserveRequest_BoundVersion pins the fail-closed behaviour on an
// unimplementable bound version: reject at reserve, not mid-flight after
// payment.
func TestValidateReserveRequest_BoundVersion(t *testing.T) {
	base := func(v uint8) *ticket.ReserveRequest {
		return &ticket.ReserveRequest{
			Model: "m", InputCount: 100, MaxOutputCount: 10,
			ProxyRecipient: "age1test", InputBoundVersion: v,
		}
	}
	for _, v := range []uint8{0, tokenize.BoundVersion1, tokenize.BoundVersion2} {
		if err := validateReserveRequest(base(v), false); err != nil {
			t.Errorf("version %d must be accepted: %v", v, err)
		}
	}
	if err := validateReserveRequest(base(3), false); err == nil {
		t.Error("an unimplemented input_bound_version must be rejected at reserve time")
	}
}
