/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/tools"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// TestPersistContext verifies the detach mechanism used to keep the durable
// settlement work (receipt sign, settle-group compose, ledger MarkServed)
// alive when the request context has already been cancelled by a client
// disconnect — the case where the operator must still be able to claim via
// settleLapsed.
func TestPersistContext(t *testing.T) {
	// Live ctx: returned unchanged; the no-op cancel must not cancel it.
	live := context.Background()
	got, cancel := persistContext(live)
	if got != live {
		t.Errorf("live ctx should be returned unchanged")
	}
	cancel()
	if got.Err() != nil {
		t.Errorf("live ctx must stay live after the no-op cancel: %v", got.Err())
	}

	// Already-cancelled ctx: detach to a usable, time-bounded context so the
	// durable work can still run.
	cancelled, cancelIt := context.WithCancel(context.Background())
	cancelIt()
	if cancelled.Err() == nil {
		t.Fatal("precondition: ctx should be cancelled")
	}
	det, cancel2 := persistContext(cancelled)
	defer cancel2()
	if det.Err() != nil {
		t.Errorf("detached ctx should be live, got err %v", det.Err())
	}
	if _, ok := det.Deadline(); !ok {
		t.Errorf("detached ctx should carry a deadline (receiptPersistTimeout)")
	}
}

// TestFallbackUsage covers the produced-work estimate used on a client
// disconnect: committed prefill + streamed output-frame count when output was
// produced; (zero, false) when no output, or when the request wasn't admitted.
func TestFallbackUsage(t *testing.T) {
	rc := func(inputTokens, frames uint64) *requestContext {
		return &requestContext{
			admitted:         &ConsumedTicket{InputCount: inputTokens},
			outputFramesSeen: frames,
		}
	}
	// Output produced → estimate (prefill + frame count).
	got, ok := rc(1000, 3).fallbackUsage()
	if !ok {
		t.Fatal("expected estimate when output produced")
	}
	if got.PromptTokens != 1000 || got.CompletionTokens != 3 {
		t.Errorf("estimate = %+v, want in=1000 out=3", got)
	}
	// No output produced → no estimate (refund in full).
	if _, ok := rc(1000, 0).fallbackUsage(); ok {
		t.Error("no output must not produce an estimate")
	}
	// nil admitted → never estimates (e.g. plaintext / non-admitted path).
	if _, ok := (&requestContext{outputFramesSeen: 5}).fallbackUsage(); ok {
		t.Error("nil admitted must not estimate")
	}
}

// TestBillStreamFailure covers the shared billing policy used by BOTH runStream
// and runStreamWithTools (so the tool-loop path is exercised here, not just the
// non-tool e2e): a client disconnect bills the work done, an operator-side
// failure stays zero-cost, a non-transient upstream rejection bills the work
// measured, and an already-accumulated authoritative usage (the tool loop's
// aggUsage) wins over the estimate.
//
// EVERY case must be run with a non-zero `captured` as well as an empty one.
// The earlier version of this table varied ctx and err but pinned captured to
// chatUsage{} on the provider-error rows — which is precisely the tool loop's
// call shape, and precisely why a bug that billed aggUsage on a genuine
// provider failure survived under a comment promising it could not happen. With
// captured zero, "return captured" and "return zero" are the same statement.
func TestBillStreamFailure(t *testing.T) {
	s := &Server{log: discardLogger()}
	rc := func(in, frames uint64) *requestContext {
		return &requestContext{
			ticketID:         "tkt",
			admitted:         &ConsumedTicket{InputCount: in, Model: "m"},
			outputFramesSeen: frames,
		}
	}
	cancelled := func() context.Context {
		c, cancel := context.WithCancel(context.Background())
		cancel()
		return c
	}
	live := context.Background()
	otherErr := errors.New("provider boom")
	// The two upstream statuses the split turns on. 503 is the backend at its
	// admission capacity; 400 is a request the backend read and refused.
	atCapacity := &llm.UpstreamError{Status: 503, Message: "no slots available"}
	badRequest := &llm.UpstreamError{Status: 400, Message: "context_length_exceeded"}
	// aggUsage stands in for the tool loop's measured cross-iteration total.
	agg := chatUsage{PromptTokens: 10, CompletionTokens: 5}

	cases := []struct {
		name            string
		ctx             context.Context
		provErr         error
		rc              *requestContext
		captured        chatUsage
		wantIn, wantOut uint64
	}{
		// Disconnect: bill the work done, whatever caused the stream to end.
		{"disconnect via cancelled ctx + output → estimate", cancelled(), nil, rc(1000, 3), chatUsage{}, 1000, 3},
		{"disconnect via context.Canceled err + output → estimate", live, context.Canceled, rc(1000, 3), chatUsage{}, 1000, 3},
		{"disconnect but captured present (tool-loop aggUsage) → captured wins", cancelled(), nil, rc(1000, 3), agg, 10, 5},
		{"disconnect + no output → zero refund", cancelled(), nil, rc(1000, 0), chatUsage{}, 0, 0},

		// Operator-side: zero, even when real work was measured. The third row
		// is the one the old table was missing, and the bug it would have caught
		// — a capacity refusal at tool-loop iteration 3 billing iterations 1-2.
		{"statusless provider error (live ctx) + output → zero refund", live, otherErr, rc(1000, 3), chatUsage{}, 0, 0},
		{"transient 503 + no captured → zero refund", live, atCapacity, rc(1000, 3), chatUsage{}, 0, 0},
		{"transient 503 + tool-loop aggUsage → zero refund", live, atCapacity, rc(1000, 3), agg, 0, 0},
		{"statusless provider error + tool-loop aggUsage → zero refund", live, otherErr, rc(1000, 3), agg, 0, 0},

		// Non-transient rejection: the request is what failed, so bill the work
		// the model actually reported — but never a synthesized estimate, which
		// is what keeps the plain path (captured empty) at zero.
		{"non-transient 400 + tool-loop aggUsage → bills the measured work", live, badRequest, rc(1000, 3), agg, 10, 5},
		{"non-transient 400 + no captured → zero, never the estimate", live, badRequest, rc(1000, 3), chatUsage{}, 0, 0},

		// No production caller passes a nil error; this pins the defensive shape.
		{"no error, live ctx → zero", live, nil, rc(1000, 3), chatUsage{}, 0, 0},
	}
	for _, c := range cases {
		got := s.billStreamFailure(c.ctx, c.rc, c.provErr, c.captured)
		if got.PromptTokens != c.wantIn || got.CompletionTokens != c.wantOut {
			t.Errorf("%s: got in=%d out=%d, want in=%d out=%d", c.name, got.PromptTokens, got.CompletionTokens, c.wantIn, c.wantOut)
		}
	}
}

// ctxCheckingStore fails MarkServed when the context is already cancelled,
// modelling the SQLite store (which honors ctx — the prod failure was
// "sqlite: MarkServed: context canceled"). The MemoryStore ignores ctx, so it
// alone can't catch a regression where the durable write rides the cancelled
// request ctx.
type ctxCheckingStore struct {
	settlement.Store
}

func (c *ctxCheckingStore) MarkServed(ctx context.Context, e settlement.Entry) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.Store.MarkServed(ctx, e)
}

// TestMaybeAttachReceipt_CancelledContext_StillPersists proves the detached-
// context fix end-to-end on the non-stream path: with an already-cancelled
// request ctx (client gone), the ledger write must still land. Against a
// ctx-honoring store this fails on the pre-fix code (markServed rode the dead
// ctx → refundInactive refunded the payer) and passes once persistContext
// detaches the durable work.
func TestMaybeAttachReceipt_CancelledContext_StillPersists(t *testing.T) {
	store := &ctxCheckingStore{Store: settlement.NewMemoryStore()}
	srv, _, _ := newReceiptTestServer(t, &receiptFakeProvider{})
	srv.settlement = store // escrow stays nil → settle-group is a no-op

	rc := &requestContext{
		ticketID:     "tkt-nonstream-disconnect",
		admitted:     &ConsumedTicket{MaxPrice: 1000, BaseMax: 1000, InputRate: 100, OutputRate: 200, Model: "gpt-test"},
		payerAddr:    "PAYER",
		requestStart: time.Now(),
	}

	cctx, cancel := context.WithCancel(context.Background())
	cancel() // client already disconnected

	w := httptest.NewRecorder()
	srv.maybeAttachReceipt(cctx, w, rc, receiptInputs{InputTokens: 42, OutputTokens: 7})

	if _, err := store.Get(context.Background(), rc.ticketID); err != nil {
		t.Fatalf("ledger entry missing after a cancelled-ctx receipt — detached persist failed: %v", err)
	}
}

// cancelOnIterProvider runs exactly one streaming chat iteration (emitting a
// hidden hayai tool-call round so the loop has a call to execute next), then
// cancels the request context and returns nil — reproducing the narrow window
// the line-352 fix closes: a client that disconnects AFTER a clean iteration
// returns but BEFORE the tool loop's inter-iteration ctx guard runs. The
// embedded scriptedProvider supplies the remaining Provider methods (never
// reached — the loop returns at the guard).
type cancelOnIterProvider struct {
	*scriptedProvider
	cancel context.CancelFunc
}

func (p *cancelOnIterProvider) ChatCompletionStream(ctx context.Context, req []byte, emit llm.FrameEmitter) error {
	if err := p.scriptedProvider.ChatCompletionStream(ctx, req, emit); err != nil {
		return err
	}
	p.cancel() // client goes away in the gap before the inter-iteration guard
	return nil
}

// TestToolLoop_Chat_Stream_InterIterationDisconnect_BillsReceipt is the
// regression for the inter-iteration ctx-guard gap in runStreamWithTools: a
// streaming tool loop whose request ctx is cancelled BETWEEN iterations — after
// a round already produced billable usage — must still emit a receipt billing
// the accumulated work instead of doing a bare return and paying the operator
// $0. Pre-fix that guard returned with no receipt frame at all; post-fix it
// bills via billOnDisconnect and persists on a detached ctx like the provErr
// branch. The "captured aggUsage wins" shape exercised here is the same one
// image generation produces, whose synthetic tokens fold into aggUsage.
func TestToolLoop_Chat_Stream_InterIterationDisconnect_BillsReceipt(t *testing.T) {
	// One hidden tool-call iteration that also carries the upstream usage, so
	// aggUsage is non-zero when the disconnect lands.
	iter0 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"query\":\"x\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}`),
		[]byte(`[DONE]`),
	}

	cctx, cancel := context.WithCancel(context.Background())
	prov := &cancelOnIterProvider{
		scriptedProvider: &scriptedProvider{chatStreamResps: [][][]byte{iter0}},
		cancel:           cancel,
	}
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"ok":true}`})
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env)).WithContext(cctx)
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rr.Code, rr.Body.String())
	}
	// Exactly one upstream iteration ran — the disconnect ends the loop at the
	// guard, before any further round.
	if prov.chatStreamCalls != 1 {
		t.Fatalf("expected exactly 1 upstream iteration before the disconnect, got %d", prov.chatStreamCalls)
	}

	// Locate the sealed receipt frame and count any sealed marker frames before
	// it (its FrameAAD index). The tool round is hidden, so none precede it.
	parsed := parseSSEFrames(t, rr.Body.Bytes())
	receiptIdx, sealedBefore := -1, uint64(0)
	for i, f := range parsed {
		switch f["event"] {
		case wire.StreamEventReceipt:
			receiptIdx = i
		case wire.StreamEventMarker:
			if receiptIdx == -1 {
				sealedBefore++
			}
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("regression: inter-iteration disconnect emitted NO receipt frame (operator would be paid $0): %v", parsed)
	}

	key := unwrapResponseKey(t, rr.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, tk.TicketID, sealedBefore)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// Bills the accumulated upstream usage (8 in / 2 out), not a zero refund.
	if receipt.ActualInputCount != 8 || receipt.ActualOutputCount != 2 {
		t.Errorf("receipt usage = %d in / %d out, want 8 / 2 (accumulated aggUsage)", receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	if receipt.AmountCharged == 0 {
		t.Fatal("regression: inter-iteration disconnect after a billable round charged zero")
	}
}

// TestConsume_CarriesInputTokens locks in the InputTokens plumbing from the
// reserve params through to the ConsumedTicket the request path reads — the
// committed prefill that fallbackUsage bills on a no-usage termination.
func TestConsume_CarriesInputTokens(t *testing.T) {
	store := newTicketStore(
		func(string) int { return 4 },
		30*time.Second,
		func(string) time.Duration { return 30 * time.Second },
		time.Now,
	)
	var k [wire.ResponseKeySize]byte
	if _, err := store.Reserve("tkt-in", ReserveParams{
		Key:        k,
		MaxPrice:   1000,
		BaseMax:    1000,
		InputRate:  100,
		OutputRate: 200,
		InputCount: 4242,
		Model:      "m",
	}); err != nil {
		t.Fatalf("reserve: %v", err)
	}
	ct, err := store.Consume("tkt-in")
	if err != nil {
		t.Fatalf("consume: %v", err)
	}
	if ct.InputCount != 4242 {
		t.Errorf("ConsumedTicket.InputCount = %d, want 4242", ct.InputCount)
	}
}

// TestReceipt_Stream_ClientDisconnect_BillsEstimate is the end-to-end proof of
// the early-disconnect fix: a stream that delivers content frames then ends
// with context.Canceled and NO [DONE] (the shape the proxy produces when it
// cancels the upstream because its client went away) must bill the work done —
// committed prefill + streamed output — instead of a zero-cost refund. Also
// exercises the InputTokens plumbing end-to-end (the receipt's
// ActualInputCount comes from the ticket's committed prefill via
// fallbackUsage).
func TestReceipt_Stream_ClientDisconnect_BillsEstimate(t *testing.T) {
	frames := [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"he"}}]}`),
		[]byte(`{"choices":[{"delta":{"content":"llo"}}]}`),
	}
	// sleepBeforeRest gives the stream a decode window wide enough to round to a
	// non-zero millisecond count. Without it the whole request completes in under
	// half a millisecond, decode_ms rounds to 0 on its own, and the DecodeMs
	// assertion below would pass whether or not the suppression exists.
	fp := &receiptFakeProvider{
		chatFrames:          frames,
		chatStreamErrNoDone: context.Canceled,
		sleepBeforeRest:     15 * time.Millisecond,
	}
	srv, nodeID, signingAddr := newReceiptTestServer(t, fp)

	// Reserve directly with a committed prefill so the input leg is billed.
	const (
		ticketID    = "dGlja2V0LWVzdGltYXRlAA=="
		inputTokens = uint64(1000)
		ceiling     = uint64(1_000_000)
	)
	var k [wire.ResponseKeySize]byte
	for i := range k {
		k[i] = byte(i + 7)
	}
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key:        k,
		MaxPrice:   ceiling,
		BaseMax:    ceiling,
		InputRate:  testInputRateMicroPer1M,
		OutputRate: testOutputRateMicroPer1M,
		InputCount: inputTokens,
		Model:      "gpt-test",
	})); err != nil {
		t.Fatalf("reserve: %v", err)
	}

	const txID = "txid-disconnect"
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, ephemeral := wrapWithTicket(t, srv, body, txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	// Locate the receipt frame and count the sealed data frames preceding it
	// (2 content + 1 synthetic provider_error frame) — that count is the
	// receipt's FrameAAD index.
	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx, sealedBefore := -1, uint64(0)
	for i, f := range parsed {
		switch f["event"] {
		case wire.StreamEventReceipt:
			receiptIdx = i
		case wire.StreamEventMarker:
			if receiptIdx == -1 {
				sealedBefore++
			}
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no %s frame in stream: %v", wire.StreamEventReceipt, parsed)
	}

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, ticketID, sealedBefore)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(plain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// Estimate billed: committed prefill (1000) + streamed output frames (2).
	if receipt.ActualInputCount != inputTokens {
		t.Errorf("ActualInputCount = %d, want %d (committed prefill)", receipt.ActualInputCount, inputTokens)
	}
	if receipt.ActualOutputCount != 2 {
		t.Errorf("ActualOutputCount = %d, want 2 (streamed output frames)", receipt.ActualOutputCount)
	}
	// chargeFor(1000, 2, 100_000, 500_000, 0, ceiling):
	//   in  = ceil(1000 * 100_000 / 1M) = 100
	//   out = ceil(2    * 500_000 / 1M) = 1
	if want := uint64(100 + 1); receipt.AmountCharged != want {
		t.Errorf("AmountCharged = %d, want %d (must NOT be zero on a client disconnect after delivery)", receipt.AmountCharged, want)
	}
	if receipt.AmountCharged == 0 {
		t.Fatal("regression: client disconnect after delivery billed zero")
	}

	// The estimate must not also become an on-chain THROUGHPUT measurement.
	// ActualOutputCount is a streamed-frame count here, so tokens/sec derived from
	// it is meaningless — and settle folds it into the node's AND the operator's
	// tokensPerSecEwma, which payers rank targets by. Worse, a zero EWMA reads as
	// "infinitely fast" in both routing implementations, so a node that reported it
	// would be PROMOTED over honest peers for having disconnected.
	//
	// Asserted end-to-end on purpose: the unit test for this sets usageEstimated by
	// hand on a synthetic requestContext, so it covers buildReceipt but not the
	// producer. Removing the `rc.usageEstimated = true` in resolveStreamUsage left
	// the whole suite green until this existed.
	if receipt.DecodeMs != 0 {
		t.Errorf("DecodeMs = %d, want 0 — a frame-count estimate must not report a decode window", receipt.DecodeMs)
	}
	if tps := receipt.TokensPerSec(); tps != 0 {
		t.Errorf("TokensPerSec() = %d, want 0 — an estimated receipt must contribute nothing to the throughput EWMA", tps)
	}

	// The receipt still verifies under the operator's signing key.
	pub, err := ticket.DecodeAlgorandAddress(signingAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt Verify: %v", err)
	}
}

// flushingFailWriter fails every Write once `after` of them have succeeded.
//
// It EMBEDS *httptest.ResponseRecorder so http.Flusher is promoted, and that is
// the whole reason this type is written out rather than hand-rolled. A response
// writer that isn't a Flusher is refused by newSSEWriter, so runStreamWithTools
// returns at its second guard — before the loop, before any terminal — and the
// run looks exactly like a stream that recorded no outcome at all. A harness
// that gets this wrong measures its own writer, not the loop.
type flushingFailWriter struct {
	*httptest.ResponseRecorder
	after int
	wrote int
	// failed counts refused writes. A dead socket must be written to once and
	// then left alone; without this, swapping the buffered flush's `break` for
	// `continue` is invisible.
	failed int
}

func (f *flushingFailWriter) Write(p []byte) (int, error) {
	if f.wrote >= f.after {
		f.failed++
		return 0, errors.New("write tcp: connection reset by peer")
	}
	f.wrote++
	return f.ResponseRecorder.Write(p)
}

// TestToolLoop_Stream_TrailingFlushWriteFailureStillSettles pins the money on
// the streaming tool loop's two trailing-flush write failures — the Chat
// citations delta and the buffered-frame flush, both on the final iteration.
//
// Both used to `return` the moment a write failed, which jumped over
// emitReceiptOnce. The model had already produced the whole answer and aggUsage
// had already measured it, but no receipt was signed and no ledger row was
// written, so the operator was paid NOTHING and the payer's escrow stranded
// until refundInactive. The metric said `ok` either way, so a dashboard could
// not see it: the only observable difference between a delivered answer and an
// unpaid one was a row that quietly didn't exist.
//
// The write_ok rows are not padding. With them, deleting emitReceiptOnce fails
// every case; without them, a mutation that never writes a ledger row at all
// would look identical to the fix on the failing rows alone.
func TestToolLoop_Stream_TrailingFlushWriteFailureStillSettles(t *testing.T) {
	// Final iteration carries a terminal frame and no content, so it never goes
	// live: the terminal is buffered (exercising the buffered flush) and the
	// citations accumulated by round 1 are emitted as the only content delta
	// (exercising the citations flush).
	frames := func() [][][]byte {
		return [][][]byte{
			chatStreamToolCallIter(`{\"query\":\"a\"}`),
			{
				[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
				[]byte(`[DONE]`),
			},
		}
	}

	tests := []struct {
		name string
		// after is how many writes succeed before the socket dies. 0 kills the
		// citations delta (the first flush); 1 lets it through and kills the
		// buffered flush behind it; a large value is the delivered baseline.
		after int
	}{
		{name: "socket_dies_before_the_citations_delta", after: 0},
		{name: "socket_dies_between_the_two_flushes", after: 1},
		{name: "everything_reaches_the_client", after: 1000},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			stub := &stubToolWithEffects{
				stubTool:  stubTool{typ: "zs_web_search", content: `{"results":[]}`},
				citations: []prototools.CitationEffect{{URL: "https://x.example/a", Title: "A"}},
			}
			reg := tools.NewRegistry()
			reg.Register(stub)
			srv := newToolLoopServer(t, &scriptedProvider{chatStreamResps: frames()}, reg)
			store := settlement.NewMemoryStore()
			srv.settlement = store

			rc := newToolLoopRC(t, "TKT-FLUSH")
			w := &flushingFailWriter{ResponseRecorder: httptest.NewRecorder(), after: tc.after}
			srv.runStreamWithTools(w, t.Context(), rc, streamChat)

			// The durable record, and the whole point: a client that hung up
			// mid-flush must not cost the operator the round.
			entry, err := store.Get(t.Context(), rc.ticketID)
			if err != nil {
				t.Fatalf("no ledger row after a completed tool loop: %v — the operator is paid $0 "+
					"and the payer's escrow strands until refundInactive", err)
			}
			if entry.Status != settlement.StatusServed {
				t.Errorf("ledger status = %q, want %q", entry.Status, settlement.StatusServed)
			}
			if entry.Receipt == nil {
				t.Fatal("ledger row carries no receipt")
			}

			// body_hash must cover exactly what reached the wire, and BOTH
			// directions matter. The proxy recomputes it over the frames IT
			// received and protests on a mismatch, so a frame whose write failed
			// must stay out — and a frame that succeeded must stay in. Asserting
			// only the first half leaves `collectReceiptFrame` deletable on the
			// success branch, which silently drops the citations delta from every
			// delivered Chat turn that has Sources.
			citations := chatCitationsPayload(t, stub.citations)
			switch tc.after {
			case 0:
				// Nothing reached the wire.
				assertBodyHashOver(t, entry.Receipt.BodyHash, nil)
			case 1:
				// Exactly the citations delta did.
				assertBodyHashOver(t, entry.Receipt.BodyHash, [][]byte{citations})
			default:
				// The citations delta plus whatever the round buffered behind
				// it — so at minimum it must no longer match the after=1 hash.
				assertBodyHashDiffers(t, entry.Receipt.BodyHash, [][]byte{citations})
			}

			// Same terminal in every case: the loop really did finish. The
			// label is deliberately unchanged from before the fix — operators
			// alert on these strings — so the ledger row above is the only
			// thing that separates a paid round from an unpaid one.
			assertOnlyLoopOutcome(t, srv, outcomeOK)

			// ExecuteWithEffects, not Execute, is what the loop calls on a tool
			// that emits citations — so lastArgs is the run marker here and
			// execCount stays 0. Without this the fixture could stop after one
			// round and every assertion above would still pass.
			if stub.lastArgs == nil {
				t.Error("the tool never ran, so the fixture never reached the final iteration")
			}
		})
	}
}

// chatCitationsPayload rebuilds the exact frame the loop emits for a set of
// citations, so a body_hash assertion can name the frame rather than only its
// absence. Uses the production marshaller: the claim under test is WHICH frames
// are folded into the hash, not how one is serialized.
func chatCitationsPayload(t *testing.T, cites []prototools.CitationEffect) []byte {
	t.Helper()
	payload, ok, err := prototools.MarshalChatCitationsContentDelta([]prototools.ToolEffect{{Citations: cites}})
	if err != nil || !ok {
		t.Fatalf("MarshalChatCitationsContentDelta: ok=%v err=%v", ok, err)
	}
	return payload
}

func assertBodyHashOver(t *testing.T, got string, frames [][]byte) {
	t.Helper()
	h := wire.BodyHashFromFrames(frames)
	if want := hex.EncodeToString(h[:]); got != want {
		t.Errorf("body_hash = %s, want %s (over %d frame(s)) — the receipt's hash does not describe "+
			"what reached the wire, which is what the proxy protests on", got, want, len(frames))
	}
}

func assertBodyHashDiffers(t *testing.T, got string, frames [][]byte) {
	t.Helper()
	h := wire.BodyHashFromFrames(frames)
	if want := hex.EncodeToString(h[:]); got == want {
		t.Errorf("body_hash = %s covers only %d frame(s) — the frames written after them were "+
			"never collected", got, len(frames))
	}
}

// A dead socket is written to once and then left alone. The buffered flush
// `break`s on the first failure; swapping it for `continue` — the edit a
// reviewer asks for, since the citations flush above it does fall through —
// keeps every assertion in the test above green while the loop hammers a closed
// connection once per remaining frame.
//
// Asserted differentially rather than as an exact count: the failures after the
// flush (receipt frame, [DONE]) are a constant this test has no business
// pinning, but they are the SAME constant for both fixtures. So a buffered round
// of three frames must refuse exactly as many writes as a round of one.
func TestToolLoop_Stream_DeadSocketIsWrittenOncePerFlush(t *testing.T) {
	// FrameUnknown pre-live is what lands in finished.buffered. A client
	// tool-call frame does NOT — it bypasses the buffer and goes straight to
	// the wire — so an unrecognized bookkeeping frame is the padding that
	// actually lengthens the flush without changing the loop's shape.
	// The key must not contain `"zs_` or it trips the hayai-leak warning.
	pad := func(i string) []byte { return []byte(`{"test_pad":"` + i + `"}`) }
	terminal := []byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`)

	run := func(t *testing.T, buffered [][]byte) int {
		t.Helper()
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
		final := append(append([][]byte{}, buffered...), []byte(`[DONE]`))
		prov := &scriptedProvider{chatStreamResps: [][][]byte{
			chatStreamToolCallIter(`{\"query\":\"a\"}`),
			final,
		}}
		srv := newToolLoopServer(t, prov, reg)
		srv.settlement = settlement.NewMemoryStore()

		w := &flushingFailWriter{ResponseRecorder: httptest.NewRecorder(), after: 0}
		srv.runStreamWithTools(w, t.Context(), newToolLoopRC(t, "TKT-DEAD"), streamChat)
		return w.failed
	}

	one := run(t, [][]byte{terminal})
	three := run(t, [][]byte{pad("a"), pad("b"), terminal})

	if one != three {
		t.Errorf("a 3-frame buffered flush refused %d writes vs %d for a 1-frame one — the flush kept "+
			"writing past the first failure instead of stopping", three, one)
	}
	// Non-vacuity: if nothing ever failed, the equality above is trivially true.
	if one == 0 {
		t.Fatal("no write was refused, so this test compared two zeroes")
	}
}

// The hang-up WARN is the operator's ONLY notice that the bytes never landed —
// the stream still terminates as `ok` and the receipt still bills, so nothing
// else in the exposition or the ledger distinguishes a delivered answer from an
// undelivered one. That makes the log line the feature, not decoration, and an
// unasserted log line is a line that can be deleted.
func TestToolLoop_Stream_ClientHangUpAtFlushIsLogged(t *testing.T) {
	var logs bytes.Buffer
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
	prov := &scriptedProvider{chatStreamResps: [][][]byte{
		chatStreamToolCallIter(`{\"query\":\"a\"}`),
		{
			[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
			[]byte(`[DONE]`),
		},
	}}
	srv := newToolLoopServerWithLog(t, prov, reg,
		slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn}))
	srv.settlement = settlement.NewMemoryStore()

	rc := newToolLoopRC(t, "TKT-HANGUP")
	w := &flushingFailWriter{ResponseRecorder: httptest.NewRecorder(), after: 0}
	srv.runStreamWithTools(w, t.Context(), rc, streamChat)

	got := logs.String()
	if !strings.Contains(got, "client went away while flushing the final frames") {
		t.Errorf("no hang-up WARN in the log:\n%s", got)
	}
	// Correlatable, or an operator can't join it to anything. The payer address
	// is deliberately NOT here — ticket_id is the correlation key.
	if !strings.Contains(got, "ticket_id="+rc.ticketID) {
		t.Errorf("the hang-up WARN carries no ticket_id:\n%s", got)
	}
	if strings.Contains(got, "PAYER") {
		t.Errorf("the hang-up WARN leaks the payer address:\n%s", got)
	}
}

// newToolLoopRC builds an admitted requestContext for a streaming chat tool
// loop. Admitted, because emitReceiptOnce is a no-op without a ticket — a
// receipt-path test built on an unadmitted context asserts nothing.
func newToolLoopRC(t *testing.T, ticketID string) *requestContext {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	rc := newRequestContext(
		[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`),
		id.Recipient(), "TX-FLUSH", ticketID, nil)
	rc.admitted = &ConsumedTicket{
		Model: "gpt-test", MaxPrice: 1000, BaseMax: 1000,
		InputCount: 10, MaxOutputCount: 64,
	}
	rc.payerAddr = "PAYER"
	return rc
}
