/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

func newTailTestWriter(t *testing.T) (*sseWriter, *httptest.ResponseRecorder) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := wire.NewResponseSealer(id.Recipient(), "TX-TAIL", "TKT-TAIL")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	sse, err := newSSEWriter(rec, sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}
	sse.writeHeaders()
	return sse, rec
}

// SPEC §5.3: the receipt's body_hash covers only the frames before it, so a
// sealed frame after the receipt is content nobody priced.
func TestSSEWriter_WritesNothingAfterTheReceipt(t *testing.T) {
	sse, rec := newTailTestWriter(t)
	if err := sse.writeFrame([]byte("content")); err != nil {
		t.Fatal(err)
	}
	if err := sse.writeReceiptFrame([]byte("receipt")); err != nil {
		t.Fatal(err)
	}
	if err := sse.writeFrame([]byte("late")); err != nil {
		t.Fatalf("writeFrame after the receipt: %v", err)
	}
	if err := sse.writeSettleGroupFrame("group"); err != nil {
		t.Fatalf("writeSettleGroupFrame after the receipt: %v", err)
	}
	if err := sse.writeReceiptFrame([]byte("receipt again")); err != nil {
		t.Fatalf("second writeReceiptFrame: %v", err)
	}
	if err := sse.writeDone(); err != nil {
		t.Fatal(err)
	}
	if err := sse.writeDone(); err != nil {
		t.Fatal(err)
	}

	frames := parseSSEFrames(t, rec.Body.Bytes())
	var got []string
	for _, f := range frames {
		if f["data"] == "[DONE]" {
			got = append(got, "[DONE]")
		} else {
			got = append(got, f["event"])
		}
	}
	want := []string{wire.StreamEventMarker, wire.StreamEventReceipt, "[DONE]"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("frames = %v, want %v", got, want)
	}
}

// A stream with no receipt (not ticket-admitted) still ends at [DONE].
func TestSSEWriter_WritesNothingAfterDone(t *testing.T) {
	sse, rec := newTailTestWriter(t)
	if err := sse.writeDone(); err != nil {
		t.Fatal(err)
	}
	if err := sse.writeFrame([]byte("late")); err != nil {
		t.Fatalf("writeFrame after [DONE]: %v", err)
	}
	if err := sse.writeReceiptFrame([]byte("receipt")); err != nil {
		t.Fatalf("writeReceiptFrame after [DONE]: %v", err)
	}
	if body := rec.Body.String(); !strings.HasSuffix(body, "data: [DONE]\n\n") || strings.Count(body, "event: ") != 0 {
		t.Fatalf("body = %q, want only [DONE]", body)
	}
}

// runTailStream drives one ticket-admitted chat stream and returns the frames
// on the wire: the event name of each sealed frame, or [DONE].
func runTailStream(t *testing.T, fp *receiptFakeProvider) []string {
	t.Helper()
	srv, nodeID, _ := newReceiptTestServer(t, fp)
	ticketID, _, _ := reserveSlot(t, srv)
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	env, _ := wrapWithTicket(t, srv, body, "txid-tail", ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got []string
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		if f["data"] == "[DONE]" {
			got = append(got, "[DONE]")
		} else {
			got = append(got, f["event"])
		}
	}
	return got
}

// The upstream's [DONE] is where the receipt goes out, so anything the
// upstream sends after it reaches the node after the receipt.
func TestRunStream_FramesAfterUpstreamDoneAreNotWritten(t *testing.T) {
	got := runTailStream(t, &receiptFakeProvider{
		chatFrames: [][]byte{
			[]byte(`{"choices":[{"delta":{"content":"hi"}}]}`),
			[]byte("[DONE]"),
			[]byte(`{"choices":[{"delta":{"content":"late"}}]}`),
		},
		chatTruncateNoDone: true,
	})
	want := []string{wire.StreamEventMarker, wire.StreamEventReceipt, "[DONE]"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("frames = %v, want %v", got, want)
	}
}

// A provider error after the upstream's [DONE] writes no error frame and no
// second [DONE].
func TestRunStream_ErrorAfterUpstreamDoneIsNotWritten(t *testing.T) {
	got := runTailStream(t, &receiptFakeProvider{
		chatFrames: [][]byte{[]byte(`{"choices":[{"delta":{"content":"hi"}}]}`)},
		streamErr:  errors.New("upstream reset after [DONE]"),
	})
	want := []string{wire.StreamEventMarker, wire.StreamEventReceipt, "[DONE]"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("frames = %v, want %v", got, want)
	}
}

// errAfterLastDoneProvider fails its last scripted stream after the [DONE].
type errAfterLastDoneProvider struct {
	*scriptedProvider
	lastErr error
}

func (p *errAfterLastDoneProvider) ChatCompletionStream(ctx context.Context, req []byte, emit llm.FrameEmitter) error {
	i := p.chatStreamCalls
	if err := p.scriptedProvider.ChatCompletionStream(ctx, req, emit); err != nil {
		return err
	}
	if i == len(p.chatStreamResps)-1 {
		return p.lastErr
	}
	return nil
}

func (p *errAfterLastDoneProvider) ResponseStream(ctx context.Context, req []byte, emit llm.FrameEmitter) error {
	i := p.respStreamCalls
	if err := p.scriptedProvider.ResponseStream(ctx, req, emit); err != nil {
		return err
	}
	if i == len(p.respStreamResps)-1 {
		return p.lastErr
	}
	return nil
}

// tailFrames decrypts a tool-loop stream: its plaintext frames, its receipt,
// and how many [DONE] sentinels it carried, failing on anything after one.
func tailFrames(t *testing.T, w *httptest.ResponseRecorder, ephemeral *age.X25519Identity, txID, ticketID string) (plain string, receipt *ticket.UsageReceipt, dones int) {
	t.Helper()
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var idx uint64
	var frames []string
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		if dones > 0 {
			t.Errorf("frame after [DONE]: %v", f)
		}
		switch f["event"] {
		case wire.StreamEventMarker, wire.StreamEventReceipt:
			pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, ticketID, idx)
			idx++
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if f["event"] == wire.StreamEventReceipt {
				receipt = &ticket.UsageReceipt{}
				if err := json.Unmarshal(pt, receipt); err != nil {
					t.Fatal(err)
				}
			} else {
				frames = append(frames, string(pt))
			}
		default:
			if f["data"] == "[DONE]" {
				dones++
			}
		}
	}
	return strings.Join(frames, "\n"), receipt, dones
}

// The Responses twin: a final round that reaches response.completed, with no
// [DONE], and then fails is a delivered answer too.
func TestToolLoop_Responses_ErrorAfterFinalTerminalKeepsTheRound(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)
	toolRound := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}]}}`),
	}
	finalRound := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"the full answer"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":20,"output_tokens":10,"total_tokens":30},"output":[]}}`),
	}
	prov := &errAfterLastDoneProvider{
		scriptedProvider: &scriptedProvider{respStreamResps: [][][]byte{toolRound, finalRound}},
		lastErr:          errors.New("http2: stream reset after response.completed"),
	}
	srv := newToolLoopServer(t, prov, reg)
	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	plain, receipt, dones := tailFrames(t, w, ephemeral, txID, tk.TicketID)
	if !strings.Contains(plain, "the full answer") || strings.Contains(plain, "provider_error") {
		t.Errorf("want the answer and no error frame, got:\n%s", plain)
	}
	if receipt == nil || receipt.AmountCharged == 0 || receipt.ActualOutputCount == 0 {
		t.Errorf("receipt = %+v, want the delivered rounds billed", receipt)
	}
	if dones != 0 {
		t.Errorf("[DONE] count = %d, want 0: the upstream sent none", dones)
	}
}

// failingWriter fails every write once armed.
type failingWriter struct {
	*httptest.ResponseRecorder
	fail bool
}

func (f *failingWriter) Write(b []byte) (int, error) {
	if f.fail {
		return 0, errors.New("write failed")
	}
	return f.ResponseRecorder.Write(b)
}

// A receipt write that fails may have reached the client in part, so the
// stream is closed all the same.
func TestSSEWriter_FailedReceiptWriteClosesTheStream(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := wire.NewResponseSealer(id.Recipient(), "TX-TAIL", "TKT-TAIL")
	if err != nil {
		t.Fatal(err)
	}
	fw := &failingWriter{ResponseRecorder: httptest.NewRecorder()}
	sse, err := newSSEWriter(fw, sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}
	sse.writeHeaders()
	fw.fail = true
	if err := sse.writeReceiptFrame([]byte("receipt")); err == nil {
		t.Fatal("writeReceiptFrame on a failing writer returned nil")
	}
	fw.fail = false
	before := fw.Body.Len()
	_ = sse.writeFrame([]byte("late"))
	_ = sse.writeReceiptFrame([]byte("receipt again"))
	if fw.Body.Len() != before {
		t.Fatalf("wrote %q after a failed receipt", fw.Body.String()[before:])
	}
}

// The tool loop's twin of TestRunStream_ErrorAfterUpstreamDoneIsNotWritten:
// a final round that reaches its [DONE] and then fails is a delivered answer,
// billed, with no error frame.
func TestToolLoop_ErrorAfterFinalDoneKeepsTheRound(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)
	toolRound := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}`),
		[]byte(`[DONE]`),
	}
	finalRound := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"the full answer"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":10,"total_tokens":30}}`),
		[]byte(`[DONE]`),
	}
	prov := &errAfterLastDoneProvider{
		scriptedProvider: &scriptedProvider{chatStreamResps: [][][]byte{toolRound, finalRound}},
		lastErr:          errors.New("http2: stream reset after [DONE]"),
	}
	srv := newToolLoopServer(t, prov, reg)
	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var (
		idx       uint64
		plain     []string
		receipt   *ticket.UsageReceipt
		dones     int
		afterDone bool
	)
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		if afterDone {
			t.Errorf("frame after [DONE]: %v", f)
		}
		switch f["event"] {
		case wire.StreamEventMarker, wire.StreamEventReceipt:
			pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, tk.TicketID, idx)
			idx++
			if err != nil {
				t.Fatalf("decrypt: %v", err)
			}
			if f["event"] == wire.StreamEventReceipt {
				receipt = &ticket.UsageReceipt{}
				if err := json.Unmarshal(pt, receipt); err != nil {
					t.Fatal(err)
				}
			} else {
				plain = append(plain, string(pt))
			}
		default:
			if f["data"] == "[DONE]" {
				dones++
				afterDone = true
			}
		}
	}
	all := strings.Join(plain, "\n")
	if !strings.Contains(all, "the full answer") || strings.Contains(all, "provider_error") {
		t.Errorf("want the answer and no error frame, got:\n%s", all)
	}
	if receipt == nil || receipt.AmountCharged == 0 || receipt.ActualOutputCount == 0 {
		t.Errorf("receipt = %+v, want the delivered rounds billed", receipt)
	}
	if dones != 1 {
		t.Errorf("[DONE] count = %d, want 1", dones)
	}
}
