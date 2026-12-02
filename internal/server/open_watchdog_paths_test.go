/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

// escrowPaidRequest is one sealed request admitted through on-chain escrow:
// the open() group is findable in fakeAlgod's pool and the ticket reserved.
type escrowPaidRequest struct {
	env       []byte
	ephemeral *age.X25519Identity
	txID      string
	ticketID  string
	payer     types.Address
}

// newEscrowPaidRequest registers an open() group paying for model with fake
// algod and seals body under the reserved ticket.
func newEscrowPaidRequest(t *testing.T, srv *Server, operatorID, nodeID uint64, appAddr types.Address,
	fakeAlgod *fakeAlgodClient, model string, body []byte) escrowPaidRequest {
	t.Helper()
	const maxPrice uint64 = 1_000_000
	var ticketIDRaw [16]byte
	if _, err := rand.Read(ticketIDRaw[:]); err != nil {
		t.Fatal(err)
	}
	ticketID := base64.StdEncoding.EncodeToString(ticketIDRaw[:])
	var payer types.Address
	_, payerPub, _ := ed25519.GenerateKey(rand.Reader)
	copy(payer[:], payerPub)
	opSigning, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	group := buildOpenGroup(t, payer, opSigning, appAddr, srv.cfg.Zs.EscrowAppID,
		operatorID, nodeID, 31566704, ticketIDRaw[:], maxPrice)
	txID := crypto.GetTxID(group[1].Txn)
	fakeAlgod.byTxID = map[string]types.SignedTxn{txID: group[1]}

	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: maxPrice, BaseMax: maxPrice, InputRate: 2, OutputRate: 5, Model: model,
	})); err != nil {
		t.Fatal(err)
	}
	env, eph := wrapWithTicket(t, srv, body, txID, ticketID, nodeSealRecipient(srv))
	return escrowPaidRequest{env: env, ephemeral: eph, txID: txID, ticketID: ticketID, payer: payer}
}

func (p escrowPaidRequest) post(srv *Server, path string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(p.env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

// replyText decrypts a sealed reply: the buffered body, or every sealed SSE
// frame of a stream (receipt frames reported separately).
func (p escrowPaidRequest) replyText(t *testing.T, w *httptest.ResponseRecorder) (text string, receipts int) {
	t.Helper()
	key, err := wire.UnwrapResponseKey(w.Header().Get(wire.ResponseKeyHeader), p.ephemeral)
	if err != nil {
		t.Fatalf("unwrap response key: %v", err)
	}
	if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/event-stream") {
		pt, err := wire.DecryptBody(w.Body.Bytes(), key, p.txID, p.ticketID)
		if err != nil {
			t.Fatalf("decrypt body: %v", err)
		}
		return string(pt), 0
	}
	var b strings.Builder
	var idx uint64
	for _, f := range parseSSEFrames(t, w.Body.Bytes()) {
		switch f["event"] {
		case "zs":
			b.Write(decryptSSE(t, f["data"], key, p.txID, p.ticketID, idx))
			b.WriteByte('\n')
			idx++
		case "zs-receipt":
			receipts++
			idx++
		}
	}
	return b.String(), receipts
}

const (
	// The raw evaluator error algod stores on a dropped group; the real one
	// names the payer, so tests substitute theirs for PAYER.
	poolDropTemplate = "overspend (account PAYER, data {MicroAlgos:{Raw:100000}}, tried to spend {1000000})"
	paidAnswer       = "the paid-for answer"
	paidImageB64     = "cGFpZC1mb3ItaW1hZ2U="
)

// waitThenReturn is a provider call that finishes only once the request is
// cancelled. With failOnCancel it then fails with the context's error, as a
// real provider does; without, it reports success: the reply that lands in
// the same instant as the watchdog's cancel. Neither may reach the payer as
// work, and neither may take an error path that writes a receipt. Bounded,
// so a path that lost its watchdog fails instead of hanging.
func waitThenReturn(ctx context.Context, out []byte, failOnCancel bool) ([]byte, error) {
	select {
	case <-ctx.Done():
	case <-time.After(5 * time.Second):
		return out, nil
	}
	if failOnCancel {
		return nil, ctx.Err()
	}
	return out, nil
}

type watchedProvider struct {
	*fakeProvider
	failOnCancel bool
}

func (p watchedProvider) ChatCompletion(ctx context.Context, _ []byte) ([]byte, error) {
	return waitThenReturn(ctx, []byte(`{"choices":[{"message":{"content":"`+paidAnswer+`"}}],"usage":{"prompt_tokens":3,"completion_tokens":4}}`), p.failOnCancel)
}

func (p watchedProvider) Response(ctx context.Context, _ []byte) ([]byte, error) {
	return waitThenReturn(ctx, []byte(`{"output":[{"type":"message","content":[{"type":"output_text","text":"`+paidAnswer+`"}]}],"usage":{"input_tokens":3,"output_tokens":4}}`), p.failOnCancel)
}

// A stream that has said nothing yet when the open drops: what streamed
// before a cancel stays with the client, so only the terminal is asserted.
func (watchedProvider) ChatCompletionStream(ctx context.Context, _ []byte, _ llm.FrameEmitter) error {
	_, err := waitThenReturn(ctx, nil, true)
	return err
}

func (watchedProvider) ResponseStream(ctx context.Context, _ []byte, _ llm.FrameEmitter) error {
	_, err := waitThenReturn(ctx, nil, true)
	return err
}

func watchedImages(failOnCancel bool) *fakeImageProvider {
	out := []byte(`{"created":1,"data":[{"b64_json":"` + paidImageB64 + `"}]}`)
	return &fakeImageProvider{
		gen: func(ctx context.Context, _ []byte) ([]byte, error) { return waitThenReturn(ctx, out, failOnCancel) },
		edit: func(ctx context.Context, _ llm.ImageEditRequest) ([]byte, error) {
			return waitThenReturn(ctx, out, failOnCancel)
		},
	}
}

func declareImageModel(srv *Server) {
	srv.cfg.Zs.Models["sdxl"] = config.ModelConfig{
		Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0.5)},
		Image: &config.ImageConfig{
			Backend:  config.ImageBackendComfyUI,
			Rate:     config.Rate(0.1),
			EditRate: config.Rate(0.1),
			MaxN:     4,
			Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
			ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x", EditTemplatePath: "/tmp/y"},
		},
	}
}

func imageEditBody(t *testing.T, stream bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("image", "input.png")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write([]byte{0x89, 'P', 'N', 'G'})
	for k, v := range map[string]string{"model": "sdxl", "prompt": "a cat", "n": "1"} {
		_ = mw.WriteField(k, v)
	}
	if stream {
		_ = mw.WriteField("stream", "true")
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// The pool drops the open() while inference runs, on every path the
// watchdog covers: the payer gets payment_verification_failed and no
// receipt instead of the work. A buffered path answers a sealed 402; a
// stream has already committed its 200 and says it in-band.
func TestOpenWatchdog_PoolDropDuringInferenceWithholdsTheWork(t *testing.T) {
	cases := []struct {
		name   string
		path   string
		model  string
		body   func(t *testing.T) []byte
		stream bool
		work   string
	}{
		{"chat buffered", "/v1/chat/completions", "gpt-test",
			func(*testing.T) []byte {
				return []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
			}, false, paidAnswer},
		{"responses buffered", "/v1/responses", "gpt-test",
			func(*testing.T) []byte { return []byte(`{"model":"gpt-test","input":"hi"}`) }, false, paidAnswer},
		{"chat streamed", "/v1/chat/completions", "gpt-test",
			func(*testing.T) []byte {
				return []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true}`)
			}, true, paidAnswer},
		{"responses streamed", "/v1/responses", "gpt-test",
			func(*testing.T) []byte { return []byte(`{"model":"gpt-test","input":"hi","stream":true}`) }, true, paidAnswer},
		{"image generation buffered", "/v1/images/generations", "sdxl",
			func(*testing.T) []byte { return []byte(`{"model":"sdxl","prompt":"a cat","n":1}`) }, false, paidImageB64},
		{"image generation streamed", "/v1/images/generations", "sdxl",
			func(*testing.T) []byte { return []byte(`{"model":"sdxl","prompt":"a cat","n":1,"stream":true}`) }, true, paidImageB64},
		{"image edit buffered", "/v1/images/edits", "sdxl",
			func(t *testing.T) []byte { return imageEditBody(t, false) }, false, paidImageB64},
		{"image edit streamed", "/v1/images/edits", "sdxl",
			func(t *testing.T) []byte { return imageEditBody(t, true) }, true, paidImageB64},
	}
	for i, tc := range cases {
		for _, failOnCancel := range []bool{false, true} {
			name := tc.name + "/provider succeeds"
			if failOnCancel {
				name = tc.name + "/provider fails"
			}
			t.Run(name, func(t *testing.T) {
				withheldOnPoolDrop(t, 1020+2*uint64(i), tc.path, tc.model, tc.body(t), tc.stream, tc.work, failOnCancel)
			})
		}
	}
}

func withheldOnPoolDrop(t *testing.T, appID uint64, path, model string, body []byte, stream bool, work string, failOnCancel bool) {
	t.Helper()
	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, appID)
	var logs bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	srv.provider = watchedProvider{&fakeProvider{}, failOnCancel}
	srv.imageProvider = watchedImages(failOnCancel)
	declareImageModel(srv)
	fakeAlgod.poolErrorFrom = 2 // admission's lookup passes; the watchdog's first poll sees the drop
	p := newEscrowPaidRequest(t, srv, operatorID, nodeID, appAddr, fakeAlgod, model, body)
	fakeAlgod.poolError = strings.Replace(poolDropTemplate, "PAYER", p.payer.String(), 1)

	w := p.post(srv, path)

	if strings.Contains(logs.String(), p.payer.String()) || strings.Contains(logs.String(), "MicroAlgos") {
		t.Errorf("log carries algod's raw pool-error:\n%s", logs.String())
	}
	wantStatus := http.StatusPaymentRequired
	if stream {
		wantStatus = http.StatusOK
	}
	if w.Code != wantStatus {
		t.Fatalf("status = %d, want %d", w.Code, wantStatus)
	}
	if h := w.Header().Get(wire.ReceiptHeader); h != "" {
		t.Error("refusal carries a receipt header; there is no ticket box to settle against")
	}
	got, receipts := p.replyText(t, w)
	if receipts != 0 {
		t.Errorf("stream carries %d receipt frame(s), want none", receipts)
	}
	if !strings.Contains(got, `"payment_verification_failed"`) || !strings.Contains(got, "open_unconfirmed") {
		t.Errorf("reply = %s, want payment_verification_failed / open_unconfirmed", got)
	}
	if strings.Contains(got, work) {
		t.Errorf("refusal delivered the work: %s", got)
	}
}

// An open() the pool has already dropped answers 200 with pool-error set,
// not 404: admission refuses it at once, before inference. algod's text
// names the payer, which may reach neither the log nor the plaintext 402.
func TestAdmission_Escrow_PoolErrorRefuses(t *testing.T) {
	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, 1010)
	var logs bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	fakeAlgod.poolErrorFrom = 1
	p := newEscrowPaidRequest(t, srv, operatorID, nodeID, appAddr, fakeAlgod, "gpt-test",
		[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`))
	fakeAlgod.poolError = strings.Replace(poolDropTemplate, "PAYER", p.payer.String(), 1)

	w := p.post(srv, "/v1/chat/completions")

	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402 body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "payment_verification_failed") ||
		!strings.Contains(w.Body.String(), "rejected by the transaction pool (overspend)") {
		t.Errorf("body = %s", w.Body.String())
	}
	for where, s := range map[string]string{"402 body": w.Body.String(), "log": logs.String()} {
		if strings.Contains(s, p.payer.String()) || strings.Contains(s, "MicroAlgos") {
			t.Errorf("%s carries algod's raw pool-error: %s", where, s)
		}
	}
	if fp := srv.provider.(*fakeProvider); fp.lastChatReq != nil {
		t.Error("provider was called for a pool-rejected open")
	}
	if n := fakeAlgod.lookups.Load(); n != 1 {
		t.Errorf("pool lookups = %d, want 1 (refuse at once, don't poll out the timeout)", n)
	}
}

// A confirmed round settles it whatever pool-error says: admission admits.
func TestAdmission_Escrow_ConfirmedWinsOverPoolError(t *testing.T) {
	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, 1013)
	fakeAlgod.poolError = poolDropTemplate
	fakeAlgod.poolErrorFrom = 1
	fakeAlgod.confirmedRound = 100
	p := newEscrowPaidRequest(t, srv, operatorID, nodeID, appAddr, fakeAlgod, "gpt-test",
		[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`))

	w := p.post(srv, "/v1/chat/completions")

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 body=%s", w.Code, w.Body.String())
	}
}

// cancelAfterRound serves the scripted round, then cancels the request with
// cause, as a watchdog firing while the round's reply is in hand does.
type cancelAfterRound struct {
	*scriptedProvider
	cancel context.CancelCauseFunc
	cause  error
}

func (p cancelAfterRound) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	out, err := p.scriptedProvider.ChatCompletion(ctx, req)
	p.cancel(p.cause)
	return out, err
}

func (p cancelAfterRound) Response(ctx context.Context, req []byte) ([]byte, error) {
	out, err := p.scriptedProvider.Response(ctx, req)
	p.cancel(p.cause)
	return out, err
}

// A non-streaming tool loop names a round the watchdog cancelled as its own
// outcome, as the streaming loop does, and keeps provider_error for any
// other cancel: a client hanging up is not a dropped open. Both the failed
// provider call and a cancel caught between rounds are covered.
func TestToolMetrics_LoopOutcome_NonStream_OpenUnconfirmed(t *testing.T) {
	const (
		chatToolCall = `{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"a\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`
		respToolCall = `{"status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"a\"}"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`
	)
	cases := []struct {
		name  string
		cause error
		// betweenRounds: the round returns a tool call and the cancel lands
		// before the loop dispatches it; otherwise the provider call fails.
		betweenRounds bool
		want          loopOutcome
	}{
		{"watchdog, failed call", errOpenUnconfirmed, false, outcomeOpenUnconfirmed},
		{"client cancel, failed call", context.Canceled, false, outcomeProviderError},
		{"watchdog, between rounds", errOpenUnconfirmed, true, outcomeOpenUnconfirmed},
		{"client cancel, between rounds", context.Canceled, true, outcomeProviderError},
	}
	for _, tc := range cases {
		for _, kind := range []streamKind{streamChat, streamResponses} {
			t.Run(tc.name+"/"+kindLabel(kind), func(t *testing.T) {
				reg := tools.NewRegistry()
				reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
				ctx, cancel := context.WithCancelCause(t.Context())
				var prov llm.Provider = &scriptedProvider{}
				if tc.betweenRounds {
					prov = cancelAfterRound{&scriptedProvider{
						chatResps:    [][]byte{[]byte(chatToolCall)},
						respondResps: [][]byte{[]byte(respToolCall)},
					}, cancel, tc.cause}
				} else {
					cancel(tc.cause)
				}
				srv := newToolLoopServer(t, prov, reg)
				rc := newRequestContext([]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"input":"q","tools":[{"type":"zs_web_search"}]}`),
					nil, "TX-OPEN", "TKT-OPEN", nil)
				rc.hayaiNames = map[string]prototools.BuiltinToolType{"zs_web_search": "zs_web_search"}

				var err error
				if kind == streamChat {
					_, _, _, err = srv.runToolLoopChatNonStream(ctx, rc)
				} else {
					_, _, _, err = srv.runToolLoopResponsesNonStream(ctx, rc)
				}
				if err == nil {
					t.Fatal("loop succeeded on a cancelled request")
				}
				assertOnlyLoopOutcome(t, srv, tc.want)
			})
		}
	}
}

func newWatchedServer(t *testing.T, appID uint64) (*Server, *fakeAlgodClient, *requestContext) {
	t.Helper()
	srv, _, _, _, fakeAlgod := newEscrowServer(t, appID)
	fakeAlgod.byTxID = map[string]types.SignedTxn{"OPEN-TX": {}} // pending, never confirming
	return srv, fakeAlgod, &requestContext{admitted: &ConsumedTicket{}, txID: "OPEN-TX", ticketID: "TKT"}
}

// Halting the watchdog must leave the request context alone: the reply
// still being delivered reads it, and a cancelled one detaches the receipt.
func TestOpenWatchdog_HaltLeavesTheRequestLive(t *testing.T) {
	srv, _, rc := newWatchedServer(t, 1040)
	ctx := srv.startOpenWatchdog(t.Context(), rc)
	rc.haltOpenWatch()
	if err := ctx.Err(); err != nil {
		t.Fatalf("halting the watchdog cancelled the request: %v", context.Cause(ctx))
	}
}

// The watchdog runs for a request's whole inference, so it polls no faster
// than openWatchdogMinInterval whatever zs.mempool_poll_interval says.
func TestOpenWatchdog_PollsNoFasterThanItsFloor(t *testing.T) {
	srv, fakeAlgod, rc := newWatchedServer(t, 1041)
	srv.cfg.Zs.MempoolPollInterval = time.Millisecond
	srv.startOpenWatchdog(t.Context(), rc)
	time.Sleep(300 * time.Millisecond)
	rc.haltOpenWatch()
	if n := fakeAlgod.lookups.Load(); n > 2 {
		t.Errorf("watchdog polled %d times in 300ms; the floor is %s", n, openWatchdogMinInterval)
	}
}

// With escrow off admission verifies no open, so there is nothing to watch:
// a watchdog polling an unverified txid would 404 and cancel every request.
func TestOpenWatchdog_NotStartedWithoutEscrow(t *testing.T) {
	srv, _, rc := newWatchedServer(t, 1042)
	srv.cfg.Zs.EscrowAppID = 0
	parent := t.Context()
	if ctx := srv.startOpenWatchdog(parent, rc); ctx != parent || rc.haltWatch != nil {
		t.Error("watchdog started for a request admission never verified on-chain")
	}
}

// gatedAlgod holds the watchdog's first lookup until the test releases it.
type gatedAlgod struct {
	*watchdogAlgod
	inFlight chan struct{}
	release  chan models.PendingTransactionInfoResponse
}

func (g *gatedAlgod) PendingTransactionInformation(context.Context, string) (models.PendingTransactionInfoResponse, error) {
	select {
	case g.inFlight <- struct{}{}:
	default:
	}
	return <-g.release, nil
}

// The check before delivering work must wait out a poll already in flight:
// a drop that poll reports belongs in the verdict, not in a cancel landing
// after the work and receipt are written.
func TestOpenWatchdog_VerdictWaitsForAPollInFlight(t *testing.T) {
	srv, _, rc := newWatchedServer(t, 1043)
	g := &gatedAlgod{&watchdogAlgod{}, make(chan struct{}, 1), make(chan models.PendingTransactionInfoResponse)}
	srv.algod = g
	ctx := srv.startOpenWatchdog(t.Context(), rc)
	select {
	case <-g.inFlight:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog never polled")
	}

	verdict := make(chan bool, 1)
	go func() { verdict <- openUnconfirmed(ctx, rc) }()
	time.Sleep(50 * time.Millisecond) // the check is waiting when the drop lands
	select {
	case g.release <- models.PendingTransactionInfoResponse{PoolError: "overspend"}:
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog's poll was abandoned")
	}
	select {
	case v := <-verdict:
		if !v {
			t.Error("verdict missed the drop the in-flight poll reported")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("verdict never returned")
	}
}

// Only a fixed label ever leaves poolErrorCategory: algod's text names the
// payer and their balance, whatever the error is.
func TestPoolErrorCategory_NeverEchoesAlgod(t *testing.T) {
	const payer = "PAYERAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	labels := map[string]bool{"overspend": true, "underflow": true, "asset_missing": true, "txn_dead": true, "other": true}
	for in, want := range map[string]string{
		"overspend (account " + payer + ", data {MicroAlgos:{Raw:1}}, tried to spend {2})": "overspend",
		"underflow on subtracting 5 from sender amount 1":                                  "underflow",
		"asset 31566704 missing from " + payer:                                             "asset_missing",
		"txn dead: round 10 outside of 1--5":                                               "txn_dead",
		"logic eval error: " + payer + " rejected":                                         "other",
		"": "other",
	} {
		got := poolErrorCategory(in)
		if got != want || !labels[got] {
			t.Errorf("poolErrorCategory(%q) = %q, want %q", in, got, want)
		}
	}
}
