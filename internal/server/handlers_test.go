/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/oracle"
)

// ---------- fakeProvider ----------

type fakeProvider struct {
	// What to return:
	chatResp      []byte
	chatErr       error
	chatFrames    [][]byte
	chatStreamErr error
	respResp      []byte
	respFrames    [][]byte
	modelsResp    []byte
	modelResp     []byte
	discovered    map[string]llm.DiscoveredModel
	discoveredErr error
	// Recorded inputs:
	lastChatReq   []byte
	lastRespReq   []byte
	lastChatPayer string // llm.PayerScope of the chat call's context
}

var _ llm.Provider = (*fakeProvider)(nil)

func (f *fakeProvider) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	f.lastChatReq = append([]byte(nil), req...)
	f.lastChatPayer = llm.PayerScope(ctx)
	return f.chatResp, f.chatErr
}

func (f *fakeProvider) ChatCompletionStream(ctx context.Context, req []byte, emit llm.FrameEmitter) error {
	f.lastChatReq = append([]byte(nil), req...)
	f.lastChatPayer = llm.PayerScope(ctx)
	for _, frame := range f.chatFrames {
		if err := emit(frame); err != nil {
			return err
		}
	}
	return f.chatStreamErr
}

func (f *fakeProvider) Response(_ context.Context, req []byte) ([]byte, error) {
	f.lastRespReq = append([]byte(nil), req...)
	return f.respResp, nil
}

func (f *fakeProvider) ResponseStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	f.lastRespReq = append([]byte(nil), req...)
	for _, frame := range f.respFrames {
		if err := emit(frame); err != nil {
			return err
		}
	}
	return nil
}

func (f *fakeProvider) ListModels(_ context.Context) ([]byte, error) {
	return f.modelsResp, nil
}

func (f *fakeProvider) GetModel(_ context.Context, _ string) ([]byte, error) {
	return f.modelResp, nil
}

func (f *fakeProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return f.discovered, f.discoveredErr
}

// ---------- Test harness ----------

// newTestServer builds a minimal server for non-prompt-carrying endpoints
// (/healthz, /v1/models, /v1/models/{id}, malformed-envelope rejection).
// Tests that exercise /v1/chat/completions or /v1/responses must use
// newAdmissionServer because every prompt-carrying request is encrypted+
// admitted via a ticket.
func newTestServer(t *testing.T, provider llm.Provider) (*Server, *age.X25519Identity) {
	t.Helper()
	// id is returned for signature compatibility with callers that unwrap a
	// response key; the server itself no longer holds a long-lived identity.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("gen identity: %v", err)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return NewWithOptions(cfg, log, provider, emptyKS, Options{Deployment: testDeployment(t, 1)}), id
}

// wrapRequest builds a request envelope the way the proxy does.
func wrapRequest(t *testing.T, body []byte, txID string, nodeRecipient age.Recipient) ([]byte, *age.X25519Identity) {
	t.Helper()
	ephemeral, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	out, err := wire.WrapRequestWithIdentity(body, txID, "", nil, ephemeral, nodeRecipient)
	if err != nil {
		t.Fatal(err)
	}
	return out, ephemeral
}

func unwrapResponseKey(t *testing.T, b64 string, id age.Identity) [wire.ResponseKeySize]byte {
	t.Helper()
	var key [wire.ResponseKeySize]byte
	wrapped, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	r, err := age.Decrypt(bytes.NewReader(wrapped), id)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	copy(key[:], raw)
	return key
}

// decryptBody opens the ResponseEnvelope sealed by the node under the AAD
// bound to (txID, ticketID). Thin wrapper around wire.DecryptBody for tests.
func decryptBody(t *testing.T, envJSON []byte, key [wire.ResponseKeySize]byte, txID, ticketID string) []byte {
	t.Helper()
	pt, err := wire.DecryptBody(envJSON, key, txID, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

// decryptSSE opens a sealed stream frame bound to (txID, ticketID, frameIndex).
// Thin wrapper around wire.DecryptSSEDataValue for tests.
func decryptSSE(t *testing.T, b64 string, key [wire.ResponseKeySize]byte, txID, ticketID string, frameIndex uint64) []byte {
	t.Helper()
	pt, err := wire.DecryptSSEDataValue([]byte(b64), key, txID, ticketID, frameIndex)
	if err != nil {
		t.Fatal(err)
	}
	return pt
}

// parseSSEFrames splits an SSE response body into its frames. Returns a
// slice of maps keyed by "event" / "data".
func parseSSEFrames(t *testing.T, body []byte) []map[string]string {
	t.Helper()
	var frames []map[string]string
	current := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if line == "" {
			if len(current) > 0 {
				frames = append(frames, current)
				current = map[string]string{}
			}
			continue
		}
		if strings.HasPrefix(line, "event:") {
			current["event"] = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			current["data"] = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		}
	}
	if len(current) > 0 {
		frames = append(frames, current)
	}
	return frames
}

// ---------- Tests ----------

func TestHealthz(t *testing.T) {
	srv, _ := newTestServer(t, &fakeProvider{})
	r := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, r)

	if w.Code != 200 {
		t.Errorf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ok") {
		t.Errorf("body = %s", w.Body.String())
	}
}

// When PrivateListen is configured, /healthz and /metrics must move
// off the public mux entirely so they're only reachable via the
// private listener. This is the "ops endpoints not exposed on the
// public interface" guarantee operators rely on when they front the
// public port with an ingress.
func TestPrivateListener_OpsRoutesSplit(t *testing.T) {
	cfg := &config.Config{
		Server: config.ServerConfig{
			Listen:        "127.0.0.1:0",
			PrivateListen: "127.0.0.1:0",
		},
		Zs: config.HayaiConfig{},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, &fakeProvider{}, emptyKS)

	checks := []struct {
		name    string
		path    string
		handler http.Handler
		want    int
	}{
		{"healthz on private", "/healthz", srv.PrivateHandler(), http.StatusOK},
		{"livez on private", "/livez", srv.PrivateHandler(), http.StatusOK},
		{"metrics on private", "/metrics", srv.PrivateHandler(), http.StatusOK},
		{"healthz off public", "/healthz", srv.Handler(), http.StatusNotFound},
		{"livez off public", "/livez", srv.Handler(), http.StatusNotFound},
		{"metrics off public", "/metrics", srv.Handler(), http.StatusNotFound},
		{"models on public", "/v1/models", srv.Handler(), http.StatusOK},
		{"models off private", "/v1/models", srv.PrivateHandler(), http.StatusNotFound},
	}
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, c.path, nil)
			w := httptest.NewRecorder()
			c.handler.ServeHTTP(w, r)
			if w.Code != c.want {
				t.Errorf("status = %d, want %d, body=%s", w.Code, c.want, w.Body.String())
			}
		})
	}

	// HTTPPrivateServer must materialize when PrivateListen is set so
	// main.go has something to bind. The Addr round-trip catches
	// future refactors that drop the field on the floor.
	priv := srv.HTTPPrivateServer()
	if priv == nil {
		t.Fatal("HTTPPrivateServer returned nil with PrivateListen set")
	}
	if priv.Addr != cfg.Server.PrivateListen {
		t.Errorf("private addr = %q, want %q", priv.Addr, cfg.Server.PrivateListen)
	}

	// Private listener must not advertise CORS — ops routes never serve
	// browsers, and Allow-Origin:* on /metrics would let arbitrary JS
	// exfil the exposition format if the listener ever escaped its
	// loopback default. Public listener still gets CORS for browser
	// dashboards.
	pubReq := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	pubReq.Header.Set("Origin", "https://dashboard.example")
	pubW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(pubW, pubReq)
	// Allow-Origin must be an unconditional "*", never the reflected Origin,
	// and must carry no Allow-Credentials — see writeCORSHeaders. A reflected
	// per-Origin value behind a shared/edge cache serves one site's
	// Allow-Origin to another; "*" is cache-safe for every origin.
	if got := pubW.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("public Allow-Origin = %q, want \"*\" (must not reflect Origin)", got)
	}
	if got := pubW.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("public Allow-Credentials = %q, want empty (illegal with Allow-Origin:*)", got)
	}
	for _, v := range pubW.Header().Values("Vary") {
		if v == "Origin" {
			t.Errorf("public response set Vary: Origin — Allow-Origin no longer varies by Origin")
		}
	}
	// Every header a browser caller must READ has to be exposed, or
	// response.headers.get() returns null in every browser. X-Zs-Relay-Hop is
	// the sharp one: for it, ABSENCE is the signal (SPEC §10), so dropping it
	// from this list does not degrade gracefully — it inverts, and the client
	// charges every relay for every code-less 5xx.
	exposed := pubW.Header().Get("Access-Control-Expose-Headers")
	for _, want := range []string{
		wire.ResponseKeyHeader,
		wire.ReceiptHeader,
		wire.SettleGroupHeader,
		wire.RelayHopHeader,
		wire.ErrorSigHeader,
	} {
		if !strings.Contains(exposed, want) {
			t.Errorf("Access-Control-Expose-Headers = %q, missing %q", exposed, want)
		}
	}

	privReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	privReq.Header.Set("Origin", "https://dashboard.example")
	privW := httptest.NewRecorder()
	srv.PrivateHandler().ServeHTTP(privW, privReq)
	if got := privW.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("private listener leaked CORS Allow-Origin = %q", got)
	}
	if got := privW.Header().Get("Access-Control-Allow-Credentials"); got != "" {
		t.Errorf("private listener leaked CORS Allow-Credentials = %q", got)
	}
}

// Empty PrivateListen colocates ops routes on the public mux — the
// pre-split behavior — so single-port deployments don't break. The
// private mux still exists but stays empty.
func TestPrivateListener_DisabledColocates(t *testing.T) {
	srv, _ := newTestServer(t, &fakeProvider{})
	if srv.HTTPPrivateServer() != nil {
		t.Fatal("HTTPPrivateServer should be nil when PrivateListen is empty")
	}
	for _, path := range []string{"/healthz", "/livez", "/metrics"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Errorf("public %s status = %d, want 200", path, w.Code)
		}
		// Private mux stays empty in this mode.
		w2 := httptest.NewRecorder()
		srv.PrivateHandler().ServeHTTP(w2, r)
		if w2.Code != http.StatusNotFound {
			t.Errorf("private %s status = %d, want 404 (empty private mux)", path, w2.Code)
		}
	}
}

func TestChatCompletions_Envelope_NonStream(t *testing.T) {
	canned := []byte(`{"id":"chatcmpl-enc","choices":[]}`)
	fp := &fakeProvider{chatResp: canned}
	srv, node := newAdmissionServer(t, 4, fp)

	ticket := mustReserve(t, srv)
	innerBody := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, innerBody, "TX42", ticket.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	if got := w.Header().Get("Content-Type"); got != wire.EncryptedContentType {
		t.Errorf("Content-Type = %q", got)
	}
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("missing X-Zs-Response-Key")
	}

	// Provider must have seen the plaintext inner body after hayai
	// envelope decryption. We assert structurally on the client's
	// user turn surviving intact rather than byte-equality with
	// innerBody, since safety_identifier injection may have
	// reshaped the JSON.
	if !bytes.Contains(fp.lastChatReq, []byte(`"role":"user"`)) ||
		!bytes.Contains(fp.lastChatReq, []byte(`"content":"hi"`)) {
		t.Errorf("provider body missing user turn: %s", fp.lastChatReq)
	}

	// Decrypt response and confirm it contains the canned body.
	key := unwrapResponseKey(t, wrappedKey, ephemeral)
	plaintext := decryptBody(t, w.Body.Bytes(), key, "TX42", ticket.TicketID)
	if !bytes.Equal(plaintext, canned) {
		t.Errorf("response = %s, want %s", plaintext, canned)
	}
	// The response envelope carries nothing a forwarding relay could read: no
	// tx_id echo, only the nonce and the ciphertext.
	var env map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if len(env) != 2 || env["nonce"] == nil || env["ciphertext"] == nil {
		t.Errorf("response envelope fields = %v, want exactly nonce+ciphertext", env)
	}
}

func TestChatCompletions_Envelope_Stream(t *testing.T) {
	fp := &fakeProvider{
		chatFrames: [][]byte{
			[]byte(`{"delta":"A"}`),
			[]byte(`{"delta":"B"}`),
			[]byte("[DONE]"),
		},
	}
	srv, node := newAdmissionServer(t, 4, fp)

	ticket := mustReserve(t, srv)
	innerBody := []byte(`{"stream":true,"model":"gpt-test"}`)
	envelope, ephemeral := wrapWithTicket(t, srv, innerBody, "TXSTR", ticket.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "text/event-stream" {
		t.Errorf("Content-Type = %q", got)
	}
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("missing X-Zs-Response-Key on stream")
	}
	key := unwrapResponseKey(t, wrappedKey, ephemeral)

	frames := parseSSEFrames(t, w.Body.Bytes())
	// Expect at least 3 frames (A, B, DONE); a zs-receipt frame may appear
	// before DONE when the server is wired with a settlement store.
	if len(frames) < 3 {
		t.Fatalf("got %d frames, want ≥3: %+v", len(frames), frames)
	}

	// First two frames are hayai-wrapped content.
	if frames[0]["event"] != "zs" {
		t.Errorf("frame[0].event = %q, want hayai", frames[0]["event"])
	}
	gotA := decryptSSE(t, frames[0]["data"], key, "TXSTR", ticket.TicketID, 0)
	if string(gotA) != `{"delta":"A"}` {
		t.Errorf("decrypted frame 0 = %s", gotA)
	}
	gotB := decryptSSE(t, frames[1]["data"], key, "TXSTR", ticket.TicketID, 1)
	if string(gotB) != `{"delta":"B"}` {
		t.Errorf("decrypted frame 1 = %s", gotB)
	}
	// Last frame is always the plaintext [DONE] sentinel.
	last := frames[len(frames)-1]
	if last["event"] != "" {
		t.Errorf("[DONE] frame had event=%q, should be plaintext", last["event"])
	}
	if last["data"] != "[DONE]" {
		t.Errorf("[DONE] frame data = %q", last["data"])
	}
}

func TestChatCompletions_MalformedEnvelope(t *testing.T) {
	srv, _ := newTestServer(t, &fakeProvider{})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		bytes.NewReader([]byte(`{"ciphertext":"!!!","reply_to_public_key":"age1x","algorand_tx_id":"x"}`)))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 400 {
		t.Errorf("status = %d, want 400", w.Code)
	}
	// Error must be OpenAI-shaped plaintext (§10).
	if !strings.Contains(w.Body.String(), `"error"`) {
		t.Errorf("body = %s", w.Body.String())
	}
	if w.Header().Get(wire.ResponseKeyHeader) != "" {
		t.Errorf("error response had X-Zs-Response-Key")
	}
}

// TestChatCompletions_PlaintextAlwaysRejected — non-envelope POSTs to
// prompt-carrying endpoints are rejected unconditionally; there is no
// accept_plaintext knob.
func TestChatCompletions_PlaintextAlwaysRejected(t *testing.T) {
	srv, _ := newTestServer(t, &fakeProvider{})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions",
		bytes.NewReader([]byte(`{}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 400 {
		t.Errorf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), wire.EncryptedContentType) {
		t.Errorf("error body should reference required content-type: %s", w.Body.String())
	}
}

// TestChatCompletions_ProviderError_Sealed — when the provider fails on an
// admitted envelope request, the node returns the OpenAI error sealed back
// to the proxy (§10) along with a zero-cost receipt so escrow can settle.
func TestChatCompletions_ProviderError_Sealed(t *testing.T) {
	fp := &fakeProvider{chatErr: errors.New("upstream down")}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test"}`), "TX-ERR", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 502 {
		t.Errorf("status = %d, want 502", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != wire.EncryptedContentType {
		t.Errorf("Content-Type = %q, want sealed envelope", got)
	}
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("missing X-Zs-Response-Key on sealed error")
	}
	key := unwrapResponseKey(t, wrappedKey, ephemeral)
	plaintext := decryptBody(t, w.Body.Bytes(), key, "TX-ERR", tk.TicketID)
	if !bytes.Contains(plaintext, []byte("upstream down")) {
		t.Errorf("sealed error body = %s", plaintext)
	}
}

// zdrRefusal is the provider-layer refusal the xAI ZDR guard raises.
func zdrRefusal() *llm.ProviderRefusalError {
	return &llm.ProviderRefusalError{
		Status:  http.StatusForbidden,
		Type:    "permission_error",
		Code:    llm.ZeroDataRetentionCode,
		Message: "upstream did not confirm zero data retention",
	}
}

// TestResponses_NonStream_BillsResponsesShapedUsage pins the extractor split in
// runNonStream. The Responses API spells its counts input_tokens / output_tokens,
// which chatUsage carries no tags for — so parsing a native /v1/responses body
// with the chat extractor yields a populated-but-ZEROED usage object (ok=true,
// counts 0) and the request settles at zero for real work. Unlike the streaming
// path there is no fallbackUsage backstop to catch it, so the only signal is the
// receipt. Assert the counts, not just that a receipt exists.
func TestResponses_NonStream_BillsResponsesShapedUsage(t *testing.T) {
	fp := &fakeProvider{respResp: []byte(`{"status":"completed",` +
		`"output":[{"id":"m","type":"message","role":"assistant",` +
		`"content":[{"type":"output_text","text":"hi"}]}],` +
		`"usage":{"input_tokens":8,"output_tokens":6,"total_tokens":14}}`)}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test","input":"hi"}`),
		"TX-RESPUSAGE", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	rh := w.Header().Get(wire.ReceiptHeader)
	if rh == "" {
		t.Fatal("missing X-Zs-Receipt")
	}
	plain, err := wire.OpenSealedHeader(rh, key, "TX-RESPUSAGE", tk.TicketID, wire.SealedHeaderReceipt)
	if err != nil {
		t.Fatalf("open sealed receipt header: %v", err)
	}
	receipt, err := ticket.DecodeReceiptHeader(string(plain))
	if err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if receipt.ActualInputCount != 8 || receipt.ActualOutputCount != 6 {
		t.Errorf("receipt usage = %d in / %d out, want 8 / 6 — the Responses-shaped "+
			"usage was parsed with the chat extractor and zeroed",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	if receipt.AmountCharged == 0 {
		t.Fatal("regression: a non-stream /v1/responses request billed zero for real work")
	}
}

// TestChatCompletions_ZDRRefusal_Sealed — a zero-data-retention refusal on an
// admitted non-stream request returns a sealed 403 with the
// zero_data_retention_required code and a zero-cost receipt (escrow settles
// $0, not a stuck ticket).
func TestChatCompletions_ZDRRefusal_Sealed(t *testing.T) {
	fp := &fakeProvider{chatErr: zdrRefusal()}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test"}`), "TX-ZDR", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", w.Code)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plaintext := decryptBody(t, w.Body.Bytes(), key, "TX-ZDR", tk.TicketID)
	if !bytes.Contains(plaintext, []byte(llm.ZeroDataRetentionCode)) {
		t.Errorf("sealed error body = %s, want code %s", plaintext, llm.ZeroDataRetentionCode)
	}
	rh := w.Header().Get(wire.ReceiptHeader)
	if rh == "" {
		t.Fatal("missing X-Zs-Receipt on refusal (escrow could not settle)")
	}
	plain, err := wire.OpenSealedHeader(rh, key, "TX-ZDR", tk.TicketID, wire.SealedHeaderReceipt)
	if err != nil {
		t.Fatalf("open sealed receipt header: %v", err)
	}
	receipt, err := ticket.DecodeReceiptHeader(string(plain))
	if err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0 (zero-cost refusal)", receipt.AmountCharged)
	}
}

// TestChatCompletions_ZDRRefusal_Stream — a pre-emit ZDR refusal on a streaming
// request seals a typed error frame + a zero-cost receipt frame before [DONE].
func TestChatCompletions_ZDRRefusal_Stream(t *testing.T) {
	// No frames emitted; the stream method returns the refusal pre-emit.
	fp := &fakeProvider{chatStreamErr: zdrRefusal()}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	txID := "TX-ZDRS"
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test","stream":true}`), txID, tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (stream headers already sent)", w.Code)
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx, sealedBefore := -1, uint64(0)
	errFrameData := ""
	for _, f := range parsed {
		switch f["event"] {
		case wire.StreamEventReceipt:
			if receiptIdx == -1 {
				receiptIdx = 1 // sentinel: found
			}
		case wire.StreamEventMarker:
			if receiptIdx == -1 {
				if errFrameData == "" {
					errFrameData = f["data"] // first sealed frame = the error frame
				}
				sealedBefore++
			}
		}
	}
	if errFrameData == "" {
		t.Fatalf("no sealed error frame before receipt: %v", parsed)
	}
	// The error frame must carry the ZDR code.
	errPlain, err := wire.DecryptSSEDataValue([]byte(errFrameData), key, txID, tk.TicketID, 0)
	if err != nil {
		t.Fatalf("decrypt error frame: %v", err)
	}
	if !bytes.Contains(errPlain, []byte(llm.ZeroDataRetentionCode)) {
		t.Errorf("error frame = %s, want code %s", errPlain, llm.ZeroDataRetentionCode)
	}
	// A zero-cost receipt frame must precede [DONE].
	var receiptData string
	for _, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptData = f["data"]
		}
	}
	if receiptData == "" {
		t.Fatal("no zs-receipt frame emitted (operator would be paid $0 with no settle path)")
	}
	rPlain, err := wire.DecryptSSEDataValue([]byte(receiptData), key, txID, tk.TicketID, sealedBefore)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(rPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0 (zero-cost refusal)", receipt.AmountCharged)
	}
}

func TestResponses_Envelope_Stream(t *testing.T) {
	fp := &fakeProvider{
		respFrames: [][]byte{
			[]byte(`{"delta":"X"}`),
			[]byte("[DONE]"),
		},
	}
	srv, node := newAdmissionServer(t, 4, fp)

	ticket := mustReserve(t, srv)
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test","stream":true}`), "TX", ticket.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("missing response key")
	}
	key := unwrapResponseKey(t, wrappedKey, ephemeral)
	frames := parseSSEFrames(t, w.Body.Bytes())
	// Expect at least 2 frames (X, DONE); a zs-receipt may appear before DONE.
	if len(frames) < 2 {
		t.Fatalf("got %d frames, want ≥2", len(frames))
	}
	got := decryptSSE(t, frames[0]["data"], key, "TX", ticket.TicketID, 0)
	if string(got) != `{"delta":"X"}` {
		t.Errorf("decrypted = %s", got)
	}
}

// newServerWithPricedModels is a small helper for the /v1/models tests:
// builds a Server whose advertised catalog is `priced`, with the upstream
// fakeProvider's DiscoveredModels returning `discovered`. providerHealth
// is left nil — the pre-monitor branch in upstreamDiscovered treats the
// fake's DiscoveredModels as authoritative, which is what these tests want.
func newServerWithPricedModels(t *testing.T, priced map[string]config.ModelPricing, defaultPricing *config.ModelPricing, discovered map[string]llm.DiscoveredModel) *Server {
	t.Helper()
	models := make(map[string]config.ModelConfig, len(priced))
	for k, v := range priced {
		models[k] = config.ModelConfig{Pricing: &v}
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:     1,
			OwnerAddr:      "OWNER",
			SigningAddr:    "SIGNING",
			Oracle:         config.OracleConfig{Source: "coingecko"},
			Models:         models,
			DefaultPricing: defaultPricing,
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return New(cfg, log, &fakeProvider{discovered: discovered}, emptyKS)
}

// decodeModelList unmarshals an OpenAI /v1/models response body into a
// (sorted) slice of ids for stable assertion.
func decodeModelListIDs(t *testing.T, body []byte) []string {
	t.Helper()
	var out struct {
		Object string `json:"object"`
		Data   []struct {
			ID      string `json:"id"`
			Object  string `json:"object"`
			Created int64  `json:"created"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode /v1/models response: %v\nbody: %s", err, body)
	}
	if out.Object != "list" {
		t.Errorf("object = %q, want %q", out.Object, "list")
	}
	ids := make([]string, 0, len(out.Data))
	for _, m := range out.Data {
		if m.Object != "model" {
			t.Errorf("entry %q has object %q, want %q", m.ID, m.Object, "model")
		}
		if m.OwnedBy == "" {
			t.Errorf("entry %q missing owned_by", m.ID)
		}
		if m.Created == 0 {
			t.Errorf("entry %q has zero created timestamp", m.ID)
		}
		ids = append(ids, m.ID)
	}
	sort.Strings(ids)
	return ids
}

// TestListModels_PricedSubset: the headline z.ai case. The upstream's
// /v1/models advertises 5 ids; the operator priced none of them — they
// priced 2 different ids that the upstream's /v1/models doesn't list at
// all. /v1/models must return exactly the 2 priced ids.
func TestListModels_PricedSubset(t *testing.T) {
	priced := map[string]config.ModelPricing{
		"glm-4-flash": {InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)},
		"glm-4-airx":  {InputRate: config.Rate(0.20), OutputRate: config.Rate(0.80)},
	}
	upstream := map[string]llm.DiscoveredModel{
		"glm-3-turbo": {},
		"glm-4":       {},
		"glm-4v":      {},
		"glm-4-air":   {},
		"glm-4-long":  {},
	}
	srv := newServerWithPricedModels(t, priced, nil, upstream)

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	got := decodeModelListIDs(t, w.Body.Bytes())
	want := []string{"glm-4-airx", "glm-4-flash"}
	if !slicesEqual(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}
}

// TestListModels_DefaultPricingUnionsDiscovery: with default_pricing set,
// the upstream's discovered ids pick up default rates and join the
// advertised set alongside the explicit-priced ids.
func TestListModels_DefaultPricingUnionsDiscovery(t *testing.T) {
	priced := map[string]config.ModelPricing{
		"my-priced": {InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)},
	}
	def := &config.ModelPricing{InputRate: config.Rate(1.0), OutputRate: config.Rate(2.0)}
	upstream := map[string]llm.DiscoveredModel{
		"upstream-a": {},
		"upstream-b": {},
	}
	srv := newServerWithPricedModels(t, priced, def, upstream)

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	got := decodeModelListIDs(t, w.Body.Bytes())
	want := []string{"my-priced", "upstream-a", "upstream-b"}
	if !slicesEqual(got, want) {
		t.Errorf("ids = %v, want %v", got, want)
	}
}

func TestGetModel_Found(t *testing.T) {
	priced := map[string]config.ModelPricing{
		"my-model": {InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)},
	}
	srv := newServerWithPricedModels(t, priced, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/models/my-model", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		ID      string `json:"id"`
		Object  string `json:"object"`
		Created int64  `json:"created"`
		OwnedBy string `json:"owned_by"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ID != "my-model" || got.Object != "model" || got.OwnedBy == "" || got.Created == 0 {
		t.Errorf("entry = %+v", got)
	}
}

// TestGetModel_SlashedID: model ids carry an embedded slash (e.g.
// "google/gemma-5.2"). The route uses the trailing wildcard {id...} so the
// multi-segment id reaches the handler through the mux; a single-segment {id}
// would 404 at the mux before the handler runs.
func TestGetModel_SlashedID(t *testing.T) {
	priced := map[string]config.ModelPricing{
		"google/gemma-5.2": {InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)},
	}
	srv := newServerWithPricedModels(t, priced, nil, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/models/google/gemma-5.2", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ID != "google/gemma-5.2" {
		t.Errorf("id = %q, want google/gemma-5.2", got.ID)
	}
}

// TestGetModel_NotInPricedSet: an id the upstream advertises but the
// operator hasn't priced must return 404 — never reveal upstream's
// catalog through the per-model endpoint.
func TestGetModel_NotInPricedSet(t *testing.T) {
	priced := map[string]config.ModelPricing{
		"my-model": {InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)},
	}
	upstream := map[string]llm.DiscoveredModel{
		"unpriced-upstream-id": {},
	}
	srv := newServerWithPricedModels(t, priced, nil, upstream)

	req := httptest.NewRequest(http.MethodGet, "/v1/models/unpriced-upstream-id", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 404 {
		t.Errorf("status = %d, want 404; body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "model_not_found") {
		t.Errorf("body should reference model_not_found code; got %s", w.Body.String())
	}
}

func TestDetails_DiscoveredModelsOverlay(t *testing.T) {
	// Provider exposes runtime-discovered metadata for three models;
	// config supplies pricing for two of them plus an explicit
	// context-window override on one. The handler must:
	//   - advertise priced models hydrated from discovery,
	//   - always overlay pricing,
	//   - let config context_window/modalities win on overlap,
	//   - NOT advertise the discovery-only id (no default_pricing → not
	//     reservable, so not advertised — the advertised set tracks the
	//     reservable set).
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"qwen-coder":     {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}, Context: &config.ModelContextConfig{ContextWindow: 8192}},
				"llava-vision":   {Pricing: &config.ModelPricing{InputRate: config.Rate(0.20), OutputRate: config.Rate(0.60)}},
				"unpriced-extra": {Pricing: &config.ModelPricing{}},
			},
		},
	}
	// Drop the placeholder entry — without a default_pricing, validate()
	// would reject it; this handler test doesn't run validate(), but we
	// keep the in-memory config in a shape validate() would accept.
	delete(cfg.Zs.Models, "unpriced-extra")

	fp := &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{
			"qwen-coder": {
				ContextWindow:    131072,
				InputModalities:  []string{"text"},
				OutputModalities: []string{"text"},
			},
			"llava-vision": {
				ContextWindow:    32768,
				InputModalities:  []string{"text", "image"},
				OutputModalities: []string{"text"},
			},
			"discovery-only": {
				ContextWindow:    4096,
				InputModalities:  []string{"text"},
				OutputModalities: []string{"text"},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, fp, emptyKS)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}

	// 1. Config override wins on context window; discovery modalities preserved.
	q := byID["qwen-coder"]
	if q.ContextWindow != 8192 {
		t.Errorf("qwen-coder context_window = %d (want 8192 from config override)", q.ContextWindow)
	}
	if !slicesEqual(q.InputModalities, []string{"text"}) {
		t.Errorf("qwen-coder input_modalities = %v (want from discovery)", q.InputModalities)
	}
	if q.InputRateUSDPer1M != 0.10 || q.OutputRateUSDPer1M != 0.30 {
		t.Errorf("qwen-coder pricing = %v / %v", q.InputRateUSDPer1M, q.OutputRateUSDPer1M)
	}

	// 2. Discovery-only entry (no pricing, no default_pricing) is NOT
	// advertised — the advertised set mirrors the reservable set, and a
	// discovery-only id is not reservable without default_pricing.
	if _, present := byID["discovery-only"]; present {
		t.Errorf("discovery-only should not be advertised (not priced, no default_pricing)")
	}

	// 3. Discovery values flow through when no config override exists.
	v := byID["llava-vision"]
	if v.ContextWindow != 32768 {
		t.Errorf("llava-vision context_window = %d (want discovery's 32768)", v.ContextWindow)
	}
	if !slicesEqual(v.InputModalities, []string{"text", "image"}) {
		t.Errorf("llava-vision input_modalities = %v", v.InputModalities)
	}
}

func TestDetails_FreeModelRatesAreZeroNotOmitted(t *testing.T) {
	// A model priced at $0/$0 advertises real `0` rates — the keys must
	// be present in the JSON (a $0 rate is a meaningful, advertisable
	// value), not elided by omitempty.
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"free-llama": {Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)}},
				"paid-model": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.15), OutputRate: config.Rate(0.60)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := New(cfg, log, &fakeProvider{}, emptyKS)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	byID := make(map[string]inject.OperatorDetailsModel, len(got.Models))
	for _, m := range got.Models {
		byID[m.ID] = m
	}
	if f := byID["free-llama"]; f.InputRateUSDPer1M != 0 || f.OutputRateUSDPer1M != 0 {
		t.Errorf("free-llama = %+v, want zero rates", f)
	}
	if p := byID["paid-model"]; p.InputRateUSDPer1M != 0.15 || p.OutputRateUSDPer1M != 0.60 {
		t.Errorf("paid-model = %+v, want the configured rates", p)
	}
	// The zero-rate keys must actually be on the wire, not omitted.
	body := w.Body.String()
	if !strings.Contains(body, `"input_rate_usd_per_1m":0`) || !strings.Contains(body, `"output_rate_usd_per_1m":0`) {
		t.Errorf("details JSON should include zero rate fields for the free model, got:\n%s", body)
	}
}

func TestDetails_MinChargeAdvertisement(t *testing.T) {
	mkSrv := func(mc config.MinChargeConfig, fo *fakeOracle) *Server {
		cfg := &config.Config{
			Zs: config.HayaiConfig{
				OperatorID:  1,
				OwnerAddr:   "OWNER",
				SigningAddr: "SIGNING",
				Oracle:      config.OracleConfig{Source: "coingecko"},
				MinCharge:   mc,
				Models: map[string]config.ModelConfig{
					"paid-model": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.15), OutputRate: config.Rate(0.60)}},
				},
			},
		}
		log := slog.New(slog.NewTextHandler(io.Discard, nil))
		emptyKS, _ := keystore.New(context.Background())
		return NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{Oracle: fo})
	}
	fetch := func(srv *Server) inject.OperatorDetails {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != 200 {
			t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
		}
		var got inject.OperatorDetails
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		return got
	}

	t.Run("defaults: token component only", func(t *testing.T) {
		got := fetch(mkSrv(config.MinChargeConfig{OutputTokens: 1000}, newFakeOracle(0.20)))
		if got.MinChargeOutputTokens != 1000 {
			t.Errorf("MinChargeOutputTokens = %d, want 1000", got.MinChargeOutputTokens)
		}
		if got.MinChargeAlgoTxns != 0 {
			t.Errorf("MinChargeAlgoTxns = %d, want 0 (component disabled)", got.MinChargeAlgoTxns)
		}
		if got.MinChargeMicroUSDC != 0 {
			t.Errorf("MinChargeMicroUSDC = %d, want 0 (µALGO component disabled)", got.MinChargeMicroUSDC)
		}
	})

	t.Run("algo component enabled, healthy oracle", func(t *testing.T) {
		// 9 × 1000 µALGO at $0.18/ALGO → ceil(9 * 1000 * 0.18) = 1620 microUSDC.
		got := fetch(mkSrv(config.MinChargeConfig{OutputTokens: 1000, AlgoTxns: 9}, newFakeOracle(0.18)))
		if got.MinChargeOutputTokens != 1000 {
			t.Errorf("MinChargeOutputTokens = %d, want 1000", got.MinChargeOutputTokens)
		}
		if got.MinChargeAlgoTxns != 9 {
			t.Errorf("MinChargeAlgoTxns = %d, want 9", got.MinChargeAlgoTxns)
		}
		if got.MinChargeMicroUSDC != 1620 {
			t.Errorf("MinChargeMicroUSDC = %d, want 1620 (the µALGO component only — not max with the token component)", got.MinChargeMicroUSDC)
		}
		// The quote rides the ALGO pair alone: an Algorand node sends no
		// sol_usd pair.
		if !got.OracleHealthy || got.AlgoUSDPrice != 0.18 || got.AlgoUSDAt.IsZero() || got.SOLUSDPrice != 0 || !got.SOLUSDAt.IsZero() {
			t.Errorf("healthy oracle: oracle_healthy %v, algo_usd_price %v at %v, sol_usd_price %v at %v; want true, 0.18 at its time, none",
				got.OracleHealthy, got.AlgoUSDPrice, got.AlgoUSDAt, got.SOLUSDPrice, got.SOLUSDAt)
		}
	})

	t.Run("algo component enabled, oracle stale", func(t *testing.T) {
		fo := newFakeOracle(0.18)
		fo.setErr(oracle.ErrStale)
		got := fetch(mkSrv(config.MinChargeConfig{OutputTokens: 1000, AlgoTxns: 9}, fo))
		// Config count still advertised; the current USD value is 0 (oracle unhealthy).
		if got.MinChargeAlgoTxns != 9 {
			t.Errorf("MinChargeAlgoTxns = %d, want 9", got.MinChargeAlgoTxns)
		}
		if got.MinChargeMicroUSDC != 0 {
			t.Errorf("MinChargeMicroUSDC = %d, want 0 when the oracle is stale", got.MinChargeMicroUSDC)
		}
		// The last quote still shows, for dashboards.
		if got.OracleHealthy || got.AlgoUSDPrice != 0.18 || got.AlgoUSDAt.IsZero() || got.SOLUSDPrice != 0 {
			t.Errorf("stale oracle: oracle_healthy %v, algo_usd_price %v at %v, sol_usd_price %v; want false, 0.18 at its time, 0",
				got.OracleHealthy, got.AlgoUSDPrice, got.AlgoUSDAt, got.SOLUSDPrice)
		}
	})

	t.Run("oracle never populated", func(t *testing.T) {
		fo := newFakeOracle(0.18)
		fo.setErr(oracle.ErrNotYetPopulated)
		got := fetch(mkSrv(config.MinChargeConfig{OutputTokens: 1000, AlgoTxns: 9}, fo))
		if got.OracleHealthy || got.AlgoUSDPrice != 0 || !got.AlgoUSDAt.IsZero() || got.MinChargeMicroUSDC != 0 {
			t.Errorf("never populated: oracle_healthy %v, algo_usd_price %v at %v, min_charge_microusdc %d; want false, none, 0",
				got.OracleHealthy, got.AlgoUSDPrice, got.AlgoUSDAt, got.MinChargeMicroUSDC)
		}
	})
}

// TestDetails_ConfigHash asserts the discovery endpoint advertises the
// operator-policy fingerprint and that it matches cfg.PolicyHash() (the value
// the server computes once at construction).
func TestDetails_ConfigHash(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"paid-model": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.15), OutputRate: config.Rate(0.60)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{})

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var got inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.ConfigHash == "" {
		t.Fatal("config_hash absent from details response")
	}
	if !strings.HasPrefix(got.ConfigHash, "sha256:") {
		t.Errorf("config_hash = %q, want sha256: prefix", got.ConfigHash)
	}
	if want := cfg.PolicyHash(); got.ConfigHash != want {
		t.Errorf("config_hash = %q, want %q (== cfg.PolicyHash())", got.ConfigHash, want)
	}
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- stream_options.include_usage injection ---

// chatCompletionsStream drives the chat-completions streaming path through
// the envelope+admission flow and returns the client-visible SSE frames
// (with sealed `event: zs` content frames decrypted in-place under the
// "data" key, [DONE] passed through, zs-receipt skipped) plus the
// plaintext body the fake provider saw after envelope decryption.
func chatCompletionsStream(t *testing.T, body string, frames [][]byte) ([]map[string]string, []byte) {
	t.Helper()
	fp := &fakeProvider{chatFrames: frames}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(body), "TX-USAGE", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	if wrappedKey == "" {
		t.Fatal("missing X-Zs-Response-Key on stream")
	}
	key := unwrapResponseKey(t, wrappedKey, ephemeral)

	raw := parseSSEFrames(t, w.Body.Bytes())
	out := make([]map[string]string, 0, len(raw))
	var idx uint64
	for _, f := range raw {
		switch f["event"] {
		case wire.StreamEventReceipt:
			idx++
			continue
		case wire.StreamEventMarker:
			pt := decryptSSE(t, f["data"], key, "TX-USAGE", tk.TicketID, idx)
			idx++
			out = append(out, map[string]string{"data": string(pt)})
		default:
			// Plaintext frame ([DONE]).
			out = append(out, map[string]string{"data": f["data"]})
		}
	}
	return out, fp.lastChatReq
}

func TestChatStream_InjectsIncludeUsageWhenAbsent(t *testing.T) {
	usageFrame := []byte(`{"choices":[],"usage":{"prompt_tokens":42,"completion_tokens":7,"total_tokens":49}}`)
	frames, provReq := chatCompletionsStream(t,
		`{"stream":true,"model":"gpt-test"}`,
		[][]byte{
			[]byte(`{"choices":[{"delta":{"content":"Hi"}}]}`),
			usageFrame,
			[]byte("[DONE]"),
		},
	)

	var got map[string]any
	if err := json.Unmarshal(provReq, &got); err != nil {
		t.Fatalf("unmarshal provider body: %v", err)
	}
	so, ok := got["stream_options"].(map[string]any)
	if !ok {
		t.Fatalf("provider body missing stream_options: %s", provReq)
	}
	if so["include_usage"] != true {
		t.Errorf("include_usage = %v, want true", so["include_usage"])
	}

	// Client-visible stream must NOT include the usage-only chunk — the
	// node strips it because the client didn't ask for it.
	if len(frames) != 2 {
		t.Fatalf("got %d frames, want 2 (content + [DONE]): %+v", len(frames), frames)
	}
	if frames[0]["data"] != `{"choices":[{"delta":{"content":"Hi"}}]}` {
		t.Errorf("frame[0].data = %q", frames[0]["data"])
	}
	if frames[1]["data"] != "[DONE]" {
		t.Errorf("frame[1].data = %q, want [DONE]", frames[1]["data"])
	}
}

func TestChatStream_RespectsClientIncludeUsageTrue(t *testing.T) {
	usageFrame := []byte(`{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2,"total_tokens":3}}`)
	frames, provReq := chatCompletionsStream(t,
		`{"stream":true,"model":"gpt-test","stream_options":{"include_usage":true}}`,
		[][]byte{
			[]byte(`{"choices":[{"delta":{"content":"Hi"}}]}`),
			usageFrame,
			[]byte("[DONE]"),
		},
	)

	// stream_options.include_usage must be preserved when the client
	// already set it. We assert structurally on the invariant that
	// matters, not byte equality.
	var probe struct {
		StreamOptions struct {
			IncludeUsage *bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(provReq, &probe); err != nil {
		t.Fatalf("unmarshal provider body: %v — body=%s", err, provReq)
	}
	if probe.StreamOptions.IncludeUsage == nil || !*probe.StreamOptions.IncludeUsage {
		t.Errorf("client include_usage:true was not preserved: %s", provReq)
	}

	// Client gets the usage frame — they asked for it.
	if len(frames) != 3 {
		t.Fatalf("got %d frames, want 3 (content + usage + [DONE]): %+v", len(frames), frames)
	}
	if !strings.Contains(frames[1]["data"], `"prompt_tokens":1`) {
		t.Errorf("usage frame missing: %q", frames[1]["data"])
	}
}

func TestChatStream_RespectsClientIncludeUsageFalse(t *testing.T) {
	_, provReq := chatCompletionsStream(t,
		`{"stream":true,"model":"gpt-test","stream_options":{"include_usage":false}}`,
		[][]byte{
			[]byte(`{"choices":[{"delta":{"content":"Hi"}}]}`),
			[]byte("[DONE]"),
		},
	)

	// Client explicitly opted out — the node must not override that
	// specific field, even though it injects other things (standard
	// context) into the body.
	var probe struct {
		StreamOptions struct {
			IncludeUsage *bool `json:"include_usage"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal(provReq, &probe); err != nil {
		t.Fatalf("unmarshal provider body: %v — body=%s", err, provReq)
	}
	if probe.StreamOptions.IncludeUsage == nil || *probe.StreamOptions.IncludeUsage {
		t.Errorf("client include_usage:false was overridden: %s", provReq)
	}
}

func TestChatNonStream_DoesNotInject(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{}`)}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, _ := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test","messages":[]}`), "TX-NS", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	if bytes.Contains(fp.lastChatReq, []byte("stream_options")) {
		t.Errorf("non-stream request was mutated: %s", fp.lastChatReq)
	}
}

func TestResponsesStream_DoesNotInject(t *testing.T) {
	fp := &fakeProvider{respFrames: [][]byte{[]byte(`{"type":"response.created"}`), []byte("[DONE]")}}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, _ := wrapWithTicket(t, srv, []byte(`{"stream":true,"model":"gpt-test","input":"hi"}`), "TX-RS", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	// /v1/responses doesn't take stream_options; the node must not inject.
	if bytes.Contains(fp.lastRespReq, []byte("stream_options")) {
		t.Errorf("/v1/responses body was mutated: %s", fp.lastRespReq)
	}
}

// TestChatStream_AlwaysInjectsUsageChunk asserts the node unconditionally
// forces stream_options.include_usage on a streaming chat request. There is no
// operator opt-out (the knob was removed): the node bills streaming work from
// the usage chunk and the startup probe already refuses to boot against a
// backend that can't report it, so injection is always on.
func TestChatStream_AlwaysInjectsUsageChunk(t *testing.T) {
	fp := &fakeProvider{chatFrames: [][]byte{
		[]byte(`{"choices":[{"delta":{"content":"Hi"}}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}`),
		[]byte("[DONE]"),
	}}
	srv, node := newAdmissionServer(t, 4, fp)

	tk := mustReserve(t, srv)
	envelope, _ := wrapWithTicket(t, srv, []byte(`{"stream":true,"model":"gpt-test"}`), "TX-INJ", tk.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != 200 {
		t.Fatalf("status = %d, body=%s", w.Code, w.Body.String())
	}
	if !bytes.Contains(fp.lastChatReq, []byte("stream_options")) {
		t.Errorf("stream_options.include_usage was not injected: %s", fp.lastChatReq)
	}
}

func TestExtractUsageChunk(t *testing.T) {
	cases := []struct {
		name        string
		frame       string
		wantOK      bool
		wantChoices bool // wantChoicesEmpty: true => standalone usage-only chunk (droppable)
		wantIn      uint64
		wantOut     uint64
		wantCached  uint64
	}{
		// OpenAI shape: standalone usage-only chunk with empty choices.
		{"usage only", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`, true, true, 10, 5, 0},
		{"with cached_tokens", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":7}}}`, true, true, 10, 5, 7},
		{"empty prompt_tokens_details", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{}}}`, true, true, 10, 5, 0},
		// GLM/z.ai shape: usage bundled onto the final content chunk
		// (non-empty choices + finish_reason). Must be captured, but NOT
		// reported as a droppable usage-only chunk.
		{"glm combined final chunk", `{"choices":[{"index":0,"finish_reason":"stop","delta":{"role":"assistant","content":""}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`, true, false, 10, 5, 0},
		{"glm combined with cached", `{"choices":[{"finish_reason":"stop","delta":{}}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_tokens_details":{"cached_tokens":7}}}`, true, false, 10, 5, 7},
		// DeepSeek shape: cache-read count at the top level
		// (prompt_cache_hit_tokens), not under prompt_tokens_details.
		// CachedTokens() normalizes it to the canonical cached count.
		{"deepseek cache hit", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_cache_hit_tokens":7,"prompt_cache_miss_tokens":3}}`, true, true, 10, 5, 7},
		{"deepseek zero cache hit", `{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15,"prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":10}}`, true, true, 10, 5, 0},
		// Mid-stream content chunk that happens to carry a partial usage
		// object but no finish_reason — must be rejected (don't bill interim).
		{"content chunk", `{"choices":[{"delta":{"content":"x"}}]}`, false, false, 0, 0, 0},
		{"content with usage, no finish - not terminal", `{"choices":[{"delta":{"content":"x"}}],"usage":{"prompt_tokens":1}}`, false, false, 0, 0, 0},
		{"no usage, no choices", `{}`, false, false, 0, 0, 0},
		{"garbage", `not-json`, false, false, 0, 0, 0},
	}
	for _, c := range cases {
		got, choicesEmpty, ok := extractUsageChunk([]byte(c.frame))
		if ok != c.wantOK {
			t.Errorf("%s: ok = %v, want %v", c.name, ok, c.wantOK)
			continue
		}
		if !ok {
			continue
		}
		if choicesEmpty != c.wantChoices {
			t.Errorf("%s: choicesEmpty = %v, want %v", c.name, choicesEmpty, c.wantChoices)
		}
		if got.PromptTokens != c.wantIn || got.CompletionTokens != c.wantOut {
			t.Errorf("%s: usage = %+v, want in=%d out=%d", c.name, got, c.wantIn, c.wantOut)
		}
		if got.CachedTokens() != c.wantCached {
			t.Errorf("%s: cached = %d, want %d", c.name, got.CachedTokens(), c.wantCached)
		}
	}
}

// TestInferenceBody_TooLarge_413 covers the MaxInferenceBodyBytes cap on the
// JSON-envelope inference routes. Each handler buffers the whole body via
// io.ReadAll before any admission check, so without the MaxBytesReader an
// anonymous, direct-to-node caller could drive the process toward OOM. An
// over-limit body must be rejected with 413 body_too_large before the envelope
// unwrap. The handlers are called directly so the cap is exercised ahead of the
// provider / ticket logic (which the 413 short-circuits).
func TestInferenceBody_TooLarge_413(t *testing.T) {
	huge := bytes.Repeat([]byte("A"), MaxInferenceBodyBytes+1)

	run := func(t *testing.T, invoke func(s *Server, rec *httptest.ResponseRecorder, r *http.Request)) {
		t.Helper()
		s, _ := newTestServer(t, &fakeProvider{})
		s.imageProvider = &fakeImageProvider{gen: cannedImages}
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(huge))
		rec := httptest.NewRecorder()
		invoke(s, rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413; body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "body_too_large") {
			t.Errorf("expected body_too_large, got %s", rec.Body.String())
		}
	}

	t.Run("chat_completions", func(t *testing.T) {
		run(t, func(s *Server, rec *httptest.ResponseRecorder, r *http.Request) {
			s.handleStreamable(rec, r, streamChat)
		})
	})
	t.Run("responses", func(t *testing.T) {
		run(t, func(s *Server, rec *httptest.ResponseRecorder, r *http.Request) {
			s.handleStreamable(rec, r, streamResponses)
		})
	})
	t.Run("image_generations", func(t *testing.T) {
		run(t, func(s *Server, rec *httptest.ResponseRecorder, r *http.Request) {
			s.handleImageGeneration(rec, r)
		})
	})
}
