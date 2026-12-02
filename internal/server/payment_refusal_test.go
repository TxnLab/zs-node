/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// The payment refusal is plaintext and passes back through any relay, so it
// must not carry the open's txid or the ticket id: either lets the relay look
// the open up on-chain and tie the client's IP to the payer. An algod that
// lags the payer's submit is enough to produce it. Every admission site is
// covered, since each writes its own refusal.
func TestPaymentRefusal_NamesNoIdentifier(t *testing.T) {
	cases := []struct {
		name, path, model string
		body              func(t *testing.T) []byte
	}{
		{"chat", "/v1/chat/completions", "gpt-test",
			func(*testing.T) []byte {
				return []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
			}},
		{"responses", "/v1/responses", "gpt-test",
			func(*testing.T) []byte { return []byte(`{"model":"gpt-test","input":"hi"}`) }},
		{"image generation", "/v1/images/generations", "sdxl",
			func(*testing.T) []byte { return []byte(`{"model":"sdxl","prompt":"a cat","n":1}`) }},
		{"image edit", "/v1/images/edits", "sdxl",
			func(t *testing.T) []byte { return imageEditBody(t, false) }},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, 1060+uint64(i))
			var logs bytes.Buffer
			srv.log = slog.New(slog.NewTextHandler(&logs, nil))
			srv.imageProvider = watchedImages(false)
			declareImageModel(srv)
			p := newEscrowPaidRequest(t, srv, operatorID, nodeID, appAddr, fakeAlgod, tc.model, tc.body(t))
			fakeAlgod.byTxID = nil // the open never reaches this node's pool

			w := p.post(srv, tc.path)

			if w.Code != http.StatusPaymentRequired {
				t.Fatalf("status = %d, want 402 body=%s", w.Code, w.Body.String())
			}
			body := w.Body.String()
			if !strings.Contains(body, `"payment_verification_failed"`) ||
				!strings.Contains(body, "not found in the transaction pool") {
				t.Errorf("body = %s, want payment_verification_failed naming the failure", body)
			}
			for _, id := range identifiersOf(t, p) {
				if strings.Contains(body, id) {
					t.Errorf("402 body carries %q: %s", id, body)
				}
			}
			// The operator still gets the txid to look the open up.
			if !strings.Contains(logs.String(), p.txID) {
				t.Errorf("log lost the txid:\n%s", logs.String())
			}
		})
	}
}

// A found open that names something other than the ticket is rejected by
// escrow.VerifyOpenAppCall, whose detail prints both values. Neither reaches
// the 402, and the log keeps only the field: the detail can name the payer.
func TestPaymentRefusal_OpenMismatchKeepsOnlyTheField(t *testing.T) {
	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, 1070)
	var logs bytes.Buffer
	srv.log = slog.New(slog.NewTextHandler(&logs, nil))
	p := newEscrowPaidRequest(t, srv, operatorID, nodeID, appAddr, fakeAlgod, "gpt-test",
		[]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`))

	// Serve, under the envelope's txid, an open for another ticket and payer.
	var otherTicket [16]byte
	if _, err := rand.Read(otherTicket[:]); err != nil {
		t.Fatal(err)
	}
	var otherPayer types.Address
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	copy(otherPayer[:], pub)
	opSigning, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	other := buildOpenGroup(t, otherPayer, opSigning, appAddr, srv.cfg.Zs.EscrowAppID,
		operatorID, nodeID, 31566704, otherTicket[:], 1_000_000)
	fakeAlgod.byTxID = map[string]types.SignedTxn{p.txID: other[1]}

	w := p.post(srv, "/v1/chat/completions")

	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402 body=%s", w.Code, w.Body.String())
	}
	body := w.Body.String()
	if !strings.Contains(body, "open app call does not match the ticket") {
		t.Errorf("body = %s, want the mismatch named", body)
	}
	if !strings.Contains(logs.String(), "[open.ticketId]") {
		t.Errorf("log does not name the mismatched field:\n%s", logs.String())
	}
	detail := []string{hex.EncodeToString(otherTicket[:]), otherPayer.String()}
	for _, id := range append(identifiersOf(t, p), detail...) {
		if strings.Contains(body, id) {
			t.Errorf("402 body carries %q: %s", id, body)
		}
	}
	// The log keys on the txid and the base64 ticket id by design; nothing else.
	for _, id := range append(identifiersOf(t, p)[2:], detail...) {
		if strings.Contains(logs.String(), id) {
			t.Errorf("log carries %q:\n%s", id, logs.String())
		}
	}
}

// A ticket id that doesn't decode to the contract's 16 bytes is refused before
// the pool is read; the refusal still names only its class, not the id.
func TestPaymentRefusal_MalformedTicketIDNamesOnlyTheClass(t *testing.T) {
	srv, _, _, _, _ := newEscrowServer(t, 1080)
	var short [12]byte
	if _, err := rand.Read(short[:]); err != nil {
		t.Fatal(err)
	}
	ticketID := base64.StdEncoding.EncodeToString(short[:])
	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: 700, InputRate: 2, OutputRate: 5, Model: "gpt-test",
	})); err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, _ := wrapWithTicket(t, srv, body, "TXID", ticketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402 body=%s", w.Code, w.Body.String())
	}
	wantRefusalMessage(t, w.Body.String(), "malformed ticket id")
}

// wantRefusalMessage asserts the 402's message is the class and nothing more,
// so no identifier can ride along with it whichever one a check would name.
func wantRefusalMessage(t *testing.T, body, class string) {
	t.Helper()
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal([]byte(body), &e); err != nil {
		t.Fatalf("decode 402 body %q: %v", body, err)
	}
	if e.Error.Code != "payment_verification_failed" {
		t.Errorf("code = %q, want payment_verification_failed", e.Error.Code)
	}
	if want := "payment verification failed: " + class; e.Error.Message != want {
		t.Errorf("message = %q, want %q", e.Error.Message, want)
	}
}

// identifiersOf lists every form in which p's open could be named: the txid,
// the ticket id as the envelope carries it and as the contract stores it, and
// the payer.
func identifiersOf(t *testing.T, p escrowPaidRequest) []string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(p.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	return []string{p.txID, p.ticketID, hex.EncodeToString(raw), p.payer.String()}
}
