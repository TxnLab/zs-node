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
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/llm"
)

// The tests here cover the three bindings that tie a sealed request to its
// ticket beyond the admission tag: the reply-to recipient, the requested model,
// and the on-chain payer.

// reserveWithRecipient runs a real reserve declaring the given identity as
// proxy_recipient, WITHOUT registering it for the wrap helpers — so a caller
// can deliberately seal a request whose reply-to is some other key.
func reserveWithRecipient(t *testing.T, s *Server, proxyID *age.X25519Identity) ticket.Ticket {
	t.Helper()
	b, _ := json.Marshal(ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     10,
		MaxOutputCount: 10,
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
	return decodeReserveWith(t, rec, proxyID).Ticket
}

// postSealed seals body with a VALID admission tag but an arbitrary reply-to
// identity, and posts it to path.
func postSealed(t *testing.T, srv *Server, node *age.X25519Identity, path string, body []byte, txID, ticketID string, replyTo *age.X25519Identity) *httptest.ResponseRecorder {
	t.Helper()
	peeked, err := srv.tickets.Peek(ticketID)
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	tag := wire.ComputeAdmissionTag(peeked.Key, ticketID, txID, body)
	env, err := wire.WrapRequestWithIdentity(body, txID, ticketID, tag, replyTo, node.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	return rec
}

// TestAdmission_ReplyTo_Mismatch_402 is the reply-to binding: a request whose
// admission tag is perfectly valid but whose reply_to_public_key is not the
// recipient declared at reserve is refused. Without this, anyone who obtained a
// plaintext inner frame could re-frame the same body and tag to their own
// recipient and recover K_response from the wrapped-key header.
//
// The ticket MUST survive — the check runs before Consume, same invariant the
// admission tag holds.
func TestAdmission_ReplyTo_Mismatch_402(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte(`{"ok":true}`)})

	reserveID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	tk := reserveWithRecipient(t, srv, reserveID)

	attackerID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)

	rec := postSealed(t, srv, node, "/v1/chat/completions", body, "TX-RT", tk.TicketID, attackerID)
	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s; want 402", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "reply_to_mismatch") {
		t.Errorf("want reply_to_mismatch, got: %s", rec.Body.String())
	}
	// Distinct code — a reply-to failure must not be laundered into a tag failure.
	if strings.Contains(rec.Body.String(), "admission_tag_invalid") {
		t.Errorf("reply-to failure reported as admission_tag_invalid: %s", rec.Body.String())
	}
	if _, err := srv.tickets.Peek(tk.TicketID); err != nil {
		t.Errorf("ticket was burned by a failed reply-to check: %v", err)
	}

	// The declared recipient still works afterward.
	ok := postSealed(t, srv, node, "/v1/chat/completions", body, "TX-OK", tk.TicketID, reserveID)
	if ok.Code != http.StatusOK {
		t.Fatalf("legit reply-to status = %d body=%s", ok.Code, ok.Body.String())
	}
}

// TestAgeRecipientOnlyParsesCanonicalForm pins the assumption that lets
// verifyReplyTo compare recipient strings at all: age accepts only the
// canonical lowercase form, so any recipient that reached the ticket store is
// already in the same shape rc.replyTo.String() produces. Should age ever start
// accepting a case variant, this fails and verifyReplyTo needs a real
// normalization step rather than a string compare.
func TestAgeRecipientOnlyParsesCanonicalForm(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	canonical := id.Recipient().String()

	for name, variant := range map[string]string{
		"all upper":  strings.ToUpper(canonical),
		"upper data": "age1" + strings.ToUpper(strings.TrimPrefix(canonical, "age1")),
	} {
		if _, err := age.ParseX25519Recipient(variant); err == nil {
			t.Errorf("%s variant now parses — verifyReplyTo's string compare is no longer sufficient", name)
		}
	}

	r, err := age.ParseX25519Recipient(canonical)
	if err != nil {
		t.Fatalf("canonical form must parse: %v", err)
	}
	if r.String() != canonical {
		t.Errorf("round-trip changed the recipient: %q != %q", r.String(), canonical)
	}
}

// TestVerifyReplyTo_NoStoredRecipient_FailsClosed pins the direction of the
// empty case. ReserveParams.ProxyRecipient is an ordinary optional string, so a
// future ticketStore.Reserve caller that forgets it must produce a visible
// refusal rather than a ticket that silently skips the binding — waving empty
// through is the one change here that no other test would catch.
func TestVerifyReplyTo_NoStoredRecipient_FailsClosed(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	// Everything else about the request is well-formed: only the stored
	// recipient is missing.
	rc := &requestContext{replyTo: id.Recipient()}
	if err := verifyReplyTo(rc, PeekedTicket{}); err == nil {
		t.Fatal("a ticket with no reserve-time recipient was admitted — the reply-to binding is skippable")
	}
}

// A ticket minted with no deployment, by a Reserve site that forgot the field,
// is refused before Consume: served, its receipt would carry no binding and
// every payer would refuse it after the work. The ticket survives, the provider
// is never called, and the refusal is a ticket failure rather than the payer's
// network.
func TestAdmission_UnboundTicketRefusedBeforeConsume(t *testing.T) {
	prov := &fakeProvider{chatResp: []byte(`{"ok":true}`)}
	srv, node := newAdmissionServer(t, 4, prov)

	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	const ticketID = "unbound-ticket"
	p := withReplyIdentity(t, ticketID, ReserveParams{Key: k, Model: "gpt-test", MaxPrice: 1000, InputRate: 1, OutputRate: 1})
	p.Deployment = ticket.DeploymentID{}
	if _, err := srv.tickets.Reserve(ticketID, p); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, _ := wrapWithTicket(t, srv, body, "TX-UNBOUND", ticketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired || !strings.Contains(rec.Body.String(), `"code":"ticket_invalid"`) {
		t.Fatalf("status = %d body=%s; want 402 ticket_invalid", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "no escrow deployment") {
		t.Errorf("want the missing deployment named, got: %s", rec.Body.String())
	}
	if prov.lastChatReq != nil {
		t.Error("an unbound ticket reached the provider")
	}
	if _, err := srv.tickets.Peek(ticketID); err != nil {
		t.Errorf("an unbound ticket was burned: %v", err)
	}
}

// TestReserve_AlwaysRecordsProxyRecipient proves the reserve HANDLER populates
// the recipient, so the fail-closed branch above is unreachable in production
// and no live flow pays for it.
func TestReserve_AlwaysRecordsProxyRecipient(t *testing.T) {
	srv, _ := newAdmissionServer(t, 4, &fakeProvider{})

	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	tk := reserveWithRecipient(t, srv, proxyID)

	peeked, err := srv.tickets.Peek(tk.TicketID)
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	if peeked.ProxyRecipient == "" {
		t.Fatal("reserve left proxyRecipient empty — verifyReplyTo would silently no-op")
	}
	if peeked.ProxyRecipient != proxyID.Recipient().String() {
		t.Errorf("stored recipient = %q, want the canonical declared one", peeked.ProxyRecipient)
	}
}

// TestAdmission_ModelMismatch_ZeroCostReceipt is the model binding: reserving a
// cheap model and asking for another one is refused. The refusal must carry a
// zero-cost receipt so the open escrow settles at zero rather than stranding
// the payer's funds until refund_inactive.
func TestAdmission_ModelMismatch_ZeroCostReceipt(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte(`{"ok":true}`)})
	tk := mustReserve(t, srv) // reserves "gpt-test"

	body := []byte(`{"model":"expensive-model","messages":[{"role":"user","content":"hi"}]}`)
	rec := postSealed(t, srv, node, "/v1/chat/completions", body, "TX-MM", tk.TicketID, replyIdentityFor(tk.TicketID))

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get(wire.ResponseKeyHeader); got == "" {
		t.Error("model_mismatch refusal is not sealed — an admitted request needs a receipt to settle at zero")
	}
}

// TestAdmission_ModelMismatch_NoModel_Rejected — ExtractModel is advisory and
// returns "" for an unparseable or model-less body, so the check must treat
// empty as a mismatch rather than letting it through.
func TestAdmission_ModelMismatch_NoModel_Rejected(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte(`{"ok":true}`)})
	tk := mustReserve(t, srv)

	body := []byte(`{"messages":[{"role":"user","content":"hi"}]}`)
	rec := postSealed(t, srv, node, "/v1/chat/completions", body, "TX-NM", tk.TicketID, replyIdentityFor(tk.TicketID))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
}

// TestAdmission_ModelMismatch_Stream_SealedErrorThenReceiptBeforeDone — a
// streaming mismatch is refused after the SSE headers are already out, so the
// refusal rides a sealed error frame. Two things must hold, and the first is
// what keeps this test from passing on a reverted check: the frame must
// actually carry model_mismatch (a successful stream also ends with
// receipt-then-[DONE], so ordering alone proves nothing). Second, the zero-cost
// receipt must precede [DONE] — consumers terminate on the sentinel and would
// raise MissingReceiptError otherwise.
func TestAdmission_ModelMismatch_Stream_SealedErrorThenReceiptBeforeDone(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte(`{"ok":true}`)})
	tk := mustReserve(t, srv)
	replyTo := replyIdentityFor(tk.TicketID)

	const txID = "TX-MS"
	body := []byte(`{"model":"other","messages":[{"role":"user","content":"hi"}],"stream":true}`)
	rec := postSealed(t, srv, node, "/v1/chat/completions", body, txID, tk.TicketID, replyTo)

	key := unwrapResponseKey(t, rec.Header().Get(wire.ResponseKeyHeader), replyTo)

	frames := parseSSEFrames(t, rec.Body.Bytes())
	receiptIdx, doneIdx, errData := -1, -1, ""
	for i, f := range frames {
		switch {
		case f["event"] == wire.StreamEventReceipt && receiptIdx == -1:
			receiptIdx = i
		case f["event"] == wire.StreamEventMarker && errData == "" && receiptIdx == -1:
			errData = f["data"] // first sealed frame is the error
		}
		if strings.Contains(f["data"], "[DONE]") && doneIdx == -1 {
			doneIdx = i
		}
	}

	if errData == "" {
		t.Fatalf("no sealed error frame: %v", frames)
	}
	errPlain, err := wire.DecryptSSEDataValue([]byte(errData), key, txID, tk.TicketID, 0)
	if err != nil {
		t.Fatalf("decrypt error frame: %v", err)
	}
	if !bytes.Contains(errPlain, []byte("model_mismatch")) {
		t.Errorf("error frame = %s, want code model_mismatch", errPlain)
	}

	if receiptIdx == -1 {
		t.Fatalf("no zs-receipt frame in the stream: %s", rec.Body.String())
	}
	if doneIdx == -1 {
		t.Fatalf("no [DONE] sentinel: %s", rec.Body.String())
	}
	if receiptIdx > doneIdx {
		t.Errorf("receipt at %d follows [DONE] at %d — client would raise MissingReceiptError", receiptIdx, doneIdx)
	}
}

// TestVerifyRequestModel covers the pure check directly, including the
// fail-closed cases the handler tests can't reach cheaply.
func TestVerifyRequestModel(t *testing.T) {
	tests := []struct {
		name        string
		body        string
		ticketModel string
		wantErr     bool
	}{
		{"match", `{"model":"gpt-test"}`, "gpt-test", false},
		{"mismatch", `{"model":"other"}`, "gpt-test", true},
		{"absent", `{"messages":[]}`, "gpt-test", true},
		{"empty string", `{"model":""}`, "gpt-test", true},
		{"unparseable body", `not json`, "gpt-test", true},
		{"case differs", `{"model":"GPT-TEST"}`, "gpt-test", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := verifyRequestModel([]byte(tt.body), tt.ticketModel)
			if (err != nil) != tt.wantErr {
				t.Errorf("verifyRequestModel(%q, %q) err = %v, wantErr = %v", tt.body, tt.ticketModel, err, tt.wantErr)
			}
		})
	}
}

// TestImageGeneration_ModelMismatch_Rejected — the image routes price from the
// ticket too, and their only prior guard was economic (imageCharge > BaseMax),
// which BaseMax was sized from the reserve's model. A swap to a same-or-cheaper
// model slipped through. The reserved model here is "sdxl"; the body asks for
// another, and the refusal must name model_mismatch specifically — reaching
// unknown_image_model instead would mean the binding check never ran.
func TestImageGeneration_ModelMismatch_Rejected(t *testing.T) {
	rate := 0.04
	srv, node := newImageRateAdmissionServer(t, &fakeImageProvider{gen: cannedImages}, &rate, nil)
	tkt := mustReserveImageRate(t, srv, "sdxl", 1, "1024x1024", "", false)

	const txID = "TX-IMG-MM"
	inner := []byte(`{"model":"some-other-model","prompt":"x","n":1,"size":"1024x1024"}`)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, txID, tkt.TicketID, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/images/generations", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", w.Code, w.Body.String())
	}
	// Decrypt and assert the CODE: unknown_image_model is also a sealed 400, so
	// status alone would pass with the binding check reverted.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptBody(w.Body.Bytes(), key, txID, tkt.TicketID)
	if err != nil {
		t.Fatalf("decrypt refusal body: %v", err)
	}
	if !bytes.Contains(plain, []byte("model_mismatch")) {
		t.Errorf("refusal = %s, want code model_mismatch", plain)
	}
}

// TestImageEdit_ModelMismatch_Rejected is the edit-route twin of
// TestImageGeneration_ModelMismatch_Rejected. The two image handlers carry
// separate copies of the binding (the model arrives as a multipart text field
// here, not a JSON key), so covering generation proves nothing about edits.
// Asserting the code matters for the same reason as on the generation route:
// unknown_image_model is also a sealed 400 and sits directly after this gate,
// so status alone would pass with the check reverted.
func TestImageEdit_ModelMismatch_Rejected(t *testing.T) {
	provider := &fakeImageProvider{
		edit: func(context.Context, llm.ImageEditRequest) ([]byte, error) {
			t.Error("provider was reached despite a model mismatch — the operator paid upstream for a request that must be refused")
			return nil, errors.New("unreachable")
		},
	}
	srv, node := newImageEditAdmissionServer(t, provider, 100_000, 200_000)

	n := 1
	tkt := mustReserveImageRate(t, srv, "sdxl", n, "1024x1024", "", true)

	const txID = "TX-EDIT-MM"
	inner, _ := buildEditMultipart(t, "some-other-model", "add a hat", &n, []byte("PNGINPUT"), nil)
	envelope, ephemeral := wrapWithTicket(t, srv, inner, txID, tkt.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/images/edits", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", w.Code, w.Body.String())
	}
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	plain, err := wire.DecryptBody(w.Body.Bytes(), key, txID, tkt.TicketID)
	if err != nil {
		t.Fatalf("decrypt refusal body: %v", err)
	}
	if !bytes.Contains(plain, []byte("model_mismatch")) {
		t.Errorf("refusal = %s, want code model_mismatch", plain)
	}
}

// TestAdmission_ReplyTo_Mismatch_ImageRoutes_402 pins refuseEnvelope at the two
// image admission sites. The reply-to logic itself is covered on the chat route
// above; what this adds is that the image handlers actually CALL the shared
// helper. Delete either call and the binding silently stops running on that
// route with every other test still green — the failure mode the helper's
// "shared by all three admission sites" contract exists to prevent.
func TestAdmission_ReplyTo_Mismatch_ImageRoutes_402(t *testing.T) {
	n := 1
	editInner, _ := buildEditMultipart(t, "sdxl", "add a hat", &n, []byte("PNGINPUT"), nil)
	rate := 0.04

	tests := []struct {
		name   string
		newSrv func(*testing.T) (*Server, *age.X25519Identity)
		path   string
		body   []byte
		edit   bool
	}{
		{
			name: "generations",
			newSrv: func(t *testing.T) (*Server, *age.X25519Identity) {
				return newImageRateAdmissionServer(t, &fakeImageProvider{gen: cannedImages}, &rate, nil)
			},
			path: "/v1/images/generations",
			body: []byte(`{"model":"sdxl","prompt":"x","n":1,"size":"1024x1024"}`),
		},
		{
			name: "edits",
			newSrv: func(t *testing.T) (*Server, *age.X25519Identity) {
				return newImageEditAdmissionServer(t, &fakeImageProvider{}, 100_000, 200_000)
			},
			path: "/v1/images/edits",
			body: editInner,
			edit: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, node := tt.newSrv(t)
			tkt := mustReserveImageRate(t, srv, "sdxl", n, "1024x1024", "", tt.edit)

			attacker, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			rec := postSealed(t, srv, node, tt.path, tt.body, "TX-IMG-RT", tkt.TicketID, attacker)

			if rec.Code != http.StatusPaymentRequired {
				t.Fatalf("status = %d body=%s; want 402", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), "reply_to_mismatch") {
				t.Errorf("want reply_to_mismatch, got: %s", rec.Body.String())
			}
			// Pre-Consume, same invariant the chat route holds.
			if _, err := srv.tickets.Peek(tkt.TicketID); err != nil {
				t.Errorf("ticket was burned by a failed reply-to check: %v", err)
			}
		})
	}
}

// runEscrowChatWithReservedPayer drives a verified-payment chat admission where
// the ticket was reserved for reservedPayer while the on-chain open() names a
// freshly generated one, and reports the HTTP status. When reservedPayer is
// empty the ticket carries no payer at all (non-escrow admission).
func runEscrowChatWithReservedPayer(t *testing.T, escrowAppID uint64, reservedPayer string, sigVerified bool) (int, string) {
	t.Helper()
	const (
		maxPrice    = uint64(700)
		usdcAssetID = uint64(31566704)
	)

	var ticketIDRaw [16]byte
	if _, err := rand.Read(ticketIDRaw[:]); err != nil {
		t.Fatal(err)
	}
	ticketIDB64 := base64.StdEncoding.EncodeToString(ticketIDRaw[:])

	// The payer the on-chain open() names — never the reserved one.
	var onChainPayer types.Address
	_, payerPub, _ := ed25519.GenerateKey(rand.Reader)
	copy(onChainPayer[:], payerPub)

	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, escrowAppID)
	opSigningAddr, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}

	group := buildOpenGroup(t, onChainPayer, opSigningAddr, appAddr,
		escrowAppID, operatorID, nodeID, usdcAssetID, ticketIDRaw[:], maxPrice)
	appCallTxID := crypto.GetTxID(group[1].Txn)
	fakeAlgod.byTxID = map[string]types.SignedTxn{appCallTxID: group[1]}

	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tickets.Reserve(ticketIDB64, withReplyIdentity(t, ticketIDB64, ReserveParams{
		Key:         k,
		MaxPrice:    maxPrice,
		InputRate:   2,
		OutputRate:  5,
		Model:       "gpt-test",
		PayerAddr:   reservedPayer,
		SigVerified: sigVerified,
	})); err != nil {
		t.Fatal(err)
	}

	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	env, _ := wrapWithTicket(t, srv, body, appCallTxID, ticketIDB64, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w.Code, w.Body.String()
}

// TestAdmission_Escrow_PayerMismatch_402 — the ticket was reserved for one
// (signature-proven) payer but the on-chain open() names another. Before this
// check the node compared the app call's payerAddr arg against itself, so the
// payer leg of admission was a no-op.
func TestAdmission_Escrow_PayerMismatch_402(t *testing.T) {
	var reserved types.Address
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	copy(reserved[:], pub)

	code, body := runEscrowChatWithReservedPayer(t, 2001, reserved.String(), true)
	if code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s; want 402", code, body)
	}
	// The refusal is plaintext through any relay: neither payer may ride on it.
	wantRefusalMessage(t, body, "open payer does not match the reserved payer")
}

// TestAdmission_Escrow_UnsignedReserve_PayerNotCompared — an unsigned reserve's
// payer_addr is spoofable, so it must NOT be compared: doing so would let
// anyone pin a ticket to a payer they don't control. Guards the SigVerified
// gate, i.e. that require_payer_sig=false still admits.
func TestAdmission_Escrow_UnsignedReserve_PayerNotCompared(t *testing.T) {
	var reserved types.Address
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	copy(reserved[:], pub)

	code, body := runEscrowChatWithReservedPayer(t, 2002, reserved.String(), false)
	if code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200 — the check must be gated on SigVerified", code, body)
	}
}

// TestAdmission_Escrow_NoReservedPayer_Admits — EscrowAppID-enabled admission
// where the ticket carries no payer at all still works; an empty reserved payer
// means "nothing to compare", not "reject".
func TestAdmission_Escrow_NoReservedPayer_Admits(t *testing.T) {
	code, body := runEscrowChatWithReservedPayer(t, 2003, "", true)
	if code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", code, body)
	}
}

// TestConsumedTicket_CarriesPayerBinding — verifyPaymentGroup compares the
// on-chain open()'s payerAddr against the reserve-verified payer, which it can
// only do if Consume propagates both fields off the entry. A silent drop here
// would turn that comparison back into the no-op it replaced.
func TestConsumedTicket_CarriesPayerBinding(t *testing.T) {
	store := newTicketStore(flatCap(4), 30*time.Second, nil, nil)
	const payer = "PAYERADDRPAYERADDRPAYERADDRPAYERADDRPAYERADDRPAYERADDRAB"

	if _, err := store.Reserve("tid", ReserveParams{
		Model:       "gpt-test",
		PayerAddr:   payer,
		SigVerified: true,
	}); err != nil {
		t.Fatal(err)
	}
	got, err := store.Consume("tid")
	if err != nil {
		t.Fatal(err)
	}
	if got.PayerAddr != payer {
		t.Errorf("PayerAddr = %q, want %q", got.PayerAddr, payer)
	}
	if !got.SigVerified {
		t.Error("SigVerified = false, want true — the payer comparison is gated on it")
	}
}
