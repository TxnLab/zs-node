/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
)

// newAdmissionServer is like newReserveServer but also returns the node's
// age identity so tests can build wrapped request envelopes against it.
func newAdmissionServer(t *testing.T, maxActive int, provider *fakeProvider) (*Server, *age.X25519Identity) {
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
			MaxActiveTickets: maxActive,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)
	return NewWithOptions(cfg, log, provider, ks, Options{Oracle: newFakeOracle(testAlgoUSD), Ephemeral: newSealOnlyEphemeral(id), Deployment: testDeployment(t, 1), AnswerSigner: ks}), id
}

// testReplyIdentities maps ticket_id → the age identity whose recipient the
// reserve declared as proxy_recipient.
//
// The node enforces that a sealed request's reply_to_public_key is that same
// identity (verifyReplyTo), so the wrap helpers must reuse it rather than
// minting a fresh one — the same invariant the proxy and client hold in
// production, where one reserve-time identity unwraps both
// wrapped_response_key and X-Zs-Response-Key. Every reserve helper that yields
// a ticket for a sealed request registers here.
var testReplyIdentities sync.Map // ticket_id → *age.X25519Identity

func registerReplyIdentity(ticketID string, id *age.X25519Identity) {
	testReplyIdentities.Store(ticketID, id)
}

// replyIdentityFor returns the reserve-time identity for a ticket, or nil when
// the ticket wasn't minted through a reserve helper.
func replyIdentityFor(ticketID string) *age.X25519Identity {
	v, ok := testReplyIdentities.Load(ticketID)
	if !ok {
		return nil
	}
	return v.(*age.X25519Identity)
}

// withReplyIdentity fills ReserveParams.ProxyRecipient with a fresh identity and
// registers it for the wrap helpers, so a ticket minted straight through
// ticketStore.Reserve can still clear verifyReplyTo — which fails closed on an
// entry carrying no reserve-time recipient.
//
// Every hand-built ticket that goes on to POST a sealed request must go through
// this; a bare ticketStore.Reserve is fine only for tests that never reach
// admission (tickets_test.go, drain_test.go).
func withReplyIdentity(t *testing.T, ticketID string, p ReserveParams) ReserveParams {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	p.ProxyRecipient = id.Recipient().String()
	registerReplyIdentity(ticketID, id)
	// handleReserve refuses an unbound reserve, so every ticket it issues is
	// bound; a hand-built one is too, and its receipt with it.
	if p.Deployment.IsZero() {
		p.Deployment = testDeployment(t, 1)
	}
	return p
}

func mustReserve(t *testing.T, s *Server) ticket.Ticket {
	t.Helper()
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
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
	tk := decodeReserveWith(t, rec, proxyID).Ticket
	registerReplyIdentity(tk.TicketID, proxyID)
	return tk
}

// wrapWithTicket is like wrapRequest but sets the envelope's
// ticket_id and computes the admission tag from the ticket's
// K_response (peeked from srv's ticket store). Used in happy-path
// admission tests. Tests that deliberately exercise tag failures
// (missing, wrong key, tampered body) call wrapWithTicketTagBytes
// with a hand-built tag or nil.
func wrapWithTicket(t *testing.T, srv *Server, body []byte, txID, ticketID string, nodeRecipient age.Recipient) ([]byte, *age.X25519Identity) {
	t.Helper()
	peeked, err := srv.tickets.Peek(ticketID)
	if err != nil {
		t.Fatalf("peek ticket for admission tag: %v", err)
	}
	tag := wire.ComputeAdmissionTag(peeked.Key, ticketID, txID, body)
	return wrapWithTicketTagBytes(t, body, txID, ticketID, tag, nodeRecipient)
}

// wrapWithTicketTagBytes builds an envelope with an arbitrary
// admission tag — pass nil to omit, any 32-byte slice to test
// specific failure modes.
func wrapWithTicketTagBytes(t *testing.T, body []byte, txID, ticketID string, admissionTag []byte, nodeRecipient age.Recipient) ([]byte, *age.X25519Identity) {
	t.Helper()
	ephemeral := replyIdentityFor(ticketID)
	if ephemeral == nil {
		// Falling back to a fresh identity here would seal to a reply-to the
		// ticket never declared, so the node would answer reply_to_mismatch and
		// whatever this test was actually asserting would be masked by it. Fail
		// with the real cause instead.
		t.Fatalf("ticket %q has no registered reply-to identity: mint it with a reserve helper, "+
			"or build ReserveParams via withReplyIdentity", ticketID)
	}
	out, err := wire.WrapRequestWithIdentity(body, txID, ticketID, admissionTag, ephemeral, nodeRecipient)
	if err != nil {
		t.Fatal(err)
	}
	return out, ephemeral
}

func TestAdmission_HappyPath_CommitKMatchesSealedKey(t *testing.T) {
	canned := []byte(`{"id":"chatcmpl-adm","choices":[]}`)
	fp := &fakeProvider{chatResp: canned}
	srv, node := newAdmissionServer(t, 4, fp)

	ticket := mustReserve(t, srv)

	innerBody := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, innerBody, "TX-ADM", ticket.TicketID, node.Recipient())

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	// The response key the proxy recovers must hash to ticket.CommitK — this
	// is the entire point of the pre-commit at reserve time.
	wrappedKey := w.Header().Get(wire.ResponseKeyHeader)
	key, err := wire.UnwrapResponseKey(wrappedKey, ephemeral)
	if err != nil {
		t.Fatal(err)
	}
	gotCommit := sha256.Sum256(key[:])
	if base64.StdEncoding.EncodeToString(gotCommit[:]) != ticket.CommitK {
		t.Fatal("sealed response key does not match commit_k — pre-commit broken")
	}

	// Body must AAD-open under (tx_id, ticket_id) — this is the AAD wire
	// change actually exercising the non-empty ticket case.
	pt, err := wire.DecryptBody(w.Body.Bytes(), key, "TX-ADM", ticket.TicketID)
	if err != nil {
		t.Fatalf("DecryptBody: %v", err)
	}
	if !bytes.Equal(pt, canned) {
		t.Errorf("decrypted body = %s, want %s", pt, canned)
	}

	// Slot released after inflight — ticket store must be empty.
	if got := srv.tickets.Active(); got != 0 {
		t.Errorf("tickets.Active() = %d, want 0 after release", got)
	}
}

func TestAdmission_MissingTicket_Rejected(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte("{}")})

	// Wrap with no ticket_id.
	envelope, _ := wrapRequest(t, []byte(`{"model":"gpt-test"}`), "TX", node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d, want 402", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ticket_required") {
		t.Errorf("missing ticket_required error: %s", w.Body.String())
	}
}

// A relay that forwards one request twice gets a signed answer to the second
// that no payer takes for the node's refusal of the first, whether the first is
// still being served or long done.
func TestAdmission_RepeatedRequestIsTicketUsed(t *testing.T) {
	for _, running := range []bool{true, false} {
		for _, path := range []string{"/v1/chat/completions", "/v1/responses", "/v1/images/generations", "/v1/images/edits"} {
			srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte(`{}`)})
			srv.imageProvider = &fakeImageProvider{}
			reserved := mustReserve(t, srv)
			envelope, _ := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test"}`), "TX1", reserved.TicketID, node.Recipient())
			if _, err := srv.tickets.Consume(reserved.TicketID); err != nil {
				t.Fatal(err)
			}
			if !running {
				srv.tickets.Release(reserved.TicketID)
			}
			req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(envelope))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusPaymentRequired || errorCode(t, rec) != "ticket_used" {
				t.Errorf("%s, first still running = %v: = %d %s, want 402 ticket_used", path, running, rec.Code, rec.Body)
			}
			if rec.Header().Get(wire.ErrorSigHeader) == "" {
				t.Errorf("%s, first still running = %v: unsigned", path, running)
			}
		}
	}
}

func TestAdmission_ReplayedTicket_Rejected(t *testing.T) {
	// Second request with the same ticket_id must fail (single-use).
	fp := &fakeProvider{chatResp: []byte(`{}`)}
	srv, node := newAdmissionServer(t, 4, fp)
	ticket := mustReserve(t, srv)

	innerBody := []byte(`{"model":"gpt-test"}`)
	envelope1, _ := wrapWithTicket(t, srv, innerBody, "TX1", ticket.TicketID, node.Recipient())
	req1 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope1))
	req1.Header.Set("Content-Type", wire.EncryptedContentType)
	rec1 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("first request status = %d body=%s", rec1.Code, rec1.Body.String())
	}

	// Second request can't Peek K_response from the store — the ticket
	// is already released — so build the envelope directly with any
	// 32-byte tag. The handler's Peek will fail with ticket_used
	// before the tag ever gets checked.
	bogusTag := bytes.Repeat([]byte{0xFF}, wire.AdmissionTagSize)
	envelope2, _ := wrapWithTicketTagBytes(t, innerBody, "TX2", ticket.TicketID, bogusTag, node.Recipient())
	req2 := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope2))
	req2.Header.Set("Content-Type", wire.EncryptedContentType)
	rec2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec2, req2)

	if rec2.Code != http.StatusPaymentRequired || errorCode(t, rec2) != "ticket_used" {
		t.Errorf("replay = %d %s, want 402 ticket_used", rec2.Code, rec2.Body)
	}
}

// TestAdmission_PlaintextRejected — plaintext POSTs to prompt-carrying
// endpoints are rejected unconditionally; there is no admission bypass.
func TestAdmission_PlaintextRejected(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{"ok":true}`)}
	srv, _ := newAdmissionServer(t, 4, fp)

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte(`{"model":"gpt-test"}`)))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), wire.EncryptedContentType) {
		t.Errorf("error body should reference required content-type: %s", w.Body.String())
	}
}

// TestAdmission_AdmissionTag_Missing_402 — envelope without an
// admission_tag is rejected BEFORE ticket consume, so the legit
// proxy can still use the ticket afterward.
func TestAdmission_AdmissionTag_Missing_402(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{}`)}
	srv, node := newAdmissionServer(t, 4, fp)
	ticket := mustReserve(t, srv)

	body := []byte(`{"model":"gpt-test"}`)
	// Pass nil tag — envelope goes out without an admission_tag field.
	env, _ := wrapWithTicketTagBytes(t, body, "TXMISS", ticket.TicketID, nil, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s; want 402", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "admission_tag_invalid") {
		t.Errorf("missing admission_tag_invalid code: %s", rec.Body.String())
	}
	// Ticket must still be peekable — not consumed by the failed attempt.
	if _, err := srv.tickets.Peek(ticket.TicketID); err != nil {
		t.Errorf("ticket was burned by failed admission: %v", err)
	}
}

// TestAdmission_AdmissionTag_WrongKey_402 — an attacker can forge a
// 32-byte tag, but without K_response the HMAC won't match. Ticket
// stays intact.
func TestAdmission_AdmissionTag_WrongKey_402(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{}`)}
	srv, node := newAdmissionServer(t, 4, fp)
	ticket := mustReserve(t, srv)

	body := []byte(`{"model":"gpt-test"}`)
	// Compute a tag using a random K_response that isn't the real one.
	var wrongKey [wire.ResponseKeySize]byte
	if _, err := rand.Read(wrongKey[:]); err != nil {
		t.Fatal(err)
	}
	wrongTag := wire.ComputeAdmissionTag(wrongKey, ticket.TicketID, "TXWRONG", body)
	env, _ := wrapWithTicketTagBytes(t, body, "TXWRONG", ticket.TicketID, wrongTag, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s; want 402", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "admission_tag_invalid") {
		t.Errorf("missing admission_tag_invalid code: %s", rec.Body.String())
	}
	if _, err := srv.tickets.Peek(ticket.TicketID); err != nil {
		t.Errorf("ticket was burned by failed admission: %v", err)
	}
}

// TestAdmission_AdmissionTag_BodyTampered_402 — tag was computed
// over body_A but the envelope carries body_B. The body-hash inside
// the MAC catches it.
func TestAdmission_AdmissionTag_BodyTampered_402(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{}`)}
	srv, node := newAdmissionServer(t, 4, fp)
	ticket := mustReserve(t, srv)

	bodyA := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"original"}]}`)
	bodyB := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"tampered"}]}`)

	peeked, err := srv.tickets.Peek(ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	tagForA := wire.ComputeAdmissionTag(peeked.Key, ticket.TicketID, "TXTAMP", bodyA)

	// Sealed body is B, but the tag was computed against A.
	env, _ := wrapWithTicketTagBytes(t, bodyB, "TXTAMP", ticket.TicketID, tagForA, node.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusPaymentRequired {
		t.Fatalf("status = %d body=%s; want 402", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "admission_tag_invalid") {
		t.Errorf("missing admission_tag_invalid code: %s", rec.Body.String())
	}
	if _, err := srv.tickets.Peek(ticket.TicketID); err != nil {
		t.Errorf("ticket was burned by failed admission: %v", err)
	}
}

// TestAdmission_AdmissionTag_AttackerWithStolenTicketID — the
// mempool-race attack this whole feature closes. Attacker observes
// ticket_id (public in the open() args) and tries to consume with a
// forged envelope. Without K_response they cannot produce a matching
// tag. Admission rejects BEFORE Consume; legit proxy still has a
// live ticket and can succeed afterward.
func TestAdmission_AdmissionTag_AttackerWithStolenTicketID(t *testing.T) {
	fp := &fakeProvider{chatResp: []byte(`{"ok":true}`)}
	srv, node := newAdmissionServer(t, 4, fp)
	ticket := mustReserve(t, srv)

	// Attacker races first with a bogus-but-correctly-sized tag.
	attackerBody := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"attacker"}]}`)
	var fakeKey [wire.ResponseKeySize]byte
	_, _ = rand.Read(fakeKey[:])
	fakeTag := wire.ComputeAdmissionTag(fakeKey, ticket.TicketID, "TX-RACE", attackerBody)
	atkEnv, _ := wrapWithTicketTagBytes(t, attackerBody, "TX-RACE", ticket.TicketID, fakeTag, node.Recipient())
	atkReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(atkEnv))
	atkReq.Header.Set("Content-Type", wire.EncryptedContentType)
	atkRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(atkRec, atkReq)
	if atkRec.Code != http.StatusPaymentRequired {
		t.Fatalf("attacker request status = %d; want 402", atkRec.Code)
	}

	// Legit proxy follows with a real tag — ticket is still live, request succeeds.
	legitBody := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"legit"}]}`)
	legitEnv, _ := wrapWithTicket(t, srv, legitBody, "TX-LEGIT", ticket.TicketID, node.Recipient())
	legitReq := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(legitEnv))
	legitReq.Header.Set("Content-Type", wire.EncryptedContentType)
	legitRec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(legitRec, legitReq)
	if legitRec.Code != http.StatusOK {
		t.Fatalf("legit request status = %d body=%s", legitRec.Code, legitRec.Body.String())
	}
}
