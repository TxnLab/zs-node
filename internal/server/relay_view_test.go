/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// A relay forwards both legs of a request — reserve and inference — and holds
// the client's IP. These tests capture exactly the bytes it can see and assert
// none of them name the payer or carry an identifier that resolves to the payer
// on chain (ticket_id → TicketRecord.payer; algorand_tx_id → the open() tx).
//
// This is the property SPEC §3f claims. It only holds if every leg is sealed:
// the reserve request (3.0), the reserve response, the inference envelope, and
// the inference response's receipt / settle-group metadata (all 8.0). Each of
// the four assertions below guards one of them, so dropping any one seal fails
// a named test rather than silently reopening the payer link.

// relayVisible collects every byte a byte-transparent relay handles for one
// leg: the body plus the headers it copies through (copyRelayResponseHeaders
// forwards all X-Zs-*).
func relayVisible(rec *httptest.ResponseRecorder) string {
	var b strings.Builder
	for k, vs := range rec.Header() {
		b.WriteString(k)
		for _, v := range vs {
			b.WriteString(v)
		}
	}
	b.Write(rec.Body.Bytes())
	return b.String()
}

func assertRelayCannotSee(t *testing.T, leg, visible string, secrets map[string]string) {
	t.Helper()
	for name, secret := range secrets {
		if secret == "" {
			t.Fatalf("%s: %s fixture is empty; the assertion would pass vacuously", leg, name)
		}
		if strings.Contains(visible, secret) {
			t.Errorf("%s leg leaks %s (%q) to the relay", leg, name, secret)
		}
	}
}

func TestRelayView_ReserveResponse_HidesPayerAndTicket(t *testing.T) {
	srv, _ := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte("{}")})

	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     10,
		MaxOutputCount: 10,
		ProxyRecipient: proxyID.Recipient().String(),
		PayerAddr:      "PAYER7ZQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCD",
		Deployment:     srv.deployment,
	})
	sealed, err := wire.SealReserveRequest(body, nodeSealRecipient(srv))
	if err != nil {
		t.Fatal(err)
	}

	// The sealed REQUEST already hides payer_addr (protocol 3.0).
	assertRelayCannotSee(t, "reserve request", string(sealed), map[string]string{
		"payer_addr": "PAYER7ZQRSTUVWXYZ234567ABCDEFGHIJKLMNOPQRSTUVWXYZ234567ABCD",
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/zs/reserve", bytes.NewReader(sealed))
	req.Header.Set("Content-Type", wire.SealedReserveContentType)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("reserve: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// ...and so does the sealed RESPONSE, which used to carry the whole
	// ReserveResponse — presigned_open_txn (payer twice) and ticket_id — in
	// cleartext JSON.
	resp := decodeReserveWith(t, rec, proxyID)
	assertRelayCannotSee(t, "reserve response", relayVisible(rec), map[string]string{
		"ticket_id":  resp.Ticket.TicketID,
		"commit_k":   resp.Ticket.CommitK,
		"json field": `"wrapped_response_key"`,
	})
}

func TestRelayView_InferenceRequest_HidesIdentifiers(t *testing.T) {
	srv, node := newAdmissionServer(t, 4, &fakeProvider{chatResp: []byte("{}")})
	tkt := mustReserve(t, srv)

	const txID = "TXRELAYVIEW0000000000000000000000000000000000000000000000"
	envelope, _ := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test"}`), txID, tkt.TicketID, node.Recipient())

	assertRelayCannotSee(t, "inference request", string(envelope), map[string]string{
		"algorand_tx_id": txID,
		"ticket_id":      tkt.TicketID,
	})

	var fields map[string]any
	if err := json.Unmarshal(envelope, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 1 || fields["ciphertext"] == nil {
		t.Errorf("request envelope fields = %v, want exactly ciphertext", fields)
	}
}

func TestRelayView_InferenceResponse_HidesReceipt(t *testing.T) {
	canned := []byte(`{"choices":[{"message":{"content":"hi"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	srv, nodeID, _ := newReceiptTestServer(t, &receiptFakeProvider{chatResp: canned})
	ticketID, _, _ := reserveSlot(t, srv)

	const txID = "TXRELAYRESP00000000000000000000000000000000000000000000000"
	env, ephemeral := wrapWithTicket(t, srv, []byte(`{"model":"gpt-test","messages":[]}`), txID, ticketID, nodeID.Recipient())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	// The receipt rides X-Zs-Receipt. Sealed, its ticket_id is unreadable —
	// otherwise the relay resolves TicketRecord.payer with one box read.
	if w.Header().Get(wire.ReceiptHeader) == "" {
		t.Fatal("no receipt header; the assertion below would pass vacuously")
	}
	assertRelayCannotSee(t, "inference response", relayVisible(w), map[string]string{
		"algorand_tx_id": txID,
		"ticket_id":      ticketID,
	})

	// And the payer endpoint can still read it.
	receipt, err := unwrapReceiptForTest(t, w, ephemeral, txID, ticketID)
	if err != nil {
		t.Fatalf("payer could not open the sealed receipt: %v", err)
	}
	if receipt.TicketID != ticketID {
		t.Errorf("receipt ticket_id = %q, want %q", receipt.TicketID, ticketID)
	}
}

// The streaming settle-group frame is the analogue of the X-Zs-Settle-Group
// header, and the worst of the response-leg leaks: the encoded group names the
// payer address outright (gtxn[1]'s sender, both txns' ForeignAccounts), so a
// relay reads it with no chain lookup at all. attachSettleGroupHeader needs a
// live escrow client, but sseWriter is constructible directly — and the frame
// writer is where the seal lives, so this covers it.
func TestRelayView_SettleGroupFrame_IsSealed(t *testing.T) {
	const (
		txID     = "TX-SETTLE"
		ticketID = "TKT-SETTLE"
		// Stands in for base64(msgpack(settle group)) — the payer address is
		// recoverable from those bytes.
		encodedGroup = "PAYERADDRESS-INSIDE-THE-SETTLE-GROUP"
	)
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := wire.NewResponseSealer(proxyID.Recipient(), txID, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	sse, err := newSSEWriter(rec, sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}

	if err := sse.writeSettleGroupFrame(encodedGroup); err != nil {
		t.Fatalf("writeSettleGroupFrame: %v", err)
	}
	assertRelayCannotSee(t, "settle-group frame", rec.Body.String(), map[string]string{
		"encoded settle group": encodedGroup,
	})

	// The frame index is untouched: the receipt frame that FOLLOWS it must land
	// on the index the content frames left off at, so a settle group sealed as a
	// frame would desync the payer's counter. It seals under the header AAD.
	frame, err := sealer.SealStreamFrame([]byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := wire.UnwrapResponseKey(sealer.WrappedKeyHeader(), proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecryptSSEDataValue([]byte(frame), key, txID, ticketID, 0); err != nil {
		t.Errorf("settle-group frame consumed a frame index: %v", err)
	}

	// The payer opens it under the settle-group header AAD.
	data := strings.TrimSpace(strings.TrimPrefix(
		strings.Split(strings.TrimSpace(rec.Body.String()), "\n")[1], "data:"))
	got, err := wire.OpenSealedHeader(data, key, txID, ticketID, wire.SealedHeaderSettleGroup)
	if err != nil {
		t.Fatalf("payer could not open the sealed settle group: %v", err)
	}
	if string(got) != encodedGroup {
		t.Errorf("settle group = %q, want %q", got, encodedGroup)
	}
}

// newSealer memoizes on requestContext because the receipt / settle-group
// header seals and the body/frame seals must share one sealer: the sealer owns
// the SSE frame counter, and a second instance would restart it at zero and
// desync the payer's AAD. Pinned here because the failure is silent — a second
// sealer still produces well-formed ciphertext, it just cannot be opened.
func TestNewSealer_MemoizedPerRequest(t *testing.T) {
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := newAdmissionServer(t, 1, &fakeProvider{})
	rc := newRequestContext(nil, proxyID.Recipient(), "TX", "TKT", nil)

	first, err := srv.newSealer(rc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.SealStreamFrame([]byte("frame-0")); err != nil {
		t.Fatal(err)
	}
	second, err := srv.newSealer(rc)
	if err != nil {
		t.Fatal(err)
	}
	if first != second {
		t.Fatal("newSealer returned a second sealer; the frame counter would restart at 0")
	}

	// The counter advanced, so this frame is index 1 — not a second index 0.
	frame, err := second.SealStreamFrame([]byte("frame-1"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := wire.UnwrapResponseKey(second.WrappedKeyHeader(), proxyID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wire.DecryptSSEDataValue([]byte(frame), key, "TX", "TKT", 1); err != nil {
		t.Errorf("second frame did not open at index 1: %v", err)
	}
}
