/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/abuse"
)

// validParamsAlgod returns a well-formed SuggestedParams (non-empty genesis
// hash + a real validity window) so ComposeOpenGroup's MakeAssetTransferTxn /
// ATC path succeeds in-process — the bare fakeAlgodClient returns an empty
// struct the SDK rejects. All other methods pass through the embedded fake.
type validParamsAlgod struct {
	*fakeAlgodClient
}

func (v validParamsAlgod) SuggestedParams(context.Context) (types.SuggestedParams, error) {
	return types.SuggestedParams{
		GenesisID:       "testnet-v1.0",
		GenesisHash:     make([]byte, 32),
		FirstRoundValid: 1,
		LastRoundValid:  1001,
		MinFee:          1000,
	}, nil
}

// edSigner is a minimal ticket.BytesSigner backed by one raw Ed25519 private
// key, keyed on the payer address. It is the payer-side analog of the
// keystore-backed operator signer.
type edSigner struct {
	addr string
	priv ed25519.PrivateKey
}

func (s edSigner) SignBytes(_ context.Context, addr string, msg []byte) ([]byte, error) {
	if addr != s.addr {
		return nil, fmt.Errorf("edSigner: unknown address %q", addr)
	}
	return ed25519.Sign(s.priv, msg), nil
}

// newSignedReserveServer builds an escrow-enabled node whose escrow client is
// configured enough for ComposeOpenGroup to succeed, so a fully-valid signed
// reserve returns 200. Returns the server and its target (operatorID, nodeID).
func newSignedReserveServer(t *testing.T) (*Server, uint64, uint64) {
	t.Helper()
	s, opID, nodeID, _, _ := newEscrowServer(t, 987654)
	// ComposeOpenGroup guards on these being loaded (RefreshConfig does it in
	// production) and needs a well-formed SuggestedParams to build the group.
	s.escrow.TicketMbr = 60_900
	s.escrow.UsdcAssetID = 31566704
	s.escrow.Algod = validParamsAlgod{&fakeAlgodClient{}}
	return s, opID, nodeID
}

// newPayer returns a fresh payer address + a signer over its key.
func newPayer(t *testing.T) (addr string, signer edSigner) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	addr = ticket.EncodeAlgorandAddress(pub)
	return addr, edSigner{addr: addr, priv: priv}
}

// signedReserve builds a reserve request signed for (signOpID, signNodeID)
// under payer. ProxyRecipient is testProxyIdentity so the sealed 200 response
// is decodable, and it (plus payer_issued_at) is committed by the signature.
func signedReserve(t *testing.T, signer edSigner, payerAddr string, signOpID, signNodeID uint64) ticket.ReserveRequest {
	t.Helper()
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		Stream:         false,
		ProxyRecipient: testProxyIdentity().Recipient().String(),
		PayerIssuedAt:  time.Now().Unix(),
		Deployment:     testDeployment(t, 1),
	}
	if err := req.Sign(context.Background(), signer, payerAddr, signOpID, signNodeID); err != nil {
		t.Fatalf("sign reserve: %v", err)
	}
	return req
}

func TestReserveSig_ValidAccepted(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)

	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid signed reserve: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := s.tickets.Active(); got != 1 {
		t.Fatalf("tickets.Active() = %d, want 1", got)
	}
	// Sanity: the response decodes and the payer address round-trips into the
	// pre-signed open group's context.
	resp := decodeReserve(t, rec)
	if resp.Ticket.Model != "gpt-test" {
		t.Fatalf("model = %q", resp.Ticket.Model)
	}
}

func TestReserveSig_VerifyIfPresent_MissingAcceptedWhenKnobOff(t *testing.T) {
	s, _, _ := newSignedReserveServer(t)
	payerAddr, _ := newPayer(t)
	// No signature at all; knob is off by default → accepted.
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		PayerAddr:      payerAddr,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("unsigned reserve with knob off: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReserveSig_PresentButForgedRejectedEvenKnobOff(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	// Corrupt the signature after signing — a present-but-invalid sig is
	// always rejected, even in verify-if-present mode.
	req.PayerSig = req.PayerSig[:len(req.PayerSig)-4] + "AAAA"

	rec := postReserve(t, s, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("forged sig: status = %d, want 401, body = %s", rec.Code, rec.Body.String())
	}
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("a rejected reserve must not consume a slot; Active() = %d", got)
	}
}

func TestReserveSig_MissingRejectedWhenKnobOn(t *testing.T) {
	s, _, _ := newSignedReserveServer(t)
	s.cfg.Zs.RequirePayerSig = true
	payerAddr, _ := newPayer(t)
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		PayerAddr:      payerAddr,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("missing sig with knob on: status = %d, want 401, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReserveSig_WrongTargetRejected(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	payerAddr, signer := newPayer(t)
	// Sign for a sibling node of the same operator; the node verifies against
	// its own (opID, nodeID) and must reject.
	req := signedReserve(t, signer, payerAddr, opID, nodeID+1)

	rec := postReserve(t, s, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-target sig: status = %d, want 401, body = %s", rec.Code, rec.Body.String())
	}
}

// End-to-end per-payer slot cap: two signed reserves from the SAME payer (distinct
// proxy_recipients, so the replay guard is not what trips) — with a per-payer
// cap of 1, the second is refused 429 payer_slot_cap, confirming PayerAddr is
// threaded into the ticket store and the sentinel is translated.
func TestReserveSig_PayerSlotCap429(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.PayerSlotCap = 1 // one concurrent slot per payer (read live by the store)
	payerAddr, signer := newPayer(t)

	mk := func() ticket.ReserveRequest {
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		req := ticket.ReserveRequest{
			Model:          "gpt-test",
			InputCount:     100,
			MaxOutputCount: 50,
			Stream:         false,
			ProxyRecipient: id.Recipient().String(),
			PayerIssuedAt:  time.Now().Unix(),
			Deployment:     s.deployment,
		}
		if err := req.Sign(context.Background(), signer, payerAddr, opID, nodeID); err != nil {
			t.Fatalf("sign: %v", err)
		}
		return req
	}

	if first := postReserve(t, s, mk()); first.Code != http.StatusOK {
		t.Fatalf("first reserve: status = %d, body = %s", first.Code, first.Body.String())
	}
	second := postReserve(t, s, mk())
	if second.Code != http.StatusTooManyRequests {
		t.Fatalf("second reserve (same payer, cap 1): status = %d, want 429, body = %s", second.Code, second.Body.String())
	}
	if !strings.Contains(second.Body.String(), `"code":"payer_slot_cap"`) {
		t.Fatalf("want payer_slot_cap code, got %s", second.Body.String())
	}
	if second.Header().Get("Retry-After") == "" {
		t.Fatal("429 payer_slot_cap should carry Retry-After")
	}
	// A different payer is unaffected.
	otherAddr, otherSigner := newPayer(t)
	otherReq := mk() // reuse shape; re-sign under the other payer
	otherReq.PayerSig = ""
	if err := otherReq.Sign(context.Background(), otherSigner, otherAddr, opID, nodeID); err != nil {
		t.Fatal(err)
	}
	if rec := postReserve(t, s, otherReq); rec.Code != http.StatusOK {
		t.Fatalf("different payer should not be capped: status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

// A reserve refused with a strike can't be replayed: a relay that kept the body
// would strike an honest payer again on every resend, up to a ban.
func TestReserveSig_AStrikingRefusalConsumesTheNonce(t *testing.T) {
	check := func(t *testing.T, s *Server, req ticket.ReserveRequest, code string) {
		t.Helper()
		// The second strike would ban.
		s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 2, SlotCapWeight: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
		if rec := postReserve(t, s, req); errorCode(t, rec) != code {
			t.Fatalf("= %d %s, want %s", rec.Code, rec.Body.String(), code)
		}
		for range 3 {
			if rec := postReserve(t, s, req); rec.Code != http.StatusConflict || errorCode(t, rec) != "reserve_replayed" {
				t.Fatalf("replayed refusal: %d %s, want 409 reserve_replayed", rec.Code, rec.Body.String())
			}
		}
		if banned, _ := s.penaltyBox.Banned(req.PayerAddr); banned {
			t.Error("replays of one refused reserve banned the payer")
		}
	}

	t.Run("over the slot cap", func(t *testing.T) {
		s, opID, nodeID := newSignedReserveServer(t)
		s.cfg.Zs.PayerSlotCap = 1
		payerAddr, signer := newPayer(t)
		if rec := postReserve(t, s, signedReserve(t, signer, payerAddr, opID, nodeID)); rec.Code != http.StatusOK {
			t.Fatalf("first reserve: status = %d, body = %s", rec.Code, rec.Body.String())
		}
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		capped := signedReserve(t, signer, payerAddr, opID, nodeID)
		capped.ProxyRecipient = id.Recipient().String()
		if err := capped.Sign(context.Background(), signer, payerAddr, opID, nodeID); err != nil {
			t.Fatal(err)
		}
		check(t, s, capped, "payer_slot_cap")
	})
	t.Run("not opted in", func(t *testing.T) {
		s, opID, nodeID := newSignedReserveServer(t)
		s.cfg.Zs.RequirePayerOptIn = true
		s.fundsGate = newPayerFundsGate(newFakeOptInChecker(), nil)
		payerAddr, signer := newPayer(t)
		check(t, s, signedReserve(t, signer, payerAddr, opID, nodeID), "payer_not_opted_in")
	})
	t.Run("no USDC account on Solana", func(t *testing.T) {
		n := newSolanaNode(t)
		delete(n.chain.Accounts, n.d.TokenAccount(n.payer.pub()))
		check(t, n.s, n.request(t), "payer_usdc_account_unusable")
	})
}

// End-to-end penalty box: a signature-verified payer in the penalty box is refused
// 429 reserve_temporarily_banned up front; an unbanned payer is unaffected.
func TestReserveSig_BannedPayer429(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	// Wire a penalty box and pre-ban the payer (one strike trips a 1-strike box).
	s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, SlotCapWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
	payerAddr, signer := newPayer(t)
	s.penaltyBox.RecordSlotCapTrip(payerAddr)
	if banned, _ := s.penaltyBox.Banned(payerAddr); !banned {
		t.Fatal("setup: payer should be banned")
	}

	rec := postReserve(t, s, signedReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("banned payer: status = %d, want 429, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"code":"reserve_temporarily_banned"`) {
		t.Fatalf("want reserve_temporarily_banned, got %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("429 ban should carry Retry-After")
	}
	// The banned request was rejected before the replay claim, so it consumed no
	// slot and no nonce.
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("banned reserve must not consume a slot; Active() = %d", got)
	}

	// A different, unbanned payer sails through.
	otherAddr, otherSigner := newPayer(t)
	rec2 := postReserve(t, s, signedReserve(t, otherSigner, otherAddr, opID, nodeID))
	if rec2.Code != http.StatusOK {
		t.Fatalf("unbanned payer: status = %d, body = %s", rec2.Code, rec2.Body.String())
	}
}

func TestReserveSig_ReplayRejected(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)

	// First reserve succeeds and records the nonce.
	first := postReserve(t, s, req)
	if first.Code != http.StatusOK {
		t.Fatalf("first reserve: status = %d, body = %s", first.Code, first.Body.String())
	}
	// Replaying the identical signed body reuses the same proxy_recipient.
	second := postReserve(t, s, req)
	if second.Code != http.StatusConflict {
		t.Fatalf("replayed reserve: status = %d, want 409, body = %s", second.Code, second.Body.String())
	}
	// No second slot was consumed.
	if got := s.tickets.Active(); got != 1 {
		t.Fatalf("replay consumed an extra slot; Active() = %d, want 1", got)
	}
}
