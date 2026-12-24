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
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/encoding/msgpack"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/wire"
)

// handedOverOpen is one reserved ticket on an escrow-enabled server plus the
// open group a 9.12 payer would hand over for it.
type handedOverOpen struct {
	srv       *Server
	algod     *fakeAlgodClient
	ticketID  string
	group     []types.SignedTxn
	appTxID   string
	payerAddr types.Address
}

func newHandedOverOpen(t *testing.T) handedOverOpen {
	t.Helper()
	const maxPrice uint64 = 700
	var ticketIDRaw [16]byte
	if _, err := rand.Read(ticketIDRaw[:]); err != nil {
		t.Fatal(err)
	}
	ticketID := base64.StdEncoding.EncodeToString(ticketIDRaw[:])
	var payer types.Address
	_, payerPub, _ := ed25519.GenerateKey(rand.Reader)
	copy(payer[:], payerPub)

	srv, operatorID, nodeID, appAddr, fakeAlgod := newEscrowServer(t, 2001)
	opSigning, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	group := buildOpenGroup(t, payer, opSigning, appAddr, 2001, operatorID, nodeID, 31566704, ticketIDRaw[:], maxPrice)

	var k [wire.ResponseKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.tickets.Reserve(ticketID, withReplyIdentity(t, ticketID, ReserveParams{
		Key: k, MaxPrice: maxPrice, InputRate: 2, OutputRate: 5, Model: "gpt-test",
	})); err != nil {
		t.Fatal(err)
	}
	return handedOverOpen{
		srv: srv, algod: fakeAlgod, ticketID: ticketID, group: group,
		appTxID: crypto.GetTxID(group[1].Txn), payerAddr: payer,
	}
}

// post sends a chat request whose inner frame carries txID and, when group is
// non-nil, that group as open_group.
func (h handedOverOpen) post(t *testing.T, txID string, group []types.SignedTxn) *httptest.ResponseRecorder {
	t.Helper()
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`)
	peeked, err := h.srv.tickets.Peek(h.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	binding := wire.RequestBinding{
		TxID:         txID,
		TicketID:     h.ticketID,
		AdmissionTag: wire.ComputeAdmissionTag(peeked.Key, h.ticketID, txID, body),
	}
	if group != nil {
		if binding.OpenGroup, err = escrow.EncodeOpenGroup(group); err != nil {
			t.Fatal(err)
		}
	}
	env, err := wire.WrapRequestBound(body, binding, replyIdentityFor(h.ticketID), nodeSealRecipient(h.srv))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, req)
	return w
}

func TestAdmission_OpenGroup_NodeSubmitsThenAdmits(t *testing.T) {
	h := newHandedOverOpen(t)

	w := h.post(t, h.appTxID, h.group)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if len(h.algod.sent) != 1 {
		t.Fatalf("node submitted %d times, want 1", len(h.algod.sent))
	}
	// algod takes the members concatenated in group order, not the array
	// EncodeOpenGroup carries on the wire.
	want := append(msgpack.Encode(h.group[0]), msgpack.Encode(h.group[1])...)
	if !bytes.Equal(h.algod.sent[0], want) {
		t.Error("submitted bytes are not the group's members concatenated in order")
	}
}

func TestAdmission_OpenGroup_RefusedBeforeSubmit(t *testing.T) {
	cases := map[string]func(h handedOverOpen) (txID string, group []types.SignedTxn){
		// A group whose app call is not the one the admission tag names:
		// otherwise a request admitted under one txid could get any other
		// open submitted on its behalf.
		"app call txid differs from algorand_tx_id": func(h handedOverOpen) (string, []types.SignedTxn) {
			// Same ticket and args, so VerifyOpenAppCall alone would pass it.
			altered := []types.SignedTxn{h.group[0], h.group[1]}
			altered[1].Txn.LastValid--
			return h.appTxID, altered
		},
		// Tag and txid agree, but the open is for another ticket, so
		// VerifyOpenAppCall must refuse it before anything is broadcast.
		"open for another ticket": func(h handedOverOpen) (string, []types.SignedTxn) {
			other := newHandedOverOpen(t)
			return other.appTxID, other.group
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHandedOverOpen(t)
			txID, group := mk(h)
			w := h.post(t, txID, group)
			if w.Code != http.StatusPaymentRequired || !strings.Contains(w.Body.String(), "payment_verification_failed") {
				t.Fatalf("status = %d body=%s, want 402 payment_verification_failed", w.Code, w.Body.String())
			}
			if len(h.algod.sent) != 0 {
				t.Errorf("node submitted a group it refused (%d sends)", len(h.algod.sent))
			}
		})
	}
}

func TestAdmission_OpenGroup_SubmitOutcomes(t *testing.T) {
	cases := []struct {
		name string
		// sendErr is algod's answer to the submit.
		sendErr error
		// inPool pre-registers the app call, as algod holding it already would.
		inPool bool
		// appUnreadable fails the read of the app, which names a revert.
		appUnreadable bool
		// poolError is what the pool reports holding the app call with.
		poolError string
		wantCode  int
		wantBody  string
		// wantReason is error.reason on a refusal; empty means absent.
		wantReason string
	}{
		{
			name:       "a rejection is refused by category",
			sendErr:    common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400, Message: "TransactionPool.Remember: overspend (account PAYERADDRESS)"}},
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (overspend)",
			wantReason: "overspend",
		},
		{
			// The category is what tells the payer to re-check its prepaid pool.
			name:       "a prepaid-pool revert is refused as mbr_pool",
			sendErr:    revertAt(t, escrow.AssertInsufficientMbrDeposit),
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (mbr_pool)",
			wantReason: "mbr_pool",
		},
		{
			name:       "a free-quota pool revert is refused as mbr_pool",
			sendErr:    revertAt(t, escrow.AssertInsufficientMbrDepositFreeQuota),
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (mbr_pool)",
			wantReason: "mbr_pool",
		},
		{
			name:       "a payer with no deposit is refused as mbr_pool",
			sendErr:    revertAt(t, escrow.AssertPayerHasNoMbrDeposit),
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (mbr_pool)",
			wantReason: "mbr_pool",
		},
		{
			// The pool holds the group, but as rejected: not an acceptance.
			name:       "a 400 for a group the pool holds rejected is refused",
			sendErr:    common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400, Message: "TransactionPool.Remember: overspend (account PAYERADDRESS)"}},
			inPool:     true,
			poolError:  "overspend",
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (overspend)",
			wantReason: "overspend",
		},
		{
			name:       "any other contract revert is refused as contract",
			sendErr:    revertAt(t, escrow.AssertSettleAfterRefundDeadline),
			wantCode:   http.StatusPaymentRequired,
			wantBody:   "open group rejected by algod (contract)",
			wantReason: "contract",
		},
		{
			// The same PC can be another assert in the program the app runs.
			name:          "a pool revert of an app that can't be read is refused as contract",
			sendErr:       revertAt(t, escrow.AssertInsufficientMbrDeposit),
			appUnreadable: true,
			wantCode:      http.StatusPaymentRequired,
			wantBody:      "open group rejected by algod (contract)",
			wantReason:    "contract",
		},
		{
			name:     "a 400 for a group algod already holds admits",
			sendErr:  common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400, Message: "transaction already in pool"}},
			inPool:   true,
			wantCode: http.StatusOK,
		},
		{
			name:     "a transport failure after algod accepted admits",
			sendErr:  errors.New("connection reset by peer"),
			inPool:   true,
			wantCode: http.StatusOK,
		},
		{
			name:     "a transport failure with nothing in the pool is refused",
			sendErr:  errors.New("connection reset by peer"),
			wantCode: http.StatusPaymentRequired,
			wantBody: "payment_verification_failed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newHandedOverOpen(t)
			var logs bytes.Buffer
			h.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
			h.algod.sendErr = tc.sendErr
			if tc.appUnreadable {
				h.algod.program = nil
			}
			if tc.inPool {
				h.algod.byTxID = map[string]types.SignedTxn{h.appTxID: h.group[1]}
			}
			h.algod.poolError = tc.poolError
			w := h.post(t, h.appTxID, h.group)
			if w.Code != tc.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", w.Code, tc.wantCode, w.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(w.Body.String(), tc.wantBody) {
				t.Errorf("body %s does not contain %q", w.Body.String(), tc.wantBody)
			}
			if w.Code == http.StatusPaymentRequired {
				var body struct {
					Error struct {
						Code   string  `json:"code"`
						Reason *string `json:"reason"`
					} `json:"error"`
				}
				if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
					t.Fatalf("refusal body is not JSON: %v; body=%s", err, w.Body.String())
				}
				if body.Error.Code != "payment_verification_failed" {
					t.Errorf("code = %q, want payment_verification_failed", body.Error.Code)
				}
				switch {
				case tc.wantReason == "" && body.Error.Reason != nil:
					t.Errorf("reason = %q, want none", *body.Error.Reason)
				case tc.wantReason != "" && (body.Error.Reason == nil || *body.Error.Reason != tc.wantReason):
					t.Errorf("reason = %v, want %q; body=%s", body.Error.Reason, tc.wantReason, w.Body.String())
				}
			}
			// The payer isn't told which revert it was, so the operator must be.
			if strings.Contains(logs.String(), "unrecognized reason") != tc.appUnreadable {
				t.Errorf("logs = %s, want an unnamed revert reported: %v", logs.String(), tc.appUnreadable)
			}
			if pc := fmt.Sprintf("revert_pc=%d", approvalPCFor(t, escrow.AssertInsufficientMbrDeposit)); tc.appUnreadable && !strings.Contains(logs.String(), pc) {
				t.Errorf("logs = %s, want %s", logs.String(), pc)
			}
			// algod's text names the payer; the plaintext 402 a relay reads must
			// not, and nor must the log.
			for where, text := range map[string]string{"refusal": w.Body.String(), "log": logs.String()} {
				if strings.Contains(text, "PAYERADDRESS") || strings.Contains(text, h.payerAddr.String()) {
					t.Errorf("%s leaks algod's account text: %s", where, text)
				}
			}
		})
	}
}

// revertAt is algod's answer to a group the contract rejected with msg.
func revertAt(t *testing.T, msg string) error {
	pc := approvalPCFor(t, msg)
	return common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400,
		Message: fmt.Sprintf("TransactionPool.Remember: transaction PAYERADDRESS: logic eval error: assert failed pc=%d. Details: pc=%d", pc, pc)}}
}

// A payer that still submits the open itself sends no open_group; the node
// must keep finding the open in its pool and never submit anything.
func TestAdmission_OpenGroup_AbsentKeepsPoolLookup(t *testing.T) {
	h := newHandedOverOpen(t)
	h.algod.byTxID = map[string]types.SignedTxn{h.appTxID: h.group[1]}

	w := h.post(t, h.appTxID, nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", w.Code, w.Body.String())
	}
	if len(h.algod.sent) != 0 {
		t.Errorf("node submitted %d times for a payer-submitted open", len(h.algod.sent))
	}
}
