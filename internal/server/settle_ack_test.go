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
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/tools"
)

// settleAckFixture is a node with a served ledger entry and the settle group
// it composed for that entry.
type settleAckFixture struct {
	srv   *Server
	algod *fakeAlgodClient
	store settlement.Store
	group []types.SignedTxn
}

const settleAckTicket = "c2V0dGxlLWFjay10aWNrZXQ="

func newSettleAckFixture(t *testing.T) settleAckFixture {
	t.Helper()
	store := settlement.NewMemoryStore()
	srv, _, _, _, fakeAlgod := newEscrowServerWith(t, 3001, func(o *Options) { o.Settlement = store })

	nodeAddr, err := types.DecodeAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatal(err)
	}
	var payer types.Address
	_, pub, _ := ed25519.GenerateKey(rand.Reader)
	copy(payer[:], pub)
	half := func(sender types.Address) types.Transaction {
		return types.Transaction{
			Type:   types.ApplicationCallTx,
			Header: types.Header{Sender: sender, FirstValid: 1, LastValid: 100, GenesisID: "dev-v1"},
			ApplicationFields: types.ApplicationFields{ApplicationCallTxnFields: types.ApplicationCallTxnFields{
				ApplicationID: 3001, ApplicationArgs: [][]byte{[]byte("settle")},
			}},
		}
	}
	op, ack := half(nodeAddr), half(payer)
	gid, err := crypto.ComputeGroupID([]types.Transaction{op, ack})
	if err != nil {
		t.Fatal(err)
	}
	op.Group, ack.Group = gid, gid
	group := []types.SignedTxn{{Txn: op}, {Txn: ack}}

	if err := store.MarkServed(context.Background(), settlement.Entry{
		TicketID:   settleAckTicket,
		Status:     settlement.StatusServed,
		ServedAt:   time.Now(),
		SettleTxID: crypto.GetTxID(op),
		AckTxID:    crypto.GetTxID(ack),
	}); err != nil {
		t.Fatal(err)
	}
	return settleAckFixture{srv: srv, algod: fakeAlgod, store: store, group: group}
}

func (f settleAckFixture) post(t *testing.T, ticketID string, group []types.SignedTxn) *httptest.ResponseRecorder {
	t.Helper()
	encoded, err := escrow.EncodeSettleGroup(group)
	if err != nil {
		t.Fatal(err)
	}
	body, err := wire.SealSettleAck(wire.SettleAck{TicketID: ticketID, SettleGroup: encoded}, nodeSealRecipient(f.srv))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, wire.SettleAckPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", wire.SealedSettleAckContentType)
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, req)
	return w
}

func TestSettleAck_SubmitsTheGroupTheNodeComposed(t *testing.T) {
	ctx := context.Background()
	// The driver's own claim leaves the group landable: settle() no-ops a
	// matching same-side re-claim, so gtxn[1] still finalizes.
	cases := []struct {
		name string
		prep func(f settleAckFixture)
	}{
		{"served", func(settleAckFixture) {}},
		{"driver claim in flight", func(f settleAckFixture) {
			if _, err := f.store.ClaimNextDue(ctx, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}},
		{"driver claim confirmed", func(f settleAckFixture) {
			if _, err := f.store.ClaimNextDue(ctx, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := f.store.MarkPendingLapse(ctx, settleAckTicket, time.Now().Add(time.Hour), time.Now()); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSettleAckFixture(t)
			tc.prep(f)
			w := f.post(t, settleAckTicket, f.group)
			if w.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202; body=%s", w.Code, w.Body.String())
			}
			if len(f.algod.sent) != 1 {
				t.Fatalf("submitted %d times, want 1", len(f.algod.sent))
			}
		})
	}
}

func TestSettleAck_Refusals(t *testing.T) {
	cases := []struct {
		name     string
		prep     func(f *settleAckFixture) (ticketID string, group []types.SignedTxn)
		wantCode int
		wantErr  string
		submits  bool // the refusal comes from algod's answer to a submit
	}{
		{
			name: "unknown ticket",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				return "dW5rbm93bg==", f.group
			},
			wantCode: http.StatusNotFound, wantErr: "settle_ack_unknown_ticket",
		},
		{
			// A payer half for some other group: its txid differs from the
			// AckTxID stamped at MarkServed, so the node never relays it.
			name: "group the node did not compose",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				other := []types.SignedTxn{f.group[0], f.group[1]}
				other[1].Txn.LastValid--
				return settleAckTicket, other
			},
			wantCode: http.StatusBadRequest, wantErr: "settle_ack_mismatch",
		},
		{
			name: "already settled",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				ctx := context.Background()
				if _, err := f.store.ClaimNextDue(ctx, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				if err := f.store.MarkSettled(ctx, settleAckTicket, 0, time.Now()); err != nil {
					t.Fatal(err)
				}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_too_late",
		},
		{
			// settleLapsed is only submitted after D, where settle() reverts.
			name: "lapse already submitted",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				ctx := context.Background()
				if _, err := f.store.ClaimNextDue(ctx, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				if err := f.store.MarkPendingLapse(ctx, settleAckTicket, time.Now(), time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := f.store.ClaimNextLapseDue(ctx, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_too_late",
		},
		{
			name: "failed",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				if err := f.store.MarkFailed(context.Background(), settleAckTicket, errors.New("open never confirmed"), time.Now()); err != nil {
					t.Fatal(err)
				}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_too_late",
		},
		{
			name: "the contract reverts it",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				pc := approvalPCFor(t, escrow.AssertSettleAfterRefundDeadline)
				f.algod.sendErr = common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400,
					Message: fmt.Sprintf("TransactionPool.Remember: logic eval error: assert failed pc=%d. Details: pc=%d", pc, pc)}}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_rejected", submits: true,
		},
		{
			name: "the pool rejects it",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				f.algod.sendErr = common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400,
					Message: "TransactionPool.Remember: overspend (account PAYERADDRESS)"}}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_rejected", submits: true,
		},
		{
			// The pool holds the group, but as rejected: not an acceptance.
			name: "the pool holds it rejected",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				f.algod.byTxID = map[string]types.SignedTxn{crypto.GetTxID(f.group[1].Txn): f.group[1]}
				f.algod.poolError = "overspend"
				f.algod.sendErr = common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400, Message: "transaction already in ledger"}}
				return settleAckTicket, f.group
			},
			wantCode: http.StatusConflict, wantErr: "settle_ack_rejected", submits: true,
		},
		{
			// Not algod's answer about the group, so not a refusal of it.
			name: "algod unreachable",
			prep: func(f *settleAckFixture) (string, []types.SignedTxn) {
				f.algod.sendErr = errors.New("connection reset by peer")
				return settleAckTicket, f.group
			},
			wantCode: http.StatusServiceUnavailable, wantErr: "settle_ack_unavailable", submits: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSettleAckFixture(t)
			id, group := tc.prep(&f)
			w := f.post(t, id, group)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), tc.wantErr) {
				t.Fatalf("status = %d body=%s, want %d %s", w.Code, w.Body.String(), tc.wantCode, tc.wantErr)
			}
			for _, leak := range []string{settleAckTicket, "PAYERADDRESS"} {
				if strings.Contains(w.Body.String(), leak) {
					t.Errorf("plaintext refusal carries %q: %s", leak, w.Body.String())
				}
			}
			if !tc.submits && len(f.algod.sent) != 0 {
				t.Errorf("submitted %d times on a refusal", len(f.algod.sent))
			}
		})
	}
}

// A submit that fails although algod holds the group (a retried POST whose
// first answer was lost) is a success, not a refusal.
func TestSettleAck_FailedSubmitOfAHeldGroupSucceeds(t *testing.T) {
	f := newSettleAckFixture(t)
	f.algod.byTxID = map[string]types.SignedTxn{crypto.GetTxID(f.group[1].Txn): f.group[1]}
	f.algod.sendErr = common.BadRequest{HTTPError: common.HTTPError{StatusCode: 400, Message: "transaction already in ledger"}}

	if w := f.post(t, settleAckTicket, f.group); w.Code != http.StatusAccepted {
		t.Fatalf("status = %d body=%s, want 202", w.Code, w.Body.String())
	}
}

// The payer's 409 is the same for every revert, so the log is where an operator
// finds out which one it was, or its program counter when it has no name.
func TestSettleAck_LogsWhichRevert(t *testing.T) {
	pc := approvalPCFor(t, escrow.AssertSettleAfterRefundDeadline)
	for name, tc := range map[string]struct {
		program []byte
		reason  string
	}{
		"named":   {escrow.MustSpec().ApprovalProgram, `reason="` + escrow.AssertSettleAfterRefundDeadline + `"`},
		"unnamed": {nil, `reason=""`},
	} {
		t.Run(name, func(t *testing.T) {
			f := newSettleAckFixture(t)
			var logs bytes.Buffer
			f.srv.log = slog.New(slog.NewTextHandler(&logs, nil))
			f.algod.program = tc.program
			f.algod.sendErr = revertAt(t, escrow.AssertSettleAfterRefundDeadline)
			if w := f.post(t, settleAckTicket, f.group); w.Code != http.StatusConflict {
				t.Fatalf("status = %d body=%s, want 409", w.Code, w.Body.String())
			}
			for _, want := range []string{tc.reason, fmt.Sprintf("revert_pc=%d", pc)} {
				if !strings.Contains(logs.String(), want) {
					t.Errorf("logs = %s, want %s", logs.String(), want)
				}
			}
			if strings.Contains(logs.String(), "PAYERADDRESS") {
				t.Errorf("log carries algod's account text: %s", logs.String())
			}
		})
	}
}

// approvalPCFor finds a PC in the embedded approval program that maps to msg,
// so a fake algod can answer with the revert the contract would give.
func approvalPCFor(t *testing.T, msg string) uint64 {
	t.Helper()
	spec, err := escrow.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	for pc := range uint64(1 << 16) {
		if m, ok := spec.ApprovalErrorMessage(spec.ApprovalProgram, pc); ok && m == msg {
			return pc
		}
	}
	t.Fatalf("no approval PC carries %q", msg)
	return 0
}

// receiptOrderWriter records whether the ticket's ledger row existed when the
// zs-receipt frame went out. A payer acks as soon as it reads that frame, and
// handleSettleAck answers a ticket with no row 404, which the payer treats as
// final.
type receiptOrderWriter struct {
	*httptest.ResponseRecorder // promotes http.Flusher, which newSSEWriter requires
	store                      settlement.Store
	ticketID                   string
	sawReceipt, rowAtReceipt   bool
}

func (w *receiptOrderWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("event: "+wire.StreamEventReceipt)) {
		w.sawReceipt = true
		_, err := w.store.Get(context.Background(), w.ticketID)
		w.rowAtReceipt = err == nil
	}
	return w.ResponseRecorder.Write(p)
}

// The image route's stream writes its own receipt; the same order holds.
func TestStreamImageReceipt_LedgerRowPrecedesReceiptFrame(t *testing.T) {
	srv := newToolLoopServer(t, &scriptedProvider{}, tools.NewRegistry())
	store := settlement.NewMemoryStore()
	srv.settlement = store
	rc := newToolLoopRC(t, "TKT-IMAGE-ORDER")
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := wire.NewResponseSealer(id.Recipient(), "TX-IMAGE", rc.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	w := &receiptOrderWriter{ResponseRecorder: httptest.NewRecorder(), store: store, ticketID: rc.ticketID}
	sse, err := newSSEWriter(w, sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}
	sse.writeHeaders()

	srv.emitStreamImageReceipt(t.Context(), sse, rc, nil, receiptInputs{OutputTokens: 1, AmountMicroUSDC: 10, HasAmount: true})

	if !w.sawReceipt {
		t.Fatalf("no receipt frame written; body=%s", w.Body.String())
	}
	if !w.rowAtReceipt {
		t.Error("image receipt frame written before the ledger row: a prompt settle ack would find no ticket")
	}
}

func TestStreamReceipt_LedgerRowPrecedesReceiptFrame(t *testing.T) {
	srv := newToolLoopServer(t, &scriptedProvider{chatStreamResps: [][][]byte{{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"hi"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}}}, tools.NewRegistry())
	store := settlement.NewMemoryStore()
	srv.settlement = store
	rc := newToolLoopRC(t, "TKT-ORDER")
	w := &receiptOrderWriter{ResponseRecorder: httptest.NewRecorder(), store: store, ticketID: rc.ticketID}

	srv.runStreamWithTools(w, t.Context(), rc, streamChat)

	if !w.sawReceipt {
		t.Fatalf("no receipt frame written; body=%s", w.Body.String())
	}
	if !w.rowAtReceipt {
		t.Error("receipt frame written before the ledger row: a prompt settle ack would find no ticket")
	}
}

func TestSettleAck_RouteNeedsALedger(t *testing.T) {
	srv, _, _, _, _ := newEscrowServer(t, 3002) // no settlement store
	req := httptest.NewRequest(http.MethodPost, wire.SettleAckPath, strings.NewReader(`{}`))
	req.Header.Set("Content-Type", wire.SealedSettleAckContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("status = %d, want the route unregistered", w.Code)
	}

	// A ledger with no algod has nothing to submit an ack to.
	noAlgod, _, _, _, _ := newEscrowServerWith(t, 3003, func(o *Options) {
		o.Settlement = settlement.NewMemoryStore()
		o.Algod = nil
	})
	w = httptest.NewRecorder()
	noAlgod.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusNotFound && w.Code != http.StatusMethodNotAllowed {
		t.Errorf("no algod: status = %d, want the route unregistered", w.Code)
	}
}
