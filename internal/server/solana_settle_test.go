/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

const testOpenSeq uint64 = 41

// serveReceipt signs a receipt for rc's ticket as the node does at the end
// of a request, and enters it in the ledger.
func (n *solanaNode) serveReceipt(t *testing.T, rc *requestContext) *ticket.UsageReceipt {
	t.Helper()
	r := &ticket.UsageReceipt{
		TicketID: rc.ticketID, ActualInputCount: 10, ActualOutputCount: 20, AmountCharged: 1_000,
		TtftMs: 40, DecodeMs: 60, InputUsageType: ticket.UsageTypeTokens, OutputUsageType: ticket.UsageTypeTokens,
		BodyHash: hex.EncodeToString(bytes.Repeat([]byte{0xab}, 32)), Deployment: n.deployment,
	}
	if err := r.Sign(context.Background(), n.node, n.node.pub().String()); err != nil {
		t.Fatal(err)
	}
	n.s.markServed(context.Background(), rc, r)
	return r
}

func (n *solanaNode) ticketID(t *testing.T, rc *requestContext) [16]byte {
	t.Helper()
	id, err := parseSolanaTicketID(rc.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// putTicket puts rc's ticket account on the fake cluster, open at openSeq.
func (n *solanaNode) putTicket(t *testing.T, rc *requestContext, openSeq uint64) {
	t.Helper()
	n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: openSeq, Payer: n.payer.pub()})
}

// rentPayer is who the program has pay a ticket's rent: the grant, when one
// pays, or payer's rent pool.
func (n *solanaNode) rentPayer(payer solana.PublicKey) solana.PublicKey {
	if !n.grant.IsZero() {
		return n.grant
	}
	return n.d.RentPool(payer)
}

// putTicketAs puts tk as rc's ticket account, its max_price, expiry and rent
// payer the ticket's own where tk leaves them zero.
func (n *solanaNode) putTicketAs(t *testing.T, rc *requestContext, tk zsescrow.Ticket) {
	t.Helper()
	if tk.MaxPrice == 0 {
		tk.MaxPrice = rc.admitted.MaxPrice
	}
	if tk.ExpiresAt == 0 {
		tk.ExpiresAt = rc.admitted.ExpiresAt.Unix()
	}
	if tk.RentPayer.IsZero() {
		tk.RentPayer = n.rentPayer(tk.Payer)
	}
	n.chain.Accounts[n.d.Ticket(n.d.Node(n.operatorID, n.nodeID), n.ticketID(t, rc))] = solanafake.TicketAccount(n.d.Program, tk)
}

// ackFor is the payer's payment_settle for r at openSeq, as its wallet signs it.
func (n *solanaNode) ackFor(t *testing.T, rc *requestContext, openSeq uint64, r *ticket.UsageReceipt) string {
	t.Helper()
	sig, err := zsescrow.SignReceiptAck(context.Background(), n.payer, n.payer.pub(), n.d, n.config.GenesisHash,
		n.operatorID, n.nodeID, n.ticketID(t, rc), openSeq, r)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func (n *solanaNode) postAck(t *testing.T, ticketID, paymentSettle string) *httptest.ResponseRecorder {
	t.Helper()
	body, err := wire.SealSettleAck(wire.SettleAck{TicketID: ticketID, SettleGroup: paymentSettle}, nodeSealRecipient(n.s))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, wire.SettleAckPath, bytes.NewReader(body))
	req.Header.Set("Content-Type", wire.SealedSettleAckContentType)
	w := httptest.NewRecorder()
	n.s.Handler().ServeHTTP(w, req)
	return w
}

// served is a request admitted with its open landed, its ticket account on
// the cluster and its receipt in the ledger. The fake cluster has one status
// for every signature, so the node's settle lands too unless a test clears it.
func (n *solanaNode) served(t *testing.T) (*requestContext, *ticket.UsageReceipt) {
	t.Helper()
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	n.chain.land("")
	n.putTicket(t, rc, testOpenSeq)
	return rc, n.serveReceipt(t, rc)
}

// A Solana node has no Algorand keystore, so its receipt is signed by the
// rail's key, the one the payer checks it against.
func TestSolanaReceipt_SignedByTheRailKey(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	if n.s.keystore != nil {
		t.Fatal("the fixture carries an Algorand keystore")
	}
	r, err := n.s.buildReceipt(context.Background(), rc, receiptInputs{InputTokens: 10, OutputTokens: 5})
	if err != nil {
		t.Fatalf("buildReceipt: %v", err)
	}
	if err := r.VerifyFor(ed25519.PublicKey(n.node.pub().Bytes()), n.deployment); err != nil {
		t.Errorf("the receipt doesn't verify under the node's signing key: %v", err)
	}
}

func TestServerClose_EndsTheRailsWatches(t *testing.T) {
	n := newSolanaNode(t)
	n.s.Close()
	select {
	case <-n.s.solana.ctx.Done():
	default:
		t.Error("Close left the rail's watches running")
	}
	(&Server{}).Close()
}

type labelSigner struct{ addr, msg string }

func (s *labelSigner) SignBytes(_ context.Context, addr string, msg []byte) ([]byte, error) {
	s.addr, s.msg = addr, string(msg)
	return []byte("sig:" + addr), nil
}

// Either rail's key derives the key: it signs a fixed label as the
// signing address.
func TestDeriveSafetyIDKey(t *testing.T) {
	signer := &labelSigner{}
	key, err := DeriveSafetyIDKey(context.Background(), signer, "ADDR")
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte("sig:ADDR"))
	if !bytes.Equal(key, want[:]) || signer.addr != "ADDR" || signer.msg != safetyIDKeyLabel {
		t.Errorf("key %x signed %q as %q, want %x over %q", key, signer.msg, signer.addr, want, safetyIDKeyLabel)
	}
	if _, err := DeriveSafetyIDKey(context.Background(), nil, "ADDR"); err == nil {
		t.Error("no signer derived a key")
	}
	if _, err := DeriveSafetyIDKey(context.Background(), signer, ""); err == nil {
		t.Error("no signing address derived a key")
	}
}

// The receipt's settle slot is the ticket's open_seq, once the open lands;
// without it the response goes out with no slot.
func TestSolanaSettleSlot(t *testing.T) {
	t.Run("landed", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, _ := n.served(t)
		slot, ok := n.s.solanaSettleSlot(context.Background(), rc)
		if !ok || slot != zsescrow.FormatOpenSeq(testOpenSeq) {
			t.Errorf("slot = %q, %v; want the ticket's open_seq %d", slot, ok, testOpenSeq)
		}
		// The fake lands every signature at slot 1. An RPC node behind the
		// one the open landed on would read the account as missing.
		n.chain.mu.Lock()
		minSlots := slices.Clone(n.chain.minSlots)
		n.chain.mu.Unlock()
		if len(minSlots) == 0 || minSlots[len(minSlots)-1] != 1 {
			t.Errorf("ticket read at minContextSlot %v, want the open's slot 1", minSlots)
		}
	})
	t.Run("landed and failed", func(t *testing.T) {
		n := newSolanaNode(t)
		rc := n.admit(t)
		if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
			t.Fatalf("verifyPaymentGroup: %v", err)
		}
		n.putTicket(t, rc, testOpenSeq)
		n.chain.landAt(rpc.Confirmed, `{"InstructionError":[2,{"Custom":1}]}`)
		if slot, ok := n.s.solanaSettleSlot(context.Background(), rc); ok {
			t.Errorf("slot %q for an open that failed", slot)
		}
	})
	t.Run("not landed", func(t *testing.T) {
		old := settleSlotWait
		settleSlotWait = 100 * time.Millisecond
		t.Cleanup(func() { settleSlotWait = old })
		n := newSolanaNode(t)
		rc := n.admit(t)
		if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
			t.Fatalf("verifyPaymentGroup: %v", err)
		}
		n.putTicket(t, rc, testOpenSeq)
		if slot, ok := n.s.solanaSettleSlot(context.Background(), rc); ok {
			t.Errorf("slot %q for an open that hasn't landed", slot)
		}
	})
	t.Run("another payer's ticket", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, _ := n.served(t)
		rc.admitted.PayerAddr = newSolKey(t).pub().String()
		if slot, ok := n.s.solanaSettleSlot(context.Background(), rc); ok {
			t.Errorf("slot %q for a ticket account naming another payer", slot)
		}
	})
	t.Run("sealed on the response", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, r := n.served(t)
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		rc.replyTo = id.Recipient()
		h := http.Header{}
		n.s.attachSettleGroupHeader(context.Background(), h, rc, r)
		slot, err := wire.OpenSealedHeader(h.Get(wire.SettleGroupHeader), rc.admitted.Key, rc.txID, rc.ticketID, wire.SealedHeaderSettleGroup)
		if err != nil || string(slot) != zsescrow.FormatOpenSeq(testOpenSeq) {
			t.Errorf("sealed slot = %q, %v; want the ticket's open_seq %d", slot, err, testOpenSeq)
		}
	})
	t.Run("sealed on the stream", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, r := n.served(t)
		id, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		sealer, err := wire.NewResponseSealerWithKey(id.Recipient(), rc.txID, rc.ticketID, rc.admitted.Key)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		sse, err := newSSEWriter(rec, sealer, &cryptoTimer{})
		if err != nil {
			t.Fatal(err)
		}
		sse.writeHeaders()
		n.s.emitStreamSettleGroup(context.Background(), sse, rc, r)
		_, data, found := strings.Cut(rec.Body.String(), "event: "+wire.StreamEventSettleGroup+"\ndata: ")
		if !found {
			t.Fatalf("no %s frame on the stream: %q", wire.StreamEventSettleGroup, rec.Body.String())
		}
		data, _, _ = strings.Cut(data, "\n")
		slot, err := wire.OpenSealedHeader(data, rc.admitted.Key, rc.txID, rc.ticketID, wire.SealedHeaderSettleGroup)
		if err != nil || string(slot) != zsescrow.FormatOpenSeq(testOpenSeq) {
			t.Errorf("stream slot = %q, %v; want the ticket's open_seq %d", slot, err, testOpenSeq)
		}
	})
}

// A client that hangs up while the receipt waits for the slot still leaves
// the ledger row: without it nothing claims the work, and refund_inactive
// refunds it in full.
func TestSolanaSettleSlot_DisconnectKeepsTheLedgerRow(t *testing.T) {
	n := newSolanaNode(t)
	n.s.settlement = cancelRefusingStore{n.s.settlement}
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	// The receipt path's persist context is the live request context.
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	r := &ticket.UsageReceipt{TicketID: rc.ticketID, AmountCharged: 1_000, Deployment: n.deployment}
	n.s.attachSettleGroupHeader(ctx, http.Header{}, rc, r)
	if ctx.Err() == nil {
		t.Fatal("the slot wait returned before the hang-up; the test proves nothing")
	}
	n.s.markServed(ctx, rc, r)
	if _, err := n.s.settlement.Get(context.Background(), rc.ticketID); err != nil {
		t.Errorf("ledger row after a hang-up during the slot wait: %v", err)
	}
}

// cancelRefusingStore refuses a write on a cancelled context, as the SQLite
// store's ExecContext does.
type cancelRefusingStore struct{ settlement.Store }

func (s cancelRefusingStore) MarkServed(ctx context.Context, e settlement.Entry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.MarkServed(ctx, e)
}

// The node submits the payer's ack as an Ed25519 precompile instruction over
// the ack digest ahead of its settle_cooperative, and answers 202 once the
// cluster accepts it.
func TestSolanaSettleAck_SubmitsTheNodesSettle(t *testing.T) {
	cases := []struct {
		name     string
		frozen   bool
		fallback zsescrow.RefundFallback
	}{
		{"payer can take the refund", false, zsescrow.NoFallback},
		// The refund goes to the treasury, so its USDC account is writable.
		{"payer's account frozen", true, zsescrow.FallbackWritable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			treasury := newSolKey(t).pub()
			n.chain.Accounts[n.d.Config()] = solanafake.ConfigAccount(n.d.Program, n.d.Mint, treasury)
			rc, r := n.served(t)
			if tc.frozen {
				// Frozen after the reserve, which refuses a frozen account.
				n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(n.d.Mint, n.payer.pub(), zsescrow.TokenFrozen)
			}
			before, _ := n.chain.sendLog()
			ack := n.ackFor(t, rc, testOpenSeq, r)
			if w := n.postAck(t, rc.ticketID, ack); w.Code != http.StatusAccepted {
				t.Fatalf("settle ack: %d %s", w.Code, w.Body.String())
			}
			sends, sent := n.chain.sendLog()
			if len(sends) != len(before)+1 || sends[len(before)].SkipPreflight {
				t.Fatalf("sends = %+v; want one preflight send of the settle", sends[len(before):])
			}
			tx, err := solana.ParseTransaction(sent[len(before)])
			if err != nil {
				t.Fatal(err)
			}
			sig, err := zsescrow.DecodeAckSignature(ack)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := zsescrow.ReceiptAckDigest(n.d, n.config.GenesisHash, n.operatorID, n.nodeID, n.ticketID(t, rc), testOpenSeq, r)
			if err != nil {
				t.Fatal(err)
			}
			end := zsescrow.Ending{Submitter: n.node.pub(), OperatorID: n.operatorID, NodeID: n.nodeID, TicketID: n.ticketID(t, rc),
				RentPayer: n.d.RentPool(n.payer.pub()), Payer: n.payer.pub()}
			if tc.fallback != zsescrow.NoFallback {
				end.Treasury, end.Fallback = treasury, tc.fallback
			}
			want, err := solana.Compile(n.node.pub(), solana.Hash{7}, []solana.Instruction{
				solana.SetComputeUnitLimit(settleComputeUnitLimit),
				solana.SetComputeUnitPrice(openComputeUnitPrice),
				solana.Ed25519Verify(n.payer.pub(), sig, digest[:]),
				n.d.SettleCooperative(end, zsescrow.ClaimFromReceipt(r)),
			}, solana.Legacy)
			if err != nil {
				t.Fatal(err)
			}
			got, _ := tx.Message.MarshalBinary()
			wantRaw, _ := want.MarshalBinary()
			if !bytes.Equal(got, wantRaw) {
				t.Error("the node sent another settle than the payer's ack over this receipt")
			}
			if !solana.VerifyStrict(n.node.pub(), got, tx.Signatures[0]) {
				t.Error("the settle is not signed by the node's signing key")
			}
			row, err := n.s.settlement.Get(context.Background(), rc.ticketID)
			if err != nil {
				t.Fatal(err)
			}
			if row.PayerAck != ack || row.OpenTxID != rc.txID {
				t.Errorf("ledger (open, ack) = (%q, %q); want (%q, %q)", row.OpenTxID, row.PayerAck, rc.txID, ack)
			}
		})
	}
}

// Each refusal sends nothing, and none names the ticket.
func TestSolanaSettleAck_Refusals(t *testing.T) {
	cases := []struct {
		name     string
		prep     func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (ticketID, ack string)
		wantCode int
		wantErr  string
	}{
		{"malformed", func(_ *testing.T, _ *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) (string, string) {
			return rc.ticketID, "not base64"
		}, http.StatusBadRequest, "bad_settle_ack"},
		{"unknown ticket", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			other := n.admit(t)
			return other.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusNotFound, "settle_ack_unknown_ticket"},
		// A reopened ticket at the same address has another open_seq.
		{"another open_seq", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq+1, r)
		}, http.StatusBadRequest, "settle_ack_mismatch"},
		{"another receipt", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			other := *r
			other.AmountCharged++
			if err := other.Sign(context.Background(), n.node, n.node.pub().String()); err != nil {
				t.Fatal(err)
			}
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, &other)
		}, http.StatusBadRequest, "settle_ack_mismatch"},
		{"not the payer's signature", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			stranger := newSolKey(t)
			sig, err := zsescrow.SignReceiptAck(context.Background(), stranger, stranger.pub(), n.d, n.config.GenesisHash,
				n.operatorID, n.nodeID, n.ticketID(t, rc), testOpenSeq, r)
			if err != nil {
				t.Fatal(err)
			}
			return rc.ticketID, sig
		}, http.StatusBadRequest, "settle_ack_mismatch"},
		// The id opened again by another payer, who signs the old receipt at
		// the new open_seq: its signature verifies, but it isn't this
		// receipt's payer.
		{"another payer's ticket", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			stranger := newSolKey(t)
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: testOpenSeq + 1, Payer: stranger.pub()})
			sig, err := zsescrow.SignReceiptAck(context.Background(), stranger, stranger.pub(), n.d, n.config.GenesisHash,
				n.operatorID, n.nodeID, n.ticketID(t, rc), testOpenSeq+1, r)
			if err != nil {
				t.Fatal(err)
			}
			return rc.ticketID, sig
		}, http.StatusBadRequest, "settle_ack_mismatch"},
		// The ledger has it served, so a missing account is as likely an RPC
		// node behind.
		{"ticket account missing", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			delete(n.chain.Accounts, n.d.Ticket(n.d.Node(n.operatorID, n.nodeID), n.ticketID(t, rc)))
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusServiceUnavailable, "settle_ack_unavailable"},
		{"past the deadline", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: testOpenSeq, Payer: n.payer.pub(),
				ExpiresAt: time.Now().Add(-time.Minute).Unix(), Grace: 30})
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusConflict, "settle_ack_too_late"},
		{"frozen", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketFrozen, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusConflict, "settle_ack_rejected"},
		{"the payer's first half", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByPayer, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusConflict, "settle_ack_rejected"},
		{"the node's claim at other fields", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			pending := zsescrow.ClaimFromReceipt(r)
			pending.Amount++
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Pending: pending})
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusConflict, "settle_ack_rejected"},
		{"already settled", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) (string, string) {
			ctx := context.Background()
			if _, err := n.s.settlement.ClaimNextDue(ctx, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if err := n.s.settlement.MarkSettled(ctx, rc.ticketID, 0, time.Now()); err != nil {
				t.Fatal(err)
			}
			return rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)
		}, http.StatusConflict, "settle_ack_too_late"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.served(t)
			n.tracksEnd(t)
			before, _ := n.chain.sendLog()
			ticketID, ack := tc.prep(t, n, rc, r)
			w := n.postAck(t, ticketID, ack)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), tc.wantErr) {
				t.Errorf("settle ack = %d %s; want %d %s", w.Code, w.Body.String(), tc.wantCode, tc.wantErr)
			}
			if strings.Contains(w.Body.String(), ticketID) {
				t.Error("a plaintext refusal names the ticket")
			}
			n.tracksEnd(t)
			if after, _ := n.chain.sendLog(); len(after) != len(before) {
				t.Errorf("%d sends after a refusal", len(after)-len(before))
			}
			row, err := n.s.settlement.Get(context.Background(), rc.ticketID)
			if err != nil {
				t.Fatal(err)
			}
			if row.PayerAck != "" {
				t.Errorf("a refused ack was kept: %q", row.PayerAck)
			}
		})
	}
}

// The node's own claim at the receipt's fields is no bar: the payer's ack
// settles over it.
func TestSolanaSettleAck_OverTheNodesClaim(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.served(t)
	n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(),
		Pending: zsescrow.ClaimFromReceipt(r)})
	if w := n.postAck(t, rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)); w.Code != http.StatusAccepted {
		t.Errorf("settle ack = %d %s; want 202", w.Code, w.Body.String())
	}
}

// The cluster's refusal costs the one preflight send and no resend; a
// blockhash it doesn't know is the node's to retry, not a verdict.
func TestSolanaSettleAck_ClusterRefusal(t *testing.T) {
	cases := []struct {
		name, txErr string
		wantCode    int
		wantErr     string
	}{
		{"program refusal", `{"InstructionError":[3,{"Custom":6005}]}`, http.StatusConflict, "settle_ack_rejected"},
		{"node short of SOL", `"InsufficientFundsForFee"`, http.StatusConflict, "settle_ack_rejected"},
		{"blockhash gone", `"BlockhashNotFound"`, http.StatusServiceUnavailable, "settle_ack_unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.served(t)
			n.tracksEnd(t)
			before, _ := n.chain.sendLog()
			n.chain.sendErr = preflightRefusal(tc.txErr)
			ack := n.ackFor(t, rc, testOpenSeq, r)
			w := n.postAck(t, rc.ticketID, ack)
			if w.Code != tc.wantCode || !strings.Contains(w.Body.String(), tc.wantErr) {
				t.Errorf("settle ack = %d %s; want %d %s", w.Code, w.Body.String(), tc.wantCode, tc.wantErr)
			}
			n.tracksEnd(t)
			if after, _ := n.chain.sendLog(); len(after) != len(before)+1 {
				t.Errorf("%d sends, want the one preflight send", len(after)-len(before))
			}
			// The ack passed every check the node makes, so it is kept for
			// the driver even when the cluster refuses this settle: the
			// driver reads the ticket again before it sends one.
			if row, err := n.s.settlement.Get(context.Background(), rc.ticketID); err != nil || row.PayerAck != ack {
				t.Errorf("kept ack = %q, %v; want the payer's", row.PayerAck, err)
			}
		})
	}
}

// The program accepts a cooperative settle through the deadline second
// itself (`now <= t.deadline()`), so the node does too.
func TestSettleCooperativeRefusal_Deadline(t *testing.T) {
	tk := &zsescrow.Ticket{Status: zsescrow.TicketOpen, ExpiresAt: 1_000_000, Grace: 30}
	if _, ok := settleCooperativeRefusal(tk, zsescrow.ClaimFields{}, time.Unix(tk.Deadline(), 0)); !ok {
		t.Error("refused at the deadline second, which the program accepts")
	}
	if code, ok := settleCooperativeRefusal(tk, zsescrow.ClaimFields{}, time.Unix(tk.Deadline()+1, 0)); ok || code != "settle_ack_too_late" {
		t.Errorf("past the deadline = %q, %v; want settle_ack_too_late", code, ok)
	}
}

// The settle's compute budget as a literal: the exact-bytes test builds its
// expected transaction from the same constant, so it can't see the budget
// change. The settle used 20,540 units on a local validator.
func TestSettleComputeUnitLimit(t *testing.T) {
	if settleComputeUnitLimit != 60_000 {
		t.Errorf("settle compute unit limit %d, want 60,000", settleComputeUnitLimit)
	}
}

// Only the program writes an account at a ticket's or the Config's address,
// so one it doesn't own is none: no ticket to settle, no treasury to trust.
func TestSolanaSettle_ForeignOwnedAccounts(t *testing.T) {
	t.Run("ticket", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, _ := n.served(t)
		key := n.d.Ticket(n.d.Node(n.operatorID, n.nodeID), n.ticketID(t, rc))
		n.chain.Accounts[key].Owner = newSolKey(t).pub()
		if tk, err := n.s.solana.readTicket(context.Background(), n.operatorID, n.nodeID, n.ticketID(t, rc), 0); tk != nil || err != nil {
			t.Errorf("readTicket = %+v, %v; want none", tk, err)
		}
	})
	t.Run("config", func(t *testing.T) {
		n := newSolanaNode(t)
		cfg := solanafake.ConfigAccount(n.d.Program, n.d.Mint, newSolKey(t).pub())
		cfg.Owner = newSolKey(t).pub()
		n.chain.Accounts[n.d.Config()] = cfg
		rc, r := n.served(t)
		// A payer whose refund needs the treasury.
		n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(n.d.Mint, n.payer.pub(), zsescrow.TokenFrozen)
		before, _ := n.chain.sendLog()
		w := n.postAck(t, rc.ticketID, n.ackFor(t, rc, testOpenSeq, r))
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "settle_ack_unavailable") {
			t.Errorf("settle ack = %d %s; want 503 settle_ack_unavailable", w.Code, w.Body.String())
		}
		if after, _ := n.chain.sendLog(); len(after) != len(before) {
			t.Errorf("%d sends on a Config the program doesn't own", len(after)-len(before))
		}
	})
}

func TestClassifySettleTxErr(t *testing.T) {
	cases := []struct {
		txErr, want string
		nodeFee     bool
	}{
		{`"InsufficientFundsForFee"`, "node_fee", true},
		{`{"InsufficientFundsForRent":{"account_index":0}}`, "node_fee", true},
		{`"AccountNotFound"`, "node_fee", true},
		{`{"InstructionError":[3,{"Custom":6005}]}`, "program error 6005", false},
		{`{"InstructionError":[2,"InvalidAccountData"]}`, "instruction error", false},
		{`"BlockhashNotFound"`, "BlockhashNotFound", false},
		{`null`, "other", false},
	}
	for _, tc := range cases {
		if got, fee := classifySettleTxErr([]byte(tc.txErr)); got != tc.want || fee != tc.nodeFee {
			t.Errorf("classifySettleTxErr(%s) = %q, %v; want %q, %v", tc.txErr, got, fee, tc.want, tc.nodeFee)
		}
	}
}

// A send without the cluster's verdict may have reached it: the ack is
// accepted if the settle lands within the window and refused if it lands
// and fails. One that hasn't landed is refused, and the node keeps sending
// it: it wants this transaction landed, and a signature lands once.
func TestSolanaSettleAck_SendWithoutAVerdict(t *testing.T) {
	t.Run("lands and fails", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, r := n.served(t)
		n.tracksEnd(t)
		n.chain.sendErr = errors.New("connection reset")
		n.chain.landAt(rpc.Confirmed, `{"InstructionError":[3,{"Custom":6005}]}`)
		w := n.postAck(t, rc.ticketID, n.ackFor(t, rc, testOpenSeq, r))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "settle_ack_rejected") {
			t.Errorf("settle ack = %d %s; want 409 settle_ack_rejected", w.Code, w.Body.String())
		}
	})
	t.Run("lands", func(t *testing.T) {
		n := newSolanaNode(t)
		rc, r := n.served(t)
		n.chain.sendErr = errors.New("connection reset")
		if w := n.postAck(t, rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)); w.Code != http.StatusAccepted {
			t.Errorf("settle ack = %d %s; want 202", w.Code, w.Body.String())
		}
	})
	t.Run("never lands", func(t *testing.T) {
		n := newSolanaNode(t)
		n.s.cfg.Zs.MempoolPollTimeout = 100 * time.Millisecond
		rc, r := n.served(t)
		n.tracksEnd(t)
		n.chain.sendErr = errors.New("connection reset")
		n.chain.mu.Lock()
		n.chain.status = nil
		n.chain.mu.Unlock()
		before, _ := n.chain.sendLog()
		ack := n.ackFor(t, rc, testOpenSeq, r)
		w := n.postAck(t, rc.ticketID, ack)
		if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "settle_ack_unavailable") {
			t.Errorf("settle ack = %d %s; want 503 settle_ack_unavailable", w.Code, w.Body.String())
		}
		if row, err := n.s.settlement.Get(context.Background(), rc.ticketID); err != nil || row.PayerAck != ack {
			t.Errorf("kept ack = %q, %v; want the payer's, for a settle sent again", row.PayerAck, err)
		}
		deadline := time.Now().Add(2 * openRebroadcastInterval)
		for {
			sends, _ := n.chain.sendLog()
			if len(sends) >= len(before)+2 {
				if !sends[len(before)+1].SkipPreflight {
					t.Errorf("resend %+v, want it without preflight", sends[len(before)+1])
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d sends; want the settle resent after the window", len(sends)-len(before))
			}
			time.Sleep(50 * time.Millisecond)
		}
	})
}
