/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/settlement"
)

const (
	// testTicketFeeBps is the ticket's fee snapshot, apart from the
	// Config's 100, so a refund shows which one it was computed at.
	testTicketFeeBps = 250
	testRetryDelay   = time.Minute
	// testGrace is the ticket's grace in seconds, so a deadline read as the
	// bare expiry shows.
	testGrace = 600
	// testPastDeadline moves the driver's clock past the ticket's deadline
	// and the lapse skew.
	testPastDeadline = 2 * time.Hour
)

func (n *solanaNode) driver(t *testing.T, now func() time.Time) *SolanaDriver {
	t.Helper()
	d, err := n.s.NewSolanaDriver(SolanaDriverConfig{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), MaxAttempts: 3, RetryDelay: testRetryDelay, MaxLapseAttempts: 2, Now: now,
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// servedForDriver is served with the open's own track ended and the ticket
// carrying its own fee snapshot.
func (n *solanaNode) servedForDriver(t *testing.T) (*requestContext, *ticket.UsageReceipt) {
	t.Helper()
	rc, r := n.served(t)
	n.tracksEnd(t)
	n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: testOpenSeq, Payer: n.payer.pub(), FeeBps: testTicketFeeBps, Grace: testGrace})
	return rc, r
}

// deadline is rc's ticket's deadline as the fixtures build it.
func deadline(rc *requestContext) time.Time {
	return rc.admitted.ExpiresAt.Add(testGrace * time.Second).Truncate(time.Second)
}

func (n *solanaNode) ticketKey(t *testing.T, rc *requestContext) solana.PublicKey {
	t.Helper()
	return n.d.Ticket(n.d.Node(n.operatorID, n.nodeID), n.ticketID(t, rc))
}

func (n *solanaNode) row(t *testing.T, rc *requestContext) settlement.Entry {
	t.Helper()
	e, err := n.s.settlement.Get(context.Background(), rc.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func (n *solanaNode) openSig(t *testing.T, rc *requestContext) solana.Signature {
	t.Helper()
	sig, err := solana.ParseSignature(rc.txID)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

// preflightSends are the sends after the first skip that simulated: the
// node's own sends, not its resends.
func (n *solanaNode) preflightSends(skip int) [][]byte {
	opts, raws := n.chain.sendLog()
	var out [][]byte
	for i := skip; i < len(opts); i++ {
		if !opts[i].SkipPreflight {
			out = append(out, raws[i])
		}
	}
	return out
}

// endingMessage is the message of the node's ending of rc's ticket: pre,
// when set, then ix.
func (n *solanaNode) endingMessage(t *testing.T, pre *solana.Instruction, ix solana.Instruction) []byte {
	t.Helper()
	ixs := []solana.Instruction{solana.SetComputeUnitLimit(60_000), solana.SetComputeUnitPrice(openComputeUnitPrice)}
	if pre != nil {
		ixs = append(ixs, *pre)
	}
	m, err := solana.Compile(n.node.pub(), solana.Hash{7}, append(ixs, ix), solana.Legacy)
	if err != nil {
		t.Fatal(err)
	}
	b, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (n *solanaNode) end(t *testing.T, rc *requestContext) zsescrow.Ending {
	return zsescrow.Ending{Submitter: n.node.pub(), OperatorID: n.operatorID, NodeID: n.nodeID, TicketID: n.ticketID(t, rc),
		RentPayer: n.rentPayer(n.payer.pub()), Payer: n.payer.pub(), Grant: n.grant}
}

// sentMessage parses one sent transaction, checking the node signed it.
func (n *solanaNode) sentMessage(t *testing.T, raw []byte) ([]byte, solana.Signature) {
	t.Helper()
	tx, err := solana.ParseTransaction(raw)
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := tx.Message.MarshalBinary()
	if !solana.VerifyStrict(n.node.pub(), msg, tx.Signatures[0]) {
		t.Error("the ending is not signed by the node's signing key")
	}
	return msg, tx.Signatures[0]
}

func refundAt(r *ticket.UsageReceipt, maxPrice, feeBps uint64) uint64 {
	return settle.ComputeFeeBreakdown(r.AmountCharged, maxPrice, feeBps, 0).Refund
}

// With no ack kept the node claims an open ticket, reading it at the slot
// its open landed in, and parks the row until the ticket's deadline.
func TestSolanaDriver_ClaimsAnOpenTicket(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.servedForDriver(t)
	n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 77, ConfirmationStatus: rpc.Finalized})
	fields := zsescrow.ClaimFromReceipt(r)
	claimed := zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), FeeBps: testTicketFeeBps, Grace: testGrace, Pending: fields}
	n.chain.onSend = func([]byte) { n.putTicketAs(t, rc, claimed) }
	n.chain.mu.Lock()
	n.chain.minSlots = nil
	n.chain.mu.Unlock()
	before, _ := n.chain.sendLog()

	n.driver(t, time.Now).drainReady(context.Background())

	sends := n.preflightSends(len(before))
	if len(sends) != 1 {
		t.Fatalf("%d sends, want the one claim", len(sends))
	}
	msg, sig := n.sentMessage(t, sends[0])
	if !bytes.Equal(msg, n.endingMessage(t, nil, n.d.Claim(n.end(t, rc), fields))) {
		t.Error("the node sent another transaction than its claim at the receipt's fields")
	}
	n.chain.mu.Lock()
	minSlots := append([]uint64(nil), n.chain.minSlots...)
	n.chain.mu.Unlock()
	if len(minSlots) == 0 || minSlots[0] != 77 {
		t.Errorf("first ticket read at minContextSlot %v, want the open's slot 77", minSlots)
	}
	row := n.row(t, rc)
	if row.Status != settlement.StatusPendingLapse || row.SettleTxID != sig.String() {
		t.Errorf("row = %s with txid %q; want pending_lapse with the claim's %s", row.Status, row.SettleTxID, sig)
	}
	if want := deadline(rc).Add(30 * time.Second); !row.LapseDeadline.Equal(want) {
		t.Errorf("lapse deadline %v, want the ticket's deadline plus 30 s, %v", row.LapseDeadline, want)
	}
}

// With the payer's ack kept the node settles on it, ahead of an Ed25519
// instruction over the digest at the ticket's open_seq, and records the
// refund at the ticket's own fee snapshot.
func TestSolanaDriver_SettlesOnTheKeptAck(t *testing.T) {
	for _, st := range []zsescrow.TicketStatus{zsescrow.TicketOpen, zsescrow.TicketPendingByOperator} {
		t.Run(st.String(), func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			fields := zsescrow.ClaimFromReceipt(r)
			tk := zsescrow.Ticket{Status: st, OpenSeq: testOpenSeq, Payer: n.payer.pub(), FeeBps: testTicketFeeBps, Grace: testGrace}
			if st == zsescrow.TicketPendingByOperator {
				tk.Pending = fields
			}
			n.putTicketAs(t, rc, tk)
			ack := n.ackFor(t, rc, testOpenSeq, r)
			if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, ack); err != nil {
				t.Fatal(err)
			}
			n.chain.onSend = func([]byte) { delete(n.chain.Accounts, n.ticketKey(t, rc)) }
			before, _ := n.chain.sendLog()

			n.driver(t, time.Now).drainReady(context.Background())

			sends := n.preflightSends(len(before))
			if len(sends) != 1 {
				t.Fatalf("%d sends, want the one settle", len(sends))
			}
			sig, err := zsescrow.DecodeAckSignature(ack)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := zsescrow.ReceiptAckDigest(n.d, n.config.GenesisHash, n.operatorID, n.nodeID, n.ticketID(t, rc), testOpenSeq, r)
			if err != nil {
				t.Fatal(err)
			}
			verify := solana.Ed25519Verify(n.payer.pub(), sig, digest[:])
			msg, _ := n.sentMessage(t, sends[0])
			if !bytes.Equal(msg, n.endingMessage(t, &verify, n.d.SettleCooperative(n.end(t, rc), fields))) {
				t.Error("the node sent another transaction than the settle on the payer's ack")
			}
			row := n.row(t, rc)
			if row.Status != settlement.StatusSettled || row.PayerRefund != refundAt(r, rc.admitted.MaxPrice, testTicketFeeBps) {
				t.Errorf("row = %s refund %d; want settled at %d", row.Status, row.PayerRefund, refundAt(r, rc.admitted.MaxPrice, testTicketFeeBps))
			}
		})
	}
}

// A kept ack that no longer signs the ticket as it stands costs the node
// a failing Ed25519 instruction, so it claims instead.
func TestSolanaDriver_StaleAckClaims(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.servedForDriver(t)
	if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, n.ackFor(t, rc, testOpenSeq+1, r)); err != nil {
		t.Fatal(err)
	}
	before, _ := n.chain.sendLog()
	n.driver(t, time.Now).drainReady(context.Background())
	sends := n.preflightSends(len(before))
	if len(sends) != 1 {
		t.Fatalf("%d sends, want one", len(sends))
	}
	msg, _ := n.sentMessage(t, sends[0])
	if !bytes.Equal(msg, n.endingMessage(t, nil, n.d.Claim(n.end(t, rc), zsescrow.ClaimFromReceipt(r)))) {
		t.Error("a stale ack was sent rather than the node's claim")
	}
}

// The node's claim answers the payer's first half: it settles if the
// fields match and freezes the ticket if not.
func TestSolanaDriver_AnswersThePayersHalf(t *testing.T) {
	cases := []struct {
		name   string
		after  func(n *solanaNode, rc *requestContext) // the cluster applying the claim
		status settlement.Status
	}{
		{"fields match", func(n *solanaNode, rc *requestContext) { delete(n.chain.Accounts, n.ticketKey(t, rc)) }, settlement.StatusSettled},
		{"fields differ", func(n *solanaNode, rc *requestContext) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketFrozen, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
		}, settlement.StatusFailed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByPayer, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
			n.chain.onSend = func([]byte) { tc.after(n, rc) }
			before, _ := n.chain.sendLog()
			n.driver(t, time.Now).drainReady(context.Background())
			sends := n.preflightSends(len(before))
			if len(sends) != 1 {
				t.Fatalf("%d sends, want the one claim", len(sends))
			}
			msg, _ := n.sentMessage(t, sends[0])
			if !bytes.Equal(msg, n.endingMessage(t, nil, n.d.Claim(n.end(t, rc), zsescrow.ClaimFromReceipt(r)))) {
				t.Error("the node sent another transaction than its claim")
			}
			if got := n.row(t, rc).Status; got != tc.status {
				t.Errorf("row = %s, want %s", got, tc.status)
			}
		})
	}
}

// A settle_cooperative the program refused forgets the kept ack, so the
// next attempt claims; one the program never judged keeps it.
func TestSolanaDriver_RefusedAckIsForgotten(t *testing.T) {
	cases := []struct {
		name string
		prep func(n *solanaNode)
		kept bool
	}{
		{"refused in preflight", func(n *solanaNode) {
			n.chain.sendErr = preflightRefusal(`{"InstructionError":[3,{"Custom":6010}]}`)
		}, false},
		{"the signature refused", func(n *solanaNode) {
			n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,"InvalidInstructionData"]}`)
		}, false},
		{"landed and failed", func(n *solanaNode) { n.chain.landAt(rpc.Confirmed, `{"InstructionError":[3,{"Custom":6010}]}`) }, false},
		{"blockhash not found", func(n *solanaNode) { n.chain.sendErr = preflightRefusal(`"BlockhashNotFound"`) }, true},
		{"the node's fee", func(n *solanaNode) { n.chain.sendErr = preflightRefusal(`"InsufficientFundsForFee"`) }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized})
			ack := n.ackFor(t, rc, testOpenSeq, r)
			if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, ack); err != nil {
				t.Fatal(err)
			}
			tc.prep(n)
			now := time.Now()
			d := n.driver(t, func() time.Time { return now })
			d.drainReady(context.Background())
			if got := n.row(t, rc); got.Status != settlement.StatusServed || (got.PayerAck == ack) != tc.kept {
				t.Fatalf("row = %s ack kept %v; want served, kept %v", got.Status, got.PayerAck == ack, tc.kept)
			}

			n.chain.mu.Lock()
			n.chain.sendErr = nil
			n.chain.mu.Unlock()
			n.chain.land("")
			before, _ := n.chain.sendLog()
			now = now.Add(testRetryDelay)
			d.drainReady(context.Background())
			sends := n.preflightSends(len(before))
			if len(sends) != 1 {
				t.Fatalf("%d sends on the next attempt, want one", len(sends))
			}
			msg, _ := n.sentMessage(t, sends[0])
			claim := bytes.Equal(msg, n.endingMessage(t, nil, n.d.Claim(n.end(t, rc), zsescrow.ClaimFromReceipt(r))))
			if claim == tc.kept {
				t.Errorf("next attempt claimed = %v, want %v", claim, !tc.kept)
			}
		})
	}
}

// Only a status at confirmed or past it is the open's: one at processed may
// be on an abandoned fork, so the read isn't held to its slot and a landed
// failure there doesn't fail the row.
func TestSolanaDriver_ProcessedOpenIsNoStatus(t *testing.T) {
	n := newSolanaNode(t)
	rc, _ := n.servedForDriver(t)
	n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 77, ConfirmationStatus: rpc.Processed, Err: json.RawMessage(`{"InstructionError":[2,{"Custom":1}]}`)})
	n.chain.mu.Lock()
	n.chain.minSlots = nil
	n.chain.mu.Unlock()
	before, _ := n.chain.sendLog()
	n.driver(t, time.Now).drainReady(context.Background())
	if sends := n.preflightSends(len(before)); len(sends) != 1 {
		t.Errorf("%d sends, want the claim", len(sends))
	}
	n.chain.mu.Lock()
	defer n.chain.mu.Unlock()
	if len(n.chain.minSlots) == 0 || n.chain.minSlots[0] != 0 {
		t.Errorf("first read at minContextSlot %v, want 0", n.chain.minSlots)
	}
}

func TestConfirmedStatus(t *testing.T) {
	one := uint64(1)
	for _, tc := range []struct {
		st   *rpc.SignatureStatus
		want bool
	}{
		{nil, false},
		{&rpc.SignatureStatus{ConfirmationStatus: rpc.Processed}, false},
		{&rpc.SignatureStatus{ConfirmationStatus: rpc.Confirmed}, true},
		{&rpc.SignatureStatus{ConfirmationStatus: rpc.Finalized}, true},
		{&rpc.SignatureStatus{}, true},
		{&rpc.SignatureStatus{Confirmations: &one}, false},
	} {
		if got := confirmedStatus(tc.st); got != tc.want {
			t.Errorf("confirmedStatus(%+v) = %v, want %v", tc.st, got, tc.want)
		}
	}
}

// A row without an expiry, from before the ledger kept one, judges the
// ticket by its payer alone.
func TestOurs(t *testing.T) {
	payer := newSolKey(t).pub()
	tk := &zsescrow.Ticket{Payer: payer, ExpiresAt: 1_000}
	for _, tc := range []struct {
		name string
		e    settlement.Entry
		want bool
	}{
		{"same payer and expiry", settlement.Entry{PayerAddr: payer.String(), ExpiresAt: time.Unix(1_000, 0)}, true},
		{"no expiry on the row", settlement.Entry{PayerAddr: payer.String()}, true},
		{"another expiry", settlement.Entry{PayerAddr: payer.String(), ExpiresAt: time.Unix(1_001, 0)}, false},
		{"another payer", settlement.Entry{PayerAddr: newSolKey(t).pub().String(), ExpiresAt: time.Unix(1_000, 0)}, false},
	} {
		if got := ours(tk, tc.e); got != tc.want {
			t.Errorf("%s: ours = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The open's landing window ends exactly solanaOpenLandingWindow after the
// work was served.
func TestSolanaDriver_LandingWindowBoundary(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset time.Duration // past ServedAt + the window
		want   settlement.Status
	}{
		{"just inside", -time.Nanosecond, settlement.StatusServed},
		{"at the end", 0, settlement.StatusFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, _ := n.servedForDriver(t)
			delete(n.chain.Accounts, n.ticketKey(t, rc))
			n.chain.statusFor(n.openSig(t, rc), nil)
			at := n.row(t, rc).ServedAt.Add(solanaOpenLandingWindow + tc.offset)
			n.driver(t, func() time.Time { return at }).drainReady(context.Background())
			if got := n.row(t, rc); got.Status != tc.want {
				t.Errorf("row = %s (%s), want %s", got.Status, got.LastError, tc.want)
			}
		})
	}
}

// A refused claim leaves a kept ack alone: only a settle_cooperative sent on
// it says anything about the ack.
func TestSolanaDriver_RefusedClaimKeepsTheAck(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.servedForDriver(t)
	n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByPayer, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Grace: testGrace})
	ack := n.ackFor(t, rc, testOpenSeq, r)
	if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, ack); err != nil {
		t.Fatal(err)
	}
	n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":6010}]}`)
	n.driver(t, time.Now).drainReady(context.Background())
	if got := n.row(t, rc); got.PayerAck != ack {
		t.Error("a refused claim forgot the kept ack")
	}
}

// The lapse budget gives up on its last attempt.
func TestSolanaDriver_LapseBudget(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.servedForDriver(t)
	n.pendingLapseRow(t, rc, r)
	n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":6010}]}`)
	now := time.Now().Add(testPastDeadline)
	d := n.driver(t, func() time.Time { return now })
	d.drainLapseReady(context.Background())
	if row := n.row(t, rc); row.Status != settlement.StatusPendingLapse || row.LapseAttempts != 1 {
		t.Fatalf("row = %s lapse attempts %d; want pending_lapse, 1", row.Status, row.LapseAttempts)
	}
	now = now.Add(testRetryDelay)
	d.drainLapseReady(context.Background())
	if row := n.row(t, rc); row.Status != settlement.StatusFailed {
		t.Errorf("after the budget of %d row = %s (lapse attempts %d), want failed", d.cfg.MaxLapseAttempts, row.Status, row.LapseAttempts)
	}
}

// A driver stopping mid-ending leaves the row settling under the ending's
// signature, for Recover.
func TestSolanaDriver_ShutdownLeavesTheRowForRecover(t *testing.T) {
	n := newSolanaNode(t)
	rc, _ := n.servedForDriver(t)
	n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized})
	n.chain.mu.Lock()
	n.chain.status = nil
	n.chain.mu.Unlock()
	// The rail stopping under the ending's watch.
	n.chain.onSend = func([]byte) { n.s.solana.cancel() }
	before, _ := n.chain.sendLog()
	n.driver(t, time.Now).drainReady(context.Background())
	sends := n.preflightSends(len(before))
	if len(sends) != 1 {
		t.Fatalf("%d sends, want one", len(sends))
	}
	_, sig := n.sentMessage(t, sends[0])
	if row := n.row(t, rc); row.Status != settlement.StatusSettling || row.SettleTxID != sig.String() || row.Attempts != 1 {
		t.Errorf("row = %s txid %q attempts %d; want settling under %s, 1", row.Status, row.SettleTxID, row.Attempts, sig)
	}
}

// What the driver reads decides the row without a send.
func TestSolanaDriver_SendsNothing(t *testing.T) {
	cases := []struct {
		name   string
		prep   func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt)
		now    time.Duration // the driver's clock past the real one
		status settlement.Status
		// refundFee, when set, is the fee the recorded refund is at.
		refundFee uint64
	}{
		{"closed before the driver", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
		}, 0, settlement.StatusSettled, 100},
		{"another payer's ticket at the address", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: testOpenSeq + 1, Payer: newSolKey(t).pub()})
		}, 0, settlement.StatusSettled, 100},
		{"the payer's later ticket at the address", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketOpen, OpenSeq: testOpenSeq + 1, Payer: n.payer.pub(),
				ExpiresAt: rc.admitted.ExpiresAt.Unix() + 60})
		}, 0, settlement.StatusSettled, 100},
		{"the open failed", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
			n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized, Err: json.RawMessage(`{"InstructionError":[2,{"Custom":1}]}`)})
		}, 0, settlement.StatusFailed, 0},
		{"the open not landed yet", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
			n.chain.statusFor(n.openSig(t, rc), nil)
		}, 0, settlement.StatusServed, 0},
		{"the open not landed at the window's end", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
			n.chain.statusFor(n.openSig(t, rc), nil)
		}, solanaOpenLandingWindow - time.Second, settlement.StatusServed, 0},
		{"the open never landed", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
			n.chain.statusFor(n.openSig(t, rc), nil)
		}, solanaOpenLandingWindow, settlement.StatusFailed, 0},
		{"frozen", func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketFrozen, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
		}, 0, settlement.StatusFailed, 0},
		{"past the deadline unclaimed", nil, testPastDeadline, settlement.StatusFailed, 0},
		{"the claim standing", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Grace: testGrace, Pending: zsescrow.ClaimFromReceipt(r)})
		}, 0, settlement.StatusPendingLapse, 0},
		// Reposting the claim would be a no-op at the node's fee.
		{"the claim standing with a stale ack", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Grace: testGrace, Pending: zsescrow.ClaimFromReceipt(r)})
			if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, n.ackFor(t, rc, testOpenSeq+1, r)); err != nil {
				t.Fatal(err)
			}
		}, 0, settlement.StatusPendingLapse, 0},
		// The ack is kept, but the window for it has closed: the claim lapses.
		{"the claim standing past the deadline", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(),
				Grace: testGrace, Pending: zsescrow.ClaimFromReceipt(r)})
			if err := n.s.settlement.RecordPayerAck(context.Background(), rc.ticketID, n.ackFor(t, rc, testOpenSeq, r)); err != nil {
				t.Fatal(err)
			}
		}, testPastDeadline, settlement.StatusPendingLapse, 0},
		{"another claim on chain", func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) {
			other := zsescrow.ClaimFromReceipt(r)
			other.Amount++
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Pending: other})
		}, 0, settlement.StatusFailed, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			if tc.prep != nil {
				tc.prep(t, n, rc, r)
			}
			before, _ := n.chain.sendLog()
			n.driver(t, func() time.Time { return time.Now().Add(tc.now) }).drainReady(context.Background())
			if sends := n.preflightSends(len(before)); len(sends) != 0 {
				t.Errorf("%d sends, want none", len(sends))
			}
			row := n.row(t, rc)
			if row.Status != tc.status {
				t.Errorf("row = %s (%s), want %s", row.Status, row.LastError, tc.status)
			}
			if tc.refundFee != 0 && row.PayerRefund != refundAt(r, rc.admitted.MaxPrice, tc.refundFee) {
				t.Errorf("refund %d, want %d at %d bps", row.PayerRefund, refundAt(r, rc.admitted.MaxPrice, tc.refundFee), tc.refundFee)
			}
		})
	}
}

// A refused or failed ending goes back for another attempt after the retry
// delay, and the last attempt in the budget gives up.
func TestSolanaDriver_RetriesAFailedEnding(t *testing.T) {
	cases := []struct {
		name string
		prep func(n *solanaNode, rc *requestContext)
	}{
		{"preflight refusal", func(n *solanaNode, _ *requestContext) {
			n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":6010}]}`)
		}},
		{"landed and failed", func(n *solanaNode, rc *requestContext) {
			n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized})
			n.chain.landAt(rpc.Finalized, `{"InstructionError":[2,{"Custom":6010}]}`)
		}},
		{"expired", func(n *solanaNode, rc *requestContext) {
			n.chain.statusFor(n.openSig(t, rc), &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized})
			n.chain.mu.Lock()
			n.chain.status = nil
			n.chain.mu.Unlock()
			n.chain.setHeight(1_000)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, _ := n.servedForDriver(t)
			tc.prep(n, rc)
			now := time.Now()
			d := n.driver(t, func() time.Time { return now })
			d.drainReady(context.Background())
			row := n.row(t, rc)
			if row.Status != settlement.StatusServed || row.Attempts != 1 || !row.NotBefore.Equal(now.Add(testRetryDelay)) {
				t.Errorf("row = %s attempts %d not_before %v; want served, 1, %v", row.Status, row.Attempts, row.NotBefore, now.Add(testRetryDelay))
			}
			for i := 0; i < 2; i++ {
				now = now.Add(testRetryDelay)
				d.drainReady(context.Background())
			}
			if row := n.row(t, rc); row.Status != settlement.StatusFailed {
				t.Errorf("after the budget row = %s (attempts %d), want failed", row.Status, row.Attempts)
			}
		})
	}
}

// Inside the skew past the deadline the ending goes to the program, whose
// clock can lag the node's.
func TestSolanaDriver_SendsInsideTheSkew(t *testing.T) {
	n := newSolanaNode(t)
	rc, _ := n.servedForDriver(t)
	before, _ := n.chain.sendLog()
	n.driver(t, func() time.Time { return deadline(rc).Add(solanaLapseSkew) }).drainReady(context.Background())
	if sends := n.preflightSends(len(before)); len(sends) != 1 {
		t.Errorf("%d sends, want the claim", len(sends))
	}
}

// pendingLapseRow puts rc's row in pending_lapse with its lapse due, over
// the node's claim on rc's ticket.
func (n *solanaNode) pendingLapseRow(t *testing.T, rc *requestContext, r *ticket.UsageReceipt) {
	t.Helper()
	ctx := context.Background()
	if _, err := n.s.settlement.ClaimNextDue(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := n.s.settlement.MarkPendingLapse(ctx, rc.ticketID, time.Now().Add(-time.Minute), time.Now()); err != nil {
		t.Fatal(err)
	}
	n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(),
		FeeBps: testTicketFeeBps, Grace: testGrace, Pending: zsescrow.ClaimFromReceipt(r)})
}

// Past the ticket's deadline the node's claim lapses to it.
func TestSolanaDriver_LapsesTheClaim(t *testing.T) {
	n := newSolanaNode(t)
	rc, r := n.servedForDriver(t)
	n.pendingLapseRow(t, rc, r)
	n.chain.onSend = func([]byte) { delete(n.chain.Accounts, n.ticketKey(t, rc)) }
	before, _ := n.chain.sendLog()

	n.driver(t, func() time.Time { return time.Now().Add(testPastDeadline) }).drainLapseReady(context.Background())

	sends := n.preflightSends(len(before))
	if len(sends) != 1 {
		t.Fatalf("%d sends, want the one settle_lapsed", len(sends))
	}
	msg, sig := n.sentMessage(t, sends[0])
	if !bytes.Equal(msg, n.endingMessage(t, nil, n.d.SettleLapsed(n.end(t, rc)))) {
		t.Error("the node sent another transaction than settle_lapsed")
	}
	row := n.row(t, rc)
	if row.Status != settlement.StatusSettled || row.LapseTxID != sig.String() || row.PayerRefund != refundAt(r, rc.admitted.MaxPrice, testTicketFeeBps) {
		t.Errorf("row = %s txid %q refund %d; want settled by %s at %d", row.Status, row.LapseTxID, row.PayerRefund, sig, refundAt(r, rc.admitted.MaxPrice, testTicketFeeBps))
	}
}

// The lapse's outcomes other than a clean settle_lapsed.
func TestSolanaDriver_LapseOutcomes(t *testing.T) {
	refused := func(txErr string) func(*testing.T, *solanaNode, *requestContext) {
		return func(_ *testing.T, n *solanaNode, _ *requestContext) { n.chain.sendErr = preflightRefusal(txErr) }
	}
	cases := []struct {
		name   string
		now    time.Duration // the driver's clock past the real one
		prep   func(t *testing.T, n *solanaNode, rc *requestContext)
		status settlement.Status
		send   bool
		// The counters the row should carry.
		lapseAttempts, tooEarly, unconfirmed int
	}{
		{"before the ticket's deadline", 0, nil, settlement.StatusPendingLapse, false, 0, 1, 0},
		// The program pays a lapse only once now is past the deadline.
		{"at the deadline", -1, nil, settlement.StatusPendingLapse, false, 0, 1, 0},
		{"the cluster says too early", testPastDeadline, refused(`{"InstructionError":[2,{"Custom":6012}]}`), settlement.StatusPendingLapse, true, 0, 1, 0},
		{"too early when it lands", testPastDeadline, func(_ *testing.T, n *solanaNode, _ *requestContext) {
			n.chain.landAt(rpc.Confirmed, `{"InstructionError":[2,{"Custom":6012}]}`)
		}, settlement.StatusPendingLapse, true, 0, 1, 0},
		// 6012 names the deadline only at settle_lapsed.
		{"6012 elsewhere", testPastDeadline, refused(`{"InstructionError":[1,{"Custom":6012}]}`), settlement.StatusPendingLapse, true, 1, 0, 0},
		{"6012 elsewhere when it lands", testPastDeadline, func(_ *testing.T, n *solanaNode, _ *requestContext) {
			n.chain.landAt(rpc.Confirmed, `{"InstructionError":[1,{"Custom":6012}]}`)
		}, settlement.StatusPendingLapse, true, 1, 0, 0},
		{"closed meanwhile", testPastDeadline, refused(`{"InstructionError":[2,{"Custom":3012}]}`), settlement.StatusSettled, true, 1, 0, 0},
		// AccountNotInitialized names the ticket only at settle_lapsed.
		{"another account not initialized", testPastDeadline, refused(`{"InstructionError":[1,{"Custom":3012}]}`), settlement.StatusPendingLapse, true, 1, 0, 0},
		{"another refusal", testPastDeadline, refused(`{"InstructionError":[2,{"Custom":6010}]}`), settlement.StatusPendingLapse, true, 1, 0, 0},
		// Never judged by the program, so the lapse budget is untouched.
		{"blockhash not found", testPastDeadline, refused(`"BlockhashNotFound"`), settlement.StatusPendingLapse, true, 0, 0, 1},
		{"the node's fee", testPastDeadline, refused(`"InsufficientFundsForFee"`), settlement.StatusPendingLapse, true, 0, 0, 1},
		{"closed before the lapse", testPastDeadline, func(t *testing.T, n *solanaNode, rc *requestContext) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
		}, settlement.StatusSettled, false, 1, 0, 0},
		{"the payer's later ticket", testPastDeadline, func(t *testing.T, n *solanaNode, rc *requestContext) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq + 1, Payer: n.payer.pub(),
				ExpiresAt: rc.admitted.ExpiresAt.Unix() + 60})
		}, settlement.StatusSettled, false, 1, 0, 0},
		{"frozen", testPastDeadline, func(t *testing.T, n *solanaNode, rc *requestContext) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketFrozen, OpenSeq: testOpenSeq, Payer: n.payer.pub()})
		}, settlement.StatusFailed, false, 1, 0, 0},
		{"never lands", testPastDeadline, func(_ *testing.T, n *solanaNode, _ *requestContext) {
			n.chain.mu.Lock()
			n.chain.status = nil
			n.chain.mu.Unlock()
			n.chain.setHeight(1_000)
		}, settlement.StatusPendingLapse, true, 0, 0, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			n.pendingLapseRow(t, rc, r)
			if tc.prep != nil {
				tc.prep(t, n, rc)
			}
			before, _ := n.chain.sendLog()
			now := time.Now().Add(tc.now)
			if tc.now < 0 {
				now = deadline(rc)
			}
			n.driver(t, func() time.Time { return now }).drainLapseReady(context.Background())
			if sent := len(n.preflightSends(len(before))) > 0; sent != tc.send {
				t.Errorf("sent = %v, want %v", sent, tc.send)
			}
			row := n.row(t, rc)
			if row.Status != tc.status || row.LapseAttempts != tc.lapseAttempts || row.LapseTooEarlyAttempts != tc.tooEarly || row.LapseUnconfirmedAttempts != tc.unconfirmed {
				t.Errorf("row = %s lapse/too-early/unconfirmed %d/%d/%d (%s); want %s %d/%d/%d", row.Status, row.LapseAttempts,
					row.LapseTooEarlyAttempts, row.LapseUnconfirmedAttempts, row.LastError, tc.status, tc.lapseAttempts, tc.tooEarly, tc.unconfirmed)
			}
			if tc.tooEarly == 1 {
				deadline := deadline(rc)
				want := deadline.Add(30 * time.Second)
				if floor := now.Add(30 * time.Second); want.Before(floor) {
					want = floor
				}
				if !row.LapseNotBefore.Equal(want) || !row.LapseDeadline.Equal(deadline) {
					t.Errorf("lapse not_before %v deadline %v; want %v and the ticket's %v", row.LapseNotBefore, row.LapseDeadline, want, deadline)
				}
			}
		})
	}
}

// The benign lapse retries are never capped, but every tenth logs an ERROR.
func TestSolanaDriver_BenignLapseRetriesEscalate(t *testing.T) {
	cases := []struct {
		name  string
		now   time.Duration
		prior func(st settlement.Store, ctx context.Context, id string, now time.Time) error
	}{
		{"too early", 0, func(st settlement.Store, ctx context.Context, id string, now time.Time) error {
			return st.MarkLapseTooEarlyRetry(ctx, id, errors.New("too early"), now, now, now)
		}},
		{"unconfirmed", testPastDeadline, func(st settlement.Store, ctx context.Context, id string, now time.Time) error {
			return st.MarkLapseUnconfirmedRetry(ctx, id, errors.New("unconfirmed"), now, now)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			n.pendingLapseRow(t, rc, r)
			ctx := context.Background()
			for i := 0; i < settlement.LapseBenignRetryErrorEvery-1; i++ {
				now := time.Now()
				if _, err := n.s.settlement.ClaimNextLapseDue(ctx, now); err != nil {
					t.Fatal(err)
				}
				if err := tc.prior(n.s.settlement, ctx, rc.ticketID, now); err != nil {
					t.Fatal(err)
				}
			}
			n.chain.mu.Lock()
			n.chain.status = nil
			n.chain.mu.Unlock()
			n.chain.setHeight(1_000)
			var logs bytes.Buffer
			d := n.driver(t, func() time.Time { return time.Now().Add(tc.now) })
			d.cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))
			d.drainLapseReady(ctx)
			if row := n.row(t, rc); row.Status != settlement.StatusPendingLapse {
				t.Errorf("row = %s (%s), want pending_lapse", row.Status, row.LastError)
			}
			if !strings.Contains(logs.String(), "level=ERROR") {
				t.Errorf("the tenth benign retry logged no ERROR:\n%s", logs.String())
			}
		})
	}
}

// Recover follows a recorded ending that landed through, and sends back for
// another attempt one that didn't, never spending the settle budget, which
// each row here has used up.
func TestSolanaDriver_Recover(t *testing.T) {
	landed := &rpc.SignatureStatus{Slot: 5, ConfirmationStatus: rpc.Finalized}
	processed := &rpc.SignatureStatus{Slot: 5, ConfirmationStatus: rpc.Processed}
	cases := []struct {
		name   string
		lapse  bool
		status *rpc.SignatureStatus
		prep   func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt)
		want   settlement.Status
	}{
		{"settle landed", false, landed, func(t *testing.T, n *solanaNode, rc *requestContext, _ *ticket.UsageReceipt) {
			delete(n.chain.Accounts, n.ticketKey(t, rc))
		}, settlement.StatusSettled},
		{"claim landed", false, landed, func(t *testing.T, n *solanaNode, rc *requestContext, r *ticket.UsageReceipt) {
			n.putTicketAs(t, rc, zsescrow.Ticket{Status: zsescrow.TicketPendingByOperator, OpenSeq: testOpenSeq, Payer: n.payer.pub(), Grace: testGrace, Pending: zsescrow.ClaimFromReceipt(r)})
		}, settlement.StatusPendingLapse},
		{"landed, the ticket unreadable", false, landed, func(_ *testing.T, n *solanaNode, _ *requestContext, _ *ticket.UsageReceipt) {
			n.chain.accountErr = errors.New("rpc down")
		}, settlement.StatusServed},
		{"ending not landed", false, nil, nil, settlement.StatusServed},
		{"ending at processed", false, processed, nil, settlement.StatusServed},
		{"ending failed", false, &rpc.SignatureStatus{Slot: 5, Err: json.RawMessage(`{"InstructionError":[2,{"Custom":6010}]}`)}, nil, settlement.StatusServed},
		{"lapse landed", true, landed, nil, settlement.StatusSettled},
		{"lapse not landed", true, nil, nil, settlement.StatusPendingLapse},
		{"lapse at processed", true, processed, nil, settlement.StatusPendingLapse},
		{"lapse failed", true, &rpc.SignatureStatus{Slot: 5, ConfirmationStatus: rpc.Finalized, Err: json.RawMessage(`{"InstructionError":[2,{"Custom":6010}]}`)}, nil, settlement.StatusPendingLapse},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc, r := n.servedForDriver(t)
			ctx := context.Background()
			txid := solana.Signature{byte(len(tc.name))}
			for i := 0; i < 3; i++ {
				if _, err := n.s.settlement.ClaimNextDue(ctx, time.Now()); err != nil {
					t.Fatal(err)
				}
				if i < 2 {
					if err := n.s.settlement.MarkFailedRetry(ctx, rc.ticketID, errors.New("earlier attempt"), time.Now(), time.Now()); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.lapse {
				if err := n.s.settlement.MarkPendingLapse(ctx, rc.ticketID, time.Now(), time.Now()); err != nil {
					t.Fatal(err)
				}
				if _, err := n.s.settlement.ClaimNextLapseDue(ctx, time.Now().Add(time.Second)); err != nil {
					t.Fatal(err)
				}
				if err := n.s.settlement.MarkLapseSettling(ctx, rc.ticketID, txid.String(), time.Now()); err != nil {
					t.Fatal(err)
				}
			} else if err := n.s.settlement.MarkSettling(ctx, rc.ticketID, txid.String(), "", time.Now()); err != nil {
				t.Fatal(err)
			}
			n.chain.statusFor(txid, tc.status)
			if tc.prep != nil {
				tc.prep(t, n, rc, r)
			}
			if err := n.driver(t, time.Now).Recover(ctx); err != nil {
				t.Fatal(err)
			}
			if got := n.row(t, rc); got.Status != tc.want {
				t.Errorf("row = %s (%s), want %s", got.Status, got.LastError, tc.want)
			}
		})
	}
}

// The run loop settles a served row on a nudge, and Stop before Start
// returns at once.
func TestSolanaDriver_RunsOnANudge(t *testing.T) {
	n := newSolanaNode(t)
	d := n.driver(t, time.Now)
	stopped := make(chan struct{})
	go func() { d.Stop(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("Stop blocked on a driver never started")
	}

	rc, _ := n.servedForDriver(t)
	delete(n.chain.Accounts, n.ticketKey(t, rc))
	ctx, cancel := context.WithCancel(context.Background())
	d.cfg.PollInterval = time.Hour
	d.Start(ctx)
	d.Nudge()
	deadline := time.Now().Add(2 * time.Second)
	for n.row(t, rc).Status != settlement.StatusSettled {
		if time.Now().After(deadline) {
			t.Fatalf("row = %s after a nudge, want settled", n.row(t, rc).Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	d.Stop()
}

// The driver needs the rail and the ledger.
func TestNewSolanaDriver_Refusals(t *testing.T) {
	n := newSolanaNode(t)
	if _, err := n.s.NewSolanaDriver(SolanaDriverConfig{}); err == nil || !strings.Contains(err.Error(), "log") {
		t.Errorf("no log: %v", err)
	}
	s := n.s.settlement
	n.s.settlement = nil
	if _, err := n.s.NewSolanaDriver(SolanaDriverConfig{Log: slog.Default()}); err == nil {
		t.Error("built a driver with no ledger")
	}
	n.s.settlement = s
	n.s.cfg.Zs.NodeID = 0
	if _, err := n.s.NewSolanaDriver(SolanaDriverConfig{Log: slog.Default()}); err == nil {
		t.Error("built a driver with no node id")
	}
}
