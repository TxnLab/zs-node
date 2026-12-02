/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/solanafake"
)

func sweepID(s string) [16]byte {
	var id [16]byte
	copy(id[:], s)
	return id
}

func (n *solanaNode) sweep(t *testing.T) *SolanaSweep {
	t.Helper()
	w, err := NewSolanaSweep(n.s.solana.rail)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Close)
	return w
}

// putSweepTicket puts an open ticket of n's payer at the address id derives
// on node, storing stored as its id.
func (n *solanaNode) putSweepTicket(node solana.PublicKey, id, stored [16]byte) solana.PublicKey {
	key := n.d.Ticket(node, id)
	n.chain.Accounts[key] = solanafake.TicketAccount(n.d.Program, zsescrow.Ticket{
		Status: zsescrow.TicketOpen, Node: node, TicketID: stored, Payer: n.payer.pub(), RentPayer: n.d.RentPool(n.payer.pub()),
	})
	return key
}

// The walk attributes each ticket to the ids of the node it names, and
// reports the ones no ending could be built for instead of failing.
func TestSolanaSweep_TicketsAttributesEachToItsNode(t *testing.T) {
	n := newSolanaNode(t)
	const otherOp, otherNode = 12, 1
	mine, other := n.d.Node(n.operatorID, n.nodeID), n.d.Node(otherOp, otherNode)
	n.chain.Accounts[mine] = solanafake.RegisteredNode(n.d.Program, n.operatorID, n.nodeID, "https://a.example")
	n.chain.Accounts[other] = solanafake.RegisteredNode(n.d.Program, otherOp, otherNode, "https://b.example")

	// A node whose ids are not the ones its address derives from, as a
	// misread layout would give.
	misread := n.d.Node(13, 1)
	n.chain.Accounts[misread] = solanafake.RegisteredNode(n.d.Program, n.operatorID, n.nodeID, "https://c.example")

	a := n.putSweepTicket(mine, sweepID("ticket-a"), sweepID("ticket-a"))
	b := n.putSweepTicket(other, sweepID("ticket-b"), sweepID("ticket-b"))
	orphan := n.putSweepTicket(n.d.Node(99, 1), sweepID("ticket-c"), sweepID("ticket-c"))
	onMisread := n.putSweepTicket(misread, sweepID("ticket-g"), sweepID("ticket-g"))
	misfiled := n.putSweepTicket(mine, sweepID("ticket-d"), sweepID("ticket-e"))
	short := n.d.Ticket(mine, sweepID("ticket-f"))
	n.chain.Accounts[short] = &rpc.Account{Owner: n.d.Program, Data: solanafake.TicketAccount(n.d.Program, zsescrow.Ticket{}).Data[:200]}

	tickets, unreadable, err := n.sweep(t).Tickets(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := map[solana.PublicKey][2]uint64{}
	for _, tk := range tickets {
		got[tk.Address] = [2]uint64{tk.OperatorID, tk.NodeID}
		if tk.Ticket.TicketID != sweepID("ticket-a") && tk.Ticket.TicketID != sweepID("ticket-b") {
			t.Errorf("%s carries id %x", tk.Address, tk.Ticket.TicketID)
		}
	}
	want := map[solana.PublicKey][2]uint64{a: {n.operatorID, n.nodeID}, b: {otherOp, otherNode}}
	if len(got) != len(want) || got[a] != want[a] || got[b] != want[b] {
		t.Errorf("tickets = %v, want %v", got, want)
	}
	reasons := map[solana.PublicKey]string{}
	for _, u := range unreadable {
		reasons[u.Address] = u.Err.Error()
	}
	for key, part := range map[solana.PublicKey]string{
		orphan: "is not a readable node", onMisread: "is not a readable node",
		misfiled: "ticket id dGlja2V0LWUAAAAAAAAAAA== doesn't derive its address", short: "Ticket",
	} {
		if !strings.Contains(reasons[key], part) {
			t.Errorf("unreadable %s = %q, want it to say %q", key, reasons[key], part)
		}
	}
	if len(unreadable) != 4 {
		t.Errorf("%d unreadable, want 4", len(unreadable))
	}
}

// Each ending is the program's builder's for the ticket's own node, which a
// sweep across operators needs, sent from the node's signing key.
func TestSolanaSweep_EndSendsTheVerdictsEnding(t *testing.T) {
	for _, c := range []struct {
		verdict settle.Verdict
		ix      func(zsescrow.Deployment) func(zsescrow.Ending) solana.Instruction
	}{
		{settle.VerdictRefund, func(d zsescrow.Deployment) func(zsescrow.Ending) solana.Instruction { return d.RefundInactive }},
		{settle.VerdictLapse, func(d zsescrow.Deployment) func(zsescrow.Ending) solana.Instruction { return d.SettleLapsed }},
	} {
		t.Run(c.verdict.String(), func(t *testing.T) {
			n := newSolanaNode(t)
			const otherOp, otherNode = 12, 1
			node, id := n.d.Node(otherOp, otherNode), sweepID("sixteen-byte-id!")
			key := n.putSweepTicket(node, id, id)
			tk, _ := zsescrow.DecodeTicket(n.chain.Accounts[key].Data)
			n.chain.landAt(rpc.Confirmed, "")

			sig, err := n.sweep(t).End(context.Background(), SolanaSweepTicket{Address: key, OperatorID: otherOp, NodeID: otherNode, Ticket: tk}, c.verdict)
			if err != nil {
				t.Fatal(err)
			}
			sent := n.preflightSends(0)
			if len(sent) != 1 {
				t.Fatalf("%d sends, want 1", len(sent))
			}
			msg, sentSig := n.sentMessage(t, sent[0])
			want := n.endingMessage(t, nil, c.ix(n.d)(zsescrow.Ending{
				Submitter: n.node.pub(), OperatorID: otherOp, NodeID: otherNode, TicketID: id,
				RentPayer: n.d.RentPool(n.payer.pub()), Payer: n.payer.pub(),
			}))
			if !bytes.Equal(msg, want) {
				t.Error("the sweep's ending is not the builder's for the ticket's node")
			}
			if sig != sentSig {
				t.Errorf("End returned %s, sent %s", sig, sentSig)
			}
		})
	}
}

// A refusal in preflight or a landed failure is the sweep's failure to
// report, and a verdict with no ending sends nothing.
func TestSolanaSweep_EndFailures(t *testing.T) {
	put := func(n *solanaNode) SolanaSweepTicket {
		node, id := n.d.Node(n.operatorID, n.nodeID), sweepID("ticket-a")
		key := n.putSweepTicket(node, id, id)
		tk, _ := zsescrow.DecodeTicket(n.chain.Accounts[key].Data)
		return SolanaSweepTicket{Address: key, OperatorID: n.operatorID, NodeID: n.nodeID, Ticket: tk}
	}
	t.Run("preflight", func(t *testing.T) {
		n := newSolanaNode(t)
		n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":3012}]}`)
		_, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictRefund)
		if !errors.Is(err, ErrSolanaEndingNotSent) || !strings.Contains(err.Error(), "refused in preflight (program error 3012)") {
			t.Fatalf("err = %v", err)
		}
		if opts, _ := n.chain.sendLog(); len(opts) != 1 {
			t.Errorf("%d sends after a refusal, want 1", len(opts))
		}
	})
	t.Run("before the cluster's deadline", func(t *testing.T) {
		n := newSolanaNode(t)
		n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":6012}]}`)
		_, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictLapse)
		if !errors.Is(err, ErrSolanaEndingNotSent) || !strings.Contains(err.Error(), "too early by the cluster's clock") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("BeforeDeadline from another instruction", func(t *testing.T) {
		// Only the ending's own 6012 is the deadline.
		n := newSolanaNode(t)
		n.chain.sendErr = preflightRefusal(`{"InstructionError":[1,{"Custom":6012}]}`)
		_, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictLapse)
		if !errors.Is(err, ErrSolanaEndingNotSent) || strings.Contains(err.Error(), "too early") ||
			!strings.Contains(err.Error(), "refused in preflight") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("compose", func(t *testing.T) {
		n := newSolanaNode(t)
		n.chain.blockhashErr = errors.New("rpc down")
		_, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictRefund)
		if !errors.Is(err, ErrSolanaEndingNotSent) || !strings.Contains(err.Error(), "rpc down") {
			t.Fatalf("err = %v", err)
		}
		if opts, _ := n.chain.sendLog(); len(opts) != 0 {
			t.Errorf("%d sends, want none", len(opts))
		}
	})
	t.Run("send without a verdict", func(t *testing.T) {
		// It may have reached the cluster, so it is followed, and here it
		// lands.
		n := newSolanaNode(t)
		n.chain.sendErr = errors.New("connection reset")
		n.chain.landAt(rpc.Confirmed, "")
		if _, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictRefund); err != nil {
			t.Fatalf("err = %v; want the followed ending landed", err)
		}
	})
	t.Run("dropped", func(t *testing.T) {
		// The RPC forwards and forgets, so the ending lands only once it is
		// sent again.
		n := newSolanaNode(t)
		n.chain.mu.Lock()
		n.chain.statusFn = func() *rpc.SignatureStatus {
			if len(n.chain.sends) < 2 {
				return nil
			}
			return &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Confirmed}
		}
		n.chain.mu.Unlock()
		ctx, cancel := context.WithTimeout(context.Background(), 3*openRebroadcastInterval)
		defer cancel()
		if _, err := n.sweep(t).End(ctx, put(n), settle.VerdictRefund); err != nil {
			t.Fatalf("err = %v; want the ending resent and landed", err)
		}
		opts, raws := n.chain.sendLog()
		if len(opts) < 2 || !opts[1].SkipPreflight || !bytes.Equal(raws[1], raws[0]) {
			t.Errorf("sends %+v; want the same bytes resent without preflight", opts)
		}
	})
	t.Run("landed", func(t *testing.T) {
		n := newSolanaNode(t)
		n.chain.landAt(rpc.Confirmed, `{"InstructionError":[2,{"Custom":6001}]}`)
		_, err := n.sweep(t).End(context.Background(), put(n), settle.VerdictLapse)
		if err == nil || errors.Is(err, ErrSolanaEndingNotSent) || !strings.Contains(err.Error(), "landed and failed (program error 6001)") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("no ending", func(t *testing.T) {
		n := newSolanaNode(t)
		for _, v := range []settle.Verdict{settle.VerdictWait, settle.VerdictArbitrate, settle.VerdictUnknown} {
			if _, err := n.sweep(t).End(context.Background(), put(n), v); err == nil {
				t.Errorf("End(%s) = nil", v)
			}
		}
		if opts, _ := n.chain.sendLog(); len(opts) != 0 {
			t.Errorf("%d sends, want none", len(opts))
		}
	})
}

// The fee the sweep reports: one signature plus 60,000 units at 1,000
// micro-lamports.
func TestSolanaEndingFeeLamports(t *testing.T) {
	if SolanaEndingFeeLamports != 5_060 {
		t.Errorf("SolanaEndingFeeLamports = %d, want 5060", SolanaEndingFeeLamports)
	}
}

func TestNewSolanaSweep_NeedsTheConfig(t *testing.T) {
	if _, err := NewSolanaSweep(SolanaRail{}); err == nil {
		t.Error("a rail with no Config built a sweep")
	}
}
