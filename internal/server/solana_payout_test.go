/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/solanafake"
)

const testPayoutMin = 1_000

// payoutNode is a Solana node whose accounts carry the given accruals, an
// operator owner with a usable USDC account and a treasury.
func payoutNode(t *testing.T, accruedPay, accruedFee uint64) (n *solanaNode, owner, treasury solana.PublicKey) {
	t.Helper()
	n = newSolanaNode(t)
	owner, treasury = newSolKey(t).pub(), newSolKey(t).pub()
	n.chain.Accounts[n.d.Node(n.operatorID, n.nodeID)] = solanafake.NodeAccount(n.d.Program, n.node.pub(), accruedPay, accruedFee)
	n.chain.Accounts[n.d.Operator(n.operatorID)] = solanafake.OperatorAccount(n.d.Program, owner)
	n.chain.Accounts[n.d.Config()] = solanafake.ConfigAccount(n.d.Program, n.d.Mint, treasury)
	n.chain.Accounts[n.d.TokenAccount(owner)] = tokenAccount(n.d.Mint, owner, zsescrow.TokenInitialized)
	n.chain.land("")
	return n, owner, treasury
}

func (n *solanaNode) payouts(t *testing.T) *SolanaPayouts {
	t.Helper()
	p, err := n.s.NewSolanaPayouts(time.Hour, testPayoutMin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// txMessage is the message of a transaction of ix from the node's signing
// key, as composeTx builds it.
func (n *solanaNode) txMessage(t *testing.T, ix solana.Instruction) []byte {
	t.Helper()
	return n.endingMessage(t, nil, ix)
}

// Each accrual at the minimum or more is sent: the payout to the owner the
// Operator account names, the fee to the Config's treasury.
func TestSolanaPayouts_SendsWhatHasAccrued(t *testing.T) {
	cases := []struct {
		name     string
		pay, fee uint64
		// ownerUSDC, when set, replaces the owner's USDC account.
		ownerUSDC  func(n *solanaNode, owner solana.PublicKey) *rpc.Account
		wantPayout bool
		wantSweep  bool
	}{
		{"both", testPayoutMin, testPayoutMin + 5, nil, true, true},
		{"under the minimum", testPayoutMin - 1, testPayoutMin - 1, nil, false, false},
		{"payout only", testPayoutMin, 0, nil, true, false},
		{"fee only", 0, testPayoutMin, nil, false, true},
		// The payout stays in the vault until the owner can take it; the
		// fee goes regardless.
		{"owner's USDC frozen", testPayoutMin, testPayoutMin, func(n *solanaNode, owner solana.PublicKey) *rpc.Account {
			return tokenAccount(n.d.Mint, owner, zsescrow.TokenFrozen)
		}, false, true},
		{"owner has no USDC account", testPayoutMin, testPayoutMin, func(*solanaNode, solana.PublicKey) *rpc.Account { return nil }, false, true},
		{"owner's USDC address not a token account", testPayoutMin, testPayoutMin, func(n *solanaNode, owner solana.PublicKey) *rpc.Account {
			a := tokenAccount(n.d.Mint, owner, zsescrow.TokenInitialized)
			a.Owner = solana.SystemProgramID
			return a
		}, false, true},
		{"owner's USDC of another mint", testPayoutMin, testPayoutMin, func(_ *solanaNode, owner solana.PublicKey) *rpc.Account {
			return tokenAccount(solana.PublicKey{9}, owner, zsescrow.TokenInitialized)
		}, false, true},
		// The program pays the owner's address whoever its authority is.
		{"owner's USDC under another authority", testPayoutMin, 0, func(n *solanaNode, _ solana.PublicKey) *rpc.Account {
			return tokenAccount(n.d.Mint, solana.PublicKey{9}, zsescrow.TokenInitialized)
		}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n, owner, treasury := payoutNode(t, tc.pay, tc.fee)
			if tc.ownerUSDC != nil {
				if a := tc.ownerUSDC(n, owner); a != nil {
					n.chain.Accounts[n.d.TokenAccount(owner)] = a
				} else {
					delete(n.chain.Accounts, n.d.TokenAccount(owner))
				}
			}
			before, _ := n.chain.sendLog()
			n.payouts(t).runOnce(context.Background())
			sends := n.preflightSends(len(before))
			var want [][]byte
			if tc.wantPayout {
				want = append(want, n.txMessage(t, n.d.WithdrawPayout(n.operatorID, n.nodeID, owner)))
			}
			if tc.wantSweep {
				want = append(want, n.txMessage(t, n.d.SweepFees(n.operatorID, n.nodeID, treasury)))
			}
			if len(sends) != len(want) {
				t.Fatalf("%d sends, want %d", len(sends), len(want))
			}
			for i := range want {
				if msg, _ := n.sentMessage(t, sends[i]); !bytes.Equal(msg, want[i]) {
					t.Errorf("send %d is not the expected transfer", i)
				}
			}
		})
	}
}

// A refused payout doesn't stop the fee sweep.
func TestSolanaPayouts_RefusalDoesNotStopThePass(t *testing.T) {
	n, _, _ := payoutNode(t, testPayoutMin, testPayoutMin)
	n.chain.sendErr = preflightRefusal(`{"InstructionError":[2,{"Custom":6000}]}`)
	before, _ := n.chain.sendLog()
	n.payouts(t).runOnce(context.Background())
	if sends := n.preflightSends(len(before)); len(sends) != 2 {
		t.Errorf("%d sends, want both tried", len(sends))
	}
}

// A payout refused for the node's own SOL is an ERROR, and the sweep, which
// the same fee would refuse, isn't sent.
func TestSolanaPayouts_NodeFeeStopsThePass(t *testing.T) {
	n, _, _ := payoutNode(t, testPayoutMin, testPayoutMin)
	n.chain.sendErr = preflightRefusal(`"InsufficientFundsForFee"`)
	var logs bytes.Buffer
	p := n.payouts(t)
	p.log = slog.New(slog.NewTextHandler(&logs, nil))
	before, _ := n.chain.sendLog()
	p.runOnce(context.Background())
	if sends := n.preflightSends(len(before)); len(sends) != 1 {
		t.Errorf("%d sends, want the payout alone", len(sends))
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Errorf("no ERROR for the node's SOL:\n%s", logs.String())
	}
}

// Start runs a pass at once and another every interval, and Stop ends it;
// Stop before Start returns.
func TestSolanaPayouts_RunsOnTheCadence(t *testing.T) {
	n, _, _ := payoutNode(t, testPayoutMin, 0)
	p, err := n.s.NewSolanaPayouts(20*time.Millisecond, testPayoutMin, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stopped := func() bool {
		done := make(chan struct{})
		go func() { p.Stop(); close(done) }()
		select {
		case <-done:
			return true
		case <-time.After(2 * time.Second):
			return false
		}
	}
	if !stopped() {
		t.Fatal("Stop blocked on payouts never started")
	}
	before, _ := n.chain.sendLog()
	ctx, cancel := context.WithCancel(context.Background())
	p.Start(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for len(n.preflightSends(len(before))) < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d passes, want the first and one on the tick", len(n.preflightSends(len(before))))
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if !stopped() {
		t.Fatal("Stop blocked after ctx ended")
	}
}

func TestNewSolanaPayouts_Refusals(t *testing.T) {
	log := slog.Default()
	for name, build := range map[string]func(n *solanaNode) error{
		"no log":      func(n *solanaNode) error { _, err := n.s.NewSolanaPayouts(time.Hour, 1, nil); return err },
		"no interval": func(n *solanaNode) error { _, err := n.s.NewSolanaPayouts(0, 1, log); return err },
		"no minimum":  func(n *solanaNode) error { _, err := n.s.NewSolanaPayouts(time.Hour, 0, log); return err },
		"no rail": func(n *solanaNode) error {
			n.s.solana = nil
			_, err := n.s.NewSolanaPayouts(time.Hour, 1, log)
			return err
		},
		"no node id": func(n *solanaNode) error {
			n.s.cfg.Zs.NodeID = 0
			_, err := n.s.NewSolanaPayouts(time.Hour, 1, log)
			return err
		},
	} {
		if build(newSolanaNode(t)) == nil {
			t.Errorf("%s: built", name)
		}
	}
}
