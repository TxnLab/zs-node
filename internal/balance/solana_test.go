/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package balance

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/zs"
)

// balanceChain answers GetBalance with lamports, recording the commitment
// it was asked at.
type balanceChain struct {
	rpc.Client
	lamports   uint64
	err        error
	commitment rpc.Commitment
}

func (c *balanceChain) GetBalance(_ context.Context, _ solana.PublicKey, cm rpc.Commitment) (uint64, error) {
	c.commitment = cm
	return c.lamports, c.err
}

var signer = solana.PublicKey{7}

// Payers exclude a node below the floor on proto's reading of its balance,
// so the node's routing-floor ERROR must read the same figure at the same
// commitment.
func TestSolanaSpendable_MatchesThePayers(t *testing.T) {
	for _, lamports := range []uint64{0, 1, SolanaSignerReserveLamports - 1, SolanaSignerReserveLamports,
		SolanaSignerReserveLamports + 1, SolanaSignerReserveLamports + selection.MinSignerSpendableLamports, LamportsPerSOL} {
		node, payer := &balanceChain{lamports: lamports}, &balanceChain{lamports: lamports}
		total, spendable, err := SolanaBalances(context.Background(), node, signer)
		if err != nil {
			t.Fatal(err)
		}
		want, err := (&zs.SolanaChainReader{RPC: payer}).ReadSignerSpendableLamports(context.Background(), signer.String())
		if err != nil {
			t.Fatal(err)
		}
		if total != lamports || spendable != want || node.commitment != payer.commitment {
			t.Errorf("%d lamports: node reads (%d, %d) at %s, payers %d at %s", lamports, total, spendable, node.commitment, want, payer.commitment)
		}
	}
}

func TestSolanaMonitor_LogsInSOL(t *testing.T) {
	c := &balanceChain{lamports: SolanaSignerReserveLamports + 5_000}
	var buf strings.Builder
	m := NewSolanaMonitor(c, signer, time.Minute, time.Second, 50_000_000, slog.New(slog.NewTextHandler(&buf, nil))).
		WithRoutingFloor(selection.MinSignerSpendableLamports)
	if err := m.WarmUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got, ok := m.Spendable(); !ok || got != 5_000 {
		t.Errorf("Spendable = %d, %v; want 5000", got, ok)
	}
	if total, _, _ := m.Snapshot(); total != c.lamports {
		t.Errorf("Snapshot total = %d, want %d", total, c.lamports)
	}
	for _, want := range []string{
		"signing-address SOL balance is low; refill to keep opens, settlements and payouts funded",
		"signing-address spendable SOL is below the routing floor",
		"spendable_lamports=5000", "warn_below_lamports=50000000", "routing_floor_lamports=10120",
		"addr=" + signer.String(),
	} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, buf.String())
		}
	}
	if m.Unit() != SOL {
		t.Errorf("Unit = %+v, want SOL", m.Unit())
	}

	c.err = errors.New("rpc down")
	if err := m.WarmUp(context.Background()); err == nil {
		t.Error("a failed read reported no error")
	}
	if got, _ := m.Spendable(); got != 5_000 {
		t.Errorf("a failed read cleared the reading: %d", got)
	}
}
