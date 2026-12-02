/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"

	"github.com/TxnLab/zs-node/internal/eviction"
)

// The self-watch reads the operator the program evicted, so the node stops
// serving tickets it can no longer open.
func TestSolanaLocalnet_SelfWatchSeesTheEviction(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	admin := solKey{l.authority}
	if l.config.Admin != admin.pub() {
		t.Skipf("the localnet's admin is %s, not the mint authority", l.config.Admin)
	}
	n := l.node(t, ctx, 0, 0)
	checker := &eviction.SolanaChainClient{RPC: l.rpc, Program: l.d.Program}
	if active, err := checker.OperatorActive(ctx, n.operatorID); !active || err != nil {
		t.Fatalf("a registered operator reads %v, %v", active, err)
	}

	l.mintUSDC(t, ctx, l.config.Treasury, 0)
	l.send(t, ctx, []solana.Instruction{
		l.d.Evict(admin.pub(), n.operatorID, l.d.TokenAccount(l.config.Treasury), 0, "test"),
	}, admin)
	if active, err := checker.OperatorActive(ctx, n.operatorID); active || err != nil {
		t.Fatalf("an evicted operator reads %v, %v", active, err)
	}

	evicted := make(chan struct{})
	w, err := eviction.NewSelfWatcher(checker, eviction.SelfWatcherConfig{OperatorID: n.operatorID, Interval: time.Second, Threshold: 1},
		func() { close(evicted) }, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	w.Start(ctx)
	defer w.Stop()
	select {
	case <-evicted:
	case <-ctx.Done():
		t.Fatal("the self-watch never fired")
	}
}
