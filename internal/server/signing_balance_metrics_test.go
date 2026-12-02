/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/solana"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

// The balance gauge is what operators alert on for the routing floor, so it
// must report the SPENDABLE reading — wired to the total it reads plausibly
// and alerts late. The fixture's min-balance is large enough that the two
// can't be confused.
func TestSigningBalanceGauge_ReportsSpendable(t *testing.T) {
	const addr = "7777777777777777777777777777777777777777777777777774MSJUVU"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"address":%q,"amount":7500000,"min-balance":2000000,"round":1,"status":"Offline"}`, addr)
	}))
	t.Cleanup(srv.Close)
	ac, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	m := balance.NewMonitor(ac, addr, time.Minute, time.Second, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.WarmUp(t.Context()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}

	reg := prometheus.NewRegistry()
	registerSigningBalanceGauges(reg, m)
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]float64{}
	for _, f := range families {
		got[f.GetName()] = f.GetMetric()[0].GetGauge().GetValue()
	}
	if v, ok := got["zs_signing_balance_algos"]; !ok || v != 5.5 {
		t.Errorf("zs_signing_balance_algos = %v (registered=%v), want 5.5 (7.5 total − 2 min-balance)", v, ok)
	}
	if len(got) != 2 {
		t.Errorf("registered %d gauges, want 2 (balance + last-success timestamp): %v", len(got), got)
	}
	if got["zs_signing_balance_last_success_timestamp_seconds"] == 0 {
		t.Error("last-success timestamp is 0 after a successful warm-up")
	}
}

// A Solana node's gauge is SOL above the reserve payers subtract, under its
// own name: a dashboard reading zs_signing_balance_algos would otherwise
// show lamports as ALGO.
func TestSigningBalanceGauge_Solana(t *testing.T) {
	key := solana.PublicKey{7}
	c := &solanafake.Chain{Balances: map[solana.PublicKey]uint64{key: balance.SolanaSignerReserveLamports + 2_500_000_000}}
	m := balance.NewSolanaMonitor(c, key, time.Minute, time.Second, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.WarmUp(t.Context()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	reg := prometheus.NewRegistry()
	registerSigningBalanceGauges(reg, m)
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	got := map[string]float64{}
	for _, f := range families {
		got[f.GetName()] = f.GetMetric()[0].GetGauge().GetValue()
	}
	if v, ok := got["zs_signing_balance_sol"]; !ok || v != 2.5 {
		t.Errorf("zs_signing_balance_sol = %v (registered=%v), want 2.5", v, ok)
	}
	if _, ok := got["zs_signing_balance_algos"]; ok || len(got) != 2 {
		t.Errorf("gauges %v, want zs_signing_balance_sol and the timestamp", got)
	}
}
