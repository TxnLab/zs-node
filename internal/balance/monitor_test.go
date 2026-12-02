/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package balance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
)

const testAddr = "7777777777777777777777777777777777777777777777777774MSJUVU"

// acctServer stands in for algod's GET /v2/accounts/{addr}: it returns a JSON
// account whose `amount` is whatever amount.Load() currently holds, or a 404
// when fail is set (404 is not retried by the SDK's transport, unlike 5xx, so
// the error surfaces promptly).
func acctServer(t *testing.T, amount *atomic.Uint64, fail *atomic.Bool) (*httptest.Server, algod.Client) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail != nil && fail.Load() {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"address":%q,"amount":%d,"min-balance":100000,"round":1,"status":"Offline"}`, testAddr, amount.Load())
	}))
	t.Cleanup(srv.Close)
	client, err := algod.NewClient(srv.URL, "")
	if err != nil {
		t.Fatalf("algod.NewClient: %v", err)
	}
	return srv, client
}

func TestMonitor_WarmUpSetsBalance(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(7_500_000)
	_, client := acctServer(t, &amount, nil)

	m := NewMonitor(client, testAddr, time.Minute, time.Second, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.WarmUp(context.Background()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	micro, ts, ok := m.Snapshot()
	if !ok {
		t.Fatal("Snapshot ok=false after a successful warm-up")
	}
	if micro != 7_500_000 {
		t.Fatalf("micro = %d, want 7_500_000", micro)
	}
	if ts.IsZero() {
		t.Fatal("lastSuccess is zero after a successful poll")
	}
}

func TestMonitor_PollErrorKeepsLastGood(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(3_000_000)
	var fail atomic.Bool
	_, client := acctServer(t, &amount, &fail)

	m := NewMonitor(client, testAddr, time.Minute, time.Second, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := m.WarmUp(context.Background()); err != nil {
		t.Fatalf("first WarmUp: %v", err)
	}

	// Flip to 404 and poll again: the cached reading must survive, ok stays
	// true, and lastErr is now set so a caller can detect the staleness.
	fail.Store(true)
	if err := m.WarmUp(context.Background()); err == nil {
		t.Fatal("expected an error from the failing poll")
	}
	micro, _, ok := m.Snapshot()
	if !ok {
		t.Fatal("ok flipped to false after a poll failure; last good reading should be retained")
	}
	if micro != 3_000_000 {
		t.Fatalf("micro = %d after failure, want the retained 3_000_000", micro)
	}
}

// acctServer reports min-balance 100000 on every read, so spendable is always
// amount − 0.1 ALGO (floored at 0).
const testMinBalance = 100_000

func TestMonitor_SpendableSubtractsMinBalance(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(7_500_000)
	_, client := acctServer(t, &amount, nil)
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 0, slog.New(slog.NewTextHandler(io.Discard, nil)))

	_ = m.WarmUp(context.Background())
	if total, _, _ := m.Snapshot(); total != 7_500_000 {
		t.Errorf("Snapshot total = %d, want 7_500_000 (Snapshot reports the raw amount; Spendable subtracts)", total)
	}
	if sp, ok := m.Spendable(); !ok || sp != 7_500_000-testMinBalance {
		t.Errorf("Spendable = %d ok=%v, want %d", sp, ok, 7_500_000-testMinBalance)
	}

	// An amount at or under min-balance floors at zero rather than wrapping.
	amount.Store(50_000)
	_ = m.WarmUp(context.Background())
	if sp, _ := m.Spendable(); sp != 0 {
		t.Errorf("Spendable = %d with amount under min-balance, want 0", sp)
	}
}

// The WARN must compare SPENDABLE: routers skip a node on spendable, so a total
// just above the threshold whose spendable is just below it has to warn.
func TestMonitor_LowBalanceWarnComparesSpendable(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(5*MicroAlgosPerAlgo + testMinBalance/2) // total above 5 ALGO, spendable below
	_, client := acctServer(t, &amount, nil)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 5*MicroAlgosPerAlgo, log)
	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "balance is low"); got != 1 {
		t.Fatalf("low-balance WARN count = %d, want 1 (total %d is above the threshold but spendable is not)", got, amount.Load())
	}
}

// The WARN compares with strict `<` and recovers with `>=`: spendable exactly at
// the threshold is recovered, one microAlgo under is low. The recovery line
// keeps the total as micro_algos, as it did before spendable was added.
func TestMonitor_LowBalanceBoundaryIsExact(t *testing.T) {
	const warn = 10 * MicroAlgosPerAlgo
	var amount atomic.Uint64
	amount.Store(warn + testMinBalance - 1) // spendable one microAlgo under
	_, client := acctServer(t, &amount, nil)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m := NewMonitor(client, testAddr, time.Minute, time.Second, warn, log)

	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "balance is low"); got != 1 {
		t.Fatalf("low-balance WARN count = %d with spendable one microAlgo under, want 1", got)
	}

	amount.Store(warn + testMinBalance) // spendable exactly at the threshold
	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "recovered above"); got != 1 {
		t.Fatalf("recovery INFO count = %d with spendable exactly at the threshold, want 1", got)
	}
	if want := fmt.Sprintf(" micro_algos=%d", warn+testMinBalance); !strings.Contains(buf.String(), want) {
		t.Errorf("recovery line lacks the total %q:\n%s", want, buf.String())
	}
}

func TestMonitor_RoutingFloorErrorsOnceThenRecovers(t *testing.T) {
	const floor = 5 * MicroAlgosPerAlgo
	var amount atomic.Uint64
	amount.Store(4 * MicroAlgosPerAlgo)
	_, client := acctServer(t, &amount, nil)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	// warnBelow 0: the floor pair must fire on its own, independent of the WARN.
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 0, log).WithRoutingFloor(floor)
	count := func(s string) int { return strings.Count(buf.String(), s) }

	_ = m.WarmUp(context.Background())
	_ = m.WarmUp(context.Background())
	if got := count("below the routing floor"); got != 1 {
		t.Fatalf("below-floor line count = %d after two low polls, want 1 (de-duped)", got)
	}
	if got := count("level=ERROR"); got != 1 {
		t.Fatalf("ERROR count = %d, want 1 (the below-floor line is an ERROR)", got)
	}
	if got := count("balance is low"); got != 0 {
		t.Fatalf("low-balance WARN fired with warnBelow=0: %d", got)
	}

	amount.Store(floor + testMinBalance) // spendable exactly at the floor → recovered
	_ = m.WarmUp(context.Background())
	_ = m.WarmUp(context.Background())
	if got := count("back above the routing floor"); got != 1 {
		t.Fatalf("recovery line count = %d, want 1", got)
	}

	// Re-arms: a second drain logs a second ERROR.
	amount.Store(floor + testMinBalance - 1)
	_ = m.WarmUp(context.Background())
	if got := count("below the routing floor"); got != 2 {
		t.Fatalf("below-floor line count = %d after re-draining, want 2", got)
	}
}

func TestMonitor_RoutingFloorOffByDefault(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(0)
	_, client := acctServer(t, &amount, nil)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 0, log)
	_ = m.WarmUp(context.Background())
	if strings.Contains(buf.String(), "routing floor") {
		t.Fatalf("routing-floor line logged without WithRoutingFloor (a pure relay must stay quiet): %s", buf.String())
	}
}

func TestMonitor_LowBalanceWarnsOnceThenRecovers(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(2_000_000) // below the 5 ALGO threshold
	_, client := acctServer(t, &amount, nil)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 5*MicroAlgosPerAlgo, log)

	// First low poll → exactly one WARN.
	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "balance is low"); got != 1 {
		t.Fatalf("low-balance WARN count = %d after first poll, want 1", got)
	}
	// Second low poll → de-duped, still one WARN total.
	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "balance is low"); got != 1 {
		t.Fatalf("low-balance WARN count = %d after second low poll, want 1 (de-duped)", got)
	}

	// Climb back above the threshold → one recovery INFO.
	amount.Store(9_000_000)
	_ = m.WarmUp(context.Background())
	if got := strings.Count(buf.String(), "recovered above"); got != 1 {
		t.Fatalf("recovery INFO count = %d, want 1", got)
	}
}

// Operator docs quote the Algorand lines and log-based alerts match on them,
// and since the monitor reads either rail they are built from the unit: pin
// every message and key whole. The daemon's own "monitor enabled" line keys
// on ALGO.Key.
func TestMonitor_AlgorandLogLinesAreFixed(t *testing.T) {
	var amount atomic.Uint64
	amount.Store(1_000_000 + testMinBalance)
	_, client := acctServer(t, &amount, nil)
	var buf bytes.Buffer
	m := NewMonitor(client, testAddr, time.Minute, time.Second, 10_000_000, slog.New(slog.NewJSONHandler(&buf, nil))).
		WithRoutingFloor(5_000_000)
	_ = m.WarmUp(context.Background())
	amount.Store(20_000_000 + testMinBalance)
	_ = m.WarmUp(context.Background())

	type line map[string]any
	var got []line
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var l line
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatal(err)
		}
		delete(l, "time")
		got = append(got, l)
	}
	n := func(v uint64) float64 { return float64(v) }
	want := []line{
		{"level": "WARN", "msg": "signing-address ALGO balance is low; refill to keep on-chain settlement / ACME / ip_sync txns funded",
			"addr": testAddr, "spendable_micro_algos": n(1_000_000), "micro_algos": n(1_100_000), "warn_below_micro_algos": n(10_000_000)},
		{"level": "ERROR", "msg": "signing-address spendable ALGO is below the routing floor; proxies and clients will not send inference requests to this node until its signing account is topped up",
			"addr": testAddr, "spendable_micro_algos": n(1_000_000), "routing_floor_micro_algos": n(5_000_000)},
		{"level": "INFO", "msg": "signing-address ALGO balance recovered above the low-balance threshold",
			"addr": testAddr, "spendable_micro_algos": n(20_000_000), "micro_algos": n(20_100_000)},
		{"level": "INFO", "msg": "signing-address spendable ALGO is back above the routing floor; proxies and clients resume sending inference requests here on their next catalog refresh",
			"addr": testAddr, "spendable_micro_algos": n(20_000_000)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("log lines:\n%v\nwant:\n%v", got, want)
	}
	if ALGO.Key != "algos" || ALGO.Scale != MicroAlgosPerAlgo {
		t.Errorf("ALGO = %+v; the daemon logs warn_below_%s and the gauge is zs_signing_balance_%s", ALGO, ALGO.Key, ALGO.Key)
	}
}
