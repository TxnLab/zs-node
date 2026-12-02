//go:build scale

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Scale tests for the reserve-path in-memory structures that grow with
// distinct-payer / distinct-recipient cardinality: the reserve replay guard
// (keyed by proxy_recipient), the payer funds gate (keyed by payer address),
// and the ticket store (the single-mutex admission map). These are package-
// internal, so the tests live in package server rather than driving the HTTP
// surface — the end-to-end reserve/relay flood lives in scale_mesh_test.go.
//
// Gated behind `//go:build scale`; excluded from the normal `go test` / CI run.
//
//	go test -tags=scale -run TestScale_ReplayGuard ./node/internal/server -v
//	go test -tags=scale -run TestScale_PayerFundsGate ./node/internal/server -v
//	go test -tags=scale -run xxx -bench BenchmarkScale_TicketStore ./node/internal/server -mutexprofile mu.out

package server

import (
	"context"
	"errors"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/scaletest"
)

// replayRecipient returns a distinct ~62-char string shaped like an age
// recipient (the guard uses it only as a map key).
func replayRecipient(i int) string {
	s := strconv.Itoa(i)
	const width = 62
	if len(s) >= width {
		return s
	}
	pad := make([]byte, width-len(s)-4)
	for j := range pad {
		pad[j] = 'q'
	}
	return "age1" + string(pad) + s
}

// TestScale_ReplayGuard_Resident measures the per-recipient memory of the seen
// set with the cap raised above the population. NOTE: tryClaim runs an O(n)
// sweepLocked on every cold claim, so populating N is O(N²) — keep SCALE_N
// modest here (the SweepCost test below quantifies that superlinear cost
// directly). Reports bytes-per-recipient.
func TestScale_ReplayGuard_Resident(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 50_000)
	// Long TTL so nothing expires mid-test; raised cap so nothing is evicted.
	g := newReserveReplayGuard(time.Hour, n+1000, nil)

	before := scaletest.MemSnapshot()
	for i := 0; i < n; i++ {
		r := replayRecipient(i)
		if !g.tryClaim(r) {
			t.Fatalf("recipient %d unexpectedly rejected as replay", i)
		}
		g.commit(r)
	}
	after := scaletest.MemSnapshot()

	g.mu.Lock()
	got := len(g.seen)
	g.mu.Unlock()
	if got != n {
		t.Fatalf("seen=%d, want %d", got, n)
	}
	scaletest.ReportMem(t, "reserveReplayGuard resident", before, after, n)
}

// TestScale_ReplayGuard_SweepCost guards the guard's expiry cost. It USED to
// scan the ENTIRE seen map on every cold claim (SPEC's "record only on a
// successful reservation" path), so per-claim cost rose linearly with the live
// set — an O(N²) flood (measured ~15× growth across these batches). It now pops
// only expired heads off a min-heap (O(log n) amortized), so per-claim cost is
// ~flat. It inserts K equal batches, logs each batch's per-claim time, and fails
// if the cost trends up superlinearly (a regression to the full-map sweep).
func TestScale_ReplayGuard_SweepCost(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 40_000)
	const batches = 8
	batch := n / batches
	if batch == 0 {
		t.Skip("SCALE_N too small to batch")
	}
	g := newReserveReplayGuard(time.Hour, n+1000, nil) // large TTL + cap: nothing expires or evicts, isolating per-claim cost

	var first, last time.Duration
	for b := 0; b < batches; b++ {
		start := b * batch
		d := scaletest.TimeIt(func() {
			for i := start; i < start+batch; i++ {
				r := replayRecipient(i)
				g.tryClaim(r)
				g.commit(r)
			}
		})
		per := d / time.Duration(batch)
		t.Logf("batch %d (map≈%d before): %v/claim", b, start, per)
		if b == 0 {
			first = per
		}
		last = per
	}
	ratio := float64(last) / float64(first)
	t.Logf("per-claim cost changed %.1f× from first to last batch (heap expiry ⇒ ~flat; O(n) sweep would climb steeply)",
		ratio)
	// Regression guard: the old O(n) sweep grew ~15× across these 8 small batches
	// and far more at higher N. A generous ceiling catches an algorithmic
	// regression without flaking on GC/scheduler noise. (Scale-tagged, never CI.)
	if ratio > 5 {
		t.Errorf("per-claim cost grew %.1f× — expiry is trending superlinear; the O(log n) heap likely regressed to the O(n) sweep", ratio)
	}
}

// TestScale_PayerFundsGate_FailsClosed drives a fresh-keypair flood (every payer
// a cold miss) and confirms the cold-miss budget fails CLOSED: the chain checker
// is hit only a bounded number of times (no AccountInformation stampede) and the
// cache stays bounded, while excess callers get ErrColdMissBudget rather than
// growing the map or the chain load.
func TestScale_PayerFundsGate_FailsClosed(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 200_000)
	checker := newFakeOptInChecker() // every unknown addr → (false, nil)
	g := newPayerFundsGate(checker, nil)

	var admitted, budgetDenied, otherErr atomic.Int64
	ctx := context.Background()

	before := scaletest.MemSnapshot()
	scaletest.Drive(scaletest.EnvInt("SCALE_WORKERS", 0), n, func(i int) {
		_, err := g.OptedIn(ctx, payerKeyServer(i))
		switch {
		case err == nil:
			admitted.Add(1)
		case errors.Is(err, ErrColdMissBudget):
			budgetDenied.Add(1)
		default:
			otherErr.Add(1)
		}
	})
	after := scaletest.MemSnapshot()

	calls := checker.calls.Load()
	g.mu.Lock()
	cached := len(g.seen)
	g.mu.Unlock()

	t.Logf("funds gate flood: n=%d admitted=%d budget_denied=%d other_err=%d chain_reads=%d cached=%d",
		n, admitted.Load(), budgetDenied.Load(), otherErr.Load(), calls, cached)
	if otherErr.Load() != 0 {
		t.Fatalf("unexpected non-budget errors: %d", otherErr.Load())
	}
	// The whole point of the gate: a key-rotating flood must NOT turn into N
	// chain reads. checker calls are bounded by the token bucket, far below n.
	if int64(n) > 0 && calls >= int64(n) {
		t.Fatalf("chain reads (%d) not throttled below n (%d) — gate is not failing closed", calls, n)
	}
	if cached > payerFundsMaxKeys {
		t.Fatalf("cache size %d exceeds maxKeys %d", cached, payerFundsMaxKeys)
	}
	scaletest.ReportMem(t, "payerFundsGate cache (bounded under flood)", before, after, cached)
}

// TestScale_PayerFundsGate_StoreCost guards the funds-gate cache-miss path. store
// USED to run an O(n) full-map sweep on every miss, so a busy node caching many
// distinct opted-in payers paid O(n) per new payer (O(n²) to fill the cache). It
// now pops only expired heads off a min-heap (O(log n)), so per-store cost is
// ~flat. It fills via direct store calls — bypassing the cold-miss budget that
// gates OptedIn (and which hides this cost in the FailsClosed test above by
// keeping the map tiny) — so the store path itself is isolated. Positive TTL ⇒
// nothing expires mid-test; kept under maxKeys so eviction doesn't intrude.
func TestScale_PayerFundsGate_StoreCost(t *testing.T) {
	n := min(scaletest.EnvInt("SCALE_N", 40_000), payerFundsMaxKeys-2_000)
	const batches = 8
	batch := n / batches
	if batch == 0 {
		t.Skip("SCALE_N too small to batch")
	}
	g := newPayerFundsGate(newFakeOptInChecker(), nil)

	var first, last time.Duration
	for b := 0; b < batches; b++ {
		start := b * batch
		d := scaletest.TimeIt(func() {
			for i := start; i < start+batch; i++ {
				g.store(payerKeyServer(i), true) // positive entry, long TTL → never expires mid-test
			}
		})
		per := d / time.Duration(batch)
		t.Logf("batch %d (cache≈%d before): %v/store", b, start, per)
		if b == 0 {
			first = per
		}
		last = per
	}
	ratio := float64(last) / float64(first)
	t.Logf("per-store cost changed %.1f× from first to last batch (heap expiry ⇒ ~flat; O(n) sweep would climb steeply)", ratio)
	// Regression guard: the old O(n) sweep grew steeply as the cache filled. A
	// generous ceiling catches an algorithmic regression without flaking on noise.
	if ratio > 5 {
		t.Errorf("per-store cost grew %.1f× — the O(log n) heap likely regressed to the O(n) sweep", ratio)
	}
}

// BenchmarkScale_TicketStore hammers the reserve → release cycle from
// GOMAXPROCS×p goroutines across a pool of distinct payers, contending on the
// store's single mutex (which guards entries + counts + payerCounts and runs
// sweepExpiredLocked on every Reserve). Caps are set huge so the lock, not
// admission, is what's measured. Run with -mutexprofile.
func BenchmarkScale_TicketStore(b *testing.B) {
	const huge = 1 << 30
	const payerPool = 4096
	s := newTicketStoreWithPayerCap(flatCap(huge), flatCap(huge), 30*time.Second, nil, nil)

	var ctr int64 = -1
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := atomic.AddInt64(&ctr, 1)
			id := "tk-" + strconv.FormatInt(i, 10)
			payer := payerKeyServer(int(i) % payerPool)
			if err := reserveP(s, id, "gpt-test", payer); err != nil {
				b.Fatalf("reserve: %v", err)
			}
			s.Release(id)
		}
	})
}

// TestScale_TicketStore_SweepCost surfaces the ticket store's O(entries)
// sweepExpiredLocked, which runs on EVERY Reserve. It parks M live (unexpired)
// entries, then times reserve/release cycles so the per-Reserve sweep cost over
// M is visible. Uses a long TTL so the parked entries never expire (the sweep
// scans them all and deletes nothing).
func TestScale_TicketStore_SweepCost(t *testing.T) {
	m := scaletest.EnvInt("SCALE_N", 40_000)
	const huge = 1 << 30
	s := newTicketStoreWithPayerCap(flatCap(huge), flatCap(huge), time.Hour, nil, nil)

	// Park M live entries (never released, long TTL → always swept, never freed).
	for i := 0; i < m; i++ {
		if err := reserveP(s, "park-"+strconv.Itoa(i), "gpt-test", payerKeyServer(i)); err != nil {
			t.Fatalf("park reserve %d: %v", i, err)
		}
	}
	if got := s.Active(); got != m {
		t.Fatalf("Active()=%d, want %d parked", got, m)
	}

	const probes = 5_000
	dur := scaletest.TimeIt(func() {
		for i := 0; i < probes; i++ {
			id := "probe-" + strconv.Itoa(i)
			_ = reserveP(s, id, "gpt-test", "PROBE-PAYER")
			s.Release(id)
		}
	})
	t.Logf("ticket store: %d reserve/release cycles with %d parked entries took %v (%v/cycle, each Reserve sweeps O(%d))",
		probes, m, dur, dur/probes, m)
}

// payerKeyServer is the server-package distinct-payer key generator (the
// ratelimit package has its own payerKey; keep them separate to avoid an
// import).
func payerKeyServer(i int) string { return "PAYER-" + strconv.Itoa(i) }
