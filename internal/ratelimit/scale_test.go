//go:build scale

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Scale tests for the keyed rate limiter — the structure that grows directly
// with distinct client IPs (reserve_per_ip / relay_per_ip / ...) AND distinct
// payer addresses (reserve_per_account). Under a "1M payers at 1M IPs" flood
// this map is the prime memory + write-lock-contention target: at MaxKeys the
// oldest-entry eviction is O(N) under the write lock (evictOldestLocked).
//
// Gated behind `//go:build scale`; excluded from the normal `go test` / CI run.
// See node/internal/scaletest for the shared harness.
//
//	go test -tags=scale -run TestScale_RateLimit ./node/internal/ratelimit -v
//	SCALE_N=1000000 go test -tags=scale -run TestScale_RateLimit ./node/internal/ratelimit -v -timeout 30m
//	go test -tags=scale -run xxx -bench BenchmarkScale_RateLimit ./node/internal/ratelimit -mutexprofile mu.out

package ratelimit

import (
	"context"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/scaletest"
)

// scalePolicies mirrors the shape of production's per-IP + per-account buckets.
// The RPS/Burst are set generous so Allow admits — we're measuring map growth
// and lock behavior, not the token-bucket decision.
func scalePolicies() map[string]Policy {
	return map[string]Policy{
		"reserve_per_ip":      {RPS: 1e9, Burst: 1_000_000},
		"relay_per_ip":        {RPS: 1e9, Burst: 1_000_000},
		"reserve_per_account": {RPS: 1e9, Burst: 1_000_000},
	}
}

func payerKey(i int) string { return "PAYER-" + strconv.Itoa(i) }

// TestScale_RateLimit_Resident measures the resident memory of holding N
// distinct client IPs (across reserve_per_ip + relay_per_ip) plus N distinct
// payers (reserve_per_account) — the "N distinct payers each at a distinct IP"
// steady state — with MaxKeys raised above the population so nothing is
// evicted. Reports bytes-per-live-key.
func TestScale_RateLimit_Resident(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 100_000)
	total := 3 * n // reserve_per_ip + relay_per_ip + reserve_per_account

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := NewLocal(ctx, scalePolicies(), LocalConfig{
		MaxKeys:      total + 1000, // headroom so the resident set is never evicted
		IdleEviction: time.Hour,    // keep the janitor from reclaiming mid-test
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	before := scaletest.MemSnapshot()
	scaletest.Drive(scaletest.EnvInt("SCALE_WORKERS", 0), n, func(i int) {
		ip := scaletest.DistinctIP(i)
		l.Allow(ctx, "reserve_per_ip", ip, 1)
		l.Allow(ctx, "relay_per_ip", ip, 1)
		l.Allow(ctx, "reserve_per_account", payerKey(i), 1)
	})
	after := scaletest.MemSnapshot()

	if got := l.keyCount(); got != total {
		t.Fatalf("keyCount=%d, want %d (population should fit under the raised cap)", got, total)
	}
	scaletest.ReportMem(t, "ratelimit resident (per-IP×2 + per-account)", before, after, total)
	scaletest.DumpHeapProfile(t, "scale_ratelimit_resident.pprof")
}

// TestScale_RateLimit_EvictionChurn is the production-shaped case: MaxKeys at
// the default 100k, flooded with SCALE_N ≫ cap distinct IPs. Once past the cap
// every cold key triggers evictSampledLocked — an O(1) approximate-LRU sampled
// evict. (It previously did an O(N) full-map scan under the write lock, ~1ms per
// insert at 100k, which serialized the whole limiter under an IP-rotation flood;
// this test guards against a regression back to that.) It times the post-cap
// tail and confirms the map stays bounded at the cap (memory does NOT grow to N).
func TestScale_RateLimit_EvictionChurn(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 300_000) // default already exceeds the 100k cap
	const capKeys = 100_000

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := NewLocal(ctx, scalePolicies(), LocalConfig{
		MaxKeys:      capKeys,   // production default: the eviction pressure point
		IdleEviction: time.Hour, // janitor must not race the eviction we're measuring
	})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Warm to the cap first, single-threaded, so the timed section is purely the
	// at-cap eviction path (every insert evicts one). Serial on purpose:
	// evictOldestLocked holds the write lock, so this is the worst-case latency
	// per cold insert, not throughput.
	before := scaletest.MemSnapshot()
	for i := 0; i < capKeys; i++ {
		l.Allow(ctx, "reserve_per_ip", scaletest.DistinctIP(i), 1)
	}
	if got := l.keyCount(); got != capKeys {
		t.Fatalf("after warm keyCount=%d, want %d", got, capKeys)
	}

	tail := n - capKeys
	if tail <= 0 {
		t.Skip("SCALE_N must exceed the 100k cap to exercise eviction")
	}
	dur := scaletest.TimeIt(func() {
		for i := capKeys; i < n; i++ {
			l.Allow(ctx, "reserve_per_ip", scaletest.DistinctIP(i), 1)
		}
	})
	after := scaletest.MemSnapshot()

	if got := l.keyCount(); got != capKeys {
		t.Fatalf("post-flood keyCount=%d, want %d — map must stay bounded at the cap", got, capKeys)
	}
	perInsert := dur / time.Duration(tail)
	t.Logf("eviction churn: %d cold inserts at the %d-key cap took %v (%v/insert, O(1) sampled approximate-LRU evict)",
		tail, capKeys, dur, perInsert)
	// Regression guard: the old O(N) full-scan evict was ~1ms/insert at this cap.
	// The sampled evict is ~0.5µs. A generous ceiling catches a regression to the
	// linear scan without flaking on load. (Scale-tagged, so never in CI's path.)
	if perInsert > 50*time.Microsecond {
		t.Errorf("eviction is %v/insert — O(N)-shaped; evictSampledLocked likely regressed to a full-map scan", perInsert)
	}
	scaletest.ReportMem(t, "ratelimit at-cap (bounded, should be ~flat)", before, after, capKeys)
}

// BenchmarkScale_RateLimit_Concurrent hammers Allow from GOMAXPROCS×p
// goroutines with mostly-cold keys (each pulled off an atomic counter) so the
// getOrCreate write-lock path dominates — the contention a distinct-key flood
// actually produces. Run with -mutexprofile to attribute the stall.
func BenchmarkScale_RateLimit_Concurrent(b *testing.B) {
	ctx := context.Background()
	l, err := NewLocal(ctx, scalePolicies(), LocalConfig{
		MaxKeys:      b.N + 1000,
		IdleEviction: time.Hour,
	})
	if err != nil {
		b.Fatal(err)
	}
	defer l.Close()

	var ctr int64 = -1
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := atomic.AddInt64(&ctr, 1)
			l.Allow(ctx, "reserve_per_ip", scaletest.DistinctIP(int(i)), 1)
		}
	})
}
