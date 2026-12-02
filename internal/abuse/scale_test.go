//go:build scale

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Scale tests for the payer-keyed penalty box — one of the per-payer structures
// that grows with distinct-payer cardinality. Unlike the rate limiter, its
// eviction is O(1) amortized (an intrusive LRU list, bounded tail walk), so the
// story here is: does the resident set stay pinned at MaxKeys under a flood, and
// what does one tracked payer cost? Contrast the near-flat flood time with the
// rate limiter's O(N)-under-lock stall.
//
// Gated behind `//go:build scale`; excluded from the normal `go test` / CI run.
//
//	go test -tags=scale -run TestScale_PenaltyBox ./node/internal/abuse -v
//	SCALE_N=1000000 go test -tags=scale -run TestScale_PenaltyBox ./node/internal/abuse -v -timeout 30m
//	go test -tags=scale -run xxx -bench BenchmarkScale_PenaltyBox ./node/internal/abuse -mutexprofile mu.out

package abuse

import (
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/scaletest"
)

// abusePayer returns a distinct, address-length key so bytes-per-key reflects a
// real ~58-char Algorand address rather than a short synthetic string.
func abusePayer(i int) string {
	s := strconv.Itoa(i)
	const width = 58
	if len(s) >= width {
		return s
	}
	return "PAYER" + strings58(width-len(s)-5) + s
}

func strings58(n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = 'A'
	}
	return string(b)
}

// TestScale_PenaltyBox_Resident measures the per-tracked-payer memory cost with
// MaxKeys raised above the population (nothing evicted). RecordSlotCapTrip is
// the entry-creating strike; a single trip (weight 2 < StrikeBudget 20) never
// bans, so every entry stays evictable and the map holds exactly N.
func TestScale_PenaltyBox_Resident(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 100_000)
	b := New(Config{MaxKeys: n + 1000}, nil)

	before := scaletest.MemSnapshot()
	scaletest.Drive(scaletest.EnvInt("SCALE_WORKERS", 0), n, func(i int) {
		b.RecordSlotCapTrip(abusePayer(i))
	})
	after := scaletest.MemSnapshot()

	if got := b.Len(); got != n {
		t.Fatalf("Len()=%d, want %d (raised cap should hold the whole population)", got, n)
	}
	scaletest.ReportMem(t, "penaltybox resident", before, after, n)
	scaletest.DumpHeapProfile(t, "scale_penaltybox_resident.pprof")
}

// TestScale_PenaltyBox_BoundedEviction floods SCALE_N ≫ MaxKeys distinct payers
// at the production 50k cap and confirms the resident set stays pinned at the
// cap (memory does NOT grow to N) with the flood staying ~O(1)/strike — the
// intrusive-LRU eviction, in contrast to the rate limiter's O(N) scan.
func TestScale_PenaltyBox_BoundedEviction(t *testing.T) {
	n := scaletest.EnvInt("SCALE_N", 200_000) // exceeds the 50k default cap
	const capKeys = 50_000
	b := New(Config{MaxKeys: capKeys}, nil)

	before := scaletest.MemSnapshot()
	dur := scaletest.TimeIt(func() {
		for i := 0; i < n; i++ {
			b.RecordSlotCapTrip(abusePayer(i))
		}
	})
	after := scaletest.MemSnapshot()

	if got := b.Len(); got > capKeys {
		t.Fatalf("Len()=%d exceeds cap %d — eviction is not bounding the map", got, capKeys)
	}
	t.Logf("bounded eviction: %d distinct-payer strikes at the %d cap took %v (%v/strike, O(1) amortized LRU)",
		n, capKeys, dur, dur/time.Duration(n))
	t.Logf("resident Len()=%d (pinned ≤ cap)", b.Len())
	scaletest.ReportMem(t, "penaltybox at-cap (bounded, should be ~flat)", before, after, capKeys)
}

// BenchmarkScale_PenaltyBox_Concurrent drives RecordSlotCapTrip from GOMAXPROCS×p
// goroutines across distinct payers to exercise the single mutex under
// contention. Run with -mutexprofile.
func BenchmarkScale_PenaltyBox_Concurrent(b *testing.B) {
	box := New(Config{MaxKeys: b.N + 1000}, nil)
	var ctr int64 = -1
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			i := atomic.AddInt64(&ctr, 1)
			box.RecordSlotCapTrip(abusePayer(int(i)))
		}
	})
}
