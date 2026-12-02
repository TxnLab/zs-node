//go:build scale

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package scaletest provides the shared instrumentation the node's scale tests
// use to characterize memory footprint and lock/connection contention at high
// cardinality (millions of distinct payers/IPs, ~1K-node meshes).
//
// Nothing here asserts pass/fail — these helpers measure and report. A scale
// test drives a workload with Drive, brackets it with MemSnapshot, and prints
// bytes-per-entity with ReportMem so a human reading `-v` output (or a captured
// pprof profile) can spot the growth curve and the stalls.
package scaletest

import (
	"os"
	"path/filepath"
	"runtime"
	"runtime/pprof"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Mem is a compact heap snapshot. HeapAlloc is live heap bytes; HeapInuse is
// bytes in in-use spans (includes fragmentation); HeapObjects is the live
// object count. All three are read after a forced GC so they reflect resident,
// not garbage-inflated, memory.
type Mem struct {
	HeapAllocBytes uint64
	HeapInuseBytes uint64
	HeapObjects    uint64
}

// MemSnapshot forces two GCs (the second reclaims objects finalized by the
// first) and returns a resident-memory snapshot. Call it before and after
// building a population to measure that population's true footprint.
func MemSnapshot() Mem {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return Mem{
		HeapAllocBytes: m.HeapAlloc,
		HeapInuseBytes: m.HeapInuse,
		HeapObjects:    m.HeapObjects,
	}
}

// ReportMem logs the delta between two snapshots and, when n > 0, the
// per-entity cost — the number that answers "what does one more payer/IP/key
// cost in RAM?". Uses t.Logf so it only surfaces under `go test -v`.
func ReportMem(t *testing.T, label string, before, after Mem, n int) {
	t.Helper()
	dAlloc := int64(after.HeapAllocBytes) - int64(before.HeapAllocBytes)
	dInuse := int64(after.HeapInuseBytes) - int64(before.HeapInuseBytes)
	dObj := int64(after.HeapObjects) - int64(before.HeapObjects)
	if n > 0 {
		t.Logf("%s: n=%d heapAlloc=%s (%d B/entity) heapInuse=%s objects=%d (%.1f/entity)",
			label, n, humanBytes(dAlloc), dAlloc/int64(n), humanBytes(dInuse), dObj, float64(dObj)/float64(n))
	} else {
		t.Logf("%s: heapAlloc=%s heapInuse=%s objects=%d",
			label, humanBytes(dAlloc), humanBytes(dInuse), dObj)
	}
}

// Goroutines returns the current goroutine count — snapshot before and after a
// workload to catch per-request goroutine leaks (open watchdogs, janitors).
func Goroutines() int { return runtime.NumGoroutine() }

// Drive runs fn for indices [0, n) across `workers` goroutines, each pulling
// the next index off a shared atomic counter so work is balanced without
// pre-partitioning. It blocks until every index has been processed. fn must be
// safe for concurrent use. workers <= 0 defaults to GOMAXPROCS.
func Drive(workers, n int, fn func(i int)) {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if n <= 0 {
		return
	}
	var next int64 = -1
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for {
				i := int(atomic.AddInt64(&next, 1))
				if i >= n {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// TimeIt returns the wall-clock duration of running fn once.
func TimeIt(fn func()) time.Duration {
	start := time.Now()
	fn()
	return time.Since(start)
}

// EnvInt reads an integer knob from the environment, falling back to def when
// unset or unparseable. Scale tests read their sizes through this so heavy runs
// (SCALE_N=1000000, SCALE_NODES=1000) are opt-in without recompiling.
func EnvInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

// EnvStr reads a string knob, falling back to def when unset.
func EnvStr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// DistinctIP maps an index to a deterministic, unique IPv6 string suitable for
// the X-Forwarded-For / X-Real-IP headers that realClientIP honors. The last
// two 16-bit groups encode i, giving 2^32 distinct addresses — far past any
// SCALE_N — so a flood driven by index never accidentally reuses a rate-limit
// key.
func DistinctIP(i int) string {
	u := uint32(i)
	return "2001:db8::" + hex4(uint16(u>>16)) + ":" + hex4(uint16(u))
}

func hex4(v uint16) string {
	const digits = "0123456789abcdef"
	b := []byte{
		digits[(v>>12)&0xf],
		digits[(v>>8)&0xf],
		digits[(v>>4)&0xf],
		digits[v&0xf],
	}
	return string(b)
}

// DumpHeapProfile writes a heap profile to a temp file for offline
// `go tool pprof` inspection and logs its path. Best-effort: a write error is
// logged, not fatal.
func DumpHeapProfile(t *testing.T, name string) {
	t.Helper()
	runtime.GC()
	path := filepath.Join(os.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Logf("heap profile: create %s: %v", path, err)
		return
	}
	defer f.Close()
	if err := pprof.WriteHeapProfile(f); err != nil {
		t.Logf("heap profile: write: %v", err)
		return
	}
	t.Logf("heap profile written: go tool pprof %s", path)
}

func humanBytes(n int64) string {
	neg := n < 0
	if neg {
		n = -n
	}
	const unit = 1024
	sign := ""
	if neg {
		sign = "-"
	}
	if n < unit {
		return sign + strconv.FormatInt(n, 10) + "B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	val := float64(n) / float64(div)
	return sign + strconv.FormatFloat(val, 'f', 1, 64) + string("KMGT"[exp]) + "iB"
}
