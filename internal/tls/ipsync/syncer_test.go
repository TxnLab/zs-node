/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ipsync

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zs-node/internal/nfd"
)

// fakeNFD is a test double for the nfdClient seam. resolveDNS is the
// canned u.dns JSON Resolve will return; updateCalls captures every
// UpdateFields invocation so tests can assert exactly how many on-chain
// writes happened.
type fakeNFD struct {
	mu          sync.Mutex
	name        string // returned as rec.Name
	resolveDNS  string
	resolveErr  error
	updateErr   error
	updateCalls []nfd.UpdateFields
	updateTxID  string
}

func (f *fakeNFD) Resolve(ctx context.Context, _ string, _ nfd.View) (*nfd.NFD, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.resolveErr != nil {
		return nil, f.resolveErr
	}
	return &nfd.NFD{
		Name: f.name,
		Properties: &nfd.NFDProperties{
			UserDefined: map[string]string{"dns": f.resolveDNS},
		},
	}, nil
}

func (f *fakeNFD) UpdateFields(ctx context.Context, _ string, fields nfd.UpdateFields) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.updateErr != nil {
		return "", f.updateErr
	}
	f.updateCalls = append(f.updateCalls, fields)
	// On success the fake also reflects the post-update u.dns into
	// resolveDNS so the next Resolve call sees the new state — mirrors
	// the real chain's read-after-write behavior.
	if v, ok := fields.UserDefined["dns"]; ok {
		f.resolveDNS = v
	}
	return f.updateTxID, nil
}

func (f *fakeNFD) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.updateCalls)
}

func (f *fakeNFD) lastUpdate() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updateCalls) == 0 {
		return ""
	}
	return f.updateCalls[len(f.updateCalls)-1].UserDefined["dns"]
}

// staticDetect returns a fixed IP. Used when the test only needs one
// detection result.
func staticDetect(ip string) DetectFunc {
	return func(context.Context) (string, error) { return ip, nil }
}

// failingDetect always errors — handy for the v6-down-but-v4-up tests.
func failingDetect(msg string) DetectFunc {
	return func(context.Context) (string, error) { return "", errors.New(msg) }
}

// silentLogger discards everything; tests shouldn't pollute stdout.
func silentLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testTTL matches the on-disk u.dns TTLs in the fixtures below
// (`"ttl":60`). The Options field is a Duration; nfd.DNSRecord.TTL
// stays an int (seconds). 60s is short enough to read but irrelevant
// at runtime — the syncer reconciles based on value, not freshness.
const testTTL = 60 * time.Second

// newV4SyncerForTest builds a v4-only syncer driven by the supplied
// detect func. Most existing tests target this shape; the dual-stack
// tests build their own Options inline.
func newV4SyncerForTest(t *testing.T, fake *fakeNFD, detect DetectFunc) *Syncer {
	t.Helper()
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		Interval: time.Hour, // tests drive ticks manually via s.tick
		TTL:      testTTL,
		DetectV4: detect,
		Logger:   silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestSyncer_FirstTick_MissingApex_WritesA(t *testing.T) {
	fake := &fakeNFD{name: "patrick.algo", resolveDNS: "", updateTxID: "TX1"}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)

	if got := fake.callCount(); got != 1 {
		t.Fatalf("expected 1 UpdateFields call, got %d", got)
	}
	if st.v4.lastIP != "203.0.113.42" {
		t.Fatalf("v4.lastIP = %q, want 203.0.113.42", st.v4.lastIP)
	}
}

func TestSyncer_SecondTick_SameIP_NoOp(t *testing.T) {
	fake := &fakeNFD{name: "patrick.algo", resolveDNS: "", updateTxID: "TX1"}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)
	if fake.callCount() != 1 {
		t.Fatalf("expected first tick to write once, got %d", fake.callCount())
	}
	s.tick(context.Background(), &st)
	if fake.callCount() != 1 {
		t.Fatalf("expected second tick to be a no-op, total writes = %d", fake.callCount())
	}
}

func TestSyncer_AlreadyCurrent_SeedsCacheNoWrite(t *testing.T) {
	// u.dns already has the apex A pointing at the detected IP.
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["203.0.113.42"],"ttl":60}]`,
	}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 0 {
		t.Fatalf("expected zero writes when apex already current, got %d", fake.callCount())
	}
	if st.v4.lastIP != "203.0.113.42" {
		t.Fatalf("v4.lastIP = %q, want cache seeded to 203.0.113.42", st.v4.lastIP)
	}
}

// TestSyncer_AlreadyCurrent_MultiRecord_NoOp guards against the
// previous order-sensitive equality check: u.dns has the apex A
// first and a co-resident SRV second. The remove+add reorder would
// have produced a different canonical encoding and triggered a
// pointless on-chain write.
func TestSyncer_AlreadyCurrent_MultiRecord_NoOp(t *testing.T) {
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["203.0.113.42"],"ttl":60},{"name":"node","type":"srv","rrData":["10 5 14682 patrick.algo."],"ttl":300}]`,
	}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 0 {
		t.Fatalf("expected zero writes when apex already current alongside other records, got %d", fake.callCount())
	}
	if st.v4.lastIP != "203.0.113.42" {
		t.Fatalf("v4.lastIP = %q, want cache seeded to 203.0.113.42", st.v4.lastIP)
	}
}

// TestSyncer_RecordName_WritesUnderLabel covers RR mode
// (zs.nfd_record_name): the loop writes the A record under the
// configured label ("node1") inside the parent NFD's u.dns, leaving a
// co-resident apex record untouched.
func TestSyncer_RecordName_WritesUnderLabel(t *testing.T) {
	fake := &fakeNFD{
		name:       "base.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["198.51.100.1"],"ttl":60}]`,
		updateTxID: "TX-LABEL",
	}
	s, err := New(Options{
		NFD:        fake,
		AppID:      123,
		V4:         FamilyAuto,
		Interval:   time.Hour,
		TTL:        testTTL,
		RecordName: "node1",
		DetectV4:   staticDetect("203.0.113.42"),
		Logger:     silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected 1 write, got %d", fake.callCount())
	}
	recs, err := nfd.ParseDNSRecords(fake.lastUpdate())
	if err != nil {
		t.Fatalf("parse written u.dns: %v", err)
	}
	var sawLabel, sawApex bool
	for _, r := range recs {
		switch r.Name {
		case "node1":
			sawLabel = true
			if r.Type != "a" || len(r.RRData) != 1 || r.RRData[0] != "203.0.113.42" {
				t.Errorf("node1 record = %+v, want A 203.0.113.42", r)
			}
		case "@":
			sawApex = true
			if len(r.RRData) != 1 || r.RRData[0] != "198.51.100.1" {
				t.Errorf("co-resident apex A was mutated: %+v", r)
			}
		}
	}
	if !sawLabel {
		t.Error("expected a node1 A record in the written u.dns")
	}
	if !sawApex {
		t.Error("expected the co-resident apex A record to be preserved")
	}
}

// TestSyncer_RecordName_AlreadyCurrent_SeedsCacheNoWrite proves the
// recordMatches short-circuit fires for a labelled record, not just the
// apex: when node1 already points at the detected IP, no write happens.
func TestSyncer_RecordName_AlreadyCurrent_SeedsCacheNoWrite(t *testing.T) {
	fake := &fakeNFD{
		name:       "base.algo",
		resolveDNS: `[{"name":"node1","type":"a","rrData":["203.0.113.42"],"ttl":60}]`,
	}
	s, err := New(Options{
		NFD:        fake,
		AppID:      123,
		V4:         FamilyAuto,
		Interval:   time.Hour,
		TTL:        testTTL,
		RecordName: "node1",
		DetectV4:   staticDetect("203.0.113.42"),
		Logger:     silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 0 {
		t.Fatalf("expected zero writes when node1 already current, got %d", fake.callCount())
	}
	if st.v4.lastIP != "203.0.113.42" {
		t.Fatalf("v4.lastIP = %q, want cache seeded to 203.0.113.42", st.v4.lastIP)
	}
}

// TestSyncer_TTLDrift_TriggersWrite locks in the apex-A inspection
// rule: TTL is part of the equality check, so an apex A with the
// right IP but a different TTL is rewritten. Otherwise an operator
// changing ttl in config would never converge on chain.
func TestSyncer_TTLDrift_TriggersWrite(t *testing.T) {
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["203.0.113.42"],"ttl":300}]`, // 300s, config wants 60s
		updateTxID: "TX-TTL",
	}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected 1 write to fix TTL drift, got %d", fake.callCount())
	}
}

func TestSyncer_StaleApex_ReplacedNotAppended(t *testing.T) {
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["198.51.100.1"],"ttl":60}]`,
		updateTxID: "TX-REPLACE",
	}
	s := newV4SyncerForTest(t, fake, staticDetect("203.0.113.42"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected 1 write to replace stale apex, got %d", fake.callCount())
	}
	got := fake.lastUpdate()
	// Replacement: new IP present, stale IP absent.
	if !contains(got, `"203.0.113.42"`) {
		t.Fatalf("u.dns = %s, missing new IP 203.0.113.42", got)
	}
	if contains(got, `"198.51.100.1"`) {
		t.Fatalf("u.dns = %s, stale IP 198.51.100.1 should have been removed", got)
	}
}

func TestSyncer_DetectFailure_DedupedLogging(t *testing.T) {
	// Detect always fails — Resolve must never be called, lastIP stays
	// empty, and the loop survives so subsequent ticks can recover.
	fake := &fakeNFD{}
	calls := atomic.Int32{}
	failing := func(context.Context) (string, error) {
		calls.Add(1)
		return "", errors.New("ipify is down")
	}
	s := newV4SyncerForTest(t, fake, failing)

	var st tickState
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)

	if fake.callCount() != 0 {
		t.Fatalf("Resolve/UpdateFields shouldn't fire when Detect fails, got %d updates", fake.callCount())
	}
	if got := calls.Load(); got != 3 {
		t.Fatalf("expected 3 detect calls across 3 ticks, got %d", got)
	}
	if !st.v4.lastDetectFailed {
		t.Fatalf("v4.lastDetectFailed should be true after sustained detect failure")
	}
}

func TestSyncer_DetectRecovery_FlipsErroredFlag(t *testing.T) {
	fake := &fakeNFD{name: "patrick.algo", updateTxID: "TX1"}
	var fail atomic.Bool
	fail.Store(true)
	detect := func(context.Context) (string, error) {
		if fail.Load() {
			return "", errors.New("transient")
		}
		return "203.0.113.42", nil
	}
	s := newV4SyncerForTest(t, fake, detect)

	var st tickState
	s.tick(context.Background(), &st)
	if !st.v4.lastDetectFailed {
		t.Fatalf("v4.lastDetectFailed should be true after first failing tick")
	}
	fail.Store(false)
	s.tick(context.Background(), &st)
	if st.v4.lastDetectFailed {
		t.Fatalf("v4.lastDetectFailed should clear after recovery")
	}
	if fake.callCount() != 1 {
		t.Fatalf("expected 1 update on recovery, got %d", fake.callCount())
	}
}

func TestSyncer_StartStop_NoGoroutineLeak(t *testing.T) {
	fake := &fakeNFD{name: "patrick.algo", updateTxID: "TX1"}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		Interval: 50 * time.Millisecond,
		TTL:      testTTL,
		DetectV4: staticDetect("203.0.113.42"),
		Logger:   silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s.Start(ctx)
	// Give the run loop time to fire the immediate-warmup tick at
	// least once so the test exercises the steady-state path before
	// shutting down.
	time.Sleep(20 * time.Millisecond)

	stopped := make(chan struct{})
	go func() {
		s.Stop()
		close(stopped)
	}()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatalf("Stop() did not return within 2s — goroutine leak")
	}

	// Second Stop should be a no-op and return immediately.
	done := make(chan struct{})
	go func() {
		s.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("second Stop() should be a no-op but blocked")
	}
}

func TestSyncer_New_RequiresAllFields(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*Options)
		wantSub string
	}{
		{"no nfd", func(o *Options) { o.NFD = nil }, "NFD client"},
		{"zero appid", func(o *Options) { o.AppID = 0 }, "AppID"},
		{"zero interval", func(o *Options) { o.Interval = 0 }, "Interval"},
		{"no families", func(o *Options) { o.V4 = FamilyOff; o.V6 = FamilyOff }, "V4 / V6"},
		{"v4 without detector", func(o *Options) { o.DetectV4 = nil }, "DetectV4"},
		{"v6 without detector", func(o *Options) { o.V6 = FamilyRequired; o.DetectV6 = nil }, "DetectV6"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := Options{
				NFD:      &fakeNFD{},
				AppID:    1,
				V4:       FamilyAuto,
				Interval: time.Hour,
				TTL:      testTTL,
				DetectV4: staticDetect("203.0.113.1"),
				Logger:   silentLogger(),
			}
			tc.mutate(&opts)
			if _, err := New(opts); err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			} else if !contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}

// --- Dual-stack tests ----------------------------------------------------

func newDualStackSyncerForTest(t *testing.T, fake *fakeNFD, v4, v6 DetectFunc) *Syncer {
	t.Helper()
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		V6:       FamilyAuto,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV4: v4,
		DetectV6: v6,
		Logger:   silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestSyncer_V6Only_WritesAAAA(t *testing.T) {
	fake := &fakeNFD{name: "patrick.algo", updateTxID: "TX-V6"}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V6:       FamilyAuto,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV6: staticDetect("2001:db8::1"),
		Logger:   silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected 1 write, got %d", fake.callCount())
	}

	// Parse the encoded u.dns rather than substring-grepping. Substring
	// `"type":"a"` would match `"type":"aaaa"` if the closing quote
	// drifted (e.g. a future encoder change), so a structured check is
	// the right call.
	parsed, err := nfd.ParseDNSRecords(fake.lastUpdate())
	if err != nil {
		t.Fatalf("ParseDNSRecords: %v", err)
	}
	var sawAAAA bool
	for _, r := range parsed {
		if r.Type == nfd.RRTypeA {
			t.Fatalf("v6-only sync produced an A record: %+v", r)
		}
		if r.Name == "@" && r.Type == nfd.RRTypeAAAA {
			sawAAAA = true
			if len(r.RRData) != 1 || r.RRData[0] != "2001:db8::1" {
				t.Fatalf("apex AAAA rrData = %v, want [2001:db8::1]", r.RRData)
			}
		}
	}
	if !sawAAAA {
		t.Fatalf("expected an apex AAAA record in %v", parsed)
	}
	if st.v6.lastIP != "2001:db8::1" {
		t.Fatalf("v6.lastIP = %q, want 2001:db8::1", st.v6.lastIP)
	}
}

func TestSyncer_DualStack_BothDrifted_OneUpdateFieldsCall(t *testing.T) {
	// Both A (stale) and AAAA (missing) need fixing → one combined
	// UpdateFields call carries both edits.
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["198.51.100.1"],"ttl":60}]`,
		updateTxID: "TX-DUAL",
	}
	s := newDualStackSyncerForTest(t, fake,
		staticDetect("203.0.113.42"),
		staticDetect("2001:db8::1"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected exactly 1 UpdateFields call covering both families, got %d", fake.callCount())
	}
	got := fake.lastUpdate()
	if !contains(got, `"203.0.113.42"`) {
		t.Fatalf("u.dns = %s, missing new v4", got)
	}
	if !contains(got, `"2001:db8::1"`) {
		t.Fatalf("u.dns = %s, missing new v6", got)
	}
	if contains(got, `"198.51.100.1"`) {
		t.Fatalf("u.dns = %s, stale v4 should have been removed", got)
	}
	if st.v4.lastIP != "203.0.113.42" || st.v6.lastIP != "2001:db8::1" {
		t.Fatalf("per-family caches not seeded: v4=%q v6=%q", st.v4.lastIP, st.v6.lastIP)
	}
}

func TestSyncer_DualStack_OnlyV4Drifted_LeavesAAAAUntouched(t *testing.T) {
	// AAAA already correct; A is stale. The write should swap A only
	// and leave the existing AAAA bytes alone.
	fake := &fakeNFD{
		name: "patrick.algo",
		resolveDNS: `[` +
			`{"name":"@","type":"a","rrData":["198.51.100.1"],"ttl":60},` +
			`{"name":"@","type":"aaaa","rrData":["2001:db8::1"],"ttl":60}` +
			`]`,
		updateTxID: "TX-V4ONLY",
	}
	s := newDualStackSyncerForTest(t, fake,
		staticDetect("203.0.113.42"),
		staticDetect("2001:db8::1"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected 1 write for the v4 swap, got %d", fake.callCount())
	}
	got := fake.lastUpdate()
	if !contains(got, `"203.0.113.42"`) {
		t.Fatalf("u.dns = %s, missing new v4", got)
	}
	if contains(got, `"198.51.100.1"`) {
		t.Fatalf("u.dns = %s, stale v4 should have been removed", got)
	}
	if !contains(got, `"2001:db8::1"`) {
		t.Fatalf("u.dns = %s, AAAA should still be present", got)
	}

	// Second tick should be a clean no-op (both caches seeded, both
	// records on chain match).
	s.tick(context.Background(), &st)
	if fake.callCount() != 1 {
		t.Fatalf("second tick should not write again, got %d total writes", fake.callCount())
	}
}

func TestSyncer_DualStack_V6DetectFails_V4StillReconciles(t *testing.T) {
	// Matches the "skip silently after dedupe-warn" failure-mode
	// choice: v6 detect failing must not stop v4 from doing its job.
	fake := &fakeNFD{name: "patrick.algo", updateTxID: "TX-V4REC"}
	s := newDualStackSyncerForTest(t, fake,
		staticDetect("203.0.113.42"),
		failingDetect("v6 unreachable"))

	var st tickState
	s.tick(context.Background(), &st)

	if fake.callCount() != 1 {
		t.Fatalf("expected v4 write to proceed despite v6 failure, got %d writes", fake.callCount())
	}
	if !st.v6.lastDetectFailed {
		t.Fatalf("v6.lastDetectFailed should be set after v6 detect failure")
	}
	if st.v4.lastDetectFailed {
		t.Fatalf("v4.lastDetectFailed should remain false")
	}
	if st.v4.lastIP != "203.0.113.42" {
		t.Fatalf("v4 cache should seed even when v6 fails, got %q", st.v4.lastIP)
	}
}

// TestSyncer_HangingDetect_BoundedByTickBudget guards against a
// shutdown-blocker: a detect call that ignores its parent context
// (e.g. a network read stuck mid-stream) must not keep tick running
// past the per-tick budget. We pass a deliberately-large parent
// timeout and rely on tick's own WithTimeout to fire first.
func TestSyncer_HangingDetect_BoundedByTickBudget(t *testing.T) {
	// Drop the production 30s budget to something a unit test can wait
	// on without slowing the suite. Restored on cleanup.
	prev := tickBudget
	tickBudget = 100 * time.Millisecond
	t.Cleanup(func() { tickBudget = prev })

	hanging := func(ctx context.Context) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	fake := &fakeNFD{name: "patrick.algo"}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV4: hanging,
		Logger:   silentLogger(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Parent ctx is open-ended; tick must time itself out.
	done := make(chan struct{})
	start := time.Now()
	go func() {
		var st tickState
		s.tick(context.Background(), &st)
		close(done)
	}()

	select {
	case <-done:
		elapsed := time.Since(start)
		if elapsed < tickBudget {
			t.Fatalf("tick returned in %s — earlier than the %s budget", elapsed, tickBudget)
		}
		if elapsed > tickBudget+500*time.Millisecond {
			t.Fatalf("tick took %s — overshot the %s budget by more than 500ms", elapsed, tickBudget)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("tick did not return within 2s — timeout not enforced")
	}

	if fake.callCount() != 0 {
		t.Fatalf("hung detect should not have produced any UpdateFields calls, got %d", fake.callCount())
	}
}

func TestSyncer_DualStack_BothDetectFail_NoWriteNoResolve(t *testing.T) {
	// Both families failing → no Resolve, no UpdateFields. Loop
	// survives so the next tick can recover.
	fake := &fakeNFD{name: "patrick.algo"}
	s := newDualStackSyncerForTest(t, fake,
		failingDetect("v4 down"),
		failingDetect("v6 down"))

	var st tickState
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)

	if fake.callCount() != 0 {
		t.Fatalf("expected zero writes when both detects fail, got %d", fake.callCount())
	}
	if !st.v4.lastDetectFailed || !st.v6.lastDetectFailed {
		t.Fatalf("both family fail flags should be set, got v4=%v v6=%v",
			st.v4.lastDetectFailed, st.v6.lastDetectFailed)
	}
}

// TestSyncer_AutoFamily_DetectFailure_NoWarn pins the auto-detect
// behavior: a family with no public address (the common v4-only case
// for v6) is the normal state — it must be logged at debug, never warn,
// and must not stop the other family from reconciling.
func TestSyncer_AutoFamily_DetectFailure_NoWarn(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := &fakeNFD{name: "patrick.algo", updateTxID: "TX-AUTO"}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		V6:       FamilyAuto,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV4: staticDetect("203.0.113.42"),
		DetectV6: failingDetect("no public v6 on this host"),
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)

	out := buf.String()
	if contains(out, "level=WARN") {
		t.Fatalf("auto family with no public address must not warn; log:\n%s", out)
	}
	if !contains(out, "no public address detected for family") {
		t.Fatalf("expected the auto no-address debug line; log:\n%s", out)
	}
	if fake.callCount() != 1 {
		t.Fatalf("v4 should still reconcile despite the missing v6 (1 write), got %d; log:\n%s", fake.callCount(), out)
	}
}

// TestSyncer_RequiredFamily_DetectFailure_WarnsOnce pins the opt-in
// "required" override: when the operator explicitly set ipv6: true the
// loop treats a sustained detect failure as a misconfiguration — exactly
// one warn on the healthy→failing transition, then deduped debug.
func TestSyncer_RequiredFamily_DetectFailure_WarnsOnce(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := &fakeNFD{name: "patrick.algo"}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V6:       FamilyRequired,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV6: failingDetect("v6 unreachable"),
		Logger:   logger,
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)
	s.tick(context.Background(), &st)

	out := buf.String()
	if n := countSub(out, "level=WARN"); n != 1 {
		t.Fatalf("required family should warn exactly once on the healthy→failing transition, got %d; log:\n%s", n, out)
	}
	if !contains(out, "ip-sync detect failed") {
		t.Fatalf("expected the required-family warn line; log:\n%s", out)
	}
	if !contains(out, "detect still failing") {
		t.Fatalf("expected the deduped 'still failing' debug line on later ticks; log:\n%s", out)
	}
}

// contains is a tiny strings.Contains so the test file doesn't pull
// the strings import for one call site (and so the assertion reads
// inline).
func contains(s, sub string) bool {
	if len(sub) == 0 {
		return true
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// countSub counts non-overlapping occurrences of sub in s (a tiny
// strings.Count) — used to assert "warned exactly once".
func countSub(s, sub string) int {
	if len(sub) == 0 {
		return 0
	}
	n := 0
	for i := 0; i+len(sub) <= len(s); {
		if s[i:i+len(sub)] == sub {
			n++
			i += len(sub)
		} else {
			i++
		}
	}
	return n
}

// --- URL reconcile tests -------------------------------------------------

// fakeEscrow is a test double for the escrowClient seam. readURL is what
// ReadNodeBaseURL returns; readErr / updateErr force failure modes;
// updateCalls captures every ComposeUpdateNodeURL invocation so tests
// can assert exactly how many on-chain writes happened. On successful
// update, readURL is reflected to mirror the chain's read-after-write
// semantics.
type fakeEscrow struct {
	mu          sync.Mutex
	readURL     string
	readErr     error
	updateErr   error
	updateCalls []escrow.UpdateNodeURLArgs
	updateTxID  string
}

func (f *fakeEscrow) ReadNodeBaseURL(_ context.Context, _, _ uint64) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return "", f.readErr
	}
	return f.readURL, nil
}

func (f *fakeEscrow) ComposeUpdateNodeURL(_ context.Context, args escrow.UpdateNodeURLArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	// Capture every attempt — including ones that the fake then fails
	// with updateErr — so tests can distinguish "didn't try" from
	// "tried and the chain rejected it".
	f.updateCalls = append(f.updateCalls, args)
	if f.updateErr != nil {
		return escrow.CallResult{}, f.updateErr
	}
	f.readURL = args.BaseURL
	return escrow.CallResult{TxID: f.updateTxID}, nil
}

func (f *fakeEscrow) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.updateCalls)
}

func (f *fakeEscrow) lastCall() escrow.UpdateNodeURLArgs {
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.updateCalls) == 0 {
		return escrow.UpdateNodeURLArgs{}
	}
	return f.updateCalls[len(f.updateCalls)-1]
}

// noopSigner satisfies transaction.TransactionSigner without ever being
// invoked — the fake escrow short-circuits before delegating to the
// signer, so the test only needs the right interface shape here.
type noopSigner struct{}

func (noopSigner) SignTransactions(_ []types.Transaction, _ []int) ([][]byte, error) {
	return nil, errors.New("noopSigner: not implemented for tests")
}

func (noopSigner) Equals(other transaction.TransactionSigner) bool {
	_, ok := other.(noopSigner)
	return ok
}

// newURLSyncerForTest builds a syncer with URL reconcile on. The
// constructor requires at least one active family, so v4 stays on with
// a static detect that matches the seeded u.dns — DNS reconcile runs
// every tick but no-ops via recordMatches, leaving URL-side behavior as
// the only on-chain effect the test cares about.
func newURLSyncerForTest(t *testing.T, esc *fakeEscrow, canonical string, ipv4 string) *Syncer {
	t.Helper()
	dns := `[{"name":"@","type":"a","rrData":["` + ipv4 + `"],"ttl":60}]`
	nfd := &fakeNFD{name: "patrick.algo", resolveDNS: dns}
	s, err := New(Options{
		NFD:         nfd,
		AppID:       123,
		V4:          FamilyAuto,
		Interval:    time.Hour,
		TTL:         testTTL,
		DetectV4:    staticDetect(ipv4),
		Logger:      silentLogger(),
		URL:         true,
		Escrow:      esc,
		OperatorID:  42,
		NodeID:      7,
		OperatorURL: canonical,
		Signer:      noopSigner{},
		SignerAddr:  "TESTADDR" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return s
}

func TestSyncer_URL_DriftWrites(t *testing.T) {
	esc := &fakeEscrow{readURL: "https://stale.example:9090", updateTxID: "TX-URL-1"}
	s := newURLSyncerForTest(t, esc, "https://patrick.dotalgo.io:9090", "203.0.113.42")

	var st tickState
	s.tick(context.Background(), &st)

	if got := esc.callCount(); got != 1 {
		t.Fatalf("expected 1 ComposeUpdateNodeURL call, got %d", got)
	}
	if got := esc.lastCall().BaseURL; got != "https://patrick.dotalgo.io:9090" {
		t.Fatalf("update base_url = %q, want canonical", got)
	}
	if got := esc.lastCall().OperatorID; got != 42 {
		t.Fatalf("update operator_id = %d, want 42", got)
	}
	if st.url.lastURL != "https://patrick.dotalgo.io:9090" {
		t.Fatalf("st.url.lastURL = %q, want cache seeded to canonical", st.url.lastURL)
	}

	// Second tick: cache fast-path, no read, no write.
	s.tick(context.Background(), &st)
	if got := esc.callCount(); got != 1 {
		t.Fatalf("expected second tick to be a no-op, total writes = %d", got)
	}
}

func TestSyncer_URL_AlreadyCurrent_SeedsCacheNoWrite(t *testing.T) {
	esc := &fakeEscrow{readURL: "https://patrick.dotalgo.io:9090"}
	s := newURLSyncerForTest(t, esc, "https://patrick.dotalgo.io:9090", "203.0.113.42")

	var st tickState
	s.tick(context.Background(), &st)

	if got := esc.callCount(); got != 0 {
		t.Fatalf("expected 0 writes when on-chain url already matches, got %d", got)
	}
	if st.url.lastURL != "https://patrick.dotalgo.io:9090" {
		t.Fatalf("st.url.lastURL = %q, want cache seeded", st.url.lastURL)
	}
}

func TestSyncer_URL_ReadFailure_NoWriteNoCacheSeed(t *testing.T) {
	esc := &fakeEscrow{readErr: errors.New("box not found")}
	s := newURLSyncerForTest(t, esc, "https://patrick.dotalgo.io:9090", "203.0.113.42")

	var st tickState
	s.tick(context.Background(), &st)

	if got := esc.callCount(); got != 0 {
		t.Fatalf("expected 0 writes on read failure, got %d", got)
	}
	if st.url.lastURL != "" {
		t.Fatalf("st.url.lastURL = %q, want unseeded on read failure", st.url.lastURL)
	}
	if !st.url.lastReadFailed {
		t.Fatalf("st.url.lastReadFailed = false, want true after a failed read")
	}

	// Second tick should still attempt the read; it succeeds now.
	esc.readErr = nil
	esc.readURL = "https://stale.example:9090"
	esc.updateTxID = "TX-RECOVER"
	s.tick(context.Background(), &st)
	if got := esc.callCount(); got != 1 {
		t.Fatalf("expected 1 write after read recovers, got %d", got)
	}
	if st.url.lastReadFailed {
		t.Fatalf("st.url.lastReadFailed = true, want false after recovery")
	}
}

func TestSyncer_URL_WriteFailure_LeavesCacheForRetry(t *testing.T) {
	esc := &fakeEscrow{
		readURL:   "https://stale.example:9090",
		updateErr: errors.New("simulate failed"),
	}
	s := newURLSyncerForTest(t, esc, "https://patrick.dotalgo.io:9090", "203.0.113.42")

	var st tickState
	s.tick(context.Background(), &st)

	if got := esc.callCount(); got != 1 {
		t.Fatalf("expected 1 update attempt, got %d", got)
	}
	if st.url.lastURL != "" {
		t.Fatalf("st.url.lastURL = %q, want unseeded after write failure (so next tick retries)", st.url.lastURL)
	}

	// Second tick: error cleared; reconcile completes.
	esc.updateErr = nil
	esc.updateTxID = "TX-RETRY"
	s.tick(context.Background(), &st)
	if got := esc.callCount(); got != 2 {
		t.Fatalf("expected retry to issue a second update, got %d", got)
	}
	if st.url.lastURL != "https://patrick.dotalgo.io:9090" {
		t.Fatalf("st.url.lastURL = %q, want seeded after successful retry", st.url.lastURL)
	}
}

func TestSyncer_URL_Disabled_NeverTouchesEscrow(t *testing.T) {
	// URL: false → reconcileURL is skipped entirely even when Escrow is wired.
	esc := &fakeEscrow{readURL: "https://anything.example:9090"}
	fake := &fakeNFD{
		name:       "patrick.algo",
		resolveDNS: `[{"name":"@","type":"a","rrData":["203.0.113.42"],"ttl":60}]`,
	}
	s, err := New(Options{
		NFD:      fake,
		AppID:    123,
		V4:       FamilyAuto,
		Interval: time.Hour,
		TTL:      testTTL,
		DetectV4: staticDetect("203.0.113.42"),
		Logger:   silentLogger(),
		URL:      false,
		// Intentionally leave the URL-dependent fields unset — New
		// must not require them when URL is false.
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)
	if got := esc.callCount(); got != 0 {
		t.Fatalf("expected escrow untouched when URL is false, got %d calls", got)
	}
}

func TestSyncer_URL_AndDNSIndependent_DNSFailDoesNotBlockURL(t *testing.T) {
	// NFD Resolve fails — DNS reconcile returns early. URL reconcile
	// should still run on the same tick.
	fake := &fakeNFD{name: "patrick.algo", resolveErr: errors.New("nfd unreachable")}
	esc := &fakeEscrow{readURL: "https://stale.example:9090", updateTxID: "TX-INDEP"}
	s, err := New(Options{
		NFD:         fake,
		AppID:       123,
		V4:          FamilyAuto,
		Interval:    time.Hour,
		TTL:         testTTL,
		DetectV4:    staticDetect("203.0.113.42"),
		Logger:      silentLogger(),
		URL:         true,
		Escrow:      esc,
		OperatorID:  42,
		NodeID:      7,
		OperatorURL: "https://patrick.dotalgo.io:9090",
		Signer:      noopSigner{},
		SignerAddr:  "TESTADDR" + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	var st tickState
	s.tick(context.Background(), &st)

	if got := esc.callCount(); got != 1 {
		t.Fatalf("expected URL reconcile to run despite NFD failure, got %d update calls", got)
	}
}

func TestSyncer_New_RequiresURLFields(t *testing.T) {
	base := Options{
		NFD:         &fakeNFD{},
		AppID:       1,
		V4:          FamilyAuto,
		Interval:    time.Hour,
		TTL:         testTTL,
		DetectV4:    staticDetect("203.0.113.1"),
		Logger:      silentLogger(),
		URL:         true,
		Escrow:      &fakeEscrow{},
		OperatorID:  42,
		NodeID:      7,
		OperatorURL: "https://patrick.dotalgo.io:9090",
		Signer:      noopSigner{},
		SignerAddr:  "X",
	}
	cases := []struct {
		name    string
		mutate  func(*Options)
		wantSub string
	}{
		{"no escrow", func(o *Options) { o.Escrow = nil }, "Escrow"},
		{"zero operator id", func(o *Options) { o.OperatorID = 0 }, "OperatorID"},
		{"empty url", func(o *Options) { o.OperatorURL = "" }, "OperatorURL"},
		{"no signer", func(o *Options) { o.Signer = nil }, "Signer"},
		{"empty signer addr", func(o *Options) { o.SignerAddr = "" }, "SignerAddr"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			tc.mutate(&opts)
			if _, err := New(opts); err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantSub)
			} else if !contains(err.Error(), tc.wantSub) {
				t.Fatalf("error %q does not contain %q", err.Error(), tc.wantSub)
			}
		})
	}
}
