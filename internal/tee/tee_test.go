/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
)

func TestReportData_Stable(t *testing.T) {
	got := ReportData("age1abc", 42)

	want := sha256.Sum256(append([]byte("age1abc"),
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, // 42 big-endian
	))

	if !bytesEqual(got, want[:]) {
		t.Fatalf("ReportData drift: got %x want %x", got, want[:])
	}
	// Also verify ReportDataB64 round-trips through base64.
	dec, err := base64.StdEncoding.DecodeString(ReportDataB64("age1abc", 42))
	if err != nil {
		t.Fatalf("ReportDataB64 not valid base64: %v", err)
	}
	if !bytesEqual(dec, got) {
		t.Fatalf("ReportDataB64 round-trip mismatch")
	}
}

func TestReportData_BindsBoth(t *testing.T) {
	a := ReportData("age1abc", 42)
	b := ReportData("age1abc", 43)
	c := ReportData("age1xyz", 42)
	if bytesEqual(a, b) {
		t.Errorf("operator id should affect ReportData; collision %x", a)
	}
	if bytesEqual(a, c) {
		t.Errorf("node pubkey should affect ReportData; collision %x", a)
	}
	// Confirm operator id encoding is big-endian (matches the doc).
	var be [8]byte
	binary.BigEndian.PutUint64(be[:], 42)
	h := sha256.New()
	h.Write([]byte("age1abc"))
	h.Write(be[:])
	if !bytesEqual(a, h.Sum(nil)) {
		t.Fatalf("ReportData encoding drifted from big-endian uint64")
	}
}

func TestStubProvider_Deterministic(t *testing.T) {
	t0 := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)
	p := NewStubProvider(fixedKey("age1abc"), 99, time.Hour)
	p.now = func() time.Time { return t0 }

	a, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("refresh a: %v", err)
	}
	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("refresh b: %v", err)
	}
	if a.NodePubkey != "age1abc" || a.OperatorID != 99 || a.Mode != config.TEEModeStub || !a.Stub {
		t.Fatalf("stub bundle shape wrong: %+v", a)
	}
	if a.CPUReport != "" || a.GPUEAT != "" {
		t.Fatalf("stub bundle should leave CPU/GPU evidence empty")
	}
	if a.RefreshSeconds != int(time.Hour.Seconds()) {
		t.Fatalf("RefreshSeconds wrong: got %d", a.RefreshSeconds)
	}
	if a.ReportData == "" || a.ReportData != b.ReportData {
		t.Fatalf("ReportData should be deterministic across calls")
	}
	if !a.GeneratedAt.Equal(t0) {
		t.Fatalf("GeneratedAt should pick up the now() injectable: got %v want %v", a.GeneratedAt, t0)
	}
}

func TestStubProvider_DefaultsRefreshIntervalToOneHour(t *testing.T) {
	p := NewStubProvider(fixedKey("age1abc"), 1, 0)
	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	if b.RefreshSeconds != int(time.Hour.Seconds()) {
		t.Fatalf("zero refresh interval should clamp to 1h, got %d", b.RefreshSeconds)
	}
}

func TestRefresher_WarmUpAndBundle(t *testing.T) {
	p := NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := NewRefresher(p, time.Minute, "", quietLogger())
	if _, ok := r.Bundle(); ok {
		t.Fatalf("Bundle should be unavailable before WarmUp")
	}
	if !r.Stale() {
		t.Fatalf("cold-start refresher should report stale")
	}
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	got, ok := r.Bundle()
	if !ok {
		t.Fatalf("Bundle should be available after WarmUp")
	}
	if got.Mode != config.TEEModeStub {
		t.Fatalf("Bundle mode mismatch: %s", got.Mode)
	}
	if r.Stale() {
		t.Fatalf("Bundle should be fresh immediately after WarmUp")
	}
}

func TestRefresher_StaleAfterTwoIntervals(t *testing.T) {
	// Stale uses real wall-clock time.Since against the bundle's
	// GeneratedAt, so the test uses real wall-clock too. Warm up
	// with fresh evidence, assert not stale, rewind GeneratedAt
	// past 2× interval, assert stale.
	p := NewStubProvider(fixedKey("age1abc"), 1, 100*time.Millisecond)
	r := NewRefresher(p, 100*time.Millisecond, "", quietLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	if r.Stale() {
		t.Fatalf("should not be stale immediately after warmup")
	}
	r.mu.Lock()
	r.bundle.GeneratedAt = time.Now().Add(-300 * time.Millisecond)
	r.mu.Unlock()
	if !r.Stale() {
		t.Fatalf("bundle older than 2× interval should be stale")
	}
}

func TestRefresher_Persistence(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "sub", "evidence.json")
	p := NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := NewRefresher(p, time.Minute, cachePath, quietLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	data, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("expected cache file: %v", err)
	}
	var b inject.TEEEvidenceBundle
	if err := json.Unmarshal(data, &b); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if b.NodePubkey != "age1abc" || b.OperatorID != 7 || !b.Stub {
		t.Fatalf("persisted bundle wrong: %+v", b)
	}
	// Permissions: parent dir 0o700, file 0o600.
	parentInfo, err := os.Stat(filepath.Dir(cachePath))
	if err != nil {
		t.Fatalf("stat parent: %v", err)
	}
	if mode := parentInfo.Mode().Perm(); mode != 0o700 {
		t.Errorf("parent dir mode: got %o want 0o700", mode)
	}
	fileInfo, err := os.Stat(cachePath)
	if err != nil {
		t.Fatalf("stat file: %v", err)
	}
	if mode := fileInfo.Mode().Perm(); mode != 0o600 {
		t.Errorf("file mode: got %o want 0o600", mode)
	}

	// LoadCached on a fresh Refresher should pick up the persisted
	// bundle even before a Refresh is run.
	r2 := NewRefresher(p, time.Minute, cachePath, quietLogger())
	if err := r2.LoadCached(); err != nil {
		t.Fatalf("LoadCached: %v", err)
	}
	got, ok := r2.Bundle()
	if !ok {
		t.Fatalf("LoadCached should populate Bundle()")
	}
	if got.NodePubkey != "age1abc" || got.OperatorID != 7 {
		t.Fatalf("loaded bundle wrong: %+v", got)
	}
}

func TestRefresher_LoadCachedMissingIsNotError(t *testing.T) {
	p := NewStubProvider(fixedKey("age1abc"), 1, time.Minute)
	r := NewRefresher(p, time.Minute, filepath.Join(t.TempDir(), "missing.json"), quietLogger())
	if err := r.LoadCached(); err != nil {
		t.Fatalf("missing cache file should not error: %v", err)
	}
	if _, ok := r.Bundle(); ok {
		t.Fatalf("Bundle should remain unavailable after empty load")
	}
}

func TestRefresher_LoadCachedCorruptIsError(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "evidence.json")
	if err := os.WriteFile(cachePath, []byte(`{not json`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	p := NewStubProvider(fixedKey("age1abc"), 1, time.Minute)
	r := NewRefresher(p, time.Minute, cachePath, quietLogger())
	if err := r.LoadCached(); err == nil {
		t.Fatalf("corrupt cache file should error")
	}
}

func TestRefresher_RefreshError(t *testing.T) {
	p := &errProvider{}
	r := NewRefresher(p, time.Minute, "", quietLogger())
	err := r.WarmUp(context.Background())
	if err == nil {
		t.Fatalf("expected refresh error")
	}
	if r.LastError() == nil {
		t.Fatalf("LastError should track failure")
	}
	if !r.Stale() {
		t.Fatalf("no bundle => should be stale")
	}
}

func TestRefresher_StopWithoutStart(t *testing.T) {
	// Stop on an unstarted refresher must return immediately, not
	// hit the 5s deadline.
	p := NewStubProvider(fixedKey("age1abc"), 1, time.Minute)
	r := NewRefresher(p, time.Minute, "", quietLogger())
	done := make(chan struct{})
	go func() {
		r.Stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("Stop on unstarted refresher should return immediately")
	}
}

func TestRefresher_StartAndStop(t *testing.T) {
	p := NewStubProvider(fixedKey("age1abc"), 1, 50*time.Millisecond)
	r := NewRefresher(p, 50*time.Millisecond, "", quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	// Wait for at least one refresh tick to land.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := r.Bundle(); ok {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := r.Bundle(); !ok {
		t.Fatalf("background refresh did not populate bundle within 2s")
	}
	r.Stop()
	r.Stop() // idempotent
}

func TestRefresher_StartIsIdempotent(t *testing.T) {
	// Calling Start twice must not spawn two run loops.
	p := &counterProvider{interval: time.Hour}
	r := NewRefresher(p, 30*time.Millisecond, "", quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	r.Start(ctx)
	time.Sleep(120 * time.Millisecond)
	r.Stop()
	// With 30ms interval and ~120ms wait, we'd expect ~3-5 refreshes
	// from a single goroutine. If Start spawned a second goroutine
	// the count would roughly double.
	got := p.calls.Load()
	if got > 8 {
		t.Fatalf("Start appears to have spawned multiple goroutines: %d refresh calls", got)
	}
}

func TestRefresher_StopConcurrentNoPanic(t *testing.T) {
	// Regression: prior to using sync.Once, two concurrent Stop() calls
	// could both pass the `case <-r.stop` non-receive and both call
	// close(r.stop), panicking on the second close. Run with -race to
	// also catch any read/write hazard introduced by future refactors.
	p := NewStubProvider(fixedKey("age1abc"), 1, 50*time.Millisecond)
	r := NewRefresher(p, 50*time.Millisecond, "", quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)

	const callers = 16
	var wg sync.WaitGroup
	wg.Add(callers)
	start := make(chan struct{})
	for i := 0; i < callers; i++ {
		go func() {
			defer wg.Done()
			<-start
			r.Stop()
		}()
	}
	close(start)

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("concurrent Stop() did not converge")
	}
}

func TestRefresher_FailedWarmupRetriesQuickly(t *testing.T) {
	// After a warm-up failure the run loop must NOT wait the full
	// interval before retrying — operators with a 1h cadence would
	// otherwise advertise stale evidence for an hour. The retry uses
	// failureRetryBase (30s, capped at interval) until a refresh
	// succeeds, then steady-state resumes.
	//
	// Driving this test deterministically: configure interval = 1h
	// (so steady-state would block the test), set the provider to
	// fail once then succeed, and expect a successful refresh inside
	// well under an hour. Since failureRetryBase is 30s, the cap
	// applies (failureRetryBase < 1h) and the first retry fires after
	// ~30s — too slow for a unit test. So this test covers the
	// shorter-interval cap path: interval = 60ms < failureRetryBase
	// makes the cap kick in and the retry land at ~60ms.
	p := &flakyProvider{failFirst: 1}
	r := NewRefresher(p, 60*time.Millisecond, "", quietLogger())
	if err := r.WarmUp(context.Background()); err == nil {
		t.Fatalf("expected initial WarmUp to fail")
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	r.Start(ctx)
	t.Cleanup(r.Stop)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, ok := r.Bundle(); ok {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("background refresh did not recover within 2s of a failed warmup")
}

func TestRefresher_NextSleepUsesFailureRetryWhenShorter(t *testing.T) {
	// Direct check on the sleep selector: with a 1h interval and a
	// recorded error, nextSleep should return failureRetryBase (30s),
	// not r.interval.
	p := NewStubProvider(fixedKey("age1abc"), 1, time.Hour)
	r := NewRefresher(p, time.Hour, "", quietLogger())
	r.mu.Lock()
	r.lastErr = errors.New("synthetic")
	r.mu.Unlock()
	if got := r.nextSleep(); got != failureRetryBase {
		t.Fatalf("nextSleep after failure = %s, want %s", got, failureRetryBase)
	}
	r.mu.Lock()
	r.lastErr = nil
	r.mu.Unlock()
	if got := r.nextSleep(); got != time.Hour {
		t.Fatalf("nextSleep on success = %s, want 1h", got)
	}
}

// --- helpers ---

// fixedKey builds the boundKey getter for a provider whose bound
// ephemeral recipient never rotates — the common case in these tests,
// where rotation is exercised explicitly by rotatingKey instead.
func fixedKey(s string) func() string { return func() string { return s } }

// rotatingKey builds a getter whose reported recipient can be swapped
// at will, so a test can simulate an ephemeral rotation under a live
// refresher.
func rotatingKey(initial string) (get func() string, set func(string)) {
	var mu sync.Mutex
	cur := initial
	return func() string {
			mu.Lock()
			defer mu.Unlock()
			return cur
		}, func(v string) {
			mu.Lock()
			cur = v
			mu.Unlock()
		}
}

// Every catalog test overrides these, so only this one sees the production
// values. Literals, not the constants: a changed constant is the edit this
// has to catch. The floor above the poll is what caps a flapping upstream
// at one quote a minute rather than one per poll.
func TestNewRefresher_CatalogCadenceDefaults(t *testing.T) {
	r := NewRefresher(errProvider{}, time.Minute, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if r.catalogPoll != 15*time.Second {
		t.Errorf("catalogPoll = %v, want 15s", r.catalogPoll)
	}
	if r.catalogFloor != time.Minute {
		t.Errorf("catalogFloor = %v, want 1m", r.catalogFloor)
	}
}

// heldNonceProvider holds every challenged mint until release closes.
type heldNonceProvider struct {
	started chan struct{}
	release chan struct{}
}

func (*heldNonceProvider) Mode() string     { return config.TEEModeDstackTDX }
func (*heldNonceProvider) BoundKey() string { return "age1abc" }
func (*heldNonceProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return inject.TEEEvidenceBundle{}, errors.New("not used")
}
func (p *heldNonceProvider) RefreshWithNonce(context.Context, *[32]byte) (inject.TEEEvidenceBundle, error) {
	p.started <- struct{}{}
	<-p.release
	return inject.TEEEvidenceBundle{}, nil
}

// MintWithNonce refuses at once when every slot is taken. The handler's
// NonceMintable pre-check usually answers first, so only this test sees the
// refusal inside the mint: without it an extra mint queues on the slot,
// ignoring its context, instead of getting a 429.
func TestRefresher_MintWithNonceRefusesWhenFull(t *testing.T) {
	p := &heldNonceProvider{started: make(chan struct{}), release: make(chan struct{})}
	r := NewRefresher(p, time.Minute, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	var n [32]byte
	n[0] = 1
	var wg sync.WaitGroup
	for range MaxNonceMints {
		wg.Go(func() { _, _ = r.MintWithNonce(context.Background(), &n) })
		<-p.started
	}
	done := make(chan error, 1)
	go func() {
		_, err := r.MintWithNonce(context.Background(), &n)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, ErrNonceBusy) {
			t.Errorf("mint over the cap: err = %v, want ErrNonceBusy", err)
		}
	case <-p.started:
		t.Error("a mint over the cap reached the agent")
	case <-time.After(2 * time.Second):
		t.Error("a mint over the cap blocked instead of refusing")
	}
	close(p.release)
	wg.Wait()
}

type errProvider struct{}

func (errProvider) Mode() string     { return config.TEEModeStub }
func (errProvider) BoundKey() string { return "age1abc" }
func (errProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return inject.TEEEvidenceBundle{}, errors.New("synthetic")
}

// flakyProvider fails the first failFirst Refresh calls then succeeds
// thereafter. Used to drive the warmup-then-recovery path.
type flakyProvider struct {
	calls     atomic.Int64
	failFirst int64
}

func (p *flakyProvider) Mode() string     { return config.TEEModeStub }
func (p *flakyProvider) BoundKey() string { return "age1abc" }
func (p *flakyProvider) Refresh(_ context.Context) (inject.TEEEvidenceBundle, error) {
	n := p.calls.Add(1)
	if n <= p.failFirst {
		return inject.TEEEvidenceBundle{}, errors.New("synthetic flake")
	}
	return inject.TEEEvidenceBundle{
		Mode:           config.TEEModeStub,
		NodePubkey:     "age1abc",
		OperatorID:     1,
		ReportData:     ReportDataB64("age1abc", 1),
		GeneratedAt:    time.Now().UTC(),
		RefreshSeconds: 60,
		Stub:           true,
	}, nil
}

type counterProvider struct {
	interval time.Duration
	calls    atomic.Int64
	mu       sync.Mutex
}

func (p *counterProvider) Mode() string     { return config.TEEModeStub }
func (p *counterProvider) BoundKey() string { return "age1abc" }
func (p *counterProvider) Refresh(_ context.Context) (inject.TEEEvidenceBundle, error) {
	p.calls.Add(1)
	return inject.TEEEvidenceBundle{
		Mode:           config.TEEModeStub,
		NodePubkey:     "age1abc",
		OperatorID:     1,
		ReportData:     ReportDataB64("age1abc", 1),
		GeneratedAt:    time.Now().UTC(),
		RefreshSeconds: int(p.interval.Seconds()),
		Stub:           true,
	}, nil
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// --- ephemeral key binding (SPEC §3e) ---------------------------------------

// Evidence binds the key requests are sealed to, so a provider with no
// current ephemeral must refuse to mint rather than emit a bundle whose
// report_data hashes no key at all (which a relying proxy could accept
// as internally consistent).
func TestStubProvider_RefusesToMintWithoutBoundKey(t *testing.T) {
	p := NewStubProvider(func() string { return "" }, 1, time.Hour)
	if _, err := p.Refresh(context.Background()); !errors.Is(err, ErrNoBoundKey) {
		t.Fatalf("want ErrNoBoundKey, got %v", err)
	}
}

// The bound key is read per mint, not captured at construction — that is
// the whole point of the func() indirection, since the ephemeral rotates
// far more often than the refresh interval.
func TestStubProvider_BindsCurrentKeyPerMint(t *testing.T) {
	get, set := rotatingKey("age1first")
	p := NewStubProvider(get, 7, time.Hour)

	first, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("first refresh: %v", err)
	}
	if first.NodePubkey != "age1first" {
		t.Fatalf("first bundle bound %q, want age1first", first.NodePubkey)
	}

	set("age1second")
	if got := p.BoundKey(); got != "age1second" {
		t.Fatalf("BoundKey after rotation = %q, want age1second", got)
	}
	second, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if second.NodePubkey != "age1second" {
		t.Fatalf("second bundle bound %q, want age1second", second.NodePubkey)
	}
	if second.ReportData != ReportDataB64("age1second", 7) {
		t.Fatalf("report_data did not follow the rotated key")
	}
	if second.ReportData == first.ReportData {
		t.Fatalf("report_data identical across a rotation — binding is not live")
	}
}

// A rotation the Trigger poke missed must still be caught, or the node
// serves evidence for an erased key until the (1h default) interval.
func TestRefresher_RebindNeededAfterRotation(t *testing.T) {
	get, set := rotatingKey("age1first")
	r := NewRefresher(NewStubProvider(get, 1, time.Minute), time.Minute, "", quietLogger())

	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	if r.rebindNeeded() {
		t.Fatalf("rebind wanted immediately after minting the current key")
	}
	if got := r.nextSleep(); got != time.Minute {
		t.Fatalf("steady-state sleep = %v, want the configured interval", got)
	}

	set("age1second")
	if !r.rebindNeeded() {
		t.Fatalf("rotation not detected: bundle still binds the previous key")
	}
	if got := r.nextSleep(); got != rebindFloor {
		t.Fatalf("pending rebind sleep = %v, want %v (preempts the interval)", got, rebindFloor)
	}

	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("re-mint: %v", err)
	}
	if r.rebindNeeded() {
		t.Fatalf("rebind still pending after re-mint")
	}
}

// "No key at all" is not a rebind signal — there is nothing to bind to,
// and Refresh would fail with ErrNoBoundKey. Treating it as one would
// spin the loop at rebindFloor during a startup gap.
func TestRefresher_NoBoundKeyIsNotARebind(t *testing.T) {
	get, set := rotatingKey("age1first")
	r := NewRefresher(NewStubProvider(get, 1, time.Minute), time.Minute, "", quietLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	set("")
	if r.rebindNeeded() {
		t.Fatalf("empty bound key must not request a rebind")
	}
}

// The rotation hook drives an out-of-band re-mint. Without it a node
// would keep serving evidence for a key it has already erased until the
// next scheduled refresh.
func TestRefresher_TriggerRemintsBeforeInterval(t *testing.T) {
	get, set := rotatingKey("age1first")
	// Interval far longer than the test: only a Trigger can re-mint.
	r := NewRefresher(NewStubProvider(get, 1, time.Hour), time.Hour, "", quietLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r.Start(ctx)
	defer r.Stop()

	set("age1second")
	r.Trigger()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, ok := r.Bundle(); ok && b.NodePubkey == "age1second" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	got, _ := r.Bundle()
	t.Fatalf("evidence still bound to %q after Trigger; want age1second", got.NodePubkey)
}

// Trigger is a non-blocking coalescing poke: safe before Start, after
// Stop, and under a burst that exceeds the buffer.
func TestRefresher_TriggerIsNonBlocking(t *testing.T) {
	r := NewRefresher(NewStubProvider(fixedKey("age1abc"), 1, time.Hour), time.Hour, "", quietLogger())
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			r.Trigger()
		}
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Trigger blocked")
	}
}

// The sealing key is memory-only and dies with the process, so a bundle
// restored from disk always binds a key this process does not hold.
// Serving it would look healthy to an operator while every relying proxy
// fails the key-binding check.
func TestRefresher_LoadCachedDiscardsStaleBinding(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "evidence.json")

	// Persist evidence bound to a key from a "previous process".
	writer := NewRefresher(NewStubProvider(fixedKey("age1dead"), 1, time.Minute), time.Minute, path, quietLogger())
	if err := writer.WarmUp(context.Background()); err != nil {
		t.Fatalf("seed warmup: %v", err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("cache not written: %v", err)
	}

	// A fresh process holds a different (post-restart) ephemeral.
	reader := NewRefresher(NewStubProvider(fixedKey("age1live"), 1, time.Minute), time.Minute, path, quietLogger())
	if err := reader.LoadCached(); err != nil {
		t.Fatalf("load cached: %v", err)
	}
	if _, ok := reader.Bundle(); ok {
		t.Fatalf("cached bundle bound to an erased key was served")
	}

	// A matching binding still loads — the mechanism is intact for a
	// future provider whose key survives a restart.
	same := NewRefresher(NewStubProvider(fixedKey("age1dead"), 1, time.Minute), time.Minute, path, quietLogger())
	if err := same.LoadCached(); err != nil {
		t.Fatalf("load cached (matching): %v", err)
	}
	b, ok := same.Bundle()
	if !ok || b.NodePubkey != "age1dead" {
		t.Fatalf("matching cached bundle not loaded (ok=%v key=%q)", ok, b.NodePubkey)
	}
}

// catalogProvider is a CatalogWatcher whose live catalog a test sets. Each
// mint records the catalog it attested in the bundle's AppModels.
type catalogProvider struct {
	mu      sync.Mutex
	catalog []inject.ModelEntry
	mints   atomic.Int64
	// key overrides the bound key when set.
	key atomic.Pointer[string]
	// failing makes every mint fail while set.
	failing atomic.Bool
}

func (p *catalogProvider) Mode() string { return config.TEEModeStub }
func (p *catalogProvider) BoundKey() string {
	if k := p.key.Load(); k != nil {
		return *k
	}
	return "age1abc"
}

func (p *catalogProvider) set(c []inject.ModelEntry) {
	p.mu.Lock()
	p.catalog = c
	p.mu.Unlock()
}

func (p *catalogProvider) live() []inject.ModelEntry {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.catalog
}

func (p *catalogProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	p.mints.Add(1)
	if p.failing.Load() {
		return inject.TEEEvidenceBundle{}, errors.New("guest agent wedged")
	}
	return inject.TEEEvidenceBundle{
		Mode:        config.TEEModeStub,
		NodePubkey:  p.BoundKey(),
		AppModels:   p.live(),
		GeneratedAt: time.Now().UTC(),
	}, nil
}

func (p *catalogProvider) CatalogChanged(b inject.TEEEvidenceBundle) bool {
	return len(p.live()) != len(b.AppModels)
}

// startCatalogRefresher warms up and starts a refresher whose scheduled
// interval is far longer than the test, so only the catalog poll can mint.
func startCatalogRefresher(t *testing.T, p *catalogProvider, floor time.Duration) *Refresher {
	t.Helper()
	return startCatalogRefresherEvery(t, p, time.Hour, floor)
}

func startCatalogRefresherEvery(t *testing.T, p *catalogProvider, interval, floor time.Duration) *Refresher {
	t.Helper()
	r := NewRefresher(p, interval, "", quietLogger())
	r.catalogPoll = 5 * time.Millisecond
	r.catalogFloor = floor
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.Start(ctx)
	t.Cleanup(func() {
		cancel()
		r.Stop()
	})
	return r
}

// TestRefresher_CatalogChangeRemints pins the path that keeps the signed
// catalog in step with /v1/zs/details when no Trigger fires: an upstream's
// models leaving and returning with its health.
func TestRefresher_CatalogChangeRemints(t *testing.T) {
	p := &catalogProvider{}
	p.set([]inject.ModelEntry{{ModelID: "m", State: inject.WeightsUnverifiable}})
	r := startCatalogRefresher(t, p, 0)

	p.set(nil) // the upstream went unhealthy
	waitFor(t, "a re-mint over the emptied catalog", func() bool {
		b, _ := r.Bundle()
		return len(b.AppModels) == 0
	})
	p.set([]inject.ModelEntry{{ModelID: "m", State: inject.WeightsUnverifiable}})
	waitFor(t, "a re-mint over the restored catalog", func() bool {
		b, _ := r.Bundle()
		return len(b.AppModels) == 1
	})
}

// TestRefresher_CatalogPollIdleWhenUnchanged pins that polling mints
// nothing while the catalog matches, so it does not replace the scheduled
// interval with a 15-second one.
func TestRefresher_CatalogPollIdleWhenUnchanged(t *testing.T) {
	p := &catalogProvider{}
	p.set([]inject.ModelEntry{{ModelID: "m", State: inject.WeightsUnverifiable}})
	startCatalogRefresher(t, p, 0)
	time.Sleep(100 * time.Millisecond) // ~20 poll wake-ups
	if got := p.mints.Load(); got != 1 {
		t.Fatalf("minted %d times with an unchanged catalog, want 1 (the warm-up)", got)
	}
}

// TestRefresher_CatalogFloorLimitsRemints pins the floor: a catalog change
// on a bundle younger than catalogFloor waits.
func TestRefresher_CatalogFloorLimitsRemints(t *testing.T) {
	p := &catalogProvider{}
	p.set([]inject.ModelEntry{{ModelID: "m", State: inject.WeightsUnverifiable}})
	startCatalogRefresher(t, p, time.Hour)
	p.set(nil)
	time.Sleep(100 * time.Millisecond)
	if got := p.mints.Load(); got != 1 {
		t.Fatalf("minted %d times inside the floor, want 1 (the warm-up)", got)
	}
}

// A CatalogWatcher wakes every catalogPoll, and those wake-ups must not push
// the scheduled mint back. Production always runs this shape under
// dstack-tdx.
func TestRefresher_WatcherStillMintsOnSchedule(t *testing.T) {
	p := &catalogProvider{}
	startCatalogRefresherEvery(t, p, 50*time.Millisecond, time.Hour)
	waitFor(t, "scheduled mints with an unchanged catalog", func() bool { return p.mints.Load() >= 4 })
}

// ...and a failed mint must still be retried on the failure cadence.
func TestRefresher_WatcherRetriesAFailedMint(t *testing.T) {
	p := &catalogProvider{}
	r := startCatalogRefresherEvery(t, p, 50*time.Millisecond, time.Hour)
	p.failing.Store(true)
	waitFor(t, "a failed mint", func() bool { return r.Snapshot().LastErr != nil })
	p.failing.Store(false)
	waitFor(t, "recovery", func() bool { return r.Snapshot().LastErr == nil })
}

// After a failed mint the catalog poll must not mint on every wake-up: the
// floor is measured from the last good bundle, so it no longer limits
// anything, and the failure cadence (30 s here) owns retries.
func TestRefresher_CatalogPollBacksOffAfterAFailure(t *testing.T) {
	p := &catalogProvider{}
	r := startCatalogRefresher(t, p, 0)
	p.failing.Store(true)
	p.set([]inject.ModelEntry{{ModelID: "m", State: inject.WeightsUnverifiable}})
	r.Trigger()
	waitFor(t, "a failed mint", func() bool { return r.Snapshot().LastErr != nil })
	after := p.mints.Load()
	time.Sleep(100 * time.Millisecond) // 20 polls
	if got := p.mints.Load() - after; got != 0 {
		t.Errorf("%d mints in 20 polls after a failure; the catalog poll bypassed the failure backoff", got)
	}
}

// A rotated key with no Trigger is re-bound by the poll, not left until the
// scheduled mint an hour away.
func TestRefresher_CatalogPollRebindsARotatedKey(t *testing.T) {
	p := &catalogProvider{}
	r := startCatalogRefresher(t, p, time.Hour)
	rotated := "age1rotated"
	p.key.Store(&rotated)
	waitFor(t, "the rotated key in the bundle", func() bool {
		b, ok := r.Bundle()
		return ok && b.NodePubkey == rotated
	})
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}
