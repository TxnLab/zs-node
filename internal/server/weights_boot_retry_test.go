/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// refusedDial is the error shape an http.Client actually produces against a
// port nothing is listening on — the case this whole retry exists for. Built
// rather than asserted from a live dial so the test needs no network.
func refusedDial() error { return dialErr(syscall.ECONNREFUSED) }

// dialErr builds the *net.OpError an http.Client surfaces for a given dial
// failure. Kept general because the predicate's claim is about the transport
// CLASS, not about one errno — a test that only ever builds ECONNREFUSED is
// equally satisfied by a substring match on "connection refused", which would
// then treat a still-booting host or an unwired namespace as permanent.
func dialErr(errno syscall.Errno) error {
	return &net.OpError{
		Op: "dial", Net: "tcp",
		Addr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 11435},
		Err:  os.NewSyscallError("connect", errno),
	}
}

// flakyAttestingProvider answers the integrity fetch with an error for the
// first n calls, then succeeds — the shape of an engine that has not finished
// starting. Optionally cancels a context part-way, to exercise shutdown.
type flakyAttestingProvider struct {
	*fakeProvider
	failures  int32
	calls     atomic.Int32
	err       error
	integrity map[string]llm.ModelWeightsIntegrity

	// errAfter, when non-nil, replaces err from the given call onward — the
	// engine that was refusing connections coming up behind an auth gate.
	errAfter     error
	errAfterCall int32

	// passes counts full weights passes. computeWeightsDigestsWith asks for the
	// discovery snapshot exactly once per pass, so this is the only handle on
	// "how many times did the expensive half run" — and counting FETCHES cannot
	// substitute, since a loop around the whole pass fetches exactly as often
	// as a loop around the fetch alone.
	passes atomic.Int32

	// fetchedAt records when each integrity fetch happened, so a test can
	// assert the backoff actually elapsed rather than trusting a constant that
	// only agrees with another constant.
	mu        sync.Mutex
	fetchedAt []time.Time
}

var _ llm.WeightsIntegrityReporter = (*flakyAttestingProvider)(nil)

func (f *flakyAttestingProvider) DiscoveredModels(ctx context.Context) (map[string]llm.DiscoveredModel, error) {
	f.passes.Add(1)
	return f.fakeProvider.DiscoveredModels(ctx)
}

func (f *flakyAttestingProvider) WeightsIntegrity(context.Context) (map[string]llm.ModelWeightsIntegrity, error) {
	n := f.calls.Add(1)
	f.mu.Lock()
	f.fetchedAt = append(f.fetchedAt, time.Now())
	f.mu.Unlock()
	if f.errAfter != nil && n >= f.errAfterCall {
		return nil, f.errAfter
	}
	if n <= f.failures {
		return nil, f.err
	}
	return f.integrity, nil
}

// gaps returns the intervals between successive fetches.
func (f *flakyAttestingProvider) gaps() []time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]time.Duration, 0, len(f.fetchedAt))
	for i := 1; i < len(f.fetchedAt); i++ {
		out = append(out, f.fetchedAt[i].Sub(f.fetchedAt[i-1]))
	}
	return out
}

func bootRetryServer(t *testing.T, p llm.Provider, published string) *Server {
	t.Helper()
	cfg := weightsCfg(map[string]config.ModelConfig{
		"m": {Pricing: priced(), Source: "hf:org/repo"},
	})
	srv := New(cfg, slog.New(slog.DiscardHandler), p, mustEmptyKeystore(t))
	srv.hfHub = hfTreeStub(t, published)
	// The backoff is real time; these tests assert that a retry HAPPENS and
	// how many, never how long production waits between attempts.
	srv.weightsRetryDelay = time.Millisecond
	return srv
}

// THE REGRESSION THIS EXISTS FOR, measured on a live GPU node: the engine's API
// began listening ~30s after the node reached this fetch, the refusal was read
// as "this runtime reports no integrity", and because nothing re-ran the pass
// the node advertised NO weights digest for the whole process — on every cold
// boot, with every other check reporting healthy.
func TestComputeWeightsDigestsAtBoot_RetriesAnEngineThatIsNotUpYet(t *testing.T) {
	served := "sha256:" + strings.Repeat("ab", 32)
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     2,
		err:          refusedDial(),
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: served, Verified: true}},
	}
	srv := bootRetryServer(t, p, served)
	srv.ComputeWeightsDigestsAtBoot(t.Context())

	if got := p.calls.Load(); got != 3 {
		t.Errorf("fetched %d times, want 3 — the fetch must be retried while the engine is unreachable", got)
	}
	// ONLY THE FETCH IS RETRIED. The pass re-reads and re-hashes every declared
	// file set — multi-GB on the models this feature exists for — and re-queries
	// the registry, so a repeat can also LOSE a `matched` the first pass earned.
	// Counting fetches cannot see this: a loop around the whole pass issues
	// exactly as many fetches as a loop around the fetch alone.
	if got := p.passes.Load(); got != 2 {
		t.Errorf("ran %d full weights passes, want 2 — the expensive half must run once up front "+
			"and once when the runtime finally answers, never once per retry", got)
	}
	digest, trust, _, _, _ := deepDigest(t, srv, "m")
	if digest != served {
		t.Errorf("digest = %q, want the runtime's %q — a transport refusal was cached as a verdict",
			digest, served)
	}
	if trust != config.WeightsTrustRuntimeAttested {
		t.Errorf("trust = %q, want %q", trust, config.WeightsTrustRuntimeAttested)
	}
}

// THE BUDGET TERMINATES. Without this, deleting the cap leaves an unbounded
// background goroutine re-fetching for the life of the process, and every
// other test here still passes — a retry budget is exactly the shape
// AGENTS.md names as one where a green suite is not evidence.
func TestComputeWeightsDigestsAtBoot_GivesUpAfterTheBudget(t *testing.T) {
	// Guard the guard: this test drives one fetch per attempt, so a runaway
	// constant would make it HANG rather than fail, and a hang reads as a
	// broken test rather than a broken budget.
	if weightsRuntimeRetryAttempts > 12 {
		t.Fatalf("weightsRuntimeRetryAttempts = %d — a boot-time budget this large is not a "+
			"budget; the node would retry a runtime that will never answer for many minutes",
			weightsRuntimeRetryAttempts)
	}
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     1_000_000, // never recovers
		err:          refusedDial(),
	}
	srv := bootRetryServer(t, p, "sha256:"+strings.Repeat("ab", 32))
	srv.ComputeWeightsDigestsAtBoot(t.Context())

	// One fetch in the first pass, then exactly the retry budget.
	want := int32(1 + weightsRuntimeRetryAttempts)
	if got := p.calls.Load(); got != want {
		t.Errorf("fetched %d times, want %d (one pass + %d retries) — an unbounded retry keeps a "+
			"background goroutine hammering a runtime that will never answer",
			got, want, weightsRuntimeRetryAttempts)
	}
	// A runtime that never answers must cost exactly ONE expensive pass, not one
	// per attempt.
	if got := p.passes.Load(); got != 1 {
		t.Errorf("ran %d full weights passes, want 1 — a runtime that never answers must not "+
			"re-hash every declared file set once per retry", got)
	}
}

// The other half, and the one that keeps the retry from being a tax. A non-2xx
// is the backend ANSWERING — on Kronk the ordinary authorization-mode gate —
// and it reads the same on every attempt. Retrying it would add the whole boot
// budget to every node that has deliberately not opened that surface.
func TestComputeWeightsDigestsAtBoot_DoesNotRetryAnAnsweringBackend(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
	}{
		{"an admin gate", errors.New("upstream http://127.0.0.1:11435/kronk/models/integrity: 401 Unauthorized")},
		{"a 200 whose body does not parse", &json.SyntaxError{}},
		{"a base_url that cannot be built into a request", errors.New("build request: parse \"://\": missing protocol scheme")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &flakyAttestingProvider{
				fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
				failures:     1_000_000,
				err:          tc.err,
			}
			srv := bootRetryServer(t, p, "sha256:"+strings.Repeat("ab", 32))
			srv.ComputeWeightsDigestsAtBoot(t.Context())

			if got := p.calls.Load(); got != 1 {
				t.Errorf("fetched %d times, want 1 — this is a permanent answer, not a wait", got)
			}
		})
	}
}

// A provider that reports no integrity at all must not spin either: there is
// nothing to wait for, and this is the common case for every non-Kronk backend.
func TestComputeWeightsDigestsAtBoot_DoesNotRetryAProviderWithNoReporter(t *testing.T) {
	srv := bootRetryServer(t, &fakeProvider{
		discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}},
	}, "sha256:"+strings.Repeat("ab", 32))
	srv.ComputeWeightsDigestsAtBoot(t.Context())
}

// Cancellation must end the RETRY LOOP itself, not merely be classified.
//
// The first version of this test cancelled BEFORE calling, which returned on
// attempt 1 through the classification term and never reached the loop's select
// at all — so replacing that select with a bare sleep left it green. Here the
// loop is already asleep on a backoff that will not elapse, and cancellation
// arrives from outside: the only thing that can end it is the ctx.Done() case.
func TestComputeWeightsDigestsAtBoot_StopsOnCancellationMidRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     1_000_000,
		err:          refusedDial(),
	}
	srv := bootRetryServer(t, p, "sha256:"+strings.Repeat("ab", 32))
	srv.weightsRetryDelay = time.Hour // the backoff can never be what ends this

	done := make(chan struct{})
	go func() { defer close(done); srv.ComputeWeightsDigestsAtBoot(ctx) }()

	// Let it get past the first pass and into the backoff, then cancel.
	time.Sleep(50 * time.Millisecond)
	before := p.calls.Load()
	cancel()

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the retry loop ignored cancellation — a SIGTERM during boot would wait out the " +
			"whole budget before the process could exit")
	}

	// The ctx.Done() ARM is what must end it. Without asserting this, an empty
	// Done case still passes the hang check above: the loop would wake on the
	// next backoff, issue one more fetch, and exit via the classification term
	// instead — a different guard than the one this test names.
	if got := p.calls.Load(); got != before {
		t.Errorf("issued %d fetch(es) after cancellation, want 0 — the loop woke and asked the "+
			"runtime again instead of returning from its ctx.Done() case", got-before)
	}
}

// The transition the loop can reach and no test covered: refused, refused, then
// the engine answers with a permanent non-2xx (its auth gate coming up behind
// the API bind). That must stop immediately and keep the first pass's verdict —
// not run a second expensive pass against a nil report.
func TestComputeWeightsDigestsAtBoot_StopsWhenTheEngineAnswersPermanentlyMidRetry(t *testing.T) {
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     1_000_000,
		err:          refusedDial(),
		errAfter:     errors.New("upstream http://127.0.0.1:11435/kronk/models/integrity: 401 Unauthorized"),
		errAfterCall: 3,
	}
	srv := bootRetryServer(t, p, "sha256:"+strings.Repeat("ab", 32))
	srv.ComputeWeightsDigestsAtBoot(t.Context())

	if got := p.calls.Load(); got != 3 {
		t.Errorf("fetched %d times, want 3 — once the engine ANSWERS, the wait is over even "+
			"though the answer is not a report", got)
	}
	if got := p.passes.Load(); got != 1 {
		t.Errorf("ran %d passes, want 1 — an answered-but-empty result must not trigger the "+
			"second expensive pass with nothing to add", got)
	}
}

// The predicate itself, at the boundary. Every row is an error shape the fetch
// path really produces, and the split is "did this reach the network".
func TestRetryableIntegrityFetch(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"a refused dial", refusedDial(), true},
		// The real path wraps with %w (openai.go's "upstream request: %w"), so
		// the classification must survive the wrap. Note this row alone does
		// NOT pin the type match — a strings.Contains on "connection refused"
		// survives the wrap too. The two rows below are what force it.
		{"a refused dial wrapped the way the fetch wraps it",
			fmt.Errorf("upstream request: %w", refusedDial()), true},
		// The godoc claims the whole transport class, not just ECONNREFUSED.
		// These are the other ways a not-yet-ready engine presents: a host still
		// booting, and a namespace not yet wired.
		{"an unreachable host", dialErr(syscall.EHOSTUNREACH), true},
		{"an unreachable network", dialErr(syscall.ENETUNREACH), true},
		{"a connection reset mid-handshake", dialErr(syscall.ECONNRESET), true},
		{"the bounded fetch timing out", context.DeadlineExceeded, true},
		{"a non-2xx the backend answered with", errors.New("upstream x: 401 Unauthorized"), false},
		{"an unparseable 200 body", &json.SyntaxError{}, false},
		{"no error at all", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := retryableIntegrityFetch(tc.err); got != tc.want {
				t.Errorf("retryableIntegrityFetch(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// THE BACKOFF MUST ACTUALLY ELAPSE, AND MUST ACTUALLY GROW.
//
// TestWeightsRuntimeRetryBudgetMatchesTheSchedule compares constants to
// constants; every other test here pins weightsRetryDelay explicitly. So the
// production wait had no coverage at all: deleting `delay *= 2`, or deleting
// the zero-value fallback that supplies the default, both left the whole suite
// green while the node retried six times back-to-back with ZERO total wait —
// reinstating the ~30s engine-start gap this change exists to survive, and
// still logging `waited=315s`.
func TestComputeWeightsDigestsAtBoot_BackoffElapsesAndGrows(t *testing.T) {
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     3,
		err:          refusedDial(),
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: "sha256:" + strings.Repeat("ab", 32), Verified: true}},
	}
	srv := bootRetryServer(t, p, "sha256:"+strings.Repeat("ab", 32))
	srv.weightsRetryDelay = 20 * time.Millisecond

	srv.ComputeWeightsDigestsAtBoot(t.Context())

	gaps := p.gaps()
	if len(gaps) < 3 {
		t.Fatalf("only %d gaps between fetches, want at least 3", len(gaps))
	}
	if gaps[0] < 15*time.Millisecond {
		t.Errorf("first retry waited %s, want at least the configured backoff — a wait that "+
			"collapses to zero reinstates the race this retry exists for", gaps[0])
	}
	// Doubling, checked with slack for scheduler noise: gap 2 should be near
	// 2x gap 1 and gap 3 near 4x. Asserting only "greater than" would pass for
	// a constant delay plus jitter.
	if gaps[1] < gaps[0]*3/2 {
		t.Errorf("second gap %s is not meaningfully longer than the first %s — the backoff is "+
			"not growing, so a slow engine gets six rapid retries instead of a spread wait",
			gaps[1], gaps[0])
	}
	if gaps[2] < gaps[1]*3/2 {
		t.Errorf("third gap %s is not meaningfully longer than the second %s", gaps[2], gaps[1])
	}
}

// The production default is reached only when nothing sets the field, which is
// exactly the path every other test here bypasses. One fetch pair is enough to
// prove the fallback supplies a real duration rather than zero.
func TestComputeWeightsDigestsAtBoot_UsesTheDefaultDelayWhenUnset(t *testing.T) {
	if testing.Short() {
		t.Skip("waits one real backoff step")
	}
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     1,
		err:          refusedDial(),
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: "sha256:" + strings.Repeat("ab", 32), Verified: true}},
	}
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	srv := New(cfg, slog.New(slog.DiscardHandler), p, mustEmptyKeystore(t))
	srv.hfHub = hfTreeStub(t, "sha256:"+strings.Repeat("ab", 32))
	// weightsRetryDelay deliberately LEFT ZERO — that is the branch under test.

	srv.ComputeWeightsDigestsAtBoot(t.Context())

	gaps := p.gaps()
	if len(gaps) < 1 {
		t.Fatal("no retry happened")
	}
	if gaps[0] < weightsRuntimeRetryDelay-time.Second {
		t.Errorf("with no delay configured the first retry waited %s, want about %s — the zero "+
			"value must read as the default, not as no wait at all",
			gaps[0], weightsRuntimeRetryDelay)
	}
}

// The logged budget is derived by hand, so it can disagree with the schedule it
// claims to describe — as the first version did, saying "about five minutes"
// for what was really 155s.
func TestWeightsRuntimeRetryBudgetMatchesTheSchedule(t *testing.T) {
	var total time.Duration
	delay := weightsRuntimeRetryDelay
	for range weightsRuntimeRetryAttempts {
		total += delay
		delay *= 2
	}
	if total != weightsRuntimeRetryBudget {
		t.Errorf("the retry schedule sleeps %s but weightsRuntimeRetryBudget says %s — an operator "+
			"reading the give-up log is told the wrong number", total, weightsRuntimeRetryBudget)
	}
}
