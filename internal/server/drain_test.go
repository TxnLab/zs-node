/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// The drain's completion signal must count ADMITTED work only. Counting
// reserved-but-unsubmitted tickets (which is what the store's per-model counts
// do) would make shutdown wait out the whole admission window for requests that
// were never sent.
func TestTicketStore_InFlightConsumed_CountsOnlyAdmittedWork(t *testing.T) {
	s := newTicketStore(flatCap(8), 30*time.Second, nil, nil)

	var key [wire.ResponseKeySize]byte
	for _, id := range []string{"t1", "t2", "t3"} {
		if _, err := s.Reserve(id, ReserveParams{Key: key, MaxPrice: 100, Model: "gpt-x"}); err != nil {
			t.Fatalf("Reserve(%s): %v", id, err)
		}
	}
	// Reserved but not submitted: no inference is running, so a drain must not
	// wait on any of these.
	if got := s.InFlightConsumed(); got != 0 {
		t.Errorf("InFlightConsumed after 3 reserves = %d, want 0", got)
	}

	if _, err := s.Consume("t1"); err != nil {
		t.Fatalf("Consume(t1): %v", err)
	}
	if _, err := s.Consume("t2"); err != nil {
		t.Fatalf("Consume(t2): %v", err)
	}
	if got := s.InFlightConsumed(); got != 2 {
		t.Errorf("InFlightConsumed after 2 consumes = %d, want 2", got)
	}

	// Release is what every serving path defers when the work finishes.
	s.Release("t1")
	if got := s.InFlightConsumed(); got != 1 {
		t.Errorf("InFlightConsumed after 1 release = %d, want 1", got)
	}
	s.Release("t2")
	if got := s.InFlightConsumed(); got != 0 {
		t.Errorf("InFlightConsumed after both released = %d, want 0", got)
	}
}

// The single flag has to reach every advertising and admission path, because
// that is what makes peers route away instead of opening escrow against a node
// that is about to exit.
func TestStartDrain_QuiescesAdvertisingAndReserves(t *testing.T) {
	s, _ := newTestServer(t, nil)

	if s.Draining() {
		t.Fatal("server reports draining before StartDrain")
	}

	s.StartDrain(time.Minute)

	if !s.Draining() {
		t.Error("Draining() false after StartDrain")
	}
	if _, available := s.upstreamDiscovered(context.Background()); available {
		t.Error("upstreamDiscovered reports available while draining; models would still be advertised")
	}
	if _, available := s.imageUpstreamDiscovered(context.Background()); available {
		t.Error("imageUpstreamDiscovered reports available while draining")
	}
	if models := s.advertisedModels(context.Background()); len(models) != 0 {
		t.Errorf("advertisedModels = %d entries while draining, want 0 so peers route elsewhere", len(models))
	}
}

// The escrow-protection case, end to end through the real handler. Issuing a
// ticket while shutting down opens the payer's escrow against a node that is
// about to exit, and they can only recover that USDC by waiting out
// refundInactive — for work the node never performs. A rolling update used to do
// this to every payer who reserved in the final seconds of each node's life.
func TestReserve_RefusedWhileDraining(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}

	// Sanity: this reserve succeeds before the drain, so the refusal below is
	// attributable to draining and nothing else.
	if rec := postReserve(t, s, req); rec.Code != http.StatusOK {
		t.Fatalf("pre-drain reserve = %d, body = %s", rec.Code, rec.Body.String())
	}

	s.StartDrain(time.Minute)

	rec := postReserve(t, s, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("reserve while draining = %d, want 503; body = %s", rec.Code, rec.Body.String())
	}
	if got := rec.Body.String(); !strings.Contains(got, "node_draining") {
		t.Errorf("body = %s; want the node_draining code, distinct from provider_unavailable "+
			"so a rollout is diagnosable", got)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Error("missing Retry-After on the drain refusal")
	}
}

// StartDrain is idempotent: a second SIGTERM must not extend the grace window
// (which would delay shutdown for an operator explicitly asking it to hurry).
func TestStartDrain_Idempotent(t *testing.T) {
	s, _ := newTestServer(t, nil)
	s.StartDrain(0) // grace already expired
	if s.AdmitsExistingTickets() {
		t.Fatal("expected the grace window to be closed with grace=0")
	}
	s.StartDrain(time.Hour) // must NOT reopen it
	if s.AdmitsExistingTickets() {
		t.Error("a second StartDrain reopened the ticket grace window")
	}
}

// The grace window exists so a request that reserved just before SIGTERM still
// lands: its escrow is already open, and refusing it burns the payer's payment
// for nothing.
func TestAdmitsExistingTickets_GraceWindow(t *testing.T) {
	s, _ := newTestServer(t, nil)
	if !s.AdmitsExistingTickets() {
		t.Fatal("must admit normally before any drain")
	}
	s.StartDrain(2 * time.Second)
	if !s.AdmitsExistingTickets() {
		t.Error("an already-issued ticket was refused inside the grace window")
	}

	s2, _ := newTestServer(t, nil)
	s2.StartDrain(0)
	if s2.AdmitsExistingTickets() {
		t.Error("tickets still admitted after the grace window closed")
	}
}

// Readiness must fail while draining so the orchestrator pulls the pod and the
// fronting LB/CDN stops routing — that is what stops the gateway 5xx storm a
// restart otherwise produces.
func TestHandleHealth_ReportsDraining(t *testing.T) {
	s, _ := newTestServer(t, nil)

	w := httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("healthz before drain = %d, want 200", w.Code)
	}

	s.StartDrain(time.Minute)
	w = httptest.NewRecorder()
	s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Errorf("healthz while draining = %d, want 503 so readiness fails", w.Code)
	}
	var body struct {
		Status   string `json:"status"`
		Inflight int    `json:"inflight_inference"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("healthz body not JSON: %v (%s)", err, w.Body.String())
	}
	if body.Status != "draining" {
		t.Errorf("status = %q, want \"draining\" so a rollout is distinguishable from a crash", body.Status)
	}
}

// On a node serving two rails, the first rail's /healthz answers for the
// process: its own rail draining alone must not fail readiness, and the
// node's readiness failing must, whatever this rail's state.
func TestHandleHealth_ReportsTheNodesReadinessWhenGiven(t *testing.T) {
	s, _ := newTestServer(t, nil)
	nodeReady := true
	s.ready = func() bool { return nodeReady }
	health := func() (int, string) {
		w := httptest.NewRecorder()
		s.handleHealth(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		return w.Code, w.Body.String()
	}

	s.StartDrain(time.Minute)
	if code, body := health(); code != http.StatusOK || !strings.Contains(body, `"rail":"draining"`) {
		t.Errorf("rail drained, node serving: %d %s; want 200 naming the drained rail", code, body)
	}
	nodeReady = false
	if code, body := health(); code != http.StatusServiceUnavailable || !strings.Contains(body, `"status":"draining"`) {
		t.Errorf("node not ready: %d %s; want 503 draining", code, body)
	}
}

// Liveness must stay 200 for the whole drain. If it 503s alongside readiness, an
// orchestrator restarts the container mid-drain and kills the paid inference the
// drain exists to finish — which is exactly what happens on a SELF-initiated
// drain (on-chain eviction/unregister), where the pod is not terminating and the
// kubelet keeps probing.
func TestHandleLive_Stays200WhileDraining(t *testing.T) {
	s, _ := newTestServer(t, nil)

	w := httptest.NewRecorder()
	s.handleLive(w, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("livez before drain = %d, want 200", w.Code)
	}

	s.StartDrain(time.Minute)
	w = httptest.NewRecorder()
	s.handleLive(w, httptest.NewRequest(http.MethodGet, "/livez", nil))
	if w.Code != http.StatusOK {
		t.Errorf("livez while draining = %d, want 200 — a draining node is not wedged", w.Code)
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("livez body not JSON: %v (%s)", err, w.Body.String())
	}
	// The body still names the state, so the endpoint is diagnostic on its own;
	// only the status code is unconditional.
	if body.Status != "draining" {
		t.Errorf("status = %q, want \"draining\"", body.Status)
	}
}

// A draining relay sheds new circuits with relay_busy specifically, because
// callers already rotate relays on that code — so the transport role is given up
// without producing a single new client-visible failure.
func TestHandleRelay_ShedsNewCircuitsWhileDraining(t *testing.T) {
	s, _ := newTestServer(t, nil)
	s.StartDrain(time.Minute)

	req := httptest.NewRequest(http.MethodPost, "/v1/zs/relay", strings.NewReader("{}"))
	req.Header.Set(wire.RelayTargetHeader, "1")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
	req.Header.Set(wire.RelayMethodHeader, http.MethodPost)

	w := httptest.NewRecorder()
	s.handleRelay(w, req)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("relay while draining = %d, want 503", w.Code)
	}
	if got := w.Body.String(); !strings.Contains(got, "relay_busy") {
		t.Errorf("relay refusal body = %s; want relay_busy so callers rotate", got)
	}
}

// drainServerWithInflight returns a server with exactly one ADMITTED (consumed,
// unreleased) ticket — i.e. one inference in flight, the state a drain has to
// wait on. newTestServer's config declares no models, so its ticket store has a
// zero per-model cap and can't reserve; swapping in a capped store keeps these
// tests focused on the drain rather than on config plumbing.
func drainServerWithInflight(t *testing.T) *Server {
	t.Helper()
	s, _ := newTestServer(t, nil)
	s.tickets = newTicketStore(flatCap(8), 30*time.Second, nil, nil)
	var key [wire.ResponseKeySize]byte
	if _, err := s.tickets.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "gpt-x"}); err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	if _, err := s.tickets.Consume("t1"); err != nil {
		t.Fatalf("Consume: %v", err)
	}
	return s
}

// A node that isn't draining at all (no StartDrain) has no grace window, so an
// idle DrainInflight returns at once — the fast path must stay fast.
func TestDrainInflight_ReturnsImmediatelyWhenNotDraining(t *testing.T) {
	s, _ := newTestServer(t, nil)
	start := time.Now()
	if left := s.DrainInflight(context.Background(), time.Minute); left != 0 {
		t.Errorf("DrainInflight = %d, want 0", left)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("idle drain took %v; should return immediately", elapsed)
	}
}

// The load-bearing fix: an IDLE but DRAINING node must hold the listeners open
// through the grace window before declaring itself drained — otherwise a caller
// who reserved just before SIGTERM sends its inference POST into a closed
// listener and loses the escrow it already opened. Returning early "because
// nothing is consumed right now" is exactly the bug this guards.
func TestDrainInflight_HoldsForGraceWindowWhenIdle(t *testing.T) {
	s, _ := newTestServer(t, nil)
	s.StartDrain(400 * time.Millisecond)
	start := time.Now()
	if left := s.DrainInflight(context.Background(), 5*time.Second); left != 0 {
		t.Errorf("DrainInflight = %d, want 0", left)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("returned after %v; must hold for the ~400ms grace window even when idle", elapsed)
	}
}

// A request that lands DURING the grace window (reserved just before SIGTERM,
// admitted while the window is open) must be counted and waited on — the
// "already paid" guarantee. Modeled by admitting a ticket partway through the
// hold and releasing it after.
func TestDrainInflight_WaitsForWorkAdmittedDuringGrace(t *testing.T) {
	s, _ := newTestServer(t, nil)
	s.tickets = newTicketStore(flatCap(8), 30*time.Second, nil, nil)
	s.StartDrain(300 * time.Millisecond)

	go func() {
		// Lands mid-grace, the way a just-before-SIGTERM reservation would.
		time.Sleep(150 * time.Millisecond)
		var key [wire.ResponseKeySize]byte
		_, _ = s.tickets.Reserve("t1", ReserveParams{Key: key, MaxPrice: 100, Model: "gpt-x"})
		_, _ = s.tickets.Consume("t1")
		// Finishes only after the grace window would have elapsed.
		time.Sleep(400 * time.Millisecond)
		s.tickets.Release("t1")
	}()

	start := time.Now()
	if left := s.DrainInflight(context.Background(), 5*time.Second); left != 0 {
		t.Errorf("DrainInflight = %d, want 0 (must wait for the mid-grace admission)", left)
	}
	// Grace (300ms) + the work running past it (admitted at 150, released at 550).
	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Errorf("returned after %v; a request admitted during grace was not waited on", elapsed)
	}
}

// A second signal during the grace hold abandons it promptly.
func TestDrainInflight_SecondSignalAbandonsGraceHold(t *testing.T) {
	s, _ := newTestServer(t, nil)
	s.StartDrain(10 * time.Second) // long grace we should NOT wait out
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(150 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	s.DrainInflight(ctx, 30*time.Second)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("grace hold took %v; a second signal must abandon it promptly", elapsed)
	}
	cancel()
}

// Work that finishes during the wait releases the drain — the whole point is
// that shutdown blocks until admitted inference completes.
func TestDrainInflight_WaitsForInflightThenReturns(t *testing.T) {
	s := drainServerWithInflight(t)

	go func() {
		time.Sleep(400 * time.Millisecond)
		s.tickets.Release("t1")
	}()

	start := time.Now()
	if left := s.DrainInflight(context.Background(), 10*time.Second); left != 0 {
		t.Errorf("DrainInflight = %d, want 0 after the work finished", left)
	}
	if elapsed := time.Since(start); elapsed < 300*time.Millisecond {
		t.Errorf("returned after %v; should have waited for the in-flight request", elapsed)
	}
}

// A stuck request must not hang shutdown past the operator's budget, or the
// orchestrator SIGKILLs and we lose the drain entirely.
func TestDrainInflight_GivesUpAtTimeout(t *testing.T) {
	s := drainServerWithInflight(t)
	if left := s.DrainInflight(context.Background(), 300*time.Millisecond); left != 1 {
		t.Errorf("DrainInflight = %d, want 1 (gave up with work still running)", left)
	}
}

// A second SIGTERM cancels the wait, so an operator is never trapped behind a
// long generation.
func TestDrainInflight_SecondSignalAbandonsWait(t *testing.T) {
	s := drainServerWithInflight(t)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(200 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	if left := s.DrainInflight(ctx, time.Hour); left != 1 {
		t.Errorf("DrainInflight = %d, want 1 (abandoned)", left)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Errorf("took %v; a second signal must abandon the wait promptly", elapsed)
	}
	cancel()
}

// A zero timeout is the documented opt-out: skip the wait entirely, restoring
// the old kill-in-flight behavior for an operator who explicitly asks for it.
func TestDrainInflight_ZeroTimeoutSkipsWait(t *testing.T) {
	s := drainServerWithInflight(t)
	start := time.Now()
	if left := s.DrainInflight(context.Background(), 0); left != 1 {
		t.Errorf("DrainInflight = %d, want 1", left)
	}
	if elapsed := time.Since(start); elapsed > 100*time.Millisecond {
		t.Errorf("zero timeout waited %v; should skip the wait", elapsed)
	}
}
