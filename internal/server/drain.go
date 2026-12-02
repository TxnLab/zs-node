/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"log/slog"
	"net/http"
	"time"
)

// Graceful drain. A node under SIGTERM used to go straight to a 10s
// srv.Shutdown, which produced two separate failures during a rolling update:
//
//  1. It kept issuing tickets right up to the moment the listener closed. Each
//     one is an on-chain escrow lock the payer can only recover by waiting out
//     refundInactive, so a node that dies seconds after a reserve strands the
//     payer's USDC for the full grace window — for work it never performed.
//  2. It killed in-flight inference. A long stream was cut off mid-response at
//     the 10s mark, which the client sees as a truncated or failed turn even
//     though the node was mid-generation and would have finished.
//
// Draining fixes both by splitting shutdown into stages:
//
//	quiesce  — stop advertising, refuse new reserves, shed relay circuits, fail
//	           readiness so the LB/CDN stops routing here. Immediate.
//	grace    — keep honoring tickets ISSUED BEFORE the drain for a short window,
//	           so requests already in flight land instead of racing the flag.
//	settle   — wait for admitted inference to finish. This is the stage that
//	           makes "never kill work we accepted" true, and it is bounded
//	           generously rather than tightly.
//	close    — the ordinary srv.Shutdown, for whatever connections remain.
//
// The whole thing is driven by one atomic flag plus a deadline; the wait loop
// lives in DrainInflight and main.go sequences it before srv.Shutdown.

// StartDrain moves the server into draining state and returns immediately. It is
// idempotent: a second call (a second SIGTERM) is a no-op here, and main.go
// treats a repeat signal as "skip the wait entirely".
//
// The effect fans out through one seam — upstreamDiscovered /
// imageUpstreamDiscovered report the backend unavailable while draining — which
// transitively gives us, through paths that already exist and are already
// tested:
//
//   - /v1/zs/details and /v1/models advertise ZERO models, so a proxy or client
//     re-probing during our shutdown routes to someone else rather than
//     reserving against a node that is about to vanish.
//   - handleReserve refuses with 503 node_draining.
//   - /healthz reports draining, so a k8s readiness probe pulls us out of the
//     endpoint set and the fronting LB/CDN stops sending traffic. That is what
//     prevents the gateway 5xx storm a restart otherwise produces.
//
// Inference endpoints deliberately keep working — see AdmitsExistingTickets.
func (s *Server) StartDrain(grace time.Duration) {
	if s.draining.Swap(true) {
		return
	}
	s.drainGraceUntil.Store(time.Now().Add(grace).UnixNano())
	s.log.Info("draining: no longer accepting reserves or advertising models",
		slog.Duration("ticket_grace", grace),
		slog.Int("inflight_inference", s.InflightInference()))
}

// Draining reports whether shutdown has begun.
func (s *Server) Draining() bool { return s.draining.Load() }

// AdmitsExistingTickets reports whether a prompt-carrying request holding an
// already-issued ticket should still be admitted.
//
// True during the grace window. Refusing tickets the instant we start draining
// would break the requests we are trying to protect: a caller that reserved
// milliseconds ago is already on the wire with a sealed envelope, and its escrow
// is already open — rejecting it wastes a payment for nothing, exactly the
// outcome draining exists to avoid. Reserves are refused from t=0; only
// previously-issued tickets get this window.
//
// False once the window closes, at which point the node is finishing what it
// admitted and nothing more.
func (s *Server) AdmitsExistingTickets() bool {
	if !s.draining.Load() {
		return true
	}
	return time.Now().UnixNano() < s.drainGraceUntil.Load()
}

// graceRemaining is how long the admission grace window still has to run. Zero
// once it has elapsed (or before a drain begins). DrainInflight holds for this
// long BEFORE it starts counting in-flight inference — see the comment there.
func (s *Server) graceRemaining() time.Duration {
	if !s.draining.Load() {
		return 0
	}
	d := time.Duration(s.drainGraceUntil.Load() - time.Now().UnixNano())
	if d < 0 {
		return 0
	}
	return d
}

// refuseIfDrained rejects a prompt-carrying request whose ticket can no longer
// be admitted, reporting true when it wrote the response.
//
// Called at each admission site immediately before Peek/Consume — i.e. still on
// the pre-envelope path, where a plaintext writeOpenAIError is the correct shape
// and nothing has been sealed or streamed yet.
//
// During the grace window this admits normally, on purpose: a caller that
// reserved moments before we started draining already has escrow open, and
// refusing it would burn their payment for nothing.
func (s *Server) refuseIfDrained(w http.ResponseWriter) bool {
	if s.AdmitsExistingTickets() {
		return false
	}
	w.Header().Set("Retry-After", "15")
	writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "node_draining",
		"this node is shutting down and is no longer accepting requests")
	return true
}

// InflightInference is the number of requests that have been ADMITTED and are
// still running — the drain's completion signal.
//
// Deliberately not the ticket store's per-model counts: those are incremented at
// RESERVE time, so they include slots held by tickets that were issued and may
// never be submitted at all. Draining on that number would wait out the full
// admission window for work that does not exist. What matters is tickets that
// were consumed and not yet released, which is exactly what every serving path
// brackets with Consume / deferred Release.
func (s *Server) InflightInference() int {
	if s.tickets == nil {
		return 0
	}
	return s.tickets.InFlightConsumed()
}

// DrainInflight holds the listeners open through the admission grace window,
// then blocks until no admitted inference remains, until timeout elapses, or
// until ctx is cancelled (a second SIGTERM). It returns the number still running
// when it gave up — zero means a clean drain.
//
// The GRACE HOLD is load-bearing and easy to get wrong: the grace window only
// means anything while the listeners are open, and main.go closes them the
// instant this returns. If we returned early just because nothing is CURRENTLY
// consumed (the idle-node case — the common one, between bursts), the window
// would be a no-op: a caller who reserved milliseconds before SIGTERM would send
// its inference POST into a closed listener and lose the escrow it already
// opened. So we deliberately wait out `graceRemaining()` first — during which
// refuseIfDrained keeps admitting pre-drain tickets — and only then start
// counting. By the time the count check runs, anything that was going to land
// has landed and been Consumed.
//
// timeout <= 0 skips the whole thing (grace included), preserving the old
// kill-at-shutdown behavior for an operator who explicitly opts out of draining.
//
// The poll interval is short relative to any realistic timeout because the
// common case is that nothing is in flight at all and we want shutdown to stay
// snappy; the progress log is throttled separately so a multi-minute drain
// doesn't spam.
func (s *Server) DrainInflight(ctx context.Context, timeout time.Duration) int {
	if timeout <= 0 {
		return s.InflightInference()
	}
	const pollInterval = 250 * time.Millisecond
	const logInterval = 5 * time.Second

	// Phase A: hold for the grace window so in-flight admissions land before we
	// judge the node idle. Interruptible by a second signal.
	if grace := s.graceRemaining(); grace > 0 {
		s.log.Info("draining: holding for the ticket grace window before waiting on inference",
			slog.Duration("grace", grace))
		t := time.NewTimer(grace)
		select {
		case <-ctx.Done():
			t.Stop()
			n := s.InflightInference()
			s.log.Warn("draining: interrupted during grace hold; abandoning",
				slog.Int("inflight", n))
			return n
		case <-t.C:
		}
	}

	// Phase B: wait for admitted inference to finish.
	deadline := time.Now().Add(timeout)
	n := s.InflightInference()
	if n == 0 {
		return 0
	}
	s.log.Info("draining: waiting for in-flight inference to finish",
		slog.Int("inflight", n),
		slog.Duration("timeout", timeout))

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	lastLog := time.Now()
	for {
		select {
		case <-ctx.Done():
			n = s.InflightInference()
			s.log.Warn("draining: interrupted; abandoning in-flight inference",
				slog.Int("inflight", n))
			return n
		case <-ticker.C:
			if n = s.InflightInference(); n == 0 {
				s.log.Info("draining: all in-flight inference finished")
				return 0
			}
			if time.Now().After(deadline) {
				s.log.Warn("draining: timeout reached with inference still running; "+
					"raise server.drain_timeout if this is routine",
					slog.Int("inflight", n),
					slog.Duration("drain_timeout", timeout))
				return n
			}
			if time.Since(lastLog) >= logInterval {
				lastLog = time.Now()
				s.log.Info("draining: still waiting on in-flight inference",
					slog.Int("inflight", n),
					slog.Duration("remaining", time.Until(deadline).Truncate(time.Second)))
			}
		}
	}
}
