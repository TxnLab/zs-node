/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

// Prober is the subset of Provider / ImageProvider the HealthMonitor
// actually exercises — a single DiscoveredModels call as the
// reachability probe. The text Provider interface already exposes it
// directly; ImageProvider implementations (e.g. comfyui.Provider) expose
// the same method as a /system_stats probe so a single HealthMonitor
// type can supervise either backend.
type Prober interface {
	DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error)
}

// HealthMonitor probes the LLM provider on a fixed cadence and tracks
// the set of models the upstream currently serves, so the node's
// /v1/zs/details and /v1/zs/reserve surfaces stay honest when the
// backend (e.g. a locally-run vLLM behind openai_passthrough) is
// restarted or shut down. Without it the node keeps advertising — and
// accepting reserves for — models it can no longer serve, and the
// client only finds out after paying for a ticket.
//
// Lifecycle mirrors oracle.Refresher:
//
//	WarmUp — one synchronous probe at boot so the first /v1/zs/details
//	         reflects reality instead of the operator's config blindly.
//	Start  — spawns a goroutine that re-probes every interval.
//	Stop   — cancels the goroutine and waits for it to exit.
//
// A probe is provider.DiscoveredModels under a per-probe timeout (the
// provider's own HTTP client runs with no timeout so long SSE streams
// aren't cut, so the probe must impose its own deadline). On success
// the result is recorded as the live set and the backend is marked
// available; on failure the consecutive-failure count climbs and, once
// it reaches failureThreshold, the backend flips to unavailable (the
// last live set is retained for diagnostics, but consumers must treat
// "unavailable" as "serves no models"). One success resets the count.
//
// The read API (Available / Discovered / IsModelAvailable / Snapshot)
// is safe for concurrent use. The map returned by Discovered is the
// live published instance — it is replaced wholesale on each successful
// probe and never mutated in place, so callers may iterate it without
// copying, but must not write to it.
type HealthMonitor struct {
	provider         Prober
	interval         time.Duration
	timeout          time.Duration
	failureThreshold int
	log              *slog.Logger

	mu                  sync.Mutex
	running             bool
	cancel              context.CancelFunc
	done                chan struct{}
	lastGood            map[string]DiscoveredModel
	consecutiveFailures int
	available           bool
	lastProbe           time.Time
	lastErr             error
	loggedDown          bool // de-dup the down/up transition log lines
}

// NewHealthMonitor returns a stopped monitor. Call WarmUp (optional)
// then Start. failureThreshold below 1 is clamped to 1 ("down on the
// first failed probe").
func NewHealthMonitor(provider Prober, interval, timeout time.Duration, failureThreshold int, log *slog.Logger) *HealthMonitor {
	if log == nil {
		log = slog.Default()
	}
	if failureThreshold < 1 {
		failureThreshold = 1
	}
	return &HealthMonitor{
		provider:         provider,
		interval:         interval,
		timeout:          timeout,
		failureThreshold: failureThreshold,
		log:              log,
	}
}

// WarmUp runs one synchronous probe and returns its error so the caller
// (main.go) can warn-log; on failure the node advertises no models
// until a background probe succeeds.
func (m *HealthMonitor) WarmUp(ctx context.Context) error {
	m.probe(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

// Start spawns the background probe loop. Calling Start twice is a
// no-op so callers can wire lifecycle without tracking state.
func (m *HealthMonitor) Start(ctx context.Context) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.running = true
	m.mu.Unlock()

	go m.run(runCtx)
}

// Stop cancels the probe loop and waits for the goroutine to exit. Safe
// to call multiple times; the second call is a no-op.
func (m *HealthMonitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	cancel := m.cancel
	done := m.done
	m.running = false
	m.mu.Unlock()

	cancel()
	<-done
}

func (m *HealthMonitor) run(ctx context.Context) {
	defer close(m.done)

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.probe(ctx)
		}
	}
}

// probeLogAction is what probe decided (under the lock) should be
// logged afterwards (outside the lock, so a slow log sink can't stall
// the request-path readers that share m.mu).
type probeLogAction int

const (
	probeLogNone            probeLogAction = iota
	probeLogWithinThreshold                // debug: failed, but under failureThreshold
	probeLogDown                           // warn: crossed into unavailable
	probeLogUp                             // info: recovered (or first success)
)

// probe runs one DiscoveredModels call under m.timeout and folds the
// result into the monitor state. Transition log lines (down→up, up→down)
// are de-duplicated so a sustained outage doesn't flood the log; the
// emit happens after the lock is released.
func (m *HealthMonitor) probe(ctx context.Context) {
	probeCtx, cancel := context.WithTimeout(ctx, m.timeout)
	models, err := m.provider.DiscoveredModels(probeCtx)
	cancel()

	var (
		action     probeLogAction
		failures   int
		modelCount int
	)

	m.mu.Lock()
	m.lastProbe = time.Now()
	m.lastErr = err
	if err != nil {
		m.consecutiveFailures++
		failures = m.consecutiveFailures
		if m.consecutiveFailures < m.failureThreshold {
			action = probeLogWithinThreshold
		} else {
			wasAvailable := m.available
			m.available = false
			if wasAvailable || !m.loggedDown {
				m.loggedDown = true
				action = probeLogDown
			}
		}
	} else {
		m.consecutiveFailures = 0
		m.lastGood = models
		modelCount = len(models)
		wasAvailable := m.available
		m.available = true
		if !wasAvailable || m.loggedDown {
			m.loggedDown = false
			action = probeLogUp
		}
	}
	m.mu.Unlock()

	switch action {
	case probeLogWithinThreshold:
		m.log.Debug("upstream LLM probe failed (within failure threshold)",
			slog.Int("consecutive_failures", failures),
			slog.Any("err", err))
	case probeLogDown:
		m.log.Warn("upstream LLM unreachable; node will advertise no models until a probe succeeds",
			slog.Int("consecutive_failures", failures),
			slog.Any("err", err))
	case probeLogUp:
		m.log.Info("upstream LLM reachable", slog.Int("model_count", modelCount))
	}
}

// Available reports whether the upstream backend is currently reachable.
// False before the first successful probe and after failureThreshold
// consecutive failures. When false the node advertises no models and
// refuses reserves.
func (m *HealthMonitor) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.available
}

// Discovered returns the model metadata from the most recent successful
// probe — nil if there hasn't been one, or if the provider exposes no
// per-model metadata (DiscoveredModels returned (nil, nil), e.g. the
// vertexai provider). READ-ONLY: the returned map is the live instance.
func (m *HealthMonitor) Discovered() map[string]DiscoveredModel {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastGood
}

// IsModelAvailable reports whether `id` is one the upstream currently
// serves. Always false when the backend is unavailable. When the
// backend is available but exposes no model list (the (nil, nil) case),
// every id is treated as available — there's nothing to gate against.
func (m *HealthMonitor) IsModelAvailable(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.available {
		return false
	}
	if m.lastGood == nil {
		return true
	}
	_, ok := m.lastGood[id]
	return ok
}

// Snapshot returns the metrics-facing view: whether the backend is
// available, how many models the last successful probe found (0 when
// unavailable), and when the last probe ran.
func (m *HealthMonitor) Snapshot() (available bool, modelCount int, lastProbe time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	if m.available {
		n = len(m.lastGood)
	}
	return m.available, n, m.lastProbe
}
