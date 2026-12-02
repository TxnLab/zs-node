/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// scriptedDiscoveryProvider implements just enough of Provider to drive
// HealthMonitor tests. DiscoveredModels walks `steps` in order, holding
// the final step once exhausted, so a test can script "fail, fail,
// recover" without timing games.
type scriptedDiscoveryProvider struct {
	mu    sync.Mutex
	steps []discoveryStep
	calls int
}

type discoveryStep struct {
	models map[string]DiscoveredModel
	err    error
}

func (p *scriptedDiscoveryProvider) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++
	if len(p.steps) == 0 {
		return nil, nil
	}
	i := p.calls - 1
	if i >= len(p.steps) {
		i = len(p.steps) - 1
	}
	s := p.steps[i]
	return s.models, s.err
}

func (p *scriptedDiscoveryProvider) ChatCompletion(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedDiscoveryProvider) ChatCompletionStream(context.Context, []byte, FrameEmitter) error {
	return errors.New("not used")
}
func (p *scriptedDiscoveryProvider) Response(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedDiscoveryProvider) ResponseStream(context.Context, []byte, FrameEmitter) error {
	return errors.New("not used")
}
func (p *scriptedDiscoveryProvider) ListModels(context.Context) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedDiscoveryProvider) GetModel(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used")
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

func models(ids ...string) map[string]DiscoveredModel {
	m := make(map[string]DiscoveredModel, len(ids))
	for _, id := range ids {
		m[id] = DiscoveredModel{}
	}
	return m
}

func TestHealthMonitor_WarmUpSucceeds(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{{models: models("m1", "m2")}}}
	m := NewHealthMonitor(p, time.Hour, time.Second, 2, quietLogger())
	if err := m.WarmUp(context.Background()); err != nil {
		t.Fatalf("WarmUp: %v", err)
	}
	if !m.Available() {
		t.Error("Available() = false, want true after a successful warm-up")
	}
	if got := m.Discovered(); len(got) != 2 {
		t.Errorf("Discovered() has %d entries, want 2", len(got))
	}
	if !m.IsModelAvailable("m1") {
		t.Error("IsModelAvailable(m1) = false, want true")
	}
	if m.IsModelAvailable("nope") {
		t.Error("IsModelAvailable(nope) = true, want false")
	}
	avail, n, last := m.Snapshot()
	if !avail || n != 2 || last.IsZero() {
		t.Errorf("Snapshot() = (%v, %d, %v), want (true, 2, non-zero)", avail, n, last)
	}
}

func TestHealthMonitor_WarmUpErrorPropagates(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{{err: errors.New("connection refused")}}}
	m := NewHealthMonitor(p, time.Hour, time.Second, 1, quietLogger())
	if err := m.WarmUp(context.Background()); err == nil {
		t.Fatal("WarmUp: want error, got nil")
	}
	if m.Available() {
		t.Error("Available() = true, want false after a failed warm-up (threshold 1)")
	}
	if m.Discovered() != nil {
		t.Error("Discovered() != nil, want nil before any successful probe")
	}
	if m.IsModelAvailable("anything") {
		t.Error("IsModelAvailable = true, want false when unavailable")
	}
	avail, n, _ := m.Snapshot()
	if avail || n != 0 {
		t.Errorf("Snapshot() = (%v, %d, _), want (false, 0, _)", avail, n)
	}
}

func TestHealthMonitor_FailureThreshold(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{
		{models: models("m1")},       // probe 1: ok
		{err: errors.New("down")},    // probe 2: fail (within threshold)
		{err: errors.New("down")},    // probe 3: fail (hits threshold 2)
		{models: models("m1", "m2")}, // probe 4: recover
	}}
	m := NewHealthMonitor(p, time.Hour, time.Second, 2, quietLogger())
	ctx := context.Background()

	m.probe(ctx)
	if !m.Available() {
		t.Fatal("after probe 1: Available() = false, want true")
	}
	m.probe(ctx)
	if !m.Available() {
		t.Fatal("after probe 2 (1 failure, threshold 2): Available() = false, want still true")
	}
	if !m.IsModelAvailable("m1") {
		t.Error("after probe 2: IsModelAvailable(m1) = false, want true (stale set still served within grace)")
	}
	m.probe(ctx)
	if m.Available() {
		t.Fatal("after probe 3 (2 failures, threshold 2): Available() = true, want false")
	}
	if m.IsModelAvailable("m1") {
		t.Error("after probe 3: IsModelAvailable(m1) = true, want false (backend down)")
	}
	m.probe(ctx)
	if !m.Available() {
		t.Fatal("after probe 4 (recovery): Available() = false, want true")
	}
	if !m.IsModelAvailable("m2") {
		t.Error("after probe 4: IsModelAvailable(m2) = false, want true (live set repopulated)")
	}
}

func TestHealthMonitor_StaleLastGoodAfterFailure(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{
		{models: models("m1")},
		{err: errors.New("down")},
	}}
	m := NewHealthMonitor(p, time.Hour, time.Second, 1, quietLogger())
	m.probe(context.Background())
	m.probe(context.Background())
	if m.Available() {
		t.Fatal("Available() = true, want false after a failure with threshold 1")
	}
	if got := m.Discovered(); len(got) != 1 {
		t.Errorf("Discovered() has %d entries, want the stale 1 retained for diagnostics", len(got))
	}
	if m.IsModelAvailable("m1") {
		t.Error("IsModelAvailable(m1) = true, want false — the availability gate wins over the stale set")
	}
}

func TestHealthMonitor_NilNilProviderResultDoesNotGate(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{{models: nil, err: nil}}}
	m := NewHealthMonitor(p, time.Hour, time.Second, 1, quietLogger())
	m.probe(context.Background())
	if !m.Available() {
		t.Fatal("Available() = false, want true — (nil, nil) is a successful probe")
	}
	if m.Discovered() != nil {
		t.Error("Discovered() != nil, want nil — provider exposed no model list")
	}
	if !m.IsModelAvailable("whatever") {
		t.Error("IsModelAvailable = false, want true — nothing to gate against")
	}
}

func TestHealthMonitor_StartIdempotentAndStopWorks(t *testing.T) {
	p := &scriptedDiscoveryProvider{steps: []discoveryStep{{models: models("m1")}}}
	m := NewHealthMonitor(p, 5*time.Millisecond, time.Second, 2, quietLogger())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start(ctx)
	m.Start(ctx) // second Start is a no-op
	time.Sleep(30 * time.Millisecond)
	m.Stop()
	m.Stop() // second Stop is a no-op
	if !m.Available() {
		t.Error("Available() = false, want true — the ticker should have run at least one successful probe")
	}
}

// imageProberStub satisfies just Prober — no text-side methods. Mirrors
// the surface of comfyui.Provider as far as HealthMonitor is concerned:
// DiscoveredModels is the /system_stats reachability hit. This test
// nails down that the narrowed Prober interface lets one monitor type
// supervise either the text or image backend without import cycles or
// dead-method stubs on image providers.
type imageProberStub struct {
	mu     sync.Mutex
	models map[string]DiscoveredModel
	err    error
}

func (p *imageProberStub) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.models, p.err
}

func TestHealthMonitor_ImageProberBackend(t *testing.T) {
	p := &imageProberStub{
		models: map[string]DiscoveredModel{
			"sdxl-base": {InputModalities: []string{"text"}, OutputModalities: []string{"image"}},
		},
	}
	var _ Prober = p // compile-time check: Prober is implementable without the full Provider surface

	m := NewHealthMonitor(p, time.Hour, time.Second, 1, quietLogger())
	m.probe(context.Background())
	if !m.Available() {
		t.Fatal("after first successful image probe: Available() = false, want true")
	}
	if !m.IsModelAvailable("sdxl-base") {
		t.Error("IsModelAvailable(sdxl-base) = false, want true")
	}

	// Simulate ComfyUI going down: /system_stats starts erroring.
	p.mu.Lock()
	p.err = errors.New("connection refused")
	p.models = nil
	p.mu.Unlock()
	m.probe(context.Background())
	if m.Available() {
		t.Error("after image-backend error with threshold 1: Available() = true, want false")
	}
	if m.IsModelAvailable("sdxl-base") {
		t.Error("IsModelAvailable(sdxl-base) = true, want false — image backend is down")
	}
}
