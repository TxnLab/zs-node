/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ratelimit

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPerKey_PassThroughOnNilLimiter(t *testing.T) {
	t.Parallel()
	called := 0
	h := PerKey("b", nil, func(*http.Request) string { return "k" }, func(http.ResponseWriter, *http.Request, Decision) {
		t.Fatal("deny called with nil limiter")
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called++
	}))
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if called != 1 {
		t.Errorf("inner handler called %d times; want 1", called)
	}
}

func TestPerKey_AllowsUnderLimit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l, err := NewLocal(ctx, map[string]Policy{"b": {RPS: 10, Burst: 5}}, LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	called := 0
	h := PerKey("b", l, func(*http.Request) string { return "k" }, func(w http.ResponseWriter, _ *http.Request, _ Decision) {
		t.Fatal("deny called under limit")
		w.WriteHeader(http.StatusTooManyRequests)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called++
	}))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
	}
	if called != 3 {
		t.Errorf("called = %d; want 3", called)
	}
}

func TestPerKey_DeniesOverLimit(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{"b": {RPS: 0.001, Burst: 1}}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	var lastDec Decision
	denyCount := 0
	h := PerKey("b", l, func(*http.Request) string { return "k" }, func(w http.ResponseWriter, _ *http.Request, dec Decision) {
		denyCount++
		lastDec = dec
		w.WriteHeader(http.StatusTooManyRequests)
	})(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("first call status = %d; want 200", w.Code)
	}

	r = httptest.NewRequest(http.MethodGet, "/", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusTooManyRequests {
		t.Errorf("second call status = %d; want 429", w.Code)
	}
	if denyCount != 1 {
		t.Errorf("denyCount = %d; want 1", denyCount)
	}
	if lastDec.RetryAfter <= 0 {
		t.Errorf("RetryAfter = %v; want >0", lastDec.RetryAfter)
	}
}

// TestPerKey_EmptyKeyFailsClosed verifies the fail-closed contract: a
// KeyFunc returning "" must not silently disable the limit. Every
// such request shares one sentinel bucket, so a tight policy still
// throttles them.
func TestPerKey_EmptyKeyFailsClosed(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	l, err := NewLocal(ctx, map[string]Policy{"b": {RPS: 0.001, Burst: 1}}, LocalConfig{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	called, denied := 0, 0
	h := PerKey("b", l, func(*http.Request) string { return "" }, func(w http.ResponseWriter, _ *http.Request, _ Decision) {
		denied++
		w.WriteHeader(http.StatusTooManyRequests)
	})(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		called++
	}))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
	}
	if called != 1 {
		t.Errorf("called = %d; want 1 (first hit only — burst=1)", called)
	}
	if denied != 2 {
		t.Errorf("denied = %d; want 2 (second + third hit — sentinel bucket exhausted)", denied)
	}
}
