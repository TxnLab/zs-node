/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package hfhub

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

func TestFirstBaseModel(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{`"Qwen/Qwen2.5-7B"`, "Qwen/Qwen2.5-7B"},
		{`["Qwen/Qwen3-30B-A3B-Base"]`, "Qwen/Qwen3-30B-A3B-Base"},
		{`["a","b"]`, "a"},
		{`[]`, ""},
		{``, ""},
		{`null`, ""},
		{`5`, ""},
	}
	for _, tc := range cases {
		if got := firstBaseModel(json.RawMessage(tc.raw)); got != tc.want {
			t.Errorf("firstBaseModel(%s) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestVariantFromTags(t *testing.T) {
	cases := []struct {
		tags []string
		want string
	}{
		{[]string{"chat", "base_model:finetune:Qwen/Qwen2.5-7B"}, "finetune"},
		{[]string{"base_model:quantized:bartowski/x"}, "quantized"},
		{[]string{"base_model:Qwen/Qwen2.5-7B"}, ""}, // bare parent tag, no relation
		{[]string{"chat", "en"}, ""},
		{nil, ""},
	}
	for _, tc := range cases {
		if got := variantFromTags(tc.tags); got != tc.want {
			t.Errorf("variantFromTags(%v) = %q, want %q", tc.tags, got, tc.want)
		}
	}
}

func TestDominantDtype(t *testing.T) {
	if got := dominantDtype(map[string]uint64{"BF16": 7615616512}); got != "BF16" {
		t.Errorf("single dtype = %q, want BF16", got)
	}
	// Largest count wins.
	if got := dominantDtype(map[string]uint64{"F32": 100, "BF16": 7_000_000_000}); got != "BF16" {
		t.Errorf("dominant = %q, want BF16", got)
	}
	// Deterministic alphabetical tie-break.
	if got := dominantDtype(map[string]uint64{"F32": 10, "BF16": 10}); got != "BF16" {
		t.Errorf("tie = %q, want BF16 (alpha)", got)
	}
	if got := dominantDtype(nil); got != "" {
		t.Errorf("empty = %q, want empty", got)
	}
}

func TestClient_Coordinates(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/Qwen/Qwen2.5-7B-Instruct", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"sha":"deadbeef",
			"tags":["chat","base_model:finetune:Qwen/Qwen2.5-7B"],
			"cardData":{"base_model":"Qwen/Qwen2.5-7B"},
			"safetensors":{"total":7615616512,"parameters":{"BF16":7615616512}}
		}`))
	})
	// Unknown repo → 404 (negative cache path).
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL, srv.Client())

	got := c.Coordinates(context.Background(), "Qwen/Qwen2.5-7B-Instruct")
	if got == nil {
		t.Fatal("coordinates = nil")
	}
	if got.Family != "Qwen/Qwen2.5-7B" {
		t.Errorf("family = %q, want Qwen/Qwen2.5-7B", got.Family)
	}
	if got.Parameters != 7_615_616_512 {
		t.Errorf("parameters = %d, want 7_615_616_512", got.Parameters)
	}
	if got.Quantization != "BF16" {
		t.Errorf("quantization = %q, want BF16", got.Quantization)
	}
	if got.Variant != "finetune" {
		t.Errorf("variant = %q, want finetune", got.Variant)
	}

	// Cached: a second call doesn't re-hit the API.
	_ = c.Coordinates(context.Background(), "Qwen/Qwen2.5-7B-Instruct")
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("api hits = %d, want 1 (cached)", n)
	}
}

// TestClient_Coordinates_GgufFallback covers a GGUF-only repo (the common case
// for llama.cpp/LM Studio operators, whose `source:` points at the quantized
// derivative repo): HF's model-info API returns a "gguf" block instead of
// "safetensors", so Parameters must fall back to gguf.total rather than
// silently staying 0.
func TestClient_Coordinates_GgufFallback(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/bartowski/Qwen2.5-7B-Instruct-GGUF", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tags":["gguf","base_model:Qwen/Qwen2.5-7B-Instruct","base_model:quantized:Qwen/Qwen2.5-7B-Instruct"],
			"cardData":{"base_model":"Qwen/Qwen2.5-7B-Instruct"},
			"gguf":{"total":7615616512,"architecture":"qwen2"}
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	got := c.Coordinates(context.Background(), "bartowski/Qwen2.5-7B-Instruct-GGUF")
	if got == nil {
		t.Fatal("coordinates = nil")
	}
	if got.Parameters != 7_615_616_512 {
		t.Errorf("parameters = %d, want 7_615_616_512 (from gguf.total)", got.Parameters)
	}
	if got.Family != "Qwen/Qwen2.5-7B-Instruct" {
		t.Errorf("family = %q, want Qwen/Qwen2.5-7B-Instruct", got.Family)
	}
	// No safetensors.parameters map on a GGUF repo → no dtype to report.
	if got.Quantization != "" {
		t.Errorf("quantization = %q, want empty (no safetensors dtype map)", got.Quantization)
	}
}

// TestClient_Coordinates_SafetensorsPrecedesGguf verifies that when a repo
// somehow carries both blocks, safetensors.total (the more precise source) is
// preferred over gguf.total.
func TestClient_Coordinates_SafetensorsPrecedesGguf(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/org/both", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"safetensors":{"total":1000,"parameters":{"BF16":1000}},
			"gguf":{"total":2000}
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	got := c.Coordinates(context.Background(), "org/both")
	if got == nil || got.Parameters != 1000 {
		t.Errorf("parameters = %+v, want 1000 (safetensors wins over gguf)", got)
	}
}

func TestClient_FailsOpen(t *testing.T) {
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		http.NotFound(w, r) // 404 for every repo
	}))
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	if got := c.Coordinates(context.Background(), "no/such-model"); got != nil {
		t.Errorf("404 → %+v, want nil", got)
	}
	// Negative result is cached too — the 404 isn't re-fetched.
	_ = c.Coordinates(context.Background(), "no/such-model")
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("api hits = %d, want 1 (negative cache)", n)
	}

	// Empty ref / nil client → nil, no panic.
	if got := c.Coordinates(context.Background(), ""); got != nil {
		t.Errorf("empty ref → %+v, want nil", got)
	}
	var nilClient *Client
	if got := nilClient.Coordinates(context.Background(), "a/b"); got != nil {
		t.Errorf("nil client → %+v, want nil", got)
	}
}

func TestClient_TransientNotCached(t *testing.T) {
	// A 503 (transient) must NOT be cached: a later drill-in retries and, once
	// the API recovers, gets the real coordinates. Contrast the 404 negative
	// cache (TestClient_FailsOpen), which IS cached.
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // transient
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"safetensors":{"total":7000000000,"parameters":{"BF16":7000000000}}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	if got := c.Coordinates(context.Background(), "a/b"); got != nil {
		t.Errorf("503 → %+v, want nil", got)
	}
	// Retry: the 503 was not cached, so this hits the API again and succeeds.
	got := c.Coordinates(context.Background(), "a/b")
	if got == nil || got.Parameters != 7_000_000_000 {
		t.Fatalf("retry after transient = %+v, want params 7e9", got)
	}
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Errorf("api hits = %d, want 2 (transient retried)", n)
	}
}

func TestClient_ObserverOutcomes(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/ok/model", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"safetensors":{"total":7000000000,"parameters":{"BF16":7000000000}}}`))
	})
	mux.HandleFunc("/api/models/gone/model", func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r) // 404 → negative
	})
	mux.HandleFunc("/api/models/flaky/model", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable) // 503 → transient error, never cached
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	type obs struct {
		ref     string
		outcome Outcome
		status  int
		coords  bool
	}
	var mu sync.Mutex
	var seen []obs
	c := New(srv.URL, srv.Client())
	c.SetObserver(func(ref string, outcome Outcome, status int, _ time.Duration, coords *inject.ModelCoordinates) {
		mu.Lock()
		seen = append(seen, obs{ref, outcome, status, coords != nil})
		mu.Unlock()
	})

	c.Coordinates(context.Background(), "ok/model")    // fresh hit
	c.Coordinates(context.Background(), "ok/model")    // served from cache
	c.Coordinates(context.Background(), "gone/model")  // fresh negative (404)
	c.Coordinates(context.Background(), "gone/model")  // negative served from cache
	c.Coordinates(context.Background(), "flaky/model") // transient error (503)
	c.Coordinates(context.Background(), "flaky/model") // transient NOT cached → error again

	want := []obs{
		{"ok/model", OutcomeHit, http.StatusOK, true},
		{"ok/model", OutcomeCached, 0, true},
		{"gone/model", OutcomeNegative, http.StatusNotFound, false},
		{"gone/model", OutcomeCached, 0, false},
		{"flaky/model", OutcomeError, http.StatusServiceUnavailable, false},
		{"flaky/model", OutcomeError, http.StatusServiceUnavailable, false},
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != len(want) {
		t.Fatalf("observations = %d, want %d: %+v", len(seen), len(want), seen)
	}
	for i, w := range want {
		if seen[i] != w {
			t.Errorf("obs[%d] = %+v, want %+v", i, seen[i], w)
		}
	}
}

func TestClient_MalformedBodyFailsOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`not json {{{`))
	}))
	defer srv.Close()
	c := New(srv.URL, srv.Client())
	if got := c.Coordinates(context.Background(), "a/b"); got != nil {
		t.Errorf("malformed body → %+v, want nil", got)
	}
}

func TestCardTags(t *testing.T) {
	cases := []struct {
		name string
		raw  []string
		want []string
	}{
		{"nil", nil, nil},
		{"empty", []string{}, nil},
		{"basic", []string{"medical", "code"}, []string{"medical", "code"}},
		{"trim + empties dropped", []string{" medical ", "", "  "}, []string{"medical"}},
		{"case-insensitive dedupe, first spelling wins", []string{"Medical", "medical", "MEDICAL"}, []string{"Medical"}},
		{"order preserved", []string{"radiology", "medical", "code"}, []string{"radiology", "medical", "code"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var mi hfModelInfo
			mi.CardData.Tags = tc.raw
			if got := mi.cardTags(); !slices.Equal(got, tc.want) {
				t.Errorf("cardTags(%v) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}

// TestClient_Tags covers the curated cardData.tags accessor — including the
// tags-only HIT (a repo with tags but no usable coordinates) and the shared
// coords/tags cache (one fetch serves both).
func TestClient_Tags(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/google/medgemma-27b-it", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		// Top-level tags is the noisy superset; cardData.tags is the curated set
		// we expose. No safetensors/base_model → no coordinates (tags-only hit).
		_, _ = w.Write([]byte(`{
			"tags":["transformers","text-generation","medical","region:us"],
			"cardData":{"tags":["medical","radiology","clinical-reasoning"]}
		}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	got := c.Tags(context.Background(), "google/medgemma-27b-it")
	want := []string{"medical", "radiology", "clinical-reasoning"}
	if !slices.Equal(got, want) {
		t.Errorf("tags = %v, want %v", got, want)
	}
	// Coordinates resolves to nil (no params/family/variant) but the fetch is a
	// HIT (tags present) and is cached, so coords+tags never re-fetch.
	if coords := c.Coordinates(context.Background(), "google/medgemma-27b-it"); coords != nil {
		t.Errorf("coordinates = %+v, want nil (tags-only repo)", coords)
	}
	_ = c.Tags(context.Background(), "google/medgemma-27b-it")
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("api hits = %d, want 1 (coords+tags share one fetch+cache)", n)
	}
}

// TestClient_CachedTags verifies CachedTags is cache-only — it never performs an
// HTTP fetch, so it is safe on the request hot path.
func TestClient_CachedTags(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/api/models/org/m", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cardData":{"tags":["code"]}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	// Before any fetch: cache-only read is nil and does NOT touch the API.
	if got := c.CachedTags("org/m"); got != nil {
		t.Errorf("CachedTags before warm = %v, want nil", got)
	}
	if n := atomic.LoadInt32(&hits); n != 0 {
		t.Fatalf("CachedTags hit the API %d times, want 0", n)
	}
	// Populate via Tags (one fetch); CachedTags then serves from cache (no fetch).
	_ = c.Tags(context.Background(), "org/m")
	if got := c.CachedTags("org/m"); !slices.Equal(got, []string{"code"}) {
		t.Errorf("CachedTags after fetch = %v, want [code]", got)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Errorf("api hits = %d, want 1 (CachedTags never fetches)", n)
	}
	// nil client / empty ref → nil, no panic.
	var nilC *Client
	if got := nilC.CachedTags("a/b"); got != nil {
		t.Errorf("nil client CachedTags = %v, want nil", got)
	}
	if got := c.CachedTags(""); got != nil {
		t.Errorf("empty ref CachedTags = %v, want nil", got)
	}
}

// TestClient_Warm verifies the startup warm populates the cache for a set of
// refs (deduped, empties tolerated) and is idempotent on a re-warm.
func TestClient_Warm(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	hf := func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cardData":{"tags":["x"]}}`))
	}
	mux.HandleFunc("/api/models/a/one", hf)
	mux.HandleFunc("/api/models/b/two", hf)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	c.Warm(context.Background(), []string{"a/one", "b/two", "a/one", ""}) // dupes + empty tolerated
	if got := c.CachedTags("a/one"); !slices.Equal(got, []string{"x"}) {
		t.Errorf("warmed a/one tags = %v, want [x]", got)
	}
	if got := c.CachedTags("b/two"); !slices.Equal(got, []string{"x"}) {
		t.Errorf("warmed b/two tags = %v, want [x]", got)
	}
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Errorf("api hits = %d, want 2 (deduped, each fetched once)", n)
	}
	// Re-warm is idempotent: cached refs short-circuit, no new fetches.
	c.Warm(context.Background(), []string{"a/one", "b/two"})
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Errorf("api hits after re-warm = %d, want 2 (cached short-circuit)", n)
	}
}

// TestClient_WarmRetriesTransient verifies a ref that transiently fails in the
// first round is retried in a later round (transient failures aren't cached).
func TestClient_WarmRetriesTransient(t *testing.T) {
	old := warmRetryDelay
	warmRetryDelay = time.Millisecond
	defer func() { warmRetryDelay = old }()

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if atomic.AddInt32(&hits, 1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // transient on the first round
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"cardData":{"tags":["x"]}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, srv.Client())

	c.Warm(context.Background(), []string{"a/b"})
	if got := c.CachedTags("a/b"); !slices.Equal(got, []string{"x"}) {
		t.Errorf("after retry warm tags = %v, want [x]", got)
	}
	if n := atomic.LoadInt32(&hits); n < 2 {
		t.Errorf("api hits = %d, want >= 2 (transient retried across rounds)", n)
	}
}
