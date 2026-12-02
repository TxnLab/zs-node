/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

// Package hfhub is a best-effort client for the public HuggingFace Hub
// model-info API. It does two advisory jobs off one cached fetch per repo, for
// the common case of an operator serving a stock HF model:
//
//   - enriches the per-model `?expand=coordinates` deep path (SPEC §3c) with
//     *observed* taxonomy — parameter count, base-model family, quantization,
//     finetune relation; and
//   - surfaces the model author's curated `cardData.tags` (e.g. "medical",
//     "code") as the model's exposed tags, merged with any operator-config tags,
//     so operators don't hand-maintain them.
//
// Everything here is advisory: it never gates routing, pricing, or settlement,
// and every failure path returns nil/empty so callers fall back to whatever the
// lean list already carried.
//
// Egress note: this is the node's only outbound dependency on huggingface.co,
// and it reveals which models the node serves to HF — so it is opt-in
// (zs.coordinates.discover_huggingface), cached per repo for the process
// lifetime (one call per model), and timeout-bounded. Two callers share that
// cache: the lazy per-model deep drill-in (?expand=coordinates), and an eager
// startup warm (Warm) that pre-populates coordinates+tags for the configured
// served set so cardData.tags can ride the often-polled lean /v1/zs/details
// list — read cache-only there (CachedTags), never an HF fetch on the request
// path.
package hfhub

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// DefaultBaseURL is the public HuggingFace Hub origin. Overridable (a stub) in
// tests.
const DefaultBaseURL = "https://huggingface.co"

// DefaultTimeout bounds a single model-info fetch. Short: the lookup is
// best-effort enrichment on a rare deep drill-in, never on the hot path.
const DefaultTimeout = 4 * time.Second

// maxBytes caps the model-info response we read (the JSON is small; this guards
// against a hostile/huge body).
const maxBytes = 1 << 20

// Warm tuning: how many model-info fetches run concurrently during the startup
// warm, and how many rounds re-attempt refs still uncached after a round. Only
// transient failures stay uncached, so later rounds re-fetch just those (cached
// hits/negatives short-circuit) — bounded work, no unbounded background loop.
const (
	warmConcurrency = 4
	warmRounds      = 3
)

// warmRetryDelay is the pause between Warm rounds. A var (not const) only so
// tests can shrink it; production code never reassigns it.
var warmRetryDelay = 20 * time.Second

// Outcome classifies a single Coordinates lookup for observability.
type Outcome string

const (
	// OutcomeHit — a fresh fetch returned usable coordinates.
	OutcomeHit Outcome = "hit"
	// OutcomeNegative — a fresh fetch resolved to no usable coordinates: a
	// 404/410 (repo gone), an empty taxonomy, or a malformed-but-200 body.
	// Permanent, so it's cached.
	OutcomeNegative Outcome = "negative"
	// OutcomeError — a transient failure (timeout / 429 / 5xx / transport /
	// gated 401-403). NOT cached, so a later drill-in retries.
	OutcomeError Outcome = "error"
	// OutcomeCached — answered from the per-ref process cache (no network call).
	OutcomeCached Outcome = "cached"
)

// Observer is an optional hook invoked exactly once per Coordinates lookup, for
// logging / metrics. status and latency are 0 on a cache hit (no network call);
// coords is the value returned to the caller (nil for negative/error/cached-nil).
// It runs on the (deep-path) request goroutine, so it must be fast,
// non-blocking, and concurrency-safe. nil disables observation.
type Observer func(ref string, outcome Outcome, status int, latency time.Duration, coords *inject.ModelCoordinates)

// Client fetches advisory coordinates from the HuggingFace Hub model-info API
// and caches them per repo ref for the process lifetime (including negative
// results, so an unresolvable id is fetched at most once). The zero value is
// not usable — construct with New.
type Client struct {
	http    *http.Client
	baseURL string
	timeout time.Duration
	obs     Observer

	mu    sync.RWMutex
	cache map[string]*hubInfo // ref → fetched coords+tags (present key = cached; empty fields = negative)

	// treeCache is the second, independent cache: "ref@revision" → the repo's
	// published artifact digests (see registry.go). Separate from cache because
	// it answers a different question off a different endpoint and is keyed by
	// revision as well as repo — a model-info hit says nothing about whether the
	// file listing is readable, and vice versa. A nil value is a cached negative.
	treeMu    sync.RWMutex
	treeCache map[string]*repoArtifacts
}

// hubInfo is the cached product of one model-info fetch: the advisory taxonomy
// and the curated cardData tags. A cached *hubInfo with both fields empty is a
// (permanent) negative — the map key's presence distinguishes cached-negative
// from never-fetched, same as the old coords-only cache.
type hubInfo struct {
	coords *inject.ModelCoordinates
	tags   []string
}

// SetObserver installs the observability hook. Call once before the client
// serves any lookup (e.g. at server construction) — not safe to change
// concurrently with Coordinates. Nil-safe.
func (c *Client) SetObserver(o Observer) {
	if c != nil {
		c.obs = o
	}
}

// New returns a Client. baseURL defaults to DefaultBaseURL when empty; hc
// defaults to a timeout-less client (the per-fetch deadline rides the context)
// when nil.
func New(baseURL string, hc *http.Client) *Client {
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if hc == nil {
		hc = &http.Client{}
	}
	return &Client{
		http:      hc,
		baseURL:   strings.TrimRight(baseURL, "/"),
		timeout:   DefaultTimeout,
		cache:     make(map[string]*hubInfo),
		treeCache: make(map[string]*repoArtifacts),
	}
}

// Coordinates returns advisory taxonomy for an "org/model" HuggingFace repo,
// or nil when the ref is empty, unresolvable, or any fetch/parse step fails.
// Results (including nil) are cached per ref for the process lifetime.
func (c *Client) Coordinates(ctx context.Context, ref string) *inject.ModelCoordinates {
	return c.lookup(ctx, ref).coords
}

// Tags returns the curated cardData.tags for an "org/model" HuggingFace repo, or
// nil when the ref is empty/unresolvable or the repo declares none. Shares the
// per-ref cache with Coordinates, so a model is fetched at most once regardless
// of which accessor asks. Use CachedTags on the often-polled lean path — Tags
// will fetch on a cache miss. The returned slice is the cached value — callers
// MUST NOT mutate it (mergeModelTags copies before use).
func (c *Client) Tags(ctx context.Context, ref string) []string {
	return c.lookup(ctx, ref).tags
}

// CachedTags returns the cardData.tags for ref ONLY if already cached (by a prior
// Warm / Coordinates / Tags). It never performs an HTTP fetch, so it is safe on
// the request hot path (advertisedModels). Returns nil when not yet cached, when
// the repo is a cached negative, or when the ref is empty. The returned slice is
// the cached value — callers that merge it (mergeModelTags) copy, so it stays
// effectively immutable.
func (c *Client) CachedTags(ref string) []string {
	if c == nil || ref == "" {
		return nil
	}
	c.mu.RLock()
	cached, ok := c.cache[ref]
	c.mu.RUnlock()
	if !ok || cached == nil {
		return nil
	}
	return cached.tags
}

// Warm pre-populates the cache (coordinates + tags) for the given repo refs in
// the background, so the lean /v1/zs/details list can serve cardData.tags
// from cache without an on-request HF fetch. Bounded concurrency; fail-open;
// honors ctx cancellation. Already-cached refs (hits and negatives) short-circuit
// for free, so the later retry rounds only re-touch refs that transiently failed.
// Safe to call once at startup (and again later — it's idempotent for cached refs).
func (c *Client) Warm(ctx context.Context, refs []string) {
	if c == nil || len(refs) == 0 {
		return
	}
	// Dedupe + drop empties up front so the per-round "still uncached" scan and
	// the concurrency budget both work on the distinct set.
	seen := make(map[string]struct{}, len(refs))
	todo := make([]string, 0, len(refs))
	for _, r := range refs {
		if r == "" {
			continue
		}
		if _, dup := seen[r]; dup {
			continue
		}
		seen[r] = struct{}{}
		todo = append(todo, r)
	}
	for round := 0; round < warmRounds; round++ {
		pending := c.uncachedRefs(todo)
		if len(pending) == 0 {
			return
		}
		c.warmBatch(ctx, pending)
		// Re-check before sleeping: if the round resolved everything (the common
		// case — most fetches succeed), stop now rather than wait out the retry
		// delay for nothing.
		if ctx.Err() != nil || len(c.uncachedRefs(todo)) == 0 {
			return
		}
		if round < warmRounds-1 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(warmRetryDelay):
			}
		}
	}
}

// uncachedRefs filters refs to those not yet in the cache (a transient failure
// leaves a ref uncached; a hit or a permanent negative caches it).
func (c *Client) uncachedRefs(refs []string) []string {
	out := refs[:0:0]
	c.mu.RLock()
	defer c.mu.RUnlock()
	for _, r := range refs {
		if _, ok := c.cache[r]; !ok {
			out = append(out, r)
		}
	}
	return out
}

// warmBatch runs lookups for refs concurrently (bounded by warmConcurrency),
// caching each via lookup's normal path. Results are discarded — the point is the
// cache side effect.
func (c *Client) warmBatch(ctx context.Context, refs []string) {
	sem := make(chan struct{}, warmConcurrency)
	var wg sync.WaitGroup
	for _, ref := range refs {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r string) {
			defer wg.Done()
			defer func() { <-sem }()
			c.lookup(ctx, r)
		}(ref)
	}
	wg.Wait()
}

// lookup is the shared cache-or-fetch primitive behind Coordinates and Tags. It
// returns the cached/freshly-fetched hubInfo, fires the Observer exactly once,
// and memoizes only PERMANENT outcomes — a success, a 404/410 (repo really gone),
// or a malformed-but-200 body. Transient failures (timeout, 429, 5xx, transport,
// gated 401/403) are NOT cached, so a later drill-in / warm round retries rather
// than the model staying tagless until the node restarts.
func (c *Client) lookup(ctx context.Context, ref string) hubInfo {
	if c == nil || ref == "" {
		return hubInfo{}
	}
	c.mu.RLock()
	cached, ok := c.cache[ref]
	c.mu.RUnlock()
	if ok {
		c.observe(ref, OutcomeCached, 0, 0, cached.coords)
		return *cached
	}
	start := time.Now()
	info, status, cacheable := c.fetch(ctx, ref)
	latency := time.Since(start)
	// Outcome derives from (info, cacheable): any usable field → hit;
	// empty+cacheable → a permanent negative (404/410/empty/malformed-200);
	// empty+!cacheable → a transient error.
	outcome := OutcomeError
	if info.coords != nil || len(info.tags) > 0 {
		outcome = OutcomeHit
	} else if cacheable {
		outcome = OutcomeNegative
	}
	c.observe(ref, outcome, status, latency, info.coords)
	if cacheable {
		stored := info
		c.mu.Lock()
		c.cache[ref] = &stored
		c.mu.Unlock()
	}
	return info
}

// observe fires the optional Observer hook. Nil-safe.
func (c *Client) observe(ref string, outcome Outcome, status int, latency time.Duration, coords *inject.ModelCoordinates) {
	if c.obs != nil {
		c.obs(ref, outcome, status, latency, coords)
	}
}

// fetch returns the parsed coordinates+tags (empty on any non-success), the HTTP
// status (0 when no response was received — malformed request or transport
// error), and whether the outcome is permanent enough to cache. See lookup for
// the policy.
func (c *Client) fetch(ctx context.Context, ref string) (info hubInfo, status int, cacheable bool) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/api/models/"+ref, nil)
	if err != nil {
		return hubInfo{}, 0, false // malformed ref/URL — don't poison the cache
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return hubInfo{}, 0, false // transport error / timeout → transient
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes))
		if err != nil {
			return hubInfo{}, resp.StatusCode, false // read error mid-body → transient
		}
		var mi hfModelInfo
		if json.Unmarshal(raw, &mi) != nil {
			return hubInfo{}, resp.StatusCode, true // a real 200 with an unexpected body won't fix on retry
		}
		return hubInfo{coords: mi.toCoordinates(), tags: mi.cardTags()}, resp.StatusCode, true
	case resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusGone:
		return hubInfo{}, resp.StatusCode, true // the repo genuinely doesn't exist — a stable negative
	default:
		return hubInfo{}, resp.StatusCode, false // 401/403 (gated), 429 (rate-limit), 5xx, … → transient
	}
}

// hfModelInfo is the subset of GET /api/models/{repo} we read. Unknown fields
// (downloads, likes, siblings, config, …) are ignored.
type hfModelInfo struct {
	// Tags is HF's derived top-level superset (library, pipeline, license,
	// language, region, base_model:* …). Read ONLY to mine the coordinate
	// Variant (variantFromTags) — too noisy to expose as model tags.
	Tags     []string `json:"tags"`
	CardData struct {
		// base_model is a string OR an array of strings on the wire.
		BaseModel json.RawMessage `json:"base_model"`
		// Tags is the model author's curated label list from the card
		// frontmatter (e.g. "medical", "code") — this is what we surface as the
		// model's exposed tags, distinct from the noisy top-level Tags above.
		Tags []string `json:"tags"`
	} `json:"cardData"`
	Safetensors struct {
		Total      uint64            `json:"total"`      // observed total param count
		Parameters map[string]uint64 `json:"parameters"` // dtype → count
	} `json:"safetensors"`
	// Gguf is populated instead of Safetensors on a GGUF-only repo (the common
	// case for llama.cpp/LM Studio operators, who typically point `source:` at
	// the quantized derivative repo rather than the original safetensors one).
	// It carries no per-dtype breakdown (a GGUF repo's siblings are themselves
	// the distinct quantizations), so only Total is read.
	Gguf struct {
		Total uint64 `json:"total"`
	} `json:"gguf"`
}

// cardTags normalizes cardData.tags into the exposed label set: trimmed, empties
// dropped, case-insensitively de-duplicated, source order preserved. Returns nil
// when the repo declares none. Order is deterministic per fetch (it follows the
// card's declared order), so the merged advertised tags are stable.
func (info hfModelInfo) cardTags() []string {
	raw := info.CardData.Tags
	if len(raw) == 0 {
		return nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, t := range raw {
		t = strings.TrimSpace(t)
		if t == "" {
			continue
		}
		k := strings.ToLower(t)
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (info hfModelInfo) toCoordinates() *inject.ModelCoordinates {
	params := info.Safetensors.Total
	if params == 0 {
		params = info.Gguf.Total // GGUF-only repo: no safetensors block at all
	}
	c := inject.ModelCoordinates{
		Family:       firstBaseModel(info.CardData.BaseModel),
		Parameters:   params,
		Quantization: dominantDtype(info.Safetensors.Parameters),
		Variant:      variantFromTags(info.Tags),
	}
	// ActiveParameters (MoE) is intentionally not set: the lightweight
	// model-info API omits num_experts_per_tok, and the name token (A3B/a4b)
	// the client parser targets is the cheaper source.
	if c == (inject.ModelCoordinates{}) {
		return nil
	}
	return &c
}

// firstBaseModel reads cardData.base_model, which HF emits as either a string
// ("Qwen/Qwen2.5-7B") or an array (["Qwen/Qwen3-30B-A3B-Base"]). Returns the
// (first) value, or "" when absent/unparseable.
func firstBaseModel(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var a []string
	if json.Unmarshal(raw, &a) == nil && len(a) > 0 {
		return a[0]
	}
	return ""
}

// variantFromTags pulls the finetune relation from the structured
// "base_model:<relation>:<parent>" tag (e.g. "finetune", "quantized",
// "adapter", "merge"). The bare "base_model:<parent>" tag (no relation) is
// ignored. Returns "" when no relation tag is present.
func variantFromTags(tags []string) string {
	for _, t := range tags {
		rest, ok := strings.CutPrefix(t, "base_model:")
		if !ok {
			continue
		}
		// A relation tag has a second colon ("finetune:org/model"); a bare
		// parent tag ("org/model") does not (repo ids carry no colon).
		if rel, _, ok := strings.Cut(rest, ":"); ok && rel != "" {
			return rel
		}
	}
	return ""
}

// dominantDtype returns the weight dtype with the most parameters (e.g. "BF16"
// from {"BF16": 7615616512}) as the quantization label. Deterministic: ties
// break alphabetically so the same repo always yields the same value.
func dominantDtype(params map[string]uint64) string {
	best := ""
	var bestN uint64
	for dt, n := range params {
		if n > bestN || (n == bestN && (best == "" || dt < best)) {
			best, bestN = dt, n
		}
	}
	return best
}
