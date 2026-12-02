/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package imagesearch implements the zs_image_search built-in tool
// on top of DuckDuckGo's two-step image-search protocol: fetch the
// HTML search page to harvest a per-session `vqd` token, then query
// https://duckduckgo.com/i.js with that token to retrieve the JSON
// results.
package imagesearch

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/tools/ddg"
)

// Type is the hayai wire type this tool advertises.
const Type prototools.BuiltinToolType = "zs_image_search"

const (
	DefaultMaxResults = 10
	MinMaxResults     = 1
	MaxMaxResults     = 100
	DefaultSafeSearch = SafeSearchModerate
	DefaultTimeout    = 15 * time.Second
)

// SafeSearch maps to DDG's `p` parameter on the image endpoint.
// Strict=1, Moderate=-1 (empty string in DDG's internal repr),
// Off=-2.
type SafeSearch string

const (
	SafeSearchStrict   SafeSearch = "strict"
	SafeSearchModerate SafeSearch = "moderate"
	SafeSearchOff      SafeSearch = "off"
)

// Config is the per-instance knob surface. Zero values fall back to
// package defaults in New.
type Config struct {
	MaxResults int
	SafeSearch SafeSearch
	Timeout    time.Duration

	HTTPClient *http.Client
	BaseURL    string // overrideable for tests; default: https://duckduckgo.com
	Throttle   *ddg.Throttle

	// Logger receives operator-side diagnostics for the DDG calls. Nil
	// → slog.Default(). Tests can pass a buffered handler to assert log
	// shape; production gets the node's structured logger via the
	// registry constructor.
	Logger *slog.Logger
}

// Tool implements tools.Tool for image search.
type Tool struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger
}

// New returns a Tool wired with cfg, filling in defaults.
func New(cfg Config) *Tool {
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = DefaultMaxResults
	}
	if cfg.MaxResults < MinMaxResults {
		cfg.MaxResults = MinMaxResults
	}
	if cfg.MaxResults > MaxMaxResults {
		cfg.MaxResults = MaxMaxResults
	}
	if cfg.SafeSearch == "" {
		cfg.SafeSearch = DefaultSafeSearch
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://duckduckgo.com"
	}
	if cfg.Throttle == nil {
		cfg.Throttle = ddg.Default()
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: cfg.Timeout}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Tool{cfg: cfg, client: client, log: log}
}

func (t *Tool) Type() prototools.BuiltinToolType { return Type }

func (t *Tool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type: Type,
		Name: string(Type),
		Description: "Search DuckDuckGo for images and return URLs, thumbnails, and metadata. " +
			"Use when the user wants to find images or inspect visual content.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"query":{"type":"string","description":"The image search query."},
				"max_results":{"type":"integer","minimum":1,"maximum":100,"description":"Number of results to return."},
				"safe_search":{"type":"string","enum":["strict","moderate","off"],"description":"Safe-search filtering level."}
			},
			"required":["query"],
			"additionalProperties":false
		}`),
	}
}

// SearchArgs mirrors the JSON Schema of Definition.
type SearchArgs struct {
	Query      string     `json:"query"`
	MaxResults int        `json:"max_results,omitempty"`
	SafeSearch SafeSearch `json:"safe_search,omitempty"`
}

// Result is a single image hit. Fields mirror DDG's i.js JSON keys
// (aliased to stable names).
type Result struct {
	Title     string `json:"title"`
	Image     string `json:"image"`
	Thumbnail string `json:"thumbnail"`
	URL       string `json:"url"` // hosting page
	Width     int    `json:"width,omitempty"`
	Height    int    `json:"height,omitempty"`
	Source    string `json:"source,omitempty"`
}

// Response is the payload returned to the LLM.
type Response struct {
	Query   string   `json:"query"`
	Results []Result `json:"results"`
}

// Execute runs the two-stage DDG image search and returns the JSON
// string content the LLM will see. Argument parse failures are
// surfaced as {"error": "..."} payloads so the model can recover.
//
// Execute is the legacy interface point and discards the ToolEffect
// side-channel. New call sites should prefer ExecuteWithEffects.
func (t *Tool) Execute(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	content, _, err := t.ExecuteWithEffects(ctx, rawArgs, 1)
	return content, err
}

// ExecuteWithEffects runs the search and returns both the LLM-facing
// JSON content AND a ToolEffect bundle the streaming/non-streaming tool
// loop uses to surface citations + a zs_image_search_call marker
// item to the client. Citations point at the host page URL (matching
// OpenAI's web_search_call convention), not the raw image URL.
//
// startCitationNumber is accepted for interface parity with web_search;
// image search tool result is a JSON grid not a numbered prose list so
// the parameter is currently unused. The footer numbering on the client
// still aligns with the running per-turn count because the tool loop
// advances the counter by len(citations) regardless.
func (t *Tool) ExecuteWithEffects(ctx context.Context, rawArgs json.RawMessage, startCitationNumber int) (string, prototools.ToolEffect, error) {
	_ = startCitationNumber
	var args SearchArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return encodeError("invalid JSON arguments: " + err.Error()), failedMarker(), nil
	}
	if strings.TrimSpace(args.Query) == "" {
		return encodeError("query must be a non-empty string"), failedMarker(), nil
	}
	if args.MaxResults <= 0 {
		args.MaxResults = t.cfg.MaxResults
	}
	if args.MaxResults < MinMaxResults {
		args.MaxResults = MinMaxResults
	}
	if args.MaxResults > MaxMaxResults {
		args.MaxResults = MaxMaxResults
	}
	if args.SafeSearch == "" {
		args.SafeSearch = t.cfg.SafeSearch
	}

	vqd, err := t.fetchVQD(ctx, args.Query)
	if err != nil {
		return encodeError(err.Error()), failedMarker(), nil
	}

	hits, err := t.fetchResults(ctx, args, vqd)
	if err != nil {
		return encodeError(err.Error()), failedMarker(), nil
	}
	if len(hits) > args.MaxResults {
		hits = hits[:args.MaxResults]
	}
	payload, err := json.Marshal(Response{Query: args.Query, Results: hits})
	if err != nil {
		return "", prototools.ToolEffect{}, fmt.Errorf("marshal response: %w", err)
	}
	return string(payload), completedMarker(hits), nil
}

// completedMarker bundles citations + marker for a successful search.
// Citation URL is the host page (Result.URL), not the raw image — this
// matches OpenAI's convention and gives the user a navigable target.
// Title falls back to Source when the explicit title is empty.
func completedMarker(results []Result) prototools.ToolEffect {
	citations := make([]prototools.CitationEffect, 0, len(results))
	for _, r := range results {
		if r.URL == "" {
			continue
		}
		title := r.Title
		if title == "" {
			title = r.Source
		}
		citations = append(citations, prototools.CitationEffect{URL: r.URL, Title: title})
	}
	item, _ := prototools.MarshalMarkerItem(prototools.MarkerTypeImageSearchCall, prototools.NewMarkerCallID(), prototools.MarkerStatusCompleted)
	return prototools.ToolEffect{Citations: citations, CallItem: item}
}

// failedMarker is the imagesearch counterpart for an aborted search.
// Surfaces the failure to the client trace without leaking the error
// reason (which lives in the LLM-facing content payload).
func failedMarker() prototools.ToolEffect {
	item, _ := prototools.MarshalMarkerItem(prototools.MarkerTypeImageSearchCall, prototools.NewMarkerCallID(), prototools.MarkerStatusFailed)
	return prototools.ToolEffect{CallItem: item}
}

// vqdPattern matches the JSON-form `"vqd":"<token>"` and the legacy
// JS-form `vqd='<token>'` the DDG HTML embeds. The token is alnum plus
// a handful of punctuation; we capture greedily but cap the length to
// avoid backtracking on large pages.
var vqdPattern = regexp.MustCompile(`vqd=['"]([^'"]{1,200})['"]`)

func (t *Tool) fetchVQD(ctx context.Context, query string) (string, error) {
	if err := t.cfg.Throttle.Await(ctx); err != nil {
		return "", err
	}
	u, err := url.Parse(t.cfg.BaseURL)
	if err != nil {
		return "", fmt.Errorf("parse base url: %w", err)
	}
	q := u.Query()
	q.Set("q", query)
	u.RawQuery = q.Encode()
	endpoint := u.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", fmt.Errorf("build vqd request: %w", err)
	}
	req.Header = ddg.BuildHeaders()
	// endpoint's ?q= carries the user's query and the body carries result
	// content — keep both out of logs (privacy invariant); log only stage.
	t.log.LogAttrs(ctx, slog.LevelDebug, "image_search request",
		slog.String("stage", "vqd"),
	)
	resp, body, err := ddg.Do(t.client, req)
	if err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "image_search transport error",
			slog.String("stage", "vqd"),
			slog.Any("err", err),
		)
		return "", upstreamRequestErr()
	}
	if resp.StatusCode >= 400 {
		logHTTPErr(ctx, t.log, "image_search http error", "vqd", resp, body)
		return "", upstreamStatusErr(resp.StatusCode)
	}
	m := vqdPattern.FindSubmatch(body)
	if len(m) < 2 {
		t.log.LogAttrs(ctx, slog.LevelWarn, "image_search parse error",
			slog.String("stage", "vqd"),
			slog.Int("body_len", len(body)),
		)
		return "", upstreamUnparseableErr()
	}
	return string(m[1]), nil
}

func (t *Tool) fetchResults(ctx context.Context, args SearchArgs, vqd string) ([]Result, error) {
	if err := t.cfg.Throttle.Await(ctx); err != nil {
		return nil, err
	}
	u, err := url.Parse(t.cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("parse base url: %w", err)
	}
	u.Path = "/i.js"
	q := u.Query()
	q.Set("q", args.Query)
	q.Set("vqd", vqd)
	q.Set("o", "json")
	q.Set("l", "us-en")
	switch args.SafeSearch {
	case SafeSearchStrict:
		q.Set("p", "1")
	case SafeSearchOff:
		q.Set("p", "-2")
	default:
		q.Set("p", "-1")
	}
	u.RawQuery = q.Encode()
	endpoint := u.String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build i.js request: %w", err)
	}
	h := ddg.BuildHeaders()
	h.Set("Accept", "application/json, text/javascript, */*; q=0.01")
	h.Set("X-Requested-With", "XMLHttpRequest")
	h.Set("Referer", strings.TrimRight(t.cfg.BaseURL, "/")+"/")
	req.Header = h
	t.log.LogAttrs(ctx, slog.LevelDebug, "image_search request",
		slog.String("stage", "i.js"),
		slog.Int("vqd_len", len(vqd)),
		slog.String("safe_search", string(args.SafeSearch)),
		slog.Int("max_results", args.MaxResults),
	)
	resp, body, err := ddg.Do(t.client, req)
	if err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "image_search transport error",
			slog.String("stage", "i.js"),
			slog.Any("err", err),
		)
		return nil, upstreamRequestErr()
	}
	if resp.StatusCode >= 400 {
		logHTTPErr(ctx, t.log, "image_search http error", "i.js", resp, body)
		return nil, upstreamStatusErr(resp.StatusCode)
	}
	var payload struct {
		Results []struct {
			Title     string `json:"title"`
			Image     string `json:"image"`
			Thumbnail string `json:"thumbnail"`
			URL       string `json:"url"`
			Width     any    `json:"width"`
			Height    any    `json:"height"`
			Source    string `json:"source"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "image_search parse error",
			slog.String("stage", "i.js"),
			slog.Int("body_len", len(body)),
			slog.Any("err", err),
		)
		return nil, upstreamUnparseableErr()
	}
	out := make([]Result, 0, len(payload.Results))
	for _, r := range payload.Results {
		out = append(out, Result{
			Title:     r.Title,
			Image:     r.Image,
			Thumbnail: r.Thumbnail,
			URL:       r.URL,
			Width:     numeric(r.Width),
			Height:    numeric(r.Height),
			Source:    r.Source,
		})
	}
	return out, nil
}

// numeric coerces any into int for DDG's loosely-typed width/height.
// Handles both float64 (JSON number) and string forms.
func numeric(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case string:
		n, _ := strconv.Atoi(t)
		return n
	default:
		return 0
	}
}

func encodeError(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}

// upstreamStatusErr is the LLM-visible error for a DDG-side HTTP error.
// 403 typically means we tripped DDG's rate-limit / scraper heuristics;
// other 4xx/5xx are upstream problems we can't act on without retries.
// We surface the status code so the model can distinguish "rate limited
// (try later)" from a hard 5xx, but deliberately omit the DDG endpoint
// names ("i.js", "vqd") — those are implementation detail and have a
// way of leaking into the model's user-facing reasoning.
func upstreamStatusErr(status int) error {
	if status == http.StatusForbidden || status == http.StatusTooManyRequests {
		return fmt.Errorf("image search rate-limited or blocked by upstream (HTTP %d)", status)
	}
	return fmt.Errorf("image search upstream returned HTTP %d", status)
}

// upstreamRequestErr is the LLM-visible error for a transport-layer
// failure (DNS, dial, timeout). The underlying error wraps the full
// DDG URL via *url.Error.Error(), which leaks internal endpoint names
// into the model's reasoning — so we keep the wire-visible message
// generic. The actual transport error is logged operator-side.
func upstreamRequestErr() error {
	return fmt.Errorf("image search upstream transport failure")
}

func upstreamUnparseableErr() error {
	return fmt.Errorf("image search upstream returned an unparseable response")
}

// logHTTPErr emits the operator-side warn for a DDG non-2xx response.
// Skips slog.Group when no curated headers are present so the log
// line doesn't carry an empty `headers={}` group.
func logHTTPErr(ctx context.Context, log *slog.Logger, msg, stage string, resp *http.Response, body []byte) {
	attrs := []slog.Attr{
		slog.String("stage", stage),
		slog.Int("status", resp.StatusCode),
		slog.Int("body_len", len(body)),
	}
	if hdr := ddg.ResponseHeaderAttrs(resp.Header); len(hdr) > 0 {
		attrs = append(attrs, slog.Group("headers", hdr...))
	}
	log.LogAttrs(ctx, slog.LevelWarn, msg, attrs...)
}
