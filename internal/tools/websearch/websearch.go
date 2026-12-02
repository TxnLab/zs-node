/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package websearch implements the zs_web_search built-in tool on
// top of DuckDuckGo's HTML search endpoint. The implementation is a Go
// port of a TypeScript reference implementation (ddg-search.ts) — selectors, UA
// rotation, and the /l/?uddg= redirect-unwrapping logic are preserved.
package websearch

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/tools/ddg"
)

// Type is the hayai wire type this tool advertises.
const Type prototools.BuiltinToolType = "zs_web_search"

// Defaults that apply when a config entry omits a value. These match
// the TS reference so results stay interchangeable with the previous
// LM-Studio prototype.
const (
	DefaultMaxResults = 10
	MinPageSize       = 1
	MaxPageSize       = 25
	DefaultSafeSearch = SafeSearchModerate
	DefaultTimeout    = 15 * time.Second
)

// SafeSearch is the filter level forwarded to DDG as the `kp` query
// param. Strict=1, Moderate=-1 (DDG default), Off=-2.
type SafeSearch string

const (
	SafeSearchStrict   SafeSearch = "strict"
	SafeSearchModerate SafeSearch = "moderate"
	SafeSearchOff      SafeSearch = "off"
)

// Config holds the per-instance knobs the node operator can tune from
// node config. Zero values are replaced with package defaults by New.
type Config struct {
	MaxResults int
	SafeSearch SafeSearch
	Timeout    time.Duration

	// HTTPClient is overridable in tests; production uses a freshly
	// constructed client with the configured timeout. Nil → created
	// from Timeout.
	HTTPClient *http.Client

	// BaseURL is overridable in tests. Empty → DDG's production URL.
	BaseURL string

	// Throttle is overridable in tests; production uses the package
	// default so the 2s floor applies across all DDG tools.
	Throttle *ddg.Throttle

	// Logger receives operator-side diagnostics for DDG calls. Nil →
	// slog.Default(). Production gets the node's structured logger via
	// the registry constructor.
	Logger *slog.Logger
}

// Tool implements tools.Tool on top of a Config.
type Tool struct {
	cfg    Config
	client *http.Client
	log    *slog.Logger
}

// New returns a Tool wired with the given Config, applying defaults for
// any zero values.
func New(cfg Config) *Tool {
	if cfg.MaxResults <= 0 {
		cfg.MaxResults = DefaultMaxResults
	}
	if cfg.MaxResults < MinPageSize {
		cfg.MaxResults = MinPageSize
	}
	if cfg.MaxResults > MaxPageSize {
		cfg.MaxResults = MaxPageSize
	}
	if cfg.SafeSearch == "" {
		cfg.SafeSearch = DefaultSafeSearch
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.BaseURL == "" {
		cfg.BaseURL = "https://html.duckduckgo.com/html/"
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

// Type reports the hayai wire type.
func (t *Tool) Type() prototools.BuiltinToolType { return Type }

// Definition returns the BuiltinToolDef the node advertises on
// /v1/zs/details.
func (t *Tool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type: Type,
		Name: string(Type),
		Description: "Search the web via DuckDuckGo and return a numbered list of results. " +
			"Use for current information, recent events, or anything outside training-data knowledge. " +
			"When you use information from a result in your reply, cite it with the corresponding `[N]` marker " +
			"from the tool output, placed immediately after the relevant claim.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"query":{"type":"string","description":"The search query. Concise; 1-8 keywords usually works best."},
				"max_results":{"type":"integer","minimum":1,"maximum":25,"description":"Number of results to return."},
				"page":{"type":"integer","minimum":1,"description":"1-indexed page number for pagination."},
				"safe_search":{"type":"string","enum":["strict","moderate","off"],"description":"Safe-search filtering level."}
			},
			"required":["query"],
			"additionalProperties":false
		}`),
	}
}

// SearchArgs is the shape Execute parses from the LLM's arguments JSON.
// Field names match the JSON Schema above.
type SearchArgs struct {
	Query      string     `json:"query"`
	MaxResults int        `json:"max_results,omitempty"`
	Page       int        `json:"page,omitempty"`
	SafeSearch SafeSearch `json:"safe_search,omitempty"`
}

// Result is a single search hit.
type Result struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
}

// renderToolResultMarkdown formats search results as the LLM-facing
// tool-output string. The numbered "[N] Title — URL — snippet" shape
// is the prompt-engineering hook for inline `[N]` citations: by giving
// the model a literal marker number for each source, the model copies
// that marker into its reply at the point of citation. The TUI then
// renders inline markers naturally (the model wrote them) and the
// footer "Sources" list lines up by arrival order.
//
// startCitationNumber threads cumulative numbering across multiple
// hayai tool calls in one turn (executeBuiltinCalls advances it by the
// returned citation count after each call), so a second search call
// renders [4][5][6]... rather than restarting at [1] and producing
// duplicates the model can't disambiguate.
func renderToolResultMarkdown(query string, results []Result, startCitationNumber int) string {
	if startCitationNumber < 1 {
		startCitationNumber = 1
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Web search results for: %q\n\n", query)
	if len(results) == 0 {
		b.WriteString("No results.\n")
		return b.String()
	}
	b.WriteString("When you use a fact from one of these sources in your reply, cite it with the matching `[N]` marker (e.g. `[")
	fmt.Fprintf(&b, "%d", startCitationNumber)
	b.WriteString("]`) immediately after the claim. Use only the numbers shown below.\n\n")
	for i, r := range results {
		n := startCitationNumber + i
		fmt.Fprintf(&b, "[%d] %s\n%s\n", n, r.Title, r.URL)
		if r.Snippet != "" {
			fmt.Fprintf(&b, "%s\n", r.Snippet)
		}
		b.WriteString("\n")
	}
	return b.String()
}

// Execute runs the search and returns the LLM-facing markdown content.
// Argument parse failures return a {"error": "..."} payload rather
// than a Go error, so the LLM can recover on the next turn.
//
// Execute is the legacy interface point — it discards the ToolEffect
// side-channel and starts citation numbering at [1]. New call sites
// should prefer ExecuteWithEffects so citation/marker metadata flows
// through to the client and so cross-call numbering stays consistent.
func (t *Tool) Execute(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	content, _, err := t.ExecuteWithEffects(ctx, rawArgs, 1)
	return content, err
}

// ExecuteWithEffects runs the search and returns both the LLM-facing
// numbered-markdown content AND a ToolEffect bundle the streaming/non-
// streaming tool loop uses to surface citations + a
// zs_web_search_call marker item to the client. The marker carries
// no query/results — only type, id, and status — matching OpenAI's
// web_search_call convention.
//
// startCitationNumber is the 1-based index for the FIRST result in this
// call's output. The tool loop advances it by len(citations) after each
// call so multiple searches in one turn render contiguous [N] markers
// the model can cite without collision.
func (t *Tool) ExecuteWithEffects(ctx context.Context, rawArgs json.RawMessage, startCitationNumber int) (string, prototools.ToolEffect, error) {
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
	if args.MaxResults < MinPageSize {
		args.MaxResults = MinPageSize
	}
	if args.MaxResults > MaxPageSize {
		args.MaxResults = MaxPageSize
	}
	if args.Page < 1 {
		args.Page = 1
	}
	if args.SafeSearch == "" {
		args.SafeSearch = t.cfg.SafeSearch
	}

	if err := t.cfg.Throttle.Await(ctx); err != nil {
		return "", prototools.ToolEffect{}, err
	}

	endpoint := buildURL(t.cfg.BaseURL, args)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", prototools.ToolEffect{}, fmt.Errorf("build request: %w", err)
	}
	req.Header = ddg.BuildHeaders()

	// The query lives in endpoint's ?q= parameter and the response body
	// holds result content — neither may reach logs, so log only the
	// stage and non-content request knobs here (privacy invariant).
	t.log.LogAttrs(ctx, slog.LevelDebug, "web_search request",
		slog.String("stage", "html"),
		slog.String("safe_search", string(args.SafeSearch)),
		slog.Int("max_results", args.MaxResults),
		slog.Int("page", args.Page),
	)
	resp, body, err := ddg.Do(t.client, req)
	if err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "web_search transport error",
			slog.String("stage", "html"),
			slog.Any("err", err),
		)
		return encodeError(upstreamRequestErr().Error()), failedMarker(), nil
	}
	if resp.StatusCode >= 400 {
		logHTTPErr(ctx, t.log, "web_search http error", "html", resp, body)
		return encodeError(upstreamStatusErr(resp.StatusCode).Error()), failedMarker(), nil
	}

	results, err := parseResults(body, args.MaxResults)
	if err != nil {
		t.log.LogAttrs(ctx, slog.LevelWarn, "web_search parse error",
			slog.String("stage", "html"),
			slog.Int("body_len", len(body)),
			slog.Any("err", err),
		)
		return encodeError(upstreamUnparseableErr().Error()), failedMarker(), nil
	}
	return renderToolResultMarkdown(args.Query, results, startCitationNumber), completedMarker(results), nil
}

// completedMarker bundles the citations + marker item for a successful
// search. Each result becomes one url_citation; the marker carries no
// query or result detail.
func completedMarker(results []Result) prototools.ToolEffect {
	citations := make([]prototools.CitationEffect, 0, len(results))
	for _, r := range results {
		citations = append(citations, prototools.CitationEffect{URL: r.URL, Title: r.Title})
	}
	item, _ := prototools.MarshalMarkerItem(prototools.MarkerTypeWebSearchCall, prototools.NewMarkerCallID(), prototools.MarkerStatusCompleted)
	return prototools.ToolEffect{Citations: citations, CallItem: item}
}

// failedMarker returns an effect with only a status=failed marker — no
// citations. Surfaces the failure to the client trace without leaking
// the error reason (which is already in the LLM-facing content payload).
func failedMarker() prototools.ToolEffect {
	item, _ := prototools.MarshalMarkerItem(prototools.MarkerTypeWebSearchCall, prototools.NewMarkerCallID(), prototools.MarkerStatusFailed)
	return prototools.ToolEffect{CallItem: item}
}

func buildURL(base string, args SearchArgs) string {
	u, err := url.Parse(base)
	if err != nil {
		return base
	}
	q := u.Query()
	q.Set("q", args.Query)
	switch args.SafeSearch {
	case SafeSearchStrict:
		q.Set("kp", "1")
	case SafeSearchOff:
		q.Set("kp", "-2")
	case SafeSearchModerate:
		// DDG's moderate is the default; setting kp=-1 is harmless
		// and keeps the URL self-documenting.
		q.Set("kp", "-1")
	}
	if args.Page > 1 {
		q.Set("s", strconv.Itoa(args.MaxResults*(args.Page-1)))
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// parseResults extracts the first `max` results from a DDG HTML body.
// Mirrors the TS reference's selectors and `/l/?uddg=` unwrap logic.
func parseResults(html []byte, max int) ([]Result, error) {
	doc, err := goquery.NewDocumentFromReader(strings.NewReader(string(html)))
	if err != nil {
		return nil, fmt.Errorf("parse html: %w", err)
	}
	out := make([]Result, 0, max)
	seen := map[string]struct{}{}
	doc.Find(".result").EachWithBreak(func(_ int, s *goquery.Selection) bool {
		if len(out) >= max {
			return false
		}
		a := s.Find("a.result__a").First()
		href, ok := a.Attr("href")
		if !ok {
			return true
		}
		target, ok := extractTargetURL(href)
		if !ok {
			return true
		}
		if _, dup := seen[target]; dup {
			return true
		}
		title := strings.TrimSpace(collapseWS(a.Text()))
		if title == "" {
			return true
		}
		snippet := strings.TrimSpace(collapseWS(s.Find(".result__snippet").First().Text()))
		seen[target] = struct{}{}
		out = append(out, Result{Title: title, URL: target, Snippet: snippet})
		return true
	})
	return out, nil
}

// extractTargetURL decodes DDG's `/l/?uddg=<encoded>` redirect wrapper
// and passes direct http(s) links through. Relative paths that don't
// match the redirect wrapper, and non-http(s) schemes, return ok=false.
func extractTargetURL(href string) (string, bool) {
	raw := href
	if strings.HasPrefix(raw, "//") {
		raw = "https:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	// DDG's redirect wrapper: /l/?uddg=<encoded>. Resolve against the
	// DDG origin so a relative `/l/?uddg=` href decodes. We only do the
	// resolve for this specific shape — a bare `/other/path` must fail
	// because it's almost always a DDG internal link.
	if u.Scheme == "" && u.Host == "" && strings.HasPrefix(u.Path, "/l/") {
		base, _ := url.Parse("https://duckduckgo.com")
		u = base.ResolveReference(u)
	}
	if strings.HasSuffix(u.Hostname(), "duckduckgo.com") && u.Path == "/l/" {
		uddg := u.Query().Get("uddg")
		if uddg == "" {
			return "", false
		}
		decoded, err := url.QueryUnescape(uddg)
		if err != nil {
			return "", false
		}
		return decoded, true
	}
	if u.Scheme == "http" || u.Scheme == "https" {
		if u.Host == "" {
			return "", false
		}
		return u.String(), true
	}
	return "", false
}

func collapseWS(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func encodeError(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}

// upstreamStatusErr is the LLM-visible error for a DDG-side HTTP error.
// Same logic as imagesearch.upstreamStatusErr — surface the status code
// so the model can distinguish rate-limits from hard 5xx, but avoid
// DDG-internal terminology.
func upstreamStatusErr(status int) error {
	if status == http.StatusForbidden || status == http.StatusTooManyRequests {
		return fmt.Errorf("web search rate-limited or blocked by upstream (HTTP %d)", status)
	}
	return fmt.Errorf("web search upstream returned HTTP %d", status)
}

// upstreamRequestErr is the LLM-visible error for a transport-layer
// failure. Drops the underlying err on purpose — *url.Error.Error()
// echoes the full DDG endpoint URL, which leaks internal terminology
// into the model's user-facing reasoning. Operator-side logs receive
// the original err so debuggability is preserved.
func upstreamRequestErr() error {
	return fmt.Errorf("web search upstream transport failure")
}

func upstreamUnparseableErr() error {
	return fmt.Errorf("web search upstream returned an unparseable response")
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
