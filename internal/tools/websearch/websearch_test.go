/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package websearch

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/tools/ddg"
)

const sampleHTML = `
<html><body>
  <div class="result">
    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Ffirst">First Result Title</a>
    <a class="result__snippet">First snippet text</a>
  </div>
  <div class="result">
    <a class="result__a" href="https://direct.example.org/page">Direct Link</a>
    <a class="result__snippet">Direct snippet</a>
  </div>
  <div class="result">
    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Ffirst">Duplicate of First</a>
    <a class="result__snippet">should be deduped</a>
  </div>
  <div class="result">
    <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fthird">Third</a>
    <a class="result__snippet">third snippet</a>
  </div>
</body></html>`

func newTestTool(t *testing.T, handler http.Handler) (*Tool, *httptest.Server) {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	tool := New(Config{
		MaxResults: 5,
		Timeout:    2 * time.Second,
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
		// Fresh throttle so package-level defaults don't cause cross-test interference.
		Throttle: &ddg.Throttle{},
	})
	return tool, srv
}

func TestWebSearch_ParsesResultsAndDedupes(t *testing.T) {
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if q := r.URL.Query().Get("q"); q != "algorand" {
			t.Fatalf("query param = %q", q)
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(sampleHTML))
	}))

	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"algorand"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, `Web search results for: "algorand"`) {
		t.Fatalf("missing header in content:\n%s", got)
	}
	for _, marker := range []string{"[1]", "[2]", "[3]"} {
		if !strings.Contains(got, marker) {
			t.Fatalf("missing marker %q in content:\n%s", marker, got)
		}
	}
	if strings.Contains(got, "[4]") {
		t.Fatalf("unexpected [4] marker (only 3 results after dedupe):\n%s", got)
	}
	for _, want := range []string{
		"https://example.com/first",
		"https://direct.example.org/page",
		"https://example.com/third",
		"First Result",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in content:\n%s", want, got)
		}
	}
}

func TestWebSearch_MaxResultsClamp(t *testing.T) {
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sampleHTML))
	}))
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"x","max_results":2}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, "[1]") || !strings.Contains(got, "[2]") {
		t.Fatalf("expected [1] and [2] markers, got:\n%s", got)
	}
	if strings.Contains(got, "[3]") {
		t.Fatalf("expected only 2 results (no [3] marker), got:\n%s", got)
	}
}

func TestWebSearch_SafeSearchParam(t *testing.T) {
	cases := map[string]string{
		"strict":   "1",
		"off":      "-2",
		"moderate": "-1",
	}
	for in, want := range cases {
		t.Run(in, func(t *testing.T) {
			var captured string
			tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				captured = r.URL.Query().Get("kp")
				_, _ = w.Write([]byte(sampleHTML))
			}))
			payload := fmt.Sprintf(`{"query":"x","safe_search":"%s"}`, in)
			_, err := tool.Execute(context.Background(), json.RawMessage(payload))
			if err != nil {
				t.Fatalf("execute: %v", err)
			}
			if captured != want {
				t.Fatalf("kp = %q, want %q", captured, want)
			}
		})
	}
}

func TestWebSearch_PageOffset(t *testing.T) {
	var captured string
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		captured = r.URL.Query().Get("s")
		_, _ = w.Write([]byte(sampleHTML))
	}))
	_, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"x","max_results":10,"page":3}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if captured != "20" {
		t.Fatalf("s = %q, want 20", captured)
	}
}

func TestWebSearch_Error403Surfaces(t *testing.T) {
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"x"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, `"error"`) {
		t.Fatalf("expected error payload, got %q", got)
	}
	if !strings.Contains(got, "403") {
		t.Fatalf("expected 403 in payload, got %q", got)
	}
}

// TestWebSearch_TransportErrorHidesUpstreamURL guards the regression
// where wrapping the underlying *url.Error with %w echoed the full DDG
// endpoint URL into LLM-visible content. We point the tool at a closed
// listener so the request fails at dial-time; the wire-visible error
// must not carry the URL or DDG-internal terminology.
func TestWebSearch_TransportErrorHidesUpstreamURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // close so the next request fails at dial-time
	tool := New(Config{
		MaxResults: 5,
		Timeout:    1 * time.Second,
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
		Throttle:   &ddg.Throttle{},
	})
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"x"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, "transport failure") {
		t.Fatalf("expected transport-failure error, got %q", got)
	}
	for _, leak := range []string{"127.0.0.1", srv.URL, "duckduckgo.com", "html.duckduckgo"} {
		if strings.Contains(got, leak) {
			t.Fatalf("LLM-visible content leaks %q: %s", leak, got)
		}
	}
}

func TestWebSearch_EmptyQueryErrors(t *testing.T) {
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatalf("handler should not be reached")
	}))
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":""}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, "non-empty") {
		t.Fatalf("expected non-empty error, got %q", got)
	}
}

func TestWebSearch_ThrottleAppliedBetweenCalls(t *testing.T) {
	calls := 0
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(sampleHTML))
	}))
	// Override throttle's MinRequestInterval behavior via a pre-rewound lastAt.
	tool.cfg.Throttle = &ddg.Throttle{}
	// First call populates lastAt.
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"a"}`)); err != nil {
		t.Fatalf("first: %v", err)
	}
	start := time.Now()
	if _, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"b"}`)); err != nil {
		t.Fatalf("second: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed < ddg.MinRequestInterval-250*time.Millisecond {
		t.Fatalf("expected throttle to gate the second call; elapsed=%s", elapsed)
	}
	if calls != 2 {
		t.Fatalf("expected 2 backend calls, got %d", calls)
	}
}

func TestWebSearch_ExecuteWithEffects_CitationsAndMarker(t *testing.T) {
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(sampleHTML))
	}))
	content, eff, err := tool.ExecuteWithEffects(context.Background(), json.RawMessage(`{"query":"algorand"}`), 1)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(content, `Web search results for: "algorand"`) {
		t.Fatalf("missing header:\n%s", content)
	}
	for i, c := range eff.Citations {
		marker := fmt.Sprintf("[%d]", i+1)
		if !strings.Contains(content, marker) {
			t.Fatalf("missing %s marker:\n%s", marker, content)
		}
		if c.URL != "" && !strings.Contains(content, c.URL) {
			t.Fatalf("citation[%d] URL %q missing from content", i, c.URL)
		}
		if c.Title != "" && !strings.Contains(content, c.Title) {
			t.Fatalf("citation[%d] Title %q missing from content", i, c.Title)
		}
	}
	var marker struct {
		Type   string `json:"type"`
		ID     string `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(eff.CallItem, &marker); err != nil {
		t.Fatalf("unmarshal marker: %v — %s", err, eff.CallItem)
	}
	if marker.Type != "zs_web_search_call" || marker.Status != "completed" || !strings.HasPrefix(marker.ID, "hycall_") {
		t.Fatalf("bad marker: %+v", marker)
	}
}

func TestWebSearch_ExecuteWithEffects_FailedMarkerOnError(t *testing.T) {
	// No HTTP server — empty BaseURL forces a request error path; but
	// New defaults BaseURL, so use a server that returns 500 to trip the
	// >=400 branch.
	tool, _ := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	content, eff, err := tool.ExecuteWithEffects(context.Background(), json.RawMessage(`{"query":"x"}`), 1)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(content, `"error"`) {
		t.Fatalf("expected error content, got %s", content)
	}
	var marker struct {
		Status string `json:"status"`
		Type   string `json:"type"`
	}
	if err := json.Unmarshal(eff.CallItem, &marker); err != nil {
		t.Fatalf("unmarshal marker: %v", err)
	}
	if marker.Status != "failed" || marker.Type != "zs_web_search_call" {
		t.Fatalf("expected failed marker, got %+v", marker)
	}
	if len(eff.Citations) != 0 {
		t.Fatalf("expected no citations on failure, got %+v", eff.Citations)
	}
}

func TestRenderToolResultMarkdown(t *testing.T) {
	results := []Result{
		{Title: "First", URL: "https://a.example", Snippet: "snippet a"},
		{Title: "Second", URL: "https://b.example", Snippet: "snippet b"},
		{Title: "Third", URL: "https://c.example"},
	}

	t.Run("default offset", func(t *testing.T) {
		got := renderToolResultMarkdown("algorand", results, 1)
		for i, want := range []string{"[1] First", "[2] Second", "[3] Third"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q (i=%d):\n%s", want, i, got)
			}
		}
		if !strings.Contains(got, "snippet a") || !strings.Contains(got, "snippet b") {
			t.Fatalf("missing snippets:\n%s", got)
		}
		if !strings.Contains(got, "Web search results for: \"algorand\"") {
			t.Fatalf("missing query header:\n%s", got)
		}
		// Citation instruction references the start number.
		if !strings.Contains(got, "[1]") {
			t.Fatalf("expected citation instruction referencing [1]:\n%s", got)
		}
	})

	t.Run("offset start", func(t *testing.T) {
		got := renderToolResultMarkdown("q", results, 8)
		for i, want := range []string{"[8] First", "[9] Second", "[10] Third"} {
			if !strings.Contains(got, want) {
				t.Fatalf("missing %q (i=%d):\n%s", want, i, got)
			}
		}
		if strings.Contains(got, "[1] First") {
			t.Fatalf("did not expect [1] when offset is 8:\n%s", got)
		}
	})

	t.Run("zero offset coerced to 1", func(t *testing.T) {
		got := renderToolResultMarkdown("q", results[:1], 0)
		if !strings.Contains(got, "[1] First") {
			t.Fatalf("expected [1] for zero offset:\n%s", got)
		}
	})

	t.Run("empty results", func(t *testing.T) {
		got := renderToolResultMarkdown("q", nil, 1)
		if !strings.Contains(got, "No results.") {
			t.Fatalf("expected 'No results.' marker:\n%s", got)
		}
	})
}

func TestExtractTargetURL_Cases(t *testing.T) {
	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"//duckduckgo.com/l/?uddg=" + url.QueryEscape("https://x.com/a"), "https://x.com/a", true},
		{"https://example.org/page", "https://example.org/page", true},
		{"/relative/path", "", false},
		{"javascript:alert(1)", "", false},
	}
	for _, c := range cases {
		got, ok := extractTargetURL(c.in)
		if ok != c.ok {
			t.Fatalf("extract(%q) ok=%v, want %v", c.in, ok, c.ok)
		}
		if got != c.want {
			t.Fatalf("extract(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
