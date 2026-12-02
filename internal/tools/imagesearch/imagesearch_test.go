/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package imagesearch

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/tools/ddg"
)

const sampleHTML = `<html><head><script>var x=vqd="3-12345xyz";</script></head><body></body></html>`

const sampleJSON = `{
  "results":[
    {"title":"Pic 1","image":"https://img.example.com/1.png","thumbnail":"https://t.example.com/1.png","url":"https://src.example.com/1","width":1024,"height":768,"source":"Bing"},
    {"title":"Pic 2","image":"https://img.example.com/2.png","thumbnail":"https://t.example.com/2.png","url":"https://src.example.com/2","width":"800","height":"600","source":"Google"}
  ]
}`

func newTestTool(t *testing.T, handler http.Handler) *Tool {
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return New(Config{
		MaxResults: 5,
		Timeout:    2 * time.Second,
		HTTPClient: srv.Client(),
		BaseURL:    srv.URL,
		Throttle:   &ddg.Throttle{},
	})
}

func TestImageSearch_TwoStageHappyPath(t *testing.T) {
	var htmlCalls, jsonCalls int
	tool := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/" || r.URL.Path == "":
			htmlCalls++
			if q := r.URL.Query().Get("q"); q != "cats" {
				t.Fatalf("vqd query = %q", q)
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(sampleHTML))
		case r.URL.Path == "/i.js":
			jsonCalls++
			if v := r.URL.Query().Get("vqd"); v != "3-12345xyz" {
				t.Fatalf("vqd = %q", v)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(sampleJSON))
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))

	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"cats"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(got), &resp); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, got)
	}
	if resp.Query != "cats" {
		t.Fatalf("query = %q", resp.Query)
	}
	if len(resp.Results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(resp.Results))
	}
	if resp.Results[0].Width != 1024 || resp.Results[1].Width != 800 {
		t.Fatalf("widths not coerced correctly: %+v", resp.Results)
	}
	if htmlCalls != 1 || jsonCalls != 1 {
		t.Fatalf("expected one html + one json call, got %d/%d", htmlCalls, jsonCalls)
	}
}

func TestImageSearch_MalformedVQDFailsGracefully(t *testing.T) {
	// When DDG's HTML body lacks a vqd token, the LLM-visible error
	// must avoid DDG-internal terms ("vqd", "i.js") — those leaked into
	// model reasoning previously. The wire-visible string is now
	// generic; the operator-side slog still records stage="vqd".
	tool := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/i.js" {
			t.Fatalf("i.js should not be called when vqd fails")
		}
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>no vqd here</html>"))
	}))
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"query":"x"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(got, "unparseable response") {
		t.Fatalf("expected unparseable-response error, got %q", got)
	}
	if strings.Contains(got, "vqd") || strings.Contains(got, "i.js") {
		t.Fatalf("error must not leak DDG terminology, got %q", got)
	}
}

func TestImageSearch_ExecuteWithEffects_CitationsAndMarker(t *testing.T) {
	tool := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(sampleHTML))
		case "/i.js":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(sampleJSON))
		}
	}))
	content, eff, err := tool.ExecuteWithEffects(context.Background(), json.RawMessage(`{"query":"cats"}`), 1)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var resp Response
	if err := json.Unmarshal([]byte(content), &resp); err != nil {
		t.Fatalf("unmarshal content: %v", err)
	}
	if len(eff.Citations) != 2 {
		t.Fatalf("expected 2 citations, got %d", len(eff.Citations))
	}
	// Citations point at the host page URL, not the raw image.
	if eff.Citations[0].URL != "https://src.example.com/1" {
		t.Fatalf("expected host URL, got %q", eff.Citations[0].URL)
	}
	if eff.Citations[0].Title != "Pic 1" {
		t.Fatalf("bad title: %q", eff.Citations[0].Title)
	}
	var marker struct {
		Type   string `json:"type"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal(eff.CallItem, &marker); err != nil {
		t.Fatalf("unmarshal marker: %v", err)
	}
	if marker.Type != "zs_image_search_call" || marker.Status != "completed" {
		t.Fatalf("bad marker: %+v", marker)
	}
}

func TestImageSearch_ExecuteWithEffects_FailedMarkerOnVQDError(t *testing.T) {
	tool := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>no vqd here</html>"))
	}))
	content, eff, err := tool.ExecuteWithEffects(context.Background(), json.RawMessage(`{"query":"x"}`), 1)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if !strings.Contains(content, "unparseable response") {
		t.Fatalf("expected unparseable-response error in content, got %q", content)
	}
	if strings.Contains(content, "vqd") || strings.Contains(content, "i.js") {
		t.Fatalf("error must not leak DDG terminology, got %q", content)
	}
	var marker struct {
		Status string `json:"status"`
	}
	_ = json.Unmarshal(eff.CallItem, &marker)
	if marker.Status != "failed" {
		t.Fatalf("expected failed marker, got status=%q", marker.Status)
	}
	if len(eff.Citations) != 0 {
		t.Fatalf("expected no citations on failure")
	}
}

// TestImageSearch_TransportErrorHidesUpstreamURL guards against the
// regression where wrapping the underlying *url.Error with %w echoed
// the full DDG endpoint URL into LLM-visible content. We point the
// tool at a closed listener so the request fails at the transport
// layer; the wire-visible error must not carry the URL.
func TestImageSearch_TransportErrorHidesUpstreamURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Close() // immediately close so any request fails at dial-time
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
	for _, leak := range []string{"127.0.0.1", srv.URL, "i.js", "vqd"} {
		if strings.Contains(got, leak) {
			t.Fatalf("LLM-visible content leaks %q: %s", leak, got)
		}
	}
}

func TestImageSearch_EmptyQueryErrors(t *testing.T) {
	tool := newTestTool(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
