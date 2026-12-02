/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ddg

import (
	"net/http"
	"strings"
	"testing"
)

func TestResponseHeaderAttrs_EmptyWhenNothingMatches(t *testing.T) {
	h := http.Header{
		"X-Trace-Id": []string{"abc"}, // not in the curated list
	}
	if got := ResponseHeaderAttrs(h); got != nil {
		t.Fatalf("expected nil, got %v", got)
	}
}

func TestResponseHeaderAttrs_PicksCuratedHeaders(t *testing.T) {
	h := http.Header{
		"Retry-After":      []string{"30"},
		"Server":           []string{"nginx"},
		"Content-Type":     []string{"text/html"},
		"X-Ratelimit-Left": []string{"0"},
	}
	h.Add("Set-Cookie", "a=1")
	h.Add("Set-Cookie", "b=2")
	attrs := ResponseHeaderAttrs(h)
	if len(attrs) == 0 {
		t.Fatalf("expected non-empty attrs")
	}
	// Set-Cookie values must NOT be logged — only the count.
	for _, a := range attrs {
		if s, ok := a.(interface{ String() string }); ok {
			if strings.Contains(s.String(), "a=1") || strings.Contains(s.String(), "b=2") {
				t.Fatalf("Set-Cookie value leaked into attrs: %v", a)
			}
		}
	}
}

func TestBodyPreview_TruncatesAtCap(t *testing.T) {
	long := strings.Repeat("x", ErrBodyPreviewBytes+50)
	got := BodyPreview([]byte(long))
	if !strings.HasSuffix(got, "...(truncated)") {
		t.Fatalf("expected truncation marker, got %q", got[len(got)-32:])
	}
	if len(got) <= ErrBodyPreviewBytes {
		t.Fatalf("preview shorter than cap: len=%d", len(got))
	}
}

func TestBodyPreview_ShortBodiesPassThrough(t *testing.T) {
	short := []byte("only a sentence")
	if got := BodyPreview(short); got != string(short) {
		t.Fatalf("got %q, want %q", got, short)
	}
}
