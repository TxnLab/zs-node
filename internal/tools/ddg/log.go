/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ddg

import (
	"log/slog"
	"net/http"
	"strings"
)

// ErrBodyPreviewBytes caps how much of a DDG error response body we
// echo into operator logs. 256 bytes is enough to recognize the "we've
// detected unusual traffic" page without flooding logs on a 5xx that
// echoes a stack trace.
const ErrBodyPreviewBytes = 256

// ResponseHeaderAttrs returns the slog attrs we surface for a DDG
// error response. We avoid logging Set-Cookie values (only presence)
// and only echo headers that materially help diagnose a 403 / 5xx.
//
// Returns nil when no relevant headers are present so callers can skip
// emitting an empty slog.Group instead of logging `headers={}` noise.
func ResponseHeaderAttrs(h http.Header) []any {
	var attrs []any
	if v := h.Get("Retry-After"); v != "" {
		attrs = append(attrs, slog.String("retry_after", v))
	}
	if v := h.Get("Server"); v != "" {
		attrs = append(attrs, slog.String("server", v))
	}
	if v := h.Get("Content-Type"); v != "" {
		attrs = append(attrs, slog.String("content_type", v))
	}
	if cookies := h.Values("Set-Cookie"); len(cookies) > 0 {
		attrs = append(attrs, slog.Int("set_cookie_count", len(cookies)))
	}
	for k, v := range h {
		if strings.HasPrefix(strings.ToLower(k), "x-ratelimit-") && len(v) > 0 {
			attrs = append(attrs, slog.String(strings.ToLower(k), v[0]))
		}
	}
	return attrs
}

// BodyPreview returns up to ErrBodyPreviewBytes of body for log output,
// marking truncation. DDG's 403 page is small HTML; bigger bodies are
// almost always not useful to log in full.
func BodyPreview(body []byte) string {
	if len(body) <= ErrBodyPreviewBytes {
		return string(body)
	}
	return string(body[:ErrBodyPreviewBytes]) + "...(truncated)"
}
