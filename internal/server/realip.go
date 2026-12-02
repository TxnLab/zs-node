/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"net"
	"net/http"
	"strings"
)

// realClientIP returns the best-guess client IP for r, honoring the
// standard proxy headers when present and falling back to the TCP peer
// address otherwise. Order, highest priority first:
//
//  1. CF-Connecting-IP (Cloudflare; cannot be spoofed by the client
//     when CF terminates).
//  2. X-Real-IP (most reverse proxies, including nginx).
//  3. X-Forwarded-For (rightmost entry — the last hop the trusted proxy
//     added; entries to the left are user-supplied and untrusted).
//  4. r.RemoteAddr (TCP peer; correct when the node is directly
//     exposed without a proxy).
//
// Returns an empty string only if no source yields a parseable IP. The
// returned value has any port stripped and IPv6 brackets removed, so
// it is suitable as a rate-limit key.
//
// Header trust is unconditional. The two realistic deployments are
// (a) behind a cloud LB / Cloudflare, where the proxy normalizes these
// headers, and (b) direct, where no client sends them. Per-IP rate
// limiting is best-effort against a determined attacker — IPv6 makes
// IP rotation effectively free — so the marginal risk of trusting
// headers on a directly-exposed node doesn't justify an opt-in toggle
// that silently breaks per-IP limiting in case (a) until an operator
// finds it.
func realClientIP(r *http.Request) string {
	if v := r.Header.Get("CF-Connecting-IP"); v != "" {
		if ip := normalizeIP(v); ip != "" {
			return ip
		}
	}
	if v := r.Header.Get("X-Real-IP"); v != "" {
		if ip := normalizeIP(v); ip != "" {
			return ip
		}
	}
	if v := r.Header.Get("X-Forwarded-For"); v != "" {
		// Rightmost is the last hop the trusted proxy added; entries
		// further left were client-supplied and may be spoofed.
		parts := strings.Split(v, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if ip := normalizeIP(strings.TrimSpace(parts[i])); ip != "" {
				return ip
			}
		}
	}
	return normalizeIP(r.RemoteAddr)
}

// normalizeIP strips an optional port and IPv6 brackets, returning an
// empty string on unparseable input.
func normalizeIP(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	// Try host:port first. SplitHostPort accepts bracketed IPv6.
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	} else {
		// Bare IPv6 may still be wrapped in brackets.
		v = strings.TrimPrefix(v, "[")
		v = strings.TrimSuffix(v, "]")
	}
	if ip := net.ParseIP(v); ip != nil {
		return ip.String()
	}
	return ""
}
