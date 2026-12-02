/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package ddg contains primitives shared between the web_search and
// image_search DuckDuckGo-backed tools: a request throttle, a rotating
// user-agent pool, browser-looking request headers, and a helper that
// handles gzip + brotli response decompression.
//
// DDG rate-limits aggressive scrapers; the 2s minimum interval here
// matches the reference TypeScript implementation (ddg-search.ts) and
// keeps our tools under the
// threshold where DDG starts returning 403s.
package ddg

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
)

// MinRequestInterval is the floor between DDG-bound HTTP requests on
// this process. Matches the 2000ms constant in ddg-search.ts.
const MinRequestInterval = 2 * time.Second

// userAgents is the rotating pool picked on every request. Copy/paste
// stability with ddg-search.ts keeps our fingerprint aligned with the
// TS reference — DDG's UA heuristics appear to tolerate these six
// strings at the time of writing. Keep refresh-synchronized with the
// TS file.
var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.3.1 Safari/605.1.15",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
	"Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36",
}

// PickUserAgent returns one of the pooled UAs, chosen uniformly at
// random via crypto/rand. Uses crypto/rand so we don't share a PRNG
// with anything else in-process — the randomness quality matters less
// than not trampling callers that seed math/rand.
func PickUserAgent() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return userAgents[0]
	}
	idx := binary.BigEndian.Uint64(b[:]) % uint64(len(userAgents))
	return userAgents[int(idx)]
}

// BuildHeaders returns the browser-looking header map every DDG-bound
// request uses. We advertise `Accept-Encoding: gzip, br` and own the
// decode in Do — Go's http.Client only auto-decompresses when the
// caller does NOT set Accept-Encoding.
func BuildHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", PickUserAgent())
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	h.Set("Accept-Language", "en-US,en;q=0.9")
	h.Set("Accept-Encoding", "gzip, br")
	h.Set("Referer", "https://duckduckgo.com/")
	h.Set("Origin", "https://duckduckgo.com")
	h.Set("Upgrade-Insecure-Requests", "1")
	h.Set("Sec-Fetch-Dest", "document")
	h.Set("Sec-Fetch-Mode", "navigate")
	h.Set("Sec-Fetch-Site", "same-origin")
	h.Set("Sec-Fetch-User", "?1")
	h.Set("Cache-Control", "no-cache")
	h.Set("Pragma", "no-cache")
	return h
}

// Throttle serializes DDG-bound requests at the package level so the
// whole node process observes MinRequestInterval between calls. Await
// respects ctx.Done() and returns ctx.Err() on cancellation — it never
// silently swallows cancellation.
type Throttle struct {
	mu     sync.Mutex
	lastAt time.Time
}

var defaultThrottle Throttle

// Await blocks until it's safe to send the next request. Call sites
// wrap their actual HTTP request immediately after Await returns.
func (t *Throttle) Await(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	next := t.lastAt.Add(MinRequestInterval)
	if now.Before(next) {
		wait := next.Sub(now)
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-timer.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	t.lastAt = time.Now()
	return nil
}

// Default returns the package-level throttle. All DDG callers should
// share it so the 2s floor applies across tool types.
func Default() *Throttle { return &defaultThrottle }

// Do executes req on the provided client, transparently decompresses
// gzip and brotli responses, and returns the decoded body along with
// the HTTP response (with its Body already drained and replaced by a
// NopCloser around the decoded bytes). The caller is expected to check
// resp.StatusCode.
//
// Why we own decode: we advertise Accept-Encoding explicitly so DDG is
// more likely to serve brotli, which gives a useful bandwidth win. Go's
// http.Client skips auto-decompression once the caller sets
// Accept-Encoding, so without this helper the body would be compressed
// bytes landing in a HTML parser.
func Do(client *http.Client, req *http.Request) (*http.Response, []byte, error) {
	resp, err := client.Do(req)
	if err != nil {
		// *url.Error.Error() echoes the full request URL, which for the
		// search tools carries the user's query in the ?q= parameter.
		// Unwrap to the underlying transport error so callers can log it
		// without leaking the query (prompt/response non-retention).
		var uerr *url.Error
		if errors.As(err, &uerr) {
			err = uerr.Err
		}
		return nil, nil, fmt.Errorf("ddg: request: %w", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return resp, nil, fmt.Errorf("ddg: read body: %w", err)
	}
	decoded, err := decode(resp.Header.Get("Content-Encoding"), raw)
	if err != nil {
		return resp, raw, fmt.Errorf("ddg: decode body: %w", err)
	}
	resp.Body = io.NopCloser(bytes.NewReader(decoded))
	return resp, decoded, nil
}

func decode(encoding string, raw []byte) ([]byte, error) {
	enc := strings.ToLower(strings.TrimSpace(encoding))
	// Handle quality values / multiple encodings by picking the first
	// recognized token. DDG in practice returns a single value.
	if idx := strings.Index(enc, ","); idx != -1 {
		enc = strings.TrimSpace(enc[:idx])
	}
	switch enc {
	case "", "identity":
		return raw, nil
	case "gzip":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("gzip reader: %w", err)
		}
		defer gr.Close()
		return io.ReadAll(gr)
	case "br":
		br := brotli.NewReader(bytes.NewReader(raw))
		return io.ReadAll(br)
	default:
		// Unknown encoding — return raw so callers see the bytes DDG
		// sent. Ideally we'd error, but the tool is best-effort and a
		// surprise encoding shouldn't kill the request.
		return raw, nil
	}
}
