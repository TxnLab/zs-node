/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// baseline.go holds the incumbent backend this command compares against:
// markdown.new, operated by ScrapingAPI Ltd on Cloudflare. It is the comparison
// baseline only, and must never be reachable from the node's serving path.
//
// The candidate pipeline used to live here too. It has since landed as the real
// tool, so the "ours" side now drives internal/tools/webread directly — the
// comparison exercises the shipping code, including its JSON contract, rather
// than a parallel copy that could drift from it.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Result is one extraction outcome, from either side.
type Result struct {
	URL       string
	Title     string
	Byline    string
	Markdown  string
	Truncated bool
	Bytes     int
	Duration  time.Duration
	Err       error
}

// FetchMarkdownNew retrieves the incumbent's rendering of target.
func FetchMarkdownNew(ctx context.Context, target string, timeout time.Duration, maxBytes int) Result {
	start := time.Now()
	res := Result{URL: target}

	endpoint := "https://markdown.new/" + target
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		res.Err, res.Duration = err, time.Since(start)
		return res
	}
	req.Header.Set("User-Agent", "zs-node/web_read")
	req.Header.Set("Accept", "text/markdown, text/plain;q=0.9, */*;q=0.1")

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		res.Err, res.Duration = fmt.Errorf("fetch failed: %w", err), time.Since(start)
		return res
	}
	defer resp.Body.Close()

	// 429 is the documented 500-reads/day/IP ceiling. Name it, so a throttled
	// comparison run isn't misread as a quality result.
	if resp.StatusCode == http.StatusTooManyRequests {
		res.Err = errors.New("markdown.new rate limit (500/day/IP) exhausted")
		res.Duration = time.Since(start)
		return res
	}
	if resp.StatusCode >= 400 {
		res.Err = fmt.Errorf("markdown.new returned %d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
		res.Duration = time.Since(start)
		return res
	}

	limited := io.LimitReader(resp.Body, int64(maxBytes)+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		res.Err, res.Duration = err, time.Since(start)
		return res
	}
	if len(raw) > maxBytes {
		raw = raw[:maxBytes]
		res.Truncated = true
	}
	res.Markdown = strings.TrimSpace(string(raw))
	res.Bytes = len(res.Markdown)
	res.Duration = time.Since(start)
	return res
}
