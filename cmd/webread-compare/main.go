/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// webread-compare runs a URL through both the incumbent zs_web_read backend
// (markdown.new, operated by ScrapingAPI Ltd) and the candidate self-hosted
// pipeline, then reports how the two renderings differ. It exists to answer one
// question before the swap lands: does fetching and converting in-process cost
// us anything the third party was giving us?
//
// Usage:
//
//	go run . https://go.dev/blog/go1.22
//	go run . -list urls.txt -out ./results
//	go run . -only ours -print https://example.com
//
// markdown.new allows 500 reads/day/IP, so runs are sequential and -only ours
// skips the baseline entirely once it has served its purpose.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/TxnLab/zs-node/internal/tools/webread"
)

// runOurs drives the real zs_web_read tool through its actual Execute contract,
// so what this command measures is exactly what a model would receive.
func runOurs(ctx context.Context, tool *webread.Tool, target string) Result {
	start := time.Now()
	res := Result{URL: target}

	args, err := json.Marshal(webread.ReadArgs{URL: target})
	if err != nil {
		res.Err, res.Duration = err, time.Since(start)
		return res
	}
	out, err := tool.Execute(ctx, args)
	res.Duration = time.Since(start)
	if err != nil {
		res.Err = err
		return res
	}
	// A URL-level failure comes back as a {"error": "..."} payload, not an
	// error return — that's the tool's contract with the model.
	var failure struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(out), &failure) == nil && failure.Error != "" {
		res.Err = errors.New(failure.Error)
		return res
	}
	var resp webread.Response
	if err := json.Unmarshal([]byte(out), &resp); err != nil {
		res.Err = fmt.Errorf("unmarshal tool response: %w", err)
		return res
	}
	res.Title, res.Byline = resp.Title, resp.Byline
	res.Markdown, res.Truncated = resp.Markdown, resp.Truncated
	res.Bytes = len(resp.Markdown)
	return res
}

func main() {
	var (
		outDir       = flag.String("out", "", "write per-URL markdown to this directory for manual diffing")
		listFile     = flag.String("list", "", "read URLs from a file, one per line (# comments allowed)")
		timeout      = flag.Duration("timeout", webread.DefaultTimeout, "per-fetch timeout")
		maxBytes     = flag.Int("max-bytes", webread.DefaultMaxBytes, "output cap on markdown handed to the model")
		maxDownload  = flag.Int("max-download", webread.DefaultMaxDownload, "cap on raw bytes pulled off the wire")
		only         = flag.String("only", "both", "which backend to run: ours|theirs|both")
		allowPrivate = flag.Bool("allow-private", false, "disable the SSRF guard (localhost testing only)")
		printMD      = flag.Bool("print", false, "print full markdown to stdout")
	)
	flag.Parse()

	if *only != "ours" && *only != "theirs" && *only != "both" {
		fatal("-only must be one of: ours, theirs, both")
	}

	urls, err := collectURLs(flag.Args(), *listFile)
	if err != nil {
		fatal("%v", err)
	}
	if len(urls) == 0 {
		fmt.Fprintln(os.Stderr, "usage: webread-compare [flags] <url>...")
		flag.PrintDefaults()
		os.Exit(2)
	}
	if *outDir != "" {
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			fatal("create -out dir: %v", err)
		}
	}

	tool := webread.New(webread.Config{
		MaxBytes:            *maxBytes,
		MaxDownload:         *maxDownload,
		Timeout:             *timeout,
		AllowPrivateTargets: *allowPrivate,
	})
	rows := make([]row, 0, len(urls))

	for i, u := range urls {
		fmt.Fprintf(os.Stderr, "[%d/%d] %s\n", i+1, len(urls), u)
		ctx, cancel := context.WithTimeout(context.Background(), *timeout+5*time.Second)

		var ours, theirs Result
		if *only == "ours" || *only == "both" {
			ours = runOurs(ctx, tool, u)
		}
		if *only == "theirs" || *only == "both" {
			theirs = FetchMarkdownNew(ctx, u, *timeout, *maxBytes)
		}
		cancel()

		if *outDir != "" {
			writeOut(*outDir, u, "ours", ours)
			writeOut(*outDir, u, "theirs", theirs)
		}
		if *printMD {
			printResult(u, "ours", ours)
			printResult(u, "theirs", theirs)
		}
		rows = append(rows, row{URL: u, Ours: ours, Theirs: theirs})
	}

	report(rows, *only)
	if *outDir != "" {
		fmt.Printf("\nmarkdown written to %s/\n", *outDir)
	}
}

type row struct {
	URL    string
	Ours   Result
	Theirs Result
}

// thinBytes is the threshold under which a rendering is treated as having
// failed to extract anything meaningful — the line between "converted the page"
// and "converted the shell". Applied to contentBytes, not raw bytes.
const thinBytes = 200

// contentBytes measures page content, discarding the "Title: / URL Source: /
// Markdown Content:" header and YAML frontmatter that markdown.new prepends to
// every rendering. That preamble runs ~400 bytes — more than thinBytes — so
// measuring raw would score a page that extracted *nothing* (a client-rendered
// shell, where the preamble is the entire response) as having produced content.
// Only thin-detection strips it; reported byte counts stay raw, because those
// preamble tokens are real tokens the model pays for.
func contentBytes(md string) int {
	s := strings.TrimSpace(md)
	for {
		line, rest, found := strings.Cut(s, "\n")
		t := strings.TrimSpace(line)
		isHeader := t == "" ||
			strings.HasPrefix(t, "Title:") ||
			strings.HasPrefix(t, "URL Source:") ||
			strings.HasPrefix(t, "Markdown Content:")
		if !isHeader {
			break
		}
		if !found {
			s = ""
			break
		}
		s = rest
	}
	s = strings.TrimSpace(s)
	if after, ok := strings.CutPrefix(s, "---\n"); ok {
		if _, rest, found := strings.Cut(after, "\n---"); found {
			s = rest
		}
	}
	return len(strings.TrimSpace(s))
}

var (
	linkRe = regexp.MustCompile(`\[[^\]]*\]\([^)]+\)`)
	codeRe = regexp.MustCompile("(?m)^```")
	headRe = regexp.MustCompile(`(?m)^#{1,6}\s`)
)

func report(rows []row, only string) {
	fmt.Printf("\n%s\n", strings.Repeat("=", 100))
	fmt.Printf("%-42s %10s %10s %8s  %s\n", "URL", "OURS", "THEIRS", "RATIO", "NOTES")
	fmt.Printf("%s\n", strings.Repeat("-", 100))

	var oursWins, theirsWins, bothOK, oursErr, theirsErr int
	for _, r := range rows {
		notes := []string{}
		ratio := "-"

		switch {
		case r.Ours.Err != nil:
			oursErr++
			notes = append(notes, "ours: "+short(r.Ours.Err.Error()))
		case r.Theirs.Err != nil:
			theirsErr++
			notes = append(notes, "theirs: "+short(r.Theirs.Err.Error()))
		}

		if only == "both" && r.Ours.Err == nil && r.Theirs.Err == nil {
			if r.Theirs.Bytes > 0 {
				ratio = fmt.Sprintf("%.2fx", float64(r.Ours.Bytes)/float64(r.Theirs.Bytes))
			}
			oursThin := contentBytes(r.Ours.Markdown) < thinBytes
			theirsThin := contentBytes(r.Theirs.Markdown) < thinBytes
			switch {
			case oursThin && !theirsThin:
				theirsWins++
				notes = append(notes, "!! OURS THIN — investigate")
			case theirsThin && !oursThin:
				oursWins++
				notes = append(notes, "theirs thin (likely CSR page)")
			case oursThin && theirsThin:
				notes = append(notes, "both thin — page needs JS or is empty")
			default:
				bothOK++
			}
			// Structure preservation matters as much as volume: a conversion
			// that drops every link or code fence is a regression even at
			// comparable byte counts.
			ol, tl := len(linkRe.FindAllString(r.Ours.Markdown, -1)), len(linkRe.FindAllString(r.Theirs.Markdown, -1))
			oc, tc := len(codeRe.FindAllString(r.Ours.Markdown, -1)), len(codeRe.FindAllString(r.Theirs.Markdown, -1))
			oh, th := len(headRe.FindAllString(r.Ours.Markdown, -1)), len(headRe.FindAllString(r.Theirs.Markdown, -1))
			notes = append(notes, fmt.Sprintf("links %d/%d code %d/%d hdr %d/%d", ol, tl, oc, tc, oh, th))
		}

		fmt.Printf("%-42s %10s %10s %8s  %s\n",
			short42(r.URL), cell(r.Ours, only == "ours" || only == "both"),
			cell(r.Theirs, only == "theirs" || only == "both"),
			ratio, strings.Join(notes, "; "))
	}
	fmt.Printf("%s\n", strings.Repeat("=", 100))

	if only == "both" {
		fmt.Printf("\ncomparable: %d   ours-better: %d   theirs-better: %d   ours-errors: %d   theirs-errors: %d\n",
			bothOK, oursWins, theirsWins, oursErr, theirsErr)
		fmt.Printf("\nRATIO is ours/theirs output bytes. Readability strips boilerplate the incumbent keeps,\n" +
			"so a ratio below 1.0 is expected and usually good. The signal to chase is OURS THIN.\n")
	}
	fmt.Printf("\ntiming: ")
	var to, tt time.Duration
	for _, r := range rows {
		to += r.Ours.Duration
		tt += r.Theirs.Duration
	}
	if len(rows) > 0 {
		fmt.Printf("ours avg %v, theirs avg %v\n", to/time.Duration(len(rows)), tt/time.Duration(len(rows)))
	}
}

func cell(r Result, ran bool) string {
	if !ran {
		return "-"
	}
	if r.Err != nil {
		return "ERR"
	}
	s := fmt.Sprintf("%d", r.Bytes)
	if r.Truncated {
		s += "+"
	}
	return s
}

func printResult(u, side string, r Result) {
	if r.Err != nil {
		fmt.Printf("\n----- %s [%s] ERROR: %v\n", u, side, r.Err)
		return
	}
	if r.Markdown == "" {
		return
	}
	fmt.Printf("\n----- %s [%s] title=%q byline=%q bytes=%d\n%s\n", u, side, r.Title, r.Byline, r.Bytes, r.Markdown)
}

func writeOut(dir, u, side string, r Result) {
	if r.Err != nil || r.Markdown == "" {
		return
	}
	path := filepath.Join(dir, slug(u)+"."+side+".md")
	body := r.Markdown
	// Surface the metadata readability recovered separately from the article
	// body, so a diff shows what we could emit but currently don't.
	var meta []string
	if r.Title != "" {
		meta = append(meta, "title: "+r.Title)
	}
	if r.Byline != "" {
		meta = append(meta, "byline: "+r.Byline)
	}
	if len(meta) > 0 {
		body = "<!-- " + strings.Join(meta, " | ") + " -->\n" + body
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "warn: write %s: %v\n", path, err)
	}
}

var slugRe = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func slug(u string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	s = slugRe.ReplaceAllString(s, "_")
	return strings.Trim(truncate(s, 80), "_")
}

func collectURLs(args []string, listFile string) ([]string, error) {
	var out []string
	out = append(out, args...)
	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, fmt.Errorf("open -list: %w", err)
		}
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			out = append(out, line)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func short(s string) string { return truncate(strings.TrimSpace(s), 45) }
func short42(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if len(s) <= 42 {
		return s
	}
	return s[:39] + "..."
}

func fatal(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "error: "+format+"\n", a...)
	os.Exit(1)
}
