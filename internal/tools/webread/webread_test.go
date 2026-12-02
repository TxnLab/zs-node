/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package webread

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TxnLab/zerosignal/go/httpx"
)

// newTestTool serves handler and returns a Tool pointed at it. httptest binds
// 127.0.0.1, so every test that actually fetches must opt out of the SSRF
// guard; TestNew_SSRFGuardFires covers the guard itself.
func newTestTool(t *testing.T, cfg Config, handler http.Handler) (*Tool, string) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	cfg.AllowPrivateTargets = true
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	return New(cfg), srv.URL
}

func execute(t *testing.T, tool *Tool, url string) Response {
	t.Helper()
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"url":"`+url+`"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if strings.Contains(got, `"error"`) {
		t.Fatalf("unexpected error payload: %s", got)
	}
	var resp Response
	if err := json.Unmarshal([]byte(got), &resp); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, got)
	}
	return resp
}

func executeErr(t *testing.T, tool *Tool, url string) string {
	t.Helper()
	got, err := tool.Execute(context.Background(), json.RawMessage(`{"url":"`+url+`"}`))
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var payload struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal([]byte(got), &payload); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, got)
	}
	if payload.Error == "" {
		t.Fatalf("expected an error payload, got: %s", got)
	}
	return payload.Error
}

func htmlHandler(body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(body))
	})
}

// article renders a document with enough prose for readability to score it as
// an article. Short documents are scored unreadable and take the whole-document
// fallback, which is a different code path (TestWebRead_NoArticle_Fallback).
func article(extra string) string {
	para := "<p>" + strings.Repeat(
		"The quick brown fox jumps over the lazy dog while the industrious badger considers its options carefully. ",
		6) + "</p>"
	return `<!DOCTYPE html><html><head>
		<title>Test Article Title</title>
		<meta name="author" content="Ada Lovelace">
	</head><body>
		<nav><a href="/home">Home</a><a href="/about">About</a>Skip to content</nav>
		<article>` + strings.Repeat(para, 5) + extra + `</article>
		<footer>Copyright nobody. Subscribe now. Cookie settings.</footer>
	</body></html>`
}

func TestWebRead_HappyPath_ExtractsArticleAndDropsChrome(t *testing.T) {
	tool, base := newTestTool(t, Config{}, htmlHandler(article("")))
	resp := execute(t, tool, base+"/page")

	if resp.URL != base+"/page" {
		t.Errorf("URL = %q, want %q", resp.URL, base+"/page")
	}
	if !strings.Contains(resp.Markdown, "industrious badger") {
		t.Errorf("article prose missing from markdown: %q", resp.Markdown)
	}
	// Chrome readability is expected to strip.
	for _, junk := range []string{"Skip to content", "Cookie settings", "Subscribe now"} {
		if strings.Contains(resp.Markdown, junk) {
			t.Errorf("expected chrome %q to be stripped, got: %q", junk, resp.Markdown)
		}
	}
	if resp.Truncated {
		t.Error("should not be truncated")
	}
}

func TestWebRead_ExtractsTitleAndByline(t *testing.T) {
	tool, base := newTestTool(t, Config{}, htmlHandler(article("")))
	resp := execute(t, tool, base+"/page")

	if resp.Title != "Test Article Title" {
		t.Errorf("Title = %q, want %q", resp.Title, "Test Article Title")
	}
	if resp.Byline != "Ada Lovelace" {
		t.Errorf("Byline = %q, want %q", resp.Byline, "Ada Lovelace")
	}
}

// Relative links must be resolved against the page URL. Dropping the URL
// argument to readability.FromReader silently reintroduces relative hrefs,
// which are meaningless once the markdown leaves the page it came from.
func TestWebRead_ResolvesRelativeLinksToAbsolute(t *testing.T) {
	tool, base := newTestTool(t, Config{},
		htmlHandler(article(`<p>See <a href="/footnotes#f1">the footnotes</a> for detail.</p>`)))
	resp := execute(t, tool, base+"/deep/page")

	want := base + "/footnotes#f1"
	if !strings.Contains(resp.Markdown, want) {
		t.Errorf("expected absolute link %q in markdown, got: %q", want, resp.Markdown)
	}
	if strings.Contains(resp.Markdown, "](/footnotes") {
		t.Errorf("relative link survived into markdown: %q", resp.Markdown)
	}
}

// A page with no extractable article (a client-rendered shell) is a successful
// empty-ish read, never a tool error — the model must not burn an iteration
// retrying something that cannot succeed.
//
// The visible-text assertion is what makes this test about the FALLBACK: Title
// is parsed from <meta> and survives either branch, so asserting it alone would
// pass even if the whole-document conversion were deleted.
func TestWebRead_NoArticle_Fallback(t *testing.T) {
	shell := `<!DOCTYPE html><html><head><title>App Shell</title></head>
		<body><div id="root">Loading the application</div>
		<script>var SECRET_TOKEN = "sk-must-not-leak";</script>
		<style>.x { color: red }</style></body></html>`
	tool, base := newTestTool(t, Config{}, htmlHandler(shell))

	resp := execute(t, tool, base+"/")
	if resp.Title != "App Shell" {
		t.Errorf("Title = %q, want %q — metadata should survive a nil article", resp.Title, "App Shell")
	}
	if !strings.Contains(resp.Markdown, "Loading the application") {
		t.Errorf("fallback did not convert the document body; got %q", resp.Markdown)
	}
	// Script/style must never reach the model — a SPA shell is mostly inline JS.
	for _, leak := range []string{"SECRET_TOKEN", "sk-must-not-leak", "color: red"} {
		if strings.Contains(resp.Markdown, leak) {
			t.Errorf("fallback leaked %q into the model's context: %q", leak, resp.Markdown)
		}
	}
}

// mime.ParseMediaType returns a USABLE media type alongside a parameter error.
// Treating any error as "assume HTML" routes real, correctly-declared binary to
// the model and bills it to the payer — the exact shape the Content-Type gate
// exists to make unreachable.
func TestWebRead_RejectsBinary_MalformedContentTypeParams(t *testing.T) {
	cases := map[string]string{
		"unquoted legacy name param": `application/pdf; name=my file.pdf`,
		"non-ASCII filename":         `application/pdf; filename=résumé.pdf`,
		"stray quote":                `application/pdf;charset=UTF-8"`,
	}
	for name, ctype := range cases {
		t.Run(name, func(t *testing.T) {
			tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", ctype)
				_, _ = w.Write([]byte("%PDF-1.4\x00\x01\x02binary junk"))
			}))
			msg := executeErr(t, tool, base+"/paper")
			if !strings.Contains(msg, "application/pdf") {
				t.Errorf("expected the media type in the refusal, got %q", msg)
			}
		})
	}
}

// A legitimately empty 200 is an empty read, not a charset failure:
// charset.NewReader sniffs from a preview and reports io.EOF on a zero-length
// body.
func TestWebRead_EmptyBodyIsEmptyRead(t *testing.T) {
	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	}))
	resp := execute(t, tool, base+"/empty")
	if resp.Markdown != "" {
		t.Errorf("Markdown = %q, want empty", resp.Markdown)
	}
}

// A proxy silently voids the SSRF guard: the dialer connects to the PROXY, so
// the Control hook validates the proxy's address and the attacker-named target
// host is never IP-checked at all. httpx builds on http.DefaultTransport, which
// carries Proxy: ProxyFromEnvironment, so this must be explicitly disabled.
func TestNew_ProxyDisabledWhenGuarded(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.example.com:3128")
	t.Setenv("HTTPS_PROXY", "http://proxy.example.com:3128")

	tool := New(Config{})
	tr, ok := tool.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport is %T, cannot verify the proxy is disabled", tool.client.Transport)
	}
	if tr.Proxy != nil {
		t.Error("Proxy is set while the SSRF guard is on — HTTP_PROXY would bypass the guard entirely")
	}

	// With the guard deliberately off there is nothing to protect, so the
	// operator's proxy config is honored.
	dev := New(Config{AllowPrivateTargets: true})
	devTr, ok := dev.client.Transport.(*http.Transport)
	if ok && devTr.Proxy == nil {
		t.Error("AllowPrivateTargets should leave proxy support alone")
	}
}

// Conversion peak memory is a large multiple of the page size, and nothing
// upstream bounds concurrent reads, so the tool bounds itself.
func TestNew_ConversionsAreBounded(t *testing.T) {
	tool := New(Config{})
	if got := cap(tool.convertSem); got != DefaultMaxConcurrent {
		t.Errorf("convertSem cap = %d, want %d", got, DefaultMaxConcurrent)
	}
	// The bound is the operator's to set — it is the lever for a memory-capped
	// deployment, where lowering max_download instead would cost capability.
	if got := cap(New(Config{MaxConcurrent: 1}).convertSem); got != 1 {
		t.Errorf("MaxConcurrent=1 gave cap %d, want 1", got)
	}

	// Concurrent reads must all complete — the semaphore must not deadlock or
	// drop work.
	_, base := newTestTool(t, Config{}, htmlHandler(article("")))
	shared, _ := newTestTool(t, Config{}, htmlHandler(article("")))
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := shared.Execute(context.Background(), json.RawMessage(`{"url":"`+base+`/p"}`))
			if err != nil {
				errs <- err
			} else if strings.Contains(out, `"error"`) {
				errs <- fmt.Errorf("error payload: %s", out)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent read failed: %v", err)
	}
}

func TestWebRead_Truncation(t *testing.T) {
	tool, base := newTestTool(t, Config{MaxBytes: 100}, htmlHandler(article("")))
	resp := execute(t, tool, base+"/page")

	if len(resp.Markdown) != 100 {
		t.Errorf("len(Markdown) = %d, want 100", len(resp.Markdown))
	}
	if !resp.Truncated {
		t.Error("expected Truncated=true")
	}
}

// Truncating multibyte text must not split a rune. A naive s[:MaxBytes] leaves
// a mojibake tail AND overshoots the cap, because json.Marshal turns each
// dangling byte into a 3-byte U+FFFD — so the string it emits GROWS past the
// limit being enforced. Sweep the cut offset: with a 3-byte rune, two thirds of
// offsets land mid-rune.
func TestWebRead_Truncation_DoesNotSplitRunes(t *testing.T) {
	body := `<!DOCTYPE html><html><head><title>多字节</title></head><body><article>` +
		strings.Repeat("<p>これは日本語のテキストです。狐が犬を飛び越えます。</p>", 40) +
		`</article></body></html>`

	for maxBytes := 100; maxBytes < 112; maxBytes++ {
		t.Run(fmt.Sprintf("cap=%d", maxBytes), func(t *testing.T) {
			tool, base := newTestTool(t, Config{MaxBytes: maxBytes}, htmlHandler(body))
			resp := execute(t, tool, base+"/jp")

			if !resp.Truncated {
				t.Fatal("expected Truncated=true")
			}
			// The cap is a ceiling, not a target: trimming back to a rune
			// boundary may land under it, but never over.
			if len(resp.Markdown) > maxBytes {
				t.Errorf("len(Markdown) = %d, EXCEEDS cap %d", len(resp.Markdown), maxBytes)
			}
			if !utf8.ValidString(resp.Markdown) {
				t.Errorf("markdown is not valid UTF-8: %q", resp.Markdown)
			}
			if strings.ContainsRune(resp.Markdown, utf8.RuneError) {
				t.Errorf("markdown contains U+FFFD (split rune): %q", resp.Markdown)
			}
		})
	}
}

func TestWebRead_SchemeValidation(t *testing.T) {
	tool, _ := newTestTool(t, Config{}, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("handler should not be called")
	}))
	for name, u := range map[string]string{
		"empty":      "",
		"relative":   "/path",
		"ftp":        "ftp://x.com",
		"javascript": "javascript:alert(1)",
	} {
		t.Run(name, func(t *testing.T) { executeErr(t, tool, u) })
	}
}

func TestWebRead_UpstreamError(t *testing.T) {
	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	msg := executeErr(t, tool, base+"/x")

	if !strings.Contains(msg, "502") {
		t.Errorf("expected the status in the error, got %q", msg)
	}
	// Error text reaches the model's context verbatim, so it must describe the
	// fetch and nothing about how the fetch is implemented.
	for _, leak := range []string{"markdown.new", "readability", "html-to-markdown"} {
		if strings.Contains(strings.ToLower(msg), leak) {
			t.Errorf("error leaks an implementation detail %q: %q", leak, msg)
		}
	}
}

// Gating on Content-Type rather than URL extension is what stops a binary body
// from being relabelled as markdown and billed to the payer.
func TestWebRead_RejectsUnsupportedContentType(t *testing.T) {
	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write([]byte("%PDF-1.4\x00\x01\x02binary"))
	}))
	msg := executeErr(t, tool, base+"/paper")

	if !strings.Contains(msg, "application/pdf") {
		t.Errorf("expected the content type in the error, got %q", msg)
	}
}

func TestWebRead_PlainTextPassesThrough(t *testing.T) {
	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("just some plain text"))
	}))
	resp := execute(t, tool, base+"/robots.txt")

	if resp.Markdown != "just some plain text" {
		t.Errorf("Markdown = %q", resp.Markdown)
	}
}

// The download cap bounds the source document, which MaxBytes (a cap on the
// conversion result) does not. Oversize is an error, not a truncation: half an
// HTML document converts to garbage.
func TestWebRead_DownloadCapExceeded(t *testing.T) {
	tool, base := newTestTool(t, Config{MaxDownload: 1024}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte(strings.Repeat("A", 4096)))
	}))
	msg := executeErr(t, tool, base+"/huge")

	if !strings.Contains(msg, "too large") {
		t.Errorf("expected a size error, got %q", msg)
	}
}

// x/net/html does not sniff charset, so a non-UTF-8 page must be transcoded
// before conversion or it renders as mojibake.
func TestWebRead_TranscodesNonUTF8Charset(t *testing.T) {
	// "café" in ISO-8859-1: the trailing é is the single byte 0xE9.
	latin1 := append([]byte("<!DOCTYPE html><html><head><title>Caf\xe9</title></head><body><article>"),
		[]byte(strings.Repeat("Le caf\xe9 est tr\xe8s bon et le badger est industrieux. ", 20)+"</article></body></html>")...)

	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=iso-8859-1")
		_, _ = w.Write(latin1)
	}))
	resp := execute(t, tool, base+"/fr")

	if !strings.Contains(resp.Markdown, "café") {
		t.Errorf("expected transcoded 'café', got: %q", resp.Markdown)
	}
	if strings.Contains(resp.Markdown, "�") {
		t.Errorf("replacement char in output — transcode failed: %q", resp.Markdown)
	}
}

func TestWebRead_RedirectsAreBounded(t *testing.T) {
	var hits int
	tool, base := newTestTool(t, Config{}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, fmt.Sprintf("/loop%d", hits), http.StatusFound)
	}))
	executeErr(t, tool, base+"/loop0")

	// Exact, not a bound: a loose assertion here still passes with Go's default
	// 10-hop cap, so it would not notice CheckRedirect being dropped.
	if hits != maxRedirects {
		t.Errorf("followed %d hops, want exactly %d", hits, maxRedirects)
	}
}

// The SSRF guard is the reason fetching in-process is safe. It must be wired by
// New whenever AllowPrivateTargets is false — the provenance gate does not
// resolve DNS and so cannot cover this.
func TestNew_SSRFGuardFires(t *testing.T) {
	tool := New(Config{Timeout: 2 * time.Second})

	// Assert on the client directly: Execute deliberately does not interpolate
	// the transport error (it carries the resolved IP), so the payload cannot
	// distinguish a refusal from an ordinary network failure.
	_, err := tool.client.Get("http://169.254.169.254/latest/meta-data/")
	if !errors.Is(err, httpx.ErrPrivateTarget) {
		t.Fatalf("expected httpx.ErrPrivateTarget, got %v", err)
	}

	// End to end, a blocked target is a model-facing error payload.
	executeErr(t, tool, "http://169.254.169.254/latest/meta-data/")
}

func TestNew_AllowPrivateTargetsDisablesGuard(t *testing.T) {
	tool := New(Config{AllowPrivateTargets: true, Timeout: 2 * time.Second})

	_, err := tool.client.Get("http://127.0.0.1:1/")
	if errors.Is(err, httpx.ErrPrivateTarget) {
		t.Fatal("guard fired despite AllowPrivateTargets")
	}
}

func TestNew_Defaults(t *testing.T) {
	tool := New(Config{})
	if tool.cfg.MaxBytes != DefaultMaxBytes {
		t.Errorf("MaxBytes = %d, want %d", tool.cfg.MaxBytes, DefaultMaxBytes)
	}
	if tool.cfg.MaxDownload != DefaultMaxDownload {
		t.Errorf("MaxDownload = %d, want %d", tool.cfg.MaxDownload, DefaultMaxDownload)
	}
	if tool.cfg.Timeout != DefaultTimeout {
		t.Errorf("Timeout = %v, want %v", tool.cfg.Timeout, DefaultTimeout)
	}
	if tool.Type() != Type {
		t.Errorf("Type = %q", tool.Type())
	}
}
