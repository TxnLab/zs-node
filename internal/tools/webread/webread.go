/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package webread implements the zs_web_read built-in tool. It fetches a URL
// and converts the page to clean markdown entirely in-process: an SSRF-guarded
// GET, a Content-Type gate, charset normalization, a readability main-content
// pass to drop navigation and other chrome, then an HTML→markdown conversion.
//
// Conversion is deliberately in-process rather than delegated to a URL→markdown
// service. A read discloses the URL, and the provenance gate seeds its allow-set
// from the user's own prompt text — so the URL is frequently something the user
// typed. Handing that to a third party sits badly beside the node's prompt
// non-retention posture (SPEC.md "Prompt and response non-retention"), and would
// bound the tool by that service's rate limit and uptime.
//
// The cost of fetching ourselves is that SSRF is live: a read is an outbound
// request from the operator's own host, so a public hostname resolving into
// private space is our problem to refuse. See New.
package webread

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"codeberg.org/readeck/go-readability/v2"
	htmltomarkdown "github.com/JohannesKaufmann/html-to-markdown/v2"
	"golang.org/x/net/html/charset"

	"github.com/TxnLab/zerosignal/go/httpx"
	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// Type is the zs wire type this tool advertises.
const Type prototools.BuiltinToolType = "zs_web_read"

const (
	// DefaultMaxBytes caps the markdown handed to the model.
	DefaultMaxBytes = 64 * 1024

	// DefaultMaxDownload caps the raw bytes pulled off the wire — a bound on
	// the tool's INPUT, not on its memory use. Converting a page costs a large
	// multiple of the page's own size (see DefaultMaxConcurrent), so this
	// value is chosen as "comfortably larger than any real article" rather than
	// as a memory budget. Measured live: a long, link-dense page (ai-2027.com)
	// is ~1.9 MB; a typical Wikipedia / news / docs page is 200-350 KB. 4 MiB is
	// ~2x the largest observed real page.
	DefaultMaxDownload = 4 * 1024 * 1024

	// DefaultTimeout bounds the fetch. Note it does NOT bound conversion, which
	// runs after the body is read.
	DefaultTimeout = 15 * time.Second

	// maxRedirects bounds a redirect chain. The SSRF Control hook re-runs on
	// every hop's dial, so a redirect cannot escape into private space; this
	// bound only stops a redirect loop from consuming the whole timeout.
	maxRedirects = 5

	// DefaultMaxConcurrent bounds how many pages this node converts at once,
	// because conversion is where the memory goes and nothing upstream bounds
	// it.
	//
	// Peak live heap for one conversion is roughly 20-70x the source page's
	// size — the multiple varies with page structure, so there is no single
	// honest number to quote. The cost is inherent to the pipeline: charset
	// decode, then readability builds and scores a DOM of the whole document,
	// and the markdown walk holds that DOM while emitting. MaxDownload bounds
	// only the input to that multiplier; this bounds how many of them run at
	// once. Peak ≈ MaxDownload × multiplier × MaxConcurrent.
	//
	// Without a cap this is a cheap denial-of-service by a *paying* caller —
	// the provenance gate does not help, since the attacker simply puts their
	// own large URL in their own prompt. Per-model ticket pools have no shared
	// cross-model ceiling, so concurrent reads would otherwise multiply freely.
	//
	// 4 is sized for a node that owns its box. Lower it on a memory-capped
	// deployment: it trades latency (reads queue) rather than capability, which
	// is what makes it the right lever there — lowering MaxDownload instead
	// would make large pages permanently unreadable.
	DefaultMaxConcurrent = 4
)

// Config holds the per-instance knobs.
type Config struct {
	// MaxBytes caps the markdown returned to the model. 0 → DefaultMaxBytes.
	MaxBytes int
	// MaxDownload caps the raw document read from the wire. 0 → DefaultMaxDownload.
	MaxDownload int
	// MaxConcurrent bounds simultaneous conversions. 0 → DefaultMaxConcurrent.
	MaxConcurrent int
	// Timeout bounds the fetch. 0 → DefaultTimeout.
	Timeout time.Duration

	// AllowPrivateTargets disables the SSRF guard, permitting fetches of
	// loopback / RFC1918 / link-local / CGNAT addresses. Production must leave
	// this false; it exists for tests (httptest binds 127.0.0.1) and localnet
	// development. It is the web_read analogue of zs.allow_private_relay_targets.
	//
	// There is deliberately no HTTPClient override: the client is the SSRF
	// control, so letting a caller substitute one would make the guard
	// silently vanish. Everything a test needs is reachable through this flag.
	AllowPrivateTargets bool
}

// Tool implements tools.Tool for URL-to-markdown extraction. Safe for
// concurrent use: cfg is read-only after New and client is an *http.Client.
type Tool struct {
	cfg    Config
	client *http.Client
	// convertSem bounds concurrent conversions. See Config.MaxConcurrent.
	convertSem chan struct{}
}

// New returns a Tool with cfg defaults applied.
//
// Unless cfg.AllowPrivateTargets is set, the returned Tool's client refuses to
// connect to a resolved private / loopback / link-local / CGNAT address. The
// hook inspects the concrete ip:port the dialer is about to connect to, so it
// catches literal private IPs, public hostnames that resolve into private
// space, and DNS rebinding alike. The server-side provenance gate
// (internal/server/web_read_gate.go) screens hostnames but deliberately does
// not resolve DNS, so it cannot cover this; the two layers are complementary
// and both are required.
func New(cfg Config) *Tool {
	if cfg.MaxBytes <= 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	if cfg.MaxDownload <= 0 {
		cfg.MaxDownload = DefaultMaxDownload
	}
	if cfg.MaxConcurrent <= 0 {
		cfg.MaxConcurrent = DefaultMaxConcurrent
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultTimeout
	}
	client := httpx.Client(cfg.Timeout, httpx.Options{
		BlockPrivateTargets: !cfg.AllowPrivateTargets,
	})
	if !cfg.AllowPrivateTargets {
		// Disable proxy support, because it silently voids the SSRF guard.
		// httpx builds on http.DefaultTransport, which carries
		// Proxy: ProxyFromEnvironment. With HTTP_PROXY set, the dialer connects
		// to the *proxy*, so the Control hook validates the proxy's address and
		// the target host — the attacker-named part — is never IP-checked at
		// all: it travels to the proxy as a string. A public proxy would
		// therefore turn every guard assertion in this package into a lie.
		//
		// The other guards here are defense in depth; this one is the reason
		// fetching in-process is safe at all, so it wins over proxy support.
		// An operator whose egress requires a proxy will see reads fail rather
		// than silently bypass the guard — a visible breakage, not a quiet
		// hole. (A *private* proxy was already broken: the guard refused to
		// dial it.)
		if tr, ok := client.Transport.(*http.Transport); ok {
			tr.Proxy = nil
		}
	}
	client.CheckRedirect = func(_ *http.Request, via []*http.Request) error {
		if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		return nil
	}
	return &Tool{
		cfg:        cfg,
		client:     client,
		convertSem: make(chan struct{}, cfg.MaxConcurrent),
	}
}

func (t *Tool) Type() prototools.BuiltinToolType { return Type }

func (t *Tool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type: Type,
		Name: string(Type),
		Description: "Fetch a URL and return its content as clean markdown. " +
			"Use to read the full contents of a web page when a zs_web_search snippet isn't enough. " +
			"You may only read a URL the user gave you or one that a prior zs_web_search returned — " +
			"to read some other page, search for it first, then read a result URL.",
		Parameters: json.RawMessage(`{
			"type":"object",
			"properties":{
				"url":{"type":"string","description":"Absolute http(s) URL of the page to read."}
			},
			"required":["url"],
			"additionalProperties":false
		}`),
	}
}

// ReadArgs mirrors the JSON Schema.
type ReadArgs struct {
	URL string `json:"url"`
}

// Response is the payload returned to the LLM.
type Response struct {
	URL string `json:"url"`
	// Title and Byline come from the page's own metadata. Both are free from
	// the readability pass, and without them the model gets no page title
	// unless the markdown happens to open with an <h1>, and no authorship at
	// all. Byline is absent on pages that don't mark one up conventionally.
	Title     string `json:"title,omitempty"`
	Byline    string `json:"byline,omitempty"`
	Markdown  string `json:"markdown"`
	Truncated bool   `json:"truncated,omitempty"`
}

// Execute fetches the URL and returns the JSON-encoded Response. A fetch or
// conversion failure returns a {"error": "..."} payload rather than an error so
// the model can continue the conversation with a tool-error observation; the
// error return is reserved for faults that are not about this URL.
func (t *Tool) Execute(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	var args ReadArgs
	if err := json.Unmarshal(rawArgs, &args); err != nil {
		return encodeError("invalid JSON arguments: " + err.Error()), nil
	}
	parsed, err := url.Parse(strings.TrimSpace(args.URL))
	if err != nil {
		return encodeError("invalid url: " + err.Error()), nil
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return encodeError("url must use http or https scheme"), nil
	}
	if parsed.Host == "" {
		return encodeError("url must include a host"), nil
	}

	raw, ctype, errPayload := t.fetch(ctx, parsed)
	if errPayload != "" {
		return errPayload, nil
	}

	kind, mediaType := classify(ctype)
	if kind == kindUnsupported {
		return encodeError("cannot read this content type: " + mediaType), nil
	}

	// Conversion, not fetching, is where the memory goes — hold the semaphore
	// only for it.
	select {
	case t.convertSem <- struct{}{}:
		defer func() { <-t.convertSem }()
	case <-ctx.Done():
		return encodeError("timed out waiting to process that page"), nil
	}

	var md, title, byline string
	switch kind {
	case kindHTML:
		md, title, byline, err = htmlToMarkdown(raw, ctype, parsed)
		if err != nil {
			return encodeError(err.Error()), nil
		}
	case kindText:
		// Already model-legible; normalize the encoding and pass it through.
		var b []byte
		b, err = decodeUTF8(raw, ctype)
		if err != nil {
			return encodeError(err.Error()), nil
		}
		md = string(b)
	}

	md = strings.TrimSpace(md)
	truncated := len(md) > t.cfg.MaxBytes
	if truncated {
		md = truncateUTF8(md, t.cfg.MaxBytes)
	}
	payload, err := json.Marshal(Response{
		URL:       parsed.String(),
		Title:     title,
		Byline:    byline,
		Markdown:  md,
		Truncated: truncated,
	})
	if err != nil {
		return "", fmt.Errorf("marshal response: %w", err)
	}
	return string(payload), nil
}

// fetch GETs the URL and returns the raw body plus its declared Content-Type.
// A non-empty third return is a ready-to-send model-facing error payload.
func (t *Tool) fetch(ctx context.Context, u *url.URL) (raw []byte, ctype string, errPayload string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, "", encodeError("could not build request for that url")
	}
	req.Header.Set("User-Agent", "zs-node/web_read")
	req.Header.Set("Accept", "text/html, application/xhtml+xml, text/plain;q=0.9, */*;q=0.1")

	resp, err := t.client.Do(req)
	if err != nil {
		// The error is intentionally not interpolated: it carries the resolved
		// IP on an SSRF refusal, and the model has no use for it.
		return nil, "", encodeError("fetch failed: could not retrieve that url")
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		return nil, "", encodeError(fmt.Sprintf("fetch failed: HTTP %d %s",
			resp.StatusCode, http.StatusText(resp.StatusCode)))
	}

	// Read MaxDownload+1 so oversize is detectable without holding more.
	body, err := io.ReadAll(io.LimitReader(resp.Body, int64(t.cfg.MaxDownload)+1))
	if err != nil {
		return nil, "", encodeError("fetch failed: could not read that page")
	}
	if len(body) > t.cfg.MaxDownload {
		// An error, not a truncation: half an HTML document converts to
		// garbage, unlike half a markdown string.
		return nil, "", encodeError(fmt.Sprintf("page is too large to read (over %d bytes)", t.cfg.MaxDownload))
	}
	return body, resp.Header.Get("Content-Type"), ""
}

type docKind int

const (
	kindHTML docKind = iota
	kindText
	kindUnsupported
)

// classify gates on the declared Content-Type, never on the URL's file
// extension. Extension routing misfires on a correctly-typed application/pdf
// served from an extensionless path (arxiv.org/pdf/<id>): the body sails
// through as "markdown" and hundreds of thousands of tokens of binary get
// billed to the payer. It returns the resolved media type alongside the kind so
// callers can name it in an error without re-parsing.
//
// Anything not recognized is refused. A missing Content-Type is treated as
// HTML, which is a real (if narrow) hole: a server that serves binary with no
// type at all gets that binary transcoded to text and billed. Charset decoding
// maps every byte to some rune, so there is no "distills to nothing" safety net
// — a stricter rule would need content sniffing, which mis-fires on the
// perfectly ordinary case of an untyped HTML page.
func classify(ctype string) (docKind, string) {
	if ctype == "" {
		return kindHTML, ""
	}
	// ParseMediaType returns a USABLE media type alongside a parameter error —
	// e.g. `application/pdf; name=my file.pdf` (an unquoted legacy param) or a
	// filename needing RFC 2231 encoding both yield mt="application/pdf" with
	// err != nil. Treating any error as "unknown, assume HTML" therefore routes
	// real, correctly-typed binary straight to the model. Only fall back to
	// HTML when there is genuinely no type to judge.
	mt, _, err := mime.ParseMediaType(ctype)
	if err != nil && mt == "" {
		return kindHTML, ""
	}
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch mt {
	case "text/html", "application/xhtml+xml", "application/xml", "text/xml":
		return kindHTML, mt
	case "text/plain", "text/markdown":
		return kindText, mt
	default:
		return kindUnsupported, mt
	}
}

// truncateUTF8 cuts s to at most maxBytes without splitting a rune.
//
// A plain s[:maxBytes] can land mid-rune, which does two things: it leaves a
// mojibake tail, and — because json.Marshal coerces each dangling byte to a
// 3-byte U+FFFD — it makes the emitted string GROW past the very cap being
// enforced. Trimming back to a rune boundary costs at most 3 iterations.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	s = s[:maxBytes]
	for len(s) > 0 {
		if r, size := utf8.DecodeLastRuneInString(s); r == utf8.RuneError && size <= 1 {
			s = s[:len(s)-1]
			continue
		}
		break
	}
	return s
}

// htmlToMarkdown runs the readability main-content pass, then converts the
// distilled article. When readability finds no article the whole document is
// converted instead.
func htmlToMarkdown(raw []byte, ctype string, u *url.URL) (md, title, byline string, err error) {
	// html-to-markdown parses with x/net/html, which does not sniff charset, so
	// a Shift-JIS or ISO-8859-1 page must be transcoded first or it converts to
	// mojibake.
	utf8Body, err := decodeUTF8(raw, ctype)
	if err != nil {
		return "", "", "", err
	}

	// Passing u is what resolves the page's relative links to absolute ones.
	// Without it every "/foo" href stays relative and is meaningless once the
	// markdown is detached from the page it came from — the model can neither
	// cite nor follow it. Nothing fails loudly if this argument is dropped.
	art, aerr := readability.FromReader(bytes.NewReader(utf8Body), u)

	// Article.Node is documented as nil "if there were errors or if article
	// content was blank": a client-rendered shell, a link-farm index, or any
	// page readability scores as unreadable. That is a normal outcome, not a
	// failure, and must not surface as a tool error — the model would burn an
	// iteration retrying something that cannot succeed. Title/Byline are parsed
	// from the document's meta tags and survive a nil Node (Article is a value
	// struct, so its accessors are safe on the zero value too).
	if aerr == nil && art.Node != nil {
		// Convert the article DOM directly rather than rendering it back to an
		// HTML string and parsing that a second time: readability and
		// html-to-markdown both build on x/net/html, so the node is handed
		// over as-is. Byte-identical output, ~23% less peak heap and churn.
		if out, cerr := htmltomarkdown.ConvertNode(art.Node); cerr == nil &&
			len(bytes.TrimSpace(out)) > 0 {
			return string(out), art.Title(), art.Byline(), nil
		}
	}

	// Whole-document fallback: an empty-but-successful read, so the model can
	// report that the page has no readable content instead of retrying against
	// a tool error. This path has no base URL, so relative links in it stay
	// relative — it only affects pages readability already judged unreadable.
	out, cerr := htmltomarkdown.ConvertReader(bytes.NewReader(utf8Body))
	if cerr != nil {
		return "", "", "", fmt.Errorf("could not convert that page to markdown")
	}
	return string(out), art.Title(), art.Byline(), nil
}

// decodeUTF8 transcodes a page body to UTF-8 from its declared charset.
// An empty body decodes to nothing rather than erroring: charset.NewReader
// reads a preview to sniff, which returns io.EOF on a zero-length body, and a
// legitimately empty 200 is an empty read, not a charset failure.
func decodeUTF8(raw []byte, ctype string) ([]byte, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	r, err := charset.NewReader(bytes.NewReader(raw), ctype)
	if err != nil {
		return nil, fmt.Errorf("could not decode that page's character set")
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("could not decode that page's character set")
	}
	return b, nil
}

func encodeError(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}
