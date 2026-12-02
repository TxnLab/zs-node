/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strings"

	prototools "github.com/TxnLab/zerosignal/go/tools"
)

// errWebReadBlocked is recorded to tool metrics when the provenance gate
// refuses a zs_web_read call, so a blocked read counts as an invocation +
// error like any other failed tool call — operators can watch the per-tool
// error counter for injection attempts. Its text is never shown to the model
// (the model sees the specific block reason instead) and never logged.
var errWebReadBlocked = errors.New("zs_web_read blocked by provenance gate")

// Built-in tool type identities the web_read provenance gate reasons about.
// The canonical definitions live in the node tool packages
// (node/internal/tools/{webread,websearch,imagesearch}.Type); they're
// duplicated here as bare strings so the server package needn't import each
// tool package just to name it. They are stable wire identifiers.
const (
	toolTypeWebRead     = "zs_web_read"
	toolTypeWebSearch   = "zs_web_search"
	toolTypeImageSearch = "zs_image_search"
)

// urlInText matches http(s) URLs embedded in free text. Deliberately loose —
// it over-captures trailing punctuation, which seedReadableURLs trims. Used
// only to seed the allow-set from user-authored text; false positives are
// harmless (an extra permitted URL that the model would have to name exactly
// anyway).
var urlInText = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `)\]}]+`)

// webReadURLArg mirrors the single `url` field of a zs_web_read tool call's
// arguments — enough to run the provenance check without importing the
// webread package.
type webReadURLArg struct {
	URL string `json:"url"`
}

// normalizeGateURL canonicalizes a URL for exact-match membership in the
// web_read allow-set: lowercased scheme + host, default ports dropped, a
// single trailing "/" trimmed, fragment dropped, and the query string kept
// verbatim. Returns ("", false) unless it's a well-formed http(s) URL with a
// host.
//
// Keeping the query EXACT is the security-load-bearing part: an attacker page
// that legitimately ranked in a search (its bare URL enters the allow-set)
// must not be re-readable as "…?d=<secret>" — the mutated query makes it a
// different normalized string, so the exfil variant is blocked while a
// genuine deep-read of the exact result URL still matches. Host/port/trailing-
// slash tolerance only reduces false blocks; it never widens what query an
// allowed host may carry.
func normalizeGateURL(raw string) (string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", false
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hostport := host
	if port != "" {
		hostport = host + ":" + port
	}
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	canon := scheme + "://" + hostport + path
	if u.RawQuery != "" {
		canon += "?" + u.RawQuery
	}
	return canon, true
}

// blockedGateHost reports whether a host must never be fetched by zs_web_read
// regardless of provenance: loopback / private / link-local / unspecified IP
// literals, plus localhost and obviously-internal name suffixes. No DNS
// resolution is performed — that would itself be an SSRF probe — so this
// screens literal IPs and internal-looking names only. It's defense-in-depth:
// the provenance allow-list already keeps an internal URL from entering the
// set unless it appeared in search results or the user's own prompt.
//
// host must already be bracket/port-stripped (url.URL.Hostname()).
func blockedGateHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return true
	}
	if host == "localhost" ||
		strings.HasSuffix(host, ".localhost") ||
		strings.HasSuffix(host, ".internal") ||
		strings.HasSuffix(host, ".local") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() ||
			ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
			ip.IsUnspecified()
	}
	return false
}

// webReadBlockReason decides whether a zs_web_read call for rawURL is allowed
// for this request. It returns "" when the read may proceed, or a non-empty,
// model-safe reason string when it must be blocked (surfaced to the model as a
// tool-error observation so it can recover on the next iteration).
//
// A URL is permitted iff (a) its host is not an internal/SSRF target, and
// (b) its normalized form is in rc.readableURLs — i.e. the user supplied it or
// a prior zs_web_search / zs_image_search in THIS request returned it. This is
// Anthropic's "limit navigation to search results and user-provided URLs"
// mitigation: a URL the model invented from fetched-page content (the
// indirect-prompt-injection exfil channel) is never in the set and is blocked.
func webReadBlockReason(rc *requestContext, rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return "url could not be parsed"
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "url must use an http or https scheme"
	}
	// Reject embedded credentials. normalizeGateURL drops userinfo, but the
	// tool fetches parsed.String() verbatim — so without this a model could
	// read https://<secret>@<allowed-host>/path, which normalizes to the
	// allow-listed bare URL yet ships <secret> to the host as credentials.
	// Legitimate web reads never carry userinfo.
	if u.User != nil {
		return "url must not contain embedded credentials"
	}
	host := u.Hostname()
	if host == "" {
		return "url must include a host"
	}
	if blockedGateHost(host) {
		return "url host is not permitted"
	}
	norm, ok := normalizeGateURL(rawURL)
	if !ok {
		return "url could not be normalized"
	}
	if rc == nil || rc.readableURLs == nil {
		return "url not permitted: no readable URLs in this request"
	}
	if _, allowed := rc.readableURLs[norm]; !allowed {
		return "url not permitted: zs_web_read may only fetch a URL you were given (in the prompt) or one a prior zs_web_search returned — search for the page first, then read a result URL"
	}
	return ""
}

// seedReadableURLs scans a decrypted request body for URLs the user
// themselves supplied — the "user-provided URL" half of the zs_web_read
// provenance allow-list. Only user-authored text is considered; assistant and
// tool content is excluded so a prior-turn injection can't pre-authorize a
// read target. Handles both the Chat (messages[]) and Responses (input) body
// shapes. Content is never logged (privacy invariant) — only the resulting
// normalized URL set is retained in memory for the duration of the request.
func seedReadableURLs(body []byte) map[string]struct{} {
	set := make(map[string]struct{})
	for _, text := range userAuthoredText(body) {
		for _, m := range urlInText.FindAllString(text, -1) {
			m = strings.TrimRight(m, ".,;:!?)]}\"'")
			if norm, ok := normalizeGateURL(m); ok {
				set[norm] = struct{}{}
			}
		}
	}
	return set
}

// addReadableCitationURLs folds the URLs a search tool returned into the
// allow-set so a genuine search→read chain works within the request. Called
// per tool call inside executeBuiltinCalls, immediately after the tool runs, so
// a read issued LATER in the same iteration batch already sees them.
func addReadableCitationURLs(set map[string]struct{}, effect prototools.ToolEffect) {
	if set == nil {
		return
	}
	for _, c := range effect.Citations {
		if norm, ok := normalizeGateURL(c.URL); ok {
			set[norm] = struct{}{}
		}
	}
}

// userAuthoredText returns the free-text fragments a user authored in the
// request body, across both body shapes. Best-effort: an unparseable body
// yields no text (the gate then simply has an empty user-URL seed and relies
// on search-result provenance).
func userAuthoredText(body []byte) []string {
	var doc struct {
		Messages []struct {
			Role    string          `json:"role"`
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Input json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil
	}
	var out []string
	// Chat shape: only user-role messages.
	for _, m := range doc.Messages {
		if m.Role == "user" {
			out = append(out, contentText(m.Content)...)
		}
	}
	// Responses shape: input may be a bare string or an array of items.
	if len(doc.Input) > 0 {
		out = append(out, responsesInputText(doc.Input)...)
	}
	return out
}

// contentText extracts text from a message `content` field that is either a
// bare string or an array of content parts ({type,text} — covers Chat's
// text parts and Responses' input_text parts).
func contentText(raw json.RawMessage) []string {
	if len(raw) == 0 {
		return nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []string{s}
	}
	var parts []struct {
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if p.Text != "" {
				out = append(out, p.Text)
			}
		}
		return out
	}
	return nil
}

// responsesInputText extracts user-authored text from a Responses `input`
// value: a bare string, or an array of items. Items with a role other than
// "user" (assistant, system, tool output) are skipped; role-less items (bare
// input_text) are user-authored by construction.
func responsesInputText(raw json.RawMessage) []string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []string{s}
	}
	var items []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil
	}
	var out []string
	for _, it := range items {
		if it.Role != "" && it.Role != "user" {
			continue
		}
		out = append(out, contentText(it.Content)...)
	}
	return out
}
