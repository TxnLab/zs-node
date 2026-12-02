/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/llm"
)

// Mode selects how invasive the interrogation is.
type Mode string

const (
	// ModeNone reads nothing but the model list — enough to name the models,
	// nothing about the deployment's behavior.
	ModeNone Mode = "none"
	// ModePassive reads metadata endpoints only (/v1/models, /props,
	// /api/v1/models, /api/tags, /version). Zero cost, zero side effects, but
	// tool-use / reasoning / vision / native-Responses stay unknown on vLLM
	// and generic passthrough backends.
	ModePassive Mode = "passive"
	// ModeFull adds the active micro-probes: bounded, ≤16-token requests that
	// establish what this deployment actually does.
	ModeFull Mode = "full"
)

// ParseMode validates a --probe flag value.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.ToLower(strings.TrimSpace(s))) {
	case ModeNone:
		return ModeNone, nil
	case ModePassive:
		return ModePassive, nil
	case ModeFull, "":
		return ModeFull, nil
	default:
		return "", fmt.Errorf("invalid probe mode %q (want none|passive|full)", s)
	}
}

// Target is the backend under interrogation.
type Target struct {
	// BaseURL is the operator's answer to "where is your OpenAI-compatible
	// API root". It may be wrong (missing the /v1 segment is the classic
	// case) — resolveBase corrects it.
	BaseURL string
	APIKey  string
	// HTTP is optional; nil builds a client with a sane per-request timeout.
	// The probe never streams for long, so unlike the serving path it wants a
	// real timeout rather than 0.
	HTTP *http.Client

	// AllowUpstreamRetention mirrors the serving path's opt-out
	// (config.LLMConfig.PermitsUpstreamRetention) so the probe sends the same
	// request the node would. Under an enforced constraint a model can route
	// differently or not at all, so a capability verdict taken with a different
	// constraint describes a different request — which is the whole reason the
	// pin is applied here at all.
	//
	// Exported because internal/cli builds Target literals. An opt-OUT, so the
	// zero value enforces: doctor threads the operator's config, and the init
	// wizard — which runs before a config exists — probes under the pin, which
	// is the right default for deciding what an operator COULD serve.
	AllowUpstreamRetention bool

	// trace, step and model label and capture this Target's requests. They are
	// unexported and set through the value-receiver helpers below, which is the
	// whole design: Target is passed BY VALUE everywhere, so each probe (and
	// each per-model goroutine) narrows its own copy without touching a shared
	// one. No probe signature has to grow a label parameter, and there is
	// nothing to race on.
	trace *Tracer
	step  string
	model string
}

// WithTracer returns a copy of t that records every request it makes.
func (t Target) WithTracer(tr *Tracer) Target { t.trace = tr; return t }

// pinPrivacy applies this upstream's mandatory privacy constraints to an
// outbound probe body, honouring the operator's opt-out.
//
// It exists as ONE function because the two body-carrying legs — `do` and
// `doStreamPeekRaw`, which cannot share a path since the latter builds its own
// request to read a bounded prefix and hang up — previously hand-mirrored this
// call. That mirroring is how `doStreamPeekRaw` came to be missing the pin
// entirely once already, and a second copy of the opt-out check would be the
// same defect waiting to happen in the other direction: enforcing where the
// serving path does not.
//
// Both callers still get their own error shape, because they return different
// types; only the decision is shared.
func (t Target) pinPrivacy(fullURL string, body []byte) ([]byte, error) {
	if t.AllowUpstreamRetention {
		return body, nil
	}
	return inject.EnforceUpstreamPrivacy(body, inject.InferDialect(fullURL))
}

// at returns a copy of t labelled with the probe step about to run. Step names
// are a fixed vocabulary ("tool_use.required", "reasoning.baseline", ...) so a
// trace file can be filtered by what was being established.
func (t Target) at(step string) Target { t.step = step; return t }

// forModel returns a copy of t labelled with the model under test.
func (t Target) forModel(id string) Target { t.model = id; return t }

// Options tunes one Interrogate call.
type Options struct {
	Mode Mode
	// Models restricts active probing to these ids. Empty = every discovered
	// model. Passive discovery always covers everything.
	Models []string
	// Offline skips the models.dev catalog fetch.
	Offline bool
	// CatalogURL overrides the models.dev endpoint (tests).
	CatalogURL string
	// CacheDir is where the catalog snapshot is cached. Empty disables the
	// on-disk cache.
	CacheDir string
	// MaxActiveModels bounds how many models get the active probe suite, so
	// pointing at a gateway advertising 300 models doesn't fire thousands of
	// requests. 0 uses defaultMaxActiveModels.
	MaxActiveModels int
	// Tracer, when set, captures every HTTP exchange as JSONL. nil = no
	// capture; see trace.go for why a raw dump is safe here specifically.
	Tracer *Tracer
	// CompareResponsesPaths runs the two-turn tool round-trip down both the
	// native /v1/responses route and the responses→chat translator, the
	// empirical answer to llm.openai.translate_responses_to_chat. Requires
	// ModeFull and a tool-capable model; costs up to 6 extra requests.
	CompareResponsesPaths bool
	// SkipResponsesRoutes leaves the per-model /v1/responses route probe out
	// of the endpoint matrix. Doctor sets it because it runs ResponsesRoutes
	// itself, over the node's own boot set of models rather than the probe's
	// targets.
	SkipResponsesRoutes bool
	// ABModel names the model the comparison runs against. Empty picks the
	// first probed model that accepted tools.
	ABModel string
}

// defaultMaxActiveModels bounds the active-probe fan-out. A self-hosted
// runtime serves one or a few models, so this only ever bites on a hosted
// gateway with a huge catalog — where the operator almost certainly wants to
// name the handful they intend to serve via --models anyway.
const defaultMaxActiveModels = 8

// catalogNotDeploymentFactor separates "a backend serving more models than we
// want to probe" from "an aggregator's entire inventory". Past this multiple of
// the cap on a REMOTE backend, the alphabetically-first few are so unlikely to
// be the operator's picks that probing them is pure spend, so activeProbeTargets
// probes none. Deliberately loose — a deployment serving 30-odd models still
// gets its capped sample; OpenRouter's 400+ does not.
const catalogNotDeploymentFactor = 4

// maxDiscoveryConcurrency bounds the fan-out of the discovery/identity passes
// (HuggingFace coordinate lookups, Ollama /api/show). Active probing is already
// capped at defaultMaxActiveModels, but discovery runs over EVERY advertised
// model — point the wizard at a gateway listing hundreds and an unbounded
// goroutine-per-model would open hundreds of simultaneous outbound requests
// (FD/ephemeral-port exhaustion, HuggingFace rate-limit bans). Kept in step
// with the active-probe cap.
const maxDiscoveryConcurrency = 8

// probeTimeout bounds a single probe request. Generous enough for a cold
// model load on a local runtime, short enough that an unreachable host fails
// the wizard quickly.
const probeTimeout = 30 * time.Second

// dnsLookupTimeout bounds the local-vs-public DNS resolution in IsLocalTarget.
// Short and cancellable so a blackholed hostname can't stall the wizard for the
// OS resolver's full (often multi-second, uncancellable) default.
const dnsLookupTimeout = 3 * time.Second

// stripURLUserinfo removes any userinfo (the `user:pass@` component) from a URL
// and reports whether it removed any. Credentials an operator embeds in the
// base URL would otherwise be echoed into report fields, evidence URLs, error
// strings, and the generated config — auth belongs in the API key (a Bearer
// header the probe carries separately), never the URL. Returns the input
// unchanged (and false) when it has no userinfo or doesn't parse.
func stripURLUserinfo(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw, false
	}
	u.User = nil
	return u.String(), true
}

// truncateBytes trims s to at most n bytes without splitting a UTF-8 rune,
// appending an ellipsis when it cut. The budget is in bytes (report fields are
// byte-bounded), but the cut lands on a rune boundary so the result is always
// valid UTF-8 rather than a mojibake final character.
func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "…"
}

// client returns the HTTP client to use, defaulting to one with probeTimeout.
func (t Target) client() *http.Client {
	if t.HTTP != nil {
		return t.HTTP
	}
	return &http.Client{Timeout: probeTimeout}
}

// hostRoot is scheme://host of the target — where the native metadata
// endpoints live (/props, /api/v1/models, /api/tags, /version), as opposed to
// the OpenAI API root which may sit under a path.
func hostRoot(base string) string {
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

// IsLocalTarget reports whether the target is on this machine or this
// network. Active probes against such a backend are free, so the wizard runs
// them without asking; a public endpoint costs the operator real money and
// gets a confirmation prompt instead.
//
// A hostname that doesn't resolve is treated as public — fail safe (ask
// before spending), not fail open.
//
// Resolution is bounded by ctx (and dnsLookupTimeout) so a blackholed hostname
// can't stall the wizard on the OS resolver's full, uncancellable default.
func IsLocalTarget(ctx context.Context, rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	host := u.Hostname()
	if strings.EqualFold(host, "localhost") {
		return true
	}
	var ips []net.IP
	if ip := net.ParseIP(host); ip != nil {
		ips = append(ips, ip)
	} else {
		lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
		defer cancel()
		resolved, err := (&net.Resolver{}).LookupIPAddr(lookupCtx, host)
		if err != nil {
			return false
		}
		for _, a := range resolved {
			ips = append(ips, a.IP)
		}
	}
	if len(ips) == 0 {
		return false
	}
	for _, ip := range ips {
		if !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() {
			return false
		}
	}
	return true
}

// httpResult is the raw outcome of one probe request.
type httpResult struct {
	Status  int
	Body    []byte
	Latency time.Duration
	Err     error
	// Header is the response's headers; nil when no response arrived.
	Header http.Header
}

// ok reports a 2xx with no transport error.
func (r httpResult) ok() bool { return r.Err == nil && r.Status >= 200 && r.Status < 300 }

// errText renders the failure for a report field: the transport error, or the
// upstream's own error message when it sent one. Bodies are truncated —
// they're upstream *error* text (never prompt or completion content, which the
// probe supplies itself and never logs), but an unbounded blob in a report is
// still noise.
func (r httpResult) errText() string {
	if r.Err != nil {
		return r.Err.Error()
	}
	if r.ok() {
		return ""
	}
	// Only quote a structured (OpenAI-shaped) error message. A non-JSON body
	// is almost always a proxy/server HTML error page ("<!DOCTYPE html>…
	// Internal Server Error"), which is noise in a finding and tells the
	// operator nothing actionable — collapse it to the bare status.
	msg := upstreamErrorMessage(r.Body)
	if msg == "" {
		return fmt.Sprintf("HTTP %d", r.Status)
	}
	return truncateBytes(msg, 400)
}

// result projects an httpResult onto the report's endpoint-matrix row.
func (r httpResult) result() EndpointResult {
	return EndpointResult{
		Probed:  true,
		OK:      r.ok(),
		Status:  r.Status,
		Latency: fmtLatency(r.Latency),
		Err:     r.errText(),
	}
}

// upstreamErrorMessage pulls the human-readable message out of an
// OpenAI-shaped error body ({"error":{"message":...}}), tolerating the flat
// {"message":...} and {"detail":...} shapes vLLM and FastAPI use.
func upstreamErrorMessage(body []byte) string {
	var shaped struct {
		Error struct {
			Message string `json:"message"`
			Code    any    `json:"code"`
		} `json:"error"`
		Message string          `json:"message"`
		Detail  json.RawMessage `json:"detail"`
	}
	if err := json.Unmarshal(body, &shaped); err != nil {
		return ""
	}
	if shaped.Error.Message != "" {
		return shaped.Error.Message
	}
	if shaped.Message != "" {
		return shaped.Message
	}
	if len(shaped.Detail) > 0 {
		var s string
		if json.Unmarshal(shaped.Detail, &s) == nil {
			return s
		}
		return strings.TrimSpace(string(shaped.Detail))
	}
	return ""
}

// probeRetries / probeRetryBackoff bound the in-place retry of a transient
// upstream failure (429 / 502 / 503 / 504) on an active probe. Without it, a
// single overload blip during e.g. the tool-use probe reads identically to a
// real "this deployment rejects tools" and bakes a wrong tool_use: false into
// the config — see isTransient and the capability probes. The metadata GETs
// are already soft-fail, so only the POST verbs retry.
const (
	probeRetries      = 2
	probeRetryBackoff = 300 * time.Millisecond
)

// get issues a GET and reads the whole body. Every probe request is bounded
// by the client's timeout and by ctx. No retry — the fingerprint GETs are all
// soft-fail, so a transient miss just means a signal was skipped.
func (t Target) get(ctx context.Context, fullURL string) httpResult {
	return t.do(ctx, http.MethodGet, fullURL, nil, false)
}

// post issues a JSON POST, retrying a transient status a bounded number of
// times so an overload blip during an active probe doesn't get mistaken for a
// definitive capability verdict.
func (t Target) post(ctx context.Context, fullURL string, body []byte) httpResult {
	return t.postRetrying(ctx, fullURL, body, false)
}

// postStream issues a JSON POST asking for SSE and returns the raw stream
// body. The probe requests one token, so the whole stream is a handful of
// frames; reading it fully is bounded. Retries transient statuses like post.
func (t Target) postStream(ctx context.Context, fullURL string, body []byte) httpResult {
	return t.postRetrying(ctx, fullURL, body, true)
}

func (t Target) postRetrying(ctx context.Context, fullURL string, body []byte, stream bool) httpResult {
	res := t.do(ctx, http.MethodPost, fullURL, body, stream)
	for attempt := 0; attempt < probeRetries && isTransient(res); attempt++ {
		select {
		case <-ctx.Done():
			return res
		case <-time.After(probeRetryBackoff):
		}
		res = t.do(ctx, http.MethodPost, fullURL, body, stream)
	}
	return res
}

// streamPeekBytes bounds how much of an ACCEPTED stream postStreamPeek reads
// before hanging up. Sized to cover the first frame or two of SSE (a chat
// chunk's JSON envelope dwarfs its content), which is all that is needed to
// establish "the backend did not reject this" — the only thing an accepted
// response tells the max-output probe.
const streamPeekBytes = 1024

// postStreamPeek issues a streaming JSON POST and stops reading as soon as the
// response is characterized. A rejection is read in full (bounded by
// maxProbeBody like every other probe) because the error text IS the signal; an
// accepted stream is abandoned after streamPeekBytes and the body closed, which
// drops the connection and makes the upstream cancel the generation.
//
// This exists for probeMaxOutput, whose request deliberately asks for an absurd
// number of tokens. Against a backend that clamps rather than rejects, reading
// that response to completion would generate — and on a metered gateway bill —
// a full-length completion at the model's real ceiling, to learn nothing.
func (t Target) postStreamPeek(ctx context.Context, fullURL string, body []byte) httpResult {
	res := t.doStreamPeek(ctx, fullURL, body)
	for attempt := 0; attempt < probeRetries && isTransient(res); attempt++ {
		select {
		case <-ctx.Done():
			return res
		case <-time.After(probeRetryBackoff):
		}
		res = t.doStreamPeek(ctx, fullURL, body)
	}
	return res
}

func (t Target) doStreamPeek(ctx context.Context, fullURL string, body []byte) httpResult {
	reqHdr, respHdr, res := t.doStreamPeekRaw(ctx, fullURL, body)
	t.trace.record(t.step, t.model, http.MethodPost, fullURL, reqHdr, body, res, respHdr)
	return res
}

func (t Target) doStreamPeekRaw(ctx context.Context, fullURL string, body []byte) (http.Header, http.Header, httpResult) {
	start := time.Now()
	// This leg does NOT pass through Target.do — it builds its own request so it
	// can read a bounded prefix and hang up — so the privacy pin has to be
	// applied here too. `do`'s godoc calls itself "the single seam every probe
	// request passes through", and that was false for exactly this path: a
	// prompt-shaped body reaching the same third party with no constraint on it.
	// Same fail-closed rule, and the parse error is likewise not wrapped in.
	shaped, perr := t.pinPrivacy(fullURL, body)
	if perr != nil {
		return nil, nil, httpResult{
			Err:     errors.New("cannot pin upstream privacy constraints onto this request"),
			Latency: time.Since(start),
		}
	}
	body = shaped

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
	if err != nil {
		return nil, nil, httpResult{Err: err, Latency: time.Since(start)}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if t.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	resp, err := t.client().Do(req)
	if err != nil {
		return req.Header, nil, httpResult{Err: err, Latency: time.Since(start)}
	}
	// Closing an unread body is the cost bound: the transport drops the
	// connection (or sends RST_STREAM under h2) and the upstream aborts
	// generation, exactly as it would for any client that disconnects mid-stream.
	defer resp.Body.Close()
	limit := int64(maxProbeBody)
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		limit = streamPeekBytes
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	return req.Header, resp.Header,
		httpResult{Status: resp.StatusCode, Body: data, Latency: time.Since(start), Err: err, Header: resp.Header}
}

// isTransient reports whether a probe result is a retryable upstream overload
// (429 / 502 / 503 / 504) rather than a definitive answer. Such a status is
// NOT evidence that the deployment lacks a capability — the capability probes
// must not record a negative from it. A transport error is handled separately
// (res.Err != nil) and is also not a capability signal.
func isTransient(res httpResult) bool {
	return res.Err == nil && llm.IsRetryableStatus(res.Status)
}

// looksJSON reports whether a body is a JSON object or array — the shape a
// structured OpenAI error takes. An HTML error page ("<!DOCTYPE html>…") or a
// bare text string is not, which is how a server-level failure is told apart
// from a model-level rejection.
func looksJSON(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

// serverErrored reports a server-level failure as opposed to a request-level
// rejection: a 5xx, or any non-2xx whose body isn't JSON (an HTML error page
// from a reverse proxy or a crashed runtime). Neither is evidence about a
// model's capabilities — an embedding model 500-ing on a chat request, or LM
// Studio returning an HTML 500, must not be read as "this model can't do X".
func serverErrored(res httpResult) bool {
	if res.Err != nil {
		return false // a transport error is handled separately
	}
	if res.Status >= 500 {
		return true
	}
	return res.Status >= 400 && !looksJSON(res.Body)
}

// conclusiveNegative reports whether a probe response is a trustworthy "this
// deployment does not support the capability" signal. Only a 4xx (the request
// was rejected as invalid for this model) with a structured JSON error body
// qualifies. A 5xx, an HTML/plain error page, a transient overload, or a
// transport error are all inconclusive — the probe must leave the field to a
// weaker layer (catalog / runner) rather than bake a false negative.
func conclusiveNegative(res httpResult) bool {
	if res.Err != nil || res.Status < 400 || res.Status >= 500 {
		return false
	}
	return looksJSON(res.Body)
}

// maxProbeBody bounds how much of a probe response is read. A one-token
// completion is a few hundred bytes; an error page from a misrouted proxy can
// be megabytes of HTML.
const maxProbeBody = 1 << 20

// do is the single choke point every hand-rolled probe request passes through
// (get / post / postStream / postRetrying all funnel here), which is what makes
// it the one place the tracer has to hook.
func (t Target) do(ctx context.Context, method, fullURL string, body []byte, stream bool) httpResult {
	// The daemon pins mandatory privacy constraints onto every outbound body
	// (OpenAIPassthrough.enforcePrivacy), so the probe must too — on THIS seam
	// rather than at each call site, because it is the single point every probe
	// request passes through and the per-leg mirrors of the other shapers have
	// already shown how easily a new call site skips one.
	//
	// Two things ride on it. The probe's answers are supposed to describe the
	// request the daemon actually sends, and under an enforced constraint a
	// model can route differently or not at all — an A/B recommendation or a
	// capability verdict taken without it is about a different request. And the
	// probe talks to the same third party the serving path does, so skipping it
	// would leave one class of outbound request unprotected.
	//
	// Dialect comes from fullURL, not t.BaseURL: some probes reach host-relative
	// endpoints off a different root, and the host in the URL being posted to is
	// what decides. Fails CLOSED — a body that cannot carry the constraints is
	// not sent.
	//
	// The parse error is deliberately NOT wrapped in: json.SyntaxError quotes the
	// offending byte, and this error string reaches the operator's terminal and
	// the trace file. Probe bodies are node-authored rather than payer prompts,
	// so no real prompt byte can reach a log here — but the llm-side twin
	// (newUpstreamPrivacyRefusal) drops the parse error for exactly this reason,
	// and one half of a rule that quotes bodies while the other does not is how
	// the rule stops being a rule.
	shaped, err := t.pinPrivacy(fullURL, body)
	if err != nil {
		return httpResult{Err: errors.New("cannot pin upstream privacy constraints onto this request")}
	}
	body = shaped

	reqHdr, respHdr, res := t.doRaw(ctx, method, fullURL, body, stream)
	t.trace.record(t.step, t.model, method, fullURL, reqHdr, body, res, respHdr)
	return res
}

// doRaw performs the request and returns the headers alongside the result, so
// do can record them without rebuilding the request.
func (t Target) doRaw(ctx context.Context, method, fullURL string, body []byte, stream bool) (http.Header, http.Header, httpResult) {
	start := time.Now()
	var rdr io.Reader
	if body != nil {
		rdr = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return nil, nil, httpResult{Err: err, Latency: time.Since(start)}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if stream {
		req.Header.Set("Accept", "text/event-stream")
	} else {
		req.Header.Set("Accept", "application/json")
	}
	if t.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+t.APIKey)
	}
	resp, err := t.client().Do(req)
	if err != nil {
		return req.Header, nil, httpResult{Err: err, Latency: time.Since(start)}
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	return req.Header, resp.Header,
		httpResult{Status: resp.StatusCode, Body: data, Latency: time.Since(start), Err: err, Header: resp.Header}
}

// joinURL concatenates a root and a bare path, tolerating a trailing slash on
// the root.
func joinURL(root, path string) string {
	return strings.TrimRight(root, "/") + path
}

// baseCandidates returns the API roots to try for a given operator answer,
// most-likely first. The operator's own value always goes first — when it
// works, nothing is "corrected".
//
// The suffixes cover the two real footguns: a base_url given as the bare host
// (which config's warnIfBaseURLLacksAPIPath only warns about at startup), and
// a non-/v1-rooted gateway like z.ai's /api/paas/v4.
func baseCandidates(base string) []string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if base == "" {
		return nil
	}
	out := []string{base}
	seen := map[string]bool{base: true}
	// Only try appending a version segment when the given URL doesn't already
	// have a path — appending /v1 to ".../v1" is never the fix.
	if u, err := url.Parse(base); err == nil && (u.Path == "" || u.Path == "/") {
		for _, suffix := range []string{"/v1", "/api/v1", "/api/paas/v4", "/openai/v1"} {
			cand := base + suffix
			if !seen[cand] {
				out = append(out, cand)
				seen[cand] = true
			}
		}
	}
	return out
}

// modelListLooksOpenAI reports whether a body is an OpenAI-shaped model list.
// The `data` array must be present; an empty one still counts (a runtime with
// no model loaded is reachable, just idle).
func modelListLooksOpenAI(body []byte) bool {
	var probe struct {
		Data *[]json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &probe); err != nil {
		return false
	}
	return probe.Data != nil
}
