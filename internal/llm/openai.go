/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/selection"
)

// OpenAIPassthrough forwards OpenAI-compatible JSON to an upstream base URL.
// It injects the configured bearer key on every outbound call and never
// forwards client-supplied auth headers — matches the proxy's security model.
//
// BaseURL is the upstream's OpenAI-compatible API **root** — bare endpoint
// paths (/chat/completions, /responses, /models, /models/{id}) are appended
// directly. Operators put the version segment in base_url themselves
// (typically /v1), which is what lets non-/v1-rooted upstreams (e.g. z.ai
// at https://api.z.ai/api/paas/v4) work.
//
// hostRoot is scheme+host parsed out of BaseURL — runtime-aware subclasses
// (LM Studio's /api/v1/models, llama.cpp's /props) read native-metadata
// endpoints that live at the host root, not under the OpenAI API root.
type OpenAIPassthrough struct {
	BaseURL  string
	APIKey   string
	Client   *http.Client
	log      *slog.Logger
	hostRoot string
	retry    retryPolicy
	// debugDumpErrors is a DEV-ONLY escape hatch (off by default): when set,
	// every non-2xx upstream response triggers a human-readable dump of the
	// request the node sent AND the upstream's error response to
	// debugDumpWriter. It deliberately bypasses the prompt/response
	// non-retention invariant, so config validation rejects it under
	// tee.mode != none and emits a loud startup WARN otherwise. See
	// dumpUpstreamError.
	debugDumpErrors bool
	// debugDumpWriter is where dumpUpstreamError writes; nil means os.Stderr.
	// Exists so tests can capture the dump without scraping the process's
	// stderr. The dump goes to a raw io.Writer, never through slog, so it
	// stays out of structured log sinks/forwarders by construction.
	debugDumpWriter io.Writer
	// logRawUsage, when set, makes the provider emit each upstream `usage`
	// object verbatim at INFO — a diagnostic toggle (llm.openai.log_raw_usage)
	// for confirming which cache/token fields a provider actually reports (e.g.
	// whether z.ai/GLM surfaces a cached-token field we don't yet extract). The
	// usage object is counts-only — no prompt/response content — so unlike
	// debugDumpErrors this does NOT bypass the non-retention invariant. Off by
	// default. See maybeLogRawUsage.
	logRawUsage bool
	// requireZDR, when set, makes every prompt-carrying call (postJSON /
	// postStream) refuse an otherwise-successful upstream response that did
	// NOT confirm zero data retention via the x-zero-data-retention header.
	// buildProvider wires it on unconditionally for a detected xAI base_url
	// (config.RequiresZeroDataRetention) — no operator opt-out. Off for every
	// other upstream. See WithRequireZDR.
	requireZDR bool
	// refuseWatermark is requireZDR's sibling with the opposite polarity: it
	// refuses a response whose x-watermark header IS "true". See
	// WithRefuseWatermark.
	refuseWatermark bool
	// allowUpstreamRetention releases the OpenRouter privacy pin — see
	// enforcePrivacy and WithAllowUpstreamRetention. It is spelled as an
	// opt-OUT so the zero value ENFORCES: a constructor that never calls the
	// builder, and any future call site that forgets to, still pins. That is
	// the safety property the dialect-derived gate used to get by having no
	// field at all, preserved in the one shape that also admits the operator's
	// choice.
	allowUpstreamRetention bool
	// attestor, when set, is the upstream-attestation verifier. Its
	// presence is what turns on BOTH halves of the guarantee: the
	// protocol's constraint pinned onto every outbound body in
	// enforcePrivacy, and the per-request check after a successful
	// response. One field rather than two, because a node
	// that pinned without checking would advertise evidence it never
	// gathers, and one that checked without pinning would be verifying
	// an outcome it did not require. See WithUpstreamAttestation.
	attestor UpstreamAttestor
	// dialect is the upstream vendor's wire dialect, derived from BaseURL in
	// the constructor rather than wired by the caller: it is a pure function of
	// the URL, so deriving it removes any way to forget it. Consumed by the
	// chat entrypoints to apply dialect-gated request shaping
	// (inject.PreserveThinking). DialectGeneric for everything unrecognized,
	// which shapes nothing.
	dialect inject.Dialect
}

// zdrHeader is xAI's per-response zero-data-retention confirmation header.
// xAI sets it to "true" on every API response when the org has ZDR enabled;
// anything else (false, absent, malformed) means NOT confirmed.
const zdrHeader = "x-zero-data-retention"

// zdrConfirmed reports whether the upstream affirmatively signalled zero data
// retention on this response.
func zdrConfirmed(h http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get(zdrHeader)), "true")
}

// watermarkHeader is xAI's per-response output-watermark report. xAI documents
// "true" as watermarked and anything else, absent included, as not.
const watermarkHeader = "x-watermark"

// outputWatermarked reports whether the upstream marked this response's output
// as watermarked. Absent is NOT watermarked, the reverse of zdrConfirmed's
// reading of absent, because xAI documents an absent header as unwatermarked.
// Refusing on absence would refuse responses xAI says are clean.
func outputWatermarked(h http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(h.Get(watermarkHeader)), "true")
}

// retryPolicy bounds in-place retries of a transient upstream failure
// (429 / 502 / 503 / 504, or a pre-response transport error). The zero
// value (maxRetries == 0) disables retries entirely — the safe default
// for tests and any constructor that doesn't opt in via WithRetry.
type retryPolicy struct {
	maxRetries int           // additional attempts after the first; 0 = no retry
	baseDelay  time.Duration // first backoff; doubles each attempt (full-jitter)
	maxDelay   time.Duration // per-attempt ceiling (also caps a large Retry-After)
	totalCap   time.Duration // ceiling on cumulative backoff across all retries
}

// minRetryBackoff floors every computed backoff so an allowed retry is never a
// zero-delay spin. Only reachable when baseDelay is 0 — i.e. a direct WithRetry
// caller that bypassed the config validator (which backfills a non-zero
// default); real configs sit three orders of magnitude above it.
const minRetryBackoff = time.Millisecond

// NewOpenAIPassthrough returns a ready-to-use provider. A nil client falls
// back to an http.Client with no timeout (required for long SSE streams).
func NewOpenAIPassthrough(baseURL, apiKey string, timeout time.Duration, log *slog.Logger) *OpenAIPassthrough {
	trimmed := strings.TrimRight(baseURL, "/")
	hostRoot := ""
	if u, err := url.Parse(trimmed); err == nil && u.Scheme != "" && u.Host != "" {
		hostRoot = u.Scheme + "://" + u.Host
	}
	if hostRoot == "" && log != nil {
		// Malformed base_url with no derivable scheme+host — lmstudio's
		// /api/v1/models and llama.cpp's /props will fall back to BaseURL
		// concatenation (already broken in this state, but at least the
		// operator gets a breadcrumb pointing at the misconfigured field).
		// config validation rejects URLs without an http(s) prefix so this
		// should be unreachable in practice; defense in depth.
		log.Warn("llm.openai.base_url did not parse to a scheme+host; host-relative native-metadata endpoints will fall back to BaseURL concatenation",
			slog.String("base_url", baseURL))
	}
	return &OpenAIPassthrough{
		BaseURL:  trimmed,
		APIKey:   apiKey,
		Client:   &http.Client{Timeout: timeout},
		log:      log,
		hostRoot: hostRoot,
		dialect:  inject.InferDialect(trimmed),
	}
}

// WithRetry enables bounded in-place retries of transient upstream failures
// and returns the receiver for chaining. buildProvider wires this for all
// three OpenAI-compatible providers (openai_passthrough / lmstudio / llamacpp)
// from the operator's llm.openai.* knobs — the lmstudio/llamacpp wrappers
// embed this struct, so they inherit the retrying methods. local / vertexai
// use a different client and never opt in. maxRetries <= 0 is a no-op (leaving
// the zero-value, retry-disabled policy in place).
func (p *OpenAIPassthrough) WithRetry(maxRetries int, base, maxDelay, totalCap time.Duration) *OpenAIPassthrough {
	if maxRetries < 0 {
		maxRetries = 0
	}
	p.retry = retryPolicy{maxRetries: maxRetries, baseDelay: base, maxDelay: maxDelay, totalCap: totalCap}
	return p
}

// WithDebugDumpErrors toggles the DEV-ONLY upstream-error dump and returns the
// receiver for chaining. buildProvider wires it from llm.openai.debug_dump_errors
// for all three OpenAI-compatible providers (the lmstudio/llamacpp wrappers embed
// this struct, so they inherit the behavior). Off is the safe default; config
// validation refuses to enable it under tee.mode != none. See dumpUpstreamError.
func (p *OpenAIPassthrough) WithDebugDumpErrors(on bool) *OpenAIPassthrough {
	p.debugDumpErrors = on
	return p
}

// WithRawUsageLog toggles the diagnostic raw-usage log (llm.openai.log_raw_usage)
// and returns the receiver for chaining. buildProvider wires it for the three
// OpenAI-compatible providers (the lmstudio/llamacpp wrappers embed this struct,
// so they inherit it). It captures the upstream's TRUE usage object even when
// the client used /v1/responses, because translate_responses_to_chat calls
// ChatCompletionStream underneath — so it logs the raw chat usage before our
// translator re-marshals it (the responses path would otherwise only expose the
// node's re-synthesized usage). Off is the safe default.
func (p *OpenAIPassthrough) WithRawUsageLog(on bool) *OpenAIPassthrough {
	p.logRawUsage = on
	return p
}

// WithRequireZDR enables the zero-data-retention guard and returns the receiver
// for chaining. When on, every prompt-carrying call refuses an otherwise
// successful upstream response whose x-zero-data-retention header is not "true"
// (see the postJSON / postStream checks) — the node's parity for xAI's
// org-level ZDR, which store:false alone does NOT provide. buildProvider wires
// it on **unconditionally for a detected xAI base_url** (config.RequiresZeroDataRetention)
// — there is no operator opt-out — and off for every other upstream; the
// lmstudio/llamacpp wrappers embed this struct, so they inherit it. This is the
// ongoing enforcement; the startup usage probe (llm.VerifyUsageReporting) runs a
// real inference whose response this guard inspects, so a non-ZDR xAI fails to
// boot rather than serving.
func (p *OpenAIPassthrough) WithRequireZDR(on bool) *OpenAIPassthrough {
	p.requireZDR = on
	return p
}

// WithRefuseWatermark enables the output-watermark guard and returns the
// receiver for chaining. When on, every prompt-carrying call refuses an
// otherwise successful response carrying x-watermark: true. xAI has no request
// flag to disable watermarking (it is a per-model team setting in its
// console), so checking the response is the only lever the node has.
// buildProvider wires it on unconditionally for a detected xAI base_url
// (config.RefusesWatermarkedOutput), with no operator opt-out. Because the
// setting is per model, boot checks every declared model, not just the one the
// usage probe runs (verifyWatermarkCoverage in main.go).
func (p *OpenAIPassthrough) WithRefuseWatermark(on bool) *OpenAIPassthrough {
	p.refuseWatermark = on
	return p
}

// refusePolicy returns the local refusal for a successful response's headers,
// or nil.
func (p *OpenAIPassthrough) refusePolicy(h http.Header) *ProviderRefusalError {
	return HeaderRefusal(p.requireZDR, p.refuseWatermark, h)
}

// HeaderRefusal is the one statement of the response-header gates, shared by
// the text and image providers so their precedence cannot drift, and by
// doctor, so its verdict on a probe's response is the daemon's. ZDR is
// checked first: a retained response is the worse outcome, so its refusal is
// the one the payer and the operator see when both apply.
func HeaderRefusal(requireZDR, refuseWatermark bool, h http.Header) *ProviderRefusalError {
	if requireZDR && !zdrConfirmed(h) {
		return newZeroDataRetentionRefusal()
	}
	if refuseWatermark && outputWatermarked(h) {
		return newWatermarkedOutputRefusal()
	}
	return nil
}

// WithAllowUpstreamRetention releases the OpenRouter privacy pin and returns the
// receiver for chaining. See enforcePrivacy for what that costs.
//
// Feed it config.LLMConfig.PermitsUpstreamRetention(), NEVER the raw
// AllowUpstreamRetention field. The predicate ANDs in the dialect, so it is
// false on every upstream that has no pin to release; the raw field is not.
// Today that distinction is invisible — inject.EnforceUpstreamPrivacy already
// no-ops off p.dialect, so a stray `true` on an OpenAI base_url short-circuits
// something that was going to return the body unchanged anyway. It stops being
// invisible the moment a second dialect is added to that gate: the raw field
// would release the pin for THAT upstream too, while
// config.EnforcesUpstreamPrivacy — which still ANDs `== DialectOpenRouter` —
// kept advertising upstream_enforced. Pinning one posture while hashing another
// is the failure config.RetentionForModel's one-resolver rule exists to prevent.
func (p *OpenAIPassthrough) WithAllowUpstreamRetention(on bool) *OpenAIPassthrough {
	p.allowUpstreamRetention = on
	return p
}

// UpstreamAttestor is the per-request half of an appraised upstream: the
// pre-egress lease check, the protocol's body constraint, and (ACI/1 §7) the
// receipt check after the response. A protocol with no per-response document
// implements the post-hoc halves as no-ops.
//
// The interface lives here rather than in internal/upstreamattest so this
// package does not depend on that one — the dependency runs the other way at
// construction time, and inverting it would put the gateway's HTTP client and
// its Intel chain verifier behind every provider in the tree.
type UpstreamAttestor interface {
	// VerifyResponse checks the receipt named in hdr against the live
	// lease. model is the id the node requested; responseBody is the
	// exact bytes received. Its error refuses the response.
	VerifyResponse(ctx context.Context, hdr http.Header, model string, responseBody []byte) error

	// StreamServed reports a completed stream for post-hoc verification.
	//
	// SEPARATE FROM VerifyResponse BECAUSE ITS FAILURE CANNOT REFUSE
	// ANYTHING. By the time a receipt exists the frames are delivered, so
	// the only actions left are to revoke the lease — which refuses the
	// NEXT request — and to log. Returning an error here would tempt a
	// caller into failing a response the payer has already received and
	// paid for, after the prompt has already been sent.
	StreamServed(ctx context.Context, hdr http.Header, model string)

	// RequireLive reports whether the appraisal still holds, and is the ONE
	// check that runs before the prompt leaves this process.
	//
	// IT IS WHAT MAKES A REVOCATION MEAN ANYTHING. The post-hoc halves above
	// cannot carry that weight and the asymmetry between them is why: a
	// revoked lease makes VerifyResponse refuse, so the non-streaming path
	// fails closed, while StreamServed has nothing left to refuse and can
	// only log — so without a pre-egress gate a node whose lease was revoked
	// goes on serving every streamed request in full, one WARN line each,
	// until a later refresh happens to pass. Streaming is the dominant chat
	// path, so that is the whole feature silently off.
	//
	// The reachable causes are routine, not adversarial: a wrong
	// llm.openai.api_key answers 404 on a receipt fetch (§7.6 makes that
	// indistinguishable from an expired id), the keyset reaches its
	// not_after with no successful refresh, or the gateway redeploys onto an
	// image the policy refuses. The SPKI pin is not a backstop for the last
	// one — dstack derives TLS keys from app_id, so a compose-hash change
	// under a stable app_id keeps the pinned key valid.
	RequireLive() error

	// PinRequest applies the protocol's per-request constraint to an
	// outbound body: ACI/1's §5.3 serving constraint, or tinfoil/v3's
	// per-payer cache namespace. payer is the admitted payer (WithPayerScope),
	// empty when the request has none. Its error refuses the request, because
	// the constraint is part of what the tier claims.
	PinRequest(payer string, body []byte) ([]byte, error)
}

type payerScopeKey struct{}

// payerScopeValue is a named type, never a bare string, because a context's
// String() prints a string value verbatim and prints any other type by name:
// a context that reaches a log line must not carry the payer's address there.
type payerScopeValue string

// WithPayerScope marks ctx with the payer the request was admitted for. It
// reaches the upstream attestor, which scopes per-payer upstream state by it
// (Tinfoil's prompt-cache namespace). Every round of a tool loop rides the
// same context, so they share that scope too.
func WithPayerScope(ctx context.Context, payer string) context.Context {
	if payer == "" {
		return ctx
	}
	return context.WithValue(ctx, payerScopeKey{}, payerScopeValue(payer))
}

// PayerScope is the payer WithPayerScope recorded, or "".
func PayerScope(ctx context.Context) string {
	s, _ := ctx.Value(payerScopeKey{}).(payerScopeValue)
	return string(s)
}

// WithUpstreamAttestation installs the upstream verifier and returns the
// receiver for chaining. A nil attestor leaves the feature off, which is the
// state of every upstream that is not configured under tee.upstream_attestation.
//
// It turns on BOTH halves at once — the protocol's constraint on every outbound
// body and the per-request check — because a node that pinned without
// checking would advertise evidence it never gathers, and one that checked
// without pinning would be verifying an outcome it never required.
func (p *OpenAIPassthrough) WithUpstreamAttestation(a UpstreamAttestor) *OpenAIPassthrough {
	p.attestor = a
	return p
}

// WithTransport replaces the HTTP transport and returns the receiver for
// chaining. A nil transport leaves the client as constructed.
//
// The one production caller is the upstream-attestation wiring, which installs
// the SPKI-pinned transport from the boot appraisal. THAT IS NOT DECORATION: the
// appraisal establishes which enclave holds the attested keys, and this is the
// only thing that makes the prompts themselves travel to that enclave rather
// than to whatever the web PKI happens to vouch for.
func (p *OpenAIPassthrough) WithTransport(t http.RoundTripper) *OpenAIPassthrough {
	if t != nil && p.Client != nil {
		p.Client.Transport = t
	}
	return p
}

// AllowsUpstreamRetention reports what WithAllowUpstreamRetention recorded.
//
// It exists so the PRODUCTION wiring can be asserted, the same reason
// OpenAIImageProvider.Dialect does. Every test in this package sets the flag
// itself, so what openAIPassthroughFor actually passes is exercised by nothing —
// and the raw-field-vs-predicate distinction the builder's godoc is about is
// invisible from the outbound body on any upstream where the two disagree,
// because there is no pin to omit there either way.
func (p *OpenAIPassthrough) AllowsUpstreamRetention() bool { return p.allowUpstreamRetention }

// nextBackoff returns the delay to wait before retry `attempt+1`, and whether
// a retry is allowed at all. It refuses once the per-call retry budget is
// spent (attempt >= maxRetries) or the cumulative backoff would exceed
// totalCap. With a positive retryAfter (upstream Retry-After header) it honors
// that hint, clamped to maxDelay; otherwise it uses exponential backoff
// (baseDelay << attempt, clamped to maxDelay) with full jitter to avoid
// synchronized retries against an already-struggling upstream.
// isTerminalTransport reports a transport error that is a verdict rather than
// a network failure: a sealing transport refusing to send, or refusing what
// came back. Retrying one re-runs the inference for the same refusal.
func isTerminalTransport(err error) bool {
	t, ok := errors.AsType[interface {
		error
		TerminalTransport() bool
	}](err)
	return ok && t.TerminalTransport()
}

func (p *OpenAIPassthrough) nextBackoff(attempt int, retryAfter, slept time.Duration) (time.Duration, bool) {
	return p.retry.next(attempt, retryAfter, slept)
}

// next is nextBackoff's policy body, on retryPolicy so any provider embedding a
// policy (the image provider) shares the same backoff logic.
func (rp retryPolicy) next(attempt int, retryAfter, slept time.Duration) (time.Duration, bool) {
	if attempt >= rp.maxRetries {
		return 0, false
	}
	var d time.Duration
	if retryAfter > 0 {
		d = retryAfter
		if rp.maxDelay > 0 && d > rp.maxDelay {
			d = rp.maxDelay
		}
	} else {
		d = rp.baseDelay << attempt
		if rp.maxDelay > 0 && d > rp.maxDelay {
			d = rp.maxDelay
		}
		if d > 0 {
			d = time.Duration(rand.Int64N(int64(d)) + 1) // full jitter in (0, d]
		}
	}
	// Never hand back a zero/negative delay for an allowed retry: that would
	// turn the caller's `continue` into a hot loop bounded only by maxRetries.
	if d < minRetryBackoff {
		d = minRetryBackoff
	}
	if rp.totalCap > 0 && slept+d > rp.totalCap {
		return 0, false
	}
	return d, true
}

func (p *OpenAIPassthrough) logRetry(status, attempt int, delay time.Duration) {
	if p.log == nil {
		return
	}
	// Status/attempt/delay only — never request or response content (privacy
	// invariant). status 0 marks a pre-response transport failure.
	p.log.Debug("retrying transient upstream failure",
		slog.Int("status", status),
		slog.Int("attempt", attempt+1),
		slog.Duration("delay", delay))
}

// sleepCtx waits for d or until ctx is cancelled, whichever comes first, so a
// client disconnect / open-watchdog cancellation aborts the backoff instead of
// blocking for the full delay.
func sleepCtx(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// enforcePrivacy pins this upstream's mandatory privacy constraints onto an
// outbound body. It runs on BOTH endpoint shapers because `provider` is a
// top-level routing object with the same meaning on each, unlike the
// schema-specific shapers around it.
//
// It is the one shaper here that can fail a request. The others tune upstream
// BEHAVIOR, so forwarding an unshaped body costs a caller some quality and
// never their privacy; this one IS the privacy guarantee, so forwarding
// unshaped is exactly what it exists to prevent. Refusing costs the caller
// nothing — it fires before any bytes reach the upstream, so the handler
// settles it at zero cost like the ZDR gate.
//
// ON BY DEFAULT, AND UNSETTABLE BY ACCIDENT. p.dialect is derived from BaseURL
// in the constructor, so an OpenRouter upstream is recognised by construction,
// and allowUpstreamRetention is spelled as an opt-OUT so its zero value pins.
// Between them there is no way to reach a weaker posture by FORGETTING
// something — only by an operator writing `allow_upstream_retention: true`,
// which config.PermitsUpstreamRetention reports and the startup WARN announces.
// Keep both halves of that: a knob named `enforce_upstream_privacy` would put
// the unsafe outcome on the zero value.
//
// The opt-out exists because the pin makes a model with no zero-retention
// endpoint UNROUTABLE and turns that into a boot failure, which left an operator
// no way to serve such a model even knowingly. What it costs is on
// config.LLMConfig.AllowUpstreamRetention; the part that matters here is that
// releasing it also drops the fail-closed refusal below, so an opted-out
// upstream forwards a body this would have rejected.
//
// See inject.EnforceUpstreamPrivacy for why pinning per request is sufficient.
func (p *OpenAIPassthrough) enforcePrivacy(ctx context.Context, req []byte) ([]byte, error) {
	if p.attestor != nil {
		// THE LEASE IS CONSULTED BEFORE THE PROMPT GOES ANYWHERE, and this
		// is the only place that happens. Pinning the §5.3 constraint on a
		// request whose appraisal has been revoked asserts a verification
		// this node no longer has — and on a streamed request nothing
		// downstream can refuse, because a receipt exists only once the
		// response is complete. See UpstreamAttestor.RequireLive.
		if err := p.attestor.RequireLive(); err != nil {
			return nil, newUpstreamAttestationRefusal(
				"the upstream's attestation is not currently verified")
		}
		// An empty body cannot carry the constraint. inject.PinACIVerified
		// passes one through unchanged and returns no error — documented, and
		// right for its other callers — but the pin's guarantee here is "on
		// EVERY outbound body", so this path must not be the exception. No
		// prompt-carrying request reaches here empty; the point is that the
		// guarantee does not rest on that remaining true.
		if len(req) == 0 {
			return nil, newUpstreamAttestationRefusal(
				"an empty request body cannot carry the upstream's serving constraint")
		}
		// The protocol's per-request constraint, pinned here rather than
		// beside the best-effort shapers for the same reason the
		// OpenRouter pin is: this one IS the guarantee, so a body that
		// could not carry it must not be forwarded. It is NOT gated on
		// allowUpstreamRetention below — that opt-out exists so an
		// operator can serve a model OpenRouter has no zero-retention
		// route for, and it has no bearing on whether an attested
		// upstream's constraint holds.
		pinned, err := p.attestor.PinRequest(PayerScope(ctx), req)
		if err != nil {
			return nil, newUpstreamAttestationRefusal(
				"request body could not carry the upstream's serving constraint")
		}
		req = pinned
	}
	// THE ORDER OF THESE TWO BLOCKS IS LOAD-BEARING, and today nothing can
	// notice if it is swapped. Moving this early return above the attestor block
	// is currently unobservable — allowUpstreamRetention is wired from
	// PermitsUpstreamRetention(), which requires an OpenRouter base_url, and an
	// attested upstream is never one, so no configuration reaches both. It becomes
	// live the day a second dialect joins that gate (AGENTS.md anticipates
	// exactly that), at which point the reorder releases the attested pin for an
	// upstream the opt-out was never about and the comment above becomes false.
	// Keep the attestor block first.
	if p.allowUpstreamRetention {
		return req, nil
	}
	shaped, err := inject.EnforceUpstreamPrivacy(req, p.dialect)
	if err != nil {
		return nil, newUpstreamPrivacyRefusal()
	}
	return shaped, nil
}

// shapeChat applies dialect-gated request shaping to an outbound chat body.
// Applied at the two chat entrypoints rather than in the handler so it lands on
// every caller — plain, both tool loops, the responses→chat translation, and
// the startup usage probe — and can never reach /responses, whose request
// schema is different.
//
// A shaping failure forwards the body unchanged: the shaping is an optimization
// of upstream behavior, never a reason to fail a paid request. The single
// exception is enforcePrivacy, whose error is returned — see its godoc for why
// the two policies must stay split.
func (p *OpenAIPassthrough) shapeChat(ctx context.Context, req []byte) ([]byte, error) {
	return p.shapeThenEnforce(ctx, req, inject.PreserveThinking, "preserve-thinking injection")
}

// shapeThenEnforce runs one best-effort shaper and then the mandatory privacy
// pin, which is the whole failure-policy split expressed once instead of per
// endpoint. A shaper error is swallowed (the un-shaped body continues); an
// enforcePrivacy error is returned.
//
// The ordering is the load-bearing part and is easy to lose: the swallow must
// fall THROUGH to enforcePrivacy, never return. Returning `req` there — which is
// what this looked like before the pin existed — silently sends an
// unconstrained body to an upstream the node has promised to constrain, and the
// endpoint entrypoints cannot tell the difference.
//
// It takes the shaper as a parameter rather than inlining it so a test can hand
// it one that actually fails. Neither production shaper can: PreserveThinking
// and StripNonDirectiveReasoning both swallow their own parse failures and
// return (body, nil) for every dialect they don't shape, so their error branches
// are unreachable on an OpenRouter body and a test built from real inputs
// exercises the swallow without ever taking it.
func (p *OpenAIPassthrough) shapeThenEnforce(
	ctx context.Context,
	req []byte,
	shape func([]byte, inject.Dialect) ([]byte, error),
	what string,
) ([]byte, error) {
	shaped, err := shape(req, p.dialect)
	if err != nil {
		if p.log != nil {
			p.log.Warn(what+" failed; forwarding body unchanged", slog.Any("err", err))
		}
		shaped = req
	}
	return p.enforcePrivacy(ctx, shaped)
}

func (p *OpenAIPassthrough) ChatCompletion(ctx context.Context, req []byte) ([]byte, error) {
	shaped, err := p.shapeChat(ctx, req)
	if err != nil {
		return nil, err
	}
	return p.postJSON(ctx, "/chat/completions", shaped)
}

func (p *OpenAIPassthrough) ChatCompletionStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	shaped, err := p.shapeChat(ctx, req)
	if err != nil {
		return err
	}
	return p.postStream(ctx, "/chat/completions", shaped, emit)
}

// shapeResponses is the /responses twin of shapeChat, and separate from it for
// the reason stated there: the two endpoints have different request schemas, so
// a field that fixes one is a 400 on the other. Same placement argument —
// applied at the entrypoints, so it lands on the plain call, every iteration of
// the streaming tool loop, and any retry, none of which can opt out. Same
// failure policy, including the enforcePrivacy exception.
func (p *OpenAIPassthrough) shapeResponses(ctx context.Context, req []byte) ([]byte, error) {
	return p.shapeThenEnforce(ctx, req, inject.StripNonDirectiveReasoning, "reasoning-strip shaping")
}

func (p *OpenAIPassthrough) Response(ctx context.Context, req []byte) ([]byte, error) {
	shaped, err := p.shapeResponses(ctx, req)
	if err != nil {
		return nil, err
	}
	return p.postJSON(ctx, "/responses", shaped)
}

func (p *OpenAIPassthrough) ResponseStream(ctx context.Context, req []byte, emit FrameEmitter) error {
	shaped, err := p.shapeResponses(ctx, req)
	if err != nil {
		return err
	}
	return p.postStream(ctx, "/responses", shaped, emit)
}

func (p *OpenAIPassthrough) ListModels(ctx context.Context) ([]byte, error) {
	return p.getJSON(ctx, "/models")
}

func (p *OpenAIPassthrough) GetModel(ctx context.Context, id string) ([]byte, error) {
	return p.getJSON(ctx, "/models/"+url.PathEscape(id))
}

// DiscoveredModels parses /v1/models and returns one entry per advertised
// model id. Real OpenAI publishes no per-model sizing/modality metadata,
// so those entries land with empty capability fields — consumers (the
// details handler, the reserve eligibility gate) get a populated keyset
// but no sizing info. OpenAI-compatible runtime servers that decorate
// the canonical schema (vLLM, SGLang) include `max_model_len` per model
// reflecting the runtime ceiling (`--max-model-len`); when present, that
// becomes the entry's ContextWindow so reserve admission can clip
// against the actual server cap rather than the model card's training
// max. Moonshot (Kimi) decorates the same schema with an extended model
// card (context_length, supports_image_in/_video_in, supports_reasoning +
// an effort taxonomy, owned_by); openAIModelEntry.discovered folds those
// in opportunistically. The richer LM Studio / llama.cpp surfaces are
// still handled by their dedicated subclasses, which read native metadata
// endpoints.
//
// This is a plain fetch-and-parse with no internal caching: the
// server-side llm.HealthMonitor owns the discovery cadence and serves
// the result to the per-request consumers (handleDetails, reserve
// eligibility), so an uncached call here is exactly what the monitor's
// tick wants — a fresh view of what the upstream serves right now.
func (p *OpenAIPassthrough) DiscoveredModels(ctx context.Context) (map[string]DiscoveredModel, error) {
	body, err := p.ListModels(ctx)
	if err != nil {
		return nil, err
	}
	var list struct {
		Data []openAIModelEntry `json:"data"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		// Include the resolved URL so a misconfigured base_url (e.g.
		// missing /v1) lights up the HealthMonitor's probe-failure log
		// with the exact path the probe hit — operators see "parse
		// models list from https://api.openai.com/models: invalid
		// character '<'" and know immediately to add the version
		// segment, instead of chasing a generic JSON parse error.
		return nil, fmt.Errorf("parse models list from %s/models: %w", p.BaseURL, err)
	}
	out := make(map[string]DiscoveredModel, len(list.Data))
	for _, m := range list.Data {
		if m.ID == "" {
			continue
		}
		out[m.ID] = m.discovered()
	}
	return out, nil
}

// openAIModelEntry is the subset of a /v1/models `data[]` entry the node
// consumes. The canonical OpenAI schema exposes only `id`; everything
// else is a vendor extension read opportunistically when present:
//   - max_model_len: the vLLM / SGLang runtime context ceiling.
//   - context_length, supports_*_in, supports_reasoning, *_efforts, and
//     owned_by ("moonshot"): Moonshot's (Kimi) extended model card.
//
// Absent extensions leave their zero value, which the details/reserve
// merge treats as "the runner said nothing" and fills from operator
// config — so real OpenAI and vanilla vLLM entries yield exactly the
// DiscoveredModel they did before these extensions were parsed (id, plus
// max_model_len as ContextWindow).
type openAIModelEntry struct {
	ID          string `json:"id"`
	MaxModelLen uint64 `json:"max_model_len"`

	// input_modalities / output_modalities are the standard capability arrays
	// xAI (and some other gateways) publish per model, e.g. ["text","image"].
	// When present they are authoritative for what the model accepts/produces —
	// preferred over the Moonshot supports_* flags below — so a vision model
	// like grok-4.x isn't mis-detected as text-only. Absent ⇒ nil (config wins).
	InputModalities  []string `json:"input_modalities"`
	OutputModalities []string `json:"output_modalities"`

	// Moonshot (Kimi) extended card. context_length is Moonshot's name for
	// the context window; the supports_* flags and the effort taxonomy are
	// non-standard extensions only Moonshot-family upstreams emit. owned_by
	// identifies the vendor and is the family discriminator for tool use.
	OwnedBy           string           `json:"owned_by"`
	ContextLength     uint64           `json:"context_length"`
	SupportsImageIn   bool             `json:"supports_image_in"`
	SupportsVideoIn   bool             `json:"supports_video_in"`
	SupportsReasoning bool             `json:"supports_reasoning"`
	ReasoningEfforts  *moonshotEfforts `json:"reasoning_efforts"`
	ThinkEfforts      *moonshotEfforts `json:"think_efforts"`
}

// canonicalModalities are the input/output content types the node models
// (SPEC / config.ModelContextConfig). An upstream may advertise extras (e.g.
// xAI's "pdf"/"file"); those aren't actionable here, so normalizeModalities
// drops them — keeping "image" is what lights the vision path and badge.
var canonicalModalities = map[string]bool{"text": true, "image": true, "audio": true, "video": true}

// normalizeModalities lowercases/trims an upstream modality list, keeps only
// the canonical values, and dedups — returning nil when nothing survives so the
// caller treats it as "runner said nothing".
func normalizeModalities(in []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range in {
		v := strings.ToLower(strings.TrimSpace(m))
		if canonicalModalities[v] && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// withTextBase guarantees "text" leads a non-empty input-modality list — every
// model accepts text, so image/audio/video are additive to it.
func withTextBase(mods []string) []string {
	for _, m := range mods {
		if m == "text" {
			return mods
		}
	}
	return append([]string{"text"}, mods...)
}

// moonshotEfforts is Kimi's reasoning-effort taxonomy object, carried under
// both `reasoning_efforts` and (older alias) `think_efforts`. The object's
// own `support` bool is redundant with the top-level supports_reasoning that
// gates it, so it is not decoded.
type moonshotEfforts struct {
	ValidEfforts  []string `json:"valid_efforts"`
	DefaultEffort string   `json:"default_effort"`
}

// isMoonshotFamily reports whether this entry is a Moonshot (Kimi) model,
// keyed off owned_by so it also matches gateways that report "moonshot",
// "moonshotai", "Moonshot AI", etc. Real OpenAI / vLLM report a different
// owner, so this stays false for them.
func (m openAIModelEntry) isMoonshotFamily() bool {
	return strings.Contains(strings.ToLower(m.OwnedBy), "moonshot")
}

// discovered projects the parsed entry onto a DiscoveredModel, populating a
// capability field ONLY when the upstream positively signals it. This keeps
// a plain OpenAI/vLLM entry's InputModalities/Reasoning/ToolUse nil so the
// operator's config stays authoritative (config wins, discovery fills gaps).
func (m openAIModelEntry) discovered() DiscoveredModel {
	d := DiscoveredModel{ContextWindow: m.MaxModelLen}
	// Moonshot names the window context_length; use it only as a fallback so
	// a vLLM max_model_len (the actual runtime cap) always wins when both are
	// present.
	if d.ContextWindow == 0 {
		d.ContextWindow = m.ContextLength
	}
	// Input modalities: prefer the explicit input_modalities array (xAI et al.)
	// — authoritative for what the model accepts — over the Moonshot supports_*
	// flags. Either way, populate ONLY on a signal; absent ⇒ nil ("runner said
	// nothing", config wins). "text" is always the base of a non-empty list.
	if in := normalizeModalities(m.InputModalities); len(in) > 0 {
		d.InputModalities = withTextBase(in)
	} else if m.SupportsImageIn || m.SupportsVideoIn {
		mods := []string{"text"}
		if m.SupportsImageIn {
			mods = append(mods, "image")
		}
		if m.SupportsVideoIn {
			mods = append(mods, "video")
		}
		d.InputModalities = mods
	}
	// Output modalities: same authoritative array when present (e.g. ["text"]
	// for a chat model, ["image"] for an image-generation model).
	if out := normalizeModalities(m.OutputModalities); len(out) > 0 {
		d.OutputModalities = out
	}
	// Reasoning is gated on supports_reasoning. Fold in the effort taxonomy
	// when the card carries one — reasoning_efforts preferred, think_efforts
	// the older alias (Kimi emits both, identical).
	if m.SupportsReasoning {
		r := &DiscoveredReasoning{Supported: true}
		if eff := m.ReasoningEfforts; eff != nil {
			r.AllowedEfforts, r.DefaultEffort = eff.ValidEfforts, eff.DefaultEffort
		} else if eff := m.ThinkEfforts; eff != nil {
			r.AllowedEfforts, r.DefaultEffort = eff.ValidEfforts, eff.DefaultEffort
		}
		d.Reasoning = r
	}
	// Tool use: every Moonshot-family model supports full function-calling, so
	// advertise it for the whole family keyed off owned_by. There is no
	// per-model positive signal that covers them all — the card's
	// supports_dynamic_tools names a narrower sub-capability and is absent on
	// most Kimi models (e.g. kimi-k2.7-code), so it can't be the general
	// signal. Non-Moonshot upstreams (real OpenAI / vLLM) publish no tool-use
	// signal, so ToolUse stays nil and operator config fills it.
	if m.isMoonshotFamily() {
		t := true
		d.ToolUse = &t
	}
	return d
}

// postJSON sends a non-streaming POST and returns the upstream body.
// Transient upstream failures (transport error, or a 429/502/503/504 error
// body) are retried in place with bounded backoff before surfacing — the POST
// produced no output, so re-sending is idempotent.
func (p *OpenAIPassthrough) postJSON(ctx context.Context, path string, body []byte) ([]byte, error) {
	fullURL := p.BaseURL + path
	var slept time.Duration
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
		if err != nil {
			return nil, fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		if p.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+p.APIKey)
		}

		resp, err := p.Client.Do(req)
		if err != nil {
			// Transport failure before any response — retryable.
			if d, ok := p.nextBackoff(attempt, 0, slept); ok && !isTerminalTransport(err) {
				p.logRetry(0, attempt, d)
				if werr := sleepCtx(ctx, d); werr != nil {
					return nil, werr
				}
				slept += d
				continue
			}
			return nil, fmt.Errorf("upstream request: %w", err)
		}
		raw, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, fmt.Errorf("read upstream body: %w", readErr)
		}

		// Forward upstream bodies even on non-2xx — OpenAI errors are the
		// authoritative client-facing representation, and the proxy/client
		// can interpret them. Surface a typed *UpstreamError alongside so
		// the handler can log + bump a metric and propagate the upstream's
		// HTTP status (instead of unconditionally writing 200).
		if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, fullURL); uerr != nil {
			// An ACI serving-constraint refusal arrives as a 503 and is
			// therefore INSIDE IsRetryableStatus. Retrying it is both
			// futile (the constraint is on the request) and harmful: on
			// exhaustion the server normalizes 503 to
			// provider_overloaded, so "no verified upstream was
			// available" reaches the operator as an availability blip.
			if IsRetryableStatus(uerr.Status) && !IsACIVerificationRefusal(uerr) {
				if d, ok := p.nextBackoff(attempt, uerr.RetryAfter, slept); ok {
					p.logRetry(uerr.Status, attempt, d)
					if werr := sleepCtx(ctx, d); werr != nil {
						return nil, werr
					}
					slept += d
					continue
				}
			}
			p.dumpUpstreamError(http.MethodPost, fullURL, uerr.Status, body, raw)
			return raw, uerr
		}
		// Zero-data-retention and watermark guards: the upstream succeeded,
		// but its headers may still refuse the result. Return a nil body so
		// the handler synthesizes a clean sealed error instead of forwarding
		// the (potentially retained or watermarked) response.
		if refusal := p.refusePolicy(resp.Header); refusal != nil {
			return nil, refusal
		}
		// Upstream-attestation guard. Non-streaming, so the exact
		// response bytes are in hand and the receipt can be bound to
		// THEM — the one check that makes a receipt about this response
		// rather than about some request of ours. A nil body means the
		// handler synthesizes a clean sealed error and settles at zero,
		// exactly as for the ZDR refusal.
		if err := p.verifyUpstreamAttestation(ctx, resp.Header, body, raw); err != nil {
			return nil, err
		}
		p.maybeLogRawUsage(raw)
		return raw, nil
	}
}

// verifyUpstreamAttestation checks a completed, non-streamed response against
// its ACI/1 receipt, converting a failure into a local refusal.
//
// A ProviderRefusalError and not an UpstreamError, because the upstream call
// SUCCEEDED: there is no upstream error body to forward, and the successful
// body is exactly what is being withheld. Same shape as the ZDR gate, so the
// handler's existing zero-cost-receipt branch serves it with no new arm.
func (p *OpenAIPassthrough) verifyUpstreamAttestation(ctx context.Context, hdr http.Header, req, resp []byte) error {
	if p.attestor == nil {
		return nil
	}
	if err := p.attestor.VerifyResponse(ctx, hdr, modelOf(req), resp); err != nil {
		// The verifier's own message is folded in: a receipt carries
		// hashes, ids and verification metadata and never a body (§7.6),
		// so nothing derived from one reaches slog as content.
		return newUpstreamAttestationRefusal(err.Error())
	}
	return nil
}

// modelOf is the model id an outbound body names, or "" when it names none.
//
// selection.ExtractModel is advisory and returns "" on an unparseable body.
// That is the right failure here rather than something to guard: the receipt
// check treats an empty wanted-model as "do not compare", and a body this
// could not parse is one the upstream is about to reject anyway.
func modelOf(body []byte) string {
	return selection.ExtractModel(body)
}

// getJSONAtHost fetches a path resolved against the upstream's host root
// (scheme://host) rather than the OpenAI API root (BaseURL). Runtime-aware
// subclasses use this for native-metadata endpoints — LM Studio's
// /api/v1/models and llama.cpp's /props — which live at the host root, not
// under the OpenAI API root the operator configured via base_url. Falls
// back to BaseURL when hostRoot couldn't be derived (e.g. malformed
// base_url), which is the historical behavior.
func (p *OpenAIPassthrough) getJSONAtHost(ctx context.Context, path string) ([]byte, error) {
	root := p.hostRoot
	if root == "" {
		root = p.BaseURL
	}
	return p.doGetJSON(ctx, root+path)
}

func (p *OpenAIPassthrough) getJSON(ctx context.Context, path string) ([]byte, error) {
	return p.doGetJSON(ctx, p.BaseURL+path)
}

// discoveryStatusError is a non-2xx from a discovery GET. It is a distinct type
// because the status is the whole signal for the callers that treat "this
// endpoint isn't here" as a SOFT failure — an LM Studio predating /api/v1, a
// llama-server predating /props, a Kronk gating /kronk/* behind an admin token.
// Those must degrade to config-only metadata, never to "the backend is down",
// which would advertise zero models while chat kept working.
type discoveryStatusError struct {
	URL    string
	Status string
	Code   int
}

func (e *discoveryStatusError) Error() string {
	return fmt.Sprintf("upstream %s: %s", e.URL, e.Status)
}

// isDiscoveryStatusError reports whether err is a non-2xx discovery response as
// opposed to a transport failure.
func isDiscoveryStatusError(err error) bool {
	var se *discoveryStatusError
	return errors.As(err, &se)
}

// doGetJSON fetches fullURL and returns the raw body. A non-2xx is an error
// here, not a body to parse: every caller is a discovery path that would
// otherwise hand an error page to a JSON decoder and report the *decoder's*
// complaint. That matters because these are the errors an operator debugs a
// backend from — an admin-gated endpoint has to read as "401 Unauthorized", not
// as "unexpected end of JSON input". Discovery is the only consumer; the
// Provider.ListModels / GetModel methods that share this are protocol-parity
// only and off the live path (/v1/models is synthesized).
func (p *OpenAIPassthrough) doGetJSON(ctx context.Context, fullURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	if p.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+p.APIKey)
	}

	resp, err := p.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream request: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read upstream body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &discoveryStatusError{URL: fullURL, Status: resp.Status, Code: resp.StatusCode}
	}
	return raw, nil
}

// postStream posts body, expects a text/event-stream response, parses frames
// line-by-line, and invokes emit for each `data:` payload. The [DONE]
// sentinel frame is emitted verbatim (the handler decides how to terminate
// its SSE stream). Non-SSE upstream responses are returned as a single
// emitted frame containing the error body so clients still see something.
//
// Transient failures BEFORE the stream is accepted — a pre-response transport
// error or a non-SSE 429/502/503/504 error body — are retried in place with
// bounded backoff. Once a text/event-stream response is accepted and pumping
// begins, NO retry happens: a mid-stream drop can't be replayed without
// re-emitting frames the client already received. This is the safety
// invariant — the retryable window is strictly pre-emit.
func (p *OpenAIPassthrough) postStream(ctx context.Context, path string, body []byte, emit FrameEmitter) error {
	fullURL := p.BaseURL + path
	var slept time.Duration
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, fullURL, bytes.NewReader(body))
		if err != nil {
			return fmt.Errorf("build request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "text/event-stream")
		if p.APIKey != "" {
			req.Header.Set("Authorization", "Bearer "+p.APIKey)
		}

		resp, err := p.Client.Do(req)
		if err != nil {
			// Transport failure before any response — retryable.
			if d, ok := p.nextBackoff(attempt, 0, slept); ok && !isTerminalTransport(err) {
				p.logRetry(0, attempt, d)
				if werr := sleepCtx(ctx, d); werr != nil {
					return werr
				}
				slept += d
				continue
			}
			return fmt.Errorf("upstream request: %w", err)
		}

		ct := resp.Header.Get("Content-Type")
		if strings.HasPrefix(ct, "text/event-stream") {
			// Zero-data-retention and watermark guards, pre-emit: the
			// upstream accepted the stream, but its headers may refuse it
			// before a single frame is pumped. Closing the body without
			// emitting keeps the refusal in the pre-emit window, so the
			// handler seals a clean error (and a zero-cost receipt) before
			// [DONE].
			if refusal := p.refusePolicy(resp.Header); refusal != nil {
				resp.Body.Close()
				return refusal
			}
			// Accepted — committed to this response. pumpStream owns
			// resp.Body and never retries.
			err := p.pumpStream(ctx, resp, body, emit)
			// RUN ON EVERY OUTCOME, not only a clean one. Gating this on
			// err == nil handed the party under check a way to skip being
			// checked: a gateway that killed its own stream was never
			// post-hoc verified, which is the one enforcement action the
			// streaming path has. A client disconnect lands here too and is
			// not the gateway's doing — but the receipt is a document about
			// what the gateway served, so asking for it is correct either
			// way, and a missing one on a torn-down stream is classified as
			// unreachable rather than as a contradiction.
			if p.attestor != nil {
				// POST-HOC, AND IT CANNOT BE OTHERWISE: §7.1 finalizes
				// a receipt only when the response completes, so there
				// is no document to check before the first frame. What
				// prevents an unverified upstream from seeing the
				// prompt is the §5.3 constraint pinned on the request —
				// the gateway fails closed on it before forwarding —
				// and this confirms it afterwards. Hence StreamServed
				// rather than a check whose error we could return: the
				// frames are already delivered.
				p.attestor.StreamServed(ctx, resp.Header, modelOf(body))
			}
			return err
		}

		// Upstream returned a non-SSE response — almost always an error
		// (4xx context_length_exceeded, 5xx provider_error, ...). Parse
		// the body for an OpenAI-shape error and surface a typed
		// *UpstreamError so the handler can: (a) log + bump a metric,
		// (b) reshape into the wire-correct error event for the
		// endpoint (Responses-style vs. chat-style) before sealing.
		// Don't emit here — letting the raw `{"error":{...}}` JSON out
		// as an unframed SSE payload produces a frame the openai-go
		// SDK can't classify, so the client renders nothing.
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if uerr := parseUpstreamError(resp.StatusCode, raw, resp.Header, http.MethodPost, fullURL); uerr != nil {
			uerr.Body = raw
			// Transient overload, and no frame has been emitted yet — safe
			// to retry in place before surfacing. An ACI serving-constraint
			// refusal is excluded for the reason postJSON's twin records.
			if IsRetryableStatus(uerr.Status) && !IsACIVerificationRefusal(uerr) {
				if d, ok := p.nextBackoff(attempt, uerr.RetryAfter, slept); ok {
					p.logRetry(uerr.Status, attempt, d)
					if werr := sleepCtx(ctx, d); werr != nil {
						return werr
					}
					slept += d
					continue
				}
			}
			p.dumpUpstreamError(http.MethodPost, fullURL, uerr.Status, body, raw)
			return uerr
		}
		if len(raw) == 0 {
			return fmt.Errorf("upstream returned non-SSE response (status %d) from POST %s", resp.StatusCode, fullURL)
		}
		// A 2xx response whose body is an OpenAI error shape is an in-band
		// error — some servers answer a streaming request 200 then return a
		// JSON error instead of an SSE stream. Surface it typed (rather than
		// leaking an unclassifiable frame) so the handler's retry/reshape path
		// engages, exactly as for a pre-stream 4xx.
		if uerr := upstreamErrorFromErrorFrame(resp.StatusCode, raw, resp.Header, http.MethodPost, fullURL); uerr != nil {
			p.dumpUpstreamError(http.MethodPost, fullURL, uerr.Status, body, raw)
			return uerr
		}
		// Same header guards on this fallback: still pre-emit here, so a
		// 2xx non-SSE body is held to postJSON's every-2xx check.
		if refusal := p.refusePolicy(resp.Header); refusal != nil {
			return refusal
		}
		// Still pre-emit here, and `raw` is the whole response, so this
		// fallback gets the same BOUND check postJSON does rather than
		// the weaker streaming one.
		if err := p.verifyUpstreamAttestation(ctx, resp.Header, body, raw); err != nil {
			return err
		}
		// 2xx with a non-SSE content type is a provider misconfig, not
		// an error we can classify. Emit the bytes so the client at
		// least sees something — historical behavior preserved.
		return emit(raw)
	}
}

// pumpStream reads an accepted text/event-stream response line-by-line and
// invokes emit for each data payload. It owns resp.Body. By the time we are
// here, frames may already be on the wire, so this path never retries.
func (p *OpenAIPassthrough) pumpStream(ctx context.Context, resp *http.Response, reqBody []byte, emit FrameEmitter) error {
	defer resp.Body.Close()

	// Diagnostic: log each frame's raw usage object before it reaches the
	// caller's emit (and, on the responses path, before our translator
	// re-marshals it). Gated off by default; the wrapper is only installed when
	// llm.openai.log_raw_usage is set.
	if p.logRawUsage {
		inner := emit
		emit = func(frame []byte) error {
			p.maybeLogRawUsage(frame)
			return inner(frame)
		}
	}

	// Convert a PRE-CONTENT in-band error frame into a typed *UpstreamError so
	// the handler's retry/reshape backstop engages (vLLM/SGLang stream some
	// rejections — e.g. the image-cap 400 — as a 200 + `data: {"error":…}`
	// frame instead of a pre-stream non-2xx). Once any real frame has been
	// forwarded we can't un-send it, so only the first frame is eligible.
	reqMethod, reqURL := "", ""
	if resp.Request != nil {
		reqMethod, reqURL = resp.Request.Method, resp.Request.URL.String()
	}
	emittedAny := false
	deliver := func(frame []byte) error {
		if !emittedAny {
			if uerr := upstreamErrorFromErrorFrame(resp.StatusCode, frame, resp.Header, reqMethod, reqURL); uerr != nil {
				// Same dev-only diagnostic as the non-SSE branch — and this is the
				// "HTTP 200 but the request failed" case an operator most wants to
				// see, so dump the outbound body + the in-band error frame here too.
				p.dumpUpstreamError(reqMethod, reqURL, uerr.Status, reqBody, frame)
				return uerr
			}
		}
		emittedAny = true
		return emit(frame)
	}

	return pumpSSEFrames(ctx, resp.Body, deliver)
}

// maybeLogRawUsage emits the upstream's raw `usage` object verbatim at INFO when
// llm.openai.log_raw_usage is enabled — a diagnostic for confirming whether a
// provider reports cached-token (or other) fields the node doesn't yet extract.
// The usage object is counts-only across OpenAI-compatible providers (no prompt
// or response content), so logging it verbatim respects the non-retention
// invariant. Fast-rejects the content-delta / [DONE] frames that carry no usage.
func (p *OpenAIPassthrough) maybeLogRawUsage(frame []byte) {
	if !p.logRawUsage || p.log == nil {
		return
	}
	if !bytes.Contains(frame, []byte(`"usage"`)) {
		return
	}
	if raw := extractRawUsage(frame); raw != nil {
		p.log.Info("raw upstream usage", slog.String("usage", string(raw)))
	}
}

// extractRawUsage pulls the raw `usage` sub-object out of an upstream frame —
// top-level for chat completions, nested under `response` for /v1/responses —
// without decoding it, so unknown vendor fields survive into the diagnostic
// log. Returns nil when no (non-null) usage object is present.
func extractRawUsage(frame []byte) json.RawMessage {
	isPresent := func(m json.RawMessage) bool {
		return len(m) > 0 && !bytes.Equal(bytes.TrimSpace(m), []byte("null"))
	}
	var chat struct {
		Usage json.RawMessage `json:"usage"`
	}
	if err := json.Unmarshal(frame, &chat); err == nil && isPresent(chat.Usage) {
		return chat.Usage
	}
	var resp struct {
		Response struct {
			Usage json.RawMessage `json:"usage"`
		} `json:"response"`
	}
	if err := json.Unmarshal(frame, &resp); err == nil && isPresent(resp.Response.Usage) {
		return resp.Response.Usage
	}
	return nil
}
