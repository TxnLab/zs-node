/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// UpstreamError signals that the upstream LLM returned a non-2xx
// response with an OpenAI-shaped error body (or a non-SSE body in the
// streaming case). The handler uses it to surface an operator-visible
// log + metric WITHOUT replacing the body the proxy will forward —
// the upstream's error JSON is the authoritative client-facing
// representation, so the bytes returned alongside this error stay
// untouched.
//
// Body carries the raw upstream bytes for the streaming path, where
// the handler needs them to reshape into a properly-typed SSE event
// (Responses error event vs. chat error chunk). In the non-streaming
// path the bytes flow through the existing `(raw, err)` return tuple
// and Body is left empty to avoid duplicating them in two slots.
type UpstreamError struct {
	Status     int           // HTTP status from the upstream provider
	Type       string        // OpenAI error.type, when parseable
	Code       string        // OpenAI error.code, when parseable (e.g. "context_length_exceeded")
	Message    string        // OpenAI error.message, when parseable
	Body       []byte        // Raw upstream body — populated only on the streaming path
	Method     string        // HTTP method of the request that produced this error (operator log breadcrumb)
	URL        string        // Resolved upstream URL the request hit (operator log breadcrumb)
	RetryAfter time.Duration // Parsed Retry-After header; 0 when absent/unparseable. Raw value — callers clamp.
}

// imageLimitRe matches the per-prompt image-cap rejection a vision upstream
// (vLLM's limit_mm_per_prompt) returns — e.g. "At most 2 image(s) may be
// provided in one prompt." — capturing the advertised cap. Case-insensitive
// and anchored only on the stable lead so minor wording drift across runtime
// versions still matches. The looseness is deliberate: callers gate it behind
// a 400 status, and a false match costs at most one wasted retry (the clamp
// no-ops if the body already fits), so erring toward matching is strictly
// safer than missing a real cap rejection.
var imageLimitRe = regexp.MustCompile(`(?i)at most (\d+) image`)

// ImageLimitFromMessage reports the per-prompt image cap an upstream
// advertised in a rejection message, when the message names one. Callers must
// have already established that this is a 400 — the string match alone is not
// evidence of a cap rejection.
//
// Two consumers share this so the pattern can't drift between them: the
// server's zero-config clamp backstop (which learns the cap from a live 400
// and retries once) and the init wizard's capability probe (which deliberately
// provokes the 400 to discover context.max_input_images).
func ImageLimitFromMessage(msg string) (limit int, ok bool) {
	m := imageLimitRe.FindStringSubmatch(msg)
	if m == nil {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// ImageLimitFromErr is ImageLimitFromMessage applied to an error, with the
// 400-status gate built in: ok=false for anything that isn't an HTTP 400
// *UpstreamError naming a cap, so normal error handling proceeds.
func ImageLimitFromErr(err error) (limit int, ok bool) {
	var uerr *UpstreamError
	if !errors.As(err, &uerr) || uerr == nil || uerr.Status != http.StatusBadRequest {
		return 0, false
	}
	return ImageLimitFromMessage(uerr.Message)
}

func (e *UpstreamError) Error() string {
	if e == nil {
		return "<nil>"
	}
	prefix := ""
	if e.Method != "" && e.URL != "" {
		prefix = fmt.Sprintf("%s %s -> ", e.Method, e.URL)
	}
	msg := e.Message
	if msg == "" {
		msg = "(empty body)"
	}
	if e.Code != "" {
		return fmt.Sprintf("%supstream %d %s: %s", prefix, e.Status, e.Code, msg)
	}
	return fmt.Sprintf("%supstream %d: %s", prefix, e.Status, msg)
}

// IsRetryableStatus reports whether an upstream HTTP status is a transient
// failure worth a bounded retry: 429 (rate limited / overloaded) and the
// 502/503/504 gateway-class statuses. Deliberately excludes 500 (often a
// deterministic provider bug that won't self-heal in seconds) and every
// other 4xx (the request itself is wrong — a retry sends the same bytes and
// gets the same rejection). Shared by the provider retry loop and the
// server's client-facing error-code normalizer so the two never drift.
func IsRetryableStatus(status int) bool {
	switch status {
	case http.StatusTooManyRequests, // 429
		http.StatusBadGateway,         // 502
		http.StatusServiceUnavailable, // 503
		http.StatusGatewayTimeout:     // 504
		return true
	}
	return false
}

// ProviderRefusalError signals that the NODE itself declined to serve an
// upstream response that succeeded at the transport level — a local policy
// refusal, not an upstream error. It is deliberately a DISTINCT type from
// UpstreamError so the handler SYNTHESIZES a clean sealed error body from
// these fields rather than forwarding upstream bytes: there is no upstream
// error body to forward (the upstream call returned 2xx), and the successful
// body is exactly what we are refusing to hand back.
//
// The refusal carries its own client-facing Status/Type/Code/Message. Status
// is chosen non-retryable (403) so the provider retry loop and
// IsRetryableStatus never re-issue it. The constructors below are the full set
// of uses.
type ProviderRefusalError struct {
	Status  int    // client-facing HTTP status (403 for every current refusal)
	Type    string // OpenAI error.type (e.g. "permission_error")
	Code    string // OpenAI error.code (e.g. "zero_data_retention_required")
	Message string // human-facing explanation — never prompt/response content
}

func (e *ProviderRefusalError) Error() string {
	if e == nil {
		return "<nil>"
	}
	if e.Code != "" {
		return fmt.Sprintf("provider refusal %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("provider refusal %d: %s", e.Status, e.Message)
}

// ZeroDataRetentionCode is the client-facing OpenAI error.code for a ZDR
// refusal. Kept exported so the server's error mapping and any client-side
// catalog can reference one source of truth.
const ZeroDataRetentionCode = "zero_data_retention_required"

// newZeroDataRetentionRefusal builds the refusal returned when an upstream the
// operator required to run under zero data retention did not confirm it
// (x-zero-data-retention != "true"). See OpenAIPassthrough.WithRequireZDR.
func newZeroDataRetentionRefusal() *ProviderRefusalError {
	return &ProviderRefusalError{
		Status:  http.StatusForbidden,
		Type:    "permission_error",
		Code:    ZeroDataRetentionCode,
		Message: "upstream did not confirm zero data retention (x-zero-data-retention was not \"true\"); refusing to serve this request",
	}
}

// WatermarkedOutputCode is the client-facing OpenAI error.code for a response
// the upstream marked as watermarked. Sibling of ZeroDataRetentionCode;
// exported for the same reason.
const WatermarkedOutputCode = "watermarked_output_refused"

// newWatermarkedOutputRefusal builds the refusal returned when xAI reports
// `x-watermark: true` on a response. See OpenAIPassthrough.WithRefuseWatermark.
//
// The message names the console setting because the operator cannot fix this
// from config: xAI offers no request flag, only a per-model team setting.
func newWatermarkedOutputRefusal() *ProviderRefusalError {
	return &ProviderRefusalError{
		Status:  http.StatusForbidden,
		Type:    "permission_error",
		Code:    WatermarkedOutputCode,
		Message: "upstream watermarked this output (x-watermark: true); refusing to serve it. Turn watermarking off for this model in the xAI console (Team settings > Model output watermarking)",
	}
}

// UpstreamPrivacyCode is the client-facing OpenAI error.code for a request the
// node could not annotate with its pinned zero-data-retention / no-training
// constraints, and therefore refused to send. Sibling of
// ZeroDataRetentionCode; kept exported for the same reason.
const UpstreamPrivacyCode = "upstream_privacy_required"

// newUpstreamPrivacyRefusal builds the refusal returned when
// inject.EnforceUpstreamPrivacy could not pin the privacy constraints onto an
// outbound body — a body that is not a JSON object, or whose `provider` field
// is not one.
//
// This is the ONE shaping failure that refuses the request instead of
// forwarding the body unchanged, and the split is deliberate: every other
// shaper in shapeChat/shapeResponses tunes upstream BEHAVIOR, so forwarding
// unshaped costs a caller some quality and never their privacy. This shaper IS
// the privacy guarantee, so forwarding unshaped is precisely the outcome it
// exists to prevent. It fires before any bytes reach the upstream, so like the
// ZDR gate it settles at zero cost.
//
// The underlying parse error is deliberately NOT folded into Message. Go's
// json.SyntaxError quotes the offending byte, and Message reaches slog through
// ProviderRefusalError.Error() — one character of a prompt in a log sink is
// still prompt content, and the non-retention invariant has no size threshold.
// The caller already holds the body this describes; the code is what they act
// on.
func newUpstreamPrivacyRefusal() *ProviderRefusalError {
	return &ProviderRefusalError{
		Status:  http.StatusForbidden,
		Type:    "invalid_request_error",
		Code:    UpstreamPrivacyCode,
		Message: "request body could not carry this node's required zero-data-retention constraints; it must be a JSON object whose `provider` field, if present, is also an object",
	}
}

// UpstreamAttestationCode is the client-facing OpenAI error.code for a
// response the node could not tie to a verified upstream. Sibling of
// ZeroDataRetentionCode; exported for the same reason.
const UpstreamAttestationCode = "upstream_attestation_required"

// newUpstreamAttestationRefusal builds the refusal returned when the node could
// not tie this request to the appraised upstream: the lease is not live, the
// body could not carry the protocol's constraint, or an ACI/1 receipt did not
// establish that a verified session served it.
//
// Detail is the verifier's own message, which is safe to fold in here and
// would not be safe from the privacy refusal above: a receipt carries hashes,
// ids and verification metadata and never a prompt or response body (§7.6), so
// nothing derived from one can reach a log as content.
func newUpstreamAttestationRefusal(detail string) *ProviderRefusalError {
	msg := "upstream attestation could not be confirmed for this request; refusing to serve it"
	if detail != "" {
		msg += ": " + detail
	}
	return &ProviderRefusalError{
		Status:  http.StatusForbidden,
		Type:    "permission_error",
		Code:    UpstreamAttestationCode,
		Message: msg,
	}
}

// aciVerificationRefusalCodes are the ACI/1 codes a gateway returns when it
// refused to forward because the serving constraint could not be met (spec
// §10). Both arrive as 503 or 409, which puts the first squarely inside
// IsRetryableStatus.
//
// THAT IS THE BUG THIS TABLE EXISTS TO PREVENT, and it is silent: retried and
// then normalized, a refusal meaning "no verified upstream was available"
// reaches the operator as `provider_overloaded` — an availability blip — and
// the security-relevant event disappears. Retrying is also pointless, since
// the constraint is on the request and will be refused identically.
var aciVerificationRefusalCodes = map[string]bool{
	"upstream_verification_failed": true,
	"session_not_accepted":         true,
}

// IsACIVerificationRefusal reports whether an upstream error is an ACI/1
// serving-constraint refusal, which must be neither retried nor flattened into
// a transient-overload code.
func IsACIVerificationRefusal(err error) bool {
	var uerr *UpstreamError
	if !errors.As(err, &uerr) || uerr == nil {
		return false
	}
	return aciVerificationRefusalCodes[strings.ToLower(strings.TrimSpace(uerr.Code))]
}

// parseUpstreamError builds an UpstreamError when status is non-2xx.
// Returns nil on 2xx so callers can `if e := parseUpstreamError(...);
// e != nil` without an extra branch. The body is parsed best-effort
// for OpenAI-shape `{"error":{...}}`; non-conforming bodies still
// produce a valid UpstreamError carrying the raw status (and a
// truncated bytes-as-message fallback so logs aren't blank). Method
// and url are recorded on the returned error so a 404 from a
// misconfigured base_url (e.g. forgot the /v1 segment) shows the
// exact path in the operator log. The response header is read for a
// Retry-After hint (used to pace the retry backoff).
func parseUpstreamError(status int, body []byte, header http.Header, method, url string) *UpstreamError {
	if status >= 200 && status < 300 {
		return nil
	}
	e := &UpstreamError{Status: status, Method: method, URL: url, RetryAfter: parseRetryAfter(header)}
	// Code is raw because vLLM and SGLang send it as a number (the HTTP status).
	// Typed as a string, that one field failed the whole decode and dropped the
	// type and message with it, including the "maximum context length" text the
	// server's context-length normalization reads.
	var env struct {
		Error struct {
			Type    string          `json:"type"`
			Code    json.RawMessage `json:"code"`
			Message string          `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &env) == nil {
		e.Type = env.Error.Type
		var code string
		if json.Unmarshal(env.Error.Code, &code) == nil {
			e.Code = code
		}
		e.Message = env.Error.Message
	}
	if e.Message == "" {
		// Fallback so the log line isn't empty when the upstream returns
		// a non-OpenAI shape. Cap at 200 bytes — log payload is bounded
		// and we never want raw provider bytes balloon-printed.
		const cap = 200
		if len(body) > cap {
			e.Message = string(body[:cap]) + "…"
		} else {
			e.Message = string(body)
		}
	}
	return e
}

// upstreamErrorFromErrorFrame returns a typed *UpstreamError when frame is an
// OpenAI-shaped error payload (`{"error":{...}}` with no non-empty `choices`),
// else nil. It exists because streaming OpenAI-compatible servers (vLLM,
// SGLang) don't always reject an invalid streaming request with a pre-stream
// non-2xx: some answer HTTP 200 and deliver the error IN-BAND — either as a
// `data: {"error":…}` SSE frame or a non-SSE JSON error body. Left as a raw
// emitted frame, that error bypasses the handler's retry/reshape path entirely
// (parseUpstreamError only fires on a non-2xx). Converting a PRE-CONTENT error
// frame to the same *UpstreamError a pre-stream 4xx would produce lets the
// existing backstop (image-cap auto-clamp, provider_overloaded normalization,
// wire-correct error reshaping) engage identically.
//
// httpStatus is the transport status (usually 200 for an in-band error); the
// returned Status prefers a numeric OpenAI `error.code` (vLLM/SGLang echo the
// real status there, e.g. 400) so downstream image-cap detection still keys off
// 400.
//
// Scope: this detects the CHAT-shape nested `{"error":{…}}` payload only — the
// documented vLLM/SGLang targets deliver their in-band error in that shape (and
// native `/v1/responses` is served here via translate_responses_to_chat, so it
// reaches this path as chat too). A native Responses `{"type":"error",…}` event
// shape is NOT recognized and would fall through to verbatim forwarding.
func upstreamErrorFromErrorFrame(httpStatus int, frame []byte, header http.Header, method, url string) *UpstreamError {
	var probe struct {
		Error   json.RawMessage `json:"error"`
		Choices json.RawMessage `json:"choices"`
	}
	if json.Unmarshal(frame, &probe) != nil {
		return nil
	}
	if len(probe.Error) == 0 || bytes.Equal(bytes.TrimSpace(probe.Error), []byte("null")) {
		return nil
	}
	// A content chunk that merely carries an "error" field alongside real
	// choices is NOT an error frame — only treat a choices-less payload as one.
	if len(probe.Choices) > 0 && !bytes.Equal(bytes.TrimSpace(probe.Choices), []byte("null")) {
		return nil
	}
	var env struct {
		Error struct {
			Type    string          `json:"type"`
			Code    json.RawMessage `json:"code"`
			Message string          `json:"message"`
		} `json:"error"`
	}
	_ = json.Unmarshal(frame, &env)
	e := &UpstreamError{
		Method:     method,
		URL:        url,
		Type:       env.Error.Type,
		Body:       append([]byte(nil), frame...),
		Message:    env.Error.Message,
		RetryAfter: parseRetryAfter(header),
	}
	e.Status, e.Code = statusCodeFromErrorCode(env.Error.Code, httpStatus)
	if e.Message == "" {
		const cap = 200
		if len(frame) > cap {
			e.Message = string(frame[:cap]) + "…"
		} else {
			e.Message = string(frame)
		}
	}
	return e
}

// statusCodeFromErrorCode derives (Status, Code) from an OpenAI `error.code`
// value, which is a number (HTTP-status-like, e.g. 400) on vLLM/SGLang or a
// string slug ("context_length_exceeded") on OpenAI. A numeric code becomes the
// Status; a string code becomes Code with the Status taken from the transport
// (when that is already an error status) or defaulted to 400 — an in-band error
// frame is a client-facing failure regardless of the 200 it rode in on.
func statusCodeFromErrorCode(raw json.RawMessage, httpStatus int) (status int, code string) {
	status = httpStatus
	if status < 400 {
		status = http.StatusBadRequest
	}
	if len(raw) == 0 {
		return status, ""
	}
	var n int
	if json.Unmarshal(raw, &n) == nil && n >= 400 && n <= 599 {
		return n, ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return status, s
	}
	return status, ""
}

// parseRetryAfter reads the Retry-After header in either RFC 7231 form:
// a delta-seconds integer ("120") or an HTTP-date ("Wed, 21 Oct 2026
// 07:28:00 GMT"). Returns the wait as a duration, clamped to >= 0. A
// missing, empty, or unparseable header yields 0 (no hint).
func parseRetryAfter(header http.Header) time.Duration {
	if header == nil {
		return 0
	}
	v := strings.TrimSpace(header.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs <= 0 {
			return 0
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}
