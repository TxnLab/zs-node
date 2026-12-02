/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/transient"

	"github.com/TxnLab/zs-node/internal/llm"
)

// errCategory returns a privacy-safe classification of err for logging.
// It derives a stable category from the error's TYPE (and, for structured
// upstream errors, their status/code) and NEVER includes the error
// message, which can echo prompt or response content that a provider or a
// tool runtime folded into the error string. Use it in place of
// slog.Any("err", err) on any path where err may originate from the LLM
// provider or a built-in tool (prompt/response non-retention invariant).
// Streaming-path labels for logProviderStreamFailure. The two "provider stream
// failed" sites emit an otherwise identical message, so without this a reader
// cannot tell whether the server-side tool loop was involved.
const (
	streamPathPlain    = "plain"
	streamPathToolLoop = "tool_loop"
)

// logProviderStreamFailure records a failed provider stream from either
// streaming path, with `path` naming which one ran.
//
// Level depends on the cause. A "canceled" category means the CALLER hung up —
// the request context died, or the provider returned context.Canceled because we
// cancelled it when that happened (see errCategory and billOnDisconnect). That is
// ordinary client behavior, not an operator fault, and logging it at Error made
// every IDE that abandons a stream look like a node malfunction. Everything else
// is a genuine provider failure and stays Error.
func (s *Server) logProviderStreamFailure(ctx context.Context, provErr error, path string) {
	cat := errCategory(provErr)
	level := slog.LevelError
	// Match billOnDisconnect's predicate exactly, both halves. A dead request ctx
	// is a hung-up caller even when provErr isn't context.Canceled: whether
	// pumpStream's ctx check fires first or the sseWriter's Fprintf returns a
	// *net.OpError (EPIPE / ECONNRESET / an http2 stream error) is a race, and in
	// the write-first case the request is BILLED as a disconnect. Testing only the
	// category left that case logging at Error — disagreeing with the billing
	// decision about the same event, and keeping the noise this exists to demote.
	if ctx.Err() != nil || cat == "canceled" {
		level = slog.LevelWarn
	}
	s.log.LogAttrs(ctx, level, "provider stream failed",
		slog.String("err_category", cat),
		slog.String("path", path))
}

func errCategory(err error) string {
	switch {
	case err == nil:
		return "none"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline_exceeded"
	}
	var uerr *llm.UpstreamError
	if errors.As(err, &uerr) {
		switch {
		case uerr.Code != "":
			return "upstream_" + uerr.Code
		case uerr.Type != "":
			return "upstream_" + uerr.Type
		default:
			return "upstream_" + strconv.Itoa(uerr.Status)
		}
	}
	var nerr net.Error
	if errors.As(err, &nerr) {
		if nerr.Timeout() {
			return "network_timeout"
		}
		return "network"
	}
	// The billing wrapper says nothing about the cause; name what it wraps.
	if p, ok := err.(*partialUsageError); ok {
		return errCategory(p.err)
	}
	// Concrete type name — always safe (type identifiers never carry
	// runtime content) and enough to tell json/transport/etc. apart.
	return fmt.Sprintf("%T", err)
}

// clientOverloadedCode is the client-facing error code for a transient
// upstream overload (429/502/503/504) that the node's bounded retry couldn't
// ride out. The client maps it to a "service is busy, try again" message
// (see client/src/stream/error-catalog.ts) — distinct from the generic
// provider_error, so the user knows a retry is worth it. Documented in
// proto/SPEC.md alongside provider_unavailable.
const clientOverloadedCode = "provider_overloaded"

// clientErrorCode maps an upstream error to the code the client should see.
// A transient overload (429/502/503/504, retries exhausted) becomes
// provider_overloaded; a too-long prompt becomes context_length_exceeded
// whatever shape the runtime sent (isContextLengthRejection); any other
// structured upstream error keeps its own code (falling back to type when code
// is empty), so it still round-trips to its catalog entry.
//
// AN ACI VERIFICATION REFUSAL IS EXEMPT, and the retry exception alone is not
// enough to make that true. ACI/1 answers `upstream_verification_failed` and
// `session_not_accepted` with a 503, so both are inside IsRetryableStatus:
// OpenAIPassthrough already declines to RETRY them, but flattening them here
// still hands the payer a capacity code. `provider_overloaded` maps to "service
// is busy, try again" in client/src/stream/error-catalog.ts, so the effect is to
// invite a retry of a security refusal and to erase the one signal that says the
// gateway would not vouch for the enclave that answered. The operator WARN keeps
// uerr.Code either way; this is about the machine-readable code the payer reads.
func clientErrorCode(uerr *llm.UpstreamError) string {
	if llm.IsRetryableStatus(uerr.Status) && !llm.IsACIVerificationRefusal(uerr) {
		return clientOverloadedCode
	}
	if isContextLengthRejection(uerr) {
		return clientContextLengthCode
	}
	if uerr.Code != "" {
		return uerr.Code
	}
	return uerr.Type
}

// clientErrorTypeCode is the chat-shape companion to clientErrorCode: it also
// supplies an OpenAI error.type so the `{"error":{type,code,message}}` chunk
// is well-formed. Overload uses type "server_error"; everything else keeps the
// upstream's own type/code.
//
// Same ACI exemption as clientErrorCode, and it has to be repeated rather than
// derived: these two are the streaming and non-streaming halves of one decision,
// so an exemption in only one of them leaves the dominant path flattening the
// refusal. If a third consumer appears, share the predicate instead.
func clientErrorTypeCode(uerr *llm.UpstreamError) (typ, code string) {
	if llm.IsRetryableStatus(uerr.Status) && !llm.IsACIVerificationRefusal(uerr) {
		return "server_error", clientOverloadedCode
	}
	if isContextLengthRejection(uerr) {
		return "invalid_request_error", clientContextLengthCode
	}
	return uerr.Type, uerr.Code
}

// clientContextLengthCode is the one code a caller sees for a prompt too long
// for the model, whether the node refused it up front or the upstream did. The
// client keys its "summarize earlier messages" recovery on it, and since 9.11
// the upstream makes most of these calls (SPEC §3a), each runtime in its own
// shape: vLLM sends a numeric code, llama.cpp its own type, xAI and z.ai only a
// message.
const clientContextLengthCode = "context_length_exceeded"

// contextLengthPhrases are lowercase substrings of the too-long messages the
// supported runtimes send. Matching broadly is the safe direction: a false
// match on some other request error offers a summarize the caller can ignore,
// while a miss leaves a long chat with no recovery at all.
var contextLengthPhrases = []string{
	"context length",        // OpenAI, vLLM, SGLang, DeepSeek, OpenRouter, LM Studio
	"context window",        // generic gateways
	"context size",          // llama.cpp: "exceeds the available context size"
	"maximum prompt length", // xAI
	"prompt is too long",    // Anthropic-compatible gateways
	"prompt exceeds",        // z.ai: "Prompt exceeds max length"
	"input token count",     // Vertex Gemini: "The input token count (N) exceeds …"
}

// isContextLengthRejection reports whether a non-transient 4xx from the
// upstream says the prompt does not fit the model. It reads Message without
// logging it, so the non-retention rule holds.
func isContextLengthRejection(uerr *llm.UpstreamError) bool {
	if uerr.Status < 400 || uerr.Status >= 500 || llm.IsRetryableStatus(uerr.Status) {
		return false
	}
	if strings.EqualFold(uerr.Code, clientContextLengthCode) ||
		strings.EqualFold(uerr.Type, "exceed_context_size_error") {
		return true
	}
	msg := strings.ToLower(uerr.Message)
	for _, p := range contextLengthPhrases {
		if strings.Contains(msg, p) {
			return true
		}
	}
	return false
}

type openAIErrorEnvelope struct {
	Error openAIError `json:"error"`
}

type openAIError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
	// Reason is a fixed label a payer reads in place of the message, such as
	// a refused open's category (SPEC §9).
	Reason string `json:"reason,omitempty"`
}

// writeOpenAIError writes an OpenAI-shaped error JSON body with the given
// HTTP status. Used for plaintext-mode errors and for pre-envelope errors
// (malformed envelope, missing fields, etc. per protocol §10).
func writeOpenAIError(w http.ResponseWriter, status int, errType, code, message string) {
	writeOpenAIErrorBody(w, status, openAIError{Message: message, Type: errType, Code: code})
}

// writeOpenAIErrorBody is writeOpenAIError for a body with more than the
// three common fields.
func writeOpenAIErrorBody(w http.ResponseWriter, status int, body openAIError) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(openAIErrorEnvelope{Error: body})
}

// writeRateLimited writes a 429 with Retry-After + X-RateLimit-Limit
// headers and the same OpenAI-shaped JSON body writeOpenAIError uses.
// Distinct from the reserve handler's "no_capacity" code (ticket-store
// full) so callers can tell whether they were turned away by a per-IP /
// per-account throttle vs. the operator's concurrent-work cap.
// Retry-After is always set to at least 1 second on the wire (HTTP
// doesn't allow 0) even if the underlying decision had a sub-second
// wait. X-RateLimit-Limit is omitted when the bucket's burst is unknown
// (Limit==0) so callers can distinguish "limit unknown" from "limit 0".
func writeRateLimited(w http.ResponseWriter, retryAfter time.Duration, limit int64) {
	setRateLimitHeaders(w, retryAfter, limit)
	writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeRateLimited,
		"too many requests; retry after Retry-After seconds")
}

// setRateLimitHeaders sets the headers writeRateLimited sends, for a 429
// that needs its own error code.
func setRateLimitHeaders(w http.ResponseWriter, retryAfter time.Duration, limit int64) {
	secs := int(math.Ceil(retryAfter.Seconds()))
	if secs < 1 {
		secs = 1
	}
	h := w.Header()
	h.Set("Retry-After", strconv.Itoa(secs))
	if limit > 0 {
		h.Set("X-RateLimit-Limit", strconv.FormatInt(limit, 10))
	}
}

// marshalOpenAIError produces the JSON bytes of an OpenAI error envelope.
// Used when the error has to be wrapped in a hayai ResponseEnvelope rather
// than written as a top-level HTTP body.
func marshalOpenAIError(errType, code, message string) []byte {
	body, _ := json.Marshal(openAIErrorEnvelope{
		Error: openAIError{Message: message, Type: errType, Code: code},
	})
	return body
}

// marshalResponsesErrorEvent produces the JSON bytes of an OpenAI
// Responses-API streaming error event — the shape the openai-go SDK
// (and TUI) decodes into a ResponseStreamEventUnion with Type="error".
// Distinct from the chat completions `{"error":{...}}` chunk shape:
// Responses streams have a `type` discriminator at the top level and
// no nested `error` envelope.
//
// Without this shape, an upstream `{"error":{...}}` body forwarded
// verbatim into a Responses SSE stream is unclassifiable by the
// client SDK and the TUI silently drops it on the floor.
func marshalResponsesErrorEvent(code, message string) []byte {
	type responsesError struct {
		Type    string `json:"type"`
		Code    string `json:"code,omitempty"`
		Message string `json:"message"`
	}
	body, _ := json.Marshal(responsesError{Type: "error", Code: code, Message: message})
	return body
}
