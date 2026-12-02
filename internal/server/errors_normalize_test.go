/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"errors"
	"net/http"
	"testing"

	"github.com/TxnLab/zs-node/internal/llm"
)

func TestClientErrorCode(t *testing.T) {
	cases := []struct {
		name string
		uerr *llm.UpstreamError
		want string
	}{
		{"429 overloaded", &llm.UpstreamError{Status: http.StatusTooManyRequests, Code: "1305"}, "provider_overloaded"},
		{"502 bad gateway", &llm.UpstreamError{Status: http.StatusBadGateway, Code: "x"}, "provider_overloaded"},
		{"503 unavailable", &llm.UpstreamError{Status: http.StatusServiceUnavailable}, "provider_overloaded"},
		{"504 timeout", &llm.UpstreamError{Status: http.StatusGatewayTimeout, Code: "y"}, "provider_overloaded"},
		{"400 keeps own code", &llm.UpstreamError{Status: 400, Code: "context_length_exceeded"}, "context_length_exceeded"},
		{"500 keeps own code", &llm.UpstreamError{Status: 500, Code: "server_error"}, "server_error"},
		{"empty code falls back to type", &llm.UpstreamError{Status: 400, Type: "invalid_request_error"}, "invalid_request_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := clientErrorCode(c.uerr); got != c.want {
				t.Errorf("clientErrorCode = %q, want %q", got, c.want)
			}
		})
	}
}

// TestClientErrorCode_ContextLengthNormalized pins the runtimes' too-long
// shapes to the one code the client recovers on. Since 9.11 the upstream makes
// most of these refusals, so a shape that misses here leaves a long chat with
// no "summarize" offer.
func TestClientErrorCode_ContextLengthNormalized(t *testing.T) {
	tooLong := []struct {
		name string
		uerr *llm.UpstreamError
	}{
		{"openai code", &llm.UpstreamError{Status: 400, Type: "invalid_request_error", Code: "context_length_exceeded"}},
		{"vllm numeric code, message only", &llm.UpstreamError{Status: 400, Type: "BadRequestError",
			Message: "This model's maximum context length is 32768 tokens. However, you requested 40000 tokens."}},
		{"llama.cpp type", &llm.UpstreamError{Status: 400, Type: "exceed_context_size_error",
			Message: "the request exceeds the available context size, try increasing it"}},
		{"xai", &llm.UpstreamError{Status: 400, Message: "This model's maximum prompt length is 131072 but the request contains 200000 tokens."}},
		{"z.ai", &llm.UpstreamError{Status: 400, Code: "1261", Message: "Prompt exceeds max length"}},
		{"vertex gemini", &llm.UpstreamError{Status: 400, Type: "INVALID_ARGUMENT",
			Message: "The input token count (1200000) exceeds the maximum number of tokens allowed (1048576)."}},
		{"413 too long", &llm.UpstreamError{Status: 413, Message: "prompt is too long"}},
		{"context window phrase", &llm.UpstreamError{Status: 400, Message: "Input exceeds the model's context window"}},
		{"context size phrase, no type", &llm.UpstreamError{Status: 400, Message: "the request exceeds the available context size"}},
	}
	for _, c := range tooLong {
		t.Run(c.name, func(t *testing.T) {
			if got := clientErrorCode(c.uerr); got != "context_length_exceeded" {
				t.Errorf("clientErrorCode = %q, want context_length_exceeded", got)
			}
			if typ, code := clientErrorTypeCode(c.uerr); typ != "invalid_request_error" || code != "context_length_exceeded" {
				t.Errorf("clientErrorTypeCode = (%q,%q), want (invalid_request_error, context_length_exceeded)", typ, code)
			}
		})
	}

	notTooLong := []struct {
		name string
		uerr *llm.UpstreamError
		want string
	}{
		// A transient status wins: a retry elsewhere is the right advice.
		{"429 mentioning context length", &llm.UpstreamError{Status: 429, Message: "context length rate limit"}, "provider_overloaded"},
		// A 5xx is the operator's fault, not the prompt's.
		{"500 mentioning context window", &llm.UpstreamError{Status: 500, Code: "server_error", Message: "context window probe failed"}, "server_error"},
		{"image cap 400", &llm.UpstreamError{Status: 400, Code: "invalid_request_error", Message: "At most 2 image(s) may be provided in one prompt."}, "invalid_request_error"},
	}
	for _, c := range notTooLong {
		t.Run(c.name, func(t *testing.T) {
			if got := clientErrorCode(c.uerr); got != c.want {
				t.Errorf("clientErrorCode = %q, want %q", got, c.want)
			}
		})
	}

	// The predicate itself, which the rejection metric reads ahead of the
	// transient check, so clientErrorCode's ordering cannot cover for it.
	if isContextLengthRejection(&llm.UpstreamError{Status: 429, Message: "maximum context length"}) {
		t.Error("a retryable 429 classified as a context-length rejection")
	}
	if !isContextLengthRejection(&llm.UpstreamError{Status: 400, Type: "exceed_context_size_error"}) {
		t.Error("llama.cpp's type with no message was not classified as too long")
	}
}

func TestSynthesizedUpstreamError_TypeFallback(t *testing.T) {
	cases := []struct {
		name string
		uerr *llm.UpstreamError
		want string
	}{
		{"4xx with no type", &llm.UpstreamError{Status: 400, Code: "bad_tool", Message: "m"},
			string(marshalOpenAIError("invalid_request_error", "bad_tool", "m"))},
		{"5xx with no type", &llm.UpstreamError{Status: 500, Code: "boom", Message: "m"},
			string(marshalOpenAIError("server_error", "boom", "m"))},
		{"own type kept", &llm.UpstreamError{Status: 400, Type: "permission_error", Code: "c", Message: "m"},
			string(marshalOpenAIError("permission_error", "c", "m"))},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := string(synthesizedUpstreamError(c.uerr)); got != c.want {
				t.Errorf("got %s, want %s", got, c.want)
			}
		})
	}
}

// TestErrCategory_SeesThroughPartialUsage: the billing wrapper must not replace
// the cause in the operator's log.
func TestErrCategory_SeesThroughPartialUsage(t *testing.T) {
	inner := errors.New("x")
	if got, want := errCategory(withPartialUsage(inner, 1, 1, 0)), errCategory(inner); got != want {
		t.Errorf("errCategory = %q, want %q", got, want)
	}
}

func TestClientErrorTypeCode(t *testing.T) {
	// Transient overload → server_error / provider_overloaded.
	typ, code := clientErrorTypeCode(&llm.UpstreamError{Status: http.StatusServiceUnavailable, Type: "vendor", Code: "1305"})
	if typ != "server_error" || code != "provider_overloaded" {
		t.Errorf("overload: got (%q,%q), want (server_error, provider_overloaded)", typ, code)
	}
	// Non-transient keeps the upstream's own type/code.
	typ, code = clientErrorTypeCode(&llm.UpstreamError{Status: 400, Type: "invalid_request_error", Code: "context_length_exceeded"})
	if typ != "invalid_request_error" || code != "context_length_exceeded" {
		t.Errorf("passthrough: got (%q,%q), want (invalid_request_error, context_length_exceeded)", typ, code)
	}
}

// TestClientError_ACIVerificationRefusalIsNotFlattened.
//
// ACI/1 answers both refusals with a 503, so they are inside
// IsRetryableStatus and both mappers used to turn them into
// `provider_overloaded`. That is the failure worth a test rather than a comment:
// the payer's catalog renders provider_overloaded as "service is busy, try
// again", so a security refusal arrived as an availability blip AND as an
// invitation to retry it. Both mappers are asserted because they are the
// streaming and non-streaming halves of one decision — exempting one leaves the
// dominant path flattening.
//
// The positive control is the whole reason this is not one assertion: with only
// the refusal cases, a build that stopped flattening ANYTHING would pass.
func TestClientError_ACIVerificationRefusalIsNotFlattened(t *testing.T) {
	for _, code := range []string{"upstream_verification_failed", "session_not_accepted"} {
		t.Run(code, func(t *testing.T) {
			uerr := &llm.UpstreamError{
				Status: http.StatusServiceUnavailable,
				Type:   "server_error",
				Code:   code,
			}
			// Guard the premise. If the status ever stops being retryable this
			// test would pass for a reason that has nothing to do with the
			// exemption it is named for.
			if !llm.IsRetryableStatus(uerr.Status) {
				t.Fatalf("premise gone: status %d is no longer retryable, so this test no "+
					"longer exercises the flattening branch", uerr.Status)
			}
			if got := clientErrorCode(uerr); got != code {
				t.Errorf("clientErrorCode = %q, want %q — flattening a verification refusal "+
					"into a capacity code erases the one signal saying the gateway would not "+
					"vouch for the enclave that answered, and tells the payer to retry it",
					got, code)
			}
			if _, got := clientErrorTypeCode(uerr); got != code {
				t.Errorf("clientErrorTypeCode code = %q, want %q (the streaming half)", got, code)
			}
		})
	}

	// A 503 that is NOT an ACI refusal must still flatten, or the exemption has
	// quietly disabled overload normalization for every upstream.
	plain := &llm.UpstreamError{Status: http.StatusServiceUnavailable, Type: "server_error", Code: "1305"}
	if got := clientErrorCode(plain); got != clientOverloadedCode {
		t.Errorf("an ordinary 503 no longer normalizes: got %q, want %q", got, clientOverloadedCode)
	}
	if _, got := clientErrorTypeCode(plain); got != clientOverloadedCode {
		t.Errorf("an ordinary 503 no longer normalizes on the streaming half: got %q", got)
	}
}
