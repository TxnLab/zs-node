/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"net/http"
	"testing"
)

// TestParseUpstreamError_NumericCodeKeepsMessage pins the vLLM/SGLang shape,
// whose error.code is a number. Decoding it into a string once failed the whole
// envelope, so Type and Message fell back to raw JSON bytes, and the server's
// context-length normalization read JSON punctuation instead of the message.
func TestParseUpstreamError_NumericCodeKeepsMessage(t *testing.T) {
	body := []byte(`{"error":{"message":"This model's maximum context length is 32768 tokens.","type":"BadRequestError","param":null,"code":400}}`)
	e := parseUpstreamError(http.StatusBadRequest, body, nil, http.MethodPost, "u")
	if e.Message != "This model's maximum context length is 32768 tokens." {
		t.Errorf("Message = %q", e.Message)
	}
	if e.Type != "BadRequestError" || e.Code != "" {
		t.Errorf("Type=%q Code=%q, want BadRequestError and an empty code", e.Type, e.Code)
	}

	// The string slug still lands in Code.
	body = []byte(`{"error":{"message":"too long","type":"invalid_request_error","code":"context_length_exceeded"}}`)
	e = parseUpstreamError(http.StatusBadRequest, body, nil, http.MethodPost, "u")
	if e.Code != "context_length_exceeded" || e.Message != "too long" {
		t.Errorf("Code=%q Message=%q", e.Code, e.Message)
	}
}
