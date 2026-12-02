/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

// dumpUpstreamError writes a human-readable, unescaped dump of a failed
// upstream exchange — the request the node POSTed AND the upstream's error
// response — to p.debugDumpWriter (os.Stderr when unset).
//
// This is a DEV-ONLY diagnostic escape hatch, gated behind
// llm.openai.debug_dump_errors (off by default). It deliberately writes
// decrypted prompt and response content, which is exactly what the node's
// prompt/response non-retention invariant forbids in the normal log / metric /
// trace path — so it never goes through slog (no structured sink can pick it
// up), config validation rejects it under tee.mode != none, and enabling it
// logs a loud startup WARN. When debugDumpErrors is false this is a cheap
// no-op, so the default build behaves exactly as before.
//
// Both JSON bodies are pretty-printed for readability; on top of that, when the
// response carries an OpenAI-shaped {"error":{"message":...}} the message is
// also printed raw so multi-line provider errors (e.g. a vLLM/Pydantic "N
// validation errors" dump, whose value is in its embedded newlines) read as
// actual newlines instead of escaped "\n". Bodies are emitted in full — an
// image-tool turn can carry a large base64 data URL, so expect volume.
func (p *OpenAIPassthrough) dumpUpstreamError(method, url string, status int, reqBody, respBody []byte) {
	if !p.debugDumpErrors {
		return
	}
	w := p.debugDumpWriter
	if w == nil {
		w = os.Stderr
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "\n================ UPSTREAM ERROR DUMP (llm.openai.debug_dump_errors) ================\n")
	fmt.Fprintf(&b, "%s %s  ->  HTTP %d\n", method, url, status)
	fmt.Fprintf(&b, "\n--- REQUEST BODY (sent by node to upstream) ---\n%s\n", prettyJSONOrRaw(reqBody))
	fmt.Fprintf(&b, "\n--- RESPONSE BODY (returned by upstream) ---\n%s\n", prettyJSONOrRaw(respBody))
	if msg := openAIErrorMessage(respBody); msg != "" {
		fmt.Fprintf(&b, "\n--- RESPONSE error.message (unescaped) ---\n%s\n", msg)
	}
	fmt.Fprintf(&b, "====================================================================================\n")

	// Best-effort: a debug dump must never break the request path.
	_, _ = w.Write(b.Bytes())
}

// prettyJSONOrRaw indents b as JSON for readability, falling back to the raw
// string when b isn't valid JSON (or is empty). Note that json.Indent reshapes
// structure only — string contents stay escaped, which is why dumpUpstreamError
// additionally surfaces error.message raw.
func prettyJSONOrRaw(b []byte) string {
	if len(b) == 0 {
		return "(empty)"
	}
	var out bytes.Buffer
	if err := json.Indent(&out, b, "", "  "); err != nil {
		return string(b)
	}
	return out.String()
}

// openAIErrorMessage extracts error.message from an OpenAI-shaped error body,
// returning "" when the body isn't that shape or carries no message.
func openAIErrorMessage(b []byte) string {
	var env struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &env) != nil {
		return ""
	}
	return env.Error.Message
}
