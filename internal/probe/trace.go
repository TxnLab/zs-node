/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A Tracer captures every HTTP exchange an interrogation performs and writes
// it out as JSONL — one self-contained record per line, in write order.
//
// It exists because the report's verdicts are lossy on purpose: an
// EndpointResult keeps a status and 400 bytes of upstream error text, and a
// Finding keeps a sentence. When the probe and the operator disagree about
// what their backend can do — "it produces reasoning traces and passes tool
// use fine, but your tests fail" — that summary is exactly what can't settle
// the argument. The trace is the evidence: the bytes sent, the bytes received.
//
// # Why this is not debug_dump_errors
//
// The node has one other raw-body dump, llm.openai.debug_dump_errors
// (internal/llm/debug_dump.go), and it is hedged about: stderr only, never a
// file, never slog, a startup WARN, and a hard config error under
// tee.mode != none. Those constraints are not stylistic — that dump prints
// DECRYPTED OPERATOR TRAFFIC, real prompts from real payers, and the node's
// non-retention invariant (SPEC.md, "Prompt and response non-retention") is
// unconditional.
//
// This tracer carries none of that risk, and the difference is structural, not
// a judgement call. Every byte it records was authored by this package: the
// requests are built from fixed synthetic prompts (probePrompt "hi",
// toolProbePrompt, the A/B's weather conversation), a synthetic tool schema,
// and the package's own test images (probePNG / tinyPNG); the
// responses are the backend's answer to those.
// No payer traffic is reachable from here — internal/probe is imported by the
// admin subcommands only, never by internal/server or internal/llm. Keep that
// true. Do not wire a Tracer into a Provider, into the serving path, or into
// slog; if a raw dump is ever wanted there, debug_dump_errors and its
// constraints are the precedent, not this file.
//
// Credentials are a separate concern from content, and those ARE redacted:
// see redactHeaders and the URL handling in record.
type Tracer struct {
	mu  sync.Mutex
	enc *json.Encoder
	buf *bufio.Writer
	// closer is the underlying file when the trace goes to one, so Close can
	// release it. nil when the sink is a caller-owned stream (stdout), which
	// this type must never close.
	closer io.Closer
	seq    int
	err    error
}

// maxTraceBody bounds a recorded body. maxProbeBody already caps the read at
// 1 MiB; this caps what reaches the file, so one misrouted proxy's HTML error
// page can't dominate a trace an operator has to read.
const maxTraceBody = 256 << 10

// NewTracer writes JSONL records to w. closer is closed by Close when non-nil;
// pass nil for a stream the caller owns (stdout).
func NewTracer(w io.Writer, closer io.Closer) *Tracer {
	buf := bufio.NewWriter(w)
	return &Tracer{enc: json.NewEncoder(buf), buf: buf, closer: closer}
}

// Close flushes and releases the sink. Safe on a nil Tracer.
func (tr *Tracer) Close() error {
	if tr == nil {
		return nil
	}
	tr.mu.Lock()
	defer tr.mu.Unlock()
	err := tr.buf.Flush()
	if tr.err != nil {
		err = tr.err
	}
	if tr.closer != nil {
		if cerr := tr.closer.Close(); err == nil {
			err = cerr
		}
	}
	return err
}

// traceRecord is one HTTP exchange.
//
// RequestBody / ResponseBody are json.RawMessage so a JSON body lands as JSON
// (readable, and queryable with jq) while anything else — an SSE stream, an
// HTML error page — lands as a JSON string with its framing intact. An SSE
// body is the whole point of the dump in the streaming steps, so it is never
// reformatted.
type traceRecord struct {
	Seq   int    `json:"seq"`
	TS    string `json:"ts"`
	Step  string `json:"step,omitempty"`
	Model string `json:"model,omitempty"`

	Method string `json:"method"`
	URL    string `json:"url"`

	Status    int    `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`

	RequestHeaders  map[string]string `json:"request_headers,omitempty"`
	RequestBody     json.RawMessage   `json:"request_body,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	ResponseBody    json.RawMessage   `json:"response_body,omitempty"`

	BodyTruncated bool `json:"body_truncated,omitempty"`
}

// record writes one exchange. Safe on a nil Tracer, which is the untraced path
// — every probe call goes through here, so the no-trace cost is one nil check.
//
// seq orders the WRITE, not the request start: models are probed concurrently
// (see runActiveProbes), so two models' records interleave. Every record also
// carries ts, which is the request start — sort on that to reconstruct one
// model's sequence, or probe a single model to get a serial trace.
func (tr *Tracer) record(step, model, method, url string, reqHdr http.Header, reqBody []byte, res httpResult, respHdr http.Header) {
	if tr == nil {
		return
	}
	cleanURL, _ := stripURLUserinfo(url)
	rec := traceRecord{
		Step:            step,
		Model:           model,
		Method:          method,
		URL:             cleanURL,
		Status:          res.Status,
		LatencyMS:       res.Latency.Milliseconds(),
		RequestHeaders:  redactHeaders(reqHdr),
		ResponseHeaders: redactHeaders(respHdr),
	}
	if res.Err != nil {
		rec.Error = res.Err.Error()
	}
	var reqTrunc, respTrunc bool
	rec.RequestBody, reqTrunc = traceBody(reqBody)
	rec.ResponseBody, respTrunc = traceBody(res.Body)
	rec.BodyTruncated = reqTrunc || respTrunc

	tr.mu.Lock()
	defer tr.mu.Unlock()
	rec.Seq = tr.seq
	tr.seq++
	// time.Now here rather than at request start keeps record's signature small;
	// the skew is the request's own latency, which the record already carries.
	rec.TS = time.Now().UTC().Format(time.RFC3339Nano)
	if err := tr.enc.Encode(rec); err != nil && tr.err == nil {
		tr.err = err
	}
	// Flush per record: a trace is most useful for the run that hung or was
	// interrupted, and holding the last few KiB in a buffer is exactly when it
	// would be lost.
	if err := tr.buf.Flush(); err != nil && tr.err == nil {
		tr.err = err
	}
}

// traceBody renders a body for the record and reports whether it was cut.
// A JSON body is embedded as JSON; anything else becomes a JSON string with
// its bytes (SSE framing, HTML) preserved verbatim.
func traceBody(body []byte) (json.RawMessage, bool) {
	if len(body) == 0 {
		return nil, false
	}
	truncated := false
	if len(body) > maxTraceBody {
		body = body[:maxTraceBody]
		truncated = true
	}
	if !truncated && json.Valid(body) {
		return json.RawMessage(body), false
	}
	quoted, err := json.Marshal(string(body))
	if err != nil {
		return nil, truncated
	}
	return quoted, truncated
}

// redactedHeaders are the headers whose VALUE never reaches a trace file.
// Matched on the canonical form http.Header stores.
var redactedHeaders = map[string]bool{
	"Authorization":       true,
	"Proxy-Authorization": true,
	"X-Api-Key":           true,
	"Api-Key":             true,
	"X-Goog-Api-Key":      true,
	"Cookie":              true,
	"Set-Cookie":          true,
}

// redactHeaders copies headers with credential values replaced.
//
// The replacement is a fixed marker, never a prefix or suffix of the real
// value: a few leading characters of an API key are a usable fingerprint, and
// the whole point of a trace file is that it gets pasted into a support
// channel or an LLM. The auth SCHEME is kept ("Bearer <redacted>") because
// "the probe sent no Authorization at all" and "the probe sent a bad key" are
// different diagnoses and the trace has to distinguish them.
func redactHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for name, values := range h {
		if len(values) == 0 {
			continue
		}
		if redactedHeaders[http.CanonicalHeaderKey(name)] {
			if scheme, _, ok := strings.Cut(values[0], " "); ok && scheme != "" {
				out[name] = scheme + " <redacted>"
			} else {
				out[name] = "<redacted>"
			}
			continue
		}
		out[name] = strings.Join(values, ", ")
	}
	return out
}

// roundTripper wraps rt so requests it carries are traced under the given step.
//
// This closes the one coverage gap in Target.do: runtimeDiscovery hands the
// probe's *http.Client to the daemon's real provider implementations, so those
// requests never pass through Target at all. Returns rt unchanged on a nil
// Tracer.
func (tr *Tracer) roundTripper(rt http.RoundTripper, step string) http.RoundTripper {
	if tr == nil {
		return rt
	}
	if rt == nil {
		rt = http.DefaultTransport
	}
	return &tracingRoundTripper{next: rt, tracer: tr, step: step}
}

type tracingRoundTripper struct {
	next   http.RoundTripper
	tracer *Tracer
	step   string
}

func (t *tracingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	// Read the request body out so it can be recorded, then put it back — a
	// RoundTripper that consumes the body it was handed breaks the request.
	var reqBody []byte
	if req.Body != nil {
		reqBody, _ = io.ReadAll(io.LimitReader(req.Body, maxProbeBody))
		_ = req.Body.Close()
		req.Body = io.NopCloser(bytes.NewReader(reqBody))
	}

	start := time.Now()
	resp, err := t.next.RoundTrip(req)
	if err != nil {
		t.tracer.record(t.step, "", req.Method, req.URL.String(), req.Header, reqBody,
			httpResult{Err: err, Latency: time.Since(start)}, nil)
		return nil, err
	}

	respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxProbeBody))
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(respBody))
	t.tracer.record(t.step, "", req.Method, req.URL.String(), req.Header, reqBody,
		httpResult{Status: resp.StatusCode, Body: respBody, Latency: time.Since(start), Err: readErr, Header: resp.Header},
		resp.Header)
	return resp, nil
}
