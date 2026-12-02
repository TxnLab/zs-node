/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"
)

// traceOpts returns offline full-probe options writing a trace into buf.
func traceOpts(tr *Tracer) Options {
	o := offlineOpts(ModeFull)
	o.Tracer = tr
	return o
}

// readTrace parses a JSONL trace, failing the test on any malformed line.
func readTrace(t *testing.T, raw []byte) []traceRecord {
	t.Helper()
	var out []traceRecord
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 0, 64<<10), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var rec traceRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("trace line is not valid JSON: %v\n%s", err, line)
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		t.Fatalf("scan trace: %v", err)
	}
	return out
}

func steps(recs []traceRecord) map[string]bool {
	out := map[string]bool{}
	for _, r := range recs {
		out[r.Step] = true
	}
	return out
}

// The trace has to cover the whole interrogation, not just the steps that were
// easy to reach — including the discovery leg, which goes through the daemon's
// real provider rather than Target.do.
func TestTrace_RecordsEveryExchange(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)

	rep := interrogateT(t, f.URL(), traceOpts(tr))
	if err := tr.Close(); err != nil {
		t.Fatalf("close tracer: %v", err)
	}

	recs := readTrace(t, buf.Bytes())
	if len(recs) < rep.ActiveCalls {
		t.Errorf("%d trace records for %d active calls — the trace is missing exchanges",
			len(recs), rep.ActiveCalls)
	}
	got := steps(recs)
	for _, want := range []string{
		"base.resolve", "discovery", "endpoints.chat", "endpoints.chat_stream",
		"model.basic", "tool_use.required", "reasoning.baseline", "reasoning.effort.low",
	} {
		if !got[want] {
			t.Errorf("no trace record for step %q; saw %v", want, got)
		}
	}
	// Every record must be self-describing enough to act on.
	for _, r := range recs {
		if r.Method == "" || r.URL == "" {
			t.Errorf("record %d has no method/URL: %+v", r.Seq, r)
		}
		if r.TS == "" {
			t.Errorf("record %d has no timestamp — seq orders the write, ts orders the request", r.Seq)
		}
	}
}

// A trace file gets pasted into support channels and LLM prompts. The API key
// must not be in it, in any form — not even a prefix, which is a usable
// fingerprint.
func TestTrace_RedactsAuthorization(t *testing.T) {
	const secret = "sk-live-do-not-leak-0123456789"
	f := vLLMBackend(t, "m", 4096)
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)

	_, err := Interrogate(t.Context(), Target{BaseURL: f.URL(), APIKey: secret}, traceOpts(tr), nil)
	if err != nil {
		t.Fatalf("interrogate: %v", err)
	}
	_ = tr.Close()

	if bytes.Contains(buf.Bytes(), []byte(secret)) {
		t.Fatal("the API key appears verbatim in the trace")
	}
	// Not even a prefix.
	if bytes.Contains(buf.Bytes(), []byte(secret[:12])) {
		t.Fatal("a prefix of the API key appears in the trace — that is still a fingerprint")
	}

	recs := readTrace(t, buf.Bytes())
	sawAuth := false
	for _, r := range recs {
		v, ok := r.RequestHeaders["Authorization"]
		if !ok {
			continue
		}
		sawAuth = true
		// The scheme survives so "sent no key" and "sent a bad key" stay
		// distinguishable.
		if v != "Bearer <redacted>" {
			t.Errorf("Authorization = %q, want %q", v, "Bearer <redacted>")
		}
	}
	if !sawAuth {
		t.Error("no record carried an Authorization header — redaction was never exercised")
	}
}

// Credentials embedded in the URL must not survive into the trace either.
func TestTrace_RedactsURLUserinfo(t *testing.T) {
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	tr.record("t", "m", "POST", "https://user:hunter2@example.invalid/v1/chat/completions",
		nil, nil, httpResult{Status: 200}, nil)
	_ = tr.Close()

	if bytes.Contains(buf.Bytes(), []byte("hunter2")) {
		t.Fatalf("URL userinfo leaked into the trace: %s", buf.String())
	}
}

// The streaming steps are exactly where a raw dump earns its keep, so the SSE
// framing must survive verbatim rather than being reformatted as JSON.
func TestTrace_CapturesRawSSE(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	interrogateT(t, f.URL(), traceOpts(tr))
	_ = tr.Close()

	for _, r := range readTrace(t, buf.Bytes()) {
		if r.Step != "endpoints.chat_stream" {
			continue
		}
		var body string
		if err := json.Unmarshal(r.ResponseBody, &body); err != nil {
			t.Fatalf("SSE body was not recorded as a string: %v (%s)", err, r.ResponseBody)
		}
		if !strings.Contains(body, "data: ") {
			t.Errorf("SSE framing lost: %q", body)
		}
		if !strings.Contains(body, "[DONE]") {
			t.Errorf("terminal sentinel lost: %q", body)
		}
		return
	}
	t.Fatal("no chat_stream record in the trace")
}

// Models are probed concurrently and share one *Tracer, so every write must be
// serialized: a torn line makes the whole file unparseable. Run with -race.
func TestTrace_ConcurrentModelsProduceValidJSONL(t *testing.T) {
	f := newFakeBackend(t)
	for _, id := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		f.models = append(f.models, map[string]any{"id": id, "object": "model", "max_model_len": 4096})
	}
	f.version = map[string]any{"version": "0.11.0"}

	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	interrogateT(t, f.URL(), traceOpts(tr))
	_ = tr.Close()

	recs := readTrace(t, buf.Bytes())
	if len(recs) < 8 {
		t.Fatalf("only %d records for 8 models", len(recs))
	}
	// seq must be a dense 0..N-1 permutation: a gap or a duplicate means two
	// writers raced the counter.
	seen := make(map[int]bool, len(recs))
	for _, r := range recs {
		if seen[r.Seq] {
			t.Fatalf("duplicate seq %d — the tracer's counter raced", r.Seq)
		}
		seen[r.Seq] = true
	}
	for i := range recs {
		if !seen[i] {
			t.Fatalf("seq %d missing — a record was lost", i)
		}
	}
}

// The untraced path is the normal one; it must cost nothing and behave
// identically.
func TestTrace_NilTracerIsNoop(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true

	traced := interrogateT(t, f.URL(), traceOpts(NewTracer(&bytes.Buffer{}, nil)))
	plain := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if traced.ActiveCalls != plain.ActiveCalls {
		t.Errorf("traced sent %d calls, untraced %d — tracing changed the probe's behavior",
			traced.ActiveCalls, plain.ActiveCalls)
	}
	// And a nil Tracer's methods must be safe, since that IS the untraced path.
	var nilTracer *Tracer
	nilTracer.record("s", "m", "GET", "http://x/", nil, nil, httpResult{}, nil)
	if err := nilTracer.Close(); err != nil {
		t.Errorf("nil Tracer Close = %v, want nil", err)
	}
}

// A misrouted proxy can answer with megabytes of HTML. The trace must cut it
// and say so rather than burying the operator's real evidence.
func TestTrace_TruncatesHugeBody(t *testing.T) {
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	tr.record("t", "m", "POST", "http://x/v1/chat/completions", nil, nil,
		httpResult{Status: 500, Body: bytes.Repeat([]byte("x"), 2<<20)}, nil)
	_ = tr.Close()

	recs := readTrace(t, buf.Bytes())
	if len(recs) != 1 {
		t.Fatalf("got %d records, want 1", len(recs))
	}
	if !recs[0].BodyTruncated {
		t.Error("body_truncated = false for a 2 MiB body")
	}
	if len(recs[0].ResponseBody) > maxTraceBody+64 {
		t.Errorf("recorded body is %d bytes, want at most %d", len(recs[0].ResponseBody), maxTraceBody)
	}
}

// redactHeaders is the sole gate on credentials reaching the file, so it is
// worth testing directly rather than only through a full run.
func TestRedactHeaders(t *testing.T) {
	h := map[string][]string{
		"Authorization": {"Bearer sk-secret"},
		"X-Api-Key":     {"sk-also-secret"},
		"Cookie":        {"session=abc"},
		"Content-Type":  {"application/json"},
		"Accept":        {"application/json", "text/event-stream"},
	}
	got := redactHeaders(h)
	want := map[string]string{
		"Authorization": "Bearer <redacted>",
		"X-Api-Key":     "<redacted>",
		"Cookie":        "<redacted>",
		"Content-Type":  "application/json",
		"Accept":        "application/json, text/event-stream",
	}
	for k, w := range want {
		if got[k] != w {
			t.Errorf("redactHeaders[%q] = %q, want %q", k, got[k], w)
		}
	}
	for _, secret := range []string{"sk-secret", "sk-also-secret", "session=abc"} {
		for k, v := range got {
			if strings.Contains(v, secret) {
				t.Errorf("header %q leaked %q", k, secret)
			}
		}
	}
}

// The tracer is written to from many goroutines; a direct hammer catches a
// missing lock that a real run might not.
func TestTrace_ParallelRecordsAreSerialized(t *testing.T) {
	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tr.record("s", "m", "POST", "http://x/v1/chat/completions", nil,
				[]byte(`{"model":"m"}`), httpResult{Status: 200, Body: []byte(`{"ok":true}`)}, nil)
		}()
	}
	wg.Wait()
	_ = tr.Close()

	if n := len(readTrace(t, buf.Bytes())); n != 50 {
		t.Errorf("got %d records, want 50", n)
	}
}
