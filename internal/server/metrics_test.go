/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/keystore"
	prototools "github.com/TxnLab/zerosignal/go/tools"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

// newToolLoopServerWithLogger mirrors newToolLoopServer but lets the
// test capture log output by supplying a slog.Handler. Callers that
// don't care about logs should use newToolLoopServer.
func newToolLoopServerWithLogger(t *testing.T, provider llm.Provider, registry *tools.Registry, logHandler slog.Handler) *Server {
	t.Helper()
	return newToolLoopServerWithLog(t, provider, registry, logHandler)
}

// ---------- Metrics — counters / histograms ----------

func TestToolMetrics_RecordsInvocationAndLatency(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"results":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	firstResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	finalResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{firstResp, finalResp}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	inv := testutil.ToFloat64(srv.tm.invocations.WithLabelValues("zs_web_search"))
	if inv != 1 {
		t.Fatalf("invocations = %v, want 1", inv)
	}
	errs := testutil.ToFloat64(srv.tm.errors.WithLabelValues("zs_web_search"))
	if errs != 0 {
		t.Fatalf("errors = %v, want 0", errs)
	}
	// One histogram observation.
	if got := testutil.CollectAndCount(srv.tm.duration); got != 1 {
		t.Fatalf("duration collected = %d, want 1", got)
	}
	// Loop finished increments "ok".
	ok := testutil.ToFloat64(srv.tm.loopFinished.WithLabelValues("ok"))
	if ok != 1 {
		t.Fatalf("loop_finished{ok} = %v, want 1", ok)
	}
}

func TestToolMetrics_RecordsError(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", err: io.ErrUnexpectedEOF}
	reg := tools.NewRegistry()
	reg.Register(stub)

	firstResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	// Second iteration: model recovers and emits final answer (tool error
	// is propagated to the model as a JSON error message so it can
	// surface or retry).
	finalResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"couldn't fetch"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{firstResp, finalResp}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	if inv := testutil.ToFloat64(srv.tm.invocations.WithLabelValues("zs_web_search")); inv != 1 {
		t.Fatalf("invocations = %v, want 1", inv)
	}
	if errs := testutil.ToFloat64(srv.tm.errors.WithLabelValues("zs_web_search")); errs != 1 {
		t.Fatalf("errors = %v, want 1", errs)
	}
	// Intra-loop tool error is NOT a loop failure — model recovered.
	if ok := testutil.ToFloat64(srv.tm.loopFinished.WithLabelValues("ok")); ok != 1 {
		t.Fatalf("loop_finished{ok} = %v, want 1", ok)
	}
}

func TestToolMetrics_LoopOutcome_CapExceeded(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	toolCallResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCallResp, toolCallResp, toolCallResp}}
	srv := newToolLoopServer(t, prov, reg)

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	assertOnlyLoopOutcome(t, srv, outcomeCapExceeded)

	// RecordLoop's other two observations are pinned by
	// TestToolMetrics_RecordLoop_ObservesItsArguments, which can supply known
	// values; here just confirm the end-to-end path reaches them at all.
	// Whole line — `…_sum 3.5` contains `…_sum 3`, which is the same substring
	// trap the direct test's own comment warns about.
	body := scrapeMetrics(t, srv)
	var found bool
	for line := range strings.SplitSeq(body, "\n") {
		if strings.TrimSpace(line) == "zs_tool_loop_iterations_sum 3" {
			found = true
		}
	}
	if !found {
		t.Errorf("iterations histogram did not observe the 3 rounds that ran:\n%s", body)
	}
}

// The two observations that ride the same RecordLoop call as the outcome label.
// Neither had any assertion, so both could report a flat constant through any
// workload — and `zs_tool_loop_iterations` is how an operator sizes
// max_iterations, while the duration histogram is what they alert slow loops on.
//
// Driven directly because the assertion needs KNOWN values: a real request's
// wall time is microseconds, which lands in DefBuckets' first bucket, so
// `d.Seconds()`, `0`, and a seconds/milliseconds unit swap are all
// indistinguishable end-to-end. Two different iteration counts, because one
// count is satisfied by a hardcoded literal equal to it.
func TestToolMetrics_RecordLoop_ObservesItsArguments(t *testing.T) {
	reg := prometheus.NewRegistry()
	tm := newToolMetrics(reg, nil)

	tm.RecordLoop(outcomeOK, 2, 250*time.Millisecond)
	tm.RecordLoop(outcomeCapExceeded, 5, 750*time.Millisecond)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rr, req)
	body := rr.Body.String()

	// Whole lines, not substrings: `…_sum 1000` (the milliseconds/seconds unit
	// swap, where a 3-second loop publishes as 3000 seconds) CONTAINS `…_sum 1`,
	// and `…_sum 3.5` contains `…_sum 3`, so strings.Contains calls both bugs
	// correct.
	lines := map[string]bool{}
	for line := range strings.SplitSeq(body, "\n") {
		lines[strings.TrimSpace(line)] = true
	}
	// Sum and count alone cannot separate a distribution from its MEAN: 3.5
	// twice has the same sum and count as 2 and 5, and 0.5s twice matches
	// 0.25s + 0.75s. Rounding is invisible to them too — d.Round(time.Second)
	// turns 0.25s + 0.75s into 0s + 1s, sum unchanged. So the buckets are what
	// actually pin these, and the sums stay as the unit check.
	for _, want := range []string{
		"zs_tool_loop_iterations_sum 7",         // 2 + 5
		"zs_tool_loop_iterations_count 2",       // both calls landed
		"zs_tool_loop_duration_seconds_sum 1",   // 0.25s + 0.75s, in SECONDS not ms
		"zs_tool_loop_duration_seconds_count 2", //

		// Iterations buckets are {1,2,3,4,5,7,10}: 2 and 5 put exactly one
		// observation at le="2"; a flat 3.5 puts none there and two at le="4".
		`zs_tool_loop_iterations_bucket{le="2"} 1`,
		`zs_tool_loop_iterations_bucket{le="4"} 1`,

		// Duration uses DefBuckets. 0.25s and 0.75s put nothing in the first
		// bucket (which a Round-to-second would fill with the 0s observation)
		// and exactly one at le="0.25" and le="0.5" (which a flat 0.5s would
		// make 0 and 2 respectively).
		`zs_tool_loop_duration_seconds_bucket{le="0.005"} 0`,
		`zs_tool_loop_duration_seconds_bucket{le="0.25"} 1`,
		`zs_tool_loop_duration_seconds_bucket{le="0.5"} 1`,
	} {
		if !lines[want] {
			t.Errorf("missing %q — RecordLoop is not observing what it was passed\n%s", want, body)
		}
	}
}

func TestToolMetrics_LoopOutcome_Stalled(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	// Identical repeated tool call → stuck in a loop.
	toolCallResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCallResp, toolCallResp, toolCallResp, toolCallResp}}
	srv := newToolLoopServer(t, prov, reg)
	// Cap above the stall limit so the stall outcome is recorded, not the cap.
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// Also asserts cap_exceeded is 0 — the stall must fire first.
	assertOnlyLoopOutcome(t, srv, outcomeStalled)
}

func TestToolMetrics_LoopOutcome_ProviderError(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	// Empty response list → scriptedProvider returns io.ErrUnexpectedEOF
	// on the first call, simulating an upstream failure.
	prov := &scriptedProvider{}
	srv := newToolLoopServer(t, prov, reg)

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)
	// The handler translates provider errors to an OpenAI-shaped error
	// body; the exact status depends on existing error mapping. What
	// we care about here is that the loop recorded provider_error.
	_ = resp
	assertOnlyLoopOutcome(t, srv, outcomeProviderError)
}

// loopOutcomeCounts scrapes every zs_tool_loop_finished_total series the
// registry actually holds, keyed by label value.
//
// It reads the exposition rather than probing toolLoopOutcomes one label at a
// time, because the labels NOT in that list are the interesting ones: a
// `WithLabelValues("stream_append_failed").Inc()` written straight to the
// CounterVec mints a series the seed list has never heard of, and a check that
// only asks about seeded labels cannot see it. Asking the registry what exists
// is the only form of this assertion that can.
func loopOutcomeCounts(t *testing.T, srv *Server) map[string]float64 {
	t.Helper()
	body := scrapeMetrics(t, srv)
	const prefix = `zs_tool_loop_finished_total{outcome="`
	counts := map[string]float64{}
	for line := range strings.SplitSeq(body, "\n") {
		if !strings.HasPrefix(line, prefix) {
			continue
		}
		label, rest, ok := strings.Cut(strings.TrimPrefix(line, prefix), `"`)
		if !ok {
			t.Fatalf("unparsed exposition line %q", line)
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), "}")), 64)
		if err != nil {
			t.Fatalf("unparsed exposition line %q: %v", line, err)
		}
		counts[label] = v
	}
	if len(counts) == 0 {
		t.Fatal("no zs_tool_loop_finished_total series on /metrics — this assertion would inspect nothing")
	}
	return counts
}

// assertOnlyLoopOutcome pins which label a terminal reported, not merely that
// SOME label was reported. Both halves are load-bearing:
//
//   - want must be exactly 1. Every terminal is one constant-swap away from
//     every other.
//   - every OTHER series must be 0 — including labels outside toolLoopOutcomes.
//     "the expected label is 1" passes just as happily when a stall or a cap
//     exhaustion has ALSO been counted as `ok`, or when an unseeded label was
//     minted alongside the right one.
func assertOnlyLoopOutcome(t *testing.T, srv *Server, want loopOutcome) {
	t.Helper()
	if !slices.Contains(toolLoopOutcomes, want) {
		t.Fatalf("%q is not in toolLoopOutcomes — nothing pre-materializes it, so a typo here would "+
			"assert against a series that does not exist", want)
	}
	counts := loopOutcomeCounts(t, srv)
	if got, ok := counts[string(want)]; !ok || got != 1 {
		t.Errorf("loop_finished{%s} = %v (present=%v), want 1", want, got, ok)
	}
	for label, got := range counts {
		if label != string(want) && got != 0 {
			t.Errorf("loop_finished{%s} = %v, want 0 — this terminal reported %q as well as (or instead "+
				"of) %q", label, got, label, want)
		}
	}
}

// The terminals below live on the streaming loop and on the Responses
// non-stream loop, neither of which had a single outcome-label assertion. A
// mutation swapping any of them for another declared constant — including
// labelling a stall or a cap exhaustion `ok` — left the whole suite green.

func TestToolMetrics_LoopOutcome_Stream_CapExceeded(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	iter := chatStreamToolCallIter(`{}`)
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter, iter, iter, iter}}
	srv := newToolLoopServer(t, prov, reg)

	r := sendChat(t, srv, `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	_ = readAll(t, r.Body)
	assertOnlyLoopOutcome(t, srv, outcomeCapExceeded)
}

func TestToolMetrics_LoopOutcome_Stream_Stalled(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	iter := chatStreamToolCallIter(`{\"query\":\"algo\"}`)
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter, iter, iter, iter, iter, iter}}
	srv := newToolLoopServer(t, prov, reg)
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	r := sendChat(t, srv, `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	_ = readAll(t, r.Body)
	assertOnlyLoopOutcome(t, srv, outcomeStalled)
}

// The xAI ZDR gate raises a *llm.ProviderRefusalError, which is a distinct type
// from UpstreamError and therefore a distinct terminal — its label was one of
// the two the seed list had never carried.
func TestToolMetrics_LoopOutcome_Stream_PolicyRefusal(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	prov := &scriptedProvider{chatStreamErrs: []error{zdrRefusal()}}
	srv := newToolLoopServer(t, prov, reg)

	r := sendChat(t, srv, `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	out := string(readAll(t, r.Body))
	if !strings.Contains(out, llm.ZeroDataRetentionCode) {
		t.Fatalf("want the refusal's own code on the wire, got:\n%s", out)
	}
	assertOnlyLoopOutcome(t, srv, outcomePolicyRefusal)
}

func TestToolMetrics_LoopOutcome_Responses_NonStream_CapExceeded(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_read", content: `{"url":"x","markdown":"# hi"}`})
	call := []byte(`{"status":"completed",` +
		`"output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_read","arguments":"{\"url\":\"https://x\"}"}],` +
		`"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`)
	prov := &scriptedProvider{respondResps: [][]byte{call, call, call, call}}
	srv := newToolLoopServer(t, prov, reg)

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"read"}],"tools":[{"type":"zs_web_read"}]}`)
	_ = readAll(t, r.Body)
	if prov.respondCalls != 3 {
		t.Fatalf("expected MaxIterations=3 upstream calls, got %d", prov.respondCalls)
	}
	assertOnlyLoopOutcome(t, srv, outcomeCapExceeded)
}

// A budget-forced round whose only output is unparsed tool-call markup ends
// zero-cost with nothing to ship — its own terminal, not a provider error.
func TestToolMetrics_LoopOutcome_LeakSuppressed(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
	first := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"a\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	leak := chatBodyWithContent(leakMarkup)
	prov := &scriptedProvider{chatResps: [][]byte{first, leak, leak, leak}}
	srv := newToolLoopServer(t, prov, reg)
	forceBudget(srv)

	r := sendChatBudgeted(t, srv, `{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 502 {
		t.Fatalf("status = %d, want 502", r.StatusCode)
	}
	_ = readAll(t, r.Body)
	assertOnlyLoopOutcome(t, srv, outcomeLeakSuppressed)
}

// append_error is the node failing to fold a tool result back into the
// conversation — reachable from a caller-supplied body whose `messages` is not
// an array, which survives admission and only fails once there is a result to
// append. It is the one terminal that is the NODE's fault, so mislabelling it
// provider_error would point an operator at their upstream.
func TestToolMetrics_LoopOutcome_AppendError(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	toolCall := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCall, toolCall, toolCall}}
	srv := newToolLoopServer(t, prov, reg)

	r := sendChat(t, srv, `{"model":"gpt-test","messages":{},"tools":[{"type":"zs_web_search"}]}`)
	_ = readAll(t, r.Body)
	assertOnlyLoopOutcome(t, srv, outcomeAppendError)
}

// The open watchdog cancels the request context with errOpenUnconfirmed when
// the payer's open() drops from the pool without confirming. That terminal is
// driven straight into runStreamWithTools rather than end-to-end: starting the
// real watchdog needs escrow + algod wired, and the branch under test is only
// ever entered by reading context.Cause — so a pre-cancelled context reproduces
// its exact input. Deleting the finishToolLoop call here (leaving the bare
// return) is otherwise invisible: no metric, no loop-summary log line, and no
// row on /metrics beyond the zero this change pre-materializes.
func TestToolMetrics_LoopOutcome_Stream_OpenUnconfirmed(t *testing.T) {
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	// No scripted frames: the first provider call fails, which is the branch
	// the cause is inspected in.
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)

	ctx, cancel := context.WithCancelCause(t.Context())
	cancel(errOpenUnconfirmed)

	rc := newRequestContext([]byte(`{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`),
		proxyID.Recipient(), "TX-OPEN", "TKT-OPEN", nil)
	w := httptest.NewRecorder()
	srv.runStreamWithTools(w, ctx, rc, streamChat)

	if !strings.Contains(w.Body.String(), "event: zs") {
		t.Fatalf("expected sealed SSE frames, got:\n%s", w.Body.String())
	}
	assertOnlyLoopOutcome(t, srv, outcomeOpenUnconfirmed)
}

// chatStreamToolCallIter is one streamed tool-call round: the call, its
// finish_reason, and [DONE]. args is embedded in a JSON string, so it must
// arrive already escaped.
func chatStreamToolCallIter(args string) [][]byte {
	return [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"` + args + `"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
}

// TestToolMetrics_EveryLoopTerminalLabel walks the terminal × loop matrix.
//
// There are FOUR tool loops — chat and Responses, each streaming and not — and
// they carry the same terminals independently. Covering a terminal on one loop
// says nothing about its three twins: a coverage profile over all 28 call sites
// found 11 that no test executed at all, and every one of those was free to
// report any label in the vocabulary, `ok` included. The mislabels that reach an
// operator are the pointed ones — a streaming append failure (the node's fault)
// reported as provider_error sends them to their upstream vendor; anything
// reported as `ok` makes a dashboard show a clean success rate through a total
// outage.
//
// Cases are grouped by loop rather than by terminal because the provider
// fixtures are per-loop; each row asserts through assertOnlyLoopOutcome, so a
// swap in EITHER direction fails.
func TestToolMetrics_EveryLoopTerminalLabel(t *testing.T) {
	// Rounds a loop can be fed. Each is one upstream reply.
	const (
		chatToolCall = `{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"a\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`
		chatFinal    = `{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}}`
		respToolCall = `{"status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"a\"}"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`
		respFinal    = `{"status":"completed","output":[{"id":"item_2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":30,"output_tokens":20,"total_tokens":50}}`
	)
	chatStreamFinal := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"done"},"finish_reason":null}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}}`),
		[]byte(`[DONE]`),
	}
	respStreamToolCall := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{\"query\":\"a\"}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"a\"}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"a\"}"}]}}`),
	}
	respStreamFinal := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"msg_1","delta":"done"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":30,"output_tokens":20,"total_tokens":50},"output":[{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}]}}`),
	}
	chatStreamCall := chatStreamToolCallIter(`{\"query\":\"a\"}`)
	// `messages` / `input` as an object rather than an array: it survives
	// admission and only fails once there is a tool result to fold back in,
	// which is the append terminal.
	const badMessages = `{"model":"gpt-test","messages":{},"tools":[{"type":"zs_web_search"}]}`
	const badInput = `{"model":"gpt-test","input":{},"tools":[{"type":"zs_web_search"}]}`

	tests := []struct {
		name     string
		prov     *scriptedProvider
		body     string
		wantPath string // "chat" | "responses"
		want     loopOutcome
		tune     func(*Server)
	}{
		// ---- chat, non-streaming ----
		{
			name: "chat/nonstream/ok",
			prov: &scriptedProvider{chatResps: [][]byte{[]byte(chatToolCall), []byte(chatFinal)}},
			body: `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeOK, wantPath: "chat",
		},
		{
			name: "chat/nonstream/provider_error_midloop",
			prov: &scriptedProvider{chatResps: [][]byte{[]byte(chatToolCall)}},
			body: `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "chat",
		},
		{
			name: "chat/nonstream/append_error",
			prov: &scriptedProvider{chatResps: [][]byte{[]byte(chatToolCall), []byte(chatToolCall), []byte(chatToolCall)}},
			body: badMessages,
			want: outcomeAppendError, wantPath: "chat",
		},

		// ---- chat, streaming ----
		{
			name: "chat/stream/ok",
			prov: &scriptedProvider{chatStreamResps: [][][]byte{chatStreamCall, chatStreamFinal}},
			body: `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeOK, wantPath: "chat",
		},
		{
			name: "chat/stream/provider_error_firstcall",
			prov: &scriptedProvider{},
			body: `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "chat",
		},
		{
			name: "chat/stream/provider_error_midloop",
			prov: &scriptedProvider{chatStreamResps: [][][]byte{chatStreamCall}},
			body: `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "chat",
		},
		{
			name: "chat/stream/append_error",
			prov: &scriptedProvider{chatStreamResps: [][][]byte{chatStreamCall, chatStreamCall, chatStreamCall}},
			body: `{"model":"gpt-test","messages":{},"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeAppendError, wantPath: "chat",
		},

		// ---- Responses, non-streaming ----
		{
			name: "responses/nonstream/ok",
			prov: &scriptedProvider{respondResps: [][]byte{[]byte(respToolCall), []byte(respFinal)}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeOK, wantPath: "responses",
		},
		{
			name: "responses/nonstream/provider_error_firstcall",
			prov: &scriptedProvider{},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "responses",
		},
		{
			name: "responses/nonstream/provider_error_midloop",
			prov: &scriptedProvider{respondResps: [][]byte{[]byte(respToolCall)}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "responses",
		},
		{
			name: "responses/nonstream/stalled",
			prov: &scriptedProvider{respondResps: [][]byte{
				[]byte(respToolCall), []byte(respToolCall), []byte(respToolCall),
				[]byte(respToolCall), []byte(respToolCall), []byte(respToolCall),
			}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeStalled, wantPath: "responses",
			tune: func(s *Server) {
				s.cfg.Zs.BuiltinTools.MaxIterations = 6
				s.cfg.Zs.BuiltinTools.MaxStalledIterations = 2
			},
		},
		{
			name: "responses/nonstream/append_error",
			prov: &scriptedProvider{respondResps: [][]byte{[]byte(respToolCall), []byte(respToolCall), []byte(respToolCall)}},
			body: badInput,
			want: outcomeAppendError, wantPath: "responses",
		},

		// ---- Responses, streaming ----
		{
			name: "responses/stream/ok",
			prov: &scriptedProvider{respStreamResps: [][][]byte{respStreamToolCall, respStreamFinal}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeOK, wantPath: "responses",
		},
		{
			name: "responses/stream/cap_exceeded",
			prov: &scriptedProvider{respStreamResps: [][][]byte{respStreamToolCall, respStreamToolCall, respStreamToolCall, respStreamToolCall}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeCapExceeded, wantPath: "responses",
			// The rounds repeat identical arguments, so the stall guard would
			// fire first. 0 disables it (stallTracker.observe requires limit>0),
			// which is what lets the absolute cap be the terminal under test.
			// This case is about the cap's label, NOT about cap-vs-stall
			// precedence — that is the chat/stream/stalled case's job.
			tune: func(s *Server) { s.cfg.Zs.BuiltinTools.MaxStalledIterations = 0 },
		},
		{
			name: "responses/stream/provider_error_firstcall",
			prov: &scriptedProvider{},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			want: outcomeProviderError, wantPath: "responses",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
			srv := newToolLoopServer(t, tc.prov, reg)
			if tc.tune != nil {
				tc.tune(srv)
			}
			var r *http.Response
			if tc.wantPath == "chat" {
				r = sendChat(t, srv, tc.body)
			} else {
				r = sendResponses(t, srv, tc.body)
			}
			_ = readAll(t, r.Body)
			assertOnlyLoopOutcome(t, srv, tc.want)
		})
	}
}

// cancellingTool cancels the request context from inside Execute, so the
// streaming loop's BETWEEN-iterations cancellation check is what observes it.
// That branch bills the work already done, and calling it `ok` would show a
// clean success rate through exactly the client-disconnect case.
type cancellingTool struct {
	stubTool
	cancel context.CancelFunc
}

func (c *cancellingTool) Execute(ctx context.Context, args json.RawMessage) (string, error) {
	out, err := c.stubTool.Execute(ctx, args)
	c.cancel()
	return out, err
}

func TestToolMetrics_LoopOutcome_Stream_CancelledBetweenIterations(t *testing.T) {
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	tool := &cancellingTool{stubTool: stubTool{typ: "zs_web_search", content: `{}`}, cancel: cancel}
	reg := tools.NewRegistry()
	reg.Register(tool)

	iter := chatStreamToolCallIter(`{\"query\":\"a\"}`)
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter, iter, iter}}
	srv := newToolLoopServer(t, prov, reg)

	rc := newRequestContext([]byte(`{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`),
		proxyID.Recipient(), "TX-CANCEL", "TKT-CANCEL", nil)
	srv.runStreamWithTools(httptest.NewRecorder(), ctx, rc, streamChat)

	if tool.execCount == 0 {
		t.Fatal("the tool never ran, so the cancellation landed somewhere else")
	}
	assertOnlyLoopOutcome(t, srv, outcomeProviderError)
}

// A frame write that fails mid-iteration — the caller hung up while the model
// was still streaming — must still reach a terminal.
//
// This one is here to close a question rather than to guard a subtlety: the
// path was once reported as recording NOTHING, which would make
// sum(rate(zs_tool_loop_finished_total)) under-count loops by however many
// callers hang up. It doesn't. The write error travels emitFn → the provider's
// frame pump (pumpSSEFrames returns deliver's error verbatim, and
// scriptedProvider models that) → provErr → the provider-error terminal. The
// earlier measurement came from a harness whose response writer wasn't an
// http.Flusher, so newSSEWriter refused it and the loop never started — see
// flushingFailWriter, which embeds a recorder precisely to avoid that.
func TestToolMetrics_LoopOutcome_Stream_MidIterationWriteFailure(t *testing.T) {
	prov := &scriptedProvider{chatStreamResps: [][][]byte{{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"hello"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}}}
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	srv := newToolLoopServer(t, prov, reg)

	// The content frame is what takes the iteration live, so the first write
	// attempt is the one that fails.
	w := &flushingFailWriter{ResponseRecorder: httptest.NewRecorder(), after: 0}
	srv.runStreamWithTools(w, t.Context(), newToolLoopRC(t, "TKT-MIDWRITE"), streamChat)

	assertOnlyLoopOutcome(t, srv, outcomeProviderError)
}

// The two non-stream loops each carry a mid-loop `ctx.Err()` terminal — the
// client hung up, or the deadline passed. It is billed as provider_error, and
// mislabelling it is the difference between an operator reading "my upstream is
// failing" and "my callers are hanging up". Neither copy was executed by
// anything: the handler hands these loops the live request context, so the only
// way to reach the branch is to call them with one already cancelled.
func TestToolMetrics_LoopOutcome_NonStream_ContextCancelled(t *testing.T) {
	toolCall := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	respToolCall := []byte(`{"status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`)

	tests := []struct {
		name string
		prov *scriptedProvider
		body string
		run  func(*Server, context.Context, *requestContext) ([]byte, uint64, uint64, error)
	}{
		{
			name: "chat",
			prov: &scriptedProvider{chatResps: [][]byte{toolCall, toolCall, toolCall}},
			body: `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`,
			run: func(s *Server, ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
				return s.runToolLoopChatNonStream(ctx, rc)
			},
		},
		{
			name: "responses",
			prov: &scriptedProvider{respondResps: [][]byte{respToolCall, respToolCall, respToolCall}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			run: func(s *Server, ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
				return s.runToolLoopResponsesNonStream(ctx, rc)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
			srv := newToolLoopServer(t, tc.prov, reg)

			// Cancelled before the loop starts: the first round still runs the
			// upstream call (the scripted provider ignores ctx), and the guard
			// fires on the way into the second.
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			rc := newRequestContext([]byte(tc.body), nil, "TX", "TKT", nil)
			if _, _, _, err := tc.run(srv, ctx, rc); err == nil {
				t.Fatal("loop returned no error on a cancelled context")
			}
			assertOnlyLoopOutcome(t, srv, outcomeProviderError)
		})
	}
}

// Both non-stream loops have a parse-failure escape hatch: an upstream body they
// can't extract tool calls from is forwarded verbatim and the loop ends `ok`
// (nothing went wrong for the payer — the answer is whatever the backend sent).
// `ok` is the right label and also the one a mutation is least likely to be
// noticed changing, since the row it feeds is the common case.
func TestToolMetrics_LoopOutcome_NonStream_UnparseableBodyIsOK(t *testing.T) {
	tests := []struct {
		name string
		prov *scriptedProvider
		body string
		run  func(*Server, context.Context, *requestContext) ([]byte, uint64, uint64, error)
	}{
		{
			name: "chat",
			prov: &scriptedProvider{chatResps: [][]byte{[]byte(`{"choices":"not-an-array"}`)}},
			body: `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`,
			run: func(s *Server, ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
				return s.runToolLoopChatNonStream(ctx, rc)
			},
		},
		{
			name: "responses",
			prov: &scriptedProvider{respondResps: [][]byte{[]byte(`{"status":"completed","output":"not-an-array"}`)}},
			body: `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`,
			run: func(s *Server, ctx context.Context, rc *requestContext) ([]byte, uint64, uint64, error) {
				return s.runToolLoopResponsesNonStream(ctx, rc)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
			srv := newToolLoopServer(t, tc.prov, reg)

			rc := newRequestContext([]byte(tc.body), nil, "TX", "TKT", nil)
			out, _, _, err := tc.run(srv, t.Context(), rc)
			if err != nil {
				t.Fatalf("unparseable body should be forwarded, not errored: %v", err)
			}
			if len(out) == 0 {
				t.Fatal("nothing forwarded")
			}
			assertOnlyLoopOutcome(t, srv, outcomeOK)
		})
	}
}

// The metric is not the only place the outcome surfaces: finishToolLoop also
// emits it on the loop-summary INFO line, which is what an operator reads when
// they are looking at one request rather than a dashboard. That attribute had no
// assertion anywhere, so hardcoding it — every loop in the node logging
// `outcome=ok` regardless of what happened — was free.
func TestToolMetrics_LoopSummaryLogCarriesTheOutcome(t *testing.T) {
	var logs bytes.Buffer
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	toolCall := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCall, toolCall, toolCall}}
	srv := newToolLoopServerWithLog(t, prov, reg, slog.NewJSONHandler(&logs, nil))

	sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)

	var found bool
	for line := range strings.SplitSeq(logs.String(), "\n") {
		if !strings.Contains(line, "tool loop finished") {
			continue
		}
		found = true
		if !strings.Contains(line, `"outcome":"cap_exceeded"`) {
			t.Errorf("summary line does not carry the real outcome: %s", line)
		}
	}
	if !found {
		t.Fatalf("no loop-summary line at all:\n%s", logs.String())
	}
}

// The Responses non-stream twin of the leak terminal below. It is driven
// directly because sendChatBudgeted only builds the chat request; what matters
// is the same either way — the loop ends zero-cost with nothing to ship, and
// calling that `ok` would show a clean success rate over an answer the payer
// never received.
func TestToolMetrics_LoopOutcome_Responses_NonStream_LeakSuppressed(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
	first := []byte(`{"status":"completed","output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"a\"}"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`)
	leak := responsesBodyWithText(leakMarkup)
	prov := &scriptedProvider{respondResps: [][]byte{first, leak, leak, leak}}
	srv := newToolLoopServer(t, prov, reg)
	forceBudget(srv)

	rc := newRequestContext([]byte(`{"model":"gpt-test","input":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`),
		nil, "TX", "TKT", nil)
	rc.admitted = &ConsumedTicket{Model: "gpt-test", InputCount: reserveInputCount, MaxOutputCount: 64}
	rc.hayaiNames = map[string]prototools.BuiltinToolType{
		"zs_web_search": prototools.BuiltinToolType("zs_web_search"),
	}

	_, _, _, err := srv.runToolLoopResponsesNonStream(t.Context(), rc)
	if !errors.Is(err, ErrToolLoopLeakSuppressed) {
		t.Fatalf("err = %v, want ErrToolLoopLeakSuppressed", err)
	}
	assertOnlyLoopOutcome(t, srv, outcomeLeakSuppressed)
}

// The budget-forced markup-leak terminal exists on three of the four loops, and
// each has its own halt path — the streaming one goes through haltLoop while the
// two non-streaming ones call finishToolLoop directly. The Responses non-stream
// third is covered by the test directly above, which drives it without the HTTP
// layer; this table covers the two the chat request shape can reach.
func TestToolMetrics_LeakSuppressedOnEveryLoop(t *testing.T) {
	leak := chatBodyWithContent(leakMarkup)
	first := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"a\"}"}}]},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)
	leakStream := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":` + mustJSONString(leakMarkup) + `},"finish_reason":null}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}}`),
		[]byte(`[DONE]`),
	}
	firstStream := chatStreamToolCallIter(`{\"query\":\"a\"}`)

	tests := []struct {
		name string
		prov *scriptedProvider
		body string
	}{
		{
			name: "chat/nonstream",
			prov: &scriptedProvider{chatResps: [][]byte{first, leak, leak, leak}},
			body: `{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`,
		},
		{
			name: "chat/stream",
			prov: &scriptedProvider{chatStreamResps: [][][]byte{firstStream, leakStream, leakStream, leakStream}},
			body: `{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: "zs_web_search", content: `{"results":[]}`})
			srv := newToolLoopServer(t, tc.prov, reg)
			forceBudget(srv)

			r := sendChatBudgeted(t, srv, tc.body)
			out := string(readAll(t, r.Body))
			if !strings.Contains(out, "tool_call_markup_leak") {
				t.Fatalf("want the leak terminal's error code, got:\n%s", out)
			}
			assertOnlyLoopOutcome(t, srv, outcomeLeakSuppressed)
		})
	}
}

// ---------- /metrics HTTP endpoint ----------

func TestMetricsEndpoint_Scrape(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search"})
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status = %d", rr.Code)
	}
	body := rr.Body.String()
	// Expect Prometheus text-format output including our hayai_ metrics.
	if !strings.Contains(body, "zs_builtin_tool_invocations_total") {
		t.Fatalf("missing invocations metric: %s", body)
	}
	if !strings.Contains(body, "zs_tool_loop_finished_total") {
		t.Fatalf("missing loop_finished metric: %s", body)
	}
	// Capacity series are wired through the real server construction (the
	// collector + counter, not just the isolated unit). The test config
	// declares model "gpt-test" with the global cap of 4, idle.
	for _, want := range []string{
		`zs_reserve_capacity_slots{model="gpt-test"} 4`,
		`zs_reserve_inflight_slots{model="gpt-test"} 0`,
		`zs_reserve_capacity_denied_total{model="gpt-test"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing capacity series %q:\n%s", want, body)
		}
	}
	// Go runtime metrics from the default collector.
	if !strings.Contains(body, "go_goroutines") {
		t.Fatalf("missing go_goroutines: %s", body)
	}
}

// TestMetrics_PreMaterializedSeries verifies that dashboard rate()
// queries don't hit a blank series on the first scrape — every
// registered tool + every loop outcome is materialized at zero at
// server construction.
func TestMetrics_PreMaterializedSeries(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search"})
	reg.Register(&stubTool{typ: "zs_web_read"})
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	body := rr.Body.String()

	// Zero-valued lines should appear for every registered tool BEFORE
	// any call has landed.
	for _, tool := range []string{"zs_web_search", "zs_web_read"} {
		want := `zs_builtin_tool_invocations_total{tool="` + tool + `"} 0`
		if !strings.Contains(body, want) {
			t.Errorf("missing pre-materialized series %q\nbody:\n%s", want, body)
		}
	}
	// Spelled out rather than ranged over toolLoopOutcomes: these strings
	// are the dashboard contract, so the test has to fail when one of them
	// CHANGES, which a test derived from the same list never would.
	wantOutcomes := []string{
		"ok", "cap_exceeded", "stalled", "provider_error",
		"append_error", "leak_suppressed", "open_unconfirmed", "policy_refusal",
	}
	for _, outcome := range wantOutcomes {
		want := `zs_tool_loop_finished_total{outcome="` + outcome + `"} 0`
		if !strings.Contains(body, want) {
			t.Errorf("missing pre-materialized outcome %q\nbody:\n%s", want, body)
		}
	}
	if got := strings.Count(body, "zs_tool_loop_finished_total{outcome="); got != len(wantOutcomes) {
		t.Errorf("zs_tool_loop_finished_total has %d series, want exactly %d — an outcome was added to "+
			"toolLoopOutcomes without being added here\nbody:\n%s", got, len(wantOutcomes), body)
	}
	// The Help text is derived from the same list; operators read it off
	// /metrics to learn the label set.
	wantHelp := "# HELP zs_tool_loop_finished_total Tool loops that reached a terminal state, by outcome (" +
		strings.Join(wantOutcomes, "|") + ")."
	if !strings.Contains(body, wantHelp) {
		t.Errorf("missing derived Help line %q\nbody:\n%s", wantHelp, body)
	}
}

// TestToolLoopOutcomes_EveryEmittedValueIsSeeded is the guard for the drift
// this vocabulary actually had: the emitters grew `open_unconfirmed` and
// `policy_refusal` while the seed list stayed at six, so those two series
// didn't exist on /metrics until the first occurrence — on the two rarest
// branches, where first-occurrence alerting matters most.
//
// Nothing in the type system prevents that recurring: `loopOutcome` is a
// defined string type, so a bare literal at a call site still compiles, and
// a new constant can be declared without being added to toolLoopOutcomes.
// So this reads the package source: every outcome argument must be one of
// the declared constants, and every declared constant must be seeded.
func TestToolLoopOutcomes_EveryEmittedValueIsSeeded(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	files := map[string]*ast.File{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, e.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", e.Name(), err)
		}
		files[e.Name()] = f
	}
	if len(files) == 0 {
		t.Fatal("parsed no package files — this guard went blind")
	}

	// Declared constants: `name loopOutcome = "value"`.
	declared := map[string]string{}
	for _, f := range files {
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if id, ok := vs.Type.(*ast.Ident); !ok || id.Name != "loopOutcome" {
					continue
				}
				for i, name := range vs.Names {
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						t.Fatalf("%s: loopOutcome constant is not a string literal", name.Name)
					}
					declared[name.Name] = strings.Trim(lit.Value, `"`)
				}
			}
		}
	}
	if len(declared) == 0 {
		t.Fatal("found no loopOutcome constants — the declaration shape changed and this guard went blind")
	}

	seeded := map[string]bool{}
	for _, o := range toolLoopOutcomes {
		seeded[string(o)] = true
	}
	for name, value := range declared {
		if !seeded[value] {
			t.Errorf("loopOutcome %s (%q) is declared but missing from toolLoopOutcomes, so its "+
				"series is not pre-materialized", name, value)
		}
	}
	if len(seeded) != len(declared) {
		t.Errorf("toolLoopOutcomes has %d entries but %d constants are declared — a duplicate or an "+
			"undeclared value slipped into the seed list", len(seeded), len(declared))
	}

	// Which functions to check is DERIVED, not listed: any function in the
	// package that takes a loopOutcome, at the position it takes it. Naming
	// finishToolLoop/haltLoop explicitly is what makes this bypassable — a
	// one-line forwarder
	//
	//	func (s *Server) finishToolLoopAs(rc *requestContext, ls loopStats, o loopOutcome) {
	//		s.finishToolLoop(rc, ls, o)   // `o` is a parameter: exempt
	//	}
	//	s.finishToolLoopAs(rc, ls, "append_failed")   // not a listed name: unchecked
	//
	// compiles and lands an unseeded label on the metric with nothing failing.
	// Deriving the set means the forwarder brings itself under the guard, and
	// RecordLoop — the other place a bare literal reaches the counter — is
	// covered for free.
	// function name → EVERY argument position it takes a loopOutcome at. All of
	// them, not the first: a forwarder taking two (`hit, miss loopOutcome`, one
	// per branch) would otherwise have its second argument unchecked, and that
	// is the argument the drift goes in.
	sinks := map[string][]int{}
	noteSink := func(name string, params *ast.FieldList) {
		i := 0
		for _, field := range params.List {
			n := max(len(field.Names), 1)
			if id, ok := field.Type.(*ast.Ident); ok && id.Name == "loopOutcome" {
				for k := range n {
					sinks[name] = append(sinks[name], i+k)
				}
			}
			i += n
		}
	}
	// sinkOf resolves an expression that might name a known sink — the callee of
	// a call, or the RHS of an alias. `s.finishToolLoop` and `finishToolLoop`
	// both resolve; anything else doesn't.
	sinkOf := func(e ast.Expr) ([]int, bool) {
		switch v := e.(type) {
		case *ast.SelectorExpr:
			i, ok := sinks[v.Sel.Name]
			return i, ok
		case *ast.Ident:
			i, ok := sinks[v.Name]
			return i, ok
		}
		return nil, false
	}
	// Two passes: declarations first, then aliases, because `finish :=
	// s.finishToolLoop` can only be resolved once finishToolLoop is known. One
	// alias pass is enough for a chain of length one, which is all this package
	// has; a longer chain would need a fixed point, so the loop runs to one.
	for _, f := range files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch fn := n.(type) {
			case *ast.FuncDecl:
				noteSink(fn.Name.Name, fn.Type.Params)
			case *ast.AssignStmt:
				// `haltLoop := func(code, msg string, outcome loopOutcome)`,
				// and its struct-field form — hoisting the terminal closure onto
				// a per-request struct is the realistic way this whole
				// vocabulary walks out from under the guard in one edit, and
				// checkCall resolves a selector by its final name either way.
				for i, rhs := range fn.Rhs {
					lit, ok := rhs.(*ast.FuncLit)
					if !ok || i >= len(fn.Lhs) {
						continue
					}
					switch lhs := fn.Lhs[i].(type) {
					case *ast.Ident:
						noteSink(lhs.Name, lit.Type.Params)
					case *ast.SelectorExpr:
						noteSink(lhs.Sel.Name, lit.Type.Params)
					}
				}
			case *ast.ValueSpec:
				// `var haltLoop = func(… outcome loopOutcome)`
				for i, rhs := range fn.Values {
					if lit, ok := rhs.(*ast.FuncLit); ok && i < len(fn.Names) {
						noteSink(fn.Names[i].Name, lit.Type.Params)
					}
				}
			}
			return true
		})
	}
	// Aliases: `finish := s.finishToolLoop` takes a METHOD VALUE, so the call
	// site reads `finish(rc, ls, "client_cancelled")` — a name the derived set
	// has never seen, and one line is all it takes to slip an unseeded label
	// past every check below. Both binding forms count, and so does a struct
	// field, because `checkCall` resolves a selector by its final name: `:=` and
	// `var` must not be the difference between checked and invisible.
	noteAlias := func(lhs, rhs ast.Expr) {
		idx, isSink := sinkOf(rhs)
		if !isSink {
			return
		}
		switch v := lhs.(type) {
		case *ast.Ident:
			sinks[v.Name] = idx
		case *ast.SelectorExpr:
			sinks[v.Sel.Name] = idx
		}
	}
	// Twice, so a two-hop chain resolves. Longer chains would need a fixed
	// point; this package has none, and a third hop would show up as an
	// unchecked call site rather than a silent pass.
	for range 2 {
		for _, f := range files {
			ast.Inspect(f, func(n ast.Node) bool {
				switch v := n.(type) {
				case *ast.AssignStmt:
					for i, rhs := range v.Rhs {
						if i < len(v.Lhs) {
							noteAlias(v.Lhs[i], rhs)
						}
					}
				case *ast.ValueSpec: // `var finish = s.finishToolLoop`
					for i, rhs := range v.Values {
						if i < len(v.Names) {
							noteAlias(v.Names[i], rhs)
						}
					}
				}
				return true
			})
		}
	}
	// The sinks this package is known to have. A rename that empties the set
	// would otherwise leave the walk below passing over zero call sites.
	for _, want := range []string{"finishToolLoop", "haltLoop", "RecordLoop"} {
		if _, ok := sinks[want]; !ok {
			t.Errorf("no %s found taking a loopOutcome — it was renamed or retyped, and this guard "+
				"stopped seeing its call sites", want)
		}
	}

	// The one legitimate non-constant argument is a `loopOutcome`-typed
	// PARAMETER — a forwarder passing on the value its own callers chose, which
	// this same walk checks at those callers. That exemption has to be scoped to
	// the enclosing function chain, not a package-wide set of parameter names:
	// `outcome` is the obvious name for such a parameter AND for a local, so a
	// name-keyed whitelist would wave through
	//
	//	outcome := loopOutcome("policy_refused")
	//	s.finishToolLoop(rc, ls, outcome)
	//
	// — the same drift in the tidiest form a developer would write it. Hence the
	// scope chain: a closure may capture an enclosing function's parameter, so
	// scopes accumulate on the way down.
	//
	// A local is NOT admitted, even one initialised from a declared constant.
	// That looked safe and isn't: this walk is flow-insensitive, so
	//
	//	outcome := outcomeProviderError
	//	if errors.Is(err, context.Canceled) {
	//		outcome = "client_cancelled"   // reassignment; RHS is a literal
	//	}
	//	s.finishToolLoop(rc, ls, outcome)
	//
	// admits `outcome` on the first line and never revisits it — and that
	// constant-then-reassign shape is tidier than the bare literal, so it is the
	// one a developer actually writes. Tracking it soundly means dataflow
	// analysis; requiring the constant at the call site means one rule with no
	// holes. The cost is a red build on a needless local, whose fix is to inline
	// it, and the message below says so.
	//
	// `declared[id.Name] != ""` is a NAME match, not a resolution, so it is also
	// satisfied by a local that SHADOWS a constant:
	//
	//	outcomeCapExceeded := loopOutcome("cap_exhausted")
	//	s.finishToolLoop(rc, ls, outcomeCapExceeded)
	//
	// — which reads as the constant at a glance and is not. `bound` is the set
	// of names the enclosing function chain binds itself; an argument in it is
	// rejected unless it is one of the loopOutcome parameters in `scope`.
	calls := 0
	checkCall := func(path string, call *ast.CallExpr, scope, bound, assigned map[string]bool) {
		var name string
		switch fn := call.Fun.(type) {
		case *ast.SelectorExpr:
			name = fn.Sel.Name
		case *ast.Ident:
			name = fn.Name
		}
		idxs, ok := sinks[name]
		if !ok {
			return
		}
		for _, idx := range idxs {
			if idx >= len(call.Args) {
				continue
			}
			calls++
			arg := call.Args[idx]
			id, isIdent := arg.(*ast.Ident)
			switch {
			case isIdent && scope[id.Name] && !assigned[id.Name]:
				// A loopOutcome parameter still holding what its callers passed.
			case isIdent && declared[id.Name] != "" && !bound[id.Name]:
				// The constant itself.
			default:
				t.Errorf("%s:%d: %s outcome argument must be a declared loopOutcome constant written at "+
					"the call site (a loopOutcome PARAMETER of an enclosing function is the only other "+
					"form — its value is checked at that function's own callers). A local, even one named "+
					"after a constant or initialised from one, is not accepted: inline it.",
					filepath.Base(path), fset.Position(arg.Pos()).Line, name)
			}
		}
	}
	// outcomeParams returns scope plus any loopOutcome parameters fn declares.
	outcomeParams := func(params *ast.FieldList, scope map[string]bool) map[string]bool {
		inner, cloned := scope, false
		for _, field := range params.List {
			if id, ok := field.Type.(*ast.Ident); !ok || id.Name != "loopOutcome" {
				continue
			}
			for _, name := range field.Names {
				if !cloned {
					// Clone rather than write through: sibling functions must not
					// inherit each other's parameter names.
					inner, cloned = maps.Clone(scope), true
				}
				inner[name.Name] = true
			}
		}
		return inner
	}
	// boundNames collects every name the function binds itself — parameters,
	// `:=`, `var`, `range` — accumulated down the chain because a closure sees
	// its enclosing function's locals. Membership is what disqualifies an
	// argument that merely SPELLS a constant's name.
	//
	// assigned is the subset that is WRITTEN, and it is what keeps the parameter
	// exemption honest. A loopOutcome parameter is exempt because its value is
	// checked at its own callers — but only while it still holds that value:
	//
	//	func (s *Server) finishToolLoop(rc *requestContext, ls loopStats, outcome loopOutcome) {
	//		if d > 10*time.Minute {
	//			outcome = "timed_out"   // now it holds something nobody checked
	//		}
	//		s.tm.RecordLoop(outcome, ls.iterations, d)
	//
	// — and finishToolLoop is the single terminal point for all four loops, so
	// that one line puts an unseeded label on every one of them.
	boundNames := func(fn ast.Node, outer, outerAssigned map[string]bool) (map[string]bool, map[string]bool) {
		inner, assigned := maps.Clone(outer), maps.Clone(outerAssigned)
		// Resolve through parens and a pointer deref so `*slot = …` counts as a
		// write to whatever `slot` was taken from, and record the base name.
		var add func(e ast.Expr)
		add = func(e ast.Expr) {
			switch v := e.(type) {
			case *ast.Ident:
				if v.Name != "_" {
					inner[v.Name] = true
					assigned[v.Name] = true
				}
			case *ast.ParenExpr:
				add(v.X)
			case *ast.StarExpr:
				add(v.X)
			}
		}
		var params *ast.FieldList
		switch v := fn.(type) {
		case *ast.FuncDecl:
			params = v.Type.Params
		case *ast.FuncLit:
			params = v.Type.Params
		}
		if params != nil {
			for _, field := range params.List {
				for _, name := range field.Names {
					// A parameter is bound but not (yet) assigned.
					if name.Name != "_" {
						inner[name.Name] = true
					}
				}
			}
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.AssignStmt:
				for _, lhs := range v.Lhs {
					add(lhs)
				}
			case *ast.ValueSpec:
				for _, name := range v.Names {
					add(name)
				}
			case *ast.RangeStmt:
				add(v.Key)
				add(v.Value)
			case *ast.UnaryExpr:
				// Taking a parameter's ADDRESS forfeits its exemption. The
				// exemption says "this still holds what the caller passed", and
				// `slot := &outcome; *slot = "timed_out"` — or handing &outcome
				// to any helper — makes that unknowable from here. `*slot = …`
				// alone is not enough to catch it: its LHS names `slot`, not
				// `outcome`.
				if v.Op == token.AND {
					add(v.X)
				}
			}
			return true
		})
		return inner, assigned
	}
	var walk func(path string, root ast.Node, scope, bound, assigned map[string]bool)
	walk = func(path string, root ast.Node, scope, bound, assigned map[string]bool) {
		ast.Inspect(root, func(n ast.Node) bool {
			if n == nil || n == root {
				return true
			}
			var params *ast.FieldList
			switch fn := n.(type) {
			case *ast.FuncDecl:
				params = fn.Type.Params
			case *ast.FuncLit:
				params = fn.Type.Params
			}
			if params != nil {
				b, a := boundNames(n, bound, assigned)
				walk(path, n, outcomeParams(params, scope), b, a)
				return false // that recursion covered this subtree
			}
			if call, ok := n.(*ast.CallExpr); ok {
				checkCall(path, call, scope, bound, assigned)
			}
			return true
		})
	}
	for path, f := range files {
		walk(path, f, map[string]bool{}, map[string]bool{}, map[string]bool{})
	}
	// A floor, not a census: it catches the guard going blind wholesale (a
	// renamed terminal, a walk that stopped descending). Deleting an individual
	// terminal is caught by the per-outcome metric tests above, which is where
	// that belongs — a count can't tell a removed branch from a merged one.
	// Set to the exact current count, not a slack floor. Slack is a hole: at 25
	// against 27 actual, two terminals could be moved out from under the guard —
	// retyping a forwarder's parameter from loopOutcome to string is enough,
	// since noteSink matches the type name — and nothing would notice. Adding OR
	// removing a terminal trips this deliberately: reset the number, and check
	// the new site has an outcome assertion while you are here. It last moved
	// 29 → 27 when the streaming loop's two trailing-flush write failures
	// stopped returning early and fell through to the shared `ok` terminal.
	const wantCalls = 27
	if calls < wantCalls {
		t.Errorf("found %d loopOutcome call sites, want at least %d — a sink was renamed or retyped, or "+
			"the walk stopped descending, and this guard is now looking at less than it was", calls, wantCalls)
	}
}

// ---------- Capacity metrics ----------

// TestCapacityMetrics_DeniedCounter: the denial counter pre-materializes
// each declared model at zero and increments on RecordCapacityDenied.
func TestCapacityMetrics_DeniedCounter(t *testing.T) {
	reg := prometheus.NewRegistry()
	cm := newCapacityMetrics(reg, []string{"gpt-x", "gpt-y"})

	// Pre-materialized at zero (no gap on the first dashboard rate() query).
	if v := testutil.ToFloat64(cm.denied.WithLabelValues("gpt-x")); v != 0 {
		t.Errorf("gpt-x pre-materialized = %v, want 0", v)
	}
	cm.RecordCapacityDenied("gpt-x")
	cm.RecordCapacityDenied("gpt-x")
	cm.RecordCapacityDenied("gpt-y")
	if v := testutil.ToFloat64(cm.denied.WithLabelValues("gpt-x")); v != 2 {
		t.Errorf("gpt-x denied = %v, want 2", v)
	}
	if v := testutil.ToFloat64(cm.denied.WithLabelValues("gpt-y")); v != 1 {
		t.Errorf("gpt-y denied = %v, want 1", v)
	}
	// Empty model folds to "unknown" rather than minting an empty label.
	cm.RecordCapacityDenied("")
	if v := testutil.ToFloat64(cm.denied.WithLabelValues("unknown")); v != 1 {
		t.Errorf("unknown denied = %v, want 1", v)
	}
	// Nil receiver is a no-op (handlers don't guard).
	var nilcm *capacityMetrics
	nilcm.RecordCapacityDenied("gpt-x")
}

// TestCapacityCollector_GaugesFromSnapshot: the collector emits one
// capacity + one in-flight gauge per model returned by the snapshot func,
// reading live values at scrape time.
func TestCapacityCollector_GaugesFromSnapshot(t *testing.T) {
	reg := prometheus.NewRegistry()
	inflight := 3
	coll := &capacityCollector{
		models: []string{"gpt-x"},
		snapshot: func(models []string) []ModelCapacity {
			return []ModelCapacity{{Model: "gpt-x", Capacity: 8, InFlight: inflight}}
		},
	}
	reg.MustRegister(coll)

	expo := func() string {
		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		rr := httptest.NewRecorder()
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(rr, req)
		return rr.Body.String()
	}

	body := expo()
	for _, want := range []string{
		`zs_reserve_capacity_slots{model="gpt-x"} 8`,
		`zs_reserve_inflight_slots{model="gpt-x"} 3`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q\nbody:\n%s", want, body)
		}
	}

	// Scrape reflects the live counter — no stale cached gauge.
	inflight = 8 // now at capacity (0 free)
	if body := expo(); !strings.Contains(body, `zs_reserve_inflight_slots{model="gpt-x"} 8`) {
		t.Errorf("collector did not re-read live in-flight on second scrape\nbody:\n%s", body)
	}
}

// ---------- Advertised-model gauges (node-served vs. raw upstream) ----------

// scrapeMetrics hits /metrics on the given server and returns the raw
// Prometheus text-exposition body.
func scrapeMetrics(t *testing.T, srv *Server) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("/metrics status = %d", rr.Code)
	}
	return rr.Body.String()
}

// TestAdvertisedModelGauges_DivergeFromRawDiscovered is the core claim behind
// this metric split: zs_advertised_models (what the node actually serves)
// is NOT a proxy for zs_provider_discovered_models (the upstream's raw,
// unfiltered listing) — they diverge in both directions in the same
// snapshot. unlinked-a/unlinked-b are upstream-discovered (in the raw count)
// but dropped from the advertised catalog by the provenance gate;
// hf-not-discovered is advertised (operator-priced + sourced) despite never
// appearing in the upstream's own /v1/models — the documented z.ai shape
// (node/AGENTS.md).
func TestAdvertisedModelGauges_DivergeFromRawDiscovered(t *testing.T) {
	require := true
	price := &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Provenance:  config.ProvenanceConfig{Require: &require},
			Models: map[string]config.ModelConfig{
				"gpt-4o":            {Pricing: price},                                        // frontier-whitelisted
				"unlinked-a":        {Pricing: price},                                        // no source -> gate drops it
				"unlinked-b":        {Pricing: price},                                        // no source -> gate drops it
				"hf-not-discovered": {Pricing: price, Source: "hf:Qwen/Qwen2.5-7B-Instruct"}, // sourced, absent from upstream
			},
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"gpt-4o":     {ContextWindow: 128000, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"unlinked-a": {ContextWindow: 8192, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		"unlinked-b": {ContextWindow: 8192, InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
		// hf-not-discovered is intentionally absent from the upstream listing.
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{
		ProviderHealth: healthMonitorFor(disc, nil),
	})

	body := scrapeMetrics(t, srv)
	// Raw upstream count: every id the upstream's own listing reports, unfiltered.
	if !strings.Contains(body, "zs_provider_discovered_models 3") {
		t.Errorf("zs_provider_discovered_models missing/wrong; want 3 (raw upstream count)\nbody:\n%s", body)
	}
	// Node-advertised count: gpt-4o + hf-not-discovered; unlinked-a/b are
	// upstream-discovered but dropped by the provenance gate.
	if !strings.Contains(body, "zs_advertised_models 2") {
		t.Errorf("zs_advertised_models missing/wrong; want 2 (node-served count)\nbody:\n%s", body)
	}
}

// TestAdvertisedModelGauges_ImageSplit verifies zs_advertised_models
// counts only text models and zs_image_advertised_models counts only
// image-route models (ServesImageGen/ServesImageEdit), mirroring the
// existing text/image split on the raw-discovery gauges.
func TestAdvertisedModelGauges_ImageSplit(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"chat-model": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}},
				"image-model": {
					Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0.5)},
					Image: &config.ImageConfig{
						Backend:  config.ImageBackendComfyUI,
						Rate:     config.Rate(0.10),
						MaxN:     4,
						Defaults: config.ImageDefaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7},
						ComfyUI:  &config.ImageComfyUIBlock{TemplatePath: "/tmp/x"},
					},
				},
			},
		},
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
	}
	disc := map[string]llm.DiscoveredModel{
		"chat-model": {InputModalities: []string{"text"}, OutputModalities: []string{"text"}},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{
		ProviderHealth:      healthMonitorFor(disc, nil),
		ImageProviderHealth: imageHealthMonitorFor(nil, nil),
		ImageProvider:       &fakeImageProvider{},
	})

	body := scrapeMetrics(t, srv)
	for _, want := range []string{
		"zs_advertised_models 1",       // chat-model only
		"zs_image_advertised_models 1", // image-model only
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q\nbody:\n%s", want, body)
		}
	}
}

// TestAdvertisedModelGauges_BackendDown verifies zs_advertised_models
// tracks reachability the same way zs_provider_discovered_models does:
// both read 0 while the upstream is unavailable, regardless of what's
// declared in zs.models.
func TestAdvertisedModelGauges_BackendDown(t *testing.T) {
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.3)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{
		ProviderHealth: healthMonitorFor(nil, errors.New("connection refused")),
	})

	body := scrapeMetrics(t, srv)
	for _, want := range []string{"zs_provider_discovered_models 0", "zs_advertised_models 0"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q while backend is down\nbody:\n%s", want, body)
		}
	}
}

// ---------- Log instrumentation ----------

func TestToolLoop_LogsFinishedSummary_Chat_NonStream(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"results":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)
	firstResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	finalResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{firstResp, finalResp}}

	var buf bytes.Buffer
	h := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
	srv := newToolLoopServerWithLogger(t, prov, reg, h)

	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	out := buf.String()
	finished := countOccurrences(out, `msg="tool loop finished"`)
	if finished != 1 {
		t.Fatalf("expected exactly 1 'tool loop finished' line, got %d\n%s", finished, out)
	}
	// Required fields on the summary line.
	for _, want := range []string{`outcome=ok`, `iterations=1`, `tool_zs_web_search=1`} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q\n%s", want, out)
		}
	}
	// Per-call INFO line for the one successful tool call.
	if !strings.Contains(out, `msg="builtin tool call done" tool=zs_web_search`) {
		t.Errorf("missing per-call INFO line\n%s", out)
	}
}

func TestToolLoop_LogsFinishedSummary_Streaming(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"hi"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}

	var buf bytes.Buffer
	h := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})
	srv := newToolLoopServerWithLogger(t, prov, reg, h)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	_, _ = io.ReadAll(r.Body) // drain
	out := buf.String()
	finished := countOccurrences(out, `msg="tool loop finished"`)
	if finished != 1 {
		t.Fatalf("expected exactly 1 summary line, got %d\n%s", finished, out)
	}
	if !strings.Contains(out, `outcome=ok`) {
		t.Errorf("missing outcome=ok\n%s", out)
	}
	if !strings.Contains(out, `tool_zs_web_search=1`) {
		t.Errorf("missing tool_zs_web_search=1\n%s", out)
	}
}

// TestToolLoop_LogsNeverContainArgs asserts that tool-call arguments
// (model-generated input derived from the prompt) never reach the logs
// at ANY level — INFO or DEBUG. Args are user content under the
// prompt/response non-retention invariant, so no preview is logged.
func TestToolLoop_LogsNeverContainArgs(t *testing.T) {
	const uniqueArg = "ZZZ_UNIQUE_MARKER_SENTINEL"
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	argsJSON := `{"q":"` + uniqueArg + `"}`
	firstResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":` + jsonEscape(argsJSON) + `}}]},"finish_reason":"tool_calls"}]}`)
	finalResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}]}`)
	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`

	for _, lvl := range []struct {
		name  string
		level slog.Level
	}{{"info", slog.LevelInfo}, {"debug", slog.LevelDebug}} {
		var buf bytes.Buffer
		h := slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: lvl.level})
		srv := newToolLoopServerWithLogger(t, &scriptedProvider{chatResps: [][]byte{firstResp, finalResp}}, reg, h)
		_ = sendChat(t, srv, body)
		if strings.Contains(buf.String(), uniqueArg) {
			t.Errorf("%s logs leaked args containing %q:\n%s", lvl.name, uniqueArg, buf.String())
		}
	}
}

// ---------- helpers ----------

func countOccurrences(hay, needle string) int {
	if needle == "" {
		return 0
	}
	n, i := 0, 0
	for {
		j := strings.Index(hay[i:], needle)
		if j < 0 {
			return n
		}
		n++
		i += j + len(needle)
	}
}

// jsonEscape wraps s in a JSON string literal (with embedded quotes
// escaped) so it can be inlined into a hand-rolled fixture body.
func jsonEscape(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}
