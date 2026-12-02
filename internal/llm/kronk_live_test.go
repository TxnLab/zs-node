//go:build kronklive

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Live smoke tests for the Kronk provider's DISCOVERY and INFERENCE paths — the
// half the httptest fakes in kronk_test.go structurally cannot cover, because
// they assert against shapes this file exists to discover.
//
// Discovery was covered by fakes alone until Kronk v1.31.4 changed its model-id
// format and every one of those fakes kept passing, because a fake asserts the
// shape its author believed in. TestLive_Kronk_Discovery is the answer to that:
// it is the only test in the tree that can notice the wire moving.
//
// Build-tag gated so it never runs in CI: it needs a real Kronk with a chat
// model installed, and it generates tokens.
//
//	go test ./internal/llm -tags kronklive -v -run Live -timeout 0 \
//	  -kronk-base=http://127.0.0.1:11435/v1 -kronk-model=<id>
//
// With no -kronk-model the first chat model discovery reports is used.
//
// `-timeout 0` IS REQUIRED, not tidiness. TestLive_Kronk_UsageProbe runs the
// daemon's real gate, which bounds itself at UsageProbeTimeout +
// UsageProbeLoadTimeout — 21 minutes — precisely so a large model's disk→VRAM
// load can finish. Go's default 10-minute test timeout panics the binary partway
// through exactly the cold-load case the gate exists to survive, taking every
// other -run Live test with it and printing a goroutine dump instead of the
// verdict. The measured 48GB slow case (7m8s load plus a 60s first attempt)
// already leaves under two minutes of margin. Do not "fix" that panic by
// bounding the test's own context — the budget is the assertion.
package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/provenance"
)

var (
	liveBase  = flag.String("kronk-base", "http://127.0.0.1:11435/v1", "Kronk OpenAI API root")
	liveModel = flag.String("kronk-model", "", "model id (default: first discovered chat model)")
)

func liveProvider(t *testing.T) (*KronkProvider, string) {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	p := NewKronkProvider(NewOpenAIPassthrough(*liveBase, os.Getenv("KRONK_TOKEN"), 0, log), log)

	model := *liveModel
	if model == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		got, err := p.DiscoveredModels(ctx)
		if err != nil {
			t.Fatalf("discovery against %s failed: %v", *liveBase, err)
		}
		// Widest context window wins — any chat model will do, and the widest is
		// the one least likely to truncate these prompts. Map order is random,
		// so ties break on the id to keep repeat runs on the same model.
		best := ""
		for id, d := range got {
			cur := got[best]
			if best == "" || d.ContextWindow > cur.ContextWindow ||
				(d.ContextWindow == cur.ContextWindow && id < best) {
				best = id
			}
		}
		if best == "" {
			t.Fatalf("no chat models discovered at %s", *liveBase)
		}
		model = best
	}
	t.Logf("live backend %s, model %q", *liveBase, model)
	return p, model
}

func liveCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
	t.Cleanup(cancel)
	return ctx
}

// collectStream drives a streaming call and returns every frame verbatim.
func collectStream(t *testing.T, fn func(FrameEmitter) error) [][]byte {
	t.Helper()
	var frames [][]byte
	if err := fn(func(f []byte) error {
		frames = append(frames, bytes.Clone(f))
		return nil
	}); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if len(frames) == 0 {
		t.Fatal("stream produced no frames")
	}
	return frames
}

type liveUsage struct {
	PromptTokens        int `json:"prompt_tokens"`
	CompletionTokens    int `json:"completion_tokens"`
	TotalTokens         int `json:"total_tokens"`
	PromptTokensDetails *struct {
		CachedTokens int `json:"cached_tokens"`
	} `json:"prompt_tokens_details"`
	CompletionTokensDetails *struct {
		ReasoningTokens int `json:"reasoning_tokens"`
	} `json:"completion_tokens_details"`
}

// TestLive_Kronk_Discovery asserts the discovery join against a real server.
//
// It exists because the fakes cannot fail for the one reason that matters. Every
// payload in kronk_test.go was hand-authored from reading Kronk's source, so
// when v1.31.4 canonicalized model ids from "<file stem>" to "<org>/<file stem>"
// on BOTH model lists, the fakes went on describing the old world and the
// catalog lookup silently missed every entry — models stayed advertised, minus
// the capability flags that are the only thing keeping an embedding or reranker
// GGUF out of the chat catalog.
//
// So nothing here hard-codes an id or a shape: each assertion is phrased against
// whatever the live server reports, which is what lets it survive the next
// format change and fail on the one after that.
func TestLive_Kronk_Discovery(t *testing.T) {
	p, _ := liveProvider(t)
	ctx := liveCtx(t)

	discovered, err := p.DiscoveredModels(ctx)
	if err != nil {
		t.Fatalf("discovery against %s failed: %v", *liveBase, err)
	}
	if len(discovered) == 0 {
		t.Fatal("no models discovered")
	}

	// The join key. Everything downstream — pricing, the provenance gate, the
	// ticket cap — is keyed by the id the node advertises, so an id that came
	// from anywhere but /v1/models would be unreservable.
	raw, err := p.OpenAIPassthrough.getJSON(ctx, "/models")
	if err != nil {
		t.Fatalf("GET /models: %v", err)
	}
	served, err := parseKronkModelIDs(raw)
	if err != nil {
		t.Fatalf("parse /models: %v", err)
	}
	servedSet := make(map[string]bool, len(served))
	for _, id := range served {
		servedSet[id] = true
	}
	for id := range discovered {
		if !servedSet[id] {
			t.Errorf("discovered id %q is absent from /v1/models %v — the node would "+
				"advertise a model the backend will reject", id, served)
		}
	}

	var withSource, withRevision, repoDiffersFromID, sized, capped, slashed int
	for id, d := range discovered {
		t.Logf("%s: source=%q window=%d concurrency=%d quant=%q modalities=%v tooluse=%s reasoning=%s",
			id, d.Source, d.ContextWindow, d.MaxConcurrency, d.Quantization,
			d.InputModalities, describeTriState(d.ToolUse), describeReasoning(d.Reasoning))

		if strings.Contains(id, "/") {
			slashed++
		}
		if d.ContextWindow > 0 {
			sized++
		}
		if d.MaxConcurrency > 0 {
			capped++
		}
		if d.Source == "" {
			continue
		}
		withSource++
		if !provenance.IsWellFormedRef(d.Source) {
			t.Errorf("%s: source %q is not a well-formed ref — a malformed one is "+
				"dropped by the gate, so the model would vanish from the catalog", id, d.Source)
			continue
		}
		repo, _ := strings.CutPrefix(d.Source, provenance.RefPrefix)
		repo, revision, _ := strings.Cut(repo, "@")
		if revision != "" {
			withRevision++
		}
		if repo != id {
			repoDiffersFromID++
		}
	}

	if withSource == 0 {
		t.Error("no model carries a discovered source; the identity gate drops every " +
			"model that has none, so this is the whole reason provider: kronk exists")
	}

	// The revision lives ONLY on a catalog entry, so requiring one is a direct
	// probe of kronkCatalog.lookup — it is the single assertion here that fails
	// under the pre-v1.31.4 double-prefix bug, where every canonical lookup
	// missed and every source came back revision-less.
	switch {
	case withRevision > 0:
		t.Logf("catalog lookup resolved for %d/%d sourced models", withRevision, withSource)
	default:
		if _, err := p.OpenAIPassthrough.getJSON(ctx, "/kronk/catalog"); err != nil {
			t.Logf("NOTE: catalog unreachable (%v), so this run could NOT check the "+
				"catalog lookup — re-run against a KRONK_AUTHORIZATION_MODE=open server", err)
			break
		}
		t.Error("the catalog answered but no model carries a revision: every catalog " +
			"lookup missed, which also takes the embedding/rerank filter offline")
	}

	// The confusion that makes this provider mandatory: the served id looks like
	// an HF org/repo pair from v1.31.4 on and is not one — the repo is the file's
	// parent directory. A run where they happen to coincide proves nothing, so
	// say so rather than passing quietly.
	if repoDiffersFromID == 0 {
		t.Log("NOTE: every source repo happened to equal its served id here, so this run " +
			"would NOT have caught a provider that echoed the id back as provenance")
	}

	if sized == 0 {
		t.Error("no model reports a context window; sizing falls back to operator config " +
			"for every model, which means the per-model detail fetch is failing")
	}
	if capped == 0 {
		t.Log("NOTE: no model reports an admission capacity — expected only on a Kronk " +
			"predating the concurrency keys")
	}

	// A slash-bearing id has to survive as ONE path segment. Verified live that
	// the unescaped form returns 400, so url.PathEscape in fetchModelDetail is
	// load-bearing rather than defensive, and only a real server can prove the
	// escaped form is what Kronk's router accepts.
	if slashed == 0 {
		t.Log("NOTE: no discovered id contains a slash, so the detail-path escaping " +
			"was not exercised — expected only on a Kronk predating v1.31.4")
		return
	}
	for id := range discovered {
		if !strings.Contains(id, "/") {
			continue
		}
		detail, err := p.fetchModelDetail(ctx, id)
		if err != nil {
			t.Fatalf("fetchModelDetail(%q): %v — a slash-bearing id must stay one "+
				"path segment", id, err)
		}
		t.Logf("detail round-tripped for %q: window=%d capacity=%d quant=%q",
			id, detail.ModelConfig.ContextWindow, detail.ModelConfig.admissionCapacity(),
			kronkQuantization(detail.Quantization))
		break
	}
}

// TestLive_Kronk_DiscoveryDropsNonChatModels pins the regression the v1.31.4 id
// change actually caused: with the catalog lookup missing, nothing carries the
// capability flags, and the embedding/rerank skip is gated on having found an
// entry at all — so every embedding and reranker GGUF on the box walks into the
// advertised chat catalog and clients get routed to a model that cannot answer.
//
// The non-chat set is read from the raw catalog rather than through
// kronkCatalog.lookup, so this cannot agree with the code by construction.
func TestLive_Kronk_DiscoveryDropsNonChatModels(t *testing.T) {
	p, _ := liveProvider(t)
	ctx := liveCtx(t)

	raw, err := p.OpenAIPassthrough.getJSON(ctx, "/kronk/catalog")
	if err != nil {
		t.Skipf("catalog unreachable (expected unless KRONK_AUTHORIZATION_MODE=open): %v", err)
	}
	var entries []struct {
		ID           string `json:"id"`
		OwnedBy      string `json:"owned_by"`
		Capabilities struct {
			Endpoint  string `json:"endpoint"`
			Embedding bool   `json:"embedding"`
			Rerank    bool   `json:"rerank"`
		} `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		t.Fatalf("parse catalog: %v", err)
	}

	// Both id eras, since the operator's Kronk version is not ours to assume:
	// the canonical id and the bare stem the same entry would have been served as.
	nonChat := map[string]string{}
	for _, e := range entries {
		if !e.Capabilities.Embedding && !e.Capabilities.Rerank {
			continue
		}
		nonChat[e.ID] = e.Capabilities.Endpoint
		if stem := strings.TrimPrefix(e.ID, e.OwnedBy+"/"); stem != e.ID {
			nonChat[stem] = e.Capabilities.Endpoint
		}
	}
	if len(nonChat) == 0 {
		t.Skip("catalog lists no embedding or reranker model, so there is nothing to drop")
	}

	discovered, err := p.DiscoveredModels(ctx)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}
	checked := 0
	for id := range discovered {
		if endpoint, bad := nonChat[id]; bad {
			t.Errorf("%s is a %q model and reached the chat catalog", id, endpoint)
		}
	}
	// Only an id the backend actually SERVES can be wrongly advertised; the
	// catalog also lists models that are merely downloadable.
	for _, id := range servedNonChat(t, p, ctx, nonChat) {
		checked++
		if _, ok := discovered[id]; ok {
			t.Errorf("%s is served and non-chat but was advertised", id)
		}
	}
	if checked == 0 {
		t.Log("NOTE: no non-chat model is installed on this box, so the drop was not " +
			"exercised against a served id — the assertion above is vacuous here")
	}
}

// describeTriState renders the nil-vs-false distinction the catalog lookup
// turns on: "unset" means no entry was found at all, which is what the whole
// v1.31.4 regression looked like from the outside.
func describeTriState(b *bool) string {
	if b == nil {
		return "unset"
	}
	return fmt.Sprintf("%v", *b)
}

func describeReasoning(r *DiscoveredReasoning) string {
	if r == nil {
		return "unset"
	}
	return fmt.Sprintf("%v", r.Supported)
}

// servedNonChat narrows the catalog's non-chat set to the ids /v1/models
// actually reports, which is the only set discovery could have advertised.
func servedNonChat(t *testing.T, p *KronkProvider, ctx context.Context, nonChat map[string]string) []string {
	t.Helper()
	raw, err := p.OpenAIPassthrough.getJSON(ctx, "/models")
	if err != nil {
		t.Fatalf("GET /models: %v", err)
	}
	served, err := parseKronkModelIDs(raw)
	if err != nil {
		t.Fatalf("parse /models: %v", err)
	}
	var out []string
	for _, id := range served {
		if _, bad := nonChat[id]; bad {
			out = append(out, id)
		}
	}
	return out
}

// TestLive_Kronk_ChatNonStream pins that a buffered chat call reports usage —
// the number the receipt bills on.
func TestLive_Kronk_ChatNonStream(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_tokens":400,"messages":[{"role":"user","content":"Say hello."}]}`, model)

	raw, err := p.ChatCompletion(liveCtx(t), []byte(body))
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			FinishReason string `json:"finish_reason"`
		} `json:"choices"`
		Usage *liveUsage `json:"usage"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v\n%s", err, raw)
	}
	if len(resp.Choices) == 0 {
		t.Fatalf("no choices: %s", raw)
	}
	if resp.Usage == nil || resp.Usage.PromptTokens == 0 || resp.Usage.CompletionTokens == 0 {
		t.Fatalf("usage missing or zero (the receipt would bill nothing): %+v", resp.Usage)
	}
	t.Logf("finish=%q usage=%+v content=%q",
		resp.Choices[0].FinishReason, *resp.Usage, resp.Choices[0].Message.Content)
}

// TestLive_Kronk_ChatStream is the billing-critical one. The node captures
// usage for the receipt from the stream, and which SHAPE carries it decides
// both how it is billed and whether it is stripped from the client stream.
//
// Kronk emits the standalone empty-`choices` chunk (the OpenAI shape) from
// v1.30.3 on: sdk/kronk/model/model.go builds the terminal chunk with
// `includeUsage && !streaming`, then sends a separate chatResponseUsage with
// `Choices = []Choice{}` before [DONE]. The node therefore bills it via
// SawUsage AND strips it via SawUsageChunk.
//
// This was asserted only after the code was read, because an earlier revision
// of the Kronk design notes recorded the opposite (the GLM/z.ai combined
// shape) from a v1.30.2 observation, and this test merely LOGGED the shape — so
// the doc stayed wrong through a version bump with the suite green. Both
// capture paths handle either shape, so a future flip back is a doc/test
// correction rather than a billing bug; assert it so the flip is noticed.
func TestLive_Kronk_ChatStream(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_tokens":400,"stream":true,`+
		`"stream_options":{"include_usage":true},`+
		`"messages":[{"role":"user","content":"Count to three."}]}`, model)

	frames := collectStream(t, func(emit FrameEmitter) error {
		return p.ChatCompletionStream(liveCtx(t), []byte(body), emit)
	})

	var sawDone bool
	var usageFrameIdx = -1
	var usageWithChoices bool
	var u liveUsage
	for i, f := range frames {
		if bytes.Equal(bytes.TrimSpace(f), []byte("[DONE]")) {
			sawDone = true
			if i != len(frames)-1 {
				t.Errorf("[DONE] at frame %d of %d — it must be last", i, len(frames)-1)
			}
			continue
		}
		var chunk struct {
			Choices []json.RawMessage `json:"choices"`
			Usage   *liveUsage        `json:"usage"`
		}
		if err := json.Unmarshal(f, &chunk); err != nil {
			t.Fatalf("frame %d is not JSON: %v\n%s", i, err, f)
		}
		if chunk.Usage != nil && chunk.Usage.TotalTokens > 0 {
			usageFrameIdx, u = i, *chunk.Usage
			usageWithChoices = len(chunk.Choices) > 0
		}
	}
	if !sawDone {
		t.Error("no [DONE] sentinel — the node's stream terminator")
	}
	if usageFrameIdx < 0 {
		t.Fatal("no usage in the stream: the receipt would bill the estimated fallback")
	}
	t.Logf("frames=%d usage on frame %d, choices non-empty=%v, usage=%+v",
		len(frames), usageFrameIdx, usageWithChoices, u)
	if usageWithChoices {
		t.Errorf("usage rode a chunk with non-empty choices (the GLM/z.ai shape). "+
			"Kronk >=1.30.3 sends a standalone empty-choices usage chunk, which the "+
			"node bills AND strips; the combined shape is billed but forwarded intact. "+
			"Neither mis-bills, but this test now "+
			"describes the wrong one — update it. usage on frame %d of %d",
			usageFrameIdx, len(frames)-1)
	}
}

// TestLive_Kronk_UsageProbe runs the exact boot gate main.go runs. A backend
// that fails it refuses to start, because streaming work would otherwise bill
// as zero.
//
// "Exact" now includes the DEADLINE, which it did not before: this used to run
// on liveCtx's 10 minutes while the daemon allows llm.UsageProbeTimeout. That
// gap made the test structurally unable to reproduce the failure it exists to
// catch — the probe sends no max_tokens, so a reasoning model answers "ping"
// with several hundred tokens, and against a local 35B whose first post-start
// request decoded at ~5.6 tok/s (vs ~66 warm) that runs past the budget. Do not
// "fix" a timeout here by widening the context; the budget IS the assertion.
//
// It calls UsageProbeGate rather than VerifyUsageReporting so "exact" keeps
// meaning exact. The gate is two attempts — one under UsageProbeTimeout, then
// one under UsageProbeLoadTimeout if and only if the first stalled before any
// frame — and driving the single attempt here would fail this test against a
// large model the daemon boots happily. That is the parity gap above running in
// the other direction, and it is no more acceptable that way round. Neither
// budget is passed in: taking them from the gate is what stops the two drifting.
func TestLive_Kronk_UsageProbe(t *testing.T) {
	p, model := liveProvider(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	start := time.Now()
	// loadsWeights is true because this test targets a Kronk, which main.go
	// classifies the same way — the retry has to be reachable here or the parity
	// this test exists for is gone again.
	err := UsageProbeGate(t.Context(), p, model, true, log)
	elapsed := time.Since(start).Round(time.Millisecond)
	if err != nil {
		t.Fatalf("UsageProbeGate after %s: a real node would refuse to boot: %v", elapsed, err)
	}
	// READ THE FRACTION, NOT THE PASS. A run inside UsageProbeTimeout used one
	// attempt; a longer one means the first attempt stalled and this backend
	// boots only because of the load retry — worth knowing, since a warm server
	// cannot reproduce the cold-start case at all.
	switch {
	case elapsed <= UsageProbeTimeout:
		t.Logf("usage probe took %s of the daemon's %s budget (single attempt)", elapsed, UsageProbeTimeout)
	default:
		t.Logf("NOTE: usage probe took %s, past the %s budget — this backend booted on the "+
			"LOAD RETRY (%s). Expected for a large model on a cold engine; on a warm one it "+
			"means something else is stalling before the first frame.",
			elapsed, UsageProbeTimeout, UsageProbeLoadTimeout)
	}
}

// TestLive_Kronk_ResponsesNative exercises /v1/responses directly — the
// surface config defaults kronk to (translate_responses_to_chat: false).
func TestLive_Kronk_ResponsesNative(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_output_tokens":400,"input":"Say hello."}`, model)

	raw, err := p.Response(liveCtx(t), []byte(body))
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	var resp struct {
		Status string `json:"status"`
		Error  any    `json:"error"`
		Usage  *struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v\n%s", err, raw)
	}
	if resp.Status == "failed" {
		t.Fatalf("responses call failed: %s", raw)
	}
	if resp.Usage == nil || resp.Usage.InputTokens == 0 {
		t.Errorf("no usage on the Responses surface: %s", truncate(raw))
	}
	t.Logf("status=%q usage=%+v", resp.Status, resp.Usage)
}

func TestLive_Kronk_ResponsesStream(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_output_tokens":400,"stream":true,"input":"Count to three."}`, model)

	frames := collectStream(t, func(emit FrameEmitter) error {
		return p.ResponseStream(liveCtx(t), []byte(body), emit)
	})

	var sawTerminal, sawDone, sawUsage bool
	types := map[string]int{}
	for _, f := range frames {
		if bytes.Equal(bytes.TrimSpace(f), []byte("[DONE]")) {
			sawDone = true
			continue
		}
		var ev struct {
			Type     string `json:"type"`
			Response *struct {
				Usage *struct {
					InputTokens  int `json:"input_tokens"`
					OutputTokens int `json:"output_tokens"`
				} `json:"usage"`
			} `json:"response"`
		}
		_ = json.Unmarshal(f, &ev)
		types[ev.Type]++
		// response.incomplete is as terminal as response.completed — a
		// reasoning model that exhausts max_output_tokens ends that way, and
		// it is what the client's "stream closed before a terminal frame"
		// error keys on. Accept either; only "neither" is a wire failure.
		if ev.Type == "response.completed" || ev.Type == "response.incomplete" {
			sawTerminal = true
			if ev.Response != nil && ev.Response.Usage != nil && ev.Response.Usage.OutputTokens > 0 {
				sawUsage = true
			}
		}
	}
	if !sawTerminal {
		t.Errorf("no terminal event (response.completed / response.incomplete); saw %v", types)
	}
	// Kronk 1.30.3 made streaming usage opt-in on the Responses API too, which
	// is why KronkProvider.ResponseStream forces stream_options.include_usage.
	// p is that provider, so the injection is in force here: no usage on the
	// terminal event means the override is not reaching the wire, and every
	// streaming Responses request would silently bill the frame-count estimate
	// instead of authoritative counts.
	if sawTerminal && !sawUsage {
		t.Errorf("terminal event carried no usage — stream_options.include_usage did not take effect; "+
			"streaming /v1/responses would bill the estimate. types=%v", types)
	}
	// OpenAI's Responses API emits no [DONE]; the node handles both. Recorded
	// rather than asserted so a change upstream is visible.
	t.Logf("frames=%d terminal=%v usage=%v done_sentinel=%v types=%v",
		len(frames), sawTerminal, sawUsage, sawDone, types)
}

// TestLive_Kronk_ToolCallTruncatedByTokenCap pins this behavior: when the
// output cap lands mid-tool-call,
// Kronk discards EVERY structured call on the round — including any that parsed
// cleanly — and finishes with "length" (retainLengthTerminatedToolOutput).
//
// The INVARIANT this asserts is version-independent: length-terminated, zero
// structured calls, non-empty content. What fills that content is not. Kronk
// 1.30.4-1.30.8 returned the raw tool syntax; 1.30.9 replaced it with a fixed
// "Response truncated before completion." sentence. Both are shapes the node's
// leak recovery must NOT treat as a recoverable leak, which is what
// classifyToolCallLeak's leakVoidRound branch is for, and the switch at the end
// records which one this backend produced.
//
// This test verifies the upstream half only — that the round really does come
// back as length-terminated with no structured calls — because the node-side
// disposition is covered by unit tests that do not need a live backend. The
// streaming twin of this defect (an announced tool call whose arguments never
// arrive) survives 1.30.9 and is NOT covered here; it is exercised by the
// fake-server tests behind dropIncompleteToolCalls.
//
// The cap descends until the model actually truncates. A single fixed cap is
// not enough: liveProvider deliberately picks the WIDEST-context model, which is
// the one most likely to finish a two-field call inside any cap we guess, and a
// lone t.Skipf on "it finished" would let this test pass while proving nothing.
func TestLive_Kronk_ToolCallTruncatedByTokenCap(t *testing.T) {
	p, model := liveProvider(t)

	type choice struct {
		FinishReason string `json:"finish_reason"`
		Message      struct {
			Content   string            `json:"content"`
			ToolCalls []json.RawMessage `json:"tool_calls"`
		} `json:"message"`
	}

	var got choice
	var truncated bool
	for _, cap := range []int{16, 8, 4, 1} {
		body := fmt.Sprintf(`{"model":%q,"max_tokens":%d,"stream":false,
      "tool_choice":"required",
      "tools":[{"type":"function","function":{"name":"get_weather",
        "description":"Get the current weather for a city.",
        "parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}],
      "messages":[{"role":"user","content":"What is the weather in Paris? Use the tool."}]}`, model, cap)

		raw, err := p.ChatCompletion(liveCtx(t), []byte(body))
		if err != nil {
			t.Fatalf("max_tokens=%d: chat completion: %v", cap, err)
		}
		var resp struct {
			Choices []choice `json:"choices"`
		}
		if err := json.Unmarshal(raw, &resp); err != nil {
			t.Fatalf("max_tokens=%d: response is not JSON: %v\n%s", cap, err, truncate(raw))
		}
		if len(resp.Choices) == 0 {
			t.Fatalf("max_tokens=%d: no choices: %s", cap, truncate(raw))
		}
		got = resp.Choices[0]
		t.Logf("max_tokens=%d finish_reason=%q tool_calls=%d content=%q",
			cap, got.FinishReason, len(got.Message.ToolCalls), truncateStr(got.Message.Content))
		if got.FinishReason == "length" {
			truncated = true
			break
		}
	}
	if !truncated {
		t.Fatal("never reached finish_reason \"length\" even at max_tokens=1 — " +
			"the premise behind §5h and leakVoidRound could not be exercised at all")
	}

	if len(got.Message.ToolCalls) != 0 {
		t.Errorf("finish_reason \"length\" carried %d structured tool call(s). "+
			"Kronk >=1.30.4 returns none on a length-terminated round; if that "+
			"changed, §5h's premise and the leakVoidRound branch need revisiting",
			len(got.Message.ToolCalls))
	}
	// The other half of §5h, and the half that changed. Zero calls AND empty
	// content means the round produced literally nothing, which is worth
	// knowing about either way.
	if len(got.Message.ToolCalls) == 0 && strings.TrimSpace(got.Message.Content) == "" {
		t.Errorf("length-terminated round produced neither tool calls nor content — " +
			"the payer was billed for an empty answer")
	}
	// Which content lands depends on the Kronk version, so this is a log rather
	// than an assertion — the node handles both shapes and a live run pins
	// whichever the operator's build produces. Report it explicitly so a
	// revert is visible in the output rather than inferred from silence.
	switch {
	case got.Message.Content == kronkTruncationMessage:
		t.Logf("content is the >=1.30.9 truncation sentence — the raw-markup outcomes " +
			"(§5h outcomes 1 and 2) are unreachable on this build")
	case strings.Contains(got.Message.Content, "tool_call") ||
		strings.Contains(got.Message.Content, "arguments"):
		t.Logf("content carries raw tool markup — this backend is 1.30.4-1.30.8, the "+
			"range leakVoidRound's strip half exists for: %q", truncateStr(got.Message.Content))
	default:
		t.Logf("content is neither the truncation sentence nor recognizable markup: %q. "+
			"Kronk may have changed the shape a third time; re-read §5h before trusting "+
			"the leakVoidRound branch", truncateStr(got.Message.Content))
	}
}

// kronkTruncationMessage is the fixed content Kronk >=1.30.9 substitutes for a
// tool call the output cap cut short (retainLengthTerminatedToolOutput,
// sdk/kronk/model/batchgen_finish.go). Before 1.30.9 the raw tool syntax landed
// there instead. Nothing in the node
// matches on this string; it exists so this test can say which upstream shape
// it actually saw.
const kronkTruncationMessage = "Response truncated before completion."

// TestLive_Kronk_ToolCallStream is the one the eval doc flagged as most worth
// running: Kronk emits a tool call as THREE chunks (announce with the name and
// empty args, reconcile with the complete JSON and the id/name cleared, then a
// terminal delta), which is precisely the shape that breaks a naive client.
// This drives the real prototools.ChatToolCallStitcher over the real bytes.
//
// Since v1.30.4 that is only one of two shapes: models served by the `mistral`
// or `toolcall` parser families emit no announce and carry the full identity on
// a single delta instead. A live model exercises whichever its own family uses,
// so the no-announce path is pinned by
// TestChatStitcher_ToolCallWithoutAnnounceDelta in proto/go/tools rather than here.
func TestLive_Kronk_ToolCallStream(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_tokens":128,"stream":true,
      "stream_options":{"include_usage":true},
      "tool_choice":"required",
      "tools":[{"type":"function","function":{"name":"get_weather",
        "description":"Get the current weather for a city.",
        "parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}],
      "messages":[{"role":"user","content":"What is the weather in Paris? Use the tool."}]}`, model)

	// nil hayaiNames: this is a client tool, so every call classifies as
	// FrameToolCallClient — the passthrough case.
	st := prototools.NewChatToolCallStitcher(nil)
	frames := collectStream(t, func(emit FrameEmitter) error {
		return p.ChatCompletionStream(liveCtx(t), []byte(body), func(f []byte) error {
			st.Observe(f)
			return emit(f)
		})
	})

	var announce, reconcile, terminal int
	for i, f := range frames {
		if bytes.Equal(bytes.TrimSpace(f), []byte("[DONE]")) {
			continue
		}
		var chunk struct {
			Choices []struct {
				Delta struct {
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Type     string `json:"type"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(f, &chunk); err != nil {
			continue
		}
		for _, c := range chunk.Choices {
			for _, tc := range c.Delta.ToolCalls {
				switch {
				case tc.Function.Name != "":
					announce++
					t.Logf("frame %d ANNOUNCE  idx=%d id=%q name=%q args=%q",
						i, tc.Index, tc.ID, tc.Function.Name, tc.Function.Arguments)
				case tc.Function.Arguments != "":
					reconcile++
					t.Logf("frame %d RECONCILE idx=%d id=%q args=%q",
						i, tc.Index, tc.ID, tc.Function.Arguments)
				}
			}
			if c.FinishReason != nil {
				terminal++
				t.Logf("frame %d TERMINAL  finish_reason=%q", i, *c.FinishReason)
			}
		}
	}
	t.Logf("announce=%d reconcile=%d terminal=%d", announce, reconcile, terminal)
	if announce == 0 && reconcile == 0 {
		t.Skip("the model emitted no tool call; nothing to reassemble " +
			"(try a stronger model — this is a model-behavior skip, not a wire failure)")
	}

	// The payoff: the stitcher must reassemble exactly one call with its name
	// intact (the reconcile chunk clears it) and complete, parseable args (the
	// two chunks must concatenate, not overwrite).
	msg := st.AssistantMessage()
	if len(msg) == 0 {
		t.Fatal("stitcher produced no assistant message")
	}
	var assistant struct {
		ToolCalls []struct {
			ID       string `json:"id"`
			Type     string `json:"type"`
			Function struct {
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(msg, &assistant); err != nil {
		t.Fatalf("assistant message is not JSON: %v\n%s", err, msg)
	}
	if len(assistant.ToolCalls) != 1 {
		t.Fatalf("stitched %d tool calls, want exactly 1: %s", len(assistant.ToolCalls), msg)
	}
	got := assistant.ToolCalls[0]
	if got.Function.Name != "get_weather" {
		t.Errorf("name = %q, want get_weather (the reconcile chunk must not clear it)", got.Function.Name)
	}
	if got.ID == "" {
		t.Errorf("id lost across the announce/reconcile split: %s", msg)
	}
	var args map[string]any
	if err := json.Unmarshal([]byte(got.Function.Arguments), &args); err != nil {
		t.Fatalf("arguments not valid JSON after stitching (%q): %v", got.Function.Arguments, err)
	}
	t.Logf("STITCHED id=%q name=%q args=%v", got.ID, got.Function.Name, args)
}

// TestLive_Kronk_ToolChoiceNone covers the budget-forced round: the node sets
// tool_choice:"none" while KEEPING the declarations, and that round must either
// answer or produce nothing. An older Kronk 400'd this, which broke a live
// paying path.
func TestLive_Kronk_ToolChoiceNone(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_tokens":400,
      "tool_choice":"none",
      "tools":[{"type":"function","function":{"name":"get_weather",
        "description":"Get the current weather for a city.",
        "parameters":{"type":"object","properties":{"city":{"type":"string"}},"required":["city"]}}}],
      "messages":[{"role":"user","content":"What is the weather in Paris?"}]}`, model)

	raw, err := p.ChatCompletion(liveCtx(t), []byte(body))
	if err != nil {
		t.Fatalf("tool_choice:\"none\" rejected — this breaks the budget-forced round: %v", err)
	}
	var resp struct {
		Choices []struct {
			Message struct {
				Content   string `json:"content"`
				ToolCalls []any  `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("decode: %v\n%s", err, raw)
	}
	if len(resp.Choices) == 0 {
		t.Fatalf("no choices: %s", truncate(raw))
	}
	if n := len(resp.Choices[0].Message.ToolCalls); n != 0 {
		t.Errorf("%d tool calls despite tool_choice:\"none\"", n)
	}
	t.Logf("forced-final content=%q", truncateStr(resp.Choices[0].Message.Content))
}

// TestLive_Kronk_CachedTokens establishes whether an operator may advertise a
// cache_read_rate, and on which traffic it actually pays.
//
// Verified live: Kronk's IMC caches PER CONVERSATION THREAD, not as one shared
// prefix cache across the pool. Once a given thread is warm it reports ~99%
// reuse, both on a repeat and on a multi-turn extension (turn N+1 = turn N +
// assistant + user). But a sibling that shares only the system preamble and then
// diverges is a DIFFERENT thread: it is allocated its own IMC session and starts
// cold at cached_tokens 0, however warm that preamble already is elsewhere.
// Confirmed by GET /v1/kronk/models/imc-sessions — the sibling appears as a new
// session with its own checkpoint rather than forking the existing one.
//
// So every thread pays full price on its first request and is ~99% cached from
// its second onward. That is still the dominant chat shape (every turn after the
// first), but it is NOT "any request sharing a system preamble", and an operator
// sizing a cache_read_rate should price the difference.
//
// Every case below is therefore primed before it is measured — including the
// sibling, which is the one that looks like it should not need priming. Without
// that, this test passes only on a server that happens to have served the exact
// same conversation before (i.e. on the second run), which is how the weaker
// version of it read as green.
func TestLive_Kronk_CachedTokens(t *testing.T) {
	p, model := liveProvider(t)
	preamble := strings.Repeat("The quick brown fox jumps over the lazy dog. ", 120)

	mk := func(msgs ...map[string]string) []byte {
		anyMsgs := make([]any, len(msgs))
		for i, m := range msgs {
			anyMsgs[i] = m
		}
		b, _ := json.Marshal(map[string]any{
			"model": model, "max_tokens": 8, "messages": anyMsgs,
		})
		return b
	}
	sys := map[string]string{"role": "system", "content": preamble}
	turn1 := []map[string]string{sys, {"role": "user", "content": "Reply with OK."}}
	turn2 := []map[string]string{sys, {"role": "user", "content": "Reply with OK."},
		{"role": "assistant", "content": "OK"}, {"role": "user", "content": "Now reply with DONE."}}
	// Same preamble, different tail — a sibling of turn1, not an extension.
	branch := []map[string]string{sys, {"role": "user", "content": "Reply with the word two."}}

	call := func(label string, msgs []map[string]string) liveUsage {
		raw, err := p.ChatCompletion(liveCtx(t), mk(msgs...))
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		var r struct {
			Usage liveUsage `json:"usage"`
		}
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatalf("%s decode: %v", label, err)
		}
		cached := 0
		if r.Usage.PromptTokensDetails != nil {
			cached = r.Usage.PromptTokensDetails.CachedTokens
		}
		t.Logf("%-22s prompt=%4d cached=%4d", label, r.Usage.PromptTokens, cached)
		if r.Usage.PromptTokensDetails == nil {
			t.Fatalf("%s: no prompt_tokens_details — an operator must NOT advertise a cache_read_rate", label)
		}
		if cached > r.Usage.PromptTokens {
			t.Errorf("%s: cached %d exceeds prompt %d — billing would over-discount", label, cached, r.Usage.PromptTokens)
		}
		return r.Usage
	}

	call("turn1 (prime)", turn1)  // cold or warm depending on pool history
	call("turn1 (repeat)", turn1) // must now be warm

	// The sibling is primed too, and deliberately BEFORE the extension is
	// measured. It is a separate IMC session, so a warm turn1 does nothing for
	// it; measuring it cold is what makes this test order-dependent.
	uBranchCold := call("branch (cold)", branch)
	u2 := call("turn2 (extends)", turn2)
	uBranch := call("branch (warm)", branch)

	if u2.PromptTokensDetails.CachedTokens == 0 {
		t.Errorf("cached_tokens = 0 on a multi-turn extension of a %d-token prompt; "+
			"a cache_read_rate would discount nothing on ordinary chat traffic", u2.PromptTokens)
	}
	if uBranch.PromptTokensDetails.CachedTokens == 0 {
		t.Errorf("cached_tokens = 0 for a warm sibling thread sharing a %d-token preamble; "+
			"a cache_read_rate would discount nothing once a conversation is established",
			uBranch.PromptTokens)
	}
	// Not an error, and expected to be noisy: this fires on every run after the
	// first against a live server, because the sibling's own session survives
	// from the previous run and "cold" is then a misnomer. It is worth logging
	// only for the other reading — on a genuinely cold pool (restart the server,
	// or wait out pool-ttl), a nonzero here would mean Kronk had moved to
	// pool-wide prefix sharing, which changes what a cache_read_rate is worth.
	if uBranchCold.PromptTokensDetails.CachedTokens != 0 {
		t.Logf("NOTE: first-touch sibling reported cached=%d, not 0. Expected when the "+
			"pool is warm from an earlier run. On a genuinely cold pool it would mean "+
			"prefix reuse is no longer per-thread — recheck the cache_read_rate guidance",
			uBranchCold.PromptTokensDetails.CachedTokens)
	}
}

// TestLive_Kronk_StopAcceptedOnChat pins the 1.30.3 half of a change that used
// to be symmetric. Kronk implemented `stop` on chat completions (a string or up
// to four strings, the matched sequence omitted from the response), so the old
// "rejected on both surfaces" claim is now false for this endpoint. The node
// still never sends it; this exists so the operator guide stays honest.
func TestLive_Kronk_StopAcceptedOnChat(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_tokens":400,"stop":["\n"],`+
		`"messages":[{"role":"user","content":"Say hello."}]}`, model)

	raw, err := p.ChatCompletion(liveCtx(t), []byte(body))
	if err != nil {
		var uerr *UpstreamError
		if errors.As(err, &uerr) && uerr.Status == 400 {
			t.Errorf("`stop` was REJECTED on chat completions — 1.30.3 implemented it. "+
				"If Kronk reverted, restore the operator-guide claim. status=%d code=%q message=%q",
				uerr.Status, uerr.Code, truncateStr(uerr.Message))
			return
		}
		t.Fatalf("ChatCompletion: %v", err)
	}
	t.Logf("stop accepted on chat completions: %s", truncate(raw))
}

// TestLive_Kronk_StopRejectedOnResponses pins the surviving half: `stop` is
// still a hard 400 on /v1/responses, which is the surface config defaults kronk
// to. It also confirms the §5d error reshape landed — 1.30.3 replaced the flat
// {"code","message"} body with the OpenAI-style {"error":{message,type,code}}
// envelope, so Code/Type should now survive into the typed error instead of
// being lost.
func TestLive_Kronk_StopRejectedOnResponses(t *testing.T) {
	p, model := liveProvider(t)
	body := fmt.Sprintf(`{"model":%q,"max_output_tokens":400,"stop":["\n"],`+
		`"input":"Say hello."}`, model)

	raw, err := p.Response(liveCtx(t), []byte(body))
	if err == nil {
		t.Errorf("`stop` was ACCEPTED on /v1/responses — the operator guide says it is a "+
			"hard 400 there; update it. body=%s", truncate(raw))
		return
	}
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("want a typed *UpstreamError, got %T: %v", err, err)
	}
	if uerr.Status != 400 {
		t.Errorf("status = %d, want 400", uerr.Status)
	}
	t.Logf("status=%d code=%q type=%q message=%q", uerr.Status, uerr.Code, uerr.Type, truncateStr(uerr.Message))
	if uerr.Code == "" {
		t.Errorf("error.code is empty — 1.30.3's OpenAI-shaped error envelope should carry it. " +
			"A flat {\"code\",\"message\"} body means the §5d reshape regressed")
	}
}

// TestLive_Kronk_WeightsIntegrityMatchesHuggingFace closes the loop the unit
// tests can only assert against fixtures: a real Kronk's attested digest,
// checked against what HuggingFace really publishes for the repo Kronk's own
// models-directory layout names.
//
// It reaches the PUBLIC HuggingFace API rather than only localhost, so it is
// doubly unfit for CI and doubly worth running by hand after touching either
// side.
//
// The property being watched is not "matched" — a locally requantized model
// legitimately mismatches — but that the FILENAMES diverge while the digests
// agree. That is what the whole comparison rests on, and it is what a
// well-meaning refactor toward a name-keyed lookup would silently break.
func TestLive_Kronk_WeightsIntegrityMatchesHuggingFace(t *testing.T) {
	p, _ := liveProvider(t)
	ctx := liveCtx(t)

	report, err := p.WeightsIntegrity(ctx)
	if err != nil {
		t.Skipf("integrity surface unreachable (expected unless KRONK_AUTHORIZATION_MODE=open): %v", err)
	}
	if len(report) == 0 {
		t.Skip("no models reported")
	}
	discovered, err := p.DiscoveredModels(ctx)
	if err != nil {
		t.Fatalf("discovery: %v", err)
	}

	hub := hfhub.New(hfhub.DefaultBaseURL, nil)
	checked, renamed := 0, 0
	for id, integrity := range report {
		source := discovered[id].Source
		t.Logf("%s: digest=%s verified=%v split=%v artifact=%q source=%q",
			id, integrity.Digest, integrity.Verified, integrity.Split, integrity.Filename, source)
		if integrity.Split || integrity.Digest == "" || source == "" {
			continue
		}
		repo, _ := strings.CutPrefix(source, "hf:")
		repo, revision, _ := strings.Cut(repo, "@")
		if revision == "" {
			revision = hfhub.DefaultRevision
		}
		verdict, path := hub.PublishedDigest(ctx, repo, revision, integrity.Digest)
		checked++
		switch verdict {
		case hfhub.VerdictMatched:
			t.Logf("  matched: %s publishes it as %q", repo, path)
			if path != integrity.Filename {
				renamed++
			}
		case hfhub.VerdictMismatch:
			t.Logf("  MISMATCH: %s does not publish %s (expected for a local requant/repack)",
				repo, integrity.Digest)
		default:
			t.Logf("  unchecked: %s could not be read conclusively", repo)
		}
	}
	if checked == 0 {
		t.Skip("no model had both an attested digest and a source pointer")
	}
	if renamed == 0 {
		t.Log("NOTE: every matched artifact happened to keep its published name here, so " +
			"this run would NOT have caught a filename-keyed regression")
	}
}

func truncate(b []byte) string { return truncateStr(string(b)) }

func truncateStr(s string) string {
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
