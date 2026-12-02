/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"image"
	"image/png"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
	"github.com/TxnLab/zs-node/internal/tools/imageedit"
	"github.com/TxnLab/zs-node/internal/tools/imagegen"
)

func bptr(b bool) *bool { return &b }

const genFactor = 50000

// countingGenProvider returns a fakeImageProvider (declared in
// image_handler_test.go) whose ImageGeneration returns resp/err and bumps
// *calls on each invocation.
func countingGenProvider(resp []byte, err error, calls *int32) *fakeImageProvider {
	return &fakeImageProvider{
		gen: func(context.Context, []byte) ([]byte, error) {
			atomic.AddInt32(calls, 1)
			return resp, err
		},
	}
}

// newImageToolServer builds a tool-loop server whose gpt-test chat model
// offers zs_image_generation bound to image model "sdxl", backed by the
// given fake image provider.
func newImageToolServer(t *testing.T, prov llm.ImageProvider) *Server {
	t.Helper()
	reg := tools.NewRegistry()
	reg.Register(imagegen.New(imagegen.Config{}))
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	srv.imageProvider = prov
	m := srv.cfg.Zs.Models["gpt-test"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(float64(genFactor) / 1_000_000), MaxN: 4},
	}
	srv.cfg.Zs.Models["gpt-test"] = m
	return srv
}

func genCall() prototools.ToolCall {
	return prototools.ToolCall{ID: "c", Name: "zs_image_generation", Arguments: `{"prompt":"a cat"}`}
}

// TestExecuteHayaiCalls_ImageProgressForwarded asserts the in-flight
// progress side-channel is wired end to end: executeBuiltinCalls attaches the
// per-call sink to the provider's context (llm.WithImageProgress), the
// provider surfaces it via llm.ImageProgressFromContext, and each callback
// reaches the loop's emitter tagged with the correct call index.
func TestExecuteHayaiCalls_ImageProgressForwarded(t *testing.T) {
	prov := &fakeImageProvider{
		gen: func(ctx context.Context, _ []byte) ([]byte, error) {
			// Backend reports sampling progress + a preview mid-render, exactly
			// as the comfyui provider does from ComfyUI's WS frames.
			if sink := llm.ImageProgressFromContext(ctx); sink != nil {
				if sink.OnProgress != nil {
					sink.OnProgress("KSampler", 5, 20)
					sink.OnProgress("KSampler", 20, 20)
				}
				if sink.OnPreview != nil {
					sink.OnPreview("image/jpeg", []byte{0xff, 0xd8, 0xff})
				}
			}
			return []byte(`{"data":[{"b64_json":"QUJD"}]}`), nil
		},
	}
	srv := newImageToolServer(t, prov)
	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 2},
		imageBudgetRemaining: 2,
		ticketID:             "t",
	}

	type upd struct {
		idx        int
		node       string
		value, max int
	}
	var got []upd
	var previews []struct {
		idx  int
		mime string
		n    int
	}
	emit := &imageStreamEmitter{
		progress: func(callIndex int, node string, value, max int) {
			got = append(got, upd{callIndex, node, value, max})
		},
		partial: func(callIndex int, mime string, data []byte) {
			previews = append(previews, struct {
				idx  int
				mime string
				n    int
			}{callIndex, mime, len(data)})
		},
	}

	srv.executeBuiltinCalls(context.Background(), rc, 0, []prototools.ToolCall{genCall()}, emit, nil)

	want := []upd{{0, "KSampler", 5, 20}, {0, "KSampler", 20, 20}}
	if len(got) != len(want) {
		t.Fatalf("progress updates = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("update %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(previews) != 1 || previews[0].idx != 0 || previews[0].mime != "image/jpeg" || previews[0].n != 3 {
		t.Errorf("preview updates = %+v, want one {idx:0, image/jpeg, 3 bytes}", previews)
	}

	// A nil emitter must leave the provider's context sink nil (dedicated
	// route / non-streaming path) — no callback, no panic.
	sawSink := false
	prov.gen = func(ctx context.Context, _ []byte) ([]byte, error) {
		sawSink = llm.ImageProgressFromContext(ctx) != nil
		return []byte(`{"data":[{"b64_json":"QUJD"}]}`), nil
	}
	rc.imageBudgetRemaining = 1
	srv.executeBuiltinCalls(context.Background(), rc, 1, []prototools.ToolCall{genCall()}, nil, nil)
	if sawSink {
		t.Error("expected nil progress sink in context when emitter is nil")
	}
}

func TestExecuteHayaiCalls_ImageBudgetDecrements(t *testing.T) {
	var calls int32
	prov := countingGenProvider([]byte(`{"data":[{"b64_json":"QUJD"}]}`), nil, &calls)
	srv := newImageToolServer(t, prov)
	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 2},
		imageBudgetRemaining: 2,
		ticketID:             "t",
	}

	// 1st iteration: produces 1 image, budget 2 → 1.
	results, _, attachments, stats := srv.executeBuiltinCalls(context.Background(), rc, 0, []prototools.ToolCall{genCall()}, nil, nil)
	if len(attachments) != 1 || len(attachments[0]) != 1 || attachments[0][0].B64 != "QUJD" {
		t.Fatalf("attachments = %+v", attachments)
	}
	if !strings.Contains(results[0].Content, "completed") {
		t.Errorf("result content = %q", results[0].Content)
	}
	if rc.imageBudgetRemaining != 1 {
		t.Errorf("budget after 1 = %d, want 1", rc.imageBudgetRemaining)
	}
	if stats.imagesUsed != 1 {
		t.Errorf("imagesUsed = %d, want 1", stats.imagesUsed)
	}

	// 2nd iteration: produces 1, budget 1 → 0.
	srv.executeBuiltinCalls(context.Background(), rc, 1, []prototools.ToolCall{genCall()}, nil, nil)
	if rc.imageBudgetRemaining != 0 {
		t.Errorf("budget after 2 = %d, want 0", rc.imageBudgetRemaining)
	}

	// 3rd iteration: budget exhausted → graceful error, no dispatch.
	callsBefore := atomic.LoadInt32(&calls)
	results, _, attachments, stats = srv.executeBuiltinCalls(context.Background(), rc, 2, []prototools.ToolCall{genCall()}, nil, nil)
	if atomic.LoadInt32(&calls) != callsBefore {
		t.Errorf("provider was dispatched despite exhausted budget (calls %d → %d)", callsBefore, atomic.LoadInt32(&calls))
	}
	if len(attachments[0]) != 0 {
		t.Errorf("expected no images on exhausted budget, got %d", len(attachments[0]))
	}
	if !strings.Contains(results[0].Content, "budget exhausted") {
		t.Errorf("result content = %q, want budget exhausted", results[0].Content)
	}
	if stats.imagesUsed != 0 {
		t.Errorf("imagesUsed on exhausted = %d, want 0", stats.imagesUsed)
	}
	if atomic.LoadInt32(&calls) != 2 {
		t.Errorf("total provider dispatches = %d, want 2", atomic.LoadInt32(&calls))
	}
}

// newImageToolRateServer mirrors newImageToolServer but prices the gen tool on
// the microUSDC rate basis ($0.04 / 1024²-standard image → 40000 µUSDC) with a
// 1024²/medium cap (the only billing basis).
func newImageToolRateServer(t *testing.T, prov llm.ImageProvider) *Server {
	t.Helper()
	reg := tools.NewRegistry()
	reg.Register(imagegen.New(imagegen.Config{}))
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	srv.imageProvider = prov
	m := srv.cfg.Zs.Models["gpt-test"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{
			Enabled:    bptr(true),
			Model:      "sdxl",
			Rate:       config.Rate(0.04),
			MaxSize:    "1024x1024",
			MaxQuality: "medium",
			MaxN:       4,
		},
	}
	srv.cfg.Zs.Models["gpt-test"] = m
	return srv
}

// TestExecuteHayaiCalls_ImageToolRateBilling asserts the rate-basis tool bills
// each produced image at its CLAMPED size/quality directly in microUSDC (on the
// request context, not as synthetic tokens), and that an over-cap request is
// clamped so it bills at the cap — never above the reserved ceiling.
func TestExecuteHayaiCalls_ImageToolRateBilling(t *testing.T) {
	canned := []byte(`{"data":[{"b64_json":"QUJD"}]}`)
	prov := &fakeImageProvider{gen: func(ctx context.Context, req []byte) ([]byte, error) { return canned, nil }}
	srv := newImageToolRateServer(t, prov)

	call := func(size string) prototools.ToolCall {
		args := `{"prompt":"a cat"}`
		if size != "" {
			args = `{"prompt":"a cat","size":"` + size + `"}`
		}
		return prototools.ToolCall{ID: "c", Name: "zs_image_generation", Arguments: args}
	}

	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 4},
		imageBudgetRemaining: 4,
		ticketID:             "t",
	}

	// No size → 1024²-standard reference → $0.04 = 40000 µUSDC.
	srv.executeBuiltinCalls(context.Background(), rc, 0, []prototools.ToolCall{call("")}, nil, nil)
	if rc.imageMicroUSDC != 40000 || rc.imageRateImages != 1 {
		t.Fatalf("after default: imageMicroUSDC=%d imageRateImages=%d; want 40000, 1", rc.imageMicroUSDC, rc.imageRateImages)
	}

	// 512² (under cap) → quarter area → 10000 µUSDC (size-aware).
	srv.executeBuiltinCalls(context.Background(), rc, 1, []prototools.ToolCall{call("512x512")}, nil, nil)
	if rc.imageMicroUSDC != 50000 {
		t.Errorf("after 512²: imageMicroUSDC=%d; want 50000 (40000+10000)", rc.imageMicroUSDC)
	}

	// 2048² (over the 1024² cap) → CLAMPED to the cap → 40000, not 160000.
	results, _, _, _ := srv.executeBuiltinCalls(context.Background(), rc, 2, []prototools.ToolCall{call("2048x2048")}, nil, nil)
	if rc.imageMicroUSDC != 90000 {
		t.Errorf("after over-cap 2048²: imageMicroUSDC=%d; want 90000 (50000+40000 capped)", rc.imageMicroUSDC)
	}
	if rc.imageRateImages != 3 {
		t.Errorf("imageRateImages=%d; want 3", rc.imageRateImages)
	}
	// The clamp is surfaced to the model in the tool result so it doesn't claim
	// a 2048² image it didn't get.
	if !strings.Contains(results[0].Content, "size_note") || !strings.Contains(results[0].Content, "1024x1024") {
		t.Errorf("over-cap result missing clamp note: %q", results[0].Content)
	}
}

func TestExecuteHayaiCalls_ImageToolUnboundModel(t *testing.T) {
	// A request admitted under a model that doesn't offer the image tool
	// (no binding) returns a graceful error rather than dispatching.
	var calls int32
	prov := countingGenProvider([]byte(`{"data":[{"b64_json":"QUJD"}]}`), nil, &calls)
	srv := newImageToolServer(t, prov)
	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "no-tools-model", ImageToolBudget: 4},
		imageBudgetRemaining: 4,
		ticketID:             "t",
	}
	results, _, attachments, _ := srv.executeBuiltinCalls(context.Background(), rc, 0, []prototools.ToolCall{genCall()}, nil, nil)
	if atomic.LoadInt32(&calls) != 0 {
		t.Errorf("provider dispatched for an unbound model")
	}
	if len(attachments[0]) != 0 {
		t.Errorf("expected no images for unbound model")
	}
	if !strings.Contains(results[0].Content, "does not offer") {
		t.Errorf("result content = %q", results[0].Content)
	}
}

// TestToolLoop_Responses_NonStream_ClampsFedBackImages exercises the real
// /v1/responses tool loop end-to-end: a vision chat model with two user
// uploads calls zs_image_generation; the produced image is fed back, which
// would push the prompt to three images. With context.max_input_images: 2 the
// node trims the oldest upload so the body re-sent to the upstream carries
// exactly two — the guard against the vLLM "At most N image(s)…" 400.
func TestToolLoop_Responses_NonStream_ClampsFedBackImages(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(imagegen.New(imagegen.Config{}))

	// Iteration 0: model calls the image tool. Iteration 1: it settles.
	first := []byte(`{"status":"completed","output":[{"id":"i1","type":"function_call","call_id":"call_1","name":"zs_image_generation","arguments":"{\"prompt\":\"a cat\"}"}],"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}}`)
	final := []byte(`{"status":"completed","output":[{"id":"i2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":30,"output_tokens":20,"total_tokens":50}}`)
	chat := &scriptedProvider{respondResps: [][]byte{first, final}}
	srv := newToolLoopServer(t, chat, reg)

	var imgCalls int32
	srv.imageProvider = countingGenProvider([]byte(`{"data":[{"b64_json":"QUJD"}]}`), nil, &imgCalls)

	// gpt-test: vision (images feed back) + image-gen bound + per-prompt cap 2.
	m := srv.cfg.Zs.Models["gpt-test"]
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(float64(genFactor) / 1_000_000), MaxN: 4},
	}
	m.Context = &config.ModelContextConfig{InputModalities: []string{"text", "image"}, MaxInputImages: 2}
	srv.cfg.Zs.Models["gpt-test"] = m

	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 2},
		imageBudgetRemaining: 2,
		ticketID:             "t",
		body: []byte(`{"model":"gpt-test","input":[{"type":"message","role":"user","content":[` +
			`{"type":"input_text","text":"make a third"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"auto"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,BBBB","detail":"auto"}]}],"tools":[{"type":"zs_image_generation"}]}`),
	}

	if _, _, _, err := srv.runToolLoopResponsesNonStream(context.Background(), rc); err != nil {
		t.Fatalf("loop: %v", err)
	}
	if chat.respondCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", chat.respondCalls)
	}
	// The second upstream call carries the fed-back image. 2 uploads + 1
	// produced = 3 ⇒ oldest (AAAA) dropped, leaving exactly 2.
	second := string(chat.lastRespBodies[1])
	if n := strings.Count(second, `"input_image"`); n != 2 {
		t.Fatalf("second body input_image count = %d, want 2 (clamped):\n%s", n, second)
	}
	if !strings.Contains(second, "base64,QUJD") {
		t.Errorf("produced image missing from fed-back body:\n%s", second)
	}
	if !strings.Contains(second, "base64,BBBB") {
		t.Errorf("newest upload missing:\n%s", second)
	}
	if strings.Contains(second, "base64,AAAA") {
		t.Errorf("oldest upload should have been dropped:\n%s", second)
	}
}

// TestImageLimitFromErr pins the detection of a vision upstream's per-prompt
// image-cap rejection: a 400 whose message names the cap yields (N, true);
// anything else falls through to normal error handling.
func TestImageLimitFromErr(t *testing.T) {
	cases := []struct {
		name      string
		err       error
		wantLimit int
		wantOK    bool
	}{
		{"vllm 400 cap 2", &llm.UpstreamError{Status: 400, Message: "At most 2 image(s) may be provided in one prompt."}, 2, true},
		{"cap 1", &llm.UpstreamError{Status: 400, Message: "At most 1 image(s) may be provided in one prompt."}, 1, true},
		{"case-insensitive wording drift", &llm.UpstreamError{Status: 400, Message: "at most 4 images allowed per request"}, 4, true},
		{"non-400 ignored", &llm.UpstreamError{Status: 500, Message: "At most 2 image(s)"}, 0, false},
		{"unrelated 400", &llm.UpstreamError{Status: 400, Message: "context_length_exceeded"}, 0, false},
		{"not an upstream error", context.Canceled, 0, false},
		{"nil", nil, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			limit, ok := imageLimitFromErr(tc.err)
			if ok != tc.wantOK || limit != tc.wantLimit {
				t.Errorf("imageLimitFromErr = (%d,%v), want (%d,%v)", limit, ok, tc.wantLimit, tc.wantOK)
			}
		})
	}
}

// TestToolLoop_Responses_NonStream_AutoClampsOnUpstreamLimitError is the
// zero-config backstop: a vision model with NO context.max_input_images still
// recovers from the vLLM "At most N image(s)…" 400 by learning N from the
// error, clamping the body to N, and retrying once.
func TestToolLoop_Responses_NonStream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	final := []byte(`{"status":"completed","output":[{"id":"i2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`)
	limitErr := &llm.UpstreamError{Status: 400, Message: "At most 2 image(s) may be provided in one prompt."}
	// First Response call errors (over limit); the retry (idx 1) succeeds.
	prov := &scriptedProvider{
		respondResps: [][]byte{[]byte(`{}`), final},
		respondErrs:  []error{limitErr},
	}
	srv := newToolLoopServer(t, prov, tools.NewRegistry())

	// Vision model, but NO max_input_images configured — the backstop is the
	// only thing that can save the request.
	m := srv.cfg.Zs.Models["gpt-test"]
	m.Context = &config.ModelContextConfig{InputModalities: []string{"text", "image"}}
	srv.cfg.Zs.Models["gpt-test"] = m

	rc := &requestContext{
		admitted: &ConsumedTicket{Model: "gpt-test"},
		ticketID: "t",
		body: []byte(`{"model":"gpt-test","input":[{"type":"message","role":"user","content":[` +
			`{"type":"input_text","text":"compare these"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"auto"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,BBBB","detail":"auto"},` +
			`{"type":"input_image","image_url":"data:image/png;base64,CCCC","detail":"auto"}]}]}`),
	}
	if _, _, _, err := srv.runToolLoopResponsesNonStream(context.Background(), rc); err != nil {
		t.Fatalf("loop returned error instead of auto-recovering: %v", err)
	}
	if prov.respondCalls != 2 {
		t.Fatalf("expected a retry (2 upstream calls), got %d", prov.respondCalls)
	}
	// First call carried the over-limit body (3 images).
	if n := strings.Count(string(prov.lastRespBodies[0]), `"input_image"`); n != 3 {
		t.Fatalf("first call should carry 3 images, got %d", n)
	}
	// Retry was clamped to the learned cap of 2 (oldest dropped).
	retry := string(prov.lastRespBodies[1])
	if n := strings.Count(retry, `"input_image"`); n != 2 {
		t.Fatalf("retry should be clamped to 2 images, got %d:\n%s", n, retry)
	}
	if strings.Contains(retry, "AAAA") {
		t.Errorf("oldest image should be dropped on retry:\n%s", retry)
	}
	if !strings.Contains(retry, "BBBB") || !strings.Contains(retry, "CCCC") {
		t.Errorf("two newest images should be kept on retry:\n%s", retry)
	}
}

// TestToolLoop_Responses_Stream_AutoClampsOnUpstreamLimitError is the streaming
// counterpart: the first upstream stream call is rejected pre-emit with the
// image-limit 400, and the loop redoes the iteration once with a body clamped
// to the learned cap.
func TestToolLoop_Responses_Stream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	// A benign tool just to route into the streaming tool loop; never called.
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})

	limitErr := &llm.UpstreamError{Status: 400, Message: "At most 2 image(s) may be provided in one prompt."}
	retryFrames := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	// First stream call errors pre-emit; the retry (idx 1) streams the answer.
	prov := &scriptedProvider{
		respStreamResps: [][][]byte{nil, retryFrames},
		respStreamErrs:  []error{limitErr},
	}
	srv := newToolLoopServer(t, prov, reg)

	m := srv.cfg.Zs.Models["gpt-test"]
	m.Context = &config.ModelContextConfig{InputModalities: []string{"text", "image"}}
	srv.cfg.Zs.Models["gpt-test"] = m

	body := `{"model":"gpt-test","stream":true,"tools":[{"type":"zs_web_search"}],"input":[{"type":"message","role":"user","content":[` +
		`{"type":"input_text","text":"compare"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"auto"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,BBBB","detail":"auto"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,CCCC","detail":"auto"}]}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))
	if !strings.Contains(out, `"ok"`) {
		t.Fatalf("expected final content after retry; got:\n%s", out)
	}
	if prov.respStreamCalls != 2 {
		t.Fatalf("expected a retry (2 stream calls), got %d", prov.respStreamCalls)
	}
	if n := strings.Count(string(prov.lastRespBodies[0]), `"input_image"`); n != 3 {
		t.Fatalf("first stream call should carry 3 images, got %d", n)
	}
	retry := string(prov.lastRespBodies[1])
	if n := strings.Count(retry, `"input_image"`); n != 2 {
		t.Fatalf("retry stream call should be clamped to 2 images, got %d:\n%s", n, retry)
	}
	if strings.Contains(retry, "AAAA") {
		t.Errorf("oldest image should be dropped on retry:\n%s", retry)
	}
}

// chatImageBody builds a /v1/chat/completions body carrying three image_url
// parts (AAAA oldest → CCCC newest) plus a text sibling, with the given extra
// top-level fields (e.g. `"stream":true` and/or a tools[] entry) spliced in.
func chatImageBody(extra string) string {
	return `{"model":"gpt-test",` + extra + `"messages":[{"role":"user","content":[` +
		`{"type":"text","text":"compare these"},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,BBBB"}},` +
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,CCCC"}}]}]}`
}

// assertChatClampRetry checks that exactly two upstream calls were made, the
// first carried all three images and the second was clamped to two (oldest
// AAAA dropped, newer BBBB/CCCC kept).
func assertChatClampRetry(t *testing.T, first, retry string) {
	t.Helper()
	if n := strings.Count(first, `"type":"image_url"`); n != 3 {
		t.Fatalf("first call should carry 3 images, got %d:\n%s", n, first)
	}
	if n := strings.Count(retry, `"type":"image_url"`); n != 2 {
		t.Fatalf("retry should be clamped to 2 images, got %d:\n%s", n, retry)
	}
	if strings.Contains(retry, "AAAA") {
		t.Errorf("oldest image should be dropped on retry:\n%s", retry)
	}
	if !strings.Contains(retry, "BBBB") || !strings.Contains(retry, "CCCC") {
		t.Errorf("two newest images should be kept on retry:\n%s", retry)
	}
}

// imageLimitUpstreamErr is the vLLM limit_mm_per_prompt rejection (endpoint-
// agnostic) the auto-clamp backstop learns N from.
func imageLimitUpstreamErr() *llm.UpstreamError {
	return &llm.UpstreamError{Status: 400, Message: "At most 2 image(s) may be provided in one prompt."}
}

// chatStreamAnswerFrames is a minimal successful chat SSE iteration ("ok" +
// stop + usage + [DONE]) served on the clamped retry.
var chatStreamAnswerFrames = [][]byte{
	[]byte(`{"choices":[{"index":0,"delta":{"content":"ok"}}]}`),
	[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
	[]byte(`{"choices":[],"usage":{"prompt_tokens":2,"completion_tokens":1,"total_tokens":3}}`),
	[]byte(`[DONE]`),
}

// TestPlainChat_NonStream_AutoClampsOnUpstreamLimitError covers the plain (no
// builtin-tools) /v1/chat/completions non-stream path: the first upstream call
// is rejected with the image-limit 400 and providerCallClamped clamps to the
// learned cap and retries once. No max_input_images configured — the zero-config
// backstop is the only recovery.
func TestPlainChat_NonStream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	finalChat := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	prov := &scriptedProvider{
		chatResps: [][]byte{nil, finalChat},
		chatErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, tools.NewRegistry())

	resp := sendChat(t, srv, chatImageBody(""))
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, readAll(t, resp.Body))
	}
	if prov.chatCalls != 2 {
		t.Fatalf("expected a retry (2 upstream calls), got %d", prov.chatCalls)
	}
	assertChatClampRetry(t, string(prov.lastChatBodies[0]), string(prov.lastChatBodies[1]))
}

// TestPlainChat_Stream_AutoClampsOnUpstreamLimitError is the streaming
// counterpart: the first stream call is rejected pre-emit (started stays false)
// and runStream redoes the stream once with a clamped body.
func TestPlainChat_Stream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	prov := &scriptedProvider{
		chatStreamResps: [][][]byte{nil, chatStreamAnswerFrames},
		chatStreamErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, tools.NewRegistry())

	r := sendChat(t, srv, chatImageBody(`"stream":true,`))
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if out := string(readAll(t, r.Body)); !strings.Contains(out, `"ok"`) {
		t.Fatalf("expected final content after retry; got:\n%s", out)
	}
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected a retry (2 stream calls), got %d", prov.chatStreamCalls)
	}
	assertChatClampRetry(t, string(prov.lastChatBodies[0]), string(prov.lastChatBodies[1]))
}

// TestToolLoop_Chat_NonStream_AutoClampsOnUpstreamLimitError covers the chat
// builtin-tool loop non-stream path (runToolLoopChatNonStream): the reactive
// backstop clamps and retries the ChatCompletion call inline.
func TestToolLoop_Chat_NonStream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})

	finalChat := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`)
	prov := &scriptedProvider{
		chatResps: [][]byte{nil, finalChat},
		chatErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, reg)

	resp := sendChat(t, srv, chatImageBody(`"tools":[{"type":"zs_web_search"}],`))
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, readAll(t, resp.Body))
	}
	if prov.chatCalls != 2 {
		t.Fatalf("expected a retry (2 upstream calls), got %d", prov.chatCalls)
	}
	assertChatClampRetry(t, string(prov.lastChatBodies[0]), string(prov.lastChatBodies[1]))
}

// TestToolLoop_Chat_Stream_AutoClampsOnUpstreamLimitError is the streaming
// chat-tool-loop counterpart (runStreamWithTools): the first iteration is
// rejected pre-emit (!finished.live) so the loop redoes it once clamped.
func TestToolLoop_Chat_Stream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})

	prov := &scriptedProvider{
		chatStreamResps: [][][]byte{nil, chatStreamAnswerFrames},
		chatStreamErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, reg)

	r := sendChat(t, srv, chatImageBody(`"stream":true,"tools":[{"type":"zs_web_search"}],`))
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if out := string(readAll(t, r.Body)); !strings.Contains(out, `"ok"`) {
		t.Fatalf("expected final content after retry; got:\n%s", out)
	}
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected a retry (2 stream calls), got %d", prov.chatStreamCalls)
	}
	assertChatClampRetry(t, string(prov.lastChatBodies[0]), string(prov.lastChatBodies[1]))
}

// responsesImageBody builds a /v1/responses body carrying three input_image
// parts (AAAA oldest → CCCC newest) plus a text sibling, with the given extra
// top-level fields spliced in.
func responsesImageBody(extra string) string {
	return `{"model":"gpt-test",` + extra + `"input":[{"type":"message","role":"user","content":[` +
		`{"type":"input_text","text":"compare these"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"auto"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,BBBB","detail":"auto"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,CCCC","detail":"auto"}]}]}`
}

// assertResponsesClampRetry is the /v1/responses counterpart of
// assertChatClampRetry (input_image parts rather than image_url).
func assertResponsesClampRetry(t *testing.T, first, retry string) {
	t.Helper()
	if n := strings.Count(first, `"input_image"`); n != 3 {
		t.Fatalf("first call should carry 3 images, got %d:\n%s", n, first)
	}
	if n := strings.Count(retry, `"input_image"`); n != 2 {
		t.Fatalf("retry should be clamped to 2 images, got %d:\n%s", n, retry)
	}
	if strings.Contains(retry, "AAAA") {
		t.Errorf("oldest image should be dropped on retry:\n%s", retry)
	}
	if !strings.Contains(retry, "BBBB") || !strings.Contains(retry, "CCCC") {
		t.Errorf("two newest images should be kept on retry:\n%s", retry)
	}
}

// TestPlainResponses_NonStream_AutoClampsOnUpstreamLimitError covers the plain
// (no builtin-tools) /v1/responses non-stream path. This is genuinely new
// behavior: before, this path called Response with rc.body and had no clamp or
// backstop; now it goes through providerCallClamped. Closes the coverage
// asymmetry with the Chat plain path.
func TestPlainResponses_NonStream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	final := []byte(`{"status":"completed","output":[{"id":"i2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}`)
	prov := &scriptedProvider{
		respondResps: [][]byte{nil, final},
		respondErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, tools.NewRegistry())

	r := sendResponses(t, srv, responsesImageBody(""))
	if r.StatusCode != 200 {
		t.Fatalf("status = %d, body = %s", r.StatusCode, readAll(t, r.Body))
	}
	if prov.respondCalls != 2 {
		t.Fatalf("expected a retry (2 upstream calls), got %d", prov.respondCalls)
	}
	assertResponsesClampRetry(t, string(prov.lastRespBodies[0]), string(prov.lastRespBodies[1]))
}

// TestPlainResponses_Stream_AutoClampsOnUpstreamLimitError is the streaming
// counterpart on the plain /v1/responses path (the generalized runStream
// backstop).
func TestPlainResponses_Stream_AutoClampsOnUpstreamLimitError(t *testing.T) {
	retryFrames := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	prov := &scriptedProvider{
		respStreamResps: [][][]byte{nil, retryFrames},
		respStreamErrs:  []error{imageLimitUpstreamErr()},
	}
	srv := newToolLoopServer(t, prov, tools.NewRegistry())

	r := sendResponses(t, srv, responsesImageBody(`"stream":true,`))
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if out := string(readAll(t, r.Body)); !strings.Contains(out, `"ok"`) {
		t.Fatalf("expected final content after retry; got:\n%s", out)
	}
	if prov.respStreamCalls != 2 {
		t.Fatalf("expected a retry (2 stream calls), got %d", prov.respStreamCalls)
	}
	assertResponsesClampRetry(t, string(prov.lastRespBodies[0]), string(prov.lastRespBodies[1]))
}

// pngOfSize returns a real PNG at the given dimensions, base64'd for an
// OpenAI-shaped image response. Billing measures the delivered bytes, so a
// test asserting the charge needs decodable images with known dimensions.
func pngOfSize(t *testing.T, w, h int) string {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes())
}

// TestExecuteHayaiCalls_BillsDeliveredNotRequested is the regression for the
// mischarge that motivated measured billing: an operator pinned to the 2k tier
// (default_size = max_size = 2048x2048) whose backend renders 1024² anyway.
//
// That was the live xAI edit path — buildXAIEditJSON dropped the size, so xAI
// rendered its 1k default while the node billed the resolved 2048² at 4×. The
// charge must follow the pixels that actually arrived, in BOTH directions:
// under-delivery bills less, and an over-delivery past the cap still bills the
// cap (never above the reserved ceiling).
func TestExecuteHayaiCalls_BillsDeliveredNotRequested(t *testing.T) {
	// $0.015 per 1024²-standard image → 15000 µUSDC, pinned to the 2k tier.
	const rate = 0.015
	newSrv := func(delivered string) *Server {
		reg := tools.NewRegistry()
		reg.Register(imagegen.New(imagegen.Config{}))
		srv := newToolLoopServer(t, &scriptedProvider{}, reg)
		srv.imageProvider = &fakeImageProvider{
			gen: func(context.Context, []byte) ([]byte, error) {
				return []byte(`{"data":[{"b64_json":"` + delivered + `"}]}`), nil
			},
		}
		m := srv.cfg.Zs.Models["gpt-test"]
		m.ImageTools = &config.ImageToolsConfig{
			Generation: &config.ImageToolConfig{
				Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(rate),
				DefaultSize: "2048x2048", MaxSize: "2048x2048",
				MaxQuality: "medium", MaxN: 4,
			},
		}
		srv.cfg.Zs.Models["gpt-test"] = m
		return srv
	}

	cases := []struct {
		name      string
		delivered string
		want      uint64
	}{
		// The bug: operator pinned to 2k, backend rendered 1k. Billing the
		// resolved 2048² charged 60000 for a 15000 image.
		{"backend renders 1k despite a 2k pin", "1024x1024", 15_000},
		// The backend honored the pin.
		{"backend honors the 2k pin", "2048x2048", 60_000},
		// xAI's 16:9 2k tier is 2816x1584 = 4.46 MP, ABOVE the 2048² (4.19 MP)
		// cap — shrunk to the cap's area keeping 16:9 (2688x1536 = 4.13 MP), so
		// it bills under the 60000 the square cap would, never past the reserve.
		{"over-cap delivery clamps to the cap area", "2816x1584", 59_063},
		// xAI's 16:9 1k tier is smaller than the 1024² reference.
		{"wide 1k tier bills its real area", "1280x720", 13_184},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, h, _ := strings.Cut(tc.delivered, "x")
			wi, _ := strconv.Atoi(w)
			hi, _ := strconv.Atoi(h)
			srv := newSrv(pngOfSize(t, wi, hi))
			rc := &requestContext{
				admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 4},
				imageBudgetRemaining: 4,
				ticketID:             "t",
			}
			srv.executeBuiltinCalls(context.Background(), rc, 0,
				[]prototools.ToolCall{{ID: "c", Name: "zs_image_generation", Arguments: `{"prompt":"a cat"}`}}, nil, nil)
			if rc.imageMicroUSDC != tc.want {
				t.Errorf("imageMicroUSDC = %d, want %d (delivered %s)", rc.imageMicroUSDC, tc.want, tc.delivered)
			}
			if rc.imageRateImages != 1 {
				t.Errorf("imageRateImages = %d, want 1", rc.imageRateImages)
			}
		})
	}
}

// TestExecuteHayaiCalls_EditToolBillsDelivered is the edit-tool sibling of
// TestExecuteHayaiCalls_BillsDeliveredNotRequested. It exists separately
// because zs_image_edit is the path the whole measured-billing change was
// motivated by — xAI's edit endpoint was the one dropping the size — and a
// generation-only test leaves `imageedit.ExecuteImage` free to report the
// resolved size instead of the delivered one without any test noticing.
func TestExecuteHayaiCalls_EditToolBillsDelivered(t *testing.T) {
	const rate = 0.015 // 15000 µUSDC per 1024²-standard image
	newSrv := func(delivered string) *Server {
		reg := tools.NewRegistry()
		reg.Register(imageedit.New(imageedit.Config{}))
		srv := newToolLoopServer(t, &scriptedProvider{}, reg)
		srv.imageProvider = &fakeImageProvider{
			edit: func(context.Context, llm.ImageEditRequest) ([]byte, error) {
				return []byte(`{"data":[{"b64_json":"` + delivered + `"}]}`), nil
			},
		}
		m := srv.cfg.Zs.Models["gpt-test"]
		m.ImageTools = &config.ImageToolsConfig{
			Edit: &config.ImageToolConfig{
				Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(rate),
				DefaultSize: "2048x2048", MaxSize: "2048x2048", MaxN: 4,
				IsEdit: true,
			},
		}
		srv.cfg.Zs.Models["gpt-test"] = m
		return srv
	}

	cases := []struct {
		name      string
		delivered string
		want      uint64
	}{
		// The original bug: 2k-pinned operator, backend renders 1k.
		{"backend renders 1k despite a 2k pin", "1024x1024", 15_000},
		{"backend honors the 2k pin", "2048x2048", 60_000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, h, _ := strings.Cut(tc.delivered, "x")
			wi, _ := strconv.Atoi(w)
			hi, _ := strconv.Atoi(h)
			srv := newSrv(pngOfSize(t, wi, hi))
			rc := &requestContext{
				admitted:                 &ConsumedTicket{Model: "gpt-test", ImageEditBudget: 4},
				imageEditBudgetRemaining: 4,
				editSourceImage:          pngOfSize(t, 512, 512),
				ticketID:                 "t",
			}
			srv.executeBuiltinCalls(context.Background(), rc, 0,
				[]prototools.ToolCall{{ID: "c", Name: "zs_image_edit", Arguments: `{"prompt":"make it red"}`}}, nil, nil)
			if rc.imageMicroUSDC != tc.want {
				t.Errorf("imageMicroUSDC = %d, want %d (delivered %s)", rc.imageMicroUSDC, tc.want, tc.delivered)
			}
		})
	}
}

// TestExecuteHayaiCalls_UsesEffectiveMaxN pins the DISPATCH SITE, not just the
// config accessor: tool_loop must pass EffectiveMaxN() into ImageToolDeps.
// Passing the raw MaxN reads 0 as "no clamp" (ClampN disables on 0) rather than
// "inherit the referenced image model's max_n", so the operator's ceiling
// silently disappears — the exact inversion of the documented behavior.
func TestExecuteHayaiCalls_UsesEffectiveMaxN(t *testing.T) {
	var gotN int
	reg := tools.NewRegistry()
	reg.Register(imagegen.New(imagegen.Config{}))
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	srv.imageProvider = &fakeImageProvider{
		gen: func(_ context.Context, req []byte) ([]byte, error) {
			var parsed struct {
				N int `json:"n"`
			}
			_ = json.Unmarshal(req, &parsed)
			gotN = parsed.N
			return cannedImages(context.Background(), req)
		},
	}
	m := srv.cfg.Zs.Models["gpt-test"]
	// The image model caps at 3; the tool leaves max_n unset (0) and so
	// inherits it. InheritedMaxN is normally stamped by Load — set directly
	// here since this server is hand-built.
	m.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{
			Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(0.04),
			MaxSize: "1024x1024", MaxQuality: "medium",
			MaxN: 0, InheritedMaxN: 3,
		},
	}
	srv.cfg.Zs.Models["gpt-test"] = m

	rc := &requestContext{
		admitted:             &ConsumedTicket{Model: "gpt-test", ImageToolBudget: 8},
		imageBudgetRemaining: 8,
		ticketID:             "t",
	}
	srv.executeBuiltinCalls(context.Background(), rc, 0,
		[]prototools.ToolCall{{ID: "c", Name: "zs_image_generation", Arguments: `{"prompt":"x","n":99}`}}, nil, nil)

	if gotN != 3 {
		t.Errorf("provider saw n=%d, want 3 (inherited image-model max_n)", gotN)
	}
}
