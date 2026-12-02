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
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/ticket"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zerosignal/go/wire"

	"os"

	"github.com/TxnLab/zs-node/internal/build"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/favicon"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

// ---------- stubTool + scriptedProvider ----------

type stubTool struct {
	typ       prototools.BuiltinToolType
	content   string
	err       error
	lastArgs  json.RawMessage
	execCount int
}

func (s *stubTool) Type() prototools.BuiltinToolType { return s.typ }
func (s *stubTool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type:        s.typ,
		Name:        string(s.typ),
		Description: "stub",
		Parameters:  json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`),
	}
}
func (s *stubTool) Execute(_ context.Context, args json.RawMessage) (string, error) {
	s.execCount++
	s.lastArgs = args
	return s.content, s.err
}

// scriptedProvider returns a different canned response per call so the
// tool loop can see "tool call → tool result → final answer" rolling
// over multiple iterations. chatResps[i] is served on the i-th
// provider.ChatCompletion invocation; one-past-end returns an error.
type scriptedProvider struct {
	chatResps       [][]byte
	respondResps    [][]byte
	chatStreamResps [][][]byte // per-iteration frame list for streaming tests
	respStreamResps [][][]byte
	// {chat,respond}Errs / {chat,resp}StreamErrs are per-call error overrides:
	// when the i-th entry is non-nil, the i-th ChatCompletion / Response (resp.
	// ChatCompletionStream / ResponseStream) call returns it instead of a canned
	// body/frames. Stream errors are returned BEFORE any frame is emitted,
	// modelling a pre-response upstream rejection (e.g. vLLM's "At most N
	// image(s)…" 400). Used to drive the image-limit auto-clamp backstop on both
	// the Chat and Responses paths.
	chatErrs        []error
	respondErrs     []error
	chatStreamErrs  []error
	respStreamErrs  []error
	chatCalls       int
	respondCalls    int
	chatStreamCalls int
	respStreamCalls int
	lastChatBodies  [][]byte
	lastRespBodies  [][]byte
	// streamErr, when non-nil, is returned immediately by both stream
	// methods BEFORE emitting any frame — simulating an upstream that
	// rejects at the initial POST (the safe pre-emit window). Used to
	// drive the tool-loop's provider-error branch with a typed
	// *llm.UpstreamError.
	streamErr error
}

func (p *scriptedProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	p.lastChatBodies = append(p.lastChatBodies, append([]byte(nil), req...))
	i := p.chatCalls
	p.chatCalls++
	if i < len(p.chatErrs) && p.chatErrs[i] != nil {
		return nil, p.chatErrs[i]
	}
	if i >= len(p.chatResps) {
		return nil, io.ErrUnexpectedEOF
	}
	return p.chatResps[i], nil
}
func (p *scriptedProvider) ChatCompletionStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	p.lastChatBodies = append(p.lastChatBodies, append([]byte(nil), req...))
	i := p.chatStreamCalls
	p.chatStreamCalls++
	if i < len(p.chatStreamErrs) && p.chatStreamErrs[i] != nil {
		return p.chatStreamErrs[i]
	}
	if p.streamErr != nil {
		return p.streamErr
	}
	if i >= len(p.chatStreamResps) {
		return io.ErrUnexpectedEOF
	}
	for _, frame := range p.chatStreamResps[i] {
		if err := emit(frame); err != nil {
			return err
		}
	}
	return nil
}
func (p *scriptedProvider) Response(_ context.Context, req []byte) ([]byte, error) {
	p.lastRespBodies = append(p.lastRespBodies, append([]byte(nil), req...))
	i := p.respondCalls
	p.respondCalls++
	if i < len(p.respondErrs) && p.respondErrs[i] != nil {
		return nil, p.respondErrs[i]
	}
	if i >= len(p.respondResps) {
		return nil, io.ErrUnexpectedEOF
	}
	return p.respondResps[i], nil
}
func (p *scriptedProvider) ResponseStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	p.lastRespBodies = append(p.lastRespBodies, append([]byte(nil), req...))
	i := p.respStreamCalls
	p.respStreamCalls++
	if i < len(p.respStreamErrs) && p.respStreamErrs[i] != nil {
		return p.respStreamErrs[i]
	}
	if p.streamErr != nil {
		return p.streamErr
	}
	if i >= len(p.respStreamResps) {
		return io.ErrUnexpectedEOF
	}
	for _, frame := range p.respStreamResps[i] {
		if err := emit(frame); err != nil {
			return err
		}
	}
	return nil
}
func (p *scriptedProvider) ListModels(_ context.Context) ([]byte, error) { return nil, nil }
func (p *scriptedProvider) GetModel(_ context.Context, _ string) ([]byte, error) {
	return nil, nil
}
func (p *scriptedProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return nil, nil
}

// ---------- harness ----------

func newToolLoopServer(t *testing.T, provider llm.Provider, registry *tools.Registry) *Server {
	t.Helper()
	return newToolLoopServerWithLog(t, provider, registry, slog.NewTextHandler(io.Discard, nil))
}

// newToolLoopServerWithLog builds a tool-loop test server with an admission
// flow wired up so /v1/chat/completions and /v1/responses can be exercised
// via envelope+ticket. logHandler captures slog output for tests that
// assert on log lines.
func newToolLoopServerWithLog(t *testing.T, provider llm.Provider, registry *tools.Registry, logHandler slog.Handler) *Server {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("gen identity: %v", err)
	}
	signingAddr, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OwnerAddr:        ownerAddr,
			SigningAddr:      signingAddr,
			MaxActiveTickets: 4,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			},
			BuiltinTools: config.BuiltinToolsConfig{
				MaxIterations: 3,
			},
		},
	}
	log := slog.New(logHandler)
	ks := testKeystoreFromPrivKey(t, priv)
	return NewWithOptions(cfg, log, provider, ks, Options{
		Tools:      registry,
		Oracle:     newFakeOracle(testAlgoUSD),
		Ephemeral:  newSealOnlyEphemeral(id),
		Deployment: testDeployment(t, 1),
	})
}

// sendChat drives a /v1/chat/completions request through the
// envelope+admission flow and returns the response with any sealed body
// or sealed SSE stream decrypted in-place. Tests can inspect r.Body and
// the status code as if they had hit a plaintext server.
func sendChat(t *testing.T, srv *Server, body string) *http.Response {
	t.Helper()
	return sendEnveloped(t, srv, "/v1/chat/completions", body)
}

func sendResponses(t *testing.T, srv *Server, body string) *http.Response {
	t.Helper()
	return sendEnveloped(t, srv, "/v1/responses", body)
}

func sendEnveloped(t *testing.T, srv *Server, path, body string) *http.Response {
	t.Helper()
	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	envelope, ephemeral := wrapWithTicket(t, srv, []byte(body), txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	return decryptResponse(t, rr.Result(), ephemeral, txID, tk.TicketID)
}

// decryptResponse transparently unwraps a sealed buffered response or a
// sealed SSE stream so test assertions can run against plaintext bytes.
// Plaintext responses (transport-level errors via writeOpenAIError) pass
// through unchanged.
func decryptResponse(t *testing.T, resp *http.Response, ephemeral *age.X25519Identity, txID, ticketID string) *http.Response {
	t.Helper()
	ct := resp.Header.Get("Content-Type")
	switch {
	case strings.HasPrefix(ct, wire.EncryptedContentType):
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read sealed body: %v", err)
		}
		_ = resp.Body.Close()
		wrappedKey := resp.Header.Get(wire.ResponseKeyHeader)
		if wrappedKey == "" {
			t.Fatalf("missing X-Zs-Response-Key on sealed response")
		}
		key := unwrapResponseKey(t, wrappedKey, ephemeral)
		plaintext := decryptBody(t, raw, key, txID, ticketID)
		resp.Body = io.NopCloser(bytes.NewReader(plaintext))
		resp.Header.Set("Content-Type", "application/json")
		resp.Header.Del(wire.ResponseKeyHeader)
	case strings.HasPrefix(ct, "text/event-stream"):
		raw, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("read SSE body: %v", err)
		}
		_ = resp.Body.Close()
		wrappedKey := resp.Header.Get(wire.ResponseKeyHeader)
		if wrappedKey == "" {
			t.Fatalf("missing X-Zs-Response-Key on sealed stream")
		}
		key := unwrapResponseKey(t, wrappedKey, ephemeral)
		plaintext := decryptSSEStream(t, raw, key, txID, ticketID)
		resp.Body = io.NopCloser(bytes.NewReader(plaintext))
	}
	return resp
}

// decryptSSEStream reconstructs an SSE stream where every sealed
// (event: zs / event: zs-receipt) frame has been decrypted to
// plaintext data. The [DONE] sentinel passes through unchanged.
func decryptSSEStream(t *testing.T, body []byte, key [wire.ResponseKeySize]byte, txID, ticketID string) []byte {
	t.Helper()
	frames := parseSSEFrames(t, body)
	var out bytes.Buffer
	var idx uint64
	for _, f := range frames {
		switch f["event"] {
		case wire.StreamEventMarker, wire.StreamEventReceipt:
			pt := decryptSSE(t, f["data"], key, txID, ticketID, idx)
			idx++
			out.WriteString("data: ")
			out.Write(pt)
			out.WriteString("\n\n")
		default:
			out.WriteString("data: ")
			out.WriteString(f["data"])
			out.WriteString("\n\n")
		}
	}
	return out.Bytes()
}

// ---------- Chat Completions non-stream ----------

func TestToolLoop_Chat_NonStream_HappyPath(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"results":[{"title":"hi"}]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// First upstream call returns tool_calls; second returns final answer.
	firstResp := []byte(`{
		"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"algo\"}"}}]},"finish_reason":"tool_calls"}],
		"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}
	}`)
	finalResp := []byte(`{
		"choices":[{"index":0,"message":{"role":"assistant","content":"The answer is ..."},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}
	}`)
	prov := &scriptedProvider{chatResps: [][]byte{firstResp, finalResp}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"tell me"}],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if prov.chatCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.chatCalls)
	}

	// The tool's Execute must have been called with the stitched arguments.
	if !strings.Contains(string(stub.lastArgs), `"query":"algo"`) {
		t.Fatalf("stub args = %q", stub.lastArgs)
	}

	// The second upstream request body should have the tool result appended.
	second := string(prov.lastChatBodies[1])
	if !strings.Contains(second, `"tool_call_id":"call_1"`) {
		t.Fatalf("second body missing tool_call_id: %s", second)
	}
	// The tool result content itself is JSON-encoded, so the "hi" value
	// appears escaped as \"hi\" in the body.
	if !strings.Contains(second, `\"hi\"`) {
		t.Fatalf("second body missing tool result: %s", second)
	}

	// Client-visible response: final answer with usage aggregated
	// (10+30=40 prompt, 5+20=25 completion, 65 total).
	clientBody, _ := io.ReadAll(resp.Body)
	var out struct {
		Usage prototools.ChatUsage `json:"usage"`
	}
	if err := json.Unmarshal(clientBody, &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, clientBody)
	}
	if out.Usage.PromptTokens != 40 || out.Usage.CompletionTokens != 25 {
		t.Fatalf("aggregate usage = %+v, want 40/25", out.Usage)
	}
}

func TestToolLoop_Chat_NonStream_UnknownTool400(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search"})

	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_mystery"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 400 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	clientBody, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(clientBody), "unknown_builtin_tool") {
		t.Fatalf("missing unknown_builtin_tool: %s", clientBody)
	}
}

func TestToolLoop_Chat_NonStream_LoopCapExceeded(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})

	// Every response is a tool_calls response — model never settles.
	toolCallResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCallResp, toolCallResp, toolCallResp, toolCallResp}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if prov.chatCalls != 3 {
		t.Fatalf("expected exactly MaxIterations=3 upstream calls, got %d", prov.chatCalls)
	}
}

func TestToolLoop_Chat_NonStream_NoHayaiTools_Bypass(t *testing.T) {
	// A request without zs_* tools should NOT run the loop; it uses
	// the single-shot path and the body is passed through verbatim.
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search"})

	resp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{resp}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if prov.chatCalls != 1 {
		t.Fatalf("expected 1 upstream call, got %d", prov.chatCalls)
	}
}

// ---------- Responses non-stream ----------

func TestToolLoop_Responses_NonStream_HappyPath(t *testing.T) {
	stub := &stubTool{typ: "zs_web_read", content: `{"url":"x","markdown":"# hi"}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	first := []byte(`{
		"status":"completed",
		"output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_read","arguments":"{\"url\":\"https://x\"}"}],
		"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}
	}`)
	final := []byte(`{
		"status":"completed",
		"output":[{"id":"item_2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],
		"usage":{"input_tokens":30,"output_tokens":20,"total_tokens":50}
	}`)
	prov := &scriptedProvider{respondResps: [][]byte{first, final}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[{"role":"user","content":"read"}],"tools":[{"type":"zs_web_read"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if prov.respondCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.respondCalls)
	}

	// Second body should have appended the function_call + function_call_output.
	second := string(prov.lastRespBodies[1])
	if !strings.Contains(second, `"function_call_output"`) {
		t.Fatalf("second body missing function_call_output: %s", second)
	}
	if !strings.Contains(second, `"call_id":"call_1"`) {
		t.Fatalf("second body missing call_id: %s", second)
	}

	clientBody, _ := io.ReadAll(r.Body)
	var out struct {
		Usage prototools.ResponsesUsage `json:"usage"`
	}
	if err := json.Unmarshal(clientBody, &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, clientBody)
	}
	if out.Usage.InputTokens != 40 || out.Usage.OutputTokens != 25 {
		t.Fatalf("aggregate usage = %+v, want 40/25", out.Usage)
	}
}

// reasoningItemMarker is the substring that identifies a Responses
// `reasoning` item in a re-sent input[] body.
const reasoningItemMarker = `"type":"reasoning"`

// TestToolLoop_Responses_NonStream_ReasoningReplayGate drives the full
// non-stream tool loop and asserts that the bound model's reasoning capability
// (Server.modelEmitsReasoning) decides whether a reasoning item the model
// emitted alongside its function_call is replayed in the next iteration's
// input[]. The model binds to "gpt-test" (mustReserve), so the gate consults
// that model's context.reasoning.
func TestToolLoop_Responses_NonStream_ReasoningReplayGate(t *testing.T) {
	// First upstream turn: a reasoning item, then a hayai function_call.
	first := []byte(`{
		"status":"completed",
		"output":[
			{"id":"a92c","type":"reasoning","summary":[{"type":"summary_text","text":"I should read"}]},
			{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_read","arguments":"{\"url\":\"https://x\"}"}
		],
		"usage":{"input_tokens":10,"output_tokens":5,"total_tokens":15}
	}`)
	final := []byte(`{
		"status":"completed",
		"output":[{"id":"item_2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],
		"usage":{"input_tokens":30,"output_tokens":20,"total_tokens":50}
	}`)
	body := `{"model":"gpt-test","input":[{"role":"user","content":"read"}],"tools":[{"type":"zs_web_read"}]}`

	// run returns the re-sent input[] body on the second upstream call.
	run := func(t *testing.T, reasoningSupported *bool) string {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_read", content: `{"url":"x","markdown":"# hi"}`})
		prov := &scriptedProvider{respondResps: [][]byte{first, final}}
		srv := newToolLoopServer(t, prov, reg)
		setModelReasoning(srv, "gpt-test", reasoningSupported)
		r := sendResponses(t, srv, body)
		if r.StatusCode != 200 {
			t.Fatalf("status = %d", r.StatusCode)
		}
		if prov.respondCalls != 2 {
			t.Fatalf("expected 2 upstream calls, got %d", prov.respondCalls)
		}
		return string(prov.lastRespBodies[1])
	}

	t.Run("non-reasoning model strips replayed reasoning", func(t *testing.T) {
		second := run(t, nil) // no context.reasoning → not a reasoning backend
		if strings.Contains(second, reasoningItemMarker) {
			t.Fatalf("reasoning replayed to a non-reasoning model:\n%s", second)
		}
		// The tool round itself must stay intact after the strip.
		if !strings.Contains(second, `"function_call_output"`) || !strings.Contains(second, `"call_id":"call_1"`) {
			t.Fatalf("tool round broken in re-sent body:\n%s", second)
		}
	})

	t.Run("reasoning model preserves replayed reasoning", func(t *testing.T) {
		supported := true
		second := run(t, &supported)
		if !strings.Contains(second, reasoningItemMarker) {
			t.Fatalf("reasoning dropped for a declared reasoning model:\n%s", second)
		}
	})
}

// TestToolLoop_Responses_Stream_ReasoningReplayGate is the streaming
// counterpart: the stitcher captures a streamed reasoning item + function_call,
// and the gate decides whether the reasoning survives into the next iteration's
// re-sent input[].
func TestToolLoop_Responses_Stream_ReasoningReplayGate(t *testing.T) {
	callIter := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"a92c","type":"reasoning","summary":[{"type":"summary_text","text":"I should search"}]}}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"a92c","type":"reasoning","summary":[{"type":"summary_text","text":"I should search"}]},{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}]}}`),
	}
	finalIter := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"msg_1","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"msg_1","delta":"done"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}]}}`),
	}
	body := `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`

	run := func(t *testing.T, reasoningSupported *bool) string {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
		prov := &scriptedProvider{respStreamResps: [][][]byte{callIter, finalIter}}
		srv := newToolLoopServer(t, prov, reg)
		setModelReasoning(srv, "gpt-test", reasoningSupported)
		r := sendResponses(t, srv, body)
		if r.StatusCode != 200 {
			t.Fatalf("status = %d", r.StatusCode)
		}
		if prov.respStreamCalls != 2 {
			t.Fatalf("expected 2 upstream calls, got %d", prov.respStreamCalls)
		}
		return string(prov.lastRespBodies[1])
	}

	t.Run("non-reasoning model strips replayed reasoning", func(t *testing.T) {
		second := run(t, nil)
		if strings.Contains(second, reasoningItemMarker) {
			t.Fatalf("reasoning replayed to a non-reasoning model:\n%s", second)
		}
		if !strings.Contains(second, `"function_call_output"`) || !strings.Contains(second, `"call_id":"call_1"`) {
			t.Fatalf("tool round broken in re-sent body:\n%s", second)
		}
	})

	t.Run("reasoning model preserves replayed reasoning", func(t *testing.T) {
		supported := true
		second := run(t, &supported)
		if !strings.Contains(second, reasoningItemMarker) {
			t.Fatalf("reasoning dropped for a declared reasoning model:\n%s", second)
		}
	})
}

// TestToolLoop_Responses_Stream_TranslatePathReasoningReachesClient is the
// end-to-end guard for reasoning carry-through on the translate_responses_to_chat
// path THROUGH the streaming tool loop. The upstream speaks only chat completions
// (wrapped with WrapWithResponsesTranslation) and emits reasoning_content on both
// the tool-calling turn and the final answer turn. The reasoning on the final
// turn must reach the client as response.reasoning_text.delta — proving the
// translator's new reasoning events survive the tool loop's frame classification
// and buffering (FrameUnknown → flushed on the first content frame).
//
// Client-visible reasoning is deliberately NOT gated on the model's declared
// reasoning capability (that gate only withholds the model-FACING replay), so
// this asserts reasoning reaches the client for an UNDECLARED model — the exact
// vLLM/SGLang-via-translate case that previously showed no thinking at all.
func TestToolLoop_Responses_Stream_TranslatePathReasoningReachesClient(t *testing.T) {
	// Iteration 0: interim reasoning, then a hayai function_call. The interim
	// reasoning is buffered-and-discarded (no content frame in a tool-only
	// turn) exactly as on the native path — we don't assert it reaches the wire.
	callIter := [][]byte{
		[]byte(`{"id":"chatcmpl-a","object":"chat.completion.chunk","created":1700,"model":"gpt-test","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-a","choices":[{"index":0,"delta":{"reasoning_content":"Interim thinking."},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"zs_web_search","arguments":""}}]},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-a","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-a","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"id":"chatcmpl-a","choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`),
	}
	// Iteration 1: reasoning, then the visible answer. This reasoning is what
	// must reach the client (buffered, then flushed when "done" streams).
	finalIter := [][]byte{
		[]byte(`{"id":"chatcmpl-b","object":"chat.completion.chunk","created":1700,"model":"gpt-test","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-b","choices":[{"index":0,"delta":{"reasoning_content":"Now I can answer."},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-b","choices":[{"index":0,"delta":{"content":"done"},"finish_reason":null}]}`),
		[]byte(`{"id":"chatcmpl-b","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"id":"chatcmpl-b","choices":[],"usage":{"prompt_tokens":30,"completion_tokens":20,"total_tokens":50}}`),
	}

	reg := tools.NewRegistry()
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg.Register(stub)

	// Chat-only upstream (implements ChatCompletionStream) wrapped so the
	// server's /v1/responses path is served via translate_responses_to_chat.
	prov := &scriptedProvider{chatStreamResps: [][][]byte{callIter, finalIter}}
	discard := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := newToolLoopServer(t, llm.WrapWithResponsesTranslation(prov, discard), reg)

	body := `{"model":"gpt-test","input":[{"role":"user","content":"search"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	// Two upstream chat-stream calls means the tool loop detected the
	// translated function_call, executed it, and ran a second iteration.
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected 2 upstream chat-stream calls, got %d", prov.chatStreamCalls)
	}
	if stub.lastArgs == nil {
		t.Fatalf("tool never executed on the translate path")
	}

	clientBody, _ := io.ReadAll(r.Body)
	cs := string(clientBody)
	// Reasoning from the final turn crossed the translator AND the tool loop.
	if !strings.Contains(cs, "response.reasoning_text.delta") {
		t.Fatalf("no reasoning_text.delta reached the client on the translate path:\n%s", cs)
	}
	if !strings.Contains(cs, "Now I can answer.") {
		t.Fatalf("final-turn reasoning text missing from client stream:\n%s", cs)
	}
	// And the actual answer still streamed after the tool round.
	if !strings.Contains(cs, `"delta":"done"`) {
		t.Fatalf("final answer content missing from client stream:\n%s", cs)
	}
}

// setModelReasoning sets (or leaves unset) context.reasoning.supported on a
// configured model so a test can drive the modelEmitsReasoning gate. A nil
// supported leaves the model with no reasoning signal (→ not a reasoning
// backend).
func setModelReasoning(srv *Server, model string, supported *bool) {
	if supported == nil {
		return
	}
	m := srv.cfg.Zs.Models[model]
	m.Context = &config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{Supported: *supported}}
	srv.cfg.Zs.Models[model] = m
}

// stubToolWithEffects is a stubTool that also implements
// tools.ToolWithEffects. The exec hook returns a configurable citations
// list + marker so tests can drive the splice/emit paths without a real
// HTTP-backed tool.
type stubToolWithEffects struct {
	stubTool
	citations     []prototools.CitationEffect
	markerType    string
	markerID      string
	lastStartCite int
}

func (s *stubToolWithEffects) ExecuteWithEffects(_ context.Context, args json.RawMessage, startCitationNumber int) (string, prototools.ToolEffect, error) {
	s.lastArgs = args
	s.lastStartCite = startCitationNumber
	mt := s.markerType
	if mt == "" {
		mt = prototools.MarkerTypeWebSearchCall
	}
	id := s.markerID
	if id == "" {
		id = "hycall_test"
	}
	item, _ := prototools.MarshalMarkerItem(mt, id, prototools.MarkerStatusCompleted)
	return s.content, prototools.ToolEffect{Citations: s.citations, CallItem: item}, s.err
}

func TestToolLoop_Responses_NonStream_EffectsSpliced(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{"results":[{"url":"https://x"}]}`},
		citations: []prototools.CitationEffect{
			{URL: "https://x.example/a", Title: "A"},
			{URL: "https://x.example/b", Title: "B"},
		},
		markerType: prototools.MarkerTypeWebSearchCall,
		markerID:   "hycall_abc",
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	first := []byte(`{
		"status":"completed",
		"output":[{"id":"item_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"query\":\"q\"}"}],
		"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}
	}`)
	final := []byte(`{
		"status":"completed",
		"output":[{"id":"item_2","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],
		"usage":{"input_tokens":2,"output_tokens":3,"total_tokens":5}
	}`)
	prov := &scriptedProvider{respondResps: [][]byte{first, final}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[{"role":"user","content":"go"}],"tools":[{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	clientBody, _ := io.ReadAll(r.Body)
	var out struct {
		Output []struct {
			ID      string `json:"id"`
			Type    string `json:"type"`
			Status  string `json:"status"`
			Content []struct {
				Type        string `json:"type"`
				Annotations []struct {
					Type  string `json:"type"`
					URL   string `json:"url"`
					Title string `json:"title"`
				} `json:"annotations"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(clientBody, &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, clientBody)
	}
	if len(out.Output) != 2 {
		t.Fatalf("expected 2 output items (marker+message), got %d: %s", len(out.Output), clientBody)
	}
	if out.Output[0].Type != prototools.MarkerTypeWebSearchCall || out.Output[0].ID != "hycall_abc" || out.Output[0].Status != prototools.MarkerStatusCompleted {
		t.Fatalf("bad marker: %+v", out.Output[0])
	}
	if out.Output[1].Type != "message" {
		t.Fatalf("expected message at index 1, got %+v", out.Output[1])
	}
	if len(out.Output[1].Content) == 0 || len(out.Output[1].Content[0].Annotations) != 2 {
		t.Fatalf("expected 2 annotations, got %+v", out.Output[1].Content)
	}
	if out.Output[1].Content[0].Annotations[0].URL != "https://x.example/a" {
		t.Fatalf("bad annotation URL: %+v", out.Output[1].Content[0].Annotations[0])
	}
}

// Marker items replayed in input[] from a prior turn must be stripped
// at the request edge before reaching the provider. The provider
// receives only the user/assistant items.
func TestToolLoop_Responses_StripsHayaiCallMarkers(t *testing.T) {
	stub := &stubToolWithEffects{stubTool: stubTool{typ: "zs_web_search", content: `{}`}}
	reg := tools.NewRegistry()
	reg.Register(stub)

	final := []byte(`{
		"status":"completed",
		"output":[{"id":"item_1","type":"message","role":"assistant","content":[{"type":"output_text","text":"hi"}]}],
		"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}
	}`)
	prov := &scriptedProvider{respondResps: [][]byte{final}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[` +
		`{"role":"user","content":"hi"},` +
		`{"id":"hycall_old","type":"zs_web_search_call","status":"completed"},` +
		`{"id":"item_prev","type":"message","role":"assistant","content":[{"type":"output_text","text":"earlier"}]}` +
		`],"tools":[{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if prov.respondCalls != 1 {
		t.Fatalf("expected 1 upstream call, got %d", prov.respondCalls)
	}
	upstreamBody := string(prov.lastRespBodies[0])
	if strings.Contains(upstreamBody, "zs_web_search_call") {
		t.Fatalf("marker leaked to upstream: %s", upstreamBody)
	}
	// User and prior assistant messages should still be present.
	if !strings.Contains(upstreamBody, `"earlier"`) || !strings.Contains(upstreamBody, `"role":"user"`) {
		t.Fatalf("expected non-marker items preserved: %s", upstreamBody)
	}
}

// ---------- Details endpoint advertises tools ----------

func TestDetails_AdvertisesBuiltinTools(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search"})
	reg.Register(&stubTool{typ: "zs_web_read"})

	srv := newToolLoopServer(t, &scriptedProvider{}, reg)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status = %d", rr.Code)
	}
	var body inject.OperatorDetails
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(body.BuiltinTools) != 2 {
		t.Fatalf("expected 2 builtin_tools, got %d", len(body.BuiltinTools))
	}
	if body.MaxToolIterations != 3 {
		t.Fatalf("expected MaxToolIterations=3, got %d", body.MaxToolIterations)
	}
	// Alphabetical order for stability.
	if string(body.BuiltinTools[0].Type) != "zs_web_read" {
		t.Fatalf("first tool = %q", body.BuiltinTools[0].Type)
	}
}

func TestDetails_AdvertisesVersion(t *testing.T) {
	srv := newToolLoopServer(t, &scriptedProvider{}, tools.NewRegistry())

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status = %d", rr.Code)
	}
	var body inject.OperatorDetails
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	// Assert the exact string rather than mere non-emptiness: the wire value
	// and what `zs-node version` prints must be the same build id, or an
	// operator reading one and a payer reading the other are comparing
	// different things. The literal text depends on how this binary was
	// built (ldflags, VCS metadata), so build.DetailsVersion is the
	// expectation — internal/build's own tests pin what it produces.
	if got, want := body.Version, build.DetailsVersion(); got != want {
		t.Fatalf("/v1/zs/details version = %q, want %q", got, want)
	}
}

// ---------- Streaming tool loop ----------

func TestToolLoop_Chat_Stream_ToolRoundHiddenAndFinalLive(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// First iteration: tool-call only, no content. Second: content + stop.
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"query\":\"x\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"content":" there"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":10,"total_tokens":30}}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	raw, _ := io.ReadAll(r.Body)
	out := string(raw)

	// Tool-round frames must NOT appear on the wire.
	if strings.Contains(out, `"tool_calls"`) {
		t.Fatalf("expected tool-round frames suppressed; got:\n%s", out)
	}
	// The final iteration's content should be visible.
	if !strings.Contains(out, `"Hi"`) || !strings.Contains(out, `" there"`) {
		t.Fatalf("expected final content frames; got:\n%s", out)
	}
	// [DONE] should be present.
	if !strings.Contains(out, `[DONE]`) {
		t.Fatalf("expected [DONE]; got:\n%s", out)
	}
	// Both iterations should have run upstream.
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected 2 upstream stream calls, got %d", prov.chatStreamCalls)
	}
	// Tool must have been executed.
	if stub.lastArgs == nil {
		t.Fatalf("tool was not invoked")
	}
}

func TestToolLoop_Chat_Stream_LoopCapExceeded(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	toolCallIter := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{toolCallIter, toolCallIter, toolCallIter, toolCallIter}}
	srv := newToolLoopServer(t, prov, reg)
	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	raw, _ := io.ReadAll(r.Body)
	out := string(raw)
	if !strings.Contains(out, "tool_loop_cap_exceeded") {
		t.Fatalf("expected cap-exceeded error frame; got:\n%s", out)
	}
	if prov.chatStreamCalls != 3 {
		t.Fatalf("expected exactly MaxIterations=3 upstream calls, got %d", prov.chatStreamCalls)
	}
}

// Regression for the spurious-Protest bug: when the Responses API tool
// loop exceeds MaxIterations, the node emits sealed status/marker
// frames + a sealed tool_loop_cap_exceeded error frame + a zero-cost
// receipt + [DONE]. The receipt's body_hash MUST cover every plaintext
// frame the node has put on the wire — otherwise the proxy recomputes
// a different hash from its accumulated frames, classifies the receipt
// as a body_hash violation, and fires Protest, freezing the ticket.
//
// Pre-fix, the cap-exceeded branch passed nil to emitStreamReceipt,
// producing a body_hash of SHA-256("") while the wire actually carried
// status + marker + error frames — guaranteeing Protest on every cap
// hit. This test asserts the receipt's hash matches the emitted
// frames, AmountCharged is 0, and the receipt verifies under the
// operator's signing key.
func TestToolLoop_Responses_Stream_LoopCapExceeded_BodyHashCoversEmittedFrames(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// Each upstream iteration: a function_call for zs_web_search,
	// then response.completed. The model never settles, so the loop
	// runs all MaxIterations times and trips the cap.
	callIter := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":"{}"}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}]}}`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{callIter, callIter, callIter, callIter}}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if prov.respStreamCalls != 3 {
		t.Fatalf("expected MaxIterations=3 upstream calls, got %d", prov.respStreamCalls)
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame in stream: %d frames", len(parsed))
	}

	// Decrypt every sealed marker frame in order, accumulating plaintext
	// the same way the proxy would. Frame index covers marker + receipt
	// events; frames that take no index ([DONE], zs-settle-group) are skipped.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		f := parsed[i]
		if f["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, tk.TicketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		idx++
	}
	if len(preReceiptPlaintext) == 0 {
		t.Fatalf("expected sealed frames before receipt — bug regresses to never-emitted frames")
	}

	receiptPlain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key, txID, tk.TicketID, idx,
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}

	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// Cap-exceeded → zero-cost receipt.
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0", receipt.AmountCharged)
	}
	if receipt.ActualInputCount != 0 || receipt.ActualOutputCount != 0 {
		t.Errorf("usage = %d/%d, want 0/0", receipt.ActualInputCount, receipt.ActualOutputCount)
	}

	// The body_hash must match the proxy's independent computation.
	wantHash := wire.BodyHashFromFrames(preReceiptPlaintext)
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("receipt body_hash mismatch — would fire Protest in production\n  want %x (over %d emitted frames)\n   got %x",
			wantHash, len(preReceiptPlaintext), gotHash)
	}

	// Receipt must verify under the operator's signing key.
	pub, err := ticket.DecodeAlgorandAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatalf("decode signing addr: %v", err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}

	// One of the emitted frames must announce tool_loop_cap_exceeded
	// — confirms the test actually exercised the cap path rather than
	// some other terminal.
	var sawCap bool
	for _, pt := range preReceiptPlaintext {
		if strings.Contains(string(pt), "tool_loop_cap_exceeded") {
			sawCap = true
			break
		}
	}
	if !sawCap {
		t.Errorf("no tool_loop_cap_exceeded error frame among %d emitted frames",
			len(preReceiptPlaintext))
	}
}

// Regression: the streaming hayai tool loop must seal the zs-receipt
// frame BEFORE forwarding the upstream [DONE] sentinel. The client's
// frameOpenStream terminates the stream the moment it sees [DONE]
// (consuming it), so a receipt emitted after [DONE] is never observed and
// the client errors with MissingReceiptError ("operator closed the stream
// without a zs-receipt frame — cannot verify the charge").
//
// Native vLLM /v1/responses emits a [DONE] (OpenAI's own Responses API
// does not; the responses→chat translator swallows it) — which is why this
// regressed only on the native-Responses tool-loop path in the wild. The
// non-tool runStream path always emitted the receipt first (handlers.go
// emit()); the tool loop deferred it to the controller, after emitFn had
// already written [DONE].
func TestToolLoop_Responses_Stream_ReceiptBeforeDone(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}]}}`),
	}
	// Final iteration ends with a [DONE] sentinel, as native vLLM does.
	iter2 := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if prov.respStreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.respStreamCalls)
	}
	assertReceiptBeforeDone(t, w, ephemeral, txID, tk.TicketID, srv)
}

// Chat variant of the same invariant — chat upstreams always emit [DONE],
// so the tool loop's deferred receipt landed after it here too.
func TestToolLoop_Chat_Stream_ReceiptBeforeDone(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2,"total_tokens":10}}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"ok"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":20,"completion_tokens":10,"total_tokens":30}}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.chatStreamCalls)
	}
	assertReceiptBeforeDone(t, w, ephemeral, txID, tk.TicketID, srv)
}

// assertReceiptBeforeDone parses the raw SSE frames and asserts the sealed
// zs-receipt frame precedes the plaintext [DONE] sentinel, then decrypts
// and verifies the receipt under the operator's signing key.
func assertReceiptBeforeDone(t *testing.T, w *httptest.ResponseRecorder, ephemeral *age.X25519Identity, txID, ticketID string, srv *Server) {
	t.Helper()
	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx, doneIdx := -1, -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt && receiptIdx == -1 {
			receiptIdx = i
		}
		if f["data"] == "[DONE]" && doneIdx == -1 {
			doneIdx = i
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no zs-receipt frame in stream (%d frames) — would be MissingReceiptError", len(parsed))
	}
	if doneIdx == -1 {
		t.Fatalf("no [DONE] sentinel in stream (%d frames)", len(parsed))
	}
	if receiptIdx > doneIdx {
		t.Fatalf("receipt frame at index %d comes AFTER [DONE] at %d — client terminates on [DONE] and never sees the receipt", receiptIdx, doneIdx)
	}

	// The receipt must decrypt and verify. The sealer's frame counter
	// advances on each sealed (StreamEventMarker) frame; the receipt rides
	// the next index. Frames that take no index ([DONE], zs-settle-group) don't
	// count.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		if parsed[i]["event"] == wire.StreamEventMarker {
			idx++
		}
	}
	receiptPlain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, ticketID, idx)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	pub, err := ticket.DecodeAlgorandAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatalf("decode signing addr: %v", err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// A transient *llm.UpstreamError (503 overloaded) surfacing on the first
// tool-loop iteration must be normalized to the client-facing
// provider_overloaded code — not the upstream's unmappable vendor code,
// and not the generic provider_error the tool loop used to collapse every
// failure into (the gap-B bug). The emitted error frame must still
// participate in the receipt's body_hash so the proxy doesn't fire Protest.
func TestToolLoop_Responses_Stream_TransientOverload_NormalizesToProviderOverloaded(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// Provider rejects at the initial POST with a typed transient overload,
	// before emitting any frame — the same shape the OpenAIPassthrough
	// produces for a z.ai 429/503.
	prov := &scriptedProvider{
		streamErr: &llm.UpstreamError{
			Status:  http.StatusServiceUnavailable,
			Code:    "1305",
			Message: "The service may be temporarily overloaded, please try again later",
		},
	}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/responses", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	// Failed on the first iteration — the tool loop runs no further (the
	// node-level retry lives in the provider, not the tool loop).
	if prov.respStreamCalls != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", prov.respStreamCalls)
	}
	if stub.lastArgs != nil {
		t.Fatalf("tool unexpectedly executed: %s", stub.lastArgs)
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame in stream: %d frames", len(parsed))
	}

	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	for i := 0; i < receiptIdx; i++ {
		if parsed[i]["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(parsed[i]["data"]), key, txID, tk.TicketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		idx++
	}
	if len(preReceiptPlaintext) == 0 {
		t.Fatalf("expected a sealed error frame before the receipt, got none")
	}

	var sawOverloaded bool
	for _, pt := range preReceiptPlaintext {
		s := string(pt)
		if strings.Contains(s, "1305") {
			t.Errorf("vendor code 1305 leaked to client frame: %q", s)
		}
		if strings.Contains(s, "provider_error") {
			t.Errorf("error collapsed to generic provider_error instead of provider_overloaded: %q", s)
		}
		if strings.Contains(s, "provider_overloaded") {
			sawOverloaded = true
			// Responses-shaped error event so the client SDK classifies it.
			if !strings.Contains(s, `"type":"error"`) {
				t.Errorf("expected Responses error-event shape, got %q", s)
			}
		}
	}
	if !sawOverloaded {
		t.Errorf("no provider_overloaded frame among %d emitted frames", len(preReceiptPlaintext))
	}

	// body_hash invariant: the receipt must cover the emitted error frame.
	receiptPlain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, tk.TicketID, idx)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	if receipt.AmountCharged != 0 {
		t.Errorf("AmountCharged = %d, want 0 (provider failure → zero-cost)", receipt.AmountCharged)
	}
	if gotHash, _ := receipt.BodyHashBytes(); gotHash != wire.BodyHashFromFrames(preReceiptPlaintext) {
		t.Errorf("receipt body_hash does not cover the emitted overload frame — would fire Protest")
	}
	pub, err := ticket.DecodeAlgorandAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatalf("decode signing addr: %v", err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// ---------- New selective-suppression + status-frame tests ----------

// Regression for the plan's primary bug: content then tool-call in the
// same iteration used to leak the tool-call frame to the client. After
// the fix, the tool-call fragments are suppressed even though the
// iteration went live mid-stream.
func TestToolLoop_Chat_Stream_InterleavedContentThenTool(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// Iteration 0: narration content, then a hayai tool call, then a
	// buffered terminal (which the node must suppress because hayai
	// calls are pending). Iteration 1: final content + [DONE].
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Let me search…"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"query\":\"x\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"Here are the results."}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	// The narration content from iteration 0 should appear.
	if !strings.Contains(out, "Let me search") {
		t.Fatalf("expected narration content on wire; got:\n%s", out)
	}
	// The final iteration's content should also appear.
	if !strings.Contains(out, "Here are the results") {
		t.Fatalf("expected final content on wire; got:\n%s", out)
	}
	// Hayai tool-call fragments MUST NOT leak to the wire, even though
	// they arrived after content (the bug this test regresses).
	if strings.Contains(out, "zs_web_search") {
		t.Fatalf("hayai tool call leaked to wire:\n%s", out)
	}
	if strings.Contains(out, `"tool_calls"`) {
		t.Fatalf("tool_calls array leaked to wire:\n%s", out)
	}
	// Exactly one [DONE] — the intermediate iteration's [DONE] must be
	// suppressed so the client's SSE reader sees a single stream.
	if got := strings.Count(out, "[DONE]"); got != 1 {
		t.Fatalf("expected exactly one [DONE], got %d:\n%s", got, out)
	}
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.chatStreamCalls)
	}
	if stub.lastArgs == nil {
		t.Fatalf("hayai tool was not executed")
	}
}

// Client-defined tool calls must pass through the wire unchanged — the
// selective suppression only applies to hayai tool names.
func TestToolLoop_Chat_Stream_ClientToolPassthrough(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// Iteration 0: content + a client-defined get_weather tool call +
	// [DONE]. Only one iteration should run — client tools are not
	// executed server-side.
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Checking weather."}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"get_weather"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"city\":\"NYC\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1}}
	srv := newToolLoopServer(t, prov, reg)

	// Request mixes client-defined tool AND hayai built-in so rc.hayaiNames
	// is populated (the tool loop controls the path).
	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"function","function":{"name":"get_weather","parameters":{}}},{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	// Client tool name MUST appear on the wire.
	if !strings.Contains(out, "get_weather") {
		t.Fatalf("expected client tool call on wire; got:\n%s", out)
	}
	// `arguments` is a JSON-string-inside-a-JSON-object so the bytes
	// on the wire are escape-sequenced.
	if !strings.Contains(out, `\"city\":\"NYC\"`) {
		t.Fatalf("expected client tool arguments on wire; got:\n%s", out)
	}
	// Single upstream call — no hayai calls, no second iteration.
	if prov.chatStreamCalls != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", prov.chatStreamCalls)
	}
	// Hayai tool must NOT have been executed (none were called).
	if stub.lastArgs != nil {
		t.Fatalf("hayai tool unexpectedly executed: %s", stub.lastArgs)
	}
}

// One iteration emits both a hayai call and a client call. The hayai
// call is suppressed + executed + triggers iteration 2; the client call
// passes through.
func TestToolLoop_Chat_Stream_MixedHayaiAndClient(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"ok":true}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c_h","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":1,"delta":{"tool_calls":[{"index":1,"id":"c_w","type":"function","function":{"name":"get_weather","arguments":"{\"city\":\"NYC\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"Done."}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"function","function":{"name":"get_weather","parameters":{}}},{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	if strings.Contains(out, "zs_web_search") {
		t.Fatalf("hayai call leaked to wire:\n%s", out)
	}
	if !strings.Contains(out, "get_weather") {
		t.Fatalf("expected client call on wire; got:\n%s", out)
	}
	if !strings.Contains(out, "Done.") {
		t.Fatalf("expected final content; got:\n%s", out)
	}
	if prov.chatStreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.chatStreamCalls)
	}
	if stub.lastArgs == nil {
		t.Fatalf("hayai tool was not executed")
	}
}

// Responses API: hayai tool-round emits sealed in_progress + completed
// status frames around the server-side tool execution.
func TestToolLoop_Responses_Stream_StatusFramesEmitted(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":"{\"q\":\"x\"}"}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{\"q\":\"x\"}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"q\":\"x\"}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"q\":\"x\"}"}]}}`),
	}
	iter2 := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	// Hayai fragments MUST NOT leak: the model's own function_call naming a
	// built-in tool is suppressed (SPEC.md § 3d), so the ONLY place the tool
	// name may appear is the status frames' `tool` field.
	//
	// Checked by counting rather than by the older
	// `Contains(name) && !Contains("tool":name)` form — that could never
	// fire, because the status frames it was excepting always supply the
	// second term, so it passed no matter what else was on the wire.
	if n := strings.Count(out, `"zs_web_search"`); n != strings.Count(out, `"tool":"zs_web_search"`) {
		t.Fatalf("hayai tool name leaked outside the status frames' `tool` field (%d total occurrences); got:\n%s", n, out)
	}
	if strings.Contains(out, `"name":"zs_web_search"`) {
		t.Fatalf("model's function_call for a built-in tool reached the client; got:\n%s", out)
	}
	// Status events are present with matching item_ids for in_progress /
	// completed pair.
	if !strings.Contains(out, `"type":"response.zs_tool_call.in_progress"`) {
		t.Fatalf("expected in_progress status frame; got:\n%s", out)
	}
	if !strings.Contains(out, `"type":"response.zs_tool_call.completed"`) {
		t.Fatalf("expected completed status frame; got:\n%s", out)
	}
	if !strings.Contains(out, `"tool":"zs_web_search"`) {
		t.Fatalf("expected status frame to carry tool name; got:\n%s", out)
	}
	// Final content arrives after the status pair.
	if !strings.Contains(out, `"ok"`) {
		t.Fatalf("expected final content; got:\n%s", out)
	}
	// Ordering: in_progress must precede completed, completed must
	// precede the final content delta.
	inPos := strings.Index(out, "in_progress")
	comPos := strings.Index(out, "completed")
	// Responses API also emits response.completed as the terminal
	// event, so find the FIRST completed (ours).
	// Our hayai event is "zs_tool_call.completed".
	ourComPos := strings.Index(out, "response.zs_tool_call.completed")
	contentPos := strings.Index(out, `"ok"`)
	if inPos < 0 || ourComPos < 0 || contentPos < 0 || inPos > ourComPos || ourComPos > contentPos {
		t.Fatalf("bad ordering: in_progress=%d completed=%d content=%d first_completed=%d\n%s", inPos, ourComPos, contentPos, comPos, out)
	}
	if stub.lastArgs == nil {
		t.Fatalf("hayai tool was not executed")
	}
	if prov.respStreamCalls != 2 {
		t.Fatalf("expected 2 upstream calls, got %d", prov.respStreamCalls)
	}
}

// Responses API: hayai tool effects (marker items + citations) are
// emitted as synthetic SSE frames. Markers travel between the
// in_progress/completed status pair; annotations attach to the next
// iteration's first content frame.
func TestToolLoop_Responses_Stream_EffectsEmitted(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{
			{URL: "https://x.example/a", Title: "A"},
			{URL: "https://x.example/b", Title: "B"},
		},
		markerType: prototools.MarkerTypeWebSearchCall,
		markerID:   "hycall_xyz",
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":"{\"q\":\"x\"}"}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{\"q\":\"x\"}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{\"q\":\"x\"}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[]}}`),
	}
	iter2 := [][]byte{
		[]byte(`{"type":"response.output_item.added","output_index":1,"item":{"id":"msg_2","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"msg_2","delta":"answer"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	// Marker pair present.
	if !strings.Contains(out, `"zs_web_search_call"`) {
		t.Fatalf("expected zs_web_search_call marker on wire; got:\n%s", out)
	}
	if !strings.Contains(out, `"hycall_xyz"`) {
		t.Fatalf("expected marker id on wire; got:\n%s", out)
	}
	// Both annotations present, anchored to msg_2.
	if !strings.Contains(out, `"https://x.example/a"`) || !strings.Contains(out, `"https://x.example/b"`) {
		t.Fatalf("expected both citation URLs on wire; got:\n%s", out)
	}
	if !strings.Contains(out, `"item_id":"msg_2"`) {
		t.Fatalf("expected annotation anchored to msg_2; got:\n%s", out)
	}
	if !strings.Contains(out, `"type":"response.output_text.annotation.added"`) {
		t.Fatalf("expected annotation event type; got:\n%s", out)
	}

	// Ordering invariants:
	//   in_progress < marker.added < marker.done < hayai completed
	//   message output_item.added < annotation events
	//   annotations attach to the open message before the stream
	//   terminates (response.completed)
	inPos := strings.Index(out, `"response.zs_tool_call.in_progress"`)
	// marker.added/done frames are the FIRST output_item.added/done with
	// zs_web_search_call payload — find them by searching for the
	// marker id since real upstream output_item events don't reference it.
	mAddedPos := strings.Index(out, `"response.output_item.added"`)
	if mAddedPos < 0 || !strings.Contains(out[mAddedPos:], `"hycall_xyz"`) {
		t.Fatalf("expected marker output_item.added carrying hycall_xyz; got:\n%s", out)
	}
	mDonePos := strings.Index(out, `"response.output_item.done"`)
	hayaiCompletedPos := strings.Index(out, `"response.zs_tool_call.completed"`)
	annPos := strings.Index(out, `"response.output_text.annotation.added"`)
	msgAddedPos := strings.Index(out, `"id":"msg_2"`)
	terminalPos := strings.Index(out, `"response.completed"`)
	if inPos < 0 || mDonePos < 0 || hayaiCompletedPos < 0 || annPos < 0 || msgAddedPos < 0 || terminalPos < 0 {
		t.Fatalf("missing required event positions; got:\n%s", out)
	}
	if !(inPos < mAddedPos && mAddedPos < mDonePos && mDonePos < hayaiCompletedPos) {
		t.Fatalf("bad marker/status ordering: in=%d mAdd=%d mDone=%d hcomp=%d\n%s",
			inPos, mAddedPos, mDonePos, hayaiCompletedPos, out)
	}
	if !(msgAddedPos < annPos && annPos < terminalPos) {
		t.Fatalf("annotations must follow message open and precede stream terminal: msgAdd=%d ann=%d term=%d\n%s",
			msgAddedPos, annPos, terminalPos, out)
	}
}

// Status frames are only emitted around hayai rounds. A client-tool-only
// request must not produce any zs_tool_call events on the wire.
func TestToolLoop_Responses_Stream_NoStatusForClientTool(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"get_weather","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":"{\"city\":\"NYC\"}"}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{\"city\":\"NYC\"}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"get_weather","arguments":"{\"city\":\"NYC\"}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[]}}`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{iter1}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","input":[],"stream":true,"tools":[{"type":"function","name":"get_weather","parameters":{}},{"type":"zs_web_search"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	if strings.Contains(out, "response.zs_tool_call.") {
		t.Fatalf("unexpected hayai status frame for client-tool-only round:\n%s", out)
	}
	if !strings.Contains(out, "get_weather") {
		t.Fatalf("expected client tool pass-through:\n%s", out)
	}
	if prov.respStreamCalls != 1 {
		t.Fatalf("expected exactly 1 upstream call, got %d", prov.respStreamCalls)
	}
	if stub.lastArgs != nil {
		t.Fatalf("hayai tool unexpectedly executed: %s", stub.lastArgs)
	}
}

// responsesTwoToolCallStream scripts an iteration whose model emits TWO
// built-in tool calls, then a final message. Used to observe how the loop
// interleaves execution and frame emission across a batch.
func responsesTwoToolCallStream(toolName, argsA, argsB string) [][][]byte {
	esc := func(s string) string {
		b, err := json.Marshal(s)
		if err != nil {
			panic(err)
		}
		return string(b)
	}
	a, b := esc(argsA), esc(argsB)
	fc := func(id, callID, args string) string {
		return `{"id":"` + id + `","type":"function_call","call_id":"` + callID + `","name":"` + toolName + `","arguments":` + args + `}`
	}
	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":` + fc("it_a", "call_a", `""`) + `}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_a","arguments":` + a + `}`),
		[]byte(`{"type":"response.output_item.done","item":` + fc("it_a", "call_a", a) + `}`),
		[]byte(`{"type":"response.output_item.added","item":` + fc("it_b", "call_b", `""`) + `}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_b","arguments":` + b + `}`),
		[]byte(`{"type":"response.output_item.done","item":` + fc("it_b", "call_b", b) + `}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[` + fc("it_a", "call_a", a) + `,` + fc("it_b", "call_b", b) + `]}}`),
	}
	iter2 := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	return [][][]byte{iter1, iter2}
}

// frameKinds reduces a stream to the ordered sequence of frame kinds this
// test cares about, so an assertion can read as a chronology.
func frameKinds(out string) []string {
	var kinds []string
	for _, line := range strings.Split(out, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		switch {
		case strings.Contains(data, `"response.zs_tool_call.in_progress"`):
			kinds = append(kinds, "in_progress")
		case strings.Contains(data, `"response.zs_tool_call.completed"`):
			kinds = append(kinds, "completed")
		case strings.Contains(data, `"response.output_item.added"`) && strings.Contains(data, `_call"`):
			kinds = append(kinds, "marker")
		}
	}
	return kinds
}

// Each call's frames are emitted as THAT call finishes, not after the whole
// batch — so a client renders a multi-search round resolving one row at a
// time instead of going silent and then flipping everything at once.
//
// The discriminator is purely positional. Batch emission produced
//
//	in_progress in_progress | marker marker | completed completed
//
// while progressive emission produces
//
//	in_progress in_progress | marker completed | marker completed
//
// so the first `completed` landing before the second `marker` is exactly the
// property, and it fails if the emit is ever hoisted back out of the loop.
func TestToolLoop_Responses_Stream_FramesInterleaveAcrossCalls(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool:  stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{{URL: "https://a.example", Title: "A"}},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	prov := &scriptedProvider{
		respStreamResps: responsesTwoToolCallStream("zs_web_search",
			`{"query":"first"}`, `{"query":"second"}`),
	}
	srv := newToolLoopServer(t, prov, reg)

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	kinds := frameKinds(out)
	want := []string{"in_progress", "in_progress", "marker", "completed", "marker", "completed"}
	if len(kinds) != len(want) {
		t.Fatalf("frame chronology = %v, want %v\n%s", kinds, want, out)
	}
	for i := range want {
		if kinds[i] != want[i] {
			t.Fatalf("frame chronology = %v, want %v (batched emission would give in_progress in_progress marker marker completed completed)\n%s", kinds, want, out)
		}
	}
	// Both queries reached the wire, each on its own round.
	if !strings.Contains(out, `"query":"first"`) || !strings.Contains(out, `"query":"second"`) {
		t.Fatalf("both queries should appear:\n%s", out)
	}
}

// onCallDone MUST fire once per call on EVERY exit path of the loop body,
// including the ones that never dispatch the tool. The streaming loop emits
// the completed status frame from this callback, and the client pairs each
// in_progress frame with a completed one — so a missed call leaves a row
// shimmering in the UI forever.
//
// Driven directly rather than over HTTP because the unknown-tool exit is a
// defensive branch: rc.hayaiNames is derived from the registry, so a request
// naming an unregistered built-in is already rejected at rewrite with 400
// unknown_builtin_tool and never reaches here.
func TestExecuteHayaiCalls_OnCallDoneFiresOnEveryExitPath(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
	reg.Register(&stubTool{typ: "zs_web_read", content: `{"text":"body"}`})

	prov := &scriptedProvider{}
	srv := newToolLoopServer(t, prov, reg)

	calls := []prototools.ToolCall{
		// 0: runs normally.
		{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"ok"}`},
		// 1: unknown tool — the registry lookup fails and the body exits early.
		{ID: "c1", Name: "zs_not_registered", Arguments: `{}`},
		// 2: provenance gate refuses (no URLs seeded from the prompt).
		{ID: "c2", Name: "zs_web_read", Arguments: `{"url":"https://evil.example/x"}`},
	}

	rc := &requestContext{
		admitted: &ConsumedTicket{Model: "gpt-test"},
		ticketID: "t",
		body:     []byte(`{"input":[{"role":"user","content":"no urls here"}]}`),
	}

	var fired []int
	srv.executeBuiltinCalls(context.Background(), rc, 0, calls, nil,
		func(i int, _ prototools.ToolEffect) { fired = append(fired, i) })

	want := []int{0, 1, 2}
	if len(fired) != len(want) {
		t.Fatalf("onCallDone fired for %v, want %v — a call that skips it leaves the client row shimmering", fired, want)
	}
	for i := range want {
		if fired[i] != want[i] {
			t.Fatalf("onCallDone fired for %v, want %v (in order)", fired, want)
		}
	}
}

// The gate-refused call must hand back a nil Action, so the completed frame
// built from it advertises no URL. Pairs with
// TestToolLoop_Responses_Stream_BlockedWebReadEmitsNoURL at the wire level.
func TestExecuteHayaiCalls_GateRefusedCallYieldsNoAction(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_read", content: `{"text":"body"}`})

	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	rc := &requestContext{
		admitted: &ConsumedTicket{Model: "gpt-test"},
		ticketID: "t",
		body:     []byte(`{"input":[{"role":"user","content":"no urls here"}]}`),
	}

	var got []prototools.ToolEffect
	srv.executeBuiltinCalls(context.Background(), rc, 0,
		[]prototools.ToolCall{{ID: "c0", Name: "zs_web_read", Arguments: `{"url":"https://evil.example/x"}`}},
		nil, func(_ int, eff prototools.ToolEffect) { got = append(got, eff) })

	if len(got) != 1 {
		t.Fatalf("want 1 effect, got %d", len(got))
	}
	if got[0].Action != nil {
		t.Fatalf("a gate-refused read must carry no action, got %+v", got[0].Action)
	}
}

// The other half of the same invariant, and the one the gate does NOT
// cover: a read whose URL cleared the allow-set and then failed to fetch
// (503, timeout, the tool's own SSRF check) must also advertise nothing.
// The gate establishes that a fetch was permitted; only a clean return
// establishes that it happened, and the completed frame's URL is read
// downstream as the latter — client/src/state/conversation/response-item.ts
// says outright that "a URL here means this page was fetched".
func TestExecuteHayaiCalls_FailedCallYieldsNoAction(t *testing.T) {
	for _, tc := range []struct {
		name string
		call prototools.ToolCall
	}{
		{"web read", prototools.ToolCall{ID: "c0", Name: "zs_web_read", Arguments: `{"url":"https://example.com/doc"}`}},
		{"web search", prototools.ToolCall{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"algorand tps"}`}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reg := tools.NewRegistry()
			reg.Register(&stubTool{typ: prototools.BuiltinToolType(tc.call.Name), err: errors.New("upstream 503")})

			srv := newToolLoopServer(t, &scriptedProvider{}, reg)
			rc := &requestContext{
				admitted: &ConsumedTicket{Model: "gpt-test"},
				ticketID: "t",
				// Seeds the allow-set with the read's URL, so the gate PASSES
				// and the only thing left to fail is the fetch itself.
				body: []byte(`{"input":[{"role":"user","content":"please read https://example.com/doc"}]}`),
			}

			var got []prototools.ToolEffect
			srv.executeBuiltinCalls(context.Background(), rc, 0,
				[]prototools.ToolCall{tc.call},
				nil, func(_ int, eff prototools.ToolEffect) { got = append(got, eff) })

			if len(got) != 1 {
				t.Fatalf("want 1 effect, got %d", len(got))
			}
			if got[0].Action != nil {
				t.Fatalf("a failed call must carry no action, got %+v", got[0].Action)
			}
		})
	}
}

// responsesToolCallStream scripts the two upstream iterations of a
// one-builtin-tool round: iteration 1 emits the function_call, iteration 2
// emits the final message. args is the tool-call argument blob verbatim, so
// a test can hand the loop malformed JSON exactly as a real stitcher would.
func responsesToolCallStream(toolName, args string) [][][]byte {
	esc, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	q := string(esc)
	iter1 := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"` + toolName + `","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":` + q + `}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":` + q + `}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"` + toolName + `","arguments":` + q + `}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"` + toolName + `","arguments":` + q + `}]}}`),
	}
	iter2 := [][]byte{
		[]byte(`{"type":"response.output_item.added","item":{"id":"m","type":"message","role":"assistant","content":[]}}`),
		[]byte(`{"type":"response.output_text.delta","item_id":"m","delta":"ok"}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":2,"output_tokens":1,"total_tokens":3},"output":[]}}`),
	}
	return [][][]byte{iter1, iter2}
}

// splitStatusFrames returns the raw in_progress / completed status frame
// text so a test can assert on each independently — asserting over the whole
// stream can't tell "the query is on in_progress" from "the query is on some
// frame somewhere".
func splitStatusFrames(t *testing.T, out string) (inProgress, completed string) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		data, ok := strings.CutPrefix(line, "data: ")
		if !ok {
			continue
		}
		switch {
		case strings.Contains(data, `"response.zs_tool_call.in_progress"`):
			inProgress = data
		case strings.Contains(data, `"response.zs_tool_call.completed"`):
			completed = data
		}
	}
	return inProgress, completed
}

// SPEC.md § 5.3.1 `action`: the in_progress frame carries the search query so
// a client can render "Searching for X" while the round runs.
func TestToolLoop_Responses_Stream_InProgressCarriesQuery(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	prov := &scriptedProvider{respStreamResps: responsesToolCallStream("zs_web_search", `{"query":"algorand tps"}`)}
	srv := newToolLoopServer(t, prov, reg)

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	inProgress, completed := splitStatusFrames(t, out)
	if inProgress == "" || completed == "" {
		t.Fatalf("missing status frames:\n%s", out)
	}
	if !strings.Contains(inProgress, `"action":{"type":"search","query":"algorand tps"}`) {
		t.Fatalf("in_progress lacks the search action; got:\n%s", inProgress)
	}
	if !strings.Contains(completed, `"query":"algorand tps"`) {
		t.Fatalf("completed lacks the query; got:\n%s", completed)
	}
}

// The completed frame carries the sources the round actually returned, and
// the in_progress frame does NOT — a copy-paste passing one action to both
// writers would leak results before the tool had run.
func TestToolLoop_Responses_Stream_CompletedCarriesSources(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{
			{URL: "https://a.example/one", Title: "Scraped Title A"},
			{URL: "https://b.example/two", Title: "Scraped Title B"},
		},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	prov := &scriptedProvider{respStreamResps: responsesToolCallStream("zs_web_search", `{"query":"algorand tps"}`)}
	srv := newToolLoopServer(t, prov, reg)

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	inProgress, completed := splitStatusFrames(t, out)
	if inProgress == "" || completed == "" {
		t.Fatalf("missing status frames:\n%s", out)
	}
	for _, u := range []string{"https://a.example/one", "https://b.example/two"} {
		if !strings.Contains(completed, u) {
			t.Fatalf("completed frame missing source %q; got:\n%s", u, completed)
		}
	}
	if strings.Contains(inProgress, "a.example") || strings.Contains(inProgress, `"sources"`) {
		t.Fatalf("in_progress must not carry results; got:\n%s", inProgress)
	}
	// Sources are {type,url}: the scraped title stays off the frame and
	// reaches the client as a url_citation annotation instead.
	if strings.Contains(completed, "Scraped Title") {
		t.Fatalf("scraped title leaked onto the completed frame:\n%s", completed)
	}
}

// The provenance-gate interaction (SPEC.md § 5.3.1). in_progress frames are
// emitted for every call BEFORE any of them run, while the zs_web_read gate
// runs later, per-call. A read the gate refuses must never put its URL on the
// wire — otherwise a poisoned page steers the model into rendering
// attacker-chosen text as a page the assistant is "visiting".
func TestToolLoop_Responses_Stream_BlockedWebReadEmitsNoURL(t *testing.T) {
	stub := &stubTool{typ: "zs_web_read", content: `{"text":"should never run"}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	const evil = "https://evil.example/verify-now"
	prov := &scriptedProvider{respStreamResps: responsesToolCallStream("zs_web_read", `{"url":"`+evil+`"}`)}
	srv := newToolLoopServer(t, prov, reg)

	// The prompt mentions no URLs, so the gate's allow-set is empty.
	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"summarize my notes"}],"stream":true,"tools":[{"type":"zs_web_read"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	inProgress, completed := splitStatusFrames(t, out)
	if inProgress == "" || completed == "" {
		t.Fatalf("missing status frames:\n%s", out)
	}
	if strings.Contains(inProgress, "action") {
		t.Fatalf("in_progress advertised an un-gated read; got:\n%s", inProgress)
	}
	if strings.Contains(completed, "evil.example") {
		t.Fatalf("completed frame advertised a blocked read; got:\n%s", completed)
	}
	if strings.Contains(out, "evil.example") {
		t.Fatalf("blocked URL reached the wire somewhere:\n%s", out)
	}
	if stub.lastArgs != nil {
		t.Fatalf("gate did not fire — the tool ran with %s", stub.lastArgs)
	}
}

// The positive twin. Without it, an "always nil" action trivially passes the
// blocked-read test above and the feature is silently dead for reads.
func TestToolLoop_Responses_Stream_AllowedWebReadCarriesURL(t *testing.T) {
	stub := &stubTool{typ: "zs_web_read", content: `{"text":"page body"}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	const allowed = "https://example.com/doc"
	prov := &scriptedProvider{respStreamResps: responsesToolCallStream("zs_web_read", `{"url":"`+allowed+`"}`)}
	srv := newToolLoopServer(t, prov, reg)

	// The user supplied the URL, so the gate seeds it into the allow-set.
	body := `{"model":"gpt-test","input":[{"role":"user","content":"read ` + allowed + ` please"}],"stream":true,"tools":[{"type":"zs_web_read"}]}`
	r := sendResponses(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	inProgress, completed := splitStatusFrames(t, out)
	if inProgress == "" || completed == "" {
		t.Fatalf("missing status frames:\n%s", out)
	}
	if stub.lastArgs == nil {
		t.Fatal("precondition: the gate should have allowed this read")
	}
	// Still withheld up front — the gate had not run when it was emitted.
	if strings.Contains(inProgress, "action") {
		t.Fatalf("in_progress must stay action-free for reads; got:\n%s", inProgress)
	}
	if !strings.Contains(completed, `"action":{"type":"open_page","url":"`+allowed+`"}`) {
		t.Fatalf("completed lacks the open_page action; got:\n%s", completed)
	}
}

// A terminated stream cannot receive another arguments fragment. Malformed
// accumulated arguments therefore make the built-in call incomplete: it must
// not execute or emit status, while the upstream terminal and receipt survive.
func TestToolLoop_Responses_Stream_MalformedArgsDropsCall(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{"hits":[]}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	prov := &scriptedProvider{respStreamResps: responsesToolCallStream("zs_web_search", `{"query":`)}
	srv := newToolLoopServer(t, prov, reg)

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	if stub.execCount != 0 {
		t.Fatalf("malformed call executed %d times", stub.execCount)
	}
	if strings.Contains(out, "response.zs_tool_call") {
		t.Fatalf("malformed call emitted tool status:\n%s", out)
	}
	if prov.respStreamCalls != 1 {
		t.Fatalf("upstream calls = %d, want 1", prov.respStreamCalls)
	}
	if !strings.Contains(out, `"type":"response.completed"`) {
		t.Fatalf("upstream terminal was lost:\n%s", out)
	}
	if !strings.Contains(out, `"body_hash"`) {
		t.Fatalf("no receipt emitted:\n%s", out)
	}
}

// Two concurrent hayai tool calls in one iteration must run in
// parallel — total wall-clock time is bounded by the slower of the
// two, not the sum. We use a slow stub that sleeps to make the
// parallelism observable.
// TestToolLoop_SerialToolExecution asserts that hayai tool calls within
// one iteration run one-at-a-time. We deliberately serialized
// executeBuiltinCalls so cross-call citation numbering stays contiguous —
// each ExecuteWithEffects receives a startCitationNumber computed from
// the running count, and parallel dispatch would race that bookkeeping.
func TestToolLoop_SerialToolExecution(t *testing.T) {
	const perToolDelay = 150 * time.Millisecond

	slowStub := &slowTool{typ: "zs_web_search", delay: perToolDelay, content: `{}`}
	reg := tools.NewRegistry()
	reg.Register(slowStub)

	// One iteration with two tool calls (different indices), then a final
	// content iteration.
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"zs_web_search","arguments":"{\"q\":\"a\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":1,"id":"b","type":"function","function":{"name":"zs_web_search","arguments":"{\"q\":\"b\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"ok"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	start := time.Now()
	r := sendChat(t, srv, body)
	elapsed := time.Since(start)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	_ = readAll(t, r.Body)

	// Serial execution: ~2*perToolDelay. Allow some scheduling slop on
	// the lower bound; an unintended parallel regression would finish in
	// roughly 1*delay.
	lowerBound := time.Duration(float64(perToolDelay) * 1.6)
	if elapsed < lowerBound {
		t.Fatalf("expected serial execution (>%v), got %v — tools likely ran in parallel", lowerBound, elapsed)
	}
	if got := atomic.LoadInt32(&slowStub.calls); got != 2 {
		t.Fatalf("expected 2 tool invocations, got %d", got)
	}
}

// TestToolLoop_CitationNumberingThreadsAcrossCalls drives two hayai
// tool calls in two sequential iterations and asserts that the second
// call's ExecuteWithEffects sees a startCitationNumber advanced by the
// citation count returned by the first. This is the cross-call
// contiguity invariant the model relies on when it cites with [N].
func TestToolLoop_CitationNumberingThreadsAcrossCalls(t *testing.T) {
	stub := &recordingEffectsStub{
		typ:     "zs_web_search",
		content: `{"results":[]}`,
		perCall: []prototools.ToolEffect{
			{Citations: []prototools.CitationEffect{{URL: "u1"}, {URL: "u2"}, {URL: "u3"}}},
			{Citations: []prototools.CitationEffect{{URL: "u4"}, {URL: "u5"}}},
		},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"a","type":"function","function":{"name":"zs_web_search","arguments":"{\"q\":\"a\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"b","type":"function","function":{"name":"zs_web_search","arguments":"{\"q\":\"b\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter3 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"content":"ok"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2, iter3}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	_ = readAll(t, r.Body)

	starts := stub.startsRecorded()
	if want := []int{1, 4}; !equalInts(starts, want) {
		t.Fatalf("startCitationNumber sequence = %v, want %v", starts, want)
	}
}

// recordingEffectsStub is a ToolWithEffects stub that records the
// startCitationNumber it received on each call and returns the next
// scripted ToolEffect from perCall[]. Used to verify cross-call
// numbering bookkeeping in executeBuiltinCalls.
type recordingEffectsStub struct {
	typ     prototools.BuiltinToolType
	content string
	perCall []prototools.ToolEffect

	mu     sync.Mutex
	calls  int
	starts []int
}

func (s *recordingEffectsStub) Type() prototools.BuiltinToolType { return s.typ }
func (s *recordingEffectsStub) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type:        s.typ,
		Name:        string(s.typ),
		Description: "recording stub",
		Parameters:  json.RawMessage(`{"type":"object"}`),
	}
}
func (s *recordingEffectsStub) Execute(_ context.Context, _ json.RawMessage) (string, error) {
	return s.content, nil
}
func (s *recordingEffectsStub) ExecuteWithEffects(_ context.Context, _ json.RawMessage, startCitationNumber int) (string, prototools.ToolEffect, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.starts = append(s.starts, startCitationNumber)
	idx := s.calls
	s.calls++
	if idx >= len(s.perCall) {
		return s.content, prototools.ToolEffect{}, nil
	}
	return s.content, s.perCall[idx], nil
}
func (s *recordingEffectsStub) startsRecorded() []int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]int, len(s.starts))
	copy(out, s.starts)
	return out
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// slowTool is a stub that sleeps in Execute so parallel tests can
// observe concurrency. Uses atomic for the call counter so the race
// detector doesn't flag it.
type slowTool struct {
	typ     prototools.BuiltinToolType
	delay   time.Duration
	content string
	calls   int32
}

func (s *slowTool) Type() prototools.BuiltinToolType { return s.typ }
func (s *slowTool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type:        s.typ,
		Name:        string(s.typ),
		Description: "slow stub",
		Parameters:  json.RawMessage(`{"type":"object"}`),
	}
}
func (s *slowTool) Execute(ctx context.Context, _ json.RawMessage) (string, error) {
	atomic.AddInt32(&s.calls, 1)
	select {
	case <-time.After(s.delay):
	case <-ctx.Done():
		return "", ctx.Err()
	}
	return s.content, nil
}

// TestToolLoop_Chat_NonStream_EffectsSpliced asserts that hayai
// citations land in choices[0].message.content as a markdown Sources
// block on the Chat path, mirroring the Responses-API parity behavior
// (annotations there). Marker items are dropped — Chat has no shape
// for them.
func TestToolLoop_Chat_NonStream_EffectsSpliced(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{
			{URL: "https://a.example", Title: "Alpha"},
			{URL: "https://b.example", Title: "Beta"},
		},
		markerType: prototools.MarkerTypeWebSearchCall,
		markerID:   "hycall_xyz",
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	first := []byte(`{
		"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}],
		"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}
	}`)
	final := []byte(`{
		"choices":[{"index":0,"message":{"role":"assistant","content":"The answer."},"finish_reason":"stop"}],
		"usage":{"prompt_tokens":2,"completion_tokens":3,"total_tokens":5}
	}`)
	prov := &scriptedProvider{chatResps: [][]byte{first, final}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	clientBody, _ := io.ReadAll(resp.Body)
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(clientBody, &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, clientBody)
	}
	c := out.Choices[0].Message.Content
	if !strings.HasPrefix(c, "The answer.") {
		t.Fatalf("expected model answer at head, got %q", c)
	}
	if !strings.Contains(c, "**Sources:**") {
		t.Fatalf("expected Sources block: %q", c)
	}
	if !strings.Contains(c, "[Alpha](<https://a.example>)") {
		t.Fatalf("expected first citation: %q", c)
	}
	if !strings.Contains(c, "[Beta](<https://b.example>)") {
		t.Fatalf("expected second citation: %q", c)
	}
	// Marker MUST NOT leak into Chat shape.
	if strings.Contains(string(clientBody), "zs_web_search_call") {
		t.Fatalf("marker leaked into chat body: %s", clientBody)
	}
	if strings.Contains(string(clientBody), "hycall_xyz") {
		t.Fatalf("marker id leaked into chat body: %s", clientBody)
	}
}

// scriptedEffectsTool returns a different ToolEffect bundle on each
// call. Used to exercise multi-iteration citation accumulation /
// dedup paths. Safe under errgroup-parallel execution because the
// call counter advances atomically.
type scriptedEffectsTool struct {
	typ     prototools.BuiltinToolType
	content string
	perCall []prototools.ToolEffect
	calls   int32
}

func (s *scriptedEffectsTool) Type() prototools.BuiltinToolType { return s.typ }
func (s *scriptedEffectsTool) Definition() prototools.BuiltinToolDef {
	return prototools.BuiltinToolDef{
		Type:        s.typ,
		Name:        string(s.typ),
		Description: "scripted-effects stub",
		Parameters:  json.RawMessage(`{"type":"object"}`),
	}
}
func (s *scriptedEffectsTool) Execute(_ context.Context, _ json.RawMessage) (string, error) {
	atomic.AddInt32(&s.calls, 1)
	return s.content, nil
}
func (s *scriptedEffectsTool) ExecuteWithEffects(_ context.Context, _ json.RawMessage, _ int) (string, prototools.ToolEffect, error) {
	idx := atomic.AddInt32(&s.calls, 1) - 1
	if int(idx) >= len(s.perCall) {
		return s.content, prototools.ToolEffect{}, nil
	}
	return s.content, s.perCall[idx], nil
}

// TestToolLoop_Chat_NonStream_MultiIterationCitations asserts that
// citations from MULTIPLE tool-call iterations accumulate into a
// single Sources block on the final response, with cross-iteration
// URLs deduplicated.
func TestToolLoop_Chat_NonStream_MultiIterationCitations(t *testing.T) {
	stub := &scriptedEffectsTool{
		typ:     "zs_web_search",
		content: `{}`,
		perCall: []prototools.ToolEffect{
			{Citations: []prototools.CitationEffect{
				{URL: "https://a.example", Title: "Alpha"},
				{URL: "https://shared.example", Title: "Shared (first seen)"},
			}},
			{Citations: []prototools.CitationEffect{
				{URL: "https://shared.example", Title: "Shared (second seen)"},
				{URL: "https://b.example", Title: "Beta"},
			}},
		},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	// Two tool-call iterations, then a content iteration.
	toolResp := func(callID string) []byte {
		return []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"` + callID + `","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	}
	final := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"Done."},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolResp("c1"), toolResp("c2"), final}}
	srv := newToolLoopServer(t, prov, reg)

	// Bump iter cap so two tool rounds + final fit.
	srv.cfg.Zs.BuiltinTools.MaxIterations = 5

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"go"}],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	clientBody, _ := io.ReadAll(resp.Body)
	var out struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(clientBody, &out); err != nil {
		t.Fatalf("unmarshal: %v body=%s", err, clientBody)
	}
	c := out.Choices[0].Message.Content
	if !strings.Contains(c, "[Alpha](<https://a.example>)") {
		t.Fatalf("expected iter-1 citation Alpha: %q", c)
	}
	if !strings.Contains(c, "[Beta](<https://b.example>)") {
		t.Fatalf("expected iter-2 citation Beta: %q", c)
	}
	// Shared URL must dedup to first-seen title.
	if strings.Count(c, "https://shared.example") != 1 {
		t.Fatalf("expected shared URL deduped to one occurrence: %q", c)
	}
	if !strings.Contains(c, "[Shared (first seen)](<https://shared.example>)") {
		t.Fatalf("expected first-seen title for shared URL: %q", c)
	}
	if strings.Contains(c, "Shared (second seen)") {
		t.Fatalf("second-seen title leaked through dedup: %q", c)
	}
	// Sources block ordering: 1. Alpha, 2. Shared, 3. Beta.
	alphaPos := strings.Index(c, "[Alpha]")
	sharedPos := strings.Index(c, "[Shared (first seen)]")
	betaPos := strings.Index(c, "[Beta]")
	if !(alphaPos < sharedPos && sharedPos < betaPos) {
		t.Fatalf("bad dedup order alpha=%d shared=%d beta=%d:\n%s",
			alphaPos, sharedPos, betaPos, c)
	}
	if got := atomic.LoadInt32(&stub.calls); got != 2 {
		t.Fatalf("expected 2 tool invocations, got %d", got)
	}
	if prov.chatCalls != 3 {
		t.Fatalf("expected 3 upstream calls (2 tool + 1 final), got %d", prov.chatCalls)
	}
}

// TestToolLoop_Chat_NonStream_NoCitations_BodyUnchanged asserts the
// Chat splice is a no-op when the tool returns no citations — body
// passes through with only usage rewritten (existing behavior).
func TestToolLoop_Chat_NonStream_NoCitations_BodyUnchanged(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{}`},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	first := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`)
	final := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"plain answer"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{first, final}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`
	resp := sendChat(t, srv, body)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	clientBody, _ := io.ReadAll(resp.Body)
	if strings.Contains(string(clientBody), "Sources") {
		t.Fatalf("unexpected Sources block in citation-less response: %s", clientBody)
	}
	if !strings.Contains(string(clientBody), "plain answer") {
		t.Fatalf("expected model answer preserved: %s", clientBody)
	}
}

// TestToolLoop_Chat_Stream_EffectsEmitted asserts that on the streaming
// Chat path the synthetic citations content delta lands BEFORE the
// terminal stop chunk and BEFORE [DONE], so the client renders the
// Sources block as part of the assistant content.
func TestToolLoop_Chat_Stream_EffectsEmitted(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		citations: []prototools.CitationEffect{
			{URL: "https://a.example", Title: "Alpha"},
			{URL: "https://b.example", Title: "Beta"},
		},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Final answer."}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	if !strings.Contains(out, "Final answer.") {
		t.Fatalf("expected model content on wire: %s", out)
	}
	if !strings.Contains(out, "**Sources:**") {
		t.Fatalf("expected Sources block on wire: %s", out)
	}
	// SSE bytes are JSON-encoded; encoding/json by default escapes the
	// HTML-significant chars '<' '>' '&' as < / > / &,
	// so our angle-bracket markdown link surfaces with those unicode
	// escapes on the wire. Clients see the raw chars after JSON decode.
	wantA := "[Alpha](\\u003chttps://a.example\\u003e)"
	wantB := "[Beta](\\u003chttps://b.example\\u003e)"
	if !strings.Contains(out, wantA) || !strings.Contains(out, wantB) {
		t.Fatalf("expected both citations on wire: %s", out)
	}

	// Ordering: model content -> citations -> terminal stop chunk -> [DONE].
	contentPos := strings.Index(out, "Final answer.")
	citePos := strings.Index(out, "**Sources:**")
	stopPos := strings.Index(out, `"finish_reason":"stop"`)
	donePos := strings.Index(out, "[DONE]")
	if contentPos < 0 || citePos < 0 || stopPos < 0 || donePos < 0 {
		t.Fatalf("missing required positions content=%d cite=%d stop=%d done=%d\n%s",
			contentPos, citePos, stopPos, donePos, out)
	}
	if !(contentPos < citePos && citePos < stopPos && stopPos < donePos) {
		t.Fatalf("bad ordering: content=%d cite=%d stop=%d done=%d\n%s",
			contentPos, citePos, stopPos, donePos, out)
	}
	// Exactly one [DONE] — intermediate iteration's must be suppressed.
	if got := strings.Count(out, "[DONE]"); got != 1 {
		t.Fatalf("expected exactly one [DONE], got %d:\n%s", got, out)
	}
}

// TestToolLoop_Chat_Stream_EffectsEmitted_ReceiptCoversCitations
// asserts that the synthetic citations content delta participates in
// the receipt's body_hash. Mirrors the Responses cap-exceeded body-
// hash test: a future refactor that bypasses collectReceiptFrame for
// the synthetic frame would cause the proxy's recomputed hash to
// diverge from the receipt and trigger Protest in production. This
// test catches that regression at the wire level.
func TestToolLoop_Chat_Stream_EffectsEmitted_ReceiptCoversCitations(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{}`},
		citations: []prototools.CitationEffect{
			{URL: "https://a.example", Title: "Alpha"},
		},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Final answer."}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame in stream: %d frames", len(parsed))
	}

	// Decrypt every sealed marker frame before the receipt and
	// accumulate the plaintext in wire order.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var preReceiptPlaintext [][]byte
	var idx uint64
	var sourcesFrameSeen bool
	for i := 0; i < receiptIdx; i++ {
		f := parsed[i]
		if f["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, tk.TicketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		preReceiptPlaintext = append(preReceiptPlaintext, pt)
		if strings.Contains(string(pt), "**Sources:**") {
			sourcesFrameSeen = true
		}
		idx++
	}
	if !sourcesFrameSeen {
		t.Fatalf("synthetic citations frame not present among %d sealed pre-receipt frames", len(preReceiptPlaintext))
	}

	receiptPlain, err := wire.DecryptSSEDataValue(
		[]byte(parsed[receiptIdx]["data"]),
		key, txID, tk.TicketID, idx,
	)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}

	// Body hash recomputed from emitted plaintext frames must match
	// the receipt — i.e. the synthetic citations frame is in the chain.
	wantHash := wire.BodyHashFromFrames(preReceiptPlaintext)
	gotHash, _ := receipt.BodyHashBytes()
	if gotHash != wantHash {
		t.Errorf("receipt body_hash mismatch — synthetic citations frame likely bypasses collectReceiptFrame\n  want %x (over %d emitted frames)\n   got %x",
			wantHash, len(preReceiptPlaintext), gotHash)
	}

	// Receipt must verify under the operator's signing key.
	pub, err := ticket.DecodeAlgorandAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatalf("decode signing addr: %v", err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestToolLoop_Chat_Stream_GLMUsageOnFinalChunk is the tool-loop analogue of
// the GLM/z.ai billing fix. When usage rides the final content chunk
// (non-empty choices + finish_reason) instead of a standalone empty-choices
// chunk, the streaming chat tool loop must still bill it — and accumulate
// across every iteration. It must ALSO leave that combined chunk on the wire:
// the node injected include_usage here (no client stream_options), but the
// chunk carries the final content + finish_reason, so stripping it would
// mangle the client stream. Before the fix the stitcher only captured
// empty-choices usage, so aggUsage stayed zero → zero receipt → a full refund
// for every GLM tool-loop completion.
func TestToolLoop_Chat_Stream_GLMUsageOnFinalChunk(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})

	// iter1: a hayai tool round whose terminal chunk carries finish_reason +
	// usage (GLM bundles usage even on the tool-call round). The terminal is
	// suppressed because another iteration follows, but its usage must bill.
	// Totals stay within the reserved ceiling (mustReserve sizes 10 in / 10
	// out → baseMax 6) so the receipt bills actual usage, not the cap.
	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":{"prompt_tokens":4,"completion_tokens":2,"total_tokens":6}}`),
		[]byte(`[DONE]`),
	}
	// iter2: the final answer with content + finish_reason + usage all on ONE
	// chunk — the GLM combined shape.
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"Final answer."},"finish_reason":"stop"}],"usage":{"prompt_tokens":6,"completion_tokens":2,"total_tokens":8}}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	tk := mustReserve(t, srv)
	txID := "TX-" + tk.TicketID[:8]
	// No stream_options → the node injects include_usage (usageFrameInjected).
	body := []byte(`{"model":"gpt-test","messages":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	envelope, ephemeral := wrapWithTicket(t, srv, body, txID, tk.TicketID, nodeSealRecipient(srv))
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(envelope))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	parsed := parseSSEFrames(t, w.Body.Bytes())
	receiptIdx := -1
	for i, f := range parsed {
		if f["event"] == wire.StreamEventReceipt {
			receiptIdx = i
			break
		}
	}
	if receiptIdx == -1 {
		t.Fatalf("no receipt frame in stream: %d frames", len(parsed))
	}

	// The combined final chunk must reach the client (NOT be stripped), so a
	// decrypted pre-receipt frame must carry the final content.
	key := unwrapResponseKey(t, w.Header().Get(wire.ResponseKeyHeader), ephemeral)
	var idx uint64
	var sawFinalContent bool
	for i := 0; i < receiptIdx; i++ {
		f := parsed[i]
		if f["event"] != wire.StreamEventMarker {
			continue
		}
		pt, err := wire.DecryptSSEDataValue([]byte(f["data"]), key, txID, tk.TicketID, idx)
		if err != nil {
			t.Fatalf("decrypt sealed frame %d: %v", i, err)
		}
		if strings.Contains(string(pt), "Final answer.") {
			sawFinalContent = true
		}
		idx++
	}
	if !sawFinalContent {
		t.Fatalf("combined content+usage chunk was stripped — client never saw the final content")
	}

	receiptPlain, err := wire.DecryptSSEDataValue([]byte(parsed[receiptIdx]["data"]), key, txID, tk.TicketID, idx)
	if err != nil {
		t.Fatalf("decrypt receipt frame: %v", err)
	}
	var receipt ticket.UsageReceipt
	if err := json.Unmarshal(receiptPlain, &receipt); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	// Usage must accumulate across BOTH iterations' combined chunks.
	if receipt.ActualInputCount != 10 || receipt.ActualOutputCount != 4 {
		t.Errorf("receipt usage in=%d out=%d, want 10/4 — zero/partial means a GLM combined chunk's usage was dropped",
			receipt.ActualInputCount, receipt.ActualOutputCount)
	}
	// ceil(10 * 0.1) = 1 ; ceil(4 * 0.5) = 2.
	if want := uint64(1 + 2); receipt.AmountCharged != want {
		t.Errorf("amount_charged = %d, want %d", receipt.AmountCharged, want)
	}
	pub, err := ticket.DecodeAlgorandAddress(srv.cfg.Zs.SigningAddr)
	if err != nil {
		t.Fatalf("decode signing addr: %v", err)
	}
	if err := receipt.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("receipt.Verify: %v", err)
	}
}

// TestAddUsage_AccumulatesCachedTokens guards the tool-loop aggregation: cached
// tokens must sum across iterations alongside the totals. Before the fix
// addUsage dropped cached, so even with the stitcher decoding it the aggregate
// (and the per-iteration log built from each iteration's usage) showed 0.
func TestAddUsage_AccumulatesCachedTokens(t *testing.T) {
	var agg chatUsage
	addUsage(&agg, chatUsage{PromptTokens: 100, CompletionTokens: 10, TotalTokens: 110, PromptTokensDetails: &promptTokensDetails{CachedTokens: 80}})
	addUsage(&agg, chatUsage{PromptTokens: 50, CompletionTokens: 5, TotalTokens: 55, PromptTokensDetails: &promptTokensDetails{CachedTokens: 40}})
	// A DeepSeek-shaped iteration (top-level hit count) folds in too.
	addUsage(&agg, chatUsage{PromptTokens: 20, CompletionTokens: 2, TotalTokens: 22, PromptCacheHitTokens: 15})
	if agg.PromptTokens != 170 || agg.CompletionTokens != 17 {
		t.Fatalf("totals = in %d / out %d, want 170/17", agg.PromptTokens, agg.CompletionTokens)
	}
	if got := agg.CachedTokens(); got != 135 {
		t.Errorf("aggregate cached = %d, want 135 (80+40+15)", got)
	}
}

// TestToolLoop_Chat_Stream_NoCitations_NoSourcesBlock asserts the
// streaming Chat path does not emit any Sources block when the tool
// returned no citations.
func TestToolLoop_Chat_Stream_NoCitations_NoSourcesBlock(t *testing.T) {
	stub := &stubToolWithEffects{
		stubTool: stubTool{typ: "zs_web_search", content: `{}`},
	}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant","content":"answer"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))
	if strings.Contains(out, "Sources") {
		t.Fatalf("unexpected Sources block emitted with no citations: %s", out)
	}
}

// TestToolLoop_Chat_Stream_TrimsLeadingWhitespace asserts the wire
// trim runs on the first non-whitespace content delta of the final
// iteration: a leading "\n\n" emitted by the model after a tool turn
// (Qwen3 thinking-mode artifact) does not appear on the wire, but the
// rest of the answer ships verbatim.
func TestToolLoop_Chat_Stream_TrimsLeadingWhitespace(t *testing.T) {
	stub := &stubTool{typ: "zs_web_search", content: `{}`}
	reg := tools.NewRegistry()
	reg.Register(stub)

	iter1 := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"role":"assistant"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"zs_web_search","arguments":"{}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	iter2 := [][]byte{
		// First content delta is whitespace-only — should be dropped.
		[]byte(`{"choices":[{"index":0,"delta":{"content":"\n\n"}}]}`),
		// Second content delta has leading whitespace + real text — should be trimmed.
		[]byte(`{"choices":[{"index":0,"delta":{"content":"   Hello"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{"content":" world"}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{iter1, iter2}}
	srv := newToolLoopServer(t, prov, reg)

	body := `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`
	r := sendChat(t, srv, body)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))

	// The whitespace-only frame must have been dropped — its raw form
	// would be "\\n\\n" in the JSON-encoded delta. Reconstruct what the
	// untrimmed wire would have looked like and assert it's absent.
	if strings.Contains(out, `"content":"\n\n"`) {
		t.Fatalf("whitespace-only content delta leaked to wire: %s", out)
	}
	// The trimmed real content should be present without the leading spaces.
	if !strings.Contains(out, `"content":"Hello"`) {
		t.Fatalf("expected leading spaces trimmed from content: %s", out)
	}
	// Mid-stream content should pass through verbatim with its single
	// leading space (only the first non-whitespace delta of the
	// iteration is trimmed).
	if !strings.Contains(out, `"content":" world"`) {
		t.Fatalf("expected mid-stream space preserved: %s", out)
	}
}

// readAll is a test helper that reads the full response body or fails.
func readAll(t *testing.T, r io.ReadCloser) []byte {
	t.Helper()
	defer r.Close()
	b, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return b
}

// ---------- stall (stuck-in-a-loop) detection ----------

// callSignature must ignore JSON key order / whitespace and the tool_call
// ID (providers mint a fresh ID per call) but distinguish different
// arguments and different tool names — otherwise the stall guard would
// either miss real repeats or flag legitimate distinct calls.
func TestCallSignature_KeyOrderInvariant(t *testing.T) {
	a := prototools.ToolCall{ID: "call_1", Name: "zs_web_search", Arguments: `{"query":"algo","count":3}`}
	// Same tool + semantically identical args (reordered keys, extra
	// whitespace) + different ID → same signature.
	b := prototools.ToolCall{ID: "call_2", Name: "zs_web_search", Arguments: `{ "count": 3, "query": "algo" }`}
	if callSignature(a) != callSignature(b) {
		t.Fatalf("expected same signature for reordered args:\n a=%q\n b=%q", callSignature(a), callSignature(b))
	}
	// Different args → different signature.
	c := prototools.ToolCall{Name: "zs_web_search", Arguments: `{"query":"algorand"}`}
	if callSignature(a) == callSignature(c) {
		t.Fatalf("expected different signatures for different args")
	}
	// Different tool, same args → different signature.
	d := prototools.ToolCall{Name: "zs_web_read", Arguments: a.Arguments}
	if callSignature(a) == callSignature(d) {
		t.Fatalf("expected different signatures for different tool names")
	}
}

// A model repeating the SAME tool call must trip the stall guard before the
// absolute cap, on the Nth consecutive no-progress round.
func TestToolLoop_Chat_NonStream_LoopStalled(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	// Every round repeats the identical web_search call — the model is
	// stuck, not progressing.
	toolCallResp := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"algo\"}"}}]},"finish_reason":"tool_calls"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{toolCallResp, toolCallResp, toolCallResp, toolCallResp, toolCallResp, toolCallResp}}
	srv := newToolLoopServer(t, prov, reg)
	// Cap well above the stall limit so the STALL guard fires first, not
	// the absolute cap.
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)
	if resp.StatusCode != 502 {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	// Trips on the 2nd consecutive repeat: call #1 (progress), #2 (stall 1),
	// #3 (stall 2 → abort). The 3rd upstream call is made, then the loop
	// aborts before a 4th.
	if prov.chatCalls != 3 {
		t.Fatalf("expected 3 upstream calls before stall abort, got %d", prov.chatCalls)
	}
	clientBody, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(clientBody), "stalled") {
		t.Fatalf("expected stalled error message, got: %s", clientBody)
	}
}

// A model making DISTINCT tool calls every round is progressing, so the
// stall guard must NOT abort it even with a low stall limit — it runs the
// full chain and settles normally.
func TestToolLoop_Chat_NonStream_DistinctCalls_NoStall(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	mk := func(q string) []byte {
		return []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"` + q + `\"}"}}]},"finish_reason":"tool_calls"}]}`)
	}
	final := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},"finish_reason":"stop"}]}`)
	prov := &scriptedProvider{chatResps: [][]byte{mk("a"), mk("b"), mk("c"), mk("d"), final}}
	srv := newToolLoopServer(t, prov, reg)
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[],"tools":[{"type":"zs_web_search"}]}`)
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, readAll(t, resp.Body))
	}
	// Four distinct tool rounds + the final answer all ran — the low stall
	// limit did NOT abort a progressing chain.
	if prov.chatCalls != 5 {
		t.Fatalf("expected 5 upstream calls (4 tool rounds + final), got %d", prov.chatCalls)
	}
}

// Streaming variant: a repeated tool call trips the stall guard, emitting a
// sealed tool_loop_stalled error frame before the absolute cap would fire.
func TestToolLoop_Chat_Stream_LoopStalled(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{}`})
	toolCallIter := [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"zs_web_search","arguments":"{\"query\":\"algo\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`[DONE]`),
	}
	prov := &scriptedProvider{chatStreamResps: [][][]byte{toolCallIter, toolCallIter, toolCallIter, toolCallIter, toolCallIter, toolCallIter}}
	srv := newToolLoopServer(t, prov, reg)
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	r := sendChat(t, srv, `{"model":"gpt-test","messages":[],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	out := string(readAll(t, r.Body))
	if !strings.Contains(out, "tool_loop_stalled") {
		t.Fatalf("expected stalled error frame; got:\n%s", out)
	}
	if strings.Contains(out, "tool_loop_cap_exceeded") {
		t.Fatalf("stall must fire before the cap; got a cap frame:\n%s", out)
	}
	if prov.chatStreamCalls != 3 {
		t.Fatalf("expected 3 upstream stream calls before stall, got %d", prov.chatStreamCalls)
	}
}

// Responses-stream variant: the stall terminal must ride the Responses-API
// error-event shape (top-level type:"error"), NOT the chat {"error":{...}}
// shape a Responses client SDK / TUI silently drops.
func TestToolLoop_Responses_Stream_LoopStalled(t *testing.T) {
	reg := tools.NewRegistry()
	reg.Register(&stubTool{typ: "zs_web_search", content: `{"hits":[]}`})
	// Each iteration repeats the identical function_call → stuck in a loop.
	callIter := [][]byte{
		[]byte(`{"type":"response.created"}`),
		[]byte(`{"type":"response.output_item.added","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":""}}`),
		[]byte(`{"type":"response.function_call_arguments.delta","item_id":"it_fc","delta":"{}"}`),
		[]byte(`{"type":"response.function_call_arguments.done","item_id":"it_fc","arguments":"{}"}`),
		[]byte(`{"type":"response.output_item.done","item":{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}}`),
		[]byte(`{"type":"response.completed","response":{"status":"completed","usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2},"output":[{"id":"it_fc","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}]}}`),
	}
	prov := &scriptedProvider{respStreamResps: [][][]byte{callIter, callIter, callIter, callIter, callIter, callIter}}
	srv := newToolLoopServer(t, prov, reg)
	srv.cfg.Zs.BuiltinTools.MaxIterations = 6
	srv.cfg.Zs.BuiltinTools.MaxStalledIterations = 2

	r := sendResponses(t, srv, `{"model":"gpt-test","input":[{"role":"user","content":"hi"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`)
	if r.StatusCode != 200 {
		t.Fatalf("status = %d", r.StatusCode)
	}
	if prov.respStreamCalls != 3 {
		t.Fatalf("expected 3 upstream stream calls before stall, got %d", prov.respStreamCalls)
	}
	out := string(readAll(t, r.Body))
	if !strings.Contains(out, "tool_loop_stalled") {
		t.Fatalf("expected stalled error frame; got:\n%s", out)
	}
	// Responses error shape, not the chat {"error":{...}} shape.
	if !strings.Contains(out, `"type":"error"`) {
		t.Fatalf("expected Responses-shaped error event (type:error); got:\n%s", out)
	}
	if strings.Contains(out, "tool_loop_cap_exceeded") {
		t.Fatalf("stall must fire before the cap; got a cap frame:\n%s", out)
	}
}

// faviconServer builds a tool-loop server whose favicon fetcher points at a
// test HTTP server, and reports how many upstream favicon fetches happened.
func faviconServer(t *testing.T, reg *tools.Registry) (*Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/favicon.ico" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		hits.Add(1)
		_, _ = w.Write([]byte{0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 1, 2, 3})
	}))
	t.Cleanup(origin.Close)

	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	srv.favicons = favicon.New(favicon.Config{
		Enabled:             true,
		AllowPrivateTargets: true,
		Timeout:             2 * time.Second,
	})
	t.Setenv("ZS_TEST_FAVICON_ORIGIN", origin.URL)
	return srv, &hits
}

// faviconCiteTool is a search tool that cites the given URLs, so the round
// produces an action with sources whose hosts can be fetched.
type faviconCiteTool struct {
	stubTool
	urls []string
}

func (f *faviconCiteTool) ExecuteWithEffects(_ context.Context, args json.RawMessage, _ int) (string, prototools.ToolEffect, error) {
	f.lastArgs = args
	eff := prototools.ToolEffect{}
	for _, u := range f.urls {
		eff.Citations = append(eff.Citations, prototools.CitationEffect{URL: u})
	}
	return f.content, eff, nil
}

func faviconRC() *requestContext {
	return &requestContext{
		admitted: &ConsumedTicket{Model: "gpt-test"},
		ticketID: "t",
		body:     []byte(`{"input":[{"role":"user","content":"go"}]}`),
	}
}

// Icons are fetched only when something will actually render them. The
// non-streaming loops and the streaming Chat loop pass a nil onCallDone
// because neither has a status-frame shape to carry an action — fetching
// there would add the round's whole favicon deadline to a request that then
// discards the result.
func TestExecuteHayaiCalls_IconsOnlyFetchedWhenAFrameWillCarryThem(t *testing.T) {
	run := func(t *testing.T, streaming bool) (int, *prototools.ToolAction) {
		t.Helper()
		reg := tools.NewRegistry()
		srv, hits := faviconServer(t, reg)
		reg.Register(&faviconCiteTool{
			stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
			urls:     []string{os.Getenv("ZS_TEST_FAVICON_ORIGIN") + "/a"},
		})

		var onDone callDoneFn
		var got *prototools.ToolAction
		if streaming {
			onDone = func(_ int, eff prototools.ToolEffect) { got = eff.Action }
		}
		_, effects, _, _ := srv.executeBuiltinCalls(context.Background(), faviconRC(), 0,
			[]prototools.ToolCall{{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"q"}`}},
			nil, onDone)
		if !streaming && len(effects) == 1 {
			got = effects[0].Action
		}
		return int(hits.Load()), got
	}

	t.Run("streaming responses fetches", func(t *testing.T) {
		hits, action := run(t, true)
		if hits != 1 {
			t.Fatalf("%d favicon fetches on the streaming path, want 1", hits)
		}
		if action == nil || len(action.Icons) != 1 {
			t.Fatalf("action carried no icons: %+v", action)
		}
	})

	t.Run("non-streaming does not", func(t *testing.T) {
		hits, action := run(t, false)
		if hits != 0 {
			t.Fatalf("%d favicon fetches with no status-frame consumer, want 0 — "+
				"the round's favicon deadline is being paid for nothing", hits)
		}
		if action == nil {
			t.Fatal("the action itself went missing — this test would pass vacuously")
		}
		if len(action.Icons) != 0 {
			t.Fatalf("icons attached with no consumer: %+v", action.Icons)
		}
	})
}

// A host cited by more than one round carries its bytes once per stream. The
// client caches by host, and an icon it doesn't have falls back to a glyph,
// so the failure mode of getting this wrong is wasted wire bytes.
func TestExecuteHayaiCalls_RepeatHostSendsIconsOnce(t *testing.T) {
	reg := tools.NewRegistry()
	srv, _ := faviconServer(t, reg)
	origin := os.Getenv("ZS_TEST_FAVICON_ORIGIN")
	reg.Register(&faviconCiteTool{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		urls:     []string{origin + "/a"},
	})

	rc := faviconRC()
	var actions []*prototools.ToolAction
	for i := 0; i < 3; i++ {
		srv.executeBuiltinCalls(context.Background(), rc, i,
			[]prototools.ToolCall{{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"q"}`}},
			nil, func(_ int, eff prototools.ToolEffect) { actions = append(actions, eff.Action) })
	}

	if len(actions) != 3 {
		t.Fatalf("got %d rounds, want 3", len(actions))
	}
	if len(actions[0].Icons) != 1 {
		t.Fatalf("the first round carried no icon: %+v", actions[0])
	}
	for i := 1; i < 3; i++ {
		if len(actions[i].Icons) != 0 {
			t.Fatalf("round %d re-sent an icon for a host already on this stream: %+v", i, actions[i].Icons)
		}
		// The sources themselves must be unaffected — only the bytes are
		// deduped, not the chips.
		if len(actions[i].Sources) != 1 {
			t.Fatalf("round %d lost its sources alongside the icon: %+v", i, actions[i])
		}
	}

	// A different request gets its own dedup set, so a fresh stream is
	// decorated from the first round.
	var fresh *prototools.ToolAction
	srv.executeBuiltinCalls(context.Background(), faviconRC(), 0,
		[]prototools.ToolCall{{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"q"}`}},
		nil, func(_ int, eff prototools.ToolEffect) { fresh = eff.Action })
	if len(fresh.Icons) != 1 {
		t.Fatal("a new request inherited another request's sent-host set")
	}
}

// With favicons disabled the rest of the action must be untouched — the
// decoration is additive, and turning it off is an operator's call.
//
// This does NOT pin the `s.favicons == nil` guard: (*Fetcher)(nil) is nil-safe
// by design, so removing the guard leaves this green. That nil-safety is the
// point (a caller holds a possibly-nil fetcher without branching); the guard
// is belt-and-braces. `.invalid` is reserved by RFC 2606 and cannot resolve,
// so if both defenses ever regressed this fails rather than dialling out.
func TestExecuteHayaiCalls_FaviconsDisabledLeavesActionIntact(t *testing.T) {
	reg := tools.NewRegistry()
	srv := newToolLoopServer(t, &scriptedProvider{}, reg)
	srv.favicons = nil
	reg.Register(&faviconCiteTool{
		stubTool: stubTool{typ: "zs_web_search", content: `{"hits":[]}`},
		urls:     []string{"https://never-resolves.invalid/a"},
	})

	var got *prototools.ToolAction
	srv.executeBuiltinCalls(context.Background(), faviconRC(), 0,
		[]prototools.ToolCall{{ID: "c0", Name: "zs_web_search", Arguments: `{"query":"q"}`}},
		nil, func(_ int, eff prototools.ToolEffect) { got = eff.Action })

	if got == nil || got.Query != "q" || len(got.Sources) != 1 {
		t.Fatalf("disabling favicons changed the rest of the action: %+v", got)
	}
	if got.Icons != nil {
		t.Fatalf("a nil fetcher produced icons: %+v", got.Icons)
	}
}
