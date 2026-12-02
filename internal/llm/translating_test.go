/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

// fakeChatProvider implements just enough of Provider to drive the
// translator's Response / ResponseStream paths in unit tests.
type fakeChatProvider struct {
	chatBody     []byte
	chatErr      error
	streamFrames []string
	streamErr    error
	gotChatReq   []byte
}

type attestingFakeChatProvider struct {
	*fakeChatProvider
	integrity map[string]ModelWeightsIntegrity
}

func (f *attestingFakeChatProvider) WeightsIntegrity(context.Context) (map[string]ModelWeightsIntegrity, error) {
	return f.integrity, nil
}

func (f *fakeChatProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	buf := make([]byte, len(req))
	copy(buf, req)
	f.gotChatReq = buf
	return f.chatBody, f.chatErr
}

func (f *fakeChatProvider) ChatCompletionStream(_ context.Context, req []byte, emit FrameEmitter) error {
	buf := make([]byte, len(req))
	copy(buf, req)
	f.gotChatReq = buf
	for _, frame := range f.streamFrames {
		if err := emit([]byte(frame)); err != nil {
			return err
		}
	}
	return f.streamErr
}

func (f *fakeChatProvider) Response(_ context.Context, _ []byte) ([]byte, error) {
	return nil, errors.New("fakeChatProvider has no /v1/responses")
}

func (f *fakeChatProvider) ResponseStream(_ context.Context, _ []byte, _ FrameEmitter) error {
	return errors.New("fakeChatProvider has no /v1/responses")
}

func (f *fakeChatProvider) ListModels(_ context.Context) ([]byte, error) {
	return []byte(`{"object":"list","data":[]}`), nil
}

func (f *fakeChatProvider) GetModel(_ context.Context, id string) ([]byte, error) {
	return []byte(`{"id":"` + id + `"}`), nil
}

func (f *fakeChatProvider) DiscoveredModels(_ context.Context) (map[string]DiscoveredModel, error) {
	return nil, nil
}

func TestTranslatingProvider_NonStream(t *testing.T) {
	fake := &fakeChatProvider{
		chatBody: []byte(`{"id":"chatcmpl-abc","object":"chat.completion","created":1700,"model":"qwen-0.5b","choices":[{"index":0,"message":{"role":"assistant","content":"hi!"},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1,"total_tokens":5}}`),
	}
	p := WrapWithResponsesTranslation(fake, nil)
	in := []byte(`{"model":"qwen-0.5b","instructions":"be brief","input":"say hi"}`)
	out, err := p.Response(context.Background(), in)
	if err != nil {
		t.Fatalf("Response: %v", err)
	}
	// Inner saw a chat-shaped request with messages[].
	var chatReq map[string]json.RawMessage
	_ = json.Unmarshal(fake.gotChatReq, &chatReq)
	if _, ok := chatReq["messages"]; !ok {
		t.Errorf("chat request missing messages: %s", fake.gotChatReq)
	}
	if _, ok := chatReq["instructions"]; ok {
		t.Errorf("instructions leaked into chat request: %s", fake.gotChatReq)
	}
	// Outer body is responses-shaped.
	var resp map[string]json.RawMessage
	_ = json.Unmarshal(out, &resp)
	if string(resp["object"]) != `"response"` {
		t.Errorf("object = %s, want \"response\"", resp["object"])
	}
}

func TestTranslatingProvider_NonStreamCarriesUpstreamErrorBody(t *testing.T) {
	// The handler forwards the provider's bytes byte-identical on a
	// non-transient *UpstreamError, so a wrapper that returned nil alongside
	// the error gave the client the right status and an empty body — on the
	// two providers (local, vertexai) whose /v1/responses traffic ALWAYS comes
	// through here.
	// Both body shapes, because they are what separates "carried verbatim"
	// from "run through ChatToResponse on the way out": that call passes an
	// OpenAI envelope through untouched, so the two are indistinguishable on
	// the first case and only diverge on the second, where it yields nothing.
	tests := []struct {
		name string
		body string
	}{
		{
			name: "OpenAI error envelope",
			body: `{"error":{"type":"invalid_request_error","code":"context_length_exceeded","message":"too long"}}`,
		},
		{
			name: "body that is not an OpenAI error object",
			body: "the prompt is larger than the context size",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fake := &fakeChatProvider{
				chatBody: []byte(tc.body),
				chatErr:  &UpstreamError{Status: 400, Code: "context_length_exceeded", Message: "too long"},
			}
			p := WrapWithResponsesTranslation(fake, nil)

			out, err := p.Response(context.Background(), []byte(`{"model":"m","input":"hi"}`))
			var uerr *UpstreamError
			if !errors.As(err, &uerr) {
				t.Fatalf("err = %v (%T), want *UpstreamError", err, err)
			}
			if string(out) != tc.body {
				t.Errorf("body = %q, want the upstream error body verbatim", out)
			}
		})
	}
}

func TestTranslatingProvider_Stream(t *testing.T) {
	fake := &fakeChatProvider{
		streamFrames: []string{
			`{"id":"chatcmpl-x","model":"m","choices":[{"index":0,"delta":{"role":"assistant"},"finish_reason":null}]}`,
			`{"id":"chatcmpl-x","choices":[{"index":0,"delta":{"content":"yo"},"finish_reason":null}]}`,
			`{"id":"chatcmpl-x","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`,
			`{"id":"chatcmpl-x","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}`,
			`[DONE]`,
		},
	}
	p := WrapWithResponsesTranslation(fake, nil)

	var got [][]byte
	emit := func(b []byte) error {
		buf := make([]byte, len(b))
		copy(buf, b)
		got = append(got, buf)
		return nil
	}
	in := []byte(`{"model":"m","input":"hi","stream":true}`)
	if err := p.ResponseStream(context.Background(), in, emit); err != nil {
		t.Fatalf("ResponseStream: %v", err)
	}

	// stream_options.include_usage was forced on the chat request.
	if !bytes.Contains(fake.gotChatReq, []byte(`"include_usage":true`)) {
		t.Errorf("expected include_usage injection, got: %s", fake.gotChatReq)
	}

	// First emitted Responses event is response.created; last is response.completed.
	if len(got) == 0 {
		t.Fatalf("no events emitted")
	}
	first := decodeEvent(t, got[0])
	if first["type"] != "response.created" {
		t.Errorf("first event = %v, want response.created", first["type"])
	}
	last := decodeEvent(t, got[len(got)-1])
	if last["type"] != "response.completed" {
		t.Fatalf("last event = %v, want response.completed", last["type"])
	}
	resp := last["response"].(map[string]any)
	usage := resp["usage"].(map[string]any)
	if usage["input_tokens"].(float64) != 3 || usage["output_tokens"].(float64) != 1 {
		t.Errorf("usage shape wrong: %+v", usage)
	}

	// No event payload may equal the literal [DONE] sentinel — Responses
	// streams don't use it; the chat-completions stream's [DONE] must be
	// swallowed by the translator.
	for _, frame := range got {
		if strings.TrimSpace(string(frame)) == "[DONE]" {
			t.Errorf("[DONE] sentinel leaked into Responses stream")
		}
	}
}

func TestTranslatingProvider_PassthroughChat(t *testing.T) {
	fake := &fakeChatProvider{
		chatBody: []byte(`{"id":"chatcmpl-1"}`),
	}
	p := WrapWithResponsesTranslation(fake, nil)
	in := []byte(`{"model":"m","messages":[{"role":"user","content":"x"}]}`)
	out, err := p.ChatCompletion(context.Background(), in)
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	if !bytes.Equal(out, fake.chatBody) {
		t.Errorf("ChatCompletion should pass through unchanged: got %s", out)
	}
	if !bytes.Equal(fake.gotChatReq, in) {
		t.Errorf("ChatCompletion request should pass through unchanged")
	}
}

func TestTranslatingProvider_PreservesOptionalCapabilities(t *testing.T) {
	want := map[string]ModelWeightsIntegrity{
		"model": {Digest: "sha256:abc", Verified: true},
	}
	inner := &attestingFakeChatProvider{fakeChatProvider: &fakeChatProvider{}, integrity: want}
	wrapped := WrapWithResponsesTranslation(inner, nil)

	reporter, ok := WeightsIntegrityReporterOf(wrapped)
	if !ok {
		t.Fatal("WeightsIntegrityReporterOf did not find the wrapped provider capability")
	}
	got, err := reporter.WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got["model"], want["model"]) {
		t.Fatalf("integrity = %+v, want %+v", got, want)
	}
}

type cyclicUnwrapper struct {
	Provider
	next Provider
}

func (p *cyclicUnwrapper) Unwrap() Provider { return p.next }

func TestWeightsIntegrityReporterOf_CyclicDecoratorStops(t *testing.T) {
	a := &cyclicUnwrapper{}
	b := &cyclicUnwrapper{}
	a.next = b
	b.next = a

	if reporter, ok := WeightsIntegrityReporterOf(a); ok || reporter != nil {
		t.Fatalf("cyclic decorator resolved reporter=%T, ok=%v; want unavailable", reporter, ok)
	}
}

// nestDecorators wraps p in n transparent Unwrapper decorators, so a test can
// put the thing being looked for at a chosen depth in the chain.
func nestDecorators(p Provider, n int) Provider {
	for range n {
		p = &cyclicUnwrapper{next: p}
	}
	return p
}

func TestTranslatesResponses(t *testing.T) {
	bare := &fakeChatProvider{}
	cyclicA := &cyclicUnwrapper{}
	cyclicB := &cyclicUnwrapper{}
	cyclicA.next = cyclicB
	cyclicB.next = cyclicA

	tests := []struct {
		name string
		p    Provider
		want bool
	}{
		{name: "nil provider", p: nil},
		{name: "bare chat provider", p: bare},
		{name: "wrapped", p: WrapWithResponsesTranslation(bare, nil), want: true},
		{
			// A decorator stack deeper than one is not the shape today, but
			// the answer must come from the whole chain, not the outermost
			// type — that is the mistake WeightsIntegrityReporterOf was
			// written to avoid.
			name: "wrapped behind another decorator",
			p:    &cyclicUnwrapper{next: WrapWithResponsesTranslation(bare, nil)},
			want: true,
		},
		{
			// Deeper than any hand-written bound short of the real one, so
			// the walk's depth limit is the constant and not an accident of
			// how deep the tests happen to nest.
			name: "wrapped behind several decorators",
			p:    nestDecorators(WrapWithResponsesTranslation(bare, nil), maxProviderUnwrapDepth-1),
			want: true,
		},
		{name: "cyclic decorator degrades to false", p: cyclicA},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := TranslatesResponses(tc.p); got != tc.want {
				t.Errorf("TranslatesResponses = %v, want %v", got, tc.want)
			}
		})
	}
}

func decodeEvent(t *testing.T, frame []byte) map[string]any {
	t.Helper()
	var ev map[string]any
	if err := json.Unmarshal(frame, &ev); err != nil {
		t.Fatalf("decode event: %v\n  frame: %s", err, frame)
	}
	return ev
}
