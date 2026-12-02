/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// autoReasoningBody is the client's "Auto" reasoning depth on the wire: a
// summary request with no effort. Through OpenRouter that object reads as an
// explicit disable, and a mandatory-reasoning model behind it — Gemini 3 —
// refuses the request with "Reasoning is mandatory for this endpoint and cannot
// be disabled." The strip happens at the provider entrypoint, so the tool loop
// and every retry are covered too.
const autoReasoningBody = `{"model":"google/gemini-3.7-flash","input":"hi","reasoning":{"summary":"auto"}}`

func TestPassthrough_ResponsesStripsSummaryOnlyReasoningForOpenRouter(t *testing.T) {
	body := captureBody(t, func(p *OpenAIPassthrough) error {
		_, err := p.Response(context.Background(), []byte(autoReasoningBody))
		return err
	}, "https://openrouter.ai/api/v1")

	if strings.Contains(string(body), "reasoning") {
		t.Fatalf("summary-only reasoning reached OpenRouter; the request will 400:\n%s", body)
	}
	if !strings.Contains(string(body), "google/gemini-3.7-flash") {
		t.Fatalf("the rest of the request did not survive shaping:\n%s", body)
	}
}

// The streaming twin, and the one that matters: the client always sends
// stream:true, so a shaper wired into Response alone would fix nothing a user
// ever hits. Both entrypoints, or neither is covered.
func TestPassthrough_ResponseStreamStripsSummaryOnlyReasoningForOpenRouter(t *testing.T) {
	body := captureBody(t, func(p *OpenAIPassthrough) error {
		return p.ResponseStream(context.Background(), []byte(autoReasoningBody),
			func([]byte) error { return nil })
	}, "https://openrouter.ai/api/v1")

	if strings.Contains(string(body), "reasoning") {
		t.Fatalf("summary-only reasoning reached OpenRouter on the streaming path:\n%s", body)
	}
	if !strings.Contains(string(body), "google/gemini-3.7-flash") {
		t.Fatalf("the rest of the request did not survive shaping:\n%s", body)
	}
}

// The caller picked a depth, so the object carries a directive OpenRouter
// reads — stripping it would silently discard the user's setting.
func TestPassthrough_ResponsesKeepsReasoningEffortForOpenRouter(t *testing.T) {
	body := captureBody(t, func(p *OpenAIPassthrough) error {
		_, err := p.Response(context.Background(),
			[]byte(`{"model":"google/gemini-3.7-flash","input":"hi","reasoning":{"summary":"auto","effort":"low"}}`))
		return err
	}, "https://openrouter.ai/api/v1")

	if !strings.Contains(string(body), `"effort":"low"`) {
		t.Fatalf("reasoning.effort was dropped:\n%s", body)
	}
}

// The two endpoints have different request schemas and different shapers. Chat
// expresses depth as the top-level reasoning_effort scalar, so a `reasoning`
// object on a chat body is the caller's own field and not ours to remove.
// Both chat entrypoints, for the same reason the /responses tests cover both:
// the streaming one is the one traffic uses.
func TestPassthrough_ChatUnaffectedByResponsesShaping(t *testing.T) {
	const req = `{"model":"google/gemini-3.7-flash","messages":[],"reasoning":{"summary":"auto"}}`
	for name, call := range map[string]func(*OpenAIPassthrough) error{
		"ChatCompletion": func(p *OpenAIPassthrough) error {
			_, err := p.ChatCompletion(context.Background(), []byte(req))
			return err
		},
		"ChatCompletionStream": func(p *OpenAIPassthrough) error {
			return p.ChatCompletionStream(context.Background(), []byte(req),
				func([]byte) error { return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			body := captureBody(t, call, "https://openrouter.ai/api/v1")
			if !strings.Contains(string(body), `"reasoning":{"summary":"auto"}`) {
				t.Fatalf("the chat body was shaped by the /responses shaper:\n%s", body)
			}
		})
	}
}

// Only OpenRouter reads a summary-only object as a disable. Stripping it
// elsewhere would cost the client the reasoning summaries it asked for.
//
// Both entrypoints, because the negative direction needs the streaming twin as
// much as the positive one does: production is always stream:true, so a gate
// that widened on that path alone would take every other upstream's reasoning
// summaries with it and leave a suite that only checked Response green.
func TestPassthrough_ResponsesKeepsReasoningForOtherUpstreams(t *testing.T) {
	for _, base := range []string{
		"https://api.openai.com/v1",
		"https://api.x.ai/v1",
		"https://api.z.ai/api/paas/v4",
		"https://api.together.xyz/v1",
	} {
		for name, call := range responseEntrypoints(t, autoReasoningBody) {
			t.Run(base+"/"+name, func(t *testing.T) {
				body := captureBody(t, call, base)
				if !strings.Contains(string(body), `"summary":"auto"`) {
					t.Fatalf("reasoning was stripped for %s:\n%s", base, body)
				}
			})
		}
	}
}

// responseEntrypoints is the pair every /responses assertion has to run over —
// the buffered call and the streaming one clients actually use. Shared with the
// thinking tests: an assertion that a body is or isn't shaped means nothing on
// only one of the two.
func responseEntrypoints(t *testing.T, body string) map[string]func(*OpenAIPassthrough) error {
	t.Helper()
	m := responseEntrypointMap(body)
	// A shared table is a silent way to lose coverage: drop a row and every
	// consumer just runs fewer subtests and still reports PASS.
	if len(m) != 2 {
		t.Fatalf("responseEntrypoints returned %d entrypoints, want both; the loops that range over it prove nothing", len(m))
	}
	return m
}

func responseEntrypointMap(body string) map[string]func(*OpenAIPassthrough) error {
	return map[string]func(*OpenAIPassthrough) error{
		"Response": func(p *OpenAIPassthrough) error {
			_, err := p.Response(context.Background(), []byte(body))
			return err
		},
		"ResponseStream": func(p *OpenAIPassthrough) error {
			return p.ResponseStream(context.Background(), []byte(body),
				func([]byte) error { return nil })
		},
	}
}

// Arity is not identity: the guard above counts rows, so a row that quietly
// calls the WRONG entrypoint keeps the count at 2 while costing the streaming
// path all of its negative coverage — and both consumers of this table are
// negative assertions, which is precisely where that is invisible. The Accept
// header is what actually distinguishes the two transports (postJSON sends
// application/json, postStream text/event-stream), so assert against it rather
// than trusting the key.
func TestResponseEntrypoints_AreWhatTheyClaim(t *testing.T) {
	want := map[string]string{
		"Response":       "application/json",
		"ResponseStream": "text/event-stream",
	}
	for name, call := range responseEntrypoints(t, `{"model":"m","input":"hi"}`) {
		t.Run(name, func(t *testing.T) {
			var accept string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				accept = r.Header.Get("Accept")
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()

			p := NewOpenAIPassthrough(srv.URL+"/v1", "k", 5*time.Second, nil)
			if err := call(p); err != nil {
				t.Fatalf("call: %v", err)
			}
			if accept != want[name] {
				t.Errorf("%s sent Accept: %q, want %q — this row calls the other entrypoint", name, accept, want[name])
			}
		})
	}
}

// The dialect is derived from base_url exactly once, in the constructor. Every
// other test here assigns p.dialect directly, so without this one the whole
// path from an operator's llm.openai.base_url to any shaping at all can be
// severed with the suite still green.
func TestNewOpenAIPassthrough_DerivesDialectFromBaseURL(t *testing.T) {
	p := NewOpenAIPassthrough("https://openrouter.ai/api/v1", "k", time.Second, nil)
	if p.dialect != inject.DialectOpenRouter {
		t.Errorf("dialect = %q, want %q", p.dialect, inject.DialectOpenRouter)
	}
	// Paired with a host that must NOT infer it, so the assertion above can't
	// pass by the constructor hardcoding one value.
	if q := NewOpenAIPassthrough("https://api.openai.com/v1", "k", time.Second, nil); q.dialect != inject.DialectOpenAI {
		t.Errorf("dialect = %q, want %q", q.dialect, inject.DialectOpenAI)
	}
}
