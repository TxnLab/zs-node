/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp/ehbptest"
)

// gatewayProvider is the provider main builds over the gateway transport,
// with retries on, so a refusal the provider retried would show as a second
// relayed request.
func gatewayProvider(r *gatewayRig) *llm.OpenAIPassthrough {
	return llm.NewOpenAIPassthrough(r.url, gatewayAPIKey, 0, nil).
		WithTransport(r.tr).
		WithRetry(3, time.Millisecond, time.Millisecond, time.Second)
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// What the server bills on: a cut response reaches it as an error, never as a
// complete answer, and the provider does not re-run the inference for it.
func TestGatewayUnderTheProvider_ACutResponseIsAnErrorAndNotRetried(t *testing.T) {
	t.Run("non-streaming", func(t *testing.T) {
		r := newGatewayRig(t)
		r.f.infer = func(w http.ResponseWriter, _ *http.Request, _ string, x *ehbptest.Exchange) {
			x.Reply(w, http.StatusOK, "application/json", []byte(`{"choices":`))
		}
		body := chat("glm-5-3", "s", "x")
		body["stream"] = false
		_, err := gatewayProvider(r).ChatCompletion(t.Context(), marshal(t, body))
		if !errors.Is(err, ErrUpstreamTruncated) {
			t.Fatalf("err = %v, want ErrUpstreamTruncated", err)
		}
		if len(r.f.relayed) != 1 {
			t.Fatalf("relayed %d times: the provider retried a refusal", len(r.f.relayed))
		}
	})
	t.Run("streaming", func(t *testing.T) {
		r := newGatewayRig(t)
		r.f.infer = func(w http.ResponseWriter, _ *http.Request, _ string, x *ehbptest.Exchange) {
			x.Reply(w, http.StatusOK, "text/event-stream", []byte("data: {\"choices\":[]}\n\n"))
		}
		frames := 0
		err := gatewayProvider(r).ChatCompletionStream(t.Context(), marshal(t, chat("glm-5-3", "s", "x")),
			func([]byte) error { frames++; return nil })
		if !errors.Is(err, ErrUpstreamTruncated) || errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want ErrUpstreamTruncated: a cut stream that ends nil is billed", err)
		}
		if frames == 0 {
			t.Fatal("the frame before the cut never reached the server")
		}
	})
	t.Run("a whole stream ends nil", func(t *testing.T) {
		r := newGatewayRig(t)
		err := gatewayProvider(r).ChatCompletionStream(t.Context(), marshal(t, chat("glm-5-3", "s", "x")),
			func([]byte) error { return nil })
		if err != nil {
			t.Fatal(err)
		}
	})
}

// A refusal after a send (here, a reroute to a host the node never admitted)
// is sent once on both of the provider's paths.
func TestGatewayUnderTheProvider_ARefusalIsSentOnce(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprintf("stream=%v", stream), func(t *testing.T) {
			r := newGatewayRig(t)
			r.f.plain = func(*http.Request, string) (int, http.Header, string) {
				return http.StatusPreconditionFailed, http.Header{"X-Tinfoil-Seal": {"evil.tinfoil.example"}}, ""
			}
			body := chat("glm-5-3", "s", "x")
			body["stream"] = stream
			p := gatewayProvider(r)
			var err error
			if stream {
				err = p.ChatCompletionStream(t.Context(), marshal(t, body), func([]byte) error { return nil })
			} else {
				_, err = p.ChatCompletion(t.Context(), marshal(t, body))
			}
			if err == nil {
				t.Fatal("a reroute outside the admitted set succeeded")
			}
			if len(r.f.relayed) != 1 {
				t.Fatalf("relayed %d times: the provider retried a refusal", len(r.f.relayed))
			}
		})
	}
}

func TestGatewayUnderTheProvider_NoEnclaveIsNotRetried(t *testing.T) {
	r := newGatewayRig(t)
	body := chat("unserved", "s", "x")
	body["stream"] = false
	_, err := gatewayProvider(r).ChatCompletion(t.Context(), marshal(t, body))
	if !errors.Is(err, ErrNoLease) {
		t.Fatalf("err = %v", err)
	}
	if len(r.f.relayed) != 0 {
		t.Fatal("a request for a model no enclave serves left the node")
	}
}

// The network failure the retry exists for is still retried: a send that
// never reached an answer.
func TestGatewayUnderTheProvider_ANetworkFailureIsRetried(t *testing.T) {
	r := newGatewayRig(t)
	calls := 0
	r.tr.base = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return nil, errors.New("connection reset")
	})
	body := chat("glm-5-3", "s", "x")
	body["stream"] = false
	if _, err := gatewayProvider(r).ChatCompletion(t.Context(), marshal(t, body)); err == nil {
		t.Fatal("no error")
	}
	if calls != 4 {
		t.Fatalf("sent %d times, want 1 + 3 retries", calls)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
