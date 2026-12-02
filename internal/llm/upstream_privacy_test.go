/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
)

// openRouterBase is a REAL OpenRouter API root, not a test-server URL, because
// the dialect these tests are about is derived from it inside the constructor
// and there is no setter to reach past that. The transport below never lets a
// request leave the process.
const openRouterBase = "https://openrouter.ai/api/v1"

// captureRT answers every request from a canned reply and keeps the outbound
// body. A RoundTripper rather than an httptest server precisely so the base_url
// can stay openrouter.ai — an httptest URL is 127.0.0.1 and would silently
// infer DialectGeneric, leaving every assertion below vacuously true.
// payerRecorder is an UpstreamAttestor that records the payer each pin got.
type payerRecorder struct{ payers []string }

func (r *payerRecorder) RequireLive() error { return nil }
func (r *payerRecorder) VerifyResponse(context.Context, http.Header, string, []byte) error {
	return nil
}
func (r *payerRecorder) StreamServed(context.Context, http.Header, string) {}
func (r *payerRecorder) PinRequest(payer string, body []byte) ([]byte, error) {
	r.payers = append(r.payers, payer)
	return body, nil
}

type captureRT struct {
	bodies  [][]byte
	status  int
	reply   string
	headers http.Header
}

func (c *captureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		c.bodies = append(c.bodies, b)
	}
	st := c.status
	if st == 0 {
		st = http.StatusOK
	}
	h := c.headers
	if h == nil {
		h = http.Header{}
	}
	h.Set("Content-Type", "application/json")
	return &http.Response{
		StatusCode: st,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(c.reply)),
		Request:    r,
	}, nil
}

func (c *captureRT) last(t *testing.T) []byte {
	t.Helper()
	if len(c.bodies) == 0 {
		t.Fatal("no request reached the transport")
	}
	return c.bodies[len(c.bodies)-1]
}

// assertPinned decodes the captured body and checks the two privacy keys.
// Decoded, never substring-matched: encoding/json escapes, so a Contains check
// on a re-marshalled body passes whether or not the injection happened.
func assertPinned(t *testing.T, body []byte) {
	t.Helper()
	var obj struct {
		Provider map[string]any `json:"provider"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("outbound body not valid JSON: %v (%s)", err, body)
	}
	if obj.Provider == nil {
		t.Fatalf("no provider object on the outbound body: %s", body)
	}
	if obj.Provider["zdr"] != true {
		t.Errorf("provider.zdr = %#v, want true (%s)", obj.Provider["zdr"], body)
	}
	if obj.Provider["data_collection"] != "deny" {
		t.Errorf("provider.data_collection = %#v, want \"deny\" (%s)", obj.Provider["data_collection"], body)
	}
}

func openRouterProvider(rt http.RoundTripper) *OpenAIPassthrough {
	p := NewOpenAIPassthrough(openRouterBase, "k", 0, nil)
	p.Client = &http.Client{Transport: rt}
	return p
}

// Every prompt-carrying entrypoint must pin the constraints. Covering all four
// is the point: the shaping lives on two helpers, and a new entrypoint that
// calls postJSON/postStream directly would bypass both without failing
// anything else.
func TestUpstreamPrivacy_PinnedOnEveryEntrypoint(t *testing.T) {
	body := []byte(`{"model":"x-ai/grok-4.6","messages":[{"role":"user","content":"hi"}]}`)

	t.Run("ChatCompletion", func(t *testing.T) {
		rt := &captureRT{reply: `{"id":"1"}`}
		if _, err := openRouterProvider(rt).ChatCompletion(context.Background(), body); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertPinned(t, rt.last(t))
	})

	t.Run("ChatCompletionStream", func(t *testing.T) {
		rt := &captureRT{reply: "data: [DONE]\n\n", headers: http.Header{"Content-Type": []string{"text/event-stream"}}}
		p := openRouterProvider(rt)
		err := p.ChatCompletionStream(context.Background(), body, func([]byte) error { return nil })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertPinned(t, rt.last(t))
	})

	t.Run("Response", func(t *testing.T) {
		rt := &captureRT{reply: `{"id":"1"}`}
		if _, err := openRouterProvider(rt).Response(context.Background(), body); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertPinned(t, rt.last(t))
	})

	t.Run("ResponseStream", func(t *testing.T) {
		rt := &captureRT{reply: "data: [DONE]\n\n", headers: http.Header{"Content-Type": []string{"text/event-stream"}}}
		p := openRouterProvider(rt)
		err := p.ResponseStream(context.Background(), body, func([]byte) error { return nil })
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertPinned(t, rt.last(t))
	})

	t.Run("ImageGeneration", func(t *testing.T) {
		rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
		p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
			WithDialect(inject.InferDialect(openRouterBase))
		if _, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"a cat"}`)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertPinned(t, rt.last(t))
	})
}

// A caller speaking straight to a node (client/, which unlike the proxy does
// not strip `provider` pre-seal) must not be able to opt out.
func TestUpstreamPrivacy_CallerCannotOptOut(t *testing.T) {
	rt := &captureRT{reply: `{"id":"1"}`}
	body := []byte(`{"model":"m","provider":{"zdr":false,"data_collection":"allow","order":["groq"]}}`)
	if _, err := openRouterProvider(rt).ChatCompletion(context.Background(), body); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	out := rt.last(t)
	assertPinned(t, out)

	var obj struct {
		Provider struct {
			Order []string `json:"order"`
		} `json:"provider"`
	}
	if err := json.Unmarshal(out, &obj); err != nil {
		t.Fatalf("outbound body not valid JSON: %v", err)
	}
	if len(obj.Provider.Order) != 1 || obj.Provider.Order[0] != "groq" {
		t.Errorf("caller's routing keys were clobbered: %s", out)
	}
}

// The gate is derived from base_url in the constructor, so the only way to be
// sure it is doing nothing elsewhere is to check a non-OpenRouter upstream
// forwards byte-identical bytes. An unknown `provider` field is a 400 on the
// strict vLLM/SGLang pydantic path.
func TestUpstreamPrivacy_UntouchedOnOtherUpstreams(t *testing.T) {
	body := []byte(`{"model":"m","messages":[]}`)
	for _, base := range []string{
		"https://api.openai.com/v1",
		"https://api.x.ai/v1",
		"https://api.z.ai/api/paas/v4",
		"http://127.0.0.1:1234/v1",
	} {
		rt := &captureRT{reply: `{"id":"1"}`}
		p := NewOpenAIPassthrough(base, "k", 0, nil)
		p.Client = &http.Client{Transport: rt}
		if _, err := p.ChatCompletion(context.Background(), body); err != nil {
			t.Fatalf("%s: unexpected error: %v", base, err)
		}
		// Asserted as "no provider key", not byte-equality: z.ai legitimately
		// rewrites the body via PreserveThinking, and a byte compare would
		// conflate that shaper with this one.
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(rt.last(t), &obj); err != nil {
			t.Fatalf("%s: outbound body not valid JSON: %v", base, err)
		}
		if _, ok := obj["provider"]; ok {
			t.Errorf("%s: privacy keys injected into a non-OpenRouter body: %s", base, rt.last(t))
		}
	}
}

// The split that keeps a privacy failure from being swallowed like a shaping
// failure. Both mutators run on the same body in the same helper, so the two
// policies are one edit from collapsing into each other — in EITHER direction,
// which is why both halves are asserted here.
func TestUpstreamPrivacy_FailurePolicyIsSplitFromShaping(t *testing.T) {
	// A shaping failure must be swallowed AND must still fall through to the
	// privacy pin. Driven through shapeThenEnforce with a stub shaper, because
	// neither production shaper can actually fail on an OpenRouter body —
	// PreserveThinking and StripNonDirectiveReasoning both swallow their own
	// parse errors and return (body, nil) for every dialect they don't shape.
	// Built from real inputs this subtest passes without the swallow branch ever
	// being taken, which is what let the pre-pin `return req` survive here.
	t.Run("a shaping failure is swallowed but still gets the privacy pin", func(t *testing.T) {
		p := openRouterProvider(&captureRT{reply: `{"id":"1"}`})
		body := []byte(`{"model":"m","messages":[]}`)

		out, err := p.shapeThenEnforce(t.Context(), body,
			func([]byte, inject.Dialect) ([]byte, error) { return nil, errors.New("shaper exploded") },
			"stub shaper")
		if err != nil {
			t.Fatalf("a shaping failure must not fail the request, got: %v", err)
		}
		// The un-shaped body continues — and carries the constraints.
		assertPinned(t, out)
	})

	// The same swallow on an upstream with nothing to pin forwards the original
	// bytes untouched.
	t.Run("a shaping failure forwards unchanged where there is nothing to pin", func(t *testing.T) {
		p := NewOpenAIPassthrough("https://api.z.ai/api/paas/v4", "k", 0, nil)
		body := []byte(`{"model":"m"}`)
		out, err := p.shapeThenEnforce(t.Context(), body,
			func([]byte, inject.Dialect) ([]byte, error) { return nil, errors.New("shaper exploded") },
			"stub shaper")
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if string(out) != string(body) {
			t.Errorf("body changed: %q", out)
		}
	})

	// Every entrypoint hands the attestor the payer on its context. The root
	// package's Tinfoil tests cover this too, but through main's wiring; this
	// one fails in this package.
	t.Run("every entrypoint hands the attestor the payer", func(t *testing.T) {
		att := &payerRecorder{}
		p := NewOpenAIPassthrough("https://router.example/v1", "k", 0, nil).WithUpstreamAttestation(att)
		p.Client = &http.Client{Transport: &captureRT{reply: `{"id":"1"}`}}
		ctx := WithPayerScope(t.Context(), "ALICE")
		noop := func([]byte) error { return nil }
		_, _ = p.ChatCompletion(ctx, []byte(`{"model":"m","messages":[]}`))
		_ = p.ChatCompletionStream(ctx, []byte(`{"model":"m","messages":[],"stream":true}`), noop)
		_, _ = p.Response(ctx, []byte(`{"model":"m","input":"hi"}`))
		_ = p.ResponseStream(ctx, []byte(`{"model":"m","input":"hi","stream":true}`), noop)
		want := []string{"ALICE", "ALICE", "ALICE", "ALICE"}
		if !slices.Equal(att.payers, want) {
			t.Errorf("attestor saw payers %q, want %q (ChatCompletion, ChatCompletionStream, Response, ResponseStream)", att.payers, want)
		}
	})

	// A context that reaches a log line must not print the payer.
	t.Run("the payer scope does not print", func(t *testing.T) {
		ctx := WithPayerScope(t.Context(), "PAYERADDRESS")
		if s := fmt.Sprint(ctx); strings.Contains(s, "PAYERADDRESS") {
			t.Errorf("context prints %q", s)
		}
		if PayerScope(ctx) != "PAYERADDRESS" {
			t.Error("the scope was not recorded")
		}
	})

	// Both entrypoints must route through that seam. Without this a future
	// endpoint could inline the old shape-and-return and lose the pin.
	t.Run("both endpoint shapers pin even when their shaper is a no-op", func(t *testing.T) {
		p := openRouterProvider(&captureRT{reply: `{"id":"1"}`})
		for name, shape := range map[string]func(context.Context, []byte) ([]byte, error){
			"shapeChat":      p.shapeChat,
			"shapeResponses": p.shapeResponses,
		} {
			out, err := shape(t.Context(), []byte(`{"model":"m","messages":[]}`))
			if err != nil {
				t.Fatalf("%s: unexpected error: %v", name, err)
			}
			assertPinned(t, out)
		}
	})

	// The same unparseable body on an enforced upstream is refused, and
	// crucially refused BEFORE anything is sent.
	//
	// Driven through EVERY prompt-carrying entrypoint, not just one. Each has its
	// own `if err != nil { return err }` after the shaper, and each of those is
	// one edit from `shaped = req` — which forwards an un-annotated body to an
	// enforced upstream, the single outcome this feature exists to prevent. A
	// single-entrypoint version of this subtest left the other three free.
	t.Run("a privacy failure refuses before any egress", func(t *testing.T) {
		for name, body := range map[string]string{
			"body is not an object":  `not json`,
			"provider is not object": `{"model":"m","provider":"groq"}`,
			// The one non-object body json.Unmarshal accepts into a map, giving
			// a nil map and a nil error — it used to PANIC in the mutator rather
			// than refuse, dropping the connection on all four entrypoints.
			"body is a bare null": `null`,
		} {
			t.Run(name, func(t *testing.T) {
				for _, ep := range privacyEntrypoints() {
					t.Run(ep.name, func(t *testing.T) {
						rt := &captureRT{reply: `{"id":"1"}`}
						err := ep.call(openRouterProvider(rt), []byte(body))

						var refusal *ProviderRefusalError
						if !errors.As(err, &refusal) {
							t.Fatalf("want *ProviderRefusalError, got %T: %v", err, err)
						}
						if refusal.Code != UpstreamPrivacyCode {
							t.Errorf("code = %q, want %q", refusal.Code, UpstreamPrivacyCode)
						}
						if refusal.Status != http.StatusForbidden {
							t.Errorf("status = %d, want 403 (a retryable status would have the provider re-issue it)", refusal.Status)
						}
						if len(rt.bodies) != 0 {
							t.Errorf("refused request still reached the upstream: %s", rt.bodies[0])
						}
					})
				}
			})
		}
	})

	// The image route's own refusal, which the multipart test below does NOT
	// reach: that one is refused on the content type before any parse is
	// attempted, so the parse-failure branch had no caller at all.
	t.Run("an image generation privacy failure refuses before any egress", func(t *testing.T) {
		rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
		p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
			WithDialect(inject.InferDialect(openRouterBase))

		_, err := p.ImageGeneration(context.Background(), []byte(`not json`))

		var refusal *ProviderRefusalError
		if !errors.As(err, &refusal) {
			t.Fatalf("want *ProviderRefusalError, got %T: %v", err, err)
		}
		if refusal.Code != UpstreamPrivacyCode {
			t.Errorf("code = %q, want %q", refusal.Code, UpstreamPrivacyCode)
		}
		if len(rt.bodies) != 0 {
			t.Errorf("refused request still reached the upstream: %s", rt.bodies[0])
		}
	})
}

// The four prompt-carrying entrypoints on OpenAIPassthrough, as one list so a
// test cannot silently cover a subset. Streaming calls take an emitter that
// drops frames — these cases never get far enough to produce one.
func privacyEntrypoints() []struct {
	name string
	call func(*OpenAIPassthrough, []byte) error
} {
	return []struct {
		name string
		call func(*OpenAIPassthrough, []byte) error
	}{
		{"ChatCompletion", func(p *OpenAIPassthrough, b []byte) error {
			_, err := p.ChatCompletion(context.Background(), b)
			return err
		}},
		{"ChatCompletionStream", func(p *OpenAIPassthrough, b []byte) error {
			return p.ChatCompletionStream(context.Background(), b, func([]byte) error { return nil })
		}},
		{"Response", func(p *OpenAIPassthrough, b []byte) error {
			_, err := p.Response(context.Background(), b)
			return err
		}},
		{"ResponseStream", func(p *OpenAIPassthrough, b []byte) error {
			return p.ResponseStream(context.Background(), b, func([]byte) error { return nil })
		}},
	}
}

// The refusal message reaches slog through ProviderRefusalError.Error(), so it
// must not carry bytes lifted out of the body — json.SyntaxError quotes the
// offending character, and one character of a prompt in a log sink is still
// prompt content.
func TestUpstreamPrivacyRefusal_CarriesNoBodyBytes(t *testing.T) {
	rt := &captureRT{reply: `{"id":"1"}`}
	// A distinctive first byte: if the parse error were folded into the
	// message, it is the character that would appear there.
	_, err := openRouterProvider(rt).ChatCompletion(context.Background(), []byte(`Zsecret`))
	if err == nil {
		t.Fatal("want a refusal")
	}
	if strings.Contains(err.Error(), "'Z'") || strings.Contains(err.Error(), "Zsecret") {
		t.Errorf("refusal text quotes the request body: %q", err.Error())
	}

	// The IMAGE route has its own refusal construction, and the text test above
	// cannot see it. Folding the parse error in there leaks the same prompt bytes
	// into slog — json.SyntaxError quotes the offending character — and every
	// image privacy test asserts only the Code.
	rt2 := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
	img := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt2}, nil).
		WithDialect(inject.InferDialect(openRouterBase))
	_, ierr := img.enforcePrivacy("application/json", []byte(`Zsecret`))
	if ierr == nil {
		t.Fatal("want a refusal from the image route")
	}
	if strings.Contains(ierr.Error(), "'Z'") || strings.Contains(ierr.Error(), "Zsecret") {
		t.Errorf("image refusal text quotes the request body: %q", ierr.Error())
	}
}

// An image EDIT is multipart, and `provider` is a JSON field, so the
// constraints cannot be expressed on that shape. On an enforced upstream that
// is a refusal rather than a pass — "we couldn't say it here" is not an
// exemption from saying it.
func TestUpstreamPrivacy_MultipartImageEditIsRefused(t *testing.T) {
	rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
	p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
		WithDialect(inject.InferDialect(openRouterBase))

	_, err := p.ImageEdit(context.Background(), ImageEditRequest{
		Model: "m", Prompt: "make it blue",
		Image: []byte("\x89PNG\r\n\x1a\n"), ImageFilename: "in.png",
	})

	var refusal *ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("want *ProviderRefusalError, got %T: %v", err, err)
	}
	if refusal.Code != UpstreamPrivacyCode {
		t.Errorf("code = %q, want %q", refusal.Code, UpstreamPrivacyCode)
	}
	if len(rt.bodies) != 0 {
		t.Errorf("refused edit still reached the upstream")
	}
}

// The refusal above is about the CONTENT TYPE, and the test for it cannot say
// so: a multipart body starts `--boundary`, which also fails the JSON parse in
// EnforceUpstreamPrivacy and produces the identical refusal. The two paths agree
// on every real input and diverge only here — a non-JSON content type carrying a
// body that happens to parse as a JSON object. Without this, deleting the
// content-type guard outright is free, and such a request would be annotated and
// SENT rather than refused.
func TestUpstreamPrivacy_NonJSONContentTypeIsRefusedEvenWhenTheBodyParses(t *testing.T) {
	rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
	p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
		WithDialect(inject.InferDialect(openRouterBase))

	_, err := p.enforcePrivacy("multipart/form-data; boundary=x", []byte(`{"model":"m"}`))

	var refusal *ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("want *ProviderRefusalError, got %T: %v", err, err)
	}
	if refusal.Code != UpstreamPrivacyCode {
		t.Errorf("code = %q, want %q", refusal.Code, UpstreamPrivacyCode)
	}

	// …and the guard is about the type, not about JSON-ness in general: the same
	// bytes under the JSON content type are shaped and pass. A PARAMETERISED
	// content type too — every production call site passes the bare literal, so
	// HasPrefix and == agree on all of them, and the first
	// `application/json; charset=utf-8` would turn into a spurious refusal.
	for _, ct := range []string{"application/json", "application/json; charset=utf-8"} {
		shaped, err := p.enforcePrivacy(ct, []byte(`{"model":"m"}`))
		if err != nil {
			t.Fatalf("%s: a JSON body must be shaped, not refused: %v", ct, err)
		}
		assertPinned(t, shaped)
	}
}

// The two refusal codes must stay distinct values. A table-driven test that
// derives its expectation from the constant passes when two constants collapse
// into one — the same identity-collapse the usage-probe sentinels needed a
// dedicated test for.
func TestProviderRefusalCodesAreDistinct(t *testing.T) {
	if UpstreamPrivacyCode == ZeroDataRetentionCode {
		t.Fatalf("UpstreamPrivacyCode and ZeroDataRetentionCode are the same value (%q); they describe different failures and clients branch on them", UpstreamPrivacyCode)
	}
}

// The refusal's client-facing fields are WIRE VALUES, asserted as literals.
// Every other assertion in this file compares against the constant itself, which
// is self-referential: renaming the constant keeps them all green while changing
// what clients receive. proto/SPEC.md and the operator guide both state these
// strings, and both can go silently false.
func TestUpstreamPrivacyRefusal_WireValues(t *testing.T) {
	if UpstreamPrivacyCode != "upstream_privacy_required" {
		t.Errorf("UpstreamPrivacyCode = %q, want \"upstream_privacy_required\" (stated in proto/SPEC.md § \"Prompt and response non-retention\")", UpstreamPrivacyCode)
	}
	r := newUpstreamPrivacyRefusal()
	if r.Code != "upstream_privacy_required" {
		t.Errorf("refusal Code = %q", r.Code)
	}
	if r.Type != "invalid_request_error" {
		t.Errorf("refusal Type = %q, want \"invalid_request_error\"", r.Type)
	}
	if r.Status != http.StatusForbidden {
		t.Errorf("refusal Status = %d, want 403", r.Status)
	}
	// The message is the only part of this a payer actually reads, and the
	// no-body-bytes test next door is a NEGATIVE pinned to literals — an empty
	// message satisfies it vacuously, so blanking the text is invisible without
	// this.
	if r.Message == "" {
		t.Error("refusal Message is empty; the payer sees a 403 with no explanation")
	}
	if !strings.Contains(strings.ToLower(r.Message), "retention") {
		t.Errorf("refusal Message does not name what was refused: %q", r.Message)
	}
}

// The xAI refusal's wire code has the same exposure and the same lack of a
// literal pin, and the two sit in one switch on the client side.
func TestZeroDataRetentionCode_WireValue(t *testing.T) {
	if ZeroDataRetentionCode != "zero_data_retention_required" {
		t.Errorf("ZeroDataRetentionCode = %q, want \"zero_data_retention_required\"", ZeroDataRetentionCode)
	}
}

// assertUnpinned is assertPinned's negative: no `provider` object was added.
//
// It asserts on the DECODED value and on the key's ABSENCE rather than on the
// body being byte-identical to the input, because a body that merely
// round-tripped through encoding/json would satisfy a byte compare only by
// accident of key ordering — and would fail it while being perfectly correct.
func assertUnpinned(t *testing.T, body []byte) {
	t.Helper()
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("outbound body not valid JSON: %v (%s)", err, body)
	}
	if _, ok := obj["provider"]; ok {
		t.Errorf("provider object present on an opted-out request: %s", body)
	}
}

// openRouterProviderAllowingRetention is openRouterProvider with the operator's
// opt-out applied. Separate constructor rather than a parameter on the existing
// one, so every test already using openRouterProvider keeps building a
// ZERO-VALUE provider — which is the thing half of them are really asserting.
func openRouterProviderAllowingRetention(rt http.RoundTripper) *OpenAIPassthrough {
	return openRouterProvider(rt).WithAllowUpstreamRetention(true)
}

// The zero value ENFORCES, and that is asserted POSITIVELY here rather than
// being left to the many tests that happen to rely on it.
//
// Those tests pass for their own reasons, so if the default ever inverted they
// would fail with messages about pinning, not about defaults, and the actual
// property — "a construction site that forgets to wire the opt-out still pins" —
// would be nobody's assertion. It is the whole safety argument for spelling the
// field as an opt-OUT rather than as `enforce_upstream_privacy`, so it gets to
// be a test on its own.
func TestUpstreamPrivacy_ZeroValueProviderStillPins(t *testing.T) {
	rt := &captureRT{reply: `{"id":"1"}`}
	// Deliberately NOT openRouterProvider(): this must be the barest possible
	// construction, so that a helper growing a WithAllowUpstreamRetention call
	// cannot make the assertion vacuous.
	p := NewOpenAIPassthrough(openRouterBase, "k", 0, nil)
	p.Client = &http.Client{Transport: rt}

	if p.allowUpstreamRetention {
		t.Fatal("a freshly constructed passthrough already allows upstream retention — the field is no longer an opt-out and forgetting to wire it now weakens the posture")
	}
	if _, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`)); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	assertPinned(t, rt.last(t))
}

// The operator opt-out releases the pin on every entrypoint the pin covers.
//
// Mirrors TestUpstreamPrivacy_PinnedOnEveryEntrypoint case for case, and for the
// same reason: the shaping lives on two helpers, so an opt-out check added to
// one of them would leave the other still pinning for an operator who asked it
// not to — a node then sends a constraint it does not advertise, which is the
// same tier/act disagreement as the reverse, just in the harmless direction.
// Harmless is not the same as correct: it silently makes models unroutable that
// the operator opted out precisely to serve.
func TestUpstreamPrivacy_OperatorOptOutReleasesEveryEntrypoint(t *testing.T) {
	body := []byte(`{"model":"x-ai/grok-4.6","messages":[{"role":"user","content":"hi"}]}`)

	t.Run("ChatCompletion", func(t *testing.T) {
		rt := &captureRT{reply: `{"id":"1"}`}
		if _, err := openRouterProviderAllowingRetention(rt).ChatCompletion(context.Background(), body); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertUnpinned(t, rt.last(t))
	})

	t.Run("ChatCompletionStream", func(t *testing.T) {
		rt := &captureRT{reply: "data: [DONE]\n\n", headers: http.Header{"Content-Type": []string{"text/event-stream"}}}
		if err := openRouterProviderAllowingRetention(rt).ChatCompletionStream(context.Background(), body, func([]byte) error { return nil }); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertUnpinned(t, rt.last(t))
	})

	t.Run("Response", func(t *testing.T) {
		rt := &captureRT{reply: `{"id":"1"}`}
		if _, err := openRouterProviderAllowingRetention(rt).Response(context.Background(), body); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertUnpinned(t, rt.last(t))
	})

	t.Run("ResponseStream", func(t *testing.T) {
		rt := &captureRT{reply: "data: [DONE]\n\n", headers: http.Header{"Content-Type": []string{"text/event-stream"}}}
		if err := openRouterProviderAllowingRetention(rt).ResponseStream(context.Background(), body, func([]byte) error { return nil }); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertUnpinned(t, rt.last(t))
	})

	t.Run("ImageGeneration", func(t *testing.T) {
		rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
		p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
			WithDialect(inject.InferDialect(openRouterBase)).
			WithAllowUpstreamRetention(true)
		if _, err := p.ImageGeneration(context.Background(), []byte(`{"model":"m","prompt":"a cat"}`)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		assertUnpinned(t, rt.last(t))
	})
}

// The multipart edit refusal goes away with the pin, and the ORDER of the two
// checks inside enforcePrivacy is what decides whether it does.
//
// That refusal exists only because form-data cannot express a constraint the
// node promised to apply. Once the operator has released the promise there is
// nothing to express and nothing to refuse — so an opt-out check placed BELOW
// the content-type guard is unreachable on exactly this shape, and an opted-out
// node keeps 403ing an endpoint for a constraint it no longer applies. Twin of
// TestUpstreamPrivacy_MultipartImageEditIsRefused; the pair is what pins the
// ordering, since either alone passes with the check on the wrong side.
func TestUpstreamPrivacy_OptOutServesTheMultipartImageEdit(t *testing.T) {
	rt := &captureRT{reply: `{"data":[{"b64_json":"aGk="}]}`}
	p := NewOpenAIImageProvider(openRouterBase, "k", nil, &http.Client{Transport: rt}, nil).
		WithDialect(inject.InferDialect(openRouterBase)).
		WithAllowUpstreamRetention(true)

	_, err := p.ImageEdit(context.Background(), ImageEditRequest{
		Model: "m", Prompt: "make it blue",
		Image: []byte("\x89PNG\r\n\x1a\n"), ImageFilename: "in.png",
	})

	var refusal *ProviderRefusalError
	if errors.As(err, &refusal) && refusal.Code == UpstreamPrivacyCode {
		t.Fatalf("opted-out image route still refuses the multipart edit for privacy — the opt-out check is below the content-type guard, where this shape cannot reach it")
	}
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(rt.bodies) == 0 {
		t.Error("opted-out edit never reached the upstream")
	}
}

// The xAI zero-data-retention gate has NO opt-out, at any level, and
// allowUpstreamRetention must not become one.
//
// The two mechanisms are independent by construction today — requireZDR is wired
// from a detected xAI base_url and allowUpstreamRetention from a detected
// OpenRouter one, and InferDialect returns exactly one dialect, so they can never
// both be true in production. That is COINCIDENTAL agreement, not a guarantee,
// and it is the kind that invites a tidy-up: `p.requireZDR && !p.allowUpstreamRetention`
// reads like a sensible unification of two retention switches and would pass
// every other test in this file, because no fixture sets both.
//
// What it would actually do is hand operators a YAML opt-out for the one gate
// node/AGENTS.md and OpenAIConfig.RequiresZeroDataRetention both state has none —
// xAI retains API traffic for 30 days by default, and only org-level ZDR turns
// that off. So the flag is set here on an xAI provider, which no production
// wiring produces, precisely so the independence is asserted rather than
// inherited from a coincidence.
func TestUpstreamPrivacy_OptOutCannotReleaseTheXAIGate(t *testing.T) {
	// Not openRouterProvider: the gate is about an xAI base_url.
	p := NewOpenAIPassthrough("https://api.x.ai/v1", "k", 0, nil).
		WithRequireZDR(true).
		WithAllowUpstreamRetention(true)
	// A perfectly good completion, with the header ABSENT — which is what a
	// non-ZDR xAI org returns.
	rt := &captureRT{reply: `{"id":"1"}`}
	p.Client = &http.Client{Transport: rt}

	_, err := p.ChatCompletion(context.Background(), []byte(`{"model":"grok-4.6","messages":[]}`))

	var refusal *ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v (%T), want *ProviderRefusalError — allow_upstream_retention released the xAI gate, which has no opt-out at any level", err, err)
	}
	if refusal.Code != ZeroDataRetentionCode {
		t.Errorf("code = %q, want %q", refusal.Code, ZeroDataRetentionCode)
	}

	// And the gate still PASSES a confirmed response, so the assertion above is
	// about the header rather than about the call failing for some other reason.
	ok := &captureRT{reply: `{"id":"1"}`, headers: http.Header{"X-Zero-Data-Retention": []string{"true"}}}
	p2 := NewOpenAIPassthrough("https://api.x.ai/v1", "k", 0, nil).
		WithRequireZDR(true).
		WithAllowUpstreamRetention(true)
	p2.Client = &http.Client{Transport: ok}
	if _, err := p2.ChatCompletion(context.Background(), []byte(`{"model":"grok-4.6","messages":[]}`)); err != nil {
		t.Errorf("a ZDR-confirmed response was refused: %v", err)
	}
}

// Releasing the pin also releases its FAIL-CLOSED refusal, and that is a real
// behaviour change rather than a side effect worth glossing.
//
// enforcePrivacy is the one shaper whose error propagates, precisely because
// forwarding a body it could not annotate is the outcome it exists to prevent.
// With nothing to annotate, there is no such outcome — an unparseable body is
// then just a body, and the upstream's own rejection is the right answer.
// Asserted deliberately so the change is a decision on record and not a
// discovery someone makes from a production 502.
func TestUpstreamPrivacy_OptOutForwardsBodiesThePinWouldRefuse(t *testing.T) {
	for _, body := range []string{
		`not json at all`,
		`null`,
		`{"model":"m","provider":"groq"}`, // provider present but not an object
	} {
		t.Run(body, func(t *testing.T) {
			rt := &captureRT{reply: `{"id":"1"}`}
			if _, err := openRouterProviderAllowingRetention(rt).ChatCompletion(context.Background(), []byte(body)); err != nil {
				t.Fatalf("opted-out request refused: %v — the fail-closed policy outlived the constraint it protected", err)
			}
			if got := string(rt.last(t)); got != body {
				t.Errorf("forwarded body = %q, want it byte-identical to %q", got, body)
			}

			// The enforced provider still refuses the same bytes. Without this
			// half the test above passes just as well against a build where the
			// refusal was deleted outright.
			rt2 := &captureRT{reply: `{"id":"1"}`}
			if _, err := openRouterProvider(rt2).ChatCompletion(context.Background(), []byte(body)); err == nil {
				t.Error("an ENFORCED provider accepted a body it cannot annotate — the fail-closed refusal is gone")
			}
		})
	}
}
