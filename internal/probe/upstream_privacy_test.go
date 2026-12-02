/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

// probeCaptureRT answers every request from a canned reply and keeps the
// outbound body. A RoundTripper rather than an httptest server, because the
// dialect is inferred from the URL being posted to and an httptest URL is
// 127.0.0.1 — which would infer generic and make every assertion below
// vacuously true.
type probeCaptureRT struct{ bodies [][]byte }

func (c *probeCaptureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		c.bodies = append(c.bodies, b)
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(`{"id":"1"}`)),
		Request:    r,
	}, nil
}

// The daemon pins its privacy constraints on every outbound body, and the probe
// must too. Two things ride on it: the probe talks to the same third party the
// serving path does, and under an enforced constraint a model can route
// differently or not at all — so a capability verdict taken without it describes
// a request the daemon never sends.
//
// Asserted at Target.do, the single seam every probe request passes through —
// and driven through EVERY body-carrying leg, not just the plain post. Testing
// `post` alone let the pin be skipped for `stream` requests, which is the class
// that actually exercises inference and therefore most resembles the serving
// path: exactly the request whose capability verdict would then describe
// something the daemon never sends.
func TestTargetDo_PinsUpstreamPrivacyOnOpenRouter(t *testing.T) {
	body := []byte(`{"model":"x-ai/grok-4.6","messages":[]}`)
	const url = "https://openrouter.ai/api/v1/chat/completions"

	for name, send := range map[string]func(Target){
		"post":         func(tg Target) { tg.post(context.Background(), url, body) },
		"postStream":   func(tg Target) { tg.postStream(context.Background(), url, body) },
		"postRetrying": func(tg Target) { tg.postRetrying(context.Background(), url, body, false) },
		"postRetrying/sse": func(tg Target) {
			tg.postRetrying(context.Background(), url, body, true)
		},
		"postStreamPeek": func(tg Target) { tg.postStreamPeek(context.Background(), url, body) },
	} {
		t.Run(name, func(t *testing.T) {
			rt := &probeCaptureRT{}
			send(Target{BaseURL: "https://openrouter.ai/api/v1", HTTP: &http.Client{Transport: rt}})

			if len(rt.bodies) == 0 {
				t.Fatal("no request reached the transport")
			}
			var obj struct {
				Provider map[string]any `json:"provider"`
			}
			if err := json.Unmarshal(rt.bodies[0], &obj); err != nil {
				t.Fatalf("outbound body not valid JSON: %v (%s)", err, rt.bodies[0])
			}
			if obj.Provider["zdr"] != true {
				t.Errorf("provider.zdr = %#v, want true (%s)", obj.Provider["zdr"], rt.bodies[0])
			}
			if obj.Provider["data_collection"] != "deny" {
				t.Errorf("provider.data_collection = %#v, want \"deny\" (%s)", obj.Provider["data_collection"], rt.bodies[0])
			}
		})
	}
}

// The dialect comes from the URL being posted to, not from Target.BaseURL: some
// probes reach host-relative endpoints off a different root. A backend whose
// base_url is OpenRouter but whose request goes elsewhere must not carry the
// keys, and vice versa.
func TestTargetDo_DialectFollowsTheRequestURL(t *testing.T) {
	body := []byte(`{"model":"m","messages":[]}`)

	t.Run("non-OpenRouter URL is untouched even from an OpenRouter base", func(t *testing.T) {
		rt := &probeCaptureRT{}
		tg := Target{BaseURL: "https://openrouter.ai/api/v1", HTTP: &http.Client{Transport: rt}}
		tg.post(context.Background(), "http://127.0.0.1:11434/api/show", body)
		if len(rt.bodies) == 0 {
			t.Fatal("no request reached the transport")
		}
		if string(rt.bodies[0]) != string(body) {
			t.Errorf("body was modified for a non-OpenRouter URL: %s", rt.bodies[0])
		}
	})

	t.Run("a GET carries no body to annotate", func(t *testing.T) {
		rt := &probeCaptureRT{}
		tg := Target{BaseURL: "https://openrouter.ai/api/v1", HTTP: &http.Client{Transport: rt}}
		res := tg.get(context.Background(), "https://openrouter.ai/api/v1/models")
		if res.Err != nil {
			t.Errorf("a GET must not be refused by the privacy pin: %v", res.Err)
		}
	})
}

// Fails CLOSED: a body the probe cannot annotate is not sent. The serving path
// refuses such a request rather than forwarding it, and the probe must not be
// the one place that leaks an unconstrained body to the same upstream.
func TestTargetDo_RefusesABodyItCannotAnnotate(t *testing.T) {
	rt := &probeCaptureRT{}
	tg := Target{BaseURL: "https://openrouter.ai/api/v1", HTTP: &http.Client{Transport: rt}}

	res := tg.post(context.Background(), "https://openrouter.ai/api/v1/chat/completions", []byte(`Zsecret`))
	if res.Err == nil {
		t.Fatal("want an error, got none")
	}
	if len(rt.bodies) != 0 {
		t.Errorf("refused request still reached the upstream: %s", rt.bodies[0])
	}
	// The refusal must not quote the body. json.SyntaxError names the offending
	// byte, and this string reaches the operator's terminal and the trace file —
	// the llm-side twin drops the parse error for exactly this reason, and one
	// half of a rule that quotes bodies while the other does not is how the rule
	// stops being a rule.
	if strings.Contains(res.Err.Error(), "'Z'") || strings.Contains(res.Err.Error(), "Zsecret") {
		t.Errorf("refusal text quotes the request body: %q", res.Err.Error())
	}

	// A top-level `null` is the one non-object body that decodes without error,
	// so it used to reach the assignment and PANIC rather than refuse.
	res = tg.post(context.Background(), "https://openrouter.ai/api/v1/chat/completions", []byte(`null`))
	if res.Err == nil {
		t.Error("a null body must be refused, not sent")
	}
	if len(rt.bodies) != 0 {
		t.Errorf("refused null body still reached the upstream: %s", rt.bodies[0])
	}
}

// The probe mirrors the operator's opt-out, on every body-carrying leg.
//
// Same reasoning as TestTargetDo_PinsUpstreamPrivacyOnOpenRouter and the same
// leg list, because the failure is symmetric: probing WITH a constraint the
// daemon has released describes a request this backend never receives just as
// surely as probing without one it applies. It bites in a way the operator will
// blame on something else — a model they opted out specifically to serve gets
// reported unroutable by doctor, so the knob looks broken while it is working.
//
// The legs are enumerated rather than trusting the shared pinPrivacy helper: the
// helper is what makes them agree TODAY, and the reason it exists is that these
// two paths were hand-mirrored before and one of them was missing the pin
// entirely. A future leg that builds its own request is the same defect again.
func TestTargetDo_HonoursTheOperatorOptOut(t *testing.T) {
	body := []byte(`{"model":"x-ai/grok-4.6","messages":[]}`)
	const url = "https://openrouter.ai/api/v1/chat/completions"

	for name, send := range map[string]func(Target){
		"post":             func(tg Target) { tg.post(context.Background(), url, body) },
		"postStream":       func(tg Target) { tg.postStream(context.Background(), url, body) },
		"postRetrying":     func(tg Target) { tg.postRetrying(context.Background(), url, body, false) },
		"postRetrying/sse": func(tg Target) { tg.postRetrying(context.Background(), url, body, true) },
		"postStreamPeek":   func(tg Target) { tg.postStreamPeek(context.Background(), url, body) },
	} {
		t.Run(name, func(t *testing.T) {
			rt := &probeCaptureRT{}
			send(Target{
				BaseURL:                "https://openrouter.ai/api/v1",
				HTTP:                   &http.Client{Transport: rt},
				AllowUpstreamRetention: true,
			})

			if len(rt.bodies) == 0 {
				t.Fatal("no request reached the transport")
			}
			// Asserted on the decoded value: encoding/json escapes, so a
			// substring check on a re-marshalled body proves nothing.
			var obj map[string]json.RawMessage
			if err := json.Unmarshal(rt.bodies[0], &obj); err != nil {
				t.Fatalf("outbound body not valid JSON: %v (%s)", err, rt.bodies[0])
			}
			if _, ok := obj["provider"]; ok {
				t.Errorf("probe pinned the privacy constraints on an opted-out target: %s", rt.bodies[0])
			}
		})
	}
}

// The zero value enforces, asserted on the Target directly.
//
// Every other test in this file builds a bare Target literal and would fail
// loudly if the default inverted — but each would fail with a message about
// pinning, leaving "an unset field still pins" as nobody's actual assertion.
// It matters most for the init wizard, which builds Targets before any config
// exists and therefore relies on this default rather than on a decision.
func TestTarget_ZeroValueStillPins(t *testing.T) {
	var tg Target
	if tg.AllowUpstreamRetention {
		t.Fatal("a zero-value Target already allows upstream retention — the field is no longer an opt-out, and every construction site that omits it now probes without the constraint the daemon applies")
	}
	rt := &probeCaptureRT{}
	tg = Target{BaseURL: "https://openrouter.ai/api/v1", HTTP: &http.Client{Transport: rt}}
	tg.post(context.Background(), "https://openrouter.ai/api/v1/chat/completions", []byte(`{"model":"m","messages":[]}`))

	if len(rt.bodies) == 0 {
		t.Fatal("no request reached the transport")
	}
	var obj struct {
		Provider map[string]any `json:"provider"`
	}
	if err := json.Unmarshal(rt.bodies[0], &obj); err != nil {
		t.Fatalf("outbound body not valid JSON: %v (%s)", err, rt.bodies[0])
	}
	if obj.Provider["zdr"] != true || obj.Provider["data_collection"] != "deny" {
		t.Errorf("zero-value Target did not pin: %s", rt.bodies[0])
	}
}
