/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func zdrCfg(textBase, imageBase string, models map[string]config.ModelConfig) *config.Config {
	c := &config.Config{}
	c.LLM.Provider = "openai_passthrough"
	c.LLM.OpenAI.BaseURL = textBase
	if imageBase != "" {
		c.ImageLLM.Provider = "openai_passthrough"
		c.ImageLLM.OpenAI.BaseURL = imageBase
	}
	c.Zs.Models = models
	return c
}

// The gating decides WHETHER the check runs at all. Forced open, a purely local
// node fetches OpenRouter's corpus at every boot and refuses to start because
// its local model ids are not in it.
func TestZDRCoverageRoutes_OnlyEnforcedUpstreams(t *testing.T) {
	textOnly := map[string]config.ModelConfig{"m": {}}

	t.Run("no route for a non-enforcing upstream", func(t *testing.T) {
		for _, base := range []string{"https://api.openai.com/v1", "https://api.x.ai/v1", "http://127.0.0.1:8080/v1"} {
			if got := zdrCoverageRoutes(zdrCfg(base, "", textOnly)); len(got) != 0 {
				t.Errorf("%s: want no routes, got %+v", base, got)
			}
		}
	})

	// The one axis every case in this table holds constant is the PROVIDER, and
	// it is the axis that decides whether an OpenAIPassthrough is ever built. A
	// `local` node with a leftover OpenRouter base_url — legal, and certified by
	// TestRetentionForModel_TextLadder — otherwise fetches the corpus at boot,
	// fails to find its local gguf, and REFUSES TO START. Fail-closed on a route
	// where nothing needs enforcing, since EnforceUpstreamPrivacy never runs for
	// a local provider at all.
	t.Run("no route for a provider that never uses the openai block", func(t *testing.T) {
		for _, provider := range []string{"local", "vertexai"} {
			c := zdrCfg("https://openrouter.ai/api/v1", "", textOnly)
			c.LLM.Provider = provider
			if got := zdrCoverageRoutes(c); len(got) != 0 {
				t.Errorf("%s: want no routes, got %+v", provider, got)
			}
		}
		// The image twin: comfyui talks to image_llm.comfyui.base_url and never
		// constructs an OpenAIImageProvider.
		c := zdrCfg("https://api.openai.com/v1", "https://openrouter.ai/api/v1",
			map[string]config.ModelConfig{"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendComfyUI}}})
		c.ImageLLM.Provider = "comfyui"
		if got := zdrCoverageRoutes(c); len(got) != 0 {
			t.Errorf("comfyui: want no routes, got %+v", got)
		}
	})

	t.Run("text route when the text upstream enforces", func(t *testing.T) {
		got := zdrCoverageRoutes(zdrCfg("https://openrouter.ai/api/v1", "", textOnly))
		if len(got) != 1 || got[0].name != "text" || len(got[0].models) != 1 {
			t.Fatalf("got %+v", got)
		}
	})

	// The two routes are independent, and each carries only its OWN models — an
	// image-only OpenRouter backend must not drag the text catalog into a check
	// against an upstream that never sees it.
	t.Run("routes are independent and carry only their own models", func(t *testing.T) {
		models := map[string]config.ModelConfig{
			"chat": {},
			"pic":  {Image: &config.ImageConfig{Backend: "openai_passthrough"}},
		}
		got := zdrCoverageRoutes(zdrCfg("https://api.openai.com/v1", "https://openrouter.ai/api/v1", models))
		if len(got) != 1 || got[0].name != "image" {
			t.Fatalf("want the image route alone, got %+v", got)
		}
		if len(got[0].models) != 1 || got[0].models[0] != "pic" {
			t.Errorf("image route models = %v, want [pic]", got[0].models)
		}
	})

	// Both routes, because the guards are separate statements: pinning only the
	// text one leaves the image route free to emit a vacuous
	// "coverage confirmed for every declared model models=0".
	t.Run("no route when the enforcing upstream has no declared models", func(t *testing.T) {
		if got := zdrCoverageRoutes(zdrCfg("https://openrouter.ai/api/v1", "", nil)); len(got) != 0 {
			t.Errorf("text: want no routes, got %+v", got)
		}
		if got := zdrCoverageRoutes(zdrCfg("https://api.openai.com/v1", "https://openrouter.ai/api/v1", nil)); len(got) != 0 {
			t.Errorf("image: want no routes, got %+v", got)
		}
	})

	// The opt-out removes the route, and with it the ONLY way this check can
	// fail a boot. That is the whole point of the knob: the coverage gate exists
	// to report up front that a pinned constraint makes some model unroutable,
	// and an operator who has released the pin has answered that question. A
	// node that kept the route would keep refusing to start over a constraint it
	// no longer sends — the knob would look broken while working.
	//
	// Both routes, because the two guards in zdrCoverageRoutes are separate
	// statements and an opt-out honoured on one leaves the other failing boots.
	t.Run("no route once the operator releases the pin", func(t *testing.T) {
		c := zdrCfg("https://openrouter.ai/api/v1", "", textOnly)
		if len(zdrCoverageRoutes(c)) != 1 {
			t.Fatalf("precondition: want the text route before opting out")
		}
		c.LLM.AllowUpstreamRetention = true
		if got := zdrCoverageRoutes(c); len(got) != 0 {
			t.Errorf("text: want no routes after the opt-out, got %+v", got)
		}

		ic := zdrCfg("https://api.openai.com/v1", "https://openrouter.ai/api/v1",
			map[string]config.ModelConfig{"pic": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}}})
		if len(zdrCoverageRoutes(ic)) != 1 {
			t.Fatalf("precondition: want the image route before opting out")
		}
		ic.ImageLLM.AllowUpstreamRetention = true
		if got := zdrCoverageRoutes(ic); len(got) != 0 {
			t.Errorf("image: want no routes after the opt-out, got %+v", got)
		}
	})

	// One route's opt-out must not silence the other's check. Without this, a
	// single shared flag passes every case above while quietly disabling the
	// boot gate on a route the operator never opted out of.
	t.Run("an opt-out on one route leaves the other checked", func(t *testing.T) {
		c := zdrCfg("https://openrouter.ai/api/v1", "https://openrouter.ai/api/v1",
			map[string]config.ModelConfig{
				"chat": {},
				"pic":  {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
			})
		c.LLM.AllowUpstreamRetention = true
		got := zdrCoverageRoutes(c)
		if len(got) != 1 || got[0].name != "image" {
			t.Fatalf("want the image route alone, got %+v", got)
		}
	})

	// checkZDRRoutes returns on the FIRST fatal verdict, so when both routes are
	// uncoverable the boot error names whichever came back first. Text before
	// image, or an operator debugging an image misconfiguration is sent to their
	// text catalog.
	t.Run("the text route is checked before the image route", func(t *testing.T) {
		got := zdrCoverageRoutes(zdrCfg("https://openrouter.ai/api/v1", "https://openrouter.ai/api/v1",
			map[string]config.ModelConfig{
				"chat": {},
				"pic":  {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
			}))
		if len(got) != 2 {
			t.Fatalf("want both routes, got %+v", got)
		}
		if got[0].name != "text" || got[1].name != "image" {
			t.Errorf("route order = %q, %q; want text then image", got[0].name, got[1].name)
		}
		// The MODELS, not just the names. This is the only fixture where both
		// routes enforce, so it is the only one that can see the text filter drop
		// its `!IsImageModel` guard — every mixed-catalog case elsewhere points
		// the text upstream at a non-enforcing base, so the text route never runs
		// with an image model present. Unguarded, an image id goes to OpenRouter's
		// TEXT ZDR corpus, is absent, and the daemon refuses to boot.
		if len(got[0].models) != 1 || got[0].models[0] != "chat" {
			t.Errorf("text route models = %v, want [chat]", got[0].models)
		}
		if len(got[1].models) != 1 || got[1].models[0] != "pic" {
			t.Errorf("image route models = %v, want [pic]", got[1].models)
		}
	})

	// The fatal verdict names the offending models, and a map walk without this
	// orders them differently on every boot — two operators comparing the same
	// failure would see two different messages.
	t.Run("declared models come back sorted", func(t *testing.T) {
		got := zdrCoverageRoutes(zdrCfg("https://openrouter.ai/api/v1", "", map[string]config.ModelConfig{
			"zeta": {}, "alpha": {}, "mu": {},
		}))
		if len(got) != 1 {
			t.Fatalf("want one route, got %+v", got)
		}
		if !slices.IsSorted(got[0].models) {
			t.Errorf("models = %v, want sorted", got[0].models)
		}
	})
}

// The verdict branch. llm's own suite proves the check RETURNS the right
// verdict; this is the caller that decides what each verdict costs, and a
// collapse to `case err != nil` turns one bad minute at a public URL into a
// fleet-wide boot failure.
func TestCheckZDRRoutes_OnlyADefiniteAbsenceIsFatal(t *testing.T) {
	routes := []zdrRoute{{"text", []string{"m"}}}

	t.Run("covered", func(t *testing.T) {
		err := checkZDRRoutes(context.Background(), routes, quietLog(),
			func(context.Context, []string) error { return nil })
		if err != nil {
			t.Errorf("want nil, got %v", err)
		}
	})

	t.Run("a definite absence is fatal and names the route", func(t *testing.T) {
		err := checkZDRRoutes(context.Background(), routes, quietLog(),
			func(context.Context, []string) error {
				return fmt.Errorf("%w: meta/llama-guard", llm.ErrNoZDREndpoint)
			})
		if !errors.Is(err, llm.ErrNoZDREndpoint) {
			t.Fatalf("want ErrNoZDREndpoint, got %v", err)
		}
		if got := err.Error(); !strings.Contains(got, "text route") || !strings.Contains(got, "meta/llama-guard") {
			t.Errorf("error must name the route and the model: %q", got)
		}
	})

	t.Run("every advisory verdict proceeds", func(t *testing.T) {
		for _, advisory := range []error{
			errors.New("fetch ZDR corpus: connection refused"),
			errors.New("fetch ZDR corpus: unexpected status 503"),
			errors.New("ZDR corpus was empty; cannot conclude anything about coverage"),
			errors.New("ZDR corpus response was paginated; absence from a partial listing is not evidence"),
		} {
			err := checkZDRRoutes(context.Background(), routes, quietLog(),
				func(context.Context, []string) error { return advisory })
			if err != nil {
				t.Errorf("advisory verdict %q was treated as fatal: %v", advisory, err)
			}
		}
	})

	// A fatal verdict on the SECOND route must still stop the boot — a loop that
	// returned only for the first, or swallowed after logging one route, would
	// pass every single-route case above.
	t.Run("a fatal verdict on a later route still stops the boot", func(t *testing.T) {
		two := []zdrRoute{{"text", []string{"a"}}, {"image", []string{"b"}}}
		calls := 0
		err := checkZDRRoutes(context.Background(), two, quietLog(),
			func(_ context.Context, models []string) error {
				calls++
				if models[0] == "b" {
					return fmt.Errorf("%w: b", llm.ErrNoZDREndpoint)
				}
				return nil
			})
		if !errors.Is(err, llm.ErrNoZDREndpoint) {
			t.Fatalf("want ErrNoZDREndpoint, got %v", err)
		}
		if !strings.Contains(err.Error(), "image route") {
			t.Errorf("wrong route named: %q", err)
		}
		if calls != 2 {
			t.Errorf("check ran %d times, want 2 (both routes)", calls)
		}
	})
}

// The check's deadline is llm's exported budget, so a live test can run the gate
// on the same clock the daemon does. The usage probe reaches the same property
// by a different route — main.go names no budget for it at all, since the whole
// gate lives in llm.UsageProbeGate — which is why the test that used to be its
// twin here is gone; see the note at the top of main_test.go.
func TestZDRCoverageTimeoutIsBounded(t *testing.T) {
	if llm.ZDRCoverageTimeout <= 0 {
		t.Fatal("ZDRCoverageTimeout must be positive; an unbounded corpus fetch blocks boot")
	}
	// A LOWER bound too. Without one, any positive value passes — including a
	// millisecond, which times out every real corpus fetch, sends every boot down
	// the advisory branch, and leaves the gate permanently inert in production
	// with this suite still green. That is the exact silent degradation the gate
	// exists to prevent.
	if llm.ZDRCoverageTimeout < 5*time.Second {
		t.Errorf("ZDRCoverageTimeout (%s) is too short to complete a real corpus fetch; the gate would always take the advisory branch", llm.ZDRCoverageTimeout)
	}
	if llm.ZDRCoverageTimeout >= llm.UsageProbeTimeout {
		t.Errorf("ZDRCoverageTimeout (%s) should stay well under UsageProbeTimeout (%s): it runs no inference, and exceeding it is not fatal, so a generous budget only delays a boot that proceeds anyway",
			llm.ZDRCoverageTimeout, llm.UsageProbeTimeout)
	}
}

// buildImageProvider hands the image provider its dialect by hand — unlike the
// text passthrough, which infers one inside its constructor and so cannot be
// mis-wired. Every other test builds its own provider and calls InferDialect
// itself, so they all pass against a production wiring that says DialectGeneric
// and pins nothing at all on the image route.
func TestBuildImageProvider_WiresTheDialectFromBaseURL(t *testing.T) {
	for _, tc := range []struct {
		base string
		want inject.Dialect
	}{
		{"https://openrouter.ai/api/v1", inject.DialectOpenRouter},
		{"https://api.x.ai/v1", inject.DialectXAI},
		{"https://api.openai.com/v1", inject.DialectOpenAI},
	} {
		t.Run(tc.base, func(t *testing.T) {
			cfg := zdrCfg("https://api.openai.com/v1", tc.base, map[string]config.ModelConfig{
				"pic": {Image: &config.ImageConfig{
					Backend: config.ImageBackendOpenAIPassthrough,
					Rate:    &oneMicroUSDC,
				}},
			})
			p, err := buildImageProvider(cfg, quietLog())
			if err != nil {
				t.Fatalf("buildImageProvider: %v", err)
			}
			img, ok := p.(*llm.OpenAIImageProvider)
			if !ok {
				t.Fatalf("want *llm.OpenAIImageProvider, got %T", p)
			}
			if got := img.Dialect(); got != tc.want {
				t.Errorf("dialect = %q, want %q — the image route's privacy pin keys off this", got, tc.want)
			}
		})
	}
}

var oneMicroUSDC float64 = 1

// The constant being sane is not the same as the call sites USING it. Both
// checkZDRRoutes and the doctor's twin build their own context.WithTimeout, and
// every other test drives them through a transport that ignores the request
// context — so replacing either budget with a literal nanosecond is invisible,
// and in production sends every boot down the advisory branch with the fatal
// verdict unreachable. This reads the deadline off the context the check is
// actually handed.
func TestCheckZDRRoutes_HandsTheCheckTheSharedBudget(t *testing.T) {
	var budget time.Duration
	err := checkZDRRoutes(context.Background(), []zdrRoute{{"text", []string{"m"}}}, quietLog(),
		func(ctx context.Context, _ []string) error {
			// A cancelled context still carries its deadline, so the deadline
			// assertion below is blind to a `cancel()` hoisted above the call —
			// which makes every corpus fetch fail instantly with
			// `context canceled`, sending every boot down the advisory arm with
			// the gate permanently inert.
			if err := ctx.Err(); err != nil {
				t.Fatalf("the check was handed an already-cancelled context: %v", err)
			}
			dl, ok := ctx.Deadline()
			if !ok {
				t.Fatal("the check was handed a context with no deadline")
			}
			budget = time.Until(dl)
			return nil
		})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// A little slack for the time between WithTimeout and the read.
	if budget < llm.ZDRCoverageTimeout-time.Second || budget > llm.ZDRCoverageTimeout {
		t.Errorf("check budget = %s, want ~%s (llm.ZDRCoverageTimeout)", budget, llm.ZDRCoverageTimeout)
	}
}

// corpusRT answers the corpus GET from a canned document, and records that it
// was asked at all — which is what makes the JOIN observable.
type corpusRT struct {
	body  string
	calls int
}

func (c *corpusRT) RoundTrip(*http.Request) (*http.Response, error) {
	c.calls++
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"application/json"}},
		Body:       io.NopCloser(strings.NewReader(c.body)),
	}, nil
}

// verifyZDRCoverage is the seam runDaemon actually calls, and until this existed
// nothing executed it: zdrCoverageRoutes and checkZDRRoutes were each covered
// alone, so replacing the whole gate with `return nil` — turning a boot that
// must fail into one that succeeds — cost nothing.
func TestVerifyZDRCoverage_JoinsRoutesToTheCheck(t *testing.T) {
	models := map[string]config.ModelConfig{"x-ai/grok-4.6": {}}

	t.Run("a declared model missing from the corpus is fatal", func(t *testing.T) {
		rt := &corpusRT{body: `{"data":[{"model_id":"openai/gpt-5"}]}`}
		cfg := zdrCfg("https://openrouter.ai/api/v1", "", models)

		err := verifyZDRCoverage(context.Background(), cfg, quietLog(), &http.Client{Transport: rt})
		if !errors.Is(err, llm.ErrNoZDREndpoint) {
			t.Fatalf("want ErrNoZDREndpoint, got %v", err)
		}
		if !strings.Contains(err.Error(), "text route") {
			t.Errorf("verdict does not name the route: %q", err)
		}
		if rt.calls != 1 {
			t.Errorf("corpus fetched %d times, want 1", rt.calls)
		}
	})

	t.Run("a covered model boots", func(t *testing.T) {
		rt := &corpusRT{body: `{"data":[{"model_id":"x-ai/grok-4.6"}]}`}
		cfg := zdrCfg("https://openrouter.ai/api/v1", "", models)

		if err := verifyZDRCoverage(context.Background(), cfg, quietLog(), &http.Client{Transport: rt}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rt.calls != 1 {
			t.Errorf("corpus fetched %d times, want 1", rt.calls)
		}
	})

	// The gating still applies through the join: a non-enforcing upstream must
	// not reach the corpus at all.
	t.Run("a non-enforcing upstream never fetches the corpus", func(t *testing.T) {
		rt := &corpusRT{body: `{"data":[]}`}
		cfg := zdrCfg("https://api.openai.com/v1", "", models)

		if err := verifyZDRCoverage(context.Background(), cfg, quietLog(), &http.Client{Transport: rt}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if rt.calls != 0 {
			t.Errorf("corpus fetched %d times for a non-enforcing upstream, want 0", rt.calls)
		}
	})
}

// The daemon's boot gate is `if err := verifyZDRCoverage(...); err != nil {
// log; return 1 }`, and runDaemon is not executable from a test — so the
// FATALITY itself (as against the verdict) is pinned here, on the sentinel the
// gate branches on. ErrNoZDREndpoint's own message promises the node "will
// refuse to start", and doctor repeats that promise as a FAIL; both are lies if
// this sentinel ever stops being the fatal one.
func TestZDRCoverageFatalVerdictIsDistinguishable(t *testing.T) {
	rt := &corpusRT{body: `{"data":[{"model_id":"openai/gpt-5"}]}`}
	cfg := zdrCfg("https://openrouter.ai/api/v1", "", map[string]config.ModelConfig{"x-ai/grok-4.6": {}})
	fatal := verifyZDRCoverage(context.Background(), cfg, quietLog(), &http.Client{Transport: rt})

	if fatal == nil {
		t.Fatal("a definite absence must produce an error for the boot gate to act on")
	}
	if !errors.Is(fatal, llm.ErrNoZDREndpoint) {
		t.Fatalf("boot gate would not recognise this as fatal: %v", fatal)
	}
	// …and an advisory verdict must NOT be reachable through the same sentinel,
	// or the gate downs every OpenRouter node on one bad minute at a public URL.
	advisory := verifyZDRCoverage(context.Background(), cfg, quietLog(),
		&http.Client{Transport: &corpusRT{body: `{"data":[]}`}})
	if advisory != nil {
		t.Errorf("an empty corpus must be advisory, got %v", advisory)
	}
}
