/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// privacyTransportOf reaches the HTTP client of whatever subclass or wrapper a
// provider ended up as, so a stub can be installed on it. The twin inside
// TestBuildProvider_SharedTransportWiring is a closure; this is the same walk,
// exported to the file scope because two tests here need it.
func privacyTransportOf(t *testing.T, p llm.Provider) *http.Client {
	t.Helper()
	switch c := concreteProvider(p).(type) {
	case *llm.OpenAIPassthrough:
		return c.Client
	case *llm.LMStudioProvider:
		return c.Client
	case *llm.LlamaCppProvider:
		return c.Client
	case *llm.KronkProvider:
		return c.Client
	}
	t.Fatalf("no OpenAI-compatible transport under %T", p)
	return nil
}

// sentPrivacyPin reports whether an outbound body carries BOTH pinned keys.
//
// Both, because inject.RetentionUpstreamEnforced is DEFINED as both (see its
// godoc, which names provider.zdr and data_collection together). A body carrying
// one is not the posture that tier describes, so half-pinning is failed here
// rather than quietly counted as enforcement.
func sentPrivacyPin(t *testing.T, body []byte) bool {
	t.Helper()
	if len(body) == 0 {
		t.Fatal("stub transport captured no request body — the provider never reached the wire")
	}
	var obj struct {
		Provider struct {
			ZDR            *bool   `json:"zdr"`
			DataCollection *string `json:"data_collection"`
		} `json:"provider"`
	}
	if err := json.Unmarshal(body, &obj); err != nil {
		t.Fatalf("unmarshal sent body %s: %v", body, err)
	}
	zdr := obj.Provider.ZDR != nil && *obj.Provider.ZDR
	deny := obj.Provider.DataCollection != nil && *obj.Provider.DataCollection == "deny"
	if zdr != deny {
		t.Errorf("sent body pins only half the constraint (zdr=%v deny=%v): %s", zdr, deny, body)
	}
	return zdr && deny
}

// The retention tier a node ADVERTISES and the constraint it actually SENDS come
// from two completely different pieces of code — config.RetentionForModel walks a
// ladder of predicates, while the pin is applied inside the provider at egress —
// and nothing before this test made them answer to each other. Each half was
// covered in isolation: internal/config asserts the predicate, internal/llm
// asserts the provider, and neither knows the other exists.
//
// That gap is the one that matters. A node advertising `upstream_enforced` while
// sending an unconstrained body tells a payer a guarantee is in force that is
// not, and config.RetentionForModel's one-resolver godoc calls that same shape
// ("hashed one posture while advertising another") worse than advertising
// nothing at all — because `retention` also feeds PolicyHash, so the operator's
// signed config_hash commits to the false claim too.
//
// It is not tautological: the want side is the config ladder, the got side is
// bytes read off a stub transport. Hardcode WithAllowUpstreamRetention either
// way in openAIPassthroughFor and this fails; drop the `!AllowUpstreamRetention`
// term from the route predicate and it fails from the other direction.
func TestUpstreamPrivacy_AdvertisedTierMatchesWhatIsSent(t *testing.T) {
	const model = "m"
	for _, provider := range []string{"openai_passthrough", "lmstudio", "llamacpp", "kronk"} {
		for _, base := range []string{
			"https://openrouter.ai/api/v1",
			// A non-OpenRouter upstream. Without this row an implementation
			// that pinned unconditionally would satisfy every row above.
			"https://api.openai.com/v1",
		} {
			for _, allow := range []bool{false, true} {
				t.Run(provider+"/"+base+"/allow="+boolName(allow), func(t *testing.T) {
					cfg := &config.Config{LLM: config.LLMConfig{
						Provider:               provider,
						AllowUpstreamRetention: allow,
						OpenAI:                 config.OpenAIConfig{BaseURL: base, APIKey: "k"},
					}}

					// The claim, from the ladder.
					wantPinned := cfg.RetentionForModel(model) == inject.RetentionUpstreamEnforced

					// The act, from the wire.
					p, _, _, err := buildProvider(cfg, discardLogger(), nil)
					if err != nil {
						t.Fatalf("buildProvider: %v", err)
					}
					tr := &countingTransport{status: 200, body: `{"choices":[{"message":{"content":"hi"}}]}`}
					privacyTransportOf(t, p).Transport = tr
					if _, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`)); err != nil {
						t.Fatalf("ChatCompletion: %v", err)
					}
					if got := tr.calls.Load(); got != 1 {
						t.Fatalf("stub transport saw %d requests, want 1", got)
					}

					if got := sentPrivacyPin(t, tr.sentBody()); got != wantPinned {
						t.Errorf("advertises upstream_enforced = %v but sends the pin = %v — the tier and the request disagree; body: %s",
							wantPinned, got, tr.sentBody())
					}

					// Pin the direction too. The biconditional above is
					// satisfied by a build that both claims nothing and sends
					// nothing everywhere, which is a real way to break this.
					wantEnforced := base == "https://openrouter.ai/api/v1" && !allow
					if wantPinned != wantEnforced {
						t.Errorf("advertised tier = %q, want upstream_enforced == %v",
							cfg.RetentionForModel(model), wantEnforced)
					}
				})
			}
		}
	}
}

// The image route is wired independently of the text one — its own provider
// constructor, its own predicate, its own WithAllowUpstreamRetention call — so
// the text test above proves nothing about it.
// TestBuildImageProvider_WiresTheDialectFromBaseURL exists because this wiring
// has been mis-done before; this is the same reasoning for the same seam.
//
// The behavioural twin (an opted-out image route stops REFUSING multipart edits,
// which the pin refuses only because form-data cannot carry `provider`) lives in
// internal/llm, where the provider's internals are reachable. Here the question
// is only whether buildImageProvider passed the operator's choice through.
func TestUpstreamPrivacy_ImageRouteWiresTheOptOut(t *testing.T) {
	const model = "img"
	for _, allow := range []bool{false, true} {
		t.Run("allow="+boolName(allow), func(t *testing.T) {
			cfg := &config.Config{
				ImageLLM: config.ImageLLMConfig{
					Provider:               config.ImageBackendOpenAIPassthrough,
					AllowUpstreamRetention: allow,
					OpenAI:                 config.OpenAIImageConfig{BaseURL: "https://openrouter.ai/api/v1", APIKey: "k"},
				},
				Zs: config.HayaiConfig{Models: map[string]config.ModelConfig{
					model: {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
				}},
			}

			// The advertised half, through the same resolver the text test
			// used — imageRetention this time, since the model is an image one.
			wantEnforced := !allow
			gotEnforced := cfg.RetentionForModel(model) == inject.RetentionUpstreamEnforced
			if gotEnforced != wantEnforced {
				t.Errorf("advertised tier = %q, want upstream_enforced == %v",
					cfg.RetentionForModel(model), wantEnforced)
			}

			// The wiring half: the provider must have been built with the
			// operator's choice, not with a constant.
			ip, err := buildImageProvider(cfg, discardLogger())
			if err != nil {
				t.Fatalf("buildImageProvider: %v", err)
			}
			oip, ok := ip.(*llm.OpenAIImageProvider)
			if !ok {
				t.Fatalf("image provider is %T, want *llm.OpenAIImageProvider", ip)
			}
			if got := oip.AllowsUpstreamRetention(); got != allow {
				t.Errorf("provider AllowsUpstreamRetention() = %v, want %v — buildImageProvider is not passing the config through", got, allow)
			}
		})
	}
}

// The wiring must feed the PREDICATE, not the raw config field.
//
// On OpenRouter the two are the same value, so every case above passes either
// way. They diverge on an upstream with no pin to release: the predicate ANDs in
// the dialect and answers false, the raw field answers whatever the operator
// typed. Today that difference is invisible — inject.EnforceUpstreamPrivacy
// no-ops off a non-OpenRouter dialect, so a stray `true` short-circuits
// something that was going to return the body unchanged anyway.
//
// It stops being invisible in two ways, and both are one edit away. Add a second
// dialect to EnforceUpstreamPrivacy's gate and the raw field releases the pin for
// THAT upstream while config.EnforcesUpstreamPrivacy — still ANDing
// `== DialectOpenRouter` — keeps advertising upstream_enforced. Or, worse, let
// the flag reach the xAI ZDR guard (see
// TestUpstreamPrivacy_OptOutCannotReleaseTheXAIGate): with the raw field wired, a
// `provider: openai_passthrough` node on api.x.ai that set
// allow_upstream_retention would be carrying a live `true` into that guard's
// reach, where the predicate would have carried false.
//
// So: the provider must report exactly what the PREDICATE says, across both
// bases and both flag values.
//
// Asserting equality with the predicate rather than a per-case literal is what
// keeps this honest in BOTH directions, and the negative-only version of this
// test was a live hole. It asserted only that the accessor reads false off
// OpenRouter — which a constant `return false` accessor satisfies, and once the
// accessor is a constant the raw-field wiring survives on top of it. The
// four cells here disagree with each other (only OpenRouter+allow is true), so
// no constant answers them all.
func TestUpstreamPrivacy_WiringUsesThePredicateNotTheRawField(t *testing.T) {
	for _, base := range []string{
		"https://openrouter.ai/api/v1",
		// Where the predicate and the raw field DIVERGE — the raw field is
		// whatever the operator typed, the predicate is false because there is
		// no pin here to release.
		"https://api.x.ai/v1",
	} {
		for _, allow := range []bool{false, true} {
			t.Run("text/"+base+"/allow="+boolName(allow), func(t *testing.T) {
				cfg := &config.Config{LLM: config.LLMConfig{
					Provider:               "openai_passthrough",
					AllowUpstreamRetention: allow,
					OpenAI:                 config.OpenAIConfig{BaseURL: base, APIKey: "k"},
				}}
				want := cfg.LLM.PermitsUpstreamRetention()

				p, _, _, err := buildProvider(cfg, discardLogger(), nil)
				if err != nil {
					t.Fatalf("buildProvider: %v", err)
				}
				pt, ok := concreteProvider(p).(*llm.OpenAIPassthrough)
				if !ok {
					t.Fatalf("provider is %T, want *llm.OpenAIPassthrough", concreteProvider(p))
				}
				if got := pt.AllowsUpstreamRetention(); got != want {
					t.Errorf("provider AllowsUpstreamRetention() = %v, want %v — openAIPassthroughFor must wire cfg.LLM.PermitsUpstreamRetention(), not the raw allow_upstream_retention field", got, want)
				}
			})

			t.Run("image/"+base+"/allow="+boolName(allow), func(t *testing.T) {
				cfg := &config.Config{
					ImageLLM: config.ImageLLMConfig{
						Provider:               config.ImageBackendOpenAIPassthrough,
						AllowUpstreamRetention: allow,
						OpenAI:                 config.OpenAIImageConfig{BaseURL: base, APIKey: "k"},
					},
					Zs: config.HayaiConfig{Models: map[string]config.ModelConfig{
						"img": {Image: &config.ImageConfig{Backend: config.ImageBackendOpenAIPassthrough}},
					}},
				}
				want := cfg.ImageLLM.PermitsUpstreamRetention()

				ip, err := buildImageProvider(cfg, discardLogger())
				if err != nil {
					t.Fatalf("buildImageProvider: %v", err)
				}
				oip, ok := ip.(*llm.OpenAIImageProvider)
				if !ok {
					t.Fatalf("image provider is %T, want *llm.OpenAIImageProvider", ip)
				}
				if got := oip.AllowsUpstreamRetention(); got != want {
					t.Errorf("image provider AllowsUpstreamRetention() = %v, want %v — buildImageProvider must wire cfg.ImageLLM.PermitsUpstreamRetention()", got, want)
				}
			})
		}
	}

	// The predicate the cases above compare against must itself be non-constant,
	// or the whole table is satisfied by an accessor and a predicate that agree
	// on a single value. Stated separately so a change to either one cannot
	// quietly make the comparison vacuous.
	openRouterAllow := config.LLMConfig{
		Provider:               "openai_passthrough",
		AllowUpstreamRetention: true,
		OpenAI:                 config.OpenAIConfig{BaseURL: "https://openrouter.ai/api/v1"},
	}
	if !openRouterAllow.PermitsUpstreamRetention() {
		t.Fatal("precondition: the table above never asserts a TRUE, so every case would pass against a constant-false accessor")
	}
}

func boolName(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
