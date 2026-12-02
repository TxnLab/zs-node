/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
)

// textCfg builds the minimum config the retention resolver reads for a text
// model. Models is populated because IsImageModel keys off it.
func textCfg(provider, baseURL string) *Config {
	c := &Config{}
	c.LLM.Provider = provider
	c.LLM.OpenAI.BaseURL = baseURL
	c.Zs.Models = map[string]ModelConfig{"m": {}}
	return c
}

func TestRetentionForModel_TextLadder(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		baseURL  string
		want     string
	}{
		{"xAI confirms per response", "openai_passthrough", "https://api.x.ai/v1", inject.RetentionUpstreamConfirmed},
		{"OpenRouter is pinned per request", "openai_passthrough", "https://openrouter.ai/api/v1", inject.RetentionUpstreamEnforced},
		{"supervised local weights", "local", "", inject.RetentionNoUpstream},
		// A STALE base_url alongside provider: local. validateLocalLLM never
		// reads or clears llm.openai.base_url, so this is a legal config an
		// operator lands on by migrating off a hosted passthrough — and it is
		// the only input on which the `local` arm's position in the ladder
		// matters. Every other local fixture leaves base_url empty, so both
		// upstream predicates are false and any arm order agrees. Below them,
		// a node whose prompt never leaves the box would advertise
		// `upstream_confirmed`: a claim about xAI, which is not in the path.
		{"local with a stale base_url", "local", "https://api.x.ai/v1", inject.RetentionNoUpstream},
		{"loopback runtime", "llamacpp", "http://127.0.0.1:8080/v1", inject.RetentionNoUpstream},
		{"loopback runtime by name", "lmstudio", "http://localhost:1234/v1", inject.RetentionNoUpstream},
		// net/url does not case-fold the host, so an exact == comparison against
		// "localhost" silently stops resolving here. Every other fixture spells it
		// lowercase, which makes EqualFold and == agree on all of them.
		{"loopback runtime, host cased", "lmstudio", "http://LocalHost:1234/v1", inject.RetentionNoUpstream},
		{"loopback kronk", "kronk", "http://127.0.0.1:11435/v1", inject.RetentionNoUpstream},
		{"remote runtime", "llamacpp", "https://gpu.example.com/v1", ""},

		// A remote runtime addressed by IP LITERAL. The named case above cannot
		// carry this: net.ParseIP returns nil for a hostname, so the
		// IsLoopback() half of the conjunction never decides it — dropping that
		// half would claim "your prompt never leaves the node" for a backend
		// across the network.
		{"remote runtime by private IP", "llamacpp", "http://10.0.0.5:8080/v1", ""},
		{"remote runtime by public IP", "kronk", "http://203.0.113.7:11435/v1", ""},
		{"IPv6 loopback", "llamacpp", "http://[::1]:8080/v1", inject.RetentionNoUpstream},
		{"unparseable base_url", "llamacpp", "://nonsense", ""},
		{"hosted passthrough with no guarantee", "openai_passthrough", "https://api.openai.com/v1", ""},

		// The case the runtime gate exists for. A passthrough on loopback is an
		// opaque endpoint that may forward onward — a local relay to a hosted
		// API is indistinguishable from here — so it must NOT read as
		// no_upstream.
		{"passthrough on loopback is not no_upstream", "openai_passthrough", "http://127.0.0.1:8000/v1", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := textCfg(tc.provider, tc.baseURL).RetentionForModel("m"); got != tc.want {
				t.Errorf("RetentionForModel = %q, want %q", got, tc.want)
			}
		})
	}
}

// upstream_attested needs the node's own TEE AND an appraised upstream. Each
// case drops one input, so a ladder that read either alone fails here.
func TestRetentionForModel_UpstreamAttested(t *testing.T) {
	attested := func(mode, dataflow, protocol, base string) *Config {
		c := textCfg("openai_passthrough", base)
		c.TEE.Mode = mode
		c.TEE.Dataflow = dataflow
		c.TEE.UpstreamAttestation.Protocol = protocol
		return c
	}
	for _, tc := range []struct {
		name string
		cfg  *Config
		want string
	}{
		{"a Tinfoil router appraised from a dstack node",
			attested(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, TEEUpstreamProtocolTinfoilV3, "https://inference.tinfoil.sh/v1"),
			inject.RetentionUpstreamAttested},
		{"an ACI/1 gateway appraised from a dstack node",
			attested(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, TEEUpstreamProtocolACI1, "https://inference.phala.com/v1"),
			inject.RetentionUpstreamAttested},
		// The block is legal with no TEE. The node's half is then policy, so
		// the tier would name two measured parties where there is one.
		{"the same appraisal from a node with no TEE",
			attested("", "", TEEUpstreamProtocolTinfoilV3, "https://inference.tinfoil.sh/v1"),
			""},
		{"attested_passthrough to xAI, with no upstream appraisal",
			attested(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, "", "https://api.x.ai/v1"),
			inject.RetentionUpstreamConfirmed},
		// A root shell in the upstream changes what runs while every
		// measurement passes, so a node that may concede one forfeits the
		// tier, whether or not the upstream declares it.
		{"an ACI/1 gateway appraised with a root-shell carve-out",
			func() *Config {
				c := attested(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, TEEUpstreamProtocolACI1, "https://inference.phala.com/v1")
				c.TEE.UpstreamAttestation.AllowRootBackdoorEnv = []string{"DSTACK_ROOT_PUBLIC_KEY"}
				return c
			}(),
			""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.RetentionForModel("m"); got != tc.want {
				t.Errorf("RetentionForModel = %q, want %q", got, tc.want)
			}
		})
	}

	// A chat model with image tools reaches the image route too, and a
	// hosted image route is weaker evidence, so the pair is that route's.
	c := attested(TEEModeDstackTDX, TEEDataflowAttestedPassthrough, TEEUpstreamProtocolTinfoilV3, "https://inference.tinfoil.sh/v1")
	c.ImageLLM.Provider = "openai_passthrough"
	c.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	c.Zs.Models = map[string]ModelConfig{"m": {ImageTools: &ImageToolsConfig{}}}
	if got := c.RetentionForModel("m"); got != inject.RetentionUpstreamConfirmed {
		t.Errorf("with image tools on a hosted image route: %q, want %q", got, inject.RetentionUpstreamConfirmed)
	}
}

// imageCfg builds the minimum config for an image model. The image route is a
// full second ladder, not a variation on the text one, so it needs its own
// coverage — every rung below was independently deletable while the text
// equivalents stayed pinned.
func imageCfg(provider, openAIBase, comfyBase string) *Config {
	c := &Config{}
	c.ImageLLM.Provider = provider
	c.ImageLLM.OpenAI.BaseURL = openAIBase
	c.ImageLLM.ComfyUI.BaseURL = comfyBase
	c.Zs.Models = map[string]ModelConfig{"pic": {Image: &ImageConfig{Backend: provider}}}
	return c
}

func TestRetentionForModel_ImageLadder(t *testing.T) {
	cases := []struct {
		name       string
		provider   string
		openAIBase string
		comfyBase  string
		want       string
	}{
		{"xAI image confirms per response", "openai_passthrough", "https://api.x.ai/v1", "", inject.RetentionUpstreamConfirmed},
		{"OpenRouter image is pinned", "openai_passthrough", "https://openrouter.ai/api/v1", "", inject.RetentionUpstreamEnforced},
		{"loopback ComfyUI", "comfyui", "", "http://127.0.0.1:8188", inject.RetentionNoUpstream},
		// A STALE image_llm.openai.base_url beside a comfyui route. The image
		// twin of "local with a stale base_url": validateImageLLM never reads or
		// clears the openai block for a comfyui provider, so this is legal — and
		// every other fixture here sets exactly ONE of the two base URLs, which
		// makes the ladder's arm order unobservable. A node generating images
		// entirely on loopback must not advertise an xAI claim.
		{"comfyui with a stale xAI base_url", "comfyui", "https://api.x.ai/v1", "http://127.0.0.1:8188", inject.RetentionNoUpstream},
		{"comfyui with a stale OpenRouter base_url", "comfyui", "https://openrouter.ai/api/v1", "http://127.0.0.1:8188", inject.RetentionNoUpstream},
		// …and a REMOTE comfyui with the same leftover is unknown, not an xAI
		// claim: the openai block is inert for this provider either way.
		{"remote comfyui with a stale base_url", "comfyui", "https://api.x.ai/v1", "https://comfy.example.com", ""},
		{"remote ComfyUI", "comfyui", "", "https://comfy.example.com", ""},
		{"remote ComfyUI by IP", "comfyui", "", "http://10.0.0.9:8188", ""},
		{"hosted image passthrough with no guarantee", "openai_passthrough", "https://api.openai.com/v1", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := imageCfg(tc.provider, tc.openAIBase, tc.comfyBase).RetentionForModel("pic")
			if got != tc.want {
				t.Errorf("RetentionForModel = %q, want %q", got, tc.want)
			}
		})
	}
}

// The image twin of the declaration rules. Both directions, because the image
// switch is a separate switch: hoisting the declaration to the top of it, or
// having it return a stronger tier, were each independently invisible while the
// text equivalents were caught immediately.
func TestRetentionForModel_ImageDeclarationNeverDisplacesADerivedTier(t *testing.T) {
	t.Run("fills the gap when nothing was derived", func(t *testing.T) {
		c := imageCfg("openai_passthrough", "https://api.openai.com/v1", "")
		if got := c.RetentionForModel("pic"); got != "" {
			t.Fatalf("precondition: want unknown, got %q", got)
		}
		c.ImageLLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("pic"); got != inject.RetentionOperatorDeclared {
			t.Errorf("RetentionForModel = %q, want %q", got, inject.RetentionOperatorDeclared)
		}
	})

	t.Run("cannot upgrade", func(t *testing.T) {
		c := imageCfg("openai_passthrough", "https://openrouter.ai/api/v1", "")
		c.ImageLLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("pic"); got != inject.RetentionUpstreamEnforced {
			t.Errorf("a declaration changed a derived tier: got %q, want %q", got, inject.RetentionUpstreamEnforced)
		}
	})

	t.Run("cannot downgrade", func(t *testing.T) {
		c := imageCfg("comfyui", "", "http://127.0.0.1:8188")
		c.ImageLLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("pic"); got != inject.RetentionNoUpstream {
			t.Errorf("a declaration changed a derived tier: got %q, want %q", got, inject.RetentionNoUpstream)
		}
	})

	// The sharpest one: the weakest, unverifiable knob must never be able to
	// place a node on the strongest, hardware-attested rung.
	//
	// It has to walk EVERY reachable config, not the one the `fills the gap`
	// subtest already pins to operator_declared — that equality implies
	// `!= tee_attested` on its own, so a version of this test using the same
	// config could not fail while its sibling passed. It read as a distinct
	// guard against the sharpest failure and was not one.
	t.Run("cannot reach an attested tier", func(t *testing.T) {
		for name, c := range map[string]*Config{
			"hosted image":   imageCfg("openai_passthrough", "https://api.openai.com/v1", ""),
			"remote comfyui": imageCfg("comfyui", "", "https://comfy.example.com"),
			"loopback comfy": imageCfg("comfyui", "", "http://127.0.0.1:8188"),
			"xai image":      imageCfg("openai_passthrough", "https://api.x.ai/v1", ""),
			"openrouter":     imageCfg("openai_passthrough", "https://openrouter.ai/api/v1", ""),
		} {
			t.Run(name, func(t *testing.T) {
				c.ImageLLM.UpstreamZDRDeclared = true
				if got := c.RetentionForModel("pic"); got == inject.RetentionTEEAttested {
					t.Error("image_llm.upstream_zdr_declared advertised tee_attested; an operator's word must not reach an attested tier")
				}
			})
		}
	})
}

// A chat model with zs_image_* tools reaches BOTH upstreams: its turns go to the
// text one, its tool calls to the image one. What it can promise is bounded by
// whichever route promises less — the model/image split (`m.Image != nil`) does
// not see this shape, so without the explicit combine a `provider: local` node
// with a hosted image backend advertised `no_upstream` while every image tool
// call shipped the prompt to a third party.
func TestRetentionForModel_ImageToolsStraddleBothRoutes(t *testing.T) {
	straddler := func(textProvider, textBase, imgProvider, imgOpenAI, imgComfy string) *Config {
		c := &Config{}
		c.LLM.Provider = textProvider
		c.LLM.OpenAI.BaseURL = textBase
		c.ImageLLM.Provider = imgProvider
		c.ImageLLM.OpenAI.BaseURL = imgOpenAI
		c.ImageLLM.ComfyUI.BaseURL = imgComfy
		c.Zs.Models = map[string]ModelConfig{
			"chat": {ImageTools: &ImageToolsConfig{}},
		}
		return c
	}

	for _, tc := range []struct {
		name string
		cfg  *Config
		want string
	}{
		// The case that motivated this: the text route promises the most, the
		// image route promises nothing, so the model promises nothing.
		{
			"local text, hosted image with no guarantee",
			straddler("local", "", "openai_passthrough", "https://api.openai.com/v1", ""),
			"",
		},
		// The image route is checked but weaker on data flow — still weaker.
		{
			"local text, xAI image",
			straddler("local", "", "openai_passthrough", "https://api.x.ai/v1", ""),
			inject.RetentionUpstreamConfirmed,
		},
		// Both local: nothing leaves, so nothing is given up.
		{
			"local text, loopback comfyui image",
			straddler("local", "", "comfyui", "", "http://127.0.0.1:8188"),
			inject.RetentionNoUpstream,
		},
		// The text route is the weaker one here.
		{
			"unguaranteed text, loopback comfyui image",
			straddler("openai_passthrough", "https://api.openai.com/v1", "comfyui", "", "http://127.0.0.1:8188"),
			"",
		},
		{
			"openrouter text, xAI image",
			straddler("openai_passthrough", "https://openrouter.ai/api/v1", "openai_passthrough", "https://api.x.ai/v1", ""),
			inject.RetentionUpstreamEnforced,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.cfg.RetentionForModel("chat"); got != tc.want {
				t.Errorf("RetentionForModel = %q, want %q", got, tc.want)
			}
		})
	}

	// A chat model WITHOUT image tools on the same node is unaffected: it never
	// reaches the image route, so bounding it would understate.
	plain := straddler("local", "", "openai_passthrough", "https://api.openai.com/v1", "")
	plain.Zs.Models["plain"] = ModelConfig{}
	if got := plain.RetentionForModel("plain"); got != inject.RetentionNoUpstream {
		t.Errorf("a model with no image tools = %q, want %q", got, inject.RetentionNoUpstream)
	}
}

// TEE attests the NODE, and validateTEE constrains only llm.provider — so a
// confidential node may still point image_llm at a hosted backend, and a prompt
// sent there has left the enclave. The attestation applies to the image route
// only where that backend is itself on this box.
func TestRetentionForModel_TEEDoesNotCoverAHostedImageRoute(t *testing.T) {
	c := imageCfg("openai_passthrough", "https://api.openai.com/v1", "")
	c.TEE.Mode = TEEModeStub
	if got := c.RetentionForModel("pic"); got == inject.RetentionTEEAttested {
		t.Error("a hosted image route claimed tee_attested; that prompt leaves the enclave")
	}

	// …while a loopback image backend on the same node IS covered.
	local := imageCfg("comfyui", "", "http://127.0.0.1:8188")
	local.TEE.Mode = TEEModeStub
	if got := local.RetentionForModel("pic"); got != inject.RetentionTEEAttested {
		t.Errorf("loopback image on a TEE node = %q, want %q", got, inject.RetentionTEEAttested)
	}
}

// A declaration on one route must not leak onto the other — the two upstreams
// are independent and an arrangement with one says nothing about the other.
func TestRetentionForModel_DeclarationDoesNotCrossRoutes(t *testing.T) {
	c := &Config{}
	c.LLM.Provider = "openai_passthrough"
	c.LLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	c.ImageLLM.Provider = "openai_passthrough"
	c.ImageLLM.OpenAI.BaseURL = "https://api.openai.com/v1"
	c.Zs.Models = map[string]ModelConfig{
		"chat": {},
		"pic":  {Image: &ImageConfig{Backend: "openai_passthrough"}},
	}

	c.LLM.UpstreamZDRDeclared = true
	if got := c.RetentionForModel("chat"); got != inject.RetentionOperatorDeclared {
		t.Errorf("text: got %q, want %q", got, inject.RetentionOperatorDeclared)
	}
	if got := c.RetentionForModel("pic"); got != "" {
		t.Errorf("a text-route declaration reached the image route: got %q", got)
	}

	c.LLM.UpstreamZDRDeclared = false
	c.ImageLLM.UpstreamZDRDeclared = true
	if got := c.RetentionForModel("chat"); got != "" {
		t.Errorf("an image-route declaration reached the text route: got %q", got)
	}
	if got := c.RetentionForModel("pic"); got != inject.RetentionOperatorDeclared {
		t.Errorf("image: got %q, want %q", got, inject.RetentionOperatorDeclared)
	}
}

// TEE outranks everything, and specifically must not fall through to
// no_upstream — the two describe the same data flow and differ entirely in
// whether the node's own non-retention is evidenced.
func TestRetentionForModel_TEEOutranksNoUpstream(t *testing.T) {
	c := textCfg("local", "")
	if got := c.RetentionForModel("m"); got != inject.RetentionNoUpstream {
		t.Fatalf("precondition: want %q without TEE, got %q", inject.RetentionNoUpstream, got)
	}
	c.TEE.Mode = TEEModeStub
	if got := c.RetentionForModel("m"); got != inject.RetentionTEEAttested {
		t.Errorf("with tee.mode=%s: RetentionForModel = %q, want %q", TEEModeStub, got, inject.RetentionTEEAttested)
	}

	// The IMAGE ladder too, which the text-only case above cannot see: moving the
	// TEE branch below the IsImageModel split leaves it green while every image
	// model on a TEE node advertises the image tier instead. Reachable — validateTEE
	// constrains only llm.provider, so an image route on a TEE node is a valid config.
	img := imageCfg("comfyui", "", "http://127.0.0.1:8188")
	if got := img.RetentionForModel("pic"); got != inject.RetentionNoUpstream {
		t.Fatalf("precondition: want %q without TEE, got %q", inject.RetentionNoUpstream, got)
	}
	img.TEE.Mode = TEEModeStub
	if got := img.RetentionForModel("pic"); got != inject.RetentionTEEAttested {
		t.Errorf("image route with tee.mode=%s: RetentionForModel = %q, want %q", TEEModeStub, got, inject.RetentionTEEAttested)
	}
}

// A declaration is the weakest rung: it fills a gap and never moves a node the
// resolver already placed — in EITHER direction.
func TestRetentionForModel_DeclarationNeverDisplacesADerivedTier(t *testing.T) {
	t.Run("fills the gap when nothing was derived", func(t *testing.T) {
		c := textCfg("openai_passthrough", "https://api.openai.com/v1")
		if got := c.RetentionForModel("m"); got != "" {
			t.Fatalf("precondition: want unknown, got %q", got)
		}
		c.LLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("m"); got != inject.RetentionOperatorDeclared {
			t.Errorf("RetentionForModel = %q, want %q", got, inject.RetentionOperatorDeclared)
		}
	})

	t.Run("cannot upgrade", func(t *testing.T) {
		c := textCfg("openai_passthrough", "https://openrouter.ai/api/v1")
		c.LLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("m"); got != inject.RetentionUpstreamEnforced {
			t.Errorf("a declaration changed a derived tier: got %q, want %q", got, inject.RetentionUpstreamEnforced)
		}
	})

	t.Run("cannot downgrade", func(t *testing.T) {
		c := textCfg("local", "")
		c.LLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("m"); got != inject.RetentionNoUpstream {
			t.Errorf("a declaration changed a derived tier: got %q, want %q", got, inject.RetentionNoUpstream)
		}
	})

	// `provider: local` exits at the ladder's FIRST arm, so the case above never
	// reaches the loopback / declaration pair and their order is unpinned by it.
	// Swapping those two makes a declaring loopback node advertise
	// operator_declared instead of no_upstream — the declaration silently
	// DOWNGRADING a derived tier, which this test is named for. The image ladder
	// pins the equivalent; the text one did not.
	t.Run("cannot downgrade a loopback runtime", func(t *testing.T) {
		c := textCfg("llamacpp", "http://127.0.0.1:8080/v1")
		if got := c.RetentionForModel("m"); got != inject.RetentionNoUpstream {
			t.Fatalf("precondition: want %q, got %q", inject.RetentionNoUpstream, got)
		}
		c.LLM.UpstreamZDRDeclared = true
		if got := c.RetentionForModel("m"); got != inject.RetentionNoUpstream {
			t.Errorf("a declaration displaced a loopback-derived tier: got %q, want %q", got, inject.RetentionNoUpstream)
		}
	})
}

// The two routes are independent: an operator's arrangement with one upstream
// says nothing about the other, so one node can advertise two tiers.
func TestRetentionForModel_TextAndImageResolveIndependently(t *testing.T) {
	c := &Config{}
	c.LLM.Provider = "openai_passthrough"
	c.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	c.ImageLLM.Provider = "openai_passthrough"
	c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
	c.Zs.Models = map[string]ModelConfig{
		"chat": {},
		"pic":  {Image: &ImageConfig{Backend: "openai_passthrough"}},
	}

	if got := c.RetentionForModel("chat"); got != inject.RetentionUpstreamConfirmed {
		t.Errorf("text: got %q, want %q", got, inject.RetentionUpstreamConfirmed)
	}
	if got := c.RetentionForModel("pic"); got != inject.RetentionUpstreamEnforced {
		t.Errorf("image: got %q, want %q", got, inject.RetentionUpstreamEnforced)
	}
}

// Every value the resolver can produce must be a tier the protocol defines —
// otherwise a consumer applying IsKnownRetention silently drops it as unknown
// and the whole field goes dark with nothing failing.
func TestRetentionForModel_OnlyEmitsKnownTiers(t *testing.T) {
	configs := []*Config{
		textCfg("openai_passthrough", "https://api.x.ai/v1"),
		textCfg("openai_passthrough", "https://openrouter.ai/api/v1"),
		textCfg("local", ""),
		textCfg("llamacpp", "http://127.0.0.1:8080/v1"),
	}
	declared := textCfg("openai_passthrough", "https://api.openai.com/v1")
	declared.LLM.UpstreamZDRDeclared = true
	configs = append(configs, declared)

	tee := textCfg("local", "")
	tee.TEE.Mode = TEEModeStub
	configs = append(configs, tee)

	for _, c := range configs {
		got := c.RetentionForModel("m")
		if got == "" || !inject.IsKnownRetention(got) {
			t.Errorf("resolver emitted %q, which inject.IsKnownRetention rejects", got)
		}
	}
}

// Releasing the OpenRouter pin removes the tier it evidenced, on both routes.
//
// This is the property that makes the opt-out honest, and it is not wired
// anywhere — it FALLS OUT of the resolver reading the route-level predicate. So
// it is exactly the kind of behaviour a refactor deletes for free: move either
// ladder onto OpenAIConfig.EnforcesUpstreamPrivacy (the URL-level predicate,
// which the opt-out deliberately does not touch) and the node advertises a
// constraint it has stopped sending, with nothing else failing.
func TestRetentionForModel_OptOutDropsTheEnforcedTier(t *testing.T) {
	t.Run("text", func(t *testing.T) {
		c := textCfg("openai_passthrough", "https://openrouter.ai/api/v1")
		if got := c.RetentionForModel("m"); got != inject.RetentionUpstreamEnforced {
			t.Fatalf("precondition: want %q, got %q", inject.RetentionUpstreamEnforced, got)
		}
		c.LLM.AllowUpstreamRetention = true
		if got := c.RetentionForModel("m"); got != "" {
			t.Errorf("RetentionForModel = %q, want unknown — an opted-out node still advertises a constraint it no longer sends", got)
		}
	})

	t.Run("image", func(t *testing.T) {
		c := imageCfg("openai_passthrough", "https://openrouter.ai/api/v1", "")
		if got := c.RetentionForModel("pic"); got != inject.RetentionUpstreamEnforced {
			t.Fatalf("precondition: want %q, got %q", inject.RetentionUpstreamEnforced, got)
		}
		c.ImageLLM.AllowUpstreamRetention = true
		if got := c.RetentionForModel("pic"); got != "" {
			t.Errorf("RetentionForModel = %q, want unknown", got)
		}
	})

	// The routes are independent: opting one out must not touch the other's
	// tier. Without this, a single shared flag — or a resolver reading the
	// wrong route's predicate — passes both cases above.
	t.Run("routes are independent", func(t *testing.T) {
		c := &Config{}
		c.LLM.Provider = "openai_passthrough"
		c.LLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		c.LLM.AllowUpstreamRetention = true
		c.ImageLLM.Provider = "openai_passthrough"
		c.ImageLLM.OpenAI.BaseURL = "https://openrouter.ai/api/v1"
		c.Zs.Models = map[string]ModelConfig{
			"m":   {},
			"pic": {Image: &ImageConfig{Backend: "openai_passthrough"}},
		}
		if got := c.RetentionForModel("m"); got != "" {
			t.Errorf("text tier = %q, want unknown", got)
		}
		if got := c.RetentionForModel("pic"); got != inject.RetentionUpstreamEnforced {
			t.Errorf("image tier = %q, want %q — the text route's opt-out reached the image route", got, inject.RetentionUpstreamEnforced)
		}
	})
}

// With the derived tier gone, a declaration the resolver previously IGNORED
// becomes live — and that is correct rather than a leak.
//
// An operator who releases the pin but holds a real zero-retention agreement can
// still say so, and it lands on the weakest rung where it belongs. Worth pinning
// because the transition is silent: the same config that reported
// `upstream_enforced` yesterday reports `operator_declared` today, and doctor's
// verdict on the declaration flips from "has no effect here" to live with it.
func TestRetentionForModel_OptOutLetsTheDeclarationThrough(t *testing.T) {
	c := textCfg("openai_passthrough", "https://openrouter.ai/api/v1")
	c.LLM.UpstreamZDRDeclared = true
	if got := c.RetentionForModel("m"); got != inject.RetentionUpstreamEnforced {
		t.Fatalf("precondition: a declaration must not displace the derived tier; got %q", got)
	}

	c.LLM.AllowUpstreamRetention = true
	if got := c.RetentionForModel("m"); got != inject.RetentionOperatorDeclared {
		t.Errorf("RetentionForModel = %q, want %q", got, inject.RetentionOperatorDeclared)
	}
}

// The hash must move when the posture does — a silent switch from an
// enforced-ZDR upstream to one with no guarantee is a policy change.
func TestPolicyHash_TracksRetention(t *testing.T) {
	enforced := textCfg("openai_passthrough", "https://openrouter.ai/api/v1")
	silent := textCfg("openai_passthrough", "https://api.openai.com/v1")

	if enforced.PolicyHash() == silent.PolicyHash() {
		t.Error("PolicyHash is blind to the retention tier; a silent upstream switch would not move config_hash")
	}

	// …and the opt-out is exactly such a switch, reached without touching
	// base_url. The operator's signed config_hash commits to what they
	// advertise, so releasing the pin has to move it: a node that kept the same
	// fingerprint while dropping the tier would have a signature vouching for a
	// posture it no longer holds.
	optedOut := textCfg("openai_passthrough", "https://openrouter.ai/api/v1")
	optedOut.LLM.AllowUpstreamRetention = true
	if enforced.PolicyHash() == optedOut.PolicyHash() {
		t.Error("PolicyHash did not move when the operator released the privacy pin; config_hash still attests upstream_enforced")
	}

	// A node with no signal either way must hash IDENTICALLY to a pre-field
	// binary, which is why the field is omitempty and why policyHashScheme is
	// deliberately not bumped for it. An opted-out node lands in exactly that
	// state, so this is the case that could have forced a fleet-wide churn.
	if optedOut.PolicyHash() != silent.PolicyHash() {
		t.Error("an opted-out node hashes differently from any other node with no retention signal; the tier is leaking something beyond the advertised value")
	}
}

// The hash is filled PER MODEL, so a node whose two routes resolve differently
// must hash differently from one where they agree. Without this the id argument
// is dead: resolving every entry as if it were the text model passes, and a real
// policy difference between the routes goes unfingerprinted.
func TestPolicyHash_RetentionIsResolvedPerModel(t *testing.T) {
	build := func(imageBase string) *Config {
		c := &Config{}
		c.LLM.Provider = "openai_passthrough"
		c.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"
		c.ImageLLM.Provider = "openai_passthrough"
		c.ImageLLM.OpenAI.BaseURL = imageBase
		c.Zs.Models = map[string]ModelConfig{
			"chat": {},
			"pic":  {Image: &ImageConfig{Backend: "openai_passthrough"}},
		}
		return c
	}
	// Text is identical in both; only the IMAGE route's tier moves.
	a := build("https://openrouter.ai/api/v1")
	b := build("https://api.openai.com/v1")
	if a.RetentionForModel("chat") != b.RetentionForModel("chat") {
		t.Fatal("precondition: the text tier was supposed to be held constant")
	}
	if a.PolicyHash() == b.PolicyHash() {
		t.Error("PolicyHash did not change when only the image route's retention tier did; the per-model resolution is not reaching the fingerprint")
	}
}

// The no-churn-on-upgrade property, asserted on the CANONICAL BYTES rather than
// by comparing two configs — two configs with no signal are identical inputs, so
// that comparison holds whatever the field does and can observe neither
// omitempty nor the key name.
func TestPolicyModel_RetentionIsOmittedWhenEmpty(t *testing.T) {
	b, err := json.Marshal(policyModel{ID: "m"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if bytes.Contains(b, []byte("retention")) {
		t.Errorf("an empty retention tier still emits a key, so every node's config_hash churns on upgrade for a field they do not populate: %s", b)
	}

	// And the key it uses when populated is part of the fingerprint's
	// definition, so pin the literal.
	b, err = json.Marshal(policyModel{ID: "m", Retention: "no_upstream"})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !bytes.Contains(b, []byte(`"retention":"no_upstream"`)) {
		t.Errorf("policyModel retention key/value changed: %s", b)
	}
}
