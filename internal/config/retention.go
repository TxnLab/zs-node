/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"net"
	"net/url"
	"strings"

	"github.com/TxnLab/zerosignal/go/inject"
)

// RetentionForModel returns the retention tier for one model — the value
// advertised as OperatorDetailsModel.Retention, one of inject.Retention*, or ""
// for unknown.
//
// ONE RESOLVER, the discipline resolveModelSource follows for the same reason:
// this feeds BOTH the advertised value and the policy fingerprint, and a second
// copy would let a node hash one posture while advertising another. Anything
// else that comes to need it (a doctor row, a future payer-requested filter)
// reads it from here.
//
// PER MODEL, not per node, because llm.openai.base_url and
// image_llm.openai.base_url are independent — one node can legitimately
// advertise two tiers.
//
// And per model means per every route THAT model's prompt takes. A chat model
// with `zs_image_*` tools reaches both upstreams: its turns go to the text one,
// its tool calls to the image one. The advertised tier is then the WEAKER of the
// two, because that is all the node can promise — the text route alone would let
// a `provider: local` node with a hosted image backend claim `no_upstream` while
// every image tool call ships the prompt to a third party. The model/image split
// (`m.Image != nil`) does not express that shape, so it is handled explicitly.
//
// The ladder, strongest evidence first:
//
//  1. TEE mode — the prompt never leaves the node to be answered, AND the
//     node's own non-retention is attested. Unambiguous because under
//     sealed_local validateSealedLocal admits only an engine inside the CVM
//     (the supervised child, or a terminal runtime on loopback that a measured
//     deployment artifact covers) and refuses the image egress route, so there
//     is no upstream left to consider. "To be answered" is the scope and is
//     load-bearing: a caller-listed built-in tool is a separate egress the
//     payer controls per request — see textRetention below and
//     Config.EgressBuiltinTools.
//  2. The upstream CONFIRMS zero retention per response and the node refuses any
//     response that does not (xAI).
//  3. The node PINS a tighten-only constraint, so a retaining endpoint is
//     unroutable rather than merely unused (OpenRouter).
//  4. No upstream at all — supervised local weights, or a runtime on loopback.
//  5. The operator DECLARED an arrangement the node cannot check.
//
// A declaration is consulted LAST and never displaces a derived tier — it can
// neither upgrade a checked node nor downgrade one, so the weakest rung stays
// the only place an operator can put themselves.
func (c *Config) RetentionForModel(id string) string {
	if c.Zs.IsImageModel(id) {
		return c.imageRetention()
	}
	tier := c.textRetention()
	// A chat model that can call zs_image_* reaches the image upstream too, so
	// what it advertises is the strongest claim true of BOTH routes.
	if _, ok := c.Zs.ImageToolsFor(id); ok {
		tier = inject.CombineRetention(tier, c.imageRetention())
	}
	return tier
}

// textRetention resolves the chat route alone.
func (c *Config) textRetention() string {
	if c.TEE.Enabled() && !c.TEE.IsAttestedPassthrough() {
		// Under sealed_local, validateSealedLocal admits only an engine
		// INSIDE the CVM — the supervised local child, or a terminal
		// runtime on a loopback base_url that is pinned by digest in
		// the same measured compose — so there is no upstream left to
		// consider on this route. (It read "rejects any provider but
		// local" until the sidecar shape landed. The conclusion is
		// unchanged; the reason is not, and this is the second time a
		// premise stated here has gone stale under a widened gate.)
		//
		// That admission is a statement about the TEXT route only.
		// Egress through the image route would falsify the destination
		// claim below just as surely, which is why validateSealedLocal
		// refuses it rather than leaving this tier to describe a node
		// whose config contradicts it.
		//
		// The built-in tools are NOT in that set, and the tier is
		// scoped rather than weakened by it: this is a claim about the
		// INFERENCE route — where the node sends the prompt to produce
		// an answer. A tool exists for a request only because the
		// caller listed it in tools[], so a caller that omits one has
		// this tier unqualified, on evidence it authored itself. See
		// Config.EgressBuiltinTools for the full argument and for why
		// the image route is the opposite case.
		//
		// THE NEGATION IS LOAD-BEARING, not defensive. tee_attested's
		// own definition is "local weights inside a TEE — nothing
		// leaves the node", and inject.retentionStaysLocal reads it as
		// a claim about DESTINATION, not just evidence. An
		// attested_passthrough node forwards the prompt to a third
		// party, so returning it here would (a) advertise a false
		// destination claim and (b) poison CombineRetention, which
		// would then answer tee_attested for a pair whose other half
		// also leaves.
		//
		// The honest answer for that dataflow is an upstream tier:
		// upstream_attested when the node also appraises the upstream's
		// enclave (below), else the tier the arms below derive. That the
		// forwarding behaviour is inside the measurement rides
		// inject.TEEPosture; upstream_attested exists because an appraised
		// upstream is a different kind of EVIDENCE about the destination,
		// not because the node is measured.
		return inject.RetentionTEEAttested
	}

	// An attested_passthrough node that appraises its upstream's enclave.
	// Both halves are required, and tee.mode is the one that is easy to
	// drop: the block alone is legal without any TEE (see
	// TEEUpstreamAttestationConfig), and there the node's own half is
	// policy, so the tier would claim a measured party that is not.
	// IsAttestedPassthrough is already false with TEE off; the explicit
	// Enabled() says so where the next reader looks.
	//
	// A CONFIGURED CARVE-OUT FORFEITS IT. allow_root_backdoor_env lets the
	// appraisal pass an upstream that declares a root shell, and the tier
	// says the upstream's front enclave is measured code; a root shell
	// changes what runs while every measurement keeps passing. Judged on
	// the configuration, not on whether the upstream used the concession,
	// because this feeds PolicyHash and must not move with the upstream.
	// Such a node falls through to whatever the arms below derive, which
	// for a Phala gateway is unknown.
	if c.TEE.Enabled() && c.TEE.IsAttestedPassthrough() && c.TEE.UpstreamAttestation.Enabled() &&
		len(c.TEE.UpstreamAttestation.AllowRootBackdoorEnv) == 0 {
		return inject.RetentionUpstreamAttested
	}

	switch {
	case c.LLM.Provider == "local":
		// The supervised llama-server is a child of this process on this box.
		//
		// FIRST, and that order is load-bearing rather than stylistic:
		// validateLocalLLM neither reads nor clears `llm.openai.base_url`, so an
		// operator migrating from a hosted passthrough to local weights can
		// legally leave the old URL behind. Below the upstream arms, such a node
		// would advertise `upstream_confirmed` — a claim about an upstream that
		// is not in the path at all, outranking the true tier, and moving
		// `config_hash` with it.
		return inject.RetentionNoUpstream
	case c.LLM.RequiresZeroDataRetention():
		return inject.RetentionUpstreamConfirmed
	case c.LLM.EnforcesUpstreamPrivacy():
		return inject.RetentionUpstreamEnforced
	case isLoopbackBackend(c.LLM.Provider, c.LLM.OpenAI.BaseURL):
		return inject.RetentionNoUpstream
	case c.LLM.UpstreamZDRDeclared:
		return inject.RetentionOperatorDeclared
	}
	return ""
}

// imageRetention resolves the image route alone.
//
// TEE is NOT a blanket answer here, unlike on the text route, and the reason
// has narrowed rather than disappeared. validateTEE now refuses a hosted image
// backend under sealed_local outright, so the case this guarded against — a
// confidential node pointing `image_llm` at a hosted backend while claiming
// in_enclave — no longer starts. What keeps the distinction alive is that this
// function is also reached for nodes with NO tee.mode at all, and under
// attested_passthrough the image upstream is a different party from the text
// one. So the attestation still applies only where the image backend is itself
// on this box; it is now the validator, not this derivation, that guarantees
// it under sealed_local.
//
// Under attested_passthrough, validateAttestedPassthrough additionally demands
// a confirmed-ZDR image upstream — but that narrows which hosted backends are
// legal, it does not make them local, so the ladder below is unchanged. The
// loopback arm keeps returning tee_attested under either dataflow, and
// correctly: an in-CVM image backend keeps the prompt on the box no matter
// where the TEXT route sends its own.
func (c *Config) imageRetention() string {
	img := c.ImageLLM
	switch {
	// Loopback FIRST, mirroring the text ladder's `local` arm and for the same
	// reason: a `comfyui` route never constructs an OpenAIImageProvider, so a
	// leftover `image_llm.openai.base_url` is inert — yet below the upstream
	// arms it made a node generating images entirely on loopback advertise
	// `upstream_confirmed`, a claim about xAI, which is not in the path. The
	// predicates below are provider-aware too, so this is belt-and-braces; keep
	// both, since each fixture in the ladder sets only one of the two base URLs
	// and so cannot observe the order.
	case isLoopbackBackend(img.Provider, img.ComfyUI.BaseURL):
		if c.TEE.Enabled() {
			return inject.RetentionTEEAttested
		}
		return inject.RetentionNoUpstream
	case img.RequiresZeroDataRetention():
		return inject.RetentionUpstreamConfirmed
	case img.EnforcesUpstreamPrivacy():
		return inject.RetentionUpstreamEnforced
	case img.UpstreamZDRDeclared:
		return inject.RetentionOperatorDeclared
	}
	return ""
}

// isLoopbackBackend reports whether a runtime-backed provider is reachable only
// on this machine, which is what makes "no upstream" true of it: the prompt
// reaches another process but never another host.
//
// Gated on the RUNTIME providers rather than on any loopback base_url, and that
// distinction is load-bearing: `openai_passthrough` pointed at 127.0.0.1 is NOT
// no_upstream, because the thing on that port is an opaque OpenAI-compatible
// endpoint that may itself forward onward — a local relay to a hosted API looks
// identical from here. Only lmstudio / llamacpp / kronk / comfyui identify
// themselves as terminal runtimes.
//
// A host that does not parse, or does not resolve to a loopback literal, is NOT
// loopback. The two failure directions are not symmetric: claiming no_upstream
// for a backend that is actually remote overstates the guarantee, while
// claiming nothing for a genuinely local one merely understates it.
func isLoopbackBackend(provider, baseURL string) bool {
	switch provider {
	case "lmstudio", "llamacpp", "kronk", "comfyui":
	default:
		return false
	}

	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}
