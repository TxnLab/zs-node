/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import "github.com/TxnLab/zerosignal/go/inject"

// TextDiscoveryIsAuthoritative reports whether the text provider's model list
// is the node's own appraisal, so a declared model missing from it has nowhere
// to be served. True under tinfoil-gateway/v1, whose discovery is the set of
// models with an admitted enclave.
func (c *Config) TextDiscoveryIsAuthoritative() bool {
	return c.TEE.UpstreamAttestation.Protocol == TEEUpstreamProtocolTinfoilGatewayV1
}

// TEEPosture derives the posture block published on
// /v1/zs/attestation (inject.TEEPosture), or nil when this node
// advertises no TEE at all.
//
// ONE RESOLVER, for the reason RetentionForModel states about its own
// field: this describes the same deployment the retention tier and the
// validator describe, and a second derivation would let the node
// publish one posture while enforcing another. Anything that comes to
// need it reads it from here.
//
// It is derived from the SAME config the validator gated, which is
// what makes it more than a slogan. validateAttestedPassthrough has
// already refused to start a node whose base_url has no confirmed
// zero-retention, so ZeroRetention cannot be true here without the
// per-request enforcement actually being wired.
//
// On dstack the measured binary hashes this value into report_data
// (attest.HPosture), so a verifier reads it as the posture the
// allowlisted image derived from its effective config — after env
// overrides and ${VAR} substitution, which the compose hash never
// sees. That makes the URL signed, not trustworthy: the verifier still
// judges it (inject.NamedUpstreamAdmissible), which is why this value
// and the one validateAttestedPassthrough gated must stay one value.
func (c *Config) TEEPosture() *inject.TEEPosture {
	if !c.TEE.Enabled() {
		return nil
	}
	if !c.TEE.IsAttestedPassthrough() {
		return &inject.TEEPosture{PlaintextTerminates: inject.PlaintextInEnclave}
	}
	// ZeroRetention stays keyed to RequiresZeroDataRetention even on a
	// node that verifies its upstream's enclave, and the temptation to
	// widen it is worth heading off: an ACI/1 gateway's non-retention is a
	// property of measured code, which reads like a stronger version of
	// the same claim. It is a DIFFERENT claim. This field means the
	// per-request zero-retention mechanism is in force — a confirmation
	// header the node checks on every response. What the ACI verifier
	// enforces per request is verified ROUTING: that a verified attested
	// session served the prompt. Folding one into the other would publish
	// a retention guarantee out of evidence about where the prompt went.
	//
	// The ACI claim rides inject.UpstreamAttestation on the evidence
	// bundle, and the retention statement belongs to the retention tier.
	//
	// PlaintextTerminates likewise stays PlaintextNamedUpstream: both
	// payer verifiers ship compiled-in and refuse an unknown value as
	// advertisement_mismatch, so a third posture value is publish-gated
	// behind an npm release and a client pin bump — not something to add
	// alongside a node-side feature.
	// UpstreamAttested is the config, not the lease: the bundle's
	// upstream_attestation block, which the quote signs too, comes and goes
	// with the lease.
	p := &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream,
		UpstreamBaseURL:     c.LLM.OpenAI.BaseURL,
		ZeroRetention:       c.LLM.RequiresZeroDataRetention(),
		UpstreamAttested:    c.TEE.UpstreamAttestation.Enabled(),
	}
	// The only image backend that leaves the CVM: validateTEEEgressImage
	// refuses any other that is not on loopback. Naming it is what keeps a
	// node with one out of the payer's enclave level, since no enclave stands
	// behind a hosted image API.
	if c.ImageLLM.UsesOpenAIBlock() {
		p.ImageUpstreamBaseURL = c.ImageLLM.OpenAI.BaseURL
	}
	return p
}

// ForcesStoreFalse reports whether the serving path must override an
// explicit caller `store: true` rather than merely defaulting the
// field (inject.ForceStoreFalse vs inject.DefaultStoreFalse).
//
// True only under attested_passthrough, and the asymmetry is the
// point. Everywhere else `store` is caller-controlled on purpose — a
// client that needs Responses-API `previous_response_id` continuation
// opts in, and the node has no business overruling them. Under
// attested_passthrough the node forwards plaintext to an upstream
// account the OPERATOR owns, so upstream retention is exactly the
// channel through which an operator reads prompts back while every
// attestation claim they make stays true. The measurement covers the
// node; it does not cover a third party's storage.
//
// The stated cost is that `previous_response_id` continuation does not
// work against such a node. That is documented in the operator guide
// and in the posture block's meaning, rather than left for a client to
// discover at runtime.
func (c *Config) ForcesStoreFalse() bool {
	return c.TEE.IsAttestedPassthrough()
}
