/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package upstreamgate builds, from config, the appraisal the daemon's boot
// gate runs for tee.upstream_attestation. The daemon and `zs-node doctor` both
// take it from here, so doctor appraises with the policy boot enforces rather
// than a copy that can drift from it.
package upstreamgate

import (
	"fmt"
	"os"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// BootBudget bounds the boot appraisal. It covers a ~51 KB document fetch, a
// TLS dial, the vendor's collateral reads and a catalog fetch. The verifiers
// take their context per call, so this is the real ceiling.
const BootBudget = 90 * time.Second

// NVIDIAKeyEnv names an optional key for NVIDIA's attestation services. They
// answer without one today; NVIDIA has said keys may become required.
const NVIDIAKeyEnv = "NODE_NVIDIA_ATTESTATION_KEY"

// newNVIDIAVerifier is a variable so a test can see which key reaches it.
var newNVIDIAVerifier = upstreamattest.NewNVIDIAVerifier

// New returns the appraiser for cfg's tee.upstream_attestation and the client
// it pins, or nils when the block is not configured. apiKey is passed rather
// than read from cfg because doctor clears a placeholder key first.
func New(cfg *config.Config, apiKey string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
	ua := cfg.TEE.UpstreamAttestation
	if !ua.Enabled() {
		return nil, nil, nil
	}
	// validateUpstreamAttestation already refused anything else; this is the
	// boundary assertion, so a protocol added to config without a verifier
	// fails loudly instead of silently disabling the gate.
	switch ua.Protocol {
	case config.TEEUpstreamProtocolACI1, config.TEEUpstreamProtocolTinfoilV3, config.TEEUpstreamProtocolTinfoilGatewayV1:
	default:
		return nil, nil, fmt.Errorf("upstream attestation protocol %q has no verifier in this build", ua.Protocol)
	}

	client, err := upstreamattest.NewClient(cfg.LLM.OpenAI.BaseURL, apiKey)
	if err != nil {
		return nil, nil, err
	}
	if ua.Protocol == config.TEEUpstreamProtocolTinfoilGatewayV1 {
		return &upstreamattest.TinfoilGatewayGate{
			Client: client,
			Policy: upstreamattest.TinfoilPolicy{
				ModelRepos: ua.RequireModelRepos,
				// Replicas run on Intel TDX or AMD Turin. Turin has its own
				// verifier because go-sev-guest cannot read its VCEK.
				VerifyTurin: upstreamattest.NewTurinVerifier(),
				VerifyTDX:   upstreamattest.NewChainVerifier(),
				// Every replica runs the model on NVIDIA GPUs, which the
				// enclave checks once at boot and nobody checks after.
				VerifyGPUs: newNVIDIAVerifier(os.Getenv(NVIDIAKeyEnv)),
			},
			DeclaredModels: cfg.Zs.TextModelIDs(),
			KeepFor:        upstreamattest.LeaseStaleAfter(ua.ResolvedRefreshInterval()),
		}, client, nil
	}
	if ua.Protocol == config.TEEUpstreamProtocolTinfoilV3 {
		return &upstreamattest.TinfoilGate{
			Client: client,
			Policy: upstreamattest.TinfoilPolicy{
				ModelRepos: ua.RequireModelRepos,
				// Both, because the router runs on either: AMD's signature
				// for an SEV-SNP router and Intel's chain for a TDX one.
				// Each fetches its revocation data from the vendor, never
				// from the document.
				VerifySNP: upstreamattest.NewSNPVerifier(),
				VerifyTDX: upstreamattest.NewChainVerifier(),
			},
			DeclaredModels: cfg.Zs.TextModelIDs(),
		}, client, nil
	}
	return &upstreamattest.Gate{
		Client: client,
		Policy: upstreamattest.Policy{
			// The SHARED list, not a local copy: the proxy and the browser
			// appraise nodes against the same digests, and two Go answers to
			// one question about one fleet of guest images is the drift
			// attest exists to prevent.
			TrustedOSImages:          attest.TrustedDstackOSImages(),
			Compose:                  ua.ComposePolicy(),
			RequireUpstreamProviders: ua.RequireUpstreamProviders,
			// The verifier takes its context PER CALL, so the boot budget
			// bounds the boot run and the refresher's own per-cycle timeout
			// bounds each refresh, and SIGTERM aborts either. A nil here
			// would assert the chain was established elsewhere, and nothing
			// else in this daemon establishes it.
			VerifyChain: upstreamattest.NewChainVerifier(),
		},
		DeclaredModels: cfg.Zs.TextModelIDs(),
	}, client, nil
}
