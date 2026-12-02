/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamgate

import (
	"reflect"
	"slices"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

func cfgFor(protocol string) *config.Config {
	cfg := &config.Config{}
	cfg.LLM.OpenAI.BaseURL = "https://inference.tinfoil.sh/v1"
	cfg.Zs.Models = map[string]config.ModelConfig{"gpt-oss-120b": {}}
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{Protocol: protocol}
	return cfg
}

func TestNew_NothingWithoutTheBlock(t *testing.T) {
	g, c, err := New(&config.Config{}, "")
	if g != nil || c != nil || err != nil {
		t.Errorf("New = %v, %v, %v; want nils", g, c, err)
	}
}

// What the daemon and doctor both appraise with. Each field left unwired is a
// check the gate silently skips, so each is asserted.
func TestNew_Tinfoil(t *testing.T) {
	cfg := cfgFor(config.TEEUpstreamProtocolTinfoilV3)
	cfg.TEE.UpstreamAttestation.RequireModelRepos = []string{"tinfoilsh/confidential-gpt-oss-120b"}
	g, c, err := New(cfg, "key")
	if err != nil {
		t.Fatal(err)
	}
	tg, ok := g.(*upstreamattest.TinfoilGate)
	if !ok {
		t.Fatalf("appraiser is %T, want *TinfoilGate", g)
	}
	if tg.Client != c || c == nil {
		t.Error("the gate does not use the client New returns, which the provider pins")
	}
	if !slices.Equal(tg.Policy.ModelRepos, cfg.TEE.UpstreamAttestation.RequireModelRepos) {
		t.Errorf("ModelRepos = %v", tg.Policy.ModelRepos)
	}
	if tg.Policy.VerifySNP == nil || tg.Policy.VerifyTDX == nil {
		t.Error("a vendor verifier is missing, so that platform's hardware evidence goes unchecked")
	}
	if !slices.Equal(tg.DeclaredModels, []string{"gpt-oss-120b"}) {
		t.Errorf("DeclaredModels = %v", tg.DeclaredModels)
	}
}

func TestNew_ACI(t *testing.T) {
	cfg := cfgFor(config.TEEUpstreamProtocolACI1)
	cfg.TEE.UpstreamAttestation.RequireUpstreamProviders = []string{"phala"}
	// A concession set, so the compose policy is pinned as the operator's,
	// not merely as some policy.
	cfg.TEE.UpstreamAttestation.AllowRootBackdoorEnv = []string{"DSTACK_ROOT_PUBLIC_KEY"}
	g, c, err := New(cfg, "key")
	if err != nil {
		t.Fatal(err)
	}
	ag, ok := g.(*upstreamattest.Gate)
	if !ok {
		t.Fatalf("appraiser is %T, want *Gate", g)
	}
	if ag.Client != c || c == nil {
		t.Error("the gate does not use the client New returns")
	}
	if ag.Policy.VerifyChain == nil {
		t.Error("no Intel chain verifier")
	}
	if len(ag.Policy.TrustedOSImages) == 0 {
		t.Error("no trusted OS images")
	}
	if !slices.Equal(ag.Policy.RequireUpstreamProviders, []string{"phala"}) {
		t.Errorf("RequireUpstreamProviders = %v", ag.Policy.RequireUpstreamProviders)
	}
	// A zero compose policy drops the pre-launch digest pin, the KMS pin and
	// the manifest checks from every ACI appraisal.
	if want := cfg.TEE.UpstreamAttestation.ComposePolicy(); !reflect.DeepEqual(ag.Policy.Compose, want) {
		t.Errorf("Compose = %+v, want %+v", ag.Policy.Compose, want)
	}
	// Compared with the shipped list rather than with ComposePolicy(), which
	// would agree with itself if both dropped it. Appraise refuses an empty
	// list, so a drop fails every boot, but this says why.
	if !slices.Equal(ag.Policy.Compose.KeyProviderIDs, attest.PhalaKMSKeyProviderIDs()) {
		t.Errorf("KeyProviderIDs = %v, want Phala's KMS", ag.Policy.Compose.KeyProviderIDs)
	}
	if !slices.Equal(ag.Policy.Compose.AllowedRootBackdoorEnvs, []string{"DSTACK_ROOT_PUBLIC_KEY"}) {
		t.Errorf("the operator's concession is not the one appraised with: %v", ag.Policy.Compose.AllowedRootBackdoorEnvs)
	}
	if !slices.Equal(ag.DeclaredModels, []string{"gpt-oss-120b"}) {
		t.Errorf("DeclaredModels = %v", ag.DeclaredModels)
	}
}

func TestNew_AnUnknownProtocolIsRefused(t *testing.T) {
	if _, _, err := New(cfgFor("acme/9"), ""); err == nil {
		t.Error("a protocol with no verifier built a gate")
	}
}
