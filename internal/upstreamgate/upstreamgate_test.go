/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamgate

import (
	"context"
	"reflect"
	"slices"
	"testing"
	"time"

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

// The NVIDIA key is the operator's env var, named in the operator docs; a
// typo here would send none while NVIDIA requires one.
func TestNew_TinfoilGatewayReadsTheNVIDIAKey(t *testing.T) {
	if NVIDIAKeyEnv != "NODE_NVIDIA_ATTESTATION_KEY" {
		t.Fatalf("NVIDIAKeyEnv = %q", NVIDIAKeyEnv)
	}
	t.Setenv(NVIDIAKeyEnv, "nvidia-key")
	var got string
	orig := newNVIDIAVerifier
	t.Cleanup(func() { newNVIDIAVerifier = orig })
	newNVIDIAVerifier = func(key string) func(context.Context, []*upstreamattest.NVIDIAGPU, time.Time) error {
		got = key
		return orig(key)
	}
	cfg := cfgFor(config.TEEUpstreamProtocolTinfoilGatewayV1)
	cfg.TEE.UpstreamAttestation.RequireModelRepos = []string{"tinfoil-inference/gpt-oss-120b"}
	if _, _, err := New(cfg, "key"); err != nil {
		t.Fatal(err)
	}
	if got != "nvidia-key" {
		t.Fatalf("the verifier got key %q, want the one in %s", got, NVIDIAKeyEnv)
	}
}

func TestNew_TinfoilGateway(t *testing.T) {
	cfg := cfgFor(config.TEEUpstreamProtocolTinfoilGatewayV1)
	cfg.TEE.UpstreamAttestation.RequireModelRepos = []string{"tinfoil-inference/gpt-oss-120b"}
	g, c, err := New(cfg, "key")
	if err != nil {
		t.Fatal(err)
	}
	tg, ok := g.(*upstreamattest.TinfoilGatewayGate)
	if !ok {
		t.Fatalf("appraiser is %T, want *TinfoilGatewayGate", g)
	}
	if tg.Client != c || c == nil {
		t.Error("the gate does not use the client New returns")
	}
	if !slices.Equal(tg.Policy.ModelRepos, cfg.TEE.UpstreamAttestation.RequireModelRepos) {
		t.Errorf("ModelRepos = %v", tg.Policy.ModelRepos)
	}
	if tg.Policy.VerifyTDX == nil {
		t.Error("no TDX verifier, so a replica's hardware evidence goes unchecked")
	}
	// Without it every Turin replica is refused: fail closed, and silent.
	if tg.Policy.VerifyTurin == nil {
		t.Error("no Turin verifier, so every AMD replica is refused")
	}
	if tg.Policy.VerifyGPUs == nil {
		t.Error("no GPU verifier, so every replica is refused")
	}
	if !slices.Equal(tg.DeclaredModels, []string{"gpt-oss-120b"}) {
		t.Errorf("DeclaredModels = %v", tg.DeclaredModels)
	}
	// A kept replica is held to the lease's staleness bound at the node's
	// own refresh interval, not the default one.
	cfg.TEE.UpstreamAttestation.RefreshInterval = 3 * time.Minute
	g, _, err = New(cfg, "key")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := g.(*upstreamattest.TinfoilGatewayGate).KeepFor, upstreamattest.LeaseStaleAfter(3*time.Minute); got != want {
		t.Errorf("KeepFor = %s, want %s", got, want)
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
