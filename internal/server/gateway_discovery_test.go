/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// Under the Tinfoil gateway, discovery is the node's own appraisal: a declared
// model missing from it has no attested enclave, and every request for it
// would be refused at zero cost with nothing telling payers to route
// elsewhere. Everywhere else a declared model is offered whatever the
// upstream lists, since upstreams list incompletely.
func TestAdvertisedModels_GatewayWithdrawsAModelWithNoEnclave(t *testing.T) {
	priced := config.ModelConfig{Pricing: &config.ModelPricing{InputRate: config.Rate(1), OutputRate: config.Rate(1)}}
	for _, tc := range []struct {
		protocol string
		want     map[string]bool
	}{
		{config.TEEUpstreamProtocolTinfoilGatewayV1, map[string]bool{"glm-5-3": true}},
		{config.TEEUpstreamProtocolTinfoilV3, map[string]bool{"glm-5-3": true, "gpt-oss-120b": true}},
	} {
		t.Run(tc.protocol, func(t *testing.T) {
			s, _ := newTestServer(t, &fakeProvider{discovered: map[string]llm.DiscoveredModel{"glm-5-3": {}}})
			s.cfg.Zs.Models = map[string]config.ModelConfig{"glm-5-3": priced, "gpt-oss-120b": priced}
			s.cfg.TEE.UpstreamAttestation.Protocol = tc.protocol

			got := map[string]bool{}
			for _, m := range s.advertisedModels(context.Background()) {
				got[m.ID] = true
			}
			if len(got) != len(tc.want) || !got["glm-5-3"] || got["gpt-oss-120b"] != tc.want["gpt-oss-120b"] {
				t.Fatalf("advertised %v, want %v", got, tc.want)
			}
			for id, want := range map[string]bool{"glm-5-3": true, "gpt-oss-120b": tc.want["gpt-oss-120b"]} {
				if _, ok := s.resolveReservePricing(context.Background(), id); ok != want {
					t.Errorf("reserve %s: eligible = %v, want %v (the catalog and the reservable set must agree)", id, ok, want)
				}
			}
		})
	}
}

// The gateway's discovery speaks for text models only. An image model is
// served by image_llm and never appears in it, so it must not be withdrawn.
func TestUpstreamServes_GatewayLeavesImageModelsAlone(t *testing.T) {
	s, _ := newTestServer(t, &fakeProvider{discovered: map[string]llm.DiscoveredModel{"glm-5-3": {}}})
	s.cfg.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilGatewayV1
	s.cfg.Zs.Models = map[string]config.ModelConfig{"sdxl": {Image: &config.ImageConfig{}}}
	if !s.upstreamServes(map[string]llm.DiscoveredModel{"glm-5-3": {}}, "sdxl") {
		t.Fatal("the gateway withdrew an image model its discovery never lists")
	}
	if s.upstreamServes(map[string]llm.DiscoveredModel{"glm-5-3": {}}, "gpt-oss-120b") {
		t.Fatal("a text model with no enclave was served")
	}
}
