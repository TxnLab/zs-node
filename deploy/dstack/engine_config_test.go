/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dstack

import (
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
	"gopkg.in/yaml.v3"
)

// TestGPUEngineConfigSpanIsLiftedInTheShippedCompose asserts against the FILE
// an operator actually deploys, not a fixture.
//
// The proto tests prove the extractor lifts a correctly shaped span. This
// proves the shipped document IS correctly shaped — a `configs:` entry named
// something else, or a `content:` indented wrong, would leave the whole block
// hashed into the skeleton, and then the first operator to size their engine
// becomes unroutable with nothing reporting why.
func TestGPUEngineConfigSpanIsLiftedInTheShippedCompose(t *testing.T) {
	_, _, bodies, err := attest.ExtractComposeSpans(ShapeGPU.Compose)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if len(bodies) != 1 {
		t.Fatalf("the shipped GPU compose yields %d engine-config spans, want exactly 1 — "+
			"an operator has nowhere measured to configure the engine", len(bodies))
	}
	body := bodies[0]

	// Vary the body and the digest must not move — that IS the lift.
	varied := strings.Replace(ShapeGPU.Compose, body,
		"      some-model:\n        context-window: 4096\n        nseq-max: 8\n", 1)
	if varied == ShapeGPU.Compose {
		t.Fatal("fixture did not vary — the assertion below would be vacuous")
	}
	s, _, err := attest.ExtractComposeSkeleton(varied)
	if err != nil {
		t.Fatalf("extract after varying the engine config: %v", err)
	}
	if got := attest.ComposeSkeletonDigest(s); got != ShapeGPU.ReleaseSkeletonDigest {
		t.Errorf("editing the engine config moved the skeleton digest (%s != %s) — the span "+
			"is not lifted, so every operator who sizes their engine becomes unroutable",
			got, ShapeGPU.ReleaseSkeletonDigest)
	}
}

// TestGPUEngineConfigWiringIsInsideTheSkeleton is the inverse, and it is what
// stops the span from being a hole. The mount target and the env var pointing
// at it are how the engine finds the measured file; if either were lifted, an
// operator could redirect the engine at the unmeasured volume while still
// matching the published skeleton.
func TestGPUEngineConfigWiringIsInsideTheSkeleton(t *testing.T) {
	for _, tc := range []struct{ name, from, to string }{
		{"the mount target", "target: /etc/zs/engine-config.yaml",
			"target: /etc/zs/other.yaml"},
		{"the env var pointing at it",
			"KRONK_POOL_MODEL_CONFIG_FILE: /etc/zs/engine-config.yaml",
			"KRONK_POOL_MODEL_CONFIG_FILE: /kronk/models/model_config.yaml"},
		{"the entry name", "  " + attest.ComposeEngineConfigKey + ":\n",
			"  zs-engine-config-other:\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			varied := strings.Replace(ShapeGPU.Compose, tc.from, tc.to, 1)
			if varied == ShapeGPU.Compose {
				t.Fatalf("fixture did not vary — %q not found", tc.from)
			}
			s, _, err := attest.ExtractComposeSkeleton(varied)
			if err != nil {
				return // a refusal is also "did not silently match"
			}
			if got := attest.ComposeSkeletonDigest(s); got == ShapeGPU.ReleaseSkeletonDigest {
				t.Errorf("changing %s left the skeleton digest unchanged — an operator "+
					"can point the engine at an unmeasured config and still match the "+
					"published release", tc.name)
			}
		})
	}
}

// TestGPUComposeWaitsForTheEngineToBeHealthy is a SEMANTIC assertion, and it
// exists because the digest gate cannot be one.
//
// Weakening this to `service_started` does fail TestSkeletonDigestIsTheReleaseValue
// — but that failure says only "the skeleton moved", and its documented remedy
// is to paste in the new value the test prints. Follow that instruction and the
// regression ships green.
//
// What it would cost, measured on an H200: the node reaches the engine's
// weights-integrity surface about 30 seconds before the engine's API is
// listening, reads the refusal as "this runtime reports no integrity", and
// advertises no weights digest for the rest of the process. The in-node retry
// covers it, but only for nodes running a build that has the retry.
func TestGPUComposeWaitsForTheEngineToBeHealthy(t *testing.T) {
	if !strings.Contains(ShapeGPU.Compose, "condition: service_healthy") {
		t.Error("the GPU compose no longer waits for the engine to be HEALTHY. A bare " +
			"`depends_on: [kronk]` orders container START only, which loses the runtime " +
			"weights attestation on every cold boot with every other check reporting fine")
	}
}

// TestShippedEngineConfigIsAlreadyUpgraded pins the one shape rule the engine
// enforces and nothing else can.
//
// On a model_config.yaml with no `version:` key the engine rewrites the file in
// place at startup to add one. This file is mounted read-only — deliberately,
// since a config the engine could rewrite would not be the config a payer
// measured — so the un-versioned shape fails on a write, with a message that
// does not name the cause.
//
// Nothing downstream can catch it: the body is LIFTED out of the skeleton
// digest (that is the whole point of the span), so a wrong shape here changes
// no measured value and every other check stays green. The operator finds out
// when their engine will not start.
func TestShippedEngineConfigIsAlreadyUpgraded(t *testing.T) {
	for _, s := range Shapes() {
		_, _, bodies, err := attest.ExtractComposeSpans(s.Compose)
		if err != nil || len(bodies) == 0 {
			continue // shapes without an engine span have nothing to check
		}
		var doc struct {
			Version *int           `yaml:"version"`
			Models  map[string]any `yaml:"models"`
		}
		if err := yaml.Unmarshal([]byte(bodies[0]), &doc); err != nil {
			t.Errorf("%s: the shipped engine config is not valid YAML: %v", s.Name, err)
			continue
		}
		if doc.Version == nil || *doc.Version != 1 {
			t.Errorf("%s: the shipped engine config does not declare `version: 1`, so the engine "+
				"rewrites it in place at startup — against a read-only mount", s.Name)
		}
		if doc.Models == nil {
			t.Errorf("%s: the shipped engine config has no `models:` key; per-model settings written "+
				"at the top level are the pre-upgrade shape", s.Name)
		}
	}
}

// TestShippedEngineConfigDeclaresNoForbiddenKey guards the example itself. The
// commented-out sample is prose an operator copies, so a forbidden key
// demonstrated there would ship a config that refuses to boot — and, because
// the scan deliberately over-refuses, it would do so even while commented out.
func TestShippedEngineConfigDeclaresNoForbiddenKey(t *testing.T) {
	for _, s := range Shapes() {
		if got := attest.EngineConfigViolations(s.Compose); got != nil {
			t.Errorf("the shipped %s compose declares forbidden engine keys %v, so a node "+
				"deployed from it refuses to start", s.Name, got)
		}
	}
}
