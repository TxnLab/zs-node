/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"

	dstackdeploy "github.com/TxnLab/zs-node/deploy/dstack"
)

// engineConfigComposeYAML is the sealed_local shape carrying an engine config
// span, built here rather than borrowed from deploy/dstack so this test says
// which bytes it is asserting about.
func engineConfigComposeYAML(engineConfig string) string {
	return "services:\n" +
		"  zs-node:\n" +
		"    image: " + releaseTestImage + "\n" +
		"    environment:\n" +
		"      NODE_CONFIG_YAML: |\n" +
		"        zs:\n          operator_id: 1\n" +
		"  kronk:\n" +
		"    image: ghcr.io/ardanlabs/kronk@sha256:" + strings.Repeat("22", 32) + "\n" +
		"    environment:\n" +
		"      KRONK_POOL_MODEL_CONFIG_FILE: /etc/zs/engine.yaml\n" +
		"    configs:\n" +
		"      - source: " + attest.ComposeEngineConfigKey + "\n" +
		"        target: /etc/zs/engine.yaml\n" +
		"configs:\n" +
		"  " + attest.ComposeEngineConfigKey + ":\n" +
		"    content: |\n" +
		engineConfig
}

// TestRefuseUnattestableEngineConfig covers both directions. The silent case is
// what keeps the rest honest: a check that refused unconditionally would satisfy
// every assertion below while making the third span unusable for the sizing it
// exists to allow.
func TestRefuseUnattestableEngineConfig(t *testing.T) {
	sizing := "      unsloth/gemma-4-31B-it-BF16:\n" +
		"        context-window: 65536\n" +
		"        nseq-max: 2\n" +
		"        swa-full: false\n"

	t.Run("a pure sizing config boots", func(t *testing.T) {
		if err := refuseUnattestableEngineConfig(
			appComposeAround(t, engineConfigComposeYAML(sizing))); err != nil {
			t.Errorf("refused a sizing-only engine config: %v", err)
		}
	})

	t.Run("a document with no engine config boots", func(t *testing.T) {
		// The published CPU shape: no engine to configure, and every node
		// predating the feature looks like this. Refusing it would refuse
		// the fleet.
		release, err := dstackdeploy.WithImage(releaseTestImage)
		if err != nil {
			t.Fatalf("WithImage: %v", err)
		}
		if err := refuseUnattestableEngineConfig(appComposeAround(t, release)); err != nil {
			t.Errorf("refused a document declaring no engine config: %v", err)
		}
	})

	t.Run("an absent document is not this check's to report", func(t *testing.T) {
		if err := refuseUnattestableEngineConfig(`{"manifest_version":2}`); err != nil {
			t.Errorf("refused a document with no compose at all: %v", err)
		}
	})

	for _, tc := range []struct{ name, config, want string }{
		{
			name: "adapters",
			config: "      m:\n        context-window: 4096\n" +
				"        adapters:\n          - id: my-lora\n",
			want: "adapters",
		},
		{
			name:   "template",
			config: "      m:\n        template: /kronk/jinja/mine.jinja\n",
			want:   "template",
		},
		{
			name:   "adapters in flow style",
			config: "      m: {context-window: 4096, adapters: [{id: x}]}\n",
			want:   "adapters",
		},
	} {
		t.Run(tc.name+" refuses the boot", func(t *testing.T) {
			err := refuseUnattestableEngineConfig(
				appComposeAround(t, engineConfigComposeYAML(tc.config)))
			if err == nil {
				t.Fatalf("%s did not refuse the boot", tc.name)
			}
			// The message is the whole remedy — an operator who cannot tell
			// WHICH key to remove has to bisect their own compose.
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("the error does not name %q: %v", tc.want, err)
			}
			if !strings.Contains(err.Error(), attest.ComposeEngineConfigKey) {
				t.Errorf("the error does not name the block to edit: %v", err)
			}
		})
	}
}

// TestDstackProvider_CheckAvailableRefusesEngineConfig proves the arm is
// reached from the boot path. Every case above calls the function directly, so
// all of them would keep passing if the call site were deleted — and the call
// site is the entire difference between a refusal and a comment.
func TestDstackProvider_CheckAvailableRefusesEngineConfig(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	doc := engineConfigComposeYAML("      m:\n        adapters:\n          - id: x\n")
	info := infoWithAppCompose(t, appComposeAround(t, doc))

	p := newTestProvider(t, &fakeAgent{
		quoteHex: quoteHex, eventLog: eventLog, info: info,
	}, capturedKey, nil)

	err := p.CheckAvailable(context.Background())
	if err == nil {
		t.Fatal("CheckAvailable admitted a compose declaring a LoRA adapter — " +
			"the node would advertise attested weights while serving something else")
	}
	if !strings.Contains(err.Error(), "adapters") {
		t.Errorf("the boot failure does not name the offending key: %v", err)
	}
}
