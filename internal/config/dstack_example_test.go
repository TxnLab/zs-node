/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zs-node/deploy/dstack"
)

// TestDstackComposeExample_ConfigActuallyLoads runs the example's measured
// configuration through the real loader.
//
// This is the test the previous recipe could not have: the config used to be a
// separate config.yaml.example COPYed into a derived image, so nothing tied it
// to the compose and nothing checked either one parsed. Now the document IS the
// compose's `NODE_CONFIG_YAML`, and both facts — that the compose is valid YAML
// and that the string inside it is a config this binary accepts — are checkable
// here, offline.
//
// The artifact's own properties (its skeleton digest, its image reference, its
// entrypoint) belong to the package that carries the bytes; only the half that
// needs config.Load lives here.
func TestDstackComposeExample_ConfigActuallyLoads(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Image       string            `yaml:"image"`
			Environment map[string]string `yaml:"environment"`
			Command     []string          `yaml:"command"`
			Entrypoint  []string          `yaml:"entrypoint"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(dstack.ComposeExample), &compose); err != nil {
		t.Fatalf("the example is not valid YAML: %v", err)
	}
	svc, ok := compose.Services["zs-node"]
	if !ok {
		t.Fatalf("no zs-node service; found %v", keysOf(compose.Services))
	}

	// The mapping form is load-bearing: the `- KEY=value` list form cannot
	// carry a multi-line value, so a revert to it would silently drop the
	// config document. Unmarshalling into map[string]string is what fails
	// if someone changes it back.
	doc := svc.Environment[ConfigYAMLEnv]
	if strings.TrimSpace(doc) == "" {
		t.Fatalf("%s is absent or empty in the example — an operator copying this "+
			"file would deploy a node running on nothing but defaults", ConfigYAMLEnv)
	}

	// The example ships operator_id/node_id as 0 placeholders on purpose —
	// they are two of the four values an operator fills in, and 0 is
	// reserved precisely so a half-edited config cannot boot. Fill them the
	// way an operator would, so what this asserts is "everything the
	// operator does NOT edit is valid", which is the part we own.
	//
	// Patched through a map round-trip rather than a string replace: a
	// replace keyed on `operator_id: 0` silently matches nothing the day the
	// example is reformatted, and the test would then pass while validating
	// a document it never fixed.
	// The provider key reaches a real deployment through the UNMEASURED env
	// channel, exactly as the compose's `${NODE_LLM_OPENAI_API_KEY}` line
	// says, so supplying it here is not a workaround — it is the second half
	// of the recipe. A measured document carrying a key would be the defect.
	t.Setenv("NODE_LLM_OPENAI_API_KEY", "sk-test")
	t.Setenv(ConfigYAMLEnv, withOperatorIdentity(t, doc))
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("the example's measured config does not load: %v", err)
	}

	// Spot-check the values the rung-1 claim is actually about. Asserting
	// "it loaded" alone would pass for a config that dropped every one of
	// them, since each has a permissive default or none.
	if cfg.TEE.Mode != "dstack-tdx" {
		t.Errorf("tee.mode = %q, want dstack-tdx", cfg.TEE.Mode)
	}
	if cfg.TEE.Dataflow != "attested_passthrough" {
		t.Errorf("tee.dataflow = %q — the default is sealed_local, which is a "+
			"different and stronger claim than this recipe makes", cfg.TEE.Dataflow)
	}
	if cfg.LLM.OpenAI.BaseURL != "https://api.x.ai/v1" {
		t.Errorf("llm.openai.base_url = %q, want the one upstream whose "+
			"zero-retention the node confirms per response", cfg.LLM.OpenAI.BaseURL)
	}
	// The egress built-in tools are LEFT ON in the recipe, and that is the
	// assertion. The example ships the disable stanza commented out, so
	// this also catches someone uncommenting it: a payer choosing a
	// confidential node should still get web search on offer, and decide
	// per request via tools[] (see Config.EgressBuiltinTools).
	//
	// Asserted through EgressBuiltinTools rather than the per-tool flags,
	// because those are tri-states INDEPENDENT of the global switch: a
	// document adding `zs.builtin_tools.enabled: false` leaves both
	// per-tool flags reading true while the node advertises nothing. That
	// is exactly the outcome this is guarding, and the per-tool form
	// cannot see it.
	egress := cfg.EgressBuiltinTools()
	for _, want := range []string{"zs_web_search", "zs_web_read"} {
		if !slices.Contains(egress, want) {
			t.Errorf("%s is not offered by the measured example (%v) — "+
				"the recipe is meant to offer it and let the caller decide", want, egress)
		}
	}
	// image_search is the exception and NOT evidence about this recipe:
	// Load force-disables it fleet-wide while its backend is broken
	// (imageSearchForceDisabled), so it reads false here whatever the
	// document says. Asserted in that direction, and only that direction,
	// so the day the flag flips this line fails rather than quietly
	// starting to mean something else.
	if cfg.Zs.BuiltinTools.ImageSearch.IsEnabled() {
		t.Error("builtin_tools.image_search is enabled after Load — " +
			"imageSearchForceDisabled should still be holding it off")
	}
}

// withOperatorIdentity fills the two ids an operator supplies, leaving every
// other byte of the document alone.
func withOperatorIdentity(t *testing.T, doc string) string {
	t.Helper()
	var m map[string]any
	if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
		t.Fatalf("the measured config is not valid YAML: %v", err)
	}
	zs, ok := m["zs"].(map[string]any)
	if !ok {
		t.Fatalf("no zs block in the measured config; keys: %v", keysOf(m))
	}
	// Assert they were PLACEHOLDERS before overwriting them. Without this
	// the patch would happily invent a valid config out of an example that
	// had drifted to something else entirely.
	for _, k := range []string{"operator_id", "node_id"} {
		if v, present := zs[k]; !present || v != 0 {
			t.Fatalf("zs.%s = %v (present=%v), want the 0 placeholder an "+
				"operator is meant to replace", k, v, present)
		}
		zs[k] = 1
	}

	// models is the second operator-supplied field, and it is patched here
	// for the same reason the ids are: what this test owns is "everything the
	// operator does NOT edit is valid".
	//
	// IT MUST SHIP EMPTY. A worked example here would be a rate nobody
	// updates — an operator who deploys without noticing serves at prices we
	// invented, and the file cannot track a third party's price list. Empty
	// fails validation, which is exactly what makes it safe to ship: the node
	// refuses to start rather than serving a guess.
	if v, present := zs["models"]; !present || len(v.(map[string]any)) != 0 {
		t.Fatalf("zs.models = %v (present=%v), want the empty placeholder an "+
			"operator is meant to fill in — a worked example here would ship "+
			"invented rates to anyone who deployed without editing it", v, present)
	}
	zs["models"] = map[string]any{
		"a-model": map[string]any{
			"pricing": map[string]any{"input_rate": 0.20, "output_rate": 0.50},
			"context": map[string]any{"context_window": 2000000},
		},
	}
	out, err := yaml.Marshal(m)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	return string(out)
}

func keysOf[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
