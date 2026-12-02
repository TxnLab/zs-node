/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"reflect"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestModelContext_ReasoningToolUseTagsRoundTrip asserts the new capability /
// label fields on zs.models[].context survive a YAML round-trip into
// ModelContextConfig.
func TestModelContext_ReasoningToolUseTagsRoundTrip(t *testing.T) {
	const y = `
context_window: 200000
reasoning:
  supported: true
  allowed_efforts: ["off", "low", "high"]
  default_effort: low
tool_use: true
tags: ["nsfw", "code"]
`
	var c ModelContextConfig
	if err := yaml.Unmarshal([]byte(y), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if c.Reasoning == nil || !c.Reasoning.Supported {
		t.Fatalf("reasoning did not parse: %+v", c.Reasoning)
	}
	if !reflect.DeepEqual(c.Reasoning.AllowedEfforts, []string{"off", "low", "high"}) {
		t.Errorf("allowed efforts = %v", c.Reasoning.AllowedEfforts)
	}
	if c.Reasoning.DefaultEffort != "low" {
		t.Errorf("default effort = %q, want low", c.Reasoning.DefaultEffort)
	}
	if c.ToolUse == nil || !*c.ToolUse {
		t.Errorf("tool_use = %v, want *true", c.ToolUse)
	}
	if !reflect.DeepEqual(c.Tags, []string{"nsfw", "code"}) {
		t.Errorf("tags = %v", c.Tags)
	}

	// Absent fields stay nil (unknown), distinct from declared-false.
	var empty ModelContextConfig
	if err := yaml.Unmarshal([]byte("context_window: 4096\n"), &empty); err != nil {
		t.Fatalf("unmarshal empty: %v", err)
	}
	if empty.Reasoning != nil || empty.ToolUse != nil || empty.Tags != nil {
		t.Errorf("absent caps should stay nil: %+v / %v / %v", empty.Reasoning, empty.ToolUse, empty.Tags)
	}
}
