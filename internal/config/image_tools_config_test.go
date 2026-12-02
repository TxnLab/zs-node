/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// imageToolsYAML carries a dedicated image-route model (sdxl-base) plus a
// chat model (gpt-4o). The %s placeholders are: template path, and the
// image_tools block injected under gpt-4o.
const imageToolsYAML = `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0
    output_rate: 0.50
  models:
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        max_n: 4
        defaults:
          width: 1024
          height: 1024
          steps: 20
          cfg: 7.0
        comfyui:
          template_path: "%s"
    gpt-4o:
      pricing:
        input_rate: 2.5
        output_rate: 10.0
%s
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`

func loadImageToolsCfg(t *testing.T, toolsBlock string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	y := strings.Replace(imageToolsYAML, "%s", tmplPath, 1)
	y = strings.Replace(y, "%s", toolsBlock, 1)
	if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(yamlPath)
}

func TestImageTools_HappyPath(t *testing.T) {
	block := `      image_tools:
        generation:
          enabled: true
          model: sdxl-base
          image_rate: 0.08
          max_n: 2`
	cfg, err := loadImageToolsCfg(t, block)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	tc, ok := cfg.Zs.ImageToolConfigFor("gpt-4o", false)
	if !ok || tc.RateMicroUSDC() != 80000 {
		t.Errorf("gen rate = (%d,%v), want (80000,true)", tc.RateMicroUSDC(), ok)
	}
	if tc.Model != "sdxl-base" || tc.MaxN != 2 {
		t.Errorf("binding = (%q,%d)", tc.Model, tc.MaxN)
	}
	if !cfg.Zs.HasImageTools() {
		t.Error("HasImageTools = false, want true")
	}
	// A chat model offering image tools must NOT be flagged as an image
	// route model.
	if cfg.Zs.IsImageModel("gpt-4o") {
		t.Error("gpt-4o should not be an image-route model")
	}
}

func TestImageTools_RejectsZeroRate(t *testing.T) {
	block := `      image_tools:
        generation:
          enabled: true
          model: sdxl-base
          image_rate: 0`
	_, err := loadImageToolsCfg(t, block)
	if err == nil || !strings.Contains(err.Error(), "image_rate") {
		t.Fatalf("err = %v, want image_rate rejection", err)
	}
}

func TestImageTools_RejectsMissingModel(t *testing.T) {
	block := `      image_tools:
        generation:
          enabled: true
          model: does-not-exist
          image_rate: 0.08`
	_, err := loadImageToolsCfg(t, block)
	if err == nil || !strings.Contains(err.Error(), "does-not-exist") {
		t.Fatalf("err = %v, want missing-model rejection", err)
	}
}

func TestImageTools_RejectsNonImageReferencedModel(t *testing.T) {
	// References gpt-4o itself, which is a chat model (no image block).
	block := `      image_tools:
        generation:
          enabled: true
          model: gpt-4o
          image_rate: 0.08`
	_, err := loadImageToolsCfg(t, block)
	if err == nil || !strings.Contains(err.Error(), "image model") {
		t.Fatalf("err = %v, want non-image-model rejection", err)
	}
}

func TestImageTools_RejectsEditWithoutEditTemplate(t *testing.T) {
	// sdxl-base declares only a generation template, so an edit tool
	// pointing at it must be rejected.
	block := `      image_tools:
        edit:
          enabled: true
          model: sdxl-base
          image_rate: 0.09`
	_, err := loadImageToolsCfg(t, block)
	if err == nil || !strings.Contains(err.Error(), "edit template") {
		t.Fatalf("err = %v, want edit-template rejection", err)
	}
}

func TestImageTools_DisabledIsInert(t *testing.T) {
	block := `      image_tools:
        generation:
          enabled: false
          model: sdxl-base
          image_rate: 0.08`
	cfg, err := loadImageToolsCfg(t, block)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, ok := cfg.Zs.ImageToolConfigFor("gpt-4o", false); ok {
		t.Error("disabled generation tool should not be configured")
	}
	if cfg.Zs.HasImageTools() {
		t.Error("HasImageTools = true for a disabled tool")
	}
}

// TestImageToolConfig_BaseMicroUSDC pins the REPRESENTATIVE per-image price the
// tool advertises: the cost of the image the model gets when it names no
// size/quality, i.e. image_rate scaled to default_size/default_quality and
// clamped to the tool's ceiling — the same resolution the dispatch applies.
// Advertising the raw per-1024² rate instead understated a tool pinned to the
// 2k tier by 4×.
func TestImageToolConfig_BaseMicroUSDC(t *testing.T) {
	cases := []struct {
		name       string
		defSize    string
		defQuality string
		maxSize    string
		maxQuality string
		want       uint64
		wantCap    uint64
	}{
		{
			name: "no_defaults_is_the_1024_reference",
			want: 100_000, wantCap: 100_000,
		},
		{
			// The xAI shape: pinned to 2k, so every image is 4× the rate and
			// there is no range to show.
			name:    "pinned_to_2k_base_equals_cap",
			defSize: "2048x2048", maxSize: "2048x2048", maxQuality: "medium",
			want: 400_000, wantCap: 400_000,
		},
		{
			// Ceiling above the default ⇒ an honest default→cap range.
			name:    "default_below_cap_gives_a_range",
			defSize: "1024x1024", maxSize: "2048x2048", maxQuality: "high",
			want: 100_000, wantCap: 1_600_000,
		},
		{
			// A default above the ceiling clamps down — base can never exceed
			// the cap, whichever axis the operator over-declared.
			name:    "default_above_cap_clamps_to_cap",
			defSize: "4096x4096", maxSize: "2048x2048",
			want: 400_000, wantCap: 400_000,
		},
		{
			name: "default_quality_scales_the_base", defQuality: "high", maxQuality: "high",
			want: 400_000, wantCap: 400_000,
		},
		{
			// Opposite-direction clamps on the two axes: size clamps down to
			// the cap while quality is already under it.
			name:    "size_and_quality_clamp_independently",
			defSize: "4096x4096", defQuality: "low", maxSize: "2048x2048", maxQuality: "high",
			want: 100_000, wantCap: 1_600_000,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &ImageToolConfig{
				Enabled:        boolPtr(true),
				Model:          "sdxl-base",
				Rate:           Rate(0.1), // 100000 microUSDC per 1024²-standard
				DefaultSize:    tc.defSize,
				DefaultQuality: tc.defQuality,
				MaxSize:        tc.maxSize,
				MaxQuality:     tc.maxQuality,
			}
			if got := c.BaseMicroUSDC(); got != tc.want {
				t.Errorf("BaseMicroUSDC() = %d, want %d", got, tc.want)
			}
			if got := c.CapMicroUSDC(); got != tc.wantCap {
				t.Errorf("CapMicroUSDC() = %d, want %d", got, tc.wantCap)
			}
			if c.BaseMicroUSDC() > c.CapMicroUSDC() {
				t.Errorf("base %d exceeds cap %d; the advertised headline must never sit above the ceiling",
					c.BaseMicroUSDC(), c.CapMicroUSDC())
			}
		})
	}
}

// TestImageToolConfig_EditIgnoresQuality: zs_image_edit has no quality
// argument and always renders the standard tier, so max_quality/default_quality
// on an edit block must not scale its cap. They used to, which reserved up to 4×
// what the tool could ever bill and locked payer funds until settle refunded
// them.
func TestImageToolConfig_EditIgnoresQuality(t *testing.T) {
	mk := func(isEdit bool) *ImageToolConfig {
		return &ImageToolConfig{
			Enabled: boolPtr(true), Model: "sdxl-base", Rate: Rate(0.1),
			DefaultSize: "1024x1024", MaxSize: "1024x1024",
			DefaultQuality: "high", MaxQuality: "high",
			IsEdit: isEdit,
		}
	}
	gen, edit := mk(false), mk(true)
	if got := gen.CapMicroUSDC(); got != 400_000 {
		t.Errorf("generation CapMicroUSDC() = %d, want 400000 (high quality is 4x)", got)
	}
	if got := edit.CapMicroUSDC(); got != 100_000 {
		t.Errorf("edit CapMicroUSDC() = %d, want 100000 (quality ignored on edit)", got)
	}
	if got := edit.BaseMicroUSDC(); got != 100_000 {
		t.Errorf("edit BaseMicroUSDC() = %d, want 100000 (quality ignored on edit)", got)
	}
}

// editableImageToolsYAML mirrors imageToolsYAML but backs the image model with
// openai_passthrough, whose edit support is just image_edit_rate — the xAI shape
// this covers. The single %s is the image_tools block under gpt-4o.
const editableImageToolsYAML = `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing:
    input_rate: 0
    output_rate: 0.50
  models:
    grok-image:
      image:
        backend: openai_passthrough
        image_rate: 0.10
        image_edit_rate: 0.10
        max_n: 4
    gpt-4o:
      pricing:
        input_rate: 2.5
        output_rate: 10.0
%s
image_llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.x.ai/v1"
    api_key: "xai-test"
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`

func loadEditableImageToolsCfg(t *testing.T, toolsBlock string) (*Config, error) {
	t.Helper()
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	y := strings.Replace(editableImageToolsYAML, "%s", toolsBlock, 1)
	if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(yamlPath)
}

// TestImageTools_EditStampedAndMaxNInherited covers the two things Load must
// stamp: the edit marker (so quality is ignored, above) and the documented
// "max_n: 0 ⇒ inherit the referenced image model's max_n". Reading MaxN
// directly instead of EffectiveMaxN turned that inheritance into NO clamp at
// all, since ClampN(_, 0) disables clamping.
func TestImageTools_EditStampedAndMaxNInherited(t *testing.T) {
	// grok-image declares max_n: 4; neither tool sets its own.
	block := `      image_tools:
        generation:
          enabled: true
          model: grok-image
          image_rate: 0.08
        edit:
          enabled: true
          model: grok-image
          image_rate: 0.08`
	cfg, err := loadEditableImageToolsCfg(t, block)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}

	gen, ok := cfg.Zs.ImageToolConfigFor("gpt-4o", false)
	if !ok {
		t.Fatal("generation tool not configured")
	}
	edit, ok := cfg.Zs.ImageToolConfigFor("gpt-4o", true)
	if !ok {
		t.Fatal("edit tool not configured")
	}

	if gen.IsEdit {
		t.Error("generation tool stamped IsEdit")
	}
	if !edit.IsEdit {
		t.Error("edit tool not stamped IsEdit")
	}
	if got := gen.EffectiveMaxN(); got != 4 {
		t.Errorf("generation EffectiveMaxN() = %d, want 4 (inherited from grok-image)", got)
	}
	if got := edit.EffectiveMaxN(); got != 4 {
		t.Errorf("edit EffectiveMaxN() = %d, want 4 (inherited from grok-image)", got)
	}
}

// An explicit max_n on the tool wins over the referenced model's.
func TestImageToolConfig_ExplicitMaxNWins(t *testing.T) {
	block := `      image_tools:
        generation:
          enabled: true
          model: sdxl-base
          image_rate: 0.08
          max_n: 2`
	cfg, err := loadImageToolsCfg(t, block)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	tc, ok := cfg.Zs.ImageToolConfigFor("gpt-4o", false)
	if !ok {
		t.Fatal("generation tool not configured")
	}
	if got := tc.EffectiveMaxN(); got != 2 {
		t.Errorf("EffectiveMaxN() = %d, want 2 (tool's own max_n wins)", got)
	}
}

// A tool with no rate advertises nothing (the validator rejects an enabled
// rate-less tool, so this is the not-configured case).
func TestImageToolConfig_BaseMicroUSDC_NoRate(t *testing.T) {
	c := &ImageToolConfig{Enabled: boolPtr(true), Model: "sdxl-base", DefaultSize: "2048x2048"}
	if got := c.BaseMicroUSDC(); got != 0 {
		t.Errorf("BaseMicroUSDC() = %d, want 0 (no rate configured)", got)
	}
}
