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

// passthroughImageYAML builds a config using the openai_passthrough image
// backend. The %s is spliced into the per-model image block so a test can add
// or drop fields (image_rate / image_edit_rate / a stray comfyui block).
func passthroughImageYAML(modelBlock string) string {
	return `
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
    grok-2-image:
      image:
        backend: openai_passthrough
` + modelBlock + `
image_llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.x.ai/v1"
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`
}

func loadPassthroughImage(t *testing.T, modelBlock string) (*Config, error) {
	t.Helper()
	// Supply the image key via the env (the preferred path; YAML also works).
	t.Setenv("NODE_IMAGE_LLM_OPENAI_API_KEY", "xai-test-key")
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(passthroughImageYAML(modelBlock)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(yamlPath)
}

func TestImagePassthrough_HappyPath(t *testing.T) {
	cfg, err := loadPassthroughImage(t, "        image_rate: 0.07\n        image_edit_rate: 0.07\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.Provider != ImageBackendOpenAIPassthrough {
		t.Errorf("provider = %q, want openai_passthrough", cfg.ImageLLM.Provider)
	}
	if cfg.ImageLLM.OpenAI.BaseURL != "https://api.x.ai/v1" {
		t.Errorf("base_url = %q", cfg.ImageLLM.OpenAI.BaseURL)
	}
	if cfg.ImageLLM.OpenAI.APIKey != "xai-test-key" {
		t.Errorf("api_key = %q, want the env value", cfg.ImageLLM.OpenAI.APIKey)
	}
	if !cfg.ImageLLM.OpenAI.RequiresZeroDataRetention() {
		t.Error("xAI base_url must require zero data retention")
	}
	spec, ok := cfg.Zs.ImageModelFor("grok-2-image")
	if !ok || !spec.UsesRate() || !spec.UsesEditRate() {
		t.Errorf("spec = %+v, ok = %v", spec, ok)
	}
	if spec.RateMicroUSDC() != 70000 {
		t.Errorf("rate microUSDC = %d, want 70000", spec.RateMicroUSDC())
	}
}

func TestImagePassthrough_GenOnly(t *testing.T) {
	// Only image_rate — generation served, no edit. Must load.
	cfg, err := loadPassthroughImage(t, "        image_rate: 0.07\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	spec, _ := cfg.Zs.ImageModelFor("grok-2-image")
	if !spec.UsesRate() || spec.UsesEditRate() {
		t.Errorf("want gen-only; spec = %+v", spec)
	}
}

func TestImagePassthrough_MissingAPIKeyRejected(t *testing.T) {
	// No NODE_IMAGE_LLM_OPENAI_API_KEY in the env, and no api_key in the YAML.
	t.Setenv("NODE_IMAGE_LLM_OPENAI_API_KEY", "")
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(passthroughImageYAML("        image_rate: 0.07\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "NODE_IMAGE_LLM_OPENAI_API_KEY") {
		t.Fatalf("err = %v, want missing-image-key rejection", err)
	}
}

func TestImagePassthrough_NoRateRejected(t *testing.T) {
	// Neither image_rate nor image_edit_rate — the model serves no route.
	_, err := loadPassthroughImage(t, "        max_n: 4\n")
	if err == nil || !strings.Contains(err.Error(), "image_rate") {
		t.Fatalf("err = %v, want no-rate rejection", err)
	}
}

func TestImagePassthrough_StrayComfyUIBlockRejected(t *testing.T) {
	block := "        image_rate: 0.07\n        comfyui:\n          template_internal: sdxl\n"
	_, err := loadPassthroughImage(t, block)
	if err == nil || !strings.Contains(err.Error(), "openai_passthrough") {
		t.Fatalf("err = %v, want stray-comfyui-block rejection", err)
	}
}

func TestImagePassthrough_BackendMismatchRejected(t *testing.T) {
	// image_llm.provider is openai_passthrough but the model declares comfyui.
	yaml := strings.Replace(passthroughImageYAML("        image_rate: 0.07\n"),
		"backend: openai_passthrough", "backend: comfyui", 1)
	t.Setenv("NODE_IMAGE_LLM_OPENAI_API_KEY", "xai-test-key")
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err = %v, want backend-mismatch rejection", err)
	}
}

// TestImagePassthrough_APIKeyFromYAML verifies the image api_key can live in the
// config file (no env var) — mirroring llm.openai.api_key. This is the case an
// operator hits when they put image_llm.openai.api_key straight in the YAML.
func TestImagePassthrough_APIKeyFromYAML(t *testing.T) {
	// Ensure no env override is present for this case.
	t.Setenv("NODE_IMAGE_LLM_OPENAI_API_KEY", "")
	os.Unsetenv("NODE_IMAGE_LLM_OPENAI_API_KEY")

	yaml := strings.Replace(passthroughImageYAML("        image_rate: 0.07\n"),
		`    base_url: "https://api.x.ai/v1"`,
		"    base_url: \"https://api.x.ai/v1\"\n    api_key: \"yaml-key\"", 1)
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load with a YAML api_key: %v", err)
	}
	if cfg.ImageLLM.OpenAI.APIKey != "yaml-key" {
		t.Errorf("api_key = %q, want the YAML value 'yaml-key'", cfg.ImageLLM.OpenAI.APIKey)
	}
}

// TestImagePassthrough_EnvOverridesYAMLKey confirms the env var still wins over
// a YAML api_key, exactly like the text llm.openai block.
func TestImagePassthrough_EnvOverridesYAMLKey(t *testing.T) {
	t.Setenv("NODE_IMAGE_LLM_OPENAI_API_KEY", "env-key")
	yaml := strings.Replace(passthroughImageYAML("        image_rate: 0.07\n"),
		`    base_url: "https://api.x.ai/v1"`,
		"    base_url: \"https://api.x.ai/v1\"\n    api_key: \"yaml-key\"", 1)
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.OpenAI.APIKey != "env-key" {
		t.Errorf("api_key = %q, want the env override 'env-key'", cfg.ImageLLM.OpenAI.APIKey)
	}
}
