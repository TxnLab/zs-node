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
	"time"
)

// writeTemplate writes a placeholder workflow file so validate's
// readability check passes. Content is not parsed at config time.
func writeTemplate(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(`{"placeholder":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const imageYAMLBase = `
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

func TestImageConfig_HappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(format(imageYAMLBase, tmplPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.Provider != "comfyui" {
		t.Errorf("ImageLLM.Provider = %q", cfg.ImageLLM.Provider)
	}
	if cfg.ImageLLM.ComfyUI.BaseURL != "http://127.0.0.1:8000" {
		t.Errorf("BaseURL = %q", cfg.ImageLLM.ComfyUI.BaseURL)
	}
	if !cfg.Zs.IsImageModel("sdxl-base") {
		t.Error("sdxl-base should be flagged as image model")
	}
	spec, ok := cfg.Zs.ImageModelFor("sdxl-base")
	if !ok {
		t.Fatal("ImageModelFor returned !ok")
	}
	if spec.RateMicroUSDC() != 100000 || spec.MaxN != 4 {
		t.Errorf("spec = %+v", spec)
	}
	if ids := cfg.Zs.ImageModelIDs(); len(ids) != 1 || ids[0] != "sdxl-base" {
		t.Errorf("ImageModelIDs = %v", ids)
	}
}

func TestImageConfig_DefaultComfyUIBaseURL(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")

	// Omit image_llm.comfyui.base_url — should default to ComfyUI's
	// standard loopback port :8000 (set in defaults()).
	yaml := `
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
    sdxl:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 512, height: 512, steps: 4, cfg: 1.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.ComfyUI.BaseURL != "http://127.0.0.1:8000" {
		t.Errorf("default BaseURL = %q", cfg.ImageLLM.ComfyUI.BaseURL)
	}
}

func TestImageConfig_RejectsModelWithoutProvider(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui: {template_path: "` + tmplPath + `"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "image_llm.provider") {
		t.Fatalf("want error mentioning image_llm.provider, got %v", err)
	}
}

func TestImageConfig_RejectsBadField(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")

	cases := []struct {
		name string
		mod  func() string
		want string
	}{
		{"image_rate absent", func() string {
			return strings.Replace(imageYAMLBase, "\n        image_rate: 0.10", "", 1)
		}, "requires image_rate"},
		{"missing template_path", func() string {
			s := strings.Replace(imageYAMLBase,
				`comfyui:
          template_path: "%s"`,
				`comfyui: {}`, 1)
			return strings.Replace(s, "%s\n", "\n", 1)
		}, "template_path"},
		{"defaults width zero", func() string {
			return strings.Replace(imageYAMLBase, "width: 1024", "width: 0", 1)
		}, "defaults.{width,height}"},
		{"defaults steps zero", func() string {
			return strings.Replace(imageYAMLBase, "steps: 20", "steps: 0", 1)
		}, "defaults.steps"},
		{"defaults cfg zero", func() string {
			return strings.Replace(imageYAMLBase, "cfg: 7.0", "cfg: 0", 1)
		}, "defaults.cfg"},
		{"backend mismatch", func() string {
			return strings.Replace(imageYAMLBase, "backend: comfyui", "backend: other", 1)
		}, "backend"},
		{"provider unsupported", func() string {
			return strings.Replace(imageYAMLBase, "provider: comfyui", "provider: replicate", 1)
		}, "is not supported"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			y := tc.mod()
			y = format(y, tmplPath)
			if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil {
				t.Fatalf("want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestImageConfig_RejectsMissingTemplateFile(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	// Reference a template path that doesn't exist on disk.
	y := format(imageYAMLBase, filepath.Join(dir, "missing.json"))
	if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "template_path") {
		t.Fatalf("want template_path error, got %v", err)
	}
}

func TestImageConfig_EnvOverrides(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")

	// Start with no image_llm provider in YAML — env var sets it.
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui: {template_path: "` + tmplPath + `"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NODE_IMAGE_LLM_PROVIDER", "comfyui")
	t.Setenv("NODE_IMAGE_LLM_COMFYUI_BASE_URL", "http://comfy.example.com:9999")
	// dir (a t.TempDir) is absolute, so it also exercises the data_dir
	// env override AND passes the absolute-path validation.
	t.Setenv("NODE_IMAGE_LLM_COMFYUI_DATA_DIR", dir)
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.Provider != "comfyui" {
		t.Errorf("Provider = %q", cfg.ImageLLM.Provider)
	}
	if cfg.ImageLLM.ComfyUI.BaseURL != "http://comfy.example.com:9999" {
		t.Errorf("BaseURL = %q", cfg.ImageLLM.ComfyUI.BaseURL)
	}
	if cfg.ImageLLM.ComfyUI.DataDir != dir {
		t.Errorf("DataDir = %q, want %q", cfg.ImageLLM.ComfyUI.DataDir, dir)
	}
}

// TestImageConfig_DataDirRelativeRejected covers the data_dir validation:
// a relative path would resolve against the node's CWD (never the
// operator's intent), so the loader must reject it at startup.
func TestImageConfig_DataDirRelativeRejected(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
    data_dir: "relative/comfy"
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "data_dir") {
		t.Fatalf("want data_dir absolute-path error, got %v", err)
	}
}

// TestImageConfig_ExpiresAfterHappyPath — declaring an
// expires_after at or above ticket_ttl loads cleanly and flows
// through ExpiresAfterFor.
func TestImageConfig_ExpiresAfterHappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl-base:
      expires_after: "10m"
      image:
        backend: comfyui
        image_rate: 0.10
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Zs.ExpiresAfterFor("sdxl-base"); got != 10*time.Minute {
		t.Errorf("ExpiresAfterFor(sdxl-base) = %v, want 10m", got)
	}
	// Chat model with no per-model override inherits the global
	// default_expires_after (5m by default), NOT ticket_ttl — the
	// settlement-complete deadline is deliberately decoupled from the
	// open-call admission window.
	if got := cfg.Zs.ExpiresAfterFor("unknown-model"); got != 5*time.Minute {
		t.Errorf("ExpiresAfterFor inheritance = %v, want 5m (default_expires_after)", got)
	}
}

// TestImageConfig_ExpiresAfterNegativeRejected — operator typo'd
// a duration like `-30s`; startup must refuse.
func TestImageConfig_ExpiresAfterNegativeRejected(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl-base:
      expires_after: "-1s"
      image:
        backend: comfyui
        image_rate: 0.10
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want negative-expires_after rejection")
	}
	if !strings.Contains(err.Error(), "expires_after") {
		t.Errorf("err = %v, want expires_after substring", err)
	}
}

// TestImageConfig_ExpiresAfterLessThanTicketTTLRejected — a positive
// expires_after shorter than ticket_ttl is self-conflicting: the
// signed expiry would land inside the open-call admission window,
// meaning a client could submit a request that the contract already
// considers refundable. validate() must refuse with an explanatory
// message instead of letting Reserve clamp silently.
func TestImageConfig_ExpiresAfterLessThanTicketTTLRejected(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl-base:
      expires_after: "10s"
      image:
        backend: comfyui
        image_rate: 0.10
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want too-short-expires_after rejection")
	}
	if !strings.Contains(err.Error(), "ticket_ttl") {
		t.Errorf("err = %v, want ticket_ttl mention so operator can find the relationship", err)
	}
}

// TestDefaultExpiresAfter_DefaultsTo5m — a config that omits
// default_expires_after gets the 5m default, decoupled from the 30s
// ticket_ttl, so a chat model with no per-model override settles
// within a 5m (+ contract grace) window rather than 30s.
func TestDefaultExpiresAfter_DefaultsTo5m(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Zs.DefaultExpiresAfter; got != 5*time.Minute {
		t.Errorf("DefaultExpiresAfter = %v, want 5m", got)
	}
	if got := cfg.Zs.ExpiresAfterFor("any-chat-model"); got != 5*time.Minute {
		t.Errorf("ExpiresAfterFor(any-chat-model) = %v, want 5m default", got)
	}
}

// TestDefaultExpiresAfter_Overridable — an explicit default_expires_after
// wins over the 5m default and is honored by ExpiresAfterFor for models
// without their own override.
func TestDefaultExpiresAfter_Overridable(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_expires_after: "10m"
  default_pricing: {input_rate: 0, output_rate: 0.5}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Zs.ExpiresAfterFor("any-chat-model"); got != 10*time.Minute {
		t.Errorf("ExpiresAfterFor = %v, want 10m (explicit default_expires_after)", got)
	}
}

// TestDefaultExpiresAfter_LessThanTicketTTLRejected — the global default
// is the settlement-complete deadline, so it can't be shorter than the
// open-call admission window (ticket_ttl); validate() must refuse.
func TestDefaultExpiresAfter_LessThanTicketTTLRejected(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_expires_after: "10s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want too-short default_expires_after rejection")
	}
	if !strings.Contains(err.Error(), "default_expires_after") || !strings.Contains(err.Error(), "ticket_ttl") {
		t.Errorf("err = %v, want default_expires_after + ticket_ttl mention", err)
	}
}

// cloudYAMLBase is the Comfy Cloud counterpart to imageYAMLBase: same
// model shape, but image_llm.provider points at the hosted service.
// The API key is supplied via NODE_LLM_COMFYUI_CLOUD_API_KEY in tests
// (t.Setenv before Load) rather than YAML — yaml:"-" enforces that.
const cloudYAMLBase = `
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
        backend: comfyui_cloud
        image_rate: 0.10
        max_n: 4
        defaults:
          width: 1024
          height: 1024
          steps: 20
          cfg: 7.0
        comfyui_cloud:
          template_path: "%s"
image_llm:
  provider: comfyui_cloud
  comfyui_cloud:
    base_url: "https://cloud.comfy.org/api"
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`

func TestImageConfig_ComfyUICloud_HappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(format(cloudYAMLBase, tmplPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NODE_LLM_COMFYUI_CLOUD_API_KEY", "secret-key")
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.Provider != "comfyui_cloud" {
		t.Errorf("Provider = %q", cfg.ImageLLM.Provider)
	}
	if cfg.ImageLLM.ComfyUICloud.BaseURL != "https://cloud.comfy.org/api" {
		t.Errorf("BaseURL = %q", cfg.ImageLLM.ComfyUICloud.BaseURL)
	}
	if cfg.ImageLLM.ComfyUICloud.APIKey != "secret-key" {
		t.Errorf("APIKey = %q (env binding broken)", cfg.ImageLLM.ComfyUICloud.APIKey)
	}
	spec, ok := cfg.Zs.ImageModelFor("sdxl-base")
	if !ok {
		t.Fatal("ImageModelFor returned !ok")
	}
	if spec.Backend != "comfyui_cloud" {
		t.Errorf("Backend = %q", spec.Backend)
	}
	if spec.ComfyUICloud == nil || spec.ComfyUICloud.TemplatePath != tmplPath {
		t.Errorf("ComfyUICloud = %+v", spec.ComfyUICloud)
	}
}

func TestImageConfig_ComfyUICloud_RejectsMissingAPIKey(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(format(cloudYAMLBase, tmplPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	// Explicitly clear the env var — t.Setenv with "" still sets it,
	// which is enough since validation checks for non-empty.
	t.Setenv("NODE_LLM_COMFYUI_CLOUD_API_KEY", "")

	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want API-key-required rejection")
	}
	if !strings.Contains(err.Error(), "NODE_LLM_COMFYUI_CLOUD_API_KEY") {
		t.Errorf("err = %v, want env-var name in message", err)
	}
}

func TestImageConfig_ComfyUICloud_RejectsBadField(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")

	cases := []struct {
		name string
		mod  func() string
		want string
	}{
		{"http base_url rejected", func() string {
			return strings.Replace(cloudYAMLBase,
				"https://cloud.comfy.org/api",
				"http://cloud.comfy.org/api", 1)
		}, "must start with https://"},
		{"empty base_url rejected", func() string {
			return strings.Replace(cloudYAMLBase,
				`base_url: "https://cloud.comfy.org/api"`,
				`base_url: ""`, 1)
		}, "comfyui_cloud.base_url is empty"},
		{"backend mismatch rejected", func() string {
			return strings.Replace(cloudYAMLBase,
				"backend: comfyui_cloud",
				"backend: comfyui", 1)
		}, "does not match image_llm.provider"},
		{"missing per-model template rejected", func() string {
			return strings.Replace(cloudYAMLBase,
				`comfyui_cloud:
          template_path: "%s"`,
				`comfyui_cloud: {}`, 1)
		}, "requires at least one of template_path/template_internal"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("NODE_LLM_COMFYUI_CLOUD_API_KEY", "k")
			yamlPath := filepath.Join(t.TempDir(), "config.yaml")
			y := tc.mod()
			y = format(y, tmplPath)
			if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(yamlPath)
			if err == nil {
				t.Fatalf("want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestImageConfig_ComfyUICloud_RejectsBothPerModelBlocks(t *testing.T) {
	// A model that declares both image.comfyui and image.comfyui_cloud
	// is ambiguous — the validator must refuse rather than silently
	// pick the one matching image_llm.provider.
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	y := strings.Replace(cloudYAMLBase,
		`comfyui_cloud:
          template_path: "%s"`,
		`comfyui:
          template_path: "%s"
        comfyui_cloud:
          template_path: "%s"`, 1)
	y = strings.Replace(y, "%s", tmplPath, 1)
	y = strings.Replace(y, "%s", tmplPath, 1)
	if err := os.WriteFile(yamlPath, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODE_LLM_COMFYUI_CLOUD_API_KEY", "k")

	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want both-blocks rejection")
	}
	if !strings.Contains(err.Error(), "both image.comfyui and image.comfyui_cloud") {
		t.Errorf("err = %v, want both-blocks message", err)
	}
}

func TestImageConfig_ComfyUICloud_EnvOverrides(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")

	// YAML omits image_llm — env vars provide everything.
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl:
      image:
        backend: comfyui_cloud
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui_cloud: {template_path: "` + tmplPath + `"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Setenv("NODE_IMAGE_LLM_PROVIDER", "comfyui_cloud")
	t.Setenv("NODE_IMAGE_LLM_COMFYUI_CLOUD_BASE_URL", "https://comfy.example.com/api")
	t.Setenv("NODE_LLM_COMFYUI_CLOUD_API_KEY", "env-key")

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ImageLLM.Provider != "comfyui_cloud" {
		t.Errorf("Provider = %q", cfg.ImageLLM.Provider)
	}
	if cfg.ImageLLM.ComfyUICloud.BaseURL != "https://comfy.example.com/api" {
		t.Errorf("BaseURL = %q", cfg.ImageLLM.ComfyUICloud.BaseURL)
	}
	if cfg.ImageLLM.ComfyUICloud.APIKey != "env-key" {
		t.Errorf("APIKey = %q", cfg.ImageLLM.ComfyUICloud.APIKey)
	}
}

// TestImageConfig_TemplateInternal_HappyPath — a model that opts into
// the bundled built-in workflow via template_internal: zimage loads
// cleanly. No filesystem template file is referenced.
func TestImageConfig_TemplateInternal_HappyPath(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    zimg:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1024, height: 1024, steps: 8, cfg: 1.0}
        comfyui: {template_internal: "zimage"}
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	spec, ok := cfg.Zs.ImageModelFor("zimg")
	if !ok {
		t.Fatal("ImageModelFor returned !ok")
	}
	if spec.ComfyUI == nil || spec.ComfyUI.TemplateInternal != "zimage" {
		t.Errorf("ComfyUI = %+v, want template_internal=zimage", spec.ComfyUI)
	}
	if spec.ComfyUI.TemplatePath != "" {
		t.Errorf("template_path leaked: %q", spec.ComfyUI.TemplatePath)
	}
}

// TestImageConfig_TemplateInternal_BothSetRejected — setting both
// template_path and template_internal on the same block is ambiguous
// and must fail at startup rather than silently picking one.
func TestImageConfig_TemplateInternal_BothSetRejected(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    zimg:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui:
          template_path: "` + tmplPath + `"
          template_internal: "zimage"
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want both-set rejection")
	}
	if !strings.Contains(err.Error(), "set exactly one") {
		t.Errorf("err = %v, want 'set exactly one' substring", err)
	}
}

// TestImageConfig_TemplateInternal_UnknownNameRejected — referencing
// a built-in name that isn't embedded must fail at startup. The error
// should list known names so operators can correct the typo.
func TestImageConfig_TemplateInternal_UnknownNameRejected(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    zimg:
      image:
        backend: comfyui
        image_rate: 0.000001
        defaults: {width: 1, height: 1, steps: 1, cfg: 1}
        comfyui: {template_internal: "does-not-exist"}
image_llm:
  provider: comfyui
  comfyui: {base_url: "http://127.0.0.1:8000"}
llm:
  provider: openai_passthrough
  openai: {base_url: "https://api.openai.com/v1", api_key: "k"}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want unknown-built-in rejection")
	}
	if !strings.Contains(err.Error(), "not a built-in workflow") {
		t.Errorf("err = %v, want 'not a built-in workflow' substring", err)
	}
	if !strings.Contains(err.Error(), "zimage") {
		t.Errorf("err = %v, want known-name 'zimage' listed in error", err)
	}
}

// TestImageOnlyConfig_HappyPath asserts that `llm.provider: ""`
// (image-only operator mode) loads cleanly when image_llm is configured
// and only image models are declared. Mirrors how `image_llm.provider:
// ""` already works for text-only operators.
func TestImageOnlyConfig_HappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        max_n: 4
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.Provider != "" {
		t.Errorf("LLM.Provider = %q, want \"\"", cfg.LLM.Provider)
	}
	if cfg.ImageLLM.Provider != "comfyui" {
		t.Errorf("ImageLLM.Provider = %q", cfg.ImageLLM.Provider)
	}
	if !cfg.Zs.IsImageModel("sdxl-base") {
		t.Error("sdxl-base should be flagged as image model")
	}
}

// TestImageOnlyConfig_RejectsWithoutImageBackend asserts that an
// explicit `llm.provider: ""` with no image_llm: configured falls
// through to the historical openai_passthrough default and surfaces the
// api_key error. The explicit-`""` form is treated identically to
// omitting the llm: block entirely — both signal "I haven't decided"
// rather than "I want no text inference" when no image backend
// counterbalances. The follow-on error ("llm.openai.api_key is
// required") is the more actionable shape; "serves nothing" is the
// rarer error reserved for configs that explicitly opt into image-only
// without setting up an image backend through some other path.
func TestImageOnlyConfig_RejectsWithoutImageBackend(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection")
	}
	if !strings.Contains(err.Error(), "llm.openai.api_key") {
		t.Errorf("err = %v, want mention of llm.openai.api_key (explicit \"\" promotes to openai_passthrough default when no image backend is configured)", err)
	}
}

// TestImageOnlyConfig_RejectsTextModel asserts that declaring a
// text-only model alongside `llm.provider: ""` is rejected — a text
// model is unservable when text inference is disabled, and silently
// dropping it would mislead operators.
func TestImageOnlyConfig_RejectsTextModel(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    gpt-4:
      pricing: {input_rate: 1.0, output_rate: 1.0}
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want text-model rejection")
	}
	if !strings.Contains(err.Error(), `"gpt-4"`) {
		t.Errorf("err = %v, want offending text-model id \"gpt-4\" in message", err)
	}
}

// TestImageOnlyConfig_InferredFromOmittedLLMBlock — operators who want
// an image-only node should not have to learn the magic `provider: ""`
// sentinel. Omitting the entire `llm:` block while configuring
// `image_llm:` (plus only image models) is enough to engage image-only
// mode: Load resolves cfg.LLM.Provider to the empty string, and
// validate accepts it through the image-only branch.
func TestImageOnlyConfig_InferredFromOmittedLLMBlock(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        max_n: 4
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui: {template_path: "` + tmplPath + `"}
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.LLM.Provider != "" {
		t.Errorf("LLM.Provider = %q after inference, want \"\" (image-only mode)", cfg.LLM.Provider)
	}
	if cfg.ImageLLM.Provider != "comfyui" {
		t.Errorf("ImageLLM.Provider = %q, want comfyui", cfg.ImageLLM.Provider)
	}
}

// TestImageOnlyConfig_BothOmittedDefaultsToOpenAIPassthrough — back-
// compat anchor: a YAML that omits both `llm:` AND `image_llm:` must
// still default to openai_passthrough so existing operators who rely on
// NODE_LLM_OPENAI_API_KEY alone keep loading byte-identically. The
// expected failure is the original api_key error, not the image-only
// "node serves nothing" message.
func TestImageOnlyConfig_BothOmittedDefaultsToOpenAIPassthrough(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want api_key rejection (openai_passthrough default with no api_key)")
	}
	if !strings.Contains(err.Error(), "llm.openai.api_key") {
		t.Errorf("err = %v, want mention of llm.openai.api_key", err)
	}
}

// TestImageConfig_EditOnly_HappyPath covers the edit-only model shape:
// no generation template + no image_rate, only edit_template_internal
// + image_edit_rate. Validation must accept this; the proxy will
// route image_edit requests to this operator and skip it for image
// generation (since ServesImageGen=false). This is the canonical
// configuration for serving HiDream's image_edit on its own.
func TestImageConfig_EditOnly_HappyPath(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    hidream-edit:
      image:
        backend: comfyui
        image_edit_rate: 0.20
        max_n: 2
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        edit_defaults: {steps: 28, cfg: 3.0}
        comfyui:
          edit_template_internal: hidream_edit
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	m := cfg.Zs.Models["hidream-edit"]
	if m.Image == nil {
		t.Fatal("hidream-edit.image is nil")
	}
	if m.Image.RateMicroUSDC() != 0 {
		t.Errorf("RateMicroUSDC = %d, want 0 (no gen template)", m.Image.RateMicroUSDC())
	}
	if m.Image.EditRateMicroUSDC() != 200000 {
		t.Errorf("EditRateMicroUSDC = %d, want 200000", m.Image.EditRateMicroUSDC())
	}
	if m.Image.ComfyUI.TemplateInternal != "" || m.Image.ComfyUI.TemplatePath != "" {
		t.Error("generation template should be empty for edit-only model")
	}
	if m.Image.ComfyUI.EditTemplateInternal != "hidream_edit" {
		t.Errorf("EditTemplateInternal = %q, want hidream_edit", m.Image.ComfyUI.EditTemplateInternal)
	}
	if m.Image.EditDefaults == nil {
		t.Fatal("EditDefaults is nil")
	}
	if m.Image.EditDefaults.Steps != 28 || m.Image.EditDefaults.CFG != 3.0 {
		t.Errorf("EditDefaults = %+v, want steps=28 cfg=3.0", *m.Image.EditDefaults)
	}
}

// TestImageConfig_EditOnly_DefaultsOmitted_HappyPath covers the
// edit-only model shape where `defaults` is omitted entirely and the
// edit path's steps/cfg come solely from `edit_defaults`. The runtime
// resolves the effective edit values via resolveEditDefaults (zero on
// EditDefaults inherits from Defaults), so as long as EditDefaults
// supplies non-zero steps and cfg the model is fully usable. Regression
// for: edit-only flux-edit configs being rejected at startup with
// "defaults.steps must be > 0" even though defaults are never read.
func TestImageConfig_EditOnly_DefaultsOmitted_HappyPath(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    flux-edit:
      image:
        backend: comfyui
        image_edit_rate: 0.20
        max_n: 2
        edit_defaults: {steps: 28, cfg: 3.0}
        comfyui:
          edit_template_internal: flux2_edit
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	m := cfg.Zs.Models["flux-edit"]
	if m.Image == nil {
		t.Fatal("flux-edit.image is nil")
	}
	if m.Image.EditDefaults == nil {
		t.Fatal("EditDefaults is nil")
	}
	if m.Image.EditDefaults.Steps != 28 || m.Image.EditDefaults.CFG != 3.0 {
		t.Errorf("EditDefaults = %+v, want steps=28 cfg=3.0", *m.Image.EditDefaults)
	}
	if m.Image.Defaults.Steps != 0 || m.Image.Defaults.CFG != 0 {
		t.Errorf("Defaults = %+v, want zero (omitted)", m.Image.Defaults)
	}
}

// TestImageConfig_EditOnly_MissingStepsAndCFG_Rejected asserts that an
// edit-only model with neither `defaults.steps` nor `edit_defaults.steps`
// set is rejected at startup — the edit runtime would otherwise hand
// the sampler Steps=0 and produce garbage. Same for cfg.
func TestImageConfig_EditOnly_MissingStepsAndCFG_Rejected(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    flux-edit:
      image:
        backend: comfyui
        image_edit_rate: 0.20
        comfyui:
          edit_template_internal: flux2_edit
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of missing steps/cfg")
	}
	if !strings.Contains(err.Error(), "edit path needs steps > 0") {
		t.Errorf("err = %v, want mention of edit path needing steps > 0", err)
	}
}

// TestImageConfig_EditOnly_RejectsBareImageRate asserts that
// declaring image_rate on a model with no generation template is
// loudly rejected — silent acceptance would advertise a gen rate
// the operator can never collect on.
func TestImageConfig_EditOnly_RejectsBareImageRate(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    hidream-edit:
      image:
        backend: comfyui
        image_rate: 0.10
        image_edit_rate: 0.20
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        comfyui:
          edit_template_internal: hidream_edit
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of stray image_rate")
	}
	if !strings.Contains(err.Error(), "no generation template is declared") {
		t.Errorf("err = %v, want mention of stray image_rate", err)
	}
}

// TestImageConfig_EditOnly_RejectsNegativeEditDefaults asserts that
// negative values in edit_defaults are rejected (zero means "inherit
// from defaults"; negatives are always an operator error).
func TestImageConfig_EditOnly_RejectsNegativeEditDefaults(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0, output_rate: 0.5}
  models:
    hidream-edit:
      image:
        backend: comfyui
        image_edit_rate: 0.20
        defaults: {width: 1024, height: 1024, steps: 20, cfg: 7.0}
        edit_defaults: {steps: -5}
        comfyui:
          edit_template_internal: hidream_edit
image_llm:
  provider: comfyui
  comfyui:
    base_url: "http://127.0.0.1:8000"
llm:
  provider: ""
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil {
		t.Fatal("Load = nil err, want rejection of negative edit_defaults")
	}
	if !strings.Contains(err.Error(), "edit_defaults") {
		t.Errorf("err = %v, want mention of edit_defaults", err)
	}
}

// imageOnlyNoPricingYAML declares a single dedicated image-route model with
// NEITHER a per-model `pricing:` block NOR `default_pricing`. The image route
// is priced entirely by image_rate, so a token pricing block is not required.
const imageOnlyNoPricingYAML = `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        defaults:
          width: 1024
          height: 1024
          steps: 20
          cfg: 7.0
        comfyui:
          template_path: "%s"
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

func TestImageOnlyConfig_NoPricingNoDefault_Boots(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(format(imageOnlyNoPricingYAML, tmplPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("image-only config with no pricing must load, got %v", err)
	}
	if !cfg.Zs.IsImageModel("sdxl-base") {
		t.Fatal("sdxl-base should be an image-route model")
	}
	// An unpriced image model resolves to zero token rates and IS servable —
	// byte-identical to what an explicit `{input_rate: 0, output_rate: 0}`
	// produced, so the policy hash and the advertised token rates don't move.
	rates, ok := cfg.Zs.ResolveModelPricing("sdxl-base")
	if !ok {
		t.Fatal("an unpriced image model must be servable on zero token rates")
	}
	if rates.InputRate != 0 || rates.OutputRate != 0 {
		t.Errorf("token rates = (%v, %v), want (0, 0)", rates.InputRate, rates.OutputRate)
	}
	img, ok := cfg.Zs.ImageModelFor("sdxl-base")
	if !ok {
		t.Fatal("ImageModelFor(sdxl-base) not found")
	}
	if got := img.RateMicroUSDC(); got != 100_000 {
		t.Errorf("image rate = %d microUSDC, want 100000 ($0.10)", got)
	}
}

// An image model must NOT inherit zs.default_pricing. The default exists for
// token-billed chat models; an image model produces no tokens, so inheriting
// would advertise (and pin on the ticket) a per-token price it can never bill —
// and would move the policy hash the moment an operator drops the now-optional
// `pricing: {0, 0}` line. The sibling chat model still inherits.
func TestImageModel_DoesNotInheritDefaultPricing(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTemplate(t, dir, "sdxl.json")
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  default_pricing: {input_rate: 0.5, output_rate: 1.5}
  models:
    gpt-4o-mini: {}
    sdxl-base:
      image:
        backend: comfyui
        image_rate: 0.10
        defaults:
          width: 1024
          height: 1024
          steps: 20
          cfg: 7.0
        comfyui:
          template_path: "%s"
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
	if err := os.WriteFile(yamlPath, []byte(format(yaml, tmplPath)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(yamlPath)
	if err != nil {
		t.Fatalf("config must load, got %v", err)
	}

	rates, ok := cfg.Zs.ResolveModelPricing("sdxl-base")
	if !ok {
		t.Fatal("the image model must still be servable")
	}
	if rates.InputRate != 0 || rates.OutputRate != 0 {
		t.Errorf("image model token rates = (%v, %v), want (0, 0) — default_pricing must not leak in",
			rates.InputRate, rates.OutputRate)
	}

	chat, ok := cfg.Zs.ResolveModelPricing("gpt-4o-mini")
	if !ok {
		t.Fatal("the chat model must be servable via default_pricing")
	}
	if chat.InputRate != 0.5 || chat.OutputRate != 1.5 {
		t.Errorf("chat model token rates = (%v, %v), want (0.5, 1.5) — the default still applies",
			chat.InputRate, chat.OutputRate)
	}
}

// A chat model is NOT exempt — only the dedicated image route is. A chat model
// bills tokens, so a forgotten rate must still not slip through as $0.
func TestChatModel_NoPricingNoDefault_Rejected(t *testing.T) {
	dir := t.TempDir()
	yamlPath := filepath.Join(dir, "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-4o-mini: {}
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://api.openai.com/v1"
    api_key: "sk-test"
`
	if err := os.WriteFile(yamlPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(yamlPath)
	if err == nil || !strings.Contains(err.Error(), "no pricing set") {
		t.Fatalf("want a 'no pricing set' error for an unpriced chat model, got %v", err)
	}
}

// format is a tiny helper avoiding fmt.Sprintf to keep test YAML
// untouched (no surprise %-escapes).
func format(s, a string) string {
	s = strings.Replace(s, "%s", a, 1)
	return s
}
