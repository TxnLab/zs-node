/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
)

// writeTestWorkflow drops a minimal valid SDXL-shaped API-format
// workflow under t.TempDir so buildImageProvider has a real file to
// load + parse.
func writeTestWorkflow(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "sdxl.json")
	body := `{
	  "3": {"class_type": "KSampler", "inputs": {"seed": {{ .Seed }}, "steps": {{ .Steps }}, "cfg": {{ .CFG }}}},
	  "5": {"class_type": "EmptyLatentImage", "inputs": {"width": {{ .Width }}, "height": {{ .Height }}, "batch_size": {{ .BatchSize }}}},
	  "6": {"class_type": "CLIPTextEncode", "inputs": {"text": {{ .Prompt | toJSON }}}},
	  "4": {"class_type": "CheckpointLoaderSimple", "inputs": {"ckpt_name": {{ .Checkpoint | toJSON }}}}
	}`
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestBuildImageProvider_DisabledReturnsNilNoError(t *testing.T) {
	cfg := &config.Config{
		// ImageLLM.Provider intentionally empty — operator hasn't
		// configured an image backend. buildImageProvider must return
		// (nil, nil) and the server then 404s /v1/images/generations.
	}
	p, err := buildImageProvider(cfg, discardLogger())
	if err != nil {
		t.Fatalf("buildImageProvider: %v", err)
	}
	if p != nil {
		t.Errorf("provider = %T, want nil when image_llm.provider is empty", p)
	}
}

// TestBuildProvider_DisabledReturnsNilNoError is the text-LLM twin of
// the image-side disabled test: when cfg.LLM.Provider is empty (image-
// only operator mode) buildProvider must return all-nil so the server
// can 404 /v1/chat/completions and /v1/responses.
func TestBuildProvider_DisabledReturnsNilNoError(t *testing.T) {
	cfg := &config.Config{
		// LLM.Provider intentionally empty.
	}
	p, stop, waitReady, err := buildProvider(cfg, discardLogger(), nil)
	if err != nil {
		t.Fatalf("buildProvider: %v", err)
	}
	if p != nil {
		t.Errorf("provider = %T, want nil when llm.provider is empty", p)
	}
	if stop != nil {
		t.Errorf("stop hook = %p, want nil for disabled-text mode", stop)
	}
	if waitReady != nil {
		t.Errorf("waitReady hook = %p, want nil for disabled-text mode", waitReady)
	}
}

func TestBuildImageProvider_ComfyUIHappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTestWorkflow(t, dir)

	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
		Zs: config.HayaiConfig{
			Models: map[string]config.ModelConfig{
				"sdxl": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.5),
					},
					Image: &config.ImageConfig{
						Backend: config.ImageBackendComfyUI,
						Rate:    config.Rate(0.10),
						MaxN:    4,
						Defaults: config.ImageDefaults{
							Width: 1024, Height: 1024, Steps: 20, CFG: 7,
							Checkpoint: "sd_xl_base_1.0.safetensors",
						},
						ComfyUI: &config.ImageComfyUIBlock{TemplatePath: tmplPath},
					},
				},
			},
		},
	}
	p, err := buildImageProvider(cfg, discardLogger())
	if err != nil {
		t.Fatalf("buildImageProvider: %v", err)
	}
	if p == nil {
		t.Fatal("provider = nil; want a ComfyUIProvider")
	}
}

// TestBuildImageProvider_ComfyUIEditOnly verifies that an edit-only
// model (no generation template, only edit_template_internal) builds
// the provider without spuriously trying to load an empty gen template
// path. Regression for the "open : no such file or directory" startup
// error operators hit when their config declares only an edit surface.
func TestBuildImageProvider_ComfyUIEditOnly(t *testing.T) {
	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
		Zs: config.HayaiConfig{
			Models: map[string]config.ModelConfig{
				"flux-edit": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.5),
					},
					Image: &config.ImageConfig{
						Backend:  config.ImageBackendComfyUI,
						EditRate: config.Rate(0.20),
						EditDefaults: &config.ImageDefaults{
							Steps: 28, CFG: 3.0,
						},
						ComfyUI: &config.ImageComfyUIBlock{
							EditTemplateInternal: "flux2_edit",
						},
					},
				},
			},
		},
	}
	p, err := buildImageProvider(cfg, discardLogger())
	if err != nil {
		t.Fatalf("buildImageProvider: %v", err)
	}
	if p == nil {
		t.Fatal("provider = nil; want a ComfyUIProvider")
	}
}

func TestBuildImageProvider_NoModelsDeclared(t *testing.T) {
	// image_llm.provider is set but no per-model image block was
	// declared. validate() would have rejected this at config-load
	// time, but buildImageProvider does its own sanity check for
	// callers that bypass Load (e.g. constructed configs in tests).
	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
		Zs: config.HayaiConfig{Models: map[string]config.ModelConfig{}},
	}
	_, err := buildImageProvider(cfg, discardLogger())
	if err == nil {
		t.Fatal("buildImageProvider = nil err, want error about no image models")
	}
	if !strings.Contains(err.Error(), "no models declare image.backend") {
		t.Errorf("err = %v, want substring 'no models declare image.backend'", err)
	}
}

func TestBuildImageProvider_BadTemplatePath(t *testing.T) {
	// Operator declared a template_path that doesn't exist on disk —
	// validate() catches this at config-load, but buildImageProvider
	// must surface a useful error too (tests constructing config maps
	// directly bypass validation).
	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "http://127.0.0.1:8000"},
		},
		Zs: config.HayaiConfig{
			Models: map[string]config.ModelConfig{
				"sdxl": {
					Image: &config.ImageConfig{
						Backend: config.ImageBackendComfyUI,
						Rate:    config.Rate(0.10),
						ComfyUI: &config.ImageComfyUIBlock{
							TemplatePath: filepath.Join(t.TempDir(), "missing.json"),
						},
					},
				},
			},
		},
	}
	_, err := buildImageProvider(cfg, discardLogger())
	if err == nil {
		t.Fatal("buildImageProvider = nil err, want error")
	}
	if !strings.Contains(err.Error(), "template") {
		t.Errorf("err = %v, want substring 'template'", err)
	}
}

func TestBuildImageProvider_BadBaseURL(t *testing.T) {
	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUI,
			ComfyUI:  config.ComfyUIConfig{BaseURL: "not-a-url"},
		},
	}
	_, err := buildImageProvider(cfg, discardLogger())
	if err == nil {
		t.Fatal("buildImageProvider = nil err, want error")
	}
	if !strings.Contains(err.Error(), "comfyui client") {
		t.Errorf("err = %v, want substring 'comfyui client'", err)
	}
}

func TestBuildImageProvider_UnsupportedBackend(t *testing.T) {
	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{Provider: "replicate"},
	}
	_, err := buildImageProvider(cfg, discardLogger())
	if err == nil {
		t.Fatal("buildImageProvider = nil err, want error")
	}
	if !strings.Contains(err.Error(), "unsupported") {
		t.Errorf("err = %v, want substring 'unsupported'", err)
	}
}

func TestBuildImageProvider_ComfyUICloudHappyPath(t *testing.T) {
	dir := t.TempDir()
	tmplPath := writeTestWorkflow(t, dir)

	cfg := &config.Config{
		ImageLLM: config.ImageLLMConfig{
			Provider: config.ImageBackendComfyUICloud,
			ComfyUICloud: config.ComfyUICloudConfig{
				BaseURL: "https://cloud.comfy.org/api",
				APIKey:  "k",
			},
		},
		Zs: config.HayaiConfig{
			Models: map[string]config.ModelConfig{
				"sdxl-cloud": {
					Pricing: &config.ModelPricing{
						InputRate:  config.Rate(0),
						OutputRate: config.Rate(0.5),
					},
					Image: &config.ImageConfig{
						Backend: config.ImageBackendComfyUICloud,
						Rate:    config.Rate(0.10),
						MaxN:    4,
						Defaults: config.ImageDefaults{
							Width: 1024, Height: 1024, Steps: 20, CFG: 7,
							Checkpoint: "sd_xl_base_1.0.safetensors",
						},
						ComfyUICloud: &config.ImageComfyUICloudBlock{TemplatePath: tmplPath},
					},
				},
			},
		},
	}
	p, err := buildImageProvider(cfg, discardLogger())
	if err != nil {
		t.Fatalf("buildImageProvider: %v", err)
	}
	if p == nil {
		t.Fatal("provider = nil; want a cloud provider")
	}
}
