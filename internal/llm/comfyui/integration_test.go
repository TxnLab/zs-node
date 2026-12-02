/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// COMFYUI_TEST_URL is the loopback ComfyUI the operator runs locally
// (e.g. http://127.0.0.1:8000). When set, this test connects to it and
// runs a real render. When unset (CI, dev machines without a GPU), the
// test is skipped.
//
// Required environment:
//
//	COMFYUI_TEST_URL          base URL of a running ComfyUI instance
//
// Optional environment (set these to exercise the full render path,
// otherwise the test stops after /system_stats):
//
//	COMFYUI_TEST_TEMPLATE     path to an API-format workflow with the
//	                          standard placeholders (sample:
//	                          node/internal/llm/comfyui/builtin/zimage.json)
//	COMFYUI_TEST_CHECKPOINT   filename of the .safetensors / .ckpt in
//	                          <comfyui>/models/checkpoints/ that the
//	                          template's CheckpointLoaderSimple should
//	                          load. Required when the template
//	                          references {{ .Checkpoint }}; the bundled
//	                          z-image-turbo sample hardcodes its UNET /
//	                          CLIP / VAE filenames and does not need it.
//	COMFYUI_TEST_SIZE         "WxH" override; defaults to "1024x1024".
//	COMFYUI_TEST_STEPS        integer; defaults to 20.
//	COMFYUI_TEST_CFG          float; defaults to 7.0.
//	COMFYUI_TEST_PROMPT       prompt override; defaults to a benign
//	                          still-life prompt with no PII.
//
// AGENTS.md privacy invariant: this test feeds a generic prompt with
// no PII; the response bytes are decoded but not logged.
func TestIntegration_ComfyUIEndToEnd(t *testing.T) {
	baseURL := os.Getenv("COMFYUI_TEST_URL")
	if baseURL == "" {
		t.Skip("COMFYUI_TEST_URL not set; skipping ComfyUI integration test")
	}

	c, err := New(baseURL, nil)
	if err != nil {
		t.Fatal(err)
	}

	// /system_stats first — verifies the connection works regardless of
	// whether the operator wired a model.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.SystemStats(ctx); err != nil {
		t.Fatalf("SystemStats: %v", err)
	}

	tmplPath := os.Getenv("COMFYUI_TEST_TEMPLATE")
	if tmplPath == "" {
		t.Logf("ComfyUI reachable at %s; skipping render (set COMFYUI_TEST_TEMPLATE plus COMFYUI_TEST_CHECKPOINT to exercise the full path)", baseURL)
		return
	}

	checkpoint := os.Getenv("COMFYUI_TEST_CHECKPOINT")
	// If the operator's template embeds the filename directly we don't
	// need this set; warn rather than fail so a template-with-hardcoded-
	// ckpt_name still runs.
	if checkpoint == "" {
		t.Logf("COMFYUI_TEST_CHECKPOINT is empty — only works if your template hardcodes ckpt_name. Otherwise expect a 'ckpt_name not found' error from ComfyUI.")
	}

	width, height := parseTestSize(t, os.Getenv("COMFYUI_TEST_SIZE"))
	steps := envInt(t, "COMFYUI_TEST_STEPS", 20)
	cfg := envFloat(t, "COMFYUI_TEST_CFG", 7.0)
	prompt := os.Getenv("COMFYUI_TEST_PROMPT")
	if prompt == "" {
		prompt = "a single round red apple on a white background, studio photo"
	}

	tmpl, err := LoadTemplate(tmplPath)
	if err != nil {
		t.Fatalf("LoadTemplate %s: %v", tmplPath, err)
	}

	specs := map[string]ModelSpec{
		"sdxl": {
			Template: tmpl,
			Defaults: Defaults{
				Width:      width,
				Height:     height,
				Steps:      steps,
				CFG:        cfg,
				Checkpoint: checkpoint,
			},
			MaxN: 2,
		},
	}
	p := NewProvider(c, specs, nil, "")

	// 10-minute timeout — generation can be slow on CPU-only or weak
	// GPUs, especially at 1024×1024 with many steps.
	runCtx, runCancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer runCancel()

	body := imageReqBody(prompt, fmt.Sprintf("%dx%d", width, height))
	out, err := p.ImageGeneration(runCtx, body)
	if err != nil {
		t.Fatalf("ImageGeneration: %v", err)
	}

	var resp imageResponse
	if err := json.Unmarshal(out, &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Data) == 0 {
		t.Fatal("response carries no image data")
	}
	raw, err := base64.StdEncoding.DecodeString(resp.Data[0].B64JSON)
	if err != nil {
		t.Fatalf("data[0].b64_json decode: %v", err)
	}
	if len(raw) < 1024 {
		t.Errorf("image bytes suspiciously small: %d", len(raw))
	}
	// Sanity-check the PNG header (ComfyUI's default SaveImage outputs PNG).
	if !strings.HasPrefix(string(raw), "\x89PNG") {
		t.Errorf("image bytes lack PNG signature: %x...", raw[:8])
	}
	t.Logf("ok — generated %d image(s), first is %d bytes", len(resp.Data), len(raw))
}

func parseTestSize(t *testing.T, raw string) (int, int) {
	t.Helper()
	if raw == "" {
		return 1024, 1024
	}
	parts := strings.Split(strings.ToLower(raw), "x")
	if len(parts) != 2 {
		t.Fatalf("COMFYUI_TEST_SIZE = %q: want \"WxH\"", raw)
	}
	w, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || w <= 0 {
		t.Fatalf("COMFYUI_TEST_SIZE width: %q", parts[0])
	}
	h, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || h <= 0 {
		t.Fatalf("COMFYUI_TEST_SIZE height: %q", parts[1])
	}
	return w, h
}

func envInt(t *testing.T, name string, fallback int) int {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s=%q: not an integer", name, v)
	}
	return n
}

func envFloat(t *testing.T, name string, fallback float64) float64 {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return fallback
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		t.Fatalf("%s=%q: not a float", name, v)
	}
	return f
}

func imageReqBody(prompt, size string) []byte {
	out, _ := json.Marshal(struct {
		Model  string `json:"model"`
		Prompt string `json:"prompt"`
		N      int    `json:"n"`
		Size   string `json:"size"`
	}{Model: "sdxl", Prompt: prompt, N: 1, Size: size})
	return out
}
