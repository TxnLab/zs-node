/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/llm/comfyui/builtin"
)

const minimalSDXLTemplate = `{
  "3": {
    "class_type": "KSampler",
    "inputs": {
      "seed":  {{ .Seed }},
      "steps": {{ .Steps }},
      "cfg":   {{ .CFG }}
    }
  },
  "5": {
    "class_type": "EmptyLatentImage",
    "inputs": {
      "width":      {{ .Width }},
      "height":     {{ .Height }},
      "batch_size": {{ .BatchSize }}
    }
  },
  "6": {
    "class_type": "CLIPTextEncode",
    "inputs": {
      "text": {{ .Prompt | toJSON }}
    }
  },
  "7": {
    "class_type": "CLIPTextEncode",
    "inputs": {
      "text": {{ .NegPrompt | toJSON }}
    }
  }
}`

func TestParseTemplate_Valid(t *testing.T) {
	if _, err := ParseTemplate("test", []byte(minimalSDXLTemplate)); err != nil {
		t.Fatalf("ParseTemplate: %v", err)
	}
}

func TestParseTemplate_Invalid(t *testing.T) {
	if _, err := ParseTemplate("test", []byte(`{{ .Bad`)); err == nil {
		t.Fatal("ParseTemplate: want error on malformed template")
	}
}

func TestTemplate_RenderHappyPath(t *testing.T) {
	tmpl, err := ParseTemplate("test", []byte(minimalSDXLTemplate))
	if err != nil {
		t.Fatal(err)
	}

	out, err := tmpl.Render(RenderParams{
		Prompt:    "a cat sitting on a mat",
		NegPrompt: "blurry",
		Width:     1024,
		Height:    1024,
		BatchSize: 1,
		Seed:      42,
		Steps:     20,
		CFG:       7,
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}

	// Result must be valid JSON.
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("rendered output not valid JSON: %v\n%s", err, out)
	}

	// Spot-check substitutions landed in the right places.
	ksampler, _ := parsed["3"].(map[string]any)
	inputs, _ := ksampler["inputs"].(map[string]any)
	if seed, _ := inputs["seed"].(float64); int64(seed) != 42 {
		t.Errorf("seed = %v, want 42", inputs["seed"])
	}
	if steps, _ := inputs["steps"].(float64); int(steps) != 20 {
		t.Errorf("steps = %v, want 20", inputs["steps"])
	}

	latent, _ := parsed["5"].(map[string]any)
	latentInputs, _ := latent["inputs"].(map[string]any)
	if w, _ := latentInputs["width"].(float64); int(w) != 1024 {
		t.Errorf("width = %v, want 1024", latentInputs["width"])
	}

	pos, _ := parsed["6"].(map[string]any)
	posInputs, _ := pos["inputs"].(map[string]any)
	if text, _ := posInputs["text"].(string); text != "a cat sitting on a mat" {
		t.Errorf("positive prompt = %q", text)
	}

	neg, _ := parsed["7"].(map[string]any)
	negInputs, _ := neg["inputs"].(map[string]any)
	if text, _ := negInputs["text"].(string); text != "blurry" {
		t.Errorf("negative prompt = %q", text)
	}
}

func TestTemplate_RenderEscapesProblematicPrompts(t *testing.T) {
	// Prompts with quotes, backslashes, and newlines would break a naive
	// substitution. toJSON is what makes it safe.
	tmpl, err := ParseTemplate("test", []byte(`{"6":{"inputs":{"text": {{ .Prompt | toJSON }}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := tmpl.Render(RenderParams{
		Prompt: "a \"quoted\" prompt\nwith newlines and \\ backslashes",
	})
	if err != nil {
		t.Fatal(err)
	}
	var parsed map[string]map[string]map[string]string
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("rendered output not valid JSON: %v\n%s", err, out)
	}
	if got := parsed["6"]["inputs"]["text"]; got != "a \"quoted\" prompt\nwith newlines and \\ backslashes" {
		t.Errorf("text round-trip mismatch: %q", got)
	}
}

func TestTemplate_RenderMissingKeyErrors(t *testing.T) {
	// missingkey=error means referencing a non-existent struct field
	// surfaces at render time instead of silently producing <no value>.
	tmpl, err := ParseTemplate("test", []byte(`{"x": {{ .NotARealField }}}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmpl.Render(RenderParams{Prompt: "x", Width: 1, Height: 1}); err == nil {
		t.Fatal("want error on missing field")
	}
}

func TestTemplate_RenderInvalidJSONErrors(t *testing.T) {
	// A template that produces malformed JSON should fail at Render so
	// we don't ship broken bodies to ComfyUI.
	tmpl, err := ParseTemplate("test", []byte(`{ "prompt": {{ .Prompt }} `)) // unquoted + unbalanced
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmpl.Render(RenderParams{Prompt: "x"}); err == nil {
		t.Fatal("want error on invalid rendered JSON")
	}
}

func TestLoadTemplate_NonexistentPath(t *testing.T) {
	if _, err := LoadTemplate(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("want error for missing file")
	}
}

func TestResolveRenderParams_HappyPath(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}
	n := 2
	seed := int64(99)

	p, err := ResolveRenderParams(RequestParams{
		Prompt: "test",
		N:      &n,
		Size:   "768x512",
		Seed:   &seed,
	}, d, 4)
	if err != nil {
		t.Fatal(err)
	}
	if p.Width != 768 || p.Height != 512 {
		t.Errorf("size = %dx%d, want 768x512", p.Width, p.Height)
	}
	if p.BatchSize != 2 {
		t.Errorf("batch = %d, want 2", p.BatchSize)
	}
	if p.Seed != 99 {
		t.Errorf("seed = %d, want 99 (explicit)", p.Seed)
	}
	if p.Steps != 20 || p.CFG != 7 {
		t.Errorf("defaults not carried: steps=%d cfg=%v", p.Steps, p.CFG)
	}
}

func TestResolveRenderParams_DefaultsAndRandomSeed(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}

	p, err := ResolveRenderParams(RequestParams{Prompt: "test"}, d, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Width != 1024 || p.Height != 1024 {
		t.Errorf("size = %dx%d, want defaults 1024x1024", p.Width, p.Height)
	}
	if p.BatchSize != 1 {
		t.Errorf("batch = %d, want default 1", p.BatchSize)
	}
	if p.Seed == 0 {
		// Possible but astronomically unlikely; retry once to be safe.
		p2, _ := ResolveRenderParams(RequestParams{Prompt: "test"}, d, 0)
		if p2.Seed == 0 {
			t.Errorf("random seed produced 0 twice — randSeed broken?")
		}
	}
}

func TestResolveRenderParams_Errors(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}

	cases := []struct {
		name string
		req  RequestParams
		maxN int
		want string
	}{
		{"empty prompt", RequestParams{Prompt: "   "}, 0, "prompt is required"},
		{"n zero", RequestParams{Prompt: "x", N: ptrInt(0)}, 0, "n must be"},
		{"n negative", RequestParams{Prompt: "x", N: ptrInt(-1)}, 0, "n must be"},
		{"n over max", RequestParams{Prompt: "x", N: ptrInt(10)}, 4, "exceeds operator max"},
		{"malformed size — letters", RequestParams{Prompt: "x", Size: "abcxdef"}, 0, "bad width"},
		{"malformed size — no x", RequestParams{Prompt: "x", Size: "1024"}, 0, "want \"WxH\""},
		{"malformed size — empty side", RequestParams{Prompt: "x", Size: "x1024"}, 0, "bad width"},
		{"unresolved size — no default", RequestParams{Prompt: "x"}, 0, "size unresolved"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var defs Defaults
			if tc.name != "unresolved size — no default" {
				defs = d
			}
			_, err := ResolveRenderParams(tc.req, defs, tc.maxN)
			if err == nil {
				t.Fatalf("want error containing %q", tc.want)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want substring %q", err, tc.want)
			}
		})
	}
}

func TestResolveRenderParams_SizeWhitespaceTolerant(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}
	p, err := ResolveRenderParams(RequestParams{Prompt: "x", Size: " 512 X 768 "}, d, 0)
	if err != nil {
		t.Fatal(err)
	}
	if p.Width != 512 || p.Height != 768 {
		t.Errorf("size = %dx%d", p.Width, p.Height)
	}
}

func TestResolveAspectRatio(t *testing.T) {
	cases := []struct {
		name         string
		size         string
		baseW, baseH int
		wantW, wantH int
		wantOK       bool
	}{
		// Curated ratios reshape the default area, snapped to /64.
		{"16:9 on 1024²", "16:9", 1024, 1024, 1344, 768, true},
		{"9:16 on 1024²", "9:16", 1024, 1024, 768, 1344, true},
		{"4:3 on 1024²", "4:3", 1024, 1024, 1152, 896, true},
		{"21:9 on 1024²", "21:9", 1024, 1024, 1536, 640, true},
		{"1:1 on 1024²", "1:1", 1024, 1024, 1024, 1024, true},
		{"16:9 on 512²", "16:9", 512, 512, 704, 384, true},
		{"whitespace/case tolerated", " 16:9 ", 1024, 1024, 1344, 768, true},
		// Non-curated ratio or no default area → fall back (ok=false).
		{"non-curated 5:4", "5:4", 1024, 1024, 0, 0, false},
		{"no default area", "16:9", 0, 0, 0, 0, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w, h, ok := resolveAspectRatio(tc.size, tc.baseW, tc.baseH)
			if ok != tc.wantOK || w != tc.wantW || h != tc.wantH {
				t.Errorf("resolveAspectRatio(%q,%d,%d) = (%d,%d,%v), want (%d,%d,%v)",
					tc.size, tc.baseW, tc.baseH, w, h, ok, tc.wantW, tc.wantH, tc.wantOK)
			}
			if ok && (w%64 != 0 || h%64 != 0) {
				t.Errorf("resolveAspectRatio(%q) = %dx%d, not a multiple of 64", tc.size, w, h)
			}
		})
	}
}

func TestResolveRenderParams_AspectRatio(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}

	t.Run("curated ratio reshapes default", func(t *testing.T) {
		p, err := ResolveRenderParams(RequestParams{Prompt: "x", Size: "16:9"}, d, 0)
		if err != nil {
			t.Fatal(err)
		}
		if p.Width != 1344 || p.Height != 768 {
			t.Errorf("size = %dx%d, want 1344x768", p.Width, p.Height)
		}
	})

	t.Run("non-curated ratio falls back to default (no error)", func(t *testing.T) {
		p, err := ResolveRenderParams(RequestParams{Prompt: "x", Size: "5:4"}, d, 0)
		if err != nil {
			t.Fatalf("non-curated ratio should not error: %v", err)
		}
		if p.Width != 1024 || p.Height != 1024 {
			t.Errorf("size = %dx%d, want default 1024x1024", p.Width, p.Height)
		}
	})

	t.Run("ratio with no default area is unresolved", func(t *testing.T) {
		_, err := ResolveRenderParams(RequestParams{Prompt: "x", Size: "16:9"}, Defaults{}, 0)
		if err == nil || !strings.Contains(err.Error(), "size unresolved") {
			t.Errorf("err = %v, want 'size unresolved'", err)
		}
	})
}

// TestResolveRenderParams_NonCuratedRatioNeverErrors pins the cross-package
// contract that imagecommon.NormalizeSize depends on: it forwards ANY
// syntactically valid "W:H" token (it can't know comfyui's curated set), so
// ResolveRenderParams must treat a non-curated ratio as "fall back to the
// default size," never an error. If this regressed to an error, a model
// asking for an odd ratio would fail the whole request instead of getting
// the operator default.
func TestResolveRenderParams_NonCuratedRatioNeverErrors(t *testing.T) {
	d := Defaults{Width: 1024, Height: 1024, Steps: 20, CFG: 7}
	for _, size := range []string{"5:4", "7:5", "2:1", "1:3", "100:99"} {
		p, err := ResolveRenderParams(RequestParams{Prompt: "x", Size: size}, d, 0)
		if err != nil {
			t.Errorf("Size=%q errored (%v); NormalizeSize forwards it expecting a default fallback", size, err)
			continue
		}
		if p.Width != d.Width || p.Height != d.Height {
			t.Errorf("Size=%q → %dx%d, want default %dx%d", size, p.Width, p.Height, d.Width, d.Height)
		}
	}
}

func ptrInt(i int) *int { return &i }

// TestExampleZImageTemplate_Renders is a smoke test guarding the
// built-in z-image workflow embedded under
// node/internal/llm/comfyui/builtin/zimage.json. If that file ever
// drifts into invalid JSON or unknown placeholders, operators using
// `template_internal: zimage` get a confusing startup failure —
// catching it here keeps the bundled built-in working.
func TestExampleZImageTemplate_Renders(t *testing.T) {
	tmpl, err := LoadTemplateFS(builtin.FS, "zimage.json")
	if err != nil {
		t.Fatalf("LoadTemplateFS: %v", err)
	}
	out, err := tmpl.Render(RenderParams{
		Prompt:    "a cat",
		Width:     1024,
		Height:    1024,
		BatchSize: 1,
		Seed:      42,
		Steps:     8,
		CFG:       1,
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("rendered output not valid JSON: %v\n%s", err, out)
	}
	// Sanity: SaveImage output node ("9") must be present so the
	// provider has somewhere to fetch images from.
	if _, ok := parsed["9"]; !ok {
		t.Errorf("rendered workflow missing SaveImage node \"9\"")
	}
	// Prompt placeholder must have been replaced in the CLIPTextEncode node.
	enc, _ := parsed["57:27"].(map[string]any)
	encInputs, _ := enc["inputs"].(map[string]any)
	if got, _ := encInputs["text"].(string); got != "a cat" {
		t.Errorf("CLIPTextEncode text = %q, want %q", got, "a cat")
	}
	// KSampler must have received seed/steps/cfg.
	sampler, _ := parsed["57:3"].(map[string]any)
	samplerInputs, _ := sampler["inputs"].(map[string]any)
	if seed, _ := samplerInputs["seed"].(float64); int64(seed) != 42 {
		t.Errorf("KSampler seed = %v, want 42", samplerInputs["seed"])
	}
	if steps, _ := samplerInputs["steps"].(float64); int(steps) != 8 {
		t.Errorf("KSampler steps = %v, want 8", samplerInputs["steps"])
	}
}

// TestExampleImageEditTemplate_Renders mirrors the zimage smoke test
// but for the flux2_edit built-in (Flux2 image-to-image). The
// critical invariant: the LoadImage node ("46") must receive the
// caller's InputImageName so the uploaded file is referenced by
// the workflow.
func TestExampleImageEditTemplate_Renders(t *testing.T) {
	tmpl, err := LoadTemplateFS(builtin.FS, "flux2_edit.json")
	if err != nil {
		t.Fatalf("LoadTemplateFS: %v", err)
	}
	out, err := tmpl.Render(RenderParams{
		Prompt:         "make it red",
		BatchSize:      1,
		Seed:           42,
		Steps:          20, // these are hardcoded into the model atm...
		CFG:            4,  //
		InputImageName: "zs-abc123.png",
	})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(out, &parsed); err != nil {
		t.Fatalf("rendered output not valid JSON: %v\n%s", err, out)
	}
	// LoadImage ("46") must carry the substituted filename.
	load, _ := parsed["46"].(map[string]any)
	loadInputs, _ := load["inputs"].(map[string]any)
	if got, _ := loadInputs["image"].(string); got != "zs-abc123.png" {
		t.Errorf("LoadImage image = %q, want zs-abc123.png", got)
	}
	// Prompt placeholder on the CLIPTextEncode node ("68:6").
	enc, _ := parsed["68:6"].(map[string]any)
	encInputs, _ := enc["inputs"].(map[string]any)
	if got, _ := encInputs["text"].(string); got != "make it red" {
		t.Errorf("CLIPTextEncode text = %q, want %q", got, "make it red")
	}
	// RandomNoise seed.
	noise, _ := parsed["68:25"].(map[string]any)
	noiseInputs, _ := noise["inputs"].(map[string]any)
	if seed, _ := noiseInputs["noise_seed"].(float64); int64(seed) != 42 {
		t.Errorf("RandomNoise noise_seed = %v, want 42", noiseInputs["noise_seed"])
	}
	// FluxGuidance ("68:26") must receive CFG. Flux2's guidance value
	// is the conceptual analog of KSampler's cfg, so the operator's
	// defaults.cfg drives it.
	guid, _ := parsed["68:26"].(map[string]any)
	guidInputs, _ := guid["inputs"].(map[string]any)
	if g, _ := guidInputs["guidance"].(float64); g != 4 {
		t.Errorf("FluxGuidance guidance = %v, want 4", guidInputs["guidance"])
	}
	// Steps primitive ("68:91") — the "full-quality" branch of the
	// lora-on/off switch. The Turbo-LoRA branch ("68:90") stays
	// hardcoded at 8.
	steps, _ := parsed["68:91"].(map[string]any)
	stepsInputs, _ := steps["inputs"].(map[string]any)
	if v, _ := stepsInputs["value"].(float64); int(v) != 20 {
		t.Errorf("Steps PrimitiveInt value = %v, want 20", stepsInputs["value"])
	}
	// SaveImage ("9") must be present so outputs are fetchable.
	if _, ok := parsed["9"]; !ok {
		t.Errorf("rendered workflow missing SaveImage node \"9\"")
	}
}

// TestAllBuiltins_ParseAndRender iterates every embedded workflow under
// internal/llm/comfyui/builtin/ and confirms each one parses as a Go
// template AND renders to valid JSON with a realistic RenderParams.
// Drift catch: dropping a malformed template into the builtin/ directory
// without also updating expectedBuiltins (see embed_test.go) would fail
// the registry test; this test additionally catches a registered
// built-in whose template is structurally broken so the operator-facing
// `template_internal:` startup failure surfaces at PR time instead.
func TestAllBuiltins_ParseAndRender(t *testing.T) {
	names := builtin.Names()
	if len(names) == 0 {
		t.Fatal("no built-in workflows enumerated; check //go:embed in builtin/embed.go")
	}
	params := RenderParams{
		Prompt:     "a cat",
		Width:      1024,
		Height:     1024,
		BatchSize:  1,
		Seed:       1,
		Steps:      8,
		CFG:        1,
		Checkpoint: "sd_xl_base_1.0.safetensors",
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			tmpl, err := LoadTemplateFS(builtin.FS, name+".json")
			if err != nil {
				t.Fatalf("LoadTemplateFS(%q): %v", name, err)
			}
			out, err := tmpl.Render(params)
			if err != nil {
				t.Fatalf("Render(%q): %v", name, err)
			}
			var parsed map[string]any
			if err := json.Unmarshal(out, &parsed); err != nil {
				t.Fatalf("built-in %q rendered output not valid JSON: %v", name, err)
			}
			if len(parsed) == 0 {
				t.Fatalf("built-in %q rendered to an empty workflow", name)
			}
		})
	}
}
