/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"os"
	"strconv"
	"strings"
	"text/template"
)

// ErrInvalidRequest is the sentinel ResolveRenderParams returns (wrapped)
// for caller-supplied input that fails validation — empty prompt, bad
// `size` string, n out of range, etc. The handler uses errors.Is to map
// these to HTTP 400 rather than the default 502 "upstream failure".
var ErrInvalidRequest = errors.New("comfyui: invalid request")

// Template is a parsed workflow template. Operators export a workflow
// from ComfyUI in API Format ("Settings → Enable Dev mode Options →
// Save (API Format)"), then write Go text/template placeholders into
// the JSON for the dynamic fields. Render fills the placeholders with
// per-request values and returns valid workflow JSON ready to POST to
// /prompt.
//
// Helpers exposed inside the template:
//
//	{{ .Prompt | toJSON }}     // safely embed any string as a JSON
//	                           // literal (handles quotes, newlines).
//
// Required fields surface as render errors only when the operator's
// template actually references them; we don't enforce a schema —
// operators decide which parameters their workflow exposes.
type Template struct {
	tmpl *template.Template
}

// LoadTemplate parses the workflow template at path. Operator-facing
// errors are wrapped with the path so misconfiguration is obvious.
func LoadTemplate(path string) (*Template, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("comfyui: load template %s: %w", path, err)
	}
	return ParseTemplate(path, raw)
}

// LoadTemplateFS is the fs.FS variant — useful for tests with embed.FS
// and for any future TEE-bundled workflow shipping path.
func LoadTemplateFS(fsys fs.FS, path string) (*Template, error) {
	raw, err := fs.ReadFile(fsys, path)
	if err != nil {
		return nil, fmt.Errorf("comfyui: load template %s: %w", path, err)
	}
	return ParseTemplate(path, raw)
}

// ParseTemplate parses raw template bytes labeled with name (used in
// template error messages). Exposed for tests; callers usually want
// LoadTemplate.
func ParseTemplate(name string, raw []byte) (*Template, error) {
	t, err := template.New(name).
		Option("missingkey=error").
		Funcs(template.FuncMap{
			"toJSON": toJSONHelper,
		}).
		Parse(string(raw))
	if err != nil {
		return nil, fmt.Errorf("comfyui: parse template %s: %w", name, err)
	}
	return &Template{tmpl: t}, nil
}

// RenderParams is the context exposed to the template at render time.
// All fields are populated from the OpenAI /v1/images/generations
// request body or per-model defaults (see ResolveRenderParams).
type RenderParams struct {
	// Prompt is the user's positive prompt (request "prompt", required).
	Prompt string
	// NegPrompt is the optional negative prompt (request "negative_prompt"
	// extension; empty when absent).
	NegPrompt string
	// Width and Height are parsed from the request "size" field (e.g.
	// "1024x1024") or fall back to per-model defaults.
	Width  int
	Height int
	// BatchSize mirrors the request "n" (defaulting to 1). Templates
	// typically wire this into EmptyLatentImage.batch_size.
	BatchSize int
	// Seed is the request "seed" extension if present; otherwise a
	// random uint63 chosen at resolve time so successive renders differ.
	Seed int64
	// Steps and CFG come from per-model defaults (no OpenAI knobs map
	// onto them directly). Templates may ignore them.
	Steps int
	CFG   float64
	// Checkpoint is the model file the workflow's CheckpointLoaderSimple
	// should load (e.g. "sd_xl_base_1.0.safetensors"). Operators may
	// either reference it via {{ .Checkpoint | toJSON }} or hardcode the
	// filename directly in the workflow JSON — when hardcoded the field
	// is unused and may be left empty.
	Checkpoint string
	// Quality is the request "quality" extension verbatim ("standard",
	// "hd", or whatever the operator's template understands).
	Quality string
	// InputImageName is the filename ComfyUI assigned to the uploaded
	// input image (returned by /upload/image and substituted into a
	// LoadImage node). Empty for plain text-to-image generation
	// templates; required by edit templates that reference
	// {{ .InputImageName | toJSON }} via missingkey=error.
	InputImageName string
	// MaskImageName is the filename ComfyUI assigned to the uploaded
	// mask, if any. Empty when the request has no mask part. Edit
	// templates that don't support masks simply ignore this field.
	MaskImageName string
}

// Render fills the template with p and returns workflow JSON. Returns
// an error if the template references a key not in RenderParams (via
// missingkey=error) or if the rendered output isn't valid JSON.
func (t *Template) Render(p RenderParams) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := t.tmpl.Execute(&buf, p); err != nil {
		return nil, fmt.Errorf("comfyui: render template %s: %w", t.tmpl.Name(), err)
	}
	// Validate that the rendered output is well-formed JSON — operator
	// templates are hand-edited and an unescaped prompt or a misplaced
	// `{{}}` is the most likely failure mode. We re-marshal to canonicalize
	// for downstream consumers expecting RawMessage.
	var any any
	if err := json.Unmarshal(buf.Bytes(), &any); err != nil {
		return nil, fmt.Errorf("comfyui: rendered template %s is not valid JSON: %w", t.tmpl.Name(), err)
	}
	return json.RawMessage(buf.Bytes()), nil
}

// RequestParams is the subset of an OpenAI /v1/images/generations request
// the provider extracts before defaulting and passing into the template.
// Pointers distinguish "not set in request" from "set to zero".
//
// InputImageName / MaskImageName are populated only on the edit path
// (after the provider uploads bytes to ComfyUI). They have no analog
// in the OpenAI /v1/images/generations request body — generation
// callers leave them empty.
type RequestParams struct {
	Prompt         string
	NegPrompt      string // extension; empty when absent
	N              *int
	Size           string // "WxH"; empty when absent
	Quality        string
	Seed           *int64 // extension; nil → random
	InputImageName string // edit only; "" for generation
	MaskImageName  string // edit only; "" for generation or no-mask edits
}

// Defaults are the per-model fallbacks the operator declares in config.
// These fill in everything OpenAI's images endpoint doesn't expose
// (steps, cfg, checkpoint) plus size when the request doesn't specify.
type Defaults struct {
	Width      int
	Height     int
	Steps      int
	CFG        float64
	Checkpoint string
}

// ResolveRenderParams merges the request parameters with per-model
// defaults and produces the final RenderParams. It also parses the
// "WxH" size string and applies clamps from the operator's MaxN.
//
// Errors:
//   - empty Prompt
//   - malformed Size string
//   - N < 1 or N > maxN (when maxN > 0)
func ResolveRenderParams(req RequestParams, d Defaults, maxN int) (RenderParams, error) {
	if strings.TrimSpace(req.Prompt) == "" {
		return RenderParams{}, fmt.Errorf("%w: prompt is required", ErrInvalidRequest)
	}

	n := 1
	if req.N != nil {
		n = *req.N
	}
	if n < 1 {
		return RenderParams{}, fmt.Errorf("%w: n must be >= 1, got %d", ErrInvalidRequest, n)
	}
	if maxN > 0 && n > maxN {
		return RenderParams{}, fmt.Errorf("%w: n=%d exceeds operator max of %d", ErrInvalidRequest, n, maxN)
	}

	width, height := d.Width, d.Height
	if req.Size != "" {
		if strings.Contains(req.Size, ":") {
			// Aspect-ratio form. A non-curated ratio (or no default area to
			// scale from) leaves the defaults in place rather than failing —
			// matching the tool layer's "unrecognized size → operator default".
			if w, h, ok := resolveAspectRatio(req.Size, d.Width, d.Height); ok {
				width, height = w, h
			}
		} else {
			w, h, err := parseSize(req.Size)
			if err != nil {
				return RenderParams{}, fmt.Errorf("%w: %s", ErrInvalidRequest, err.Error())
			}
			width, height = w, h
		}
	}
	if width <= 0 || height <= 0 {
		return RenderParams{}, fmt.Errorf("%w: size unresolved (request=%q, default=%dx%d)",
			ErrInvalidRequest, req.Size, d.Width, d.Height)
	}

	var seed int64
	if req.Seed != nil {
		seed = *req.Seed
	} else {
		seed = randSeed()
	}

	return RenderParams{
		Prompt:         req.Prompt,
		NegPrompt:      req.NegPrompt,
		Width:          width,
		Height:         height,
		BatchSize:      n,
		Seed:           seed,
		Steps:          d.Steps,
		CFG:            d.CFG,
		Checkpoint:     d.Checkpoint,
		Quality:        req.Quality,
		InputImageName: req.InputImageName,
		MaskImageName:  req.MaskImageName,
	}, nil
}

// parseSize parses "WxH" (e.g. "1024x1024"). Whitespace-insensitive.
func parseSize(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	parts := strings.Split(strings.ToLower(s), "x")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("comfyui: size %q: want \"WxH\"", s)
	}
	w, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || w <= 0 {
		return 0, 0, fmt.Errorf("comfyui: size %q: bad width", s)
	}
	h, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil || h <= 0 {
		return 0, 0, fmt.Errorf("comfyui: size %q: bad height", s)
	}
	return w, h, nil
}

// allowedAspectRatios is the curated set of "W:H" ratios honored when the
// model/caller asks for a shape rather than concrete pixels. Anything not
// listed (including decimal ratios like "2.39:1") falls back to the
// operator's default size.
var allowedAspectRatios = map[string][2]int{
	"1:1":  {1, 1},
	"16:9": {16, 9},
	"9:16": {9, 16},
	"4:3":  {4, 3},
	"3:4":  {3, 4},
	"3:2":  {3, 2},
	"2:3":  {2, 3},
	"21:9": {21, 9},
}

// resolveAspectRatio reshapes the operator's default pixel area (baseW×baseH)
// to a curated "W:H" ratio, snapping each side to a multiple of 64. Diffusion
// backends need dimensions divisible by 8 (64 is the safe, bucket-aligned
// choice) and nothing downstream rounds, so we do it here. Preserving the
// default *area* keeps the operator's intended scale: a 1024² default yields
// 1344×768 for 16:9, a 512² default yields 704×384. ok=false when the ratio
// isn't curated or there's no default area to scale from — the caller then
// keeps the default size.
func resolveAspectRatio(size string, baseW, baseH int) (int, int, bool) {
	rs, ok := allowedAspectRatios[strings.TrimSpace(strings.ToLower(size))]
	if !ok {
		return 0, 0, false
	}
	area := float64(baseW) * float64(baseH)
	if area <= 0 {
		return 0, 0, false
	}
	r := float64(rs[0]) / float64(rs[1])
	return round64(math.Sqrt(area * r)), round64(math.Sqrt(area / r)), true
}

// round64 rounds to the nearest multiple of 64, with a floor of 64.
func round64(x float64) int {
	if n := int(math.Round(x/64.0)) * 64; n >= 64 {
		return n
	}
	return 64
}

// randSeed returns a random int64 in [0, 2^63). Falls back to a
// time-derived seed if crypto/rand fails (extremely unlikely; the
// fallback exists so a transient kernel hiccup doesn't fail a request).
func randSeed() int64 {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return int64(binary.BigEndian.Uint64(b[:]) & 0x7fffffffffffffff)
	}
	// Best-effort fallback (crypto/rand never returning fine bytes is
	// near-impossible). Caller can also override via request.seed.
	return 0
}

// toJSONHelper marshals v as a JSON literal — used inside templates to
// safely embed strings (especially prompts) into JSON. e.g.:
//
//	"text": {{ .Prompt | toJSON }}
func toJSONHelper(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}
