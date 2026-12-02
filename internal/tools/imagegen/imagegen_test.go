/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package imagegen

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

type fakeProvider struct {
	genResp []byte
	genErr  error
	gotReq  []byte // the request body the tool dispatched
}

func (f *fakeProvider) ImageGeneration(_ context.Context, req []byte) ([]byte, error) {
	f.gotReq = append([]byte(nil), req...)
	return f.genResp, f.genErr
}
func (f *fakeProvider) ImageEdit(_ context.Context, _ llm.ImageEditRequest) ([]byte, error) {
	return nil, nil
}
func (f *fakeProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return nil, nil
}

const realB64 = "aGVsbG8taW1hZ2UtYnl0ZXM="

func newTool(buf *bytes.Buffer) *Tool {
	return New(Config{Logger: slog.New(slog.NewTextHandler(buf, nil))})
}

func markerResult(t *testing.T, eff prototools.ToolEffect) (status, result string) {
	t.Helper()
	var m struct {
		Type    string   `json:"type"`
		Status  string   `json:"status"`
		Result  string   `json:"result"`
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(eff.CallItem, &m); err != nil {
		t.Fatalf("marker unmarshal: %v (%s)", err, eff.CallItem)
	}
	if m.Type != prototools.MarkerTypeImageGenerationCall {
		t.Errorf("marker type = %q", m.Type)
	}
	return m.Status, m.Result
}

// TestDefinition_ParametersValidJSON guards the tool's JSON-Schema string. It
// must parse as valid JSON (an escaping typo in the raw-string literal would
// break the rewrite that offers the tool to the model), and the prompt example
// must use double quotes — single-quoted example values nudge some models into
// emitting {'prompt': '...'} Python-dict arguments that then fail
// json.Unmarshal at dispatch.
func TestDefinition_ParametersValidJSON(t *testing.T) {
	var buf bytes.Buffer
	def := newTool(&buf).Definition()

	var schema map[string]any
	if err := json.Unmarshal(def.Parameters, &schema); err != nil {
		t.Fatalf("Definition().Parameters is not valid JSON: %v", err)
	}

	props, _ := schema["properties"].(map[string]any)
	prompt, _ := props["prompt"].(map[string]any)
	desc, _ := prompt["description"].(string)
	if !strings.Contains(desc, `"A cyberpunk street vendor`) {
		t.Errorf("prompt example should use double quotes, got: %q", desc)
	}
}

func TestExecuteImage_HappyPath(t *testing.T) {
	var logs bytes.Buffer
	tool := newTool(&logs)
	prov := &fakeProvider{genResp: []byte(`{"created":1,"data":[{"b64_json":"` + realB64 + `"}]}`)}
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}

	content, eff, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"a cat"}`), deps)
	if err != nil {
		t.Fatalf("ExecuteImage err: %v", err)
	}
	if len(imgs) != 1 || imgs[0].B64 != realB64 {
		t.Fatalf("images = %+v", imgs)
	}
	if !strings.Contains(content, "completed") {
		t.Errorf("content = %q", content)
	}
	status, result := markerResult(t, eff)
	if status != prototools.MarkerStatusCompleted {
		t.Errorf("marker status = %q", status)
	}
	if result != realB64 {
		t.Errorf("marker result = %q, want the b64", result)
	}
	// Privacy invariant: the base64 image must never reach logs.
	if strings.Contains(logs.String(), realB64) {
		t.Errorf("base64 leaked into logs: %s", logs.String())
	}
	// And the model-facing status string must not be the raw image either.
	if strings.Contains(content, realB64) {
		t.Errorf("base64 leaked into model-facing content: %s", content)
	}
}

func TestExecuteImage_BudgetExhausted(t *testing.T) {
	var logs bytes.Buffer
	tool := newTool(&logs)
	prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"x"}]}`)}
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 0}

	content, eff, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"a cat"}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 0 {
		t.Errorf("expected no images on exhausted budget, got %d", len(imgs))
	}
	if !strings.Contains(content, "budget exhausted") {
		t.Errorf("content = %q, want budget-exhausted error", content)
	}
	if status, _ := markerResult(t, eff); status != prototools.MarkerStatusFailed {
		t.Errorf("marker status = %q, want failed", status)
	}
}

func TestExecuteImage_ProviderError(t *testing.T) {
	var logs bytes.Buffer
	tool := newTool(&logs)
	prov := &fakeProvider{genErr: context.DeadlineExceeded}
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}

	content, eff, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"a cat"}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 0 {
		t.Errorf("expected no images on provider error")
	}
	if !strings.Contains(content, "image generation failed") {
		t.Errorf("content = %q", content)
	}
	if status, _ := markerResult(t, eff); status != prototools.MarkerStatusFailed {
		t.Errorf("marker status = %q, want failed", status)
	}
}

func TestExecuteImage_BadArgs(t *testing.T) {
	var logs bytes.Buffer
	tool := newTool(&logs)
	deps := tools.ImageToolDeps{Provider: &fakeProvider{}, ImageModel: "sdxl-base", BudgetRemaining: 4}

	content, _, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":""}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 0 {
		t.Errorf("expected no images on bad args")
	}
	if !strings.Contains(content, "prompt") {
		t.Errorf("content = %q, want prompt error", content)
	}
}

func TestExecuteImage_ForwardsSizeAndQuality(t *testing.T) {
	prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)}
	tool := newTool(&bytes.Buffer{})
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}

	_, _, _, _, err := tool.ExecuteImage(context.Background(),
		json.RawMessage(`{"prompt":"a corgi","size":"768x512","quality":"high","n":2}`), deps)
	if err != nil {
		t.Fatalf("ExecuteImage err: %v", err)
	}
	var sent map[string]any
	if err := json.Unmarshal(prov.gotReq, &sent); err != nil {
		t.Fatalf("dispatched body not JSON: %v\n%s", err, prov.gotReq)
	}
	if sent["model"] != "sdxl-base" {
		t.Errorf("model = %v, want sdxl-base", sent["model"])
	}
	if sent["size"] != "768x512" {
		t.Errorf("size = %v, want 768x512 (must be forwarded to the provider)", sent["size"])
	}
	if sent["quality"] != "high" {
		t.Errorf("quality = %v, want high", sent["quality"])
	}
	if got, _ := sent["n"].(float64); int(got) != 2 {
		t.Errorf("n = %v, want 2", sent["n"])
	}
}

func TestExecuteImage_OmitsSizeWhenModelDoesNot(t *testing.T) {
	// When the model omits size, the tool sends no size key — the
	// provider's per-model default then applies. (This is the common
	// case: models frequently don't specify a size.)
	prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)}
	tool := newTool(&bytes.Buffer{})
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}

	if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"a corgi"}`), deps); err != nil {
		t.Fatalf("ExecuteImage err: %v", err)
	}
	var sent map[string]any
	if err := json.Unmarshal(prov.gotReq, &sent); err != nil {
		t.Fatal(err)
	}
	if _, ok := sent["size"]; ok {
		t.Errorf("size should be absent when the model omits it, got %v", sent["size"])
	}
}

func TestExecuteImage_DefaultSizeAndQuality(t *testing.T) {
	realResp := []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)

	t.Run("default fills omitted size/quality", func(t *testing.T) {
		prov := &fakeProvider{genResp: realResp}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{
			Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4,
			DefaultSize: "2048x2048", MaxSize: "2048x2048",
			DefaultQuality: "medium", MaxQuality: "high",
		}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x"}`), deps); err != nil {
			t.Fatalf("ExecuteImage err: %v", err)
		}
		var sent map[string]any
		_ = json.Unmarshal(prov.gotReq, &sent)
		if sent["size"] != "2048x2048" {
			t.Errorf("size = %v, want 2048x2048 (default filled)", sent["size"])
		}
		if sent["quality"] != "medium" {
			t.Errorf("quality = %v, want medium (default filled)", sent["quality"])
		}
	})

	t.Run("model cannot request below the operator's default", func(t *testing.T) {
		// default_size is a floor, not merely a fill-in for an omitted value:
		// on a tiered backend the smaller image isn't renderable, and billing
		// the model's ask while delivering the operator's tier is a mispricing.
		prov := &fakeProvider{genResp: realResp}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{
			Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4,
			DefaultSize: "2048x2048", MaxSize: "2048x2048",
		}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"512x512"}`), deps); err != nil {
			t.Fatalf("ExecuteImage err: %v", err)
		}
		var sent map[string]any
		_ = json.Unmarshal(prov.gotReq, &sent)
		if sent["size"] != "2048x2048" {
			t.Errorf("size = %v, want 2048x2048 (floored up to the operator default)", sent["size"])
		}
	})

	t.Run("model's explicit size is honored between default and cap", func(t *testing.T) {
		prov := &fakeProvider{genResp: realResp}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{
			Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4,
			DefaultSize: "1024x1024", MaxSize: "2048x2048",
		}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"1536x1536"}`), deps); err != nil {
			t.Fatalf("ExecuteImage err: %v", err)
		}
		var sent map[string]any
		_ = json.Unmarshal(prov.gotReq, &sent)
		if sent["size"] != "1536x1536" {
			t.Errorf("size = %v, want 1536x1536 (within [default, cap])", sent["size"])
		}
	})

	t.Run("under-sized ratio is floored by area, keeping its aspect", func(t *testing.T) {
		prov := &fakeProvider{genResp: realResp}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{
			Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4,
			DefaultSize: "1024x1024", MaxSize: "2048x2048",
		}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"16:9"}`), deps); err != nil {
			t.Fatalf("ExecuteImage err: %v", err)
		}
		var sent map[string]any
		_ = json.Unmarshal(prov.gotReq, &sent)
		if sent["size"] != "1344x768" {
			t.Errorf("size = %v, want 1344x768 (16:9 at the default's area, 64-aligned)", sent["size"])
		}
	})

	t.Run("over-cap request still clamps to max", func(t *testing.T) {
		prov := &fakeProvider{genResp: realResp}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{
			Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4,
			DefaultSize: "2048x2048", MaxSize: "1024x1024",
		}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"4096x4096"}`), deps); err != nil {
			t.Fatalf("ExecuteImage err: %v", err)
		}
		var sent map[string]any
		_ = json.Unmarshal(prov.gotReq, &sent)
		if sent["size"] != "1024x1024" {
			t.Errorf("size = %v, want 1024x1024 (clamped to max)", sent["size"])
		}
	})
}

func TestExecuteImage_NormalizesLooseSize(t *testing.T) {
	// "1024/1024" (W/H) is normalized to canonical "1024x1024"; "2K" maps to
	// a 2048² square; genuinely unrecognized sizes are dropped so the
	// operator default applies instead of failing the backend parser.
	t.Run("slash form normalized", func(t *testing.T) {
		prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"1024/1024"}`), deps); err != nil {
			t.Fatal(err)
		}
		var sent map[string]any
		if err := json.Unmarshal(prov.gotReq, &sent); err != nil {
			t.Fatal(err)
		}
		if sent["size"] != "1024x1024" {
			t.Errorf("size = %v, want normalized 1024x1024", sent["size"])
		}
	})
	t.Run("k shorthand mapped to square", func(t *testing.T) {
		prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"2K"}`), deps); err != nil {
			t.Fatal(err)
		}
		var sent map[string]any
		if err := json.Unmarshal(prov.gotReq, &sent); err != nil {
			t.Fatal(err)
		}
		if sent["size"] != "2048x2048" {
			t.Errorf("size = %v, want 2048x2048 (2K → square)", sent["size"])
		}
	})
	t.Run("unrecognized dropped", func(t *testing.T) {
		prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"` + realB64 + `"}]}`)}
		tool := newTool(&bytes.Buffer{})
		deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}
		if _, _, _, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","size":"ginormous"}`), deps); err != nil {
			t.Fatal(err)
		}
		var sent map[string]any
		if err := json.Unmarshal(prov.gotReq, &sent); err != nil {
			t.Fatal(err)
		}
		if _, ok := sent["size"]; ok {
			t.Errorf("unrecognized size should be dropped, got %v", sent["size"])
		}
	})
}

func TestExecuteImage_MultipleImages(t *testing.T) {
	// A single tool call producing n>1 images: the marker carries ALL of
	// them in `results` (so clients render every image), and all are
	// returned as attachments for model feed-back.
	prov := &fakeProvider{genResp: []byte(`{"data":[{"b64_json":"AAA"},{"b64_json":"BBB"},{"b64_json":"CCC"}]}`)}
	tool := newTool(&bytes.Buffer{})
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "sdxl-base", MaxN: 4, BudgetRemaining: 4}

	_, eff, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"three cats","n":3}`), deps)
	if err != nil {
		t.Fatalf("ExecuteImage err: %v", err)
	}
	if len(imgs) != 3 {
		t.Fatalf("attachments = %d, want 3 (all fed back to the model)", len(imgs))
	}
	var m struct {
		Result  string   `json:"result"`
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(eff.CallItem, &m); err != nil {
		t.Fatalf("marker unmarshal: %v", err)
	}
	if m.Result != "AAA" {
		t.Errorf("result = %q, want first image AAA", m.Result)
	}
	if len(m.Results) != 3 || m.Results[0] != "AAA" || m.Results[2] != "CCC" {
		t.Errorf("results = %v, want all three", m.Results)
	}
}
