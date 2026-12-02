/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package imageedit

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

type fakeProvider struct {
	editResp []byte
	editErr  error
	gotImage []byte
	gotMask  []byte
}

func (f *fakeProvider) ImageGeneration(_ context.Context, _ []byte) ([]byte, error) {
	return nil, nil
}
func (f *fakeProvider) ImageEdit(_ context.Context, req llm.ImageEditRequest) ([]byte, error) {
	f.gotImage = req.Image
	f.gotMask = req.Mask
	return f.editResp, f.editErr
}
func (f *fakeProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return nil, nil
}

// srcImage is the base64 of an arbitrary "source image" the model passes in.
var srcImage = base64.StdEncoding.EncodeToString([]byte("source-image-bytes"))

const outB64 = "ZWRpdGVkLWltYWdlLW91dHB1dA=="

func newTool(buf *bytes.Buffer) *Tool {
	return New(Config{Logger: slog.New(slog.NewTextHandler(buf, nil))})
}

func TestExecuteImage_EditHappyPath(t *testing.T) {
	var logs bytes.Buffer
	tool := newTool(&logs)
	prov := &fakeProvider{editResp: []byte(`{"data":[{"b64_json":"` + outB64 + `"}]}`)}
	deps := tools.ImageToolDeps{Provider: prov, ImageModel: "flux2", MaxN: 4, BudgetRemaining: 4}

	args, _ := json.Marshal(map[string]any{"prompt": "add a hat", "image": "data:image/png;base64," + srcImage})
	content, eff, imgs, _, err := tool.ExecuteImage(context.Background(), args, deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 1 || imgs[0].B64 != outB64 {
		t.Fatalf("images = %+v", imgs)
	}
	if string(prov.gotImage) != "source-image-bytes" {
		t.Errorf("provider received decoded image = %q (data-URL prefix not stripped?)", prov.gotImage)
	}
	var m struct {
		Type    string   `json:"type"`
		Result  string   `json:"result"`
		Results []string `json:"results"`
	}
	if err := json.Unmarshal(eff.CallItem, &m); err != nil {
		t.Fatalf("marker unmarshal: %v", err)
	}
	if m.Type != prototools.MarkerTypeImageEditCall || m.Result != outB64 || len(m.Results) != 1 || m.Results[0] != outB64 {
		t.Errorf("marker = %+v", m)
	}
	_ = content
	if strings.Contains(logs.String(), outB64) || strings.Contains(logs.String(), srcImage) {
		t.Errorf("base64 leaked into logs: %s", logs.String())
	}
}

func TestExecuteImage_MissingImage_NoSource(t *testing.T) {
	// No `image` arg AND no conversation source → graceful "nothing to edit".
	tool := newTool(&bytes.Buffer{})
	deps := tools.ImageToolDeps{Provider: &fakeProvider{}, ImageModel: "flux2", BudgetRemaining: 4}
	content, _, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x"}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 0 || !strings.Contains(content, "no image to edit") {
		t.Errorf("content = %q, imgs = %d", content, len(imgs))
	}
}

func TestExecuteImage_FallsBackToSourceImage(t *testing.T) {
	// The model omits `image` (the normal cross-turn / multi-step case);
	// the tool edits deps.SourceImage (the latest conversation image).
	var logs bytes.Buffer
	tool := newTool(&logs)
	prov := &fakeProvider{editResp: []byte(`{"data":[{"b64_json":"` + outB64 + `"}]}`)}
	deps := tools.ImageToolDeps{
		Provider:        prov,
		ImageModel:      "flux2",
		BudgetRemaining: 4,
		SourceImage:     "data:image/png;base64," + srcImage,
	}
	content, _, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"add a blue hat"}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 1 || imgs[0].B64 != outB64 {
		t.Fatalf("images = %+v", imgs)
	}
	if string(prov.gotImage) != "source-image-bytes" {
		t.Errorf("provider received %q, want the decoded SourceImage", prov.gotImage)
	}
	_ = content
}

func TestExecuteImage_BadBase64(t *testing.T) {
	tool := newTool(&bytes.Buffer{})
	deps := tools.ImageToolDeps{Provider: &fakeProvider{}, ImageModel: "flux2", BudgetRemaining: 4}
	content, _, imgs, _, err := tool.ExecuteImage(context.Background(), json.RawMessage(`{"prompt":"x","image":"!!!not-base64!!!"}`), deps)
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if len(imgs) != 0 || !strings.Contains(content, "base64") {
		t.Errorf("content = %q", content)
	}
}
