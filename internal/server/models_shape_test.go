/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
)

// newServerWithModelConfig builds a node serving one fully-declared model.
// newServerWithPricedModels can't express the context / source block, and those
// are exactly the fields /v1/models now carries.
func newServerWithModelConfig(t *testing.T, id string, mc config.ModelConfig) *Server {
	t.Helper()
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:  1,
			OwnerAddr:   "OWNER",
			SigningAddr: "SIGNING",
			Oracle:      config.OracleConfig{Source: "coingecko"},
			Models:      map[string]config.ModelConfig{id: mc},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	return New(cfg, log, &fakeProvider{}, emptyKS)
}

// fullModelID is deliberately NOT the source repo: with the two equal, a
// builder returning `HuggingFaceID: d.ID` would satisfy every assertion and
// neither the scheme strip nor the revision drop would be pinned.
const fullModelID = "gemma-5.2-q8"

func fullModelConfig() config.ModelConfig {
	return config.ModelConfig{
		Pricing: &config.ModelPricing{InputRate: config.Rate(0.1), OutputRate: config.Rate(0.4)},
		Context: &config.ModelContextConfig{
			ContextWindow:    131072,
			MaxOutputTokens:  32768,
			InputModalities:  []string{"text", "image"},
			OutputModalities: []string{"text"},
			ToolUse:          new(true),
		},
		Source: "hf:google/gemma-5.2@abc123",
	}
}

// The node's /v1/models used to carry only OpenAI's four official fields, which
// hold no context window, price, or capability signal — so a client had to
// probe /v1/zs/details (or guess) for the one number it needs to size a
// request. Asserted as decoded VALUES: an entry carrying `context_length: 0` is
// the bug this closes.
func TestListModels_CarriesCapabilityAndPricing(t *testing.T) {
	srv := newServerWithModelConfig(t, fullModelID, fullModelConfig())

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}

	var body inject.OpenAIModelList
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.Data) != 1 {
		t.Fatalf("data = %+v, want 1 entry", body.Data)
	}
	got := body.Data[0]

	if got.ID != fullModelID || got.Object != "model" || got.OwnedBy != "operator" || got.Created == 0 {
		t.Errorf("official fields = %+v", got)
	}
	if got.ContextLength != 131072 {
		t.Errorf("context_length = %d, want 131072", got.ContextLength)
	}
	if got.TopProvider == nil || got.TopProvider.MaxCompletionTokens != 32768 {
		t.Errorf("top_provider = %+v, want max_completion_tokens 32768", got.TopProvider)
	}
	if got.Pricing == nil || got.Pricing.Prompt != "0.0000001" || got.Pricing.Completion != "0.0000004" {
		t.Errorf("pricing = %+v, want prompt 0.0000001 / completion 0.0000004", got.Pricing)
	}
	if got.ToolUse == nil || !*got.ToolUse {
		t.Errorf("tool_use = %v, want true", got.ToolUse)
	}
	// The scheme is stripped and the @revision dropped — neither of which the
	// model id could have supplied, since it is not the repo name.
	if got.HuggingFaceID != "google/gemma-5.2" {
		t.Errorf("hugging_face_id = %q, want google/gemma-5.2", got.HuggingFaceID)
	}
	if got.Architecture == nil || len(got.Architecture.InputModalities) != 2 {
		t.Errorf("architecture = %+v", got.Architecture)
	}
}

// /v1/models and /v1/zs/details are built from the same advertisedModels entry,
// so a client must not be able to read different terms off the two. Comparing
// the numbers that cost money is the point; a spot check of ids would not
// notice a builder reading the wrong rate.
func TestListModels_AgreesWithDetails(t *testing.T) {
	srv := newServerWithModelConfig(t, fullModelID, fullModelConfig())

	modelsReq := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	modelsW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(modelsW, modelsReq)
	var models inject.OpenAIModelList
	if err := json.Unmarshal(modelsW.Body.Bytes(), &models); err != nil {
		t.Fatalf("decode /v1/models: %v", err)
	}

	detailsReq := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	detailsW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(detailsW, detailsReq)
	if detailsW.Code != http.StatusOK {
		t.Fatalf("/v1/zs/details status = %d, body %s", detailsW.Code, detailsW.Body.String())
	}
	var details inject.OperatorDetails
	if err := json.Unmarshal(detailsW.Body.Bytes(), &details); err != nil {
		t.Fatalf("decode /v1/zs/details: %v", err)
	}

	if len(models.Data) != 1 || len(details.Models) != 1 {
		t.Fatalf("models = %d, details = %d, want 1 each", len(models.Data), len(details.Models))
	}
	m, d := models.Data[0], details.Models[0]

	// Guard against a vacuous agreement: with every value zero on both sides
	// each comparison below holds no matter what the builder does.
	if d.InputRateUSDPer1M == 0 || d.OutputRateUSDPer1M == 0 || d.ContextWindow == 0 || d.MaxOutputTokens == 0 {
		t.Fatalf("details carries no declared values to compare against: %+v", d)
	}

	// Fatal, not Errorf: the comparisons below dereference these, and a
	// regression that drops a field would crash the whole package binary rather
	// than report the field — taking every later test in the package with it.
	if m.TopProvider == nil || m.Pricing == nil {
		t.Fatalf("/v1/models entry lost its rich fields: %+v", m)
	}

	if m.ID != d.ID {
		t.Errorf("id: models %q, details %q", m.ID, d.ID)
	}
	if m.ContextLength != d.ContextWindow {
		t.Errorf("context: models %d, details %d", m.ContextLength, d.ContextWindow)
	}
	if m.TopProvider.MaxCompletionTokens != d.MaxOutputTokens {
		t.Errorf("max output: models %d, details %d", m.TopProvider.MaxCompletionTokens, d.MaxOutputTokens)
	}
	// details is USD per 1M, models is USD per token — the conversion is the
	// whole reason this can silently disagree.
	if want := usdPerTokenForTest(d.InputRateUSDPer1M); m.Pricing.Prompt != want {
		t.Errorf("prompt: models %q, details %v ⇒ %q", m.Pricing.Prompt, d.InputRateUSDPer1M, want)
	}
	if want := usdPerTokenForTest(d.OutputRateUSDPer1M); m.Pricing.Completion != want {
		t.Errorf("completion: models %q, details %v ⇒ %q", m.Pricing.Completion, d.OutputRateUSDPer1M, want)
	}
}

// usdPerTokenForTest is the expected conversion, written independently of the
// builder's own implementation so the assertion above cannot agree with a bug
// by sharing it.
func usdPerTokenForTest(usdPer1M float64) string {
	switch usdPer1M {
	case 0.1:
		return "0.0000001"
	case 0.4:
		return "0.0000004"
	}
	return "0"
}

// The node is where a per-image-billed model actually exists, and where the
// carve-out's premise lives: the model declares BOTH an `image:` block and a
// `pricing:` block, and ResolveModelPricing returns the explicit block before it
// ever reaches its tokenless branch. So the token rates are real, non-zero, and
// entirely inert — the request is billed off `image_rate_micro_usdc`. Publishing
// them would put per-token prices on an `output_modalities:["image"]` entry on
// an unauthenticated public GET.
//
// Proto's own test covers the builder; this one covers the seam, which is the
// half that can go wrong here. Without it, replacing the guard with `if true`
// leaves the whole node suite green.
func TestListModels_ImageRouteModelPublishesNoPricing(t *testing.T) {
	srv := imageModelsServer(t)

	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", w.Code, w.Body.String())
	}
	var body inject.OpenAIModelList
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}

	var image, chat *inject.OpenAIModel
	for i, m := range body.Data {
		if m.ID == "sdxl-image" {
			image = &body.Data[i]
		}
		if m.ID == "gpt-text" {
			chat = &body.Data[i]
		}
	}
	if image == nil || chat == nil {
		t.Fatalf("data = %+v, want both sdxl-image and gpt-text", body.Data)
	}
	if image.Pricing != nil {
		t.Errorf("sdxl-image published %+v — it is billed per image, not per token", image.Pricing)
	}
	// The guard must not swallow an ordinary chat model's price, or "omit
	// pricing everywhere" would pass.
	if chat.Pricing == nil || chat.Pricing.Prompt == "" {
		t.Errorf("gpt-text pricing = %+v, want its token rates published", chat.Pricing)
	}
}

// The get endpoint must emit the same entry as the list — same builder, same
// source — so compare the raw bytes rather than a few fields.
func TestGetModel_ByteIdenticalToListEntry(t *testing.T) {
	srv := newServerWithModelConfig(t, fullModelID, fullModelConfig())

	listReq := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	listW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(listW, listReq)
	var list struct {
		Data []json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(listW.Body.Bytes(), &list); err != nil {
		t.Fatalf("decode list: %v", err)
	}
	if len(list.Data) != 1 {
		t.Fatalf("data = %v, want 1 entry", list.Data)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/v1/models/"+fullModelID, nil)
	getW := httptest.NewRecorder()
	srv.Handler().ServeHTTP(getW, getReq)
	if getW.Code != http.StatusOK {
		t.Fatalf("get status = %d, body %s", getW.Code, getW.Body.String())
	}
	if getW.Body.String() != string(list.Data[0]) {
		t.Errorf("get =\n %s\nlist entry =\n %s", getW.Body.String(), list.Data[0])
	}
}
