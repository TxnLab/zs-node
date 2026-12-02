/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import "testing"

func TestClassifyModelsFromBody(t *testing.T) {
	body := []byte(`{"data":[
		{"id":"grok-4","output_modalities":["text"]},
		{"id":"grok-2-image-1212","image_price":700000000,"output_modalities":["image"]},
		{"id":"grok-imagine-image","output_modalities":["image"]},
		{"id":"grok-imagine-video","output_modalities":["video"]},
		{"id":"grok-vision","input_modalities":["text","image"],"output_modalities":["text"]}
	]}`)
	got := classifyModelsFromBody(body)

	// grok-4: chat (text output) — absent from the map.
	if _, ok := got["grok-4"]; ok {
		t.Error("grok-4 (text output) should not be classified")
	}
	// grok-vision: chat (image INPUT, text OUTPUT) — not an image-gen model.
	if _, ok := got["grok-vision"]; ok {
		t.Error("grok-vision (image input, text output) should not be an image model")
	}
	// grok-2-image: image with a known cost (7e8 / 1e10 = 0.07).
	if c := got["grok-2-image-1212"]; !c.isImage || c.imageCostUSD != 0.07 {
		t.Errorf("grok-2-image = %+v, want image at 0.07", c)
	}
	// grok-imagine-image: image with unknown cost (image output, no image_price).
	if c := got["grok-imagine-image"]; !c.isImage || c.imageCostUSD != 0 {
		t.Errorf("grok-imagine-image = %+v, want image at unknown (0) cost", c)
	}
	// grok-imagine-video: unsupported (video output).
	if c := got["grok-imagine-video"]; !c.unsupported || c.outputKind != "video" {
		t.Errorf("grok-imagine-video = %+v, want unsupported video", c)
	}
}

// TestClassifyModelsFromBody_OpenRouterShape pins the two things that made this
// classifier inert against OpenRouter: modalities live under "architecture", not
// at the top level, and OpenRouter declares its image models as image+text
// rather than xAI's pure ["image"]. Bodies are trimmed copies of the live
// https://openrouter.ai/api/v1/models payload.
func TestClassifyModelsFromBody_OpenRouterShape(t *testing.T) {
	body := []byte(`{"data":[
		{"id":"google/gemini-3.7-flash","architecture":{"input_modalities":["text","image","video"],"output_modalities":["text"]}},
		{"id":"google/gemini-3-pro-image","architecture":{"input_modalities":["text","image"],"output_modalities":["image","text"]}},
		{"id":"openai/gpt-5-image","architecture":{"input_modalities":["text","image"],"output_modalities":["image","text"]}},
		{"id":"openai/gpt-audio","architecture":{"input_modalities":["text","audio"],"output_modalities":["text","audio"]}}
	]}`)
	got := classifyModelsFromBody(body)

	// A plain chat model stays a chat model — absent from the map.
	if _, ok := got["google/gemini-3.7-flash"]; ok {
		t.Error("gemini-3.7-flash (nested text output) should not be classified")
	}
	// image+text is an image model: the node has no chat route that can deliver
	// an image, so the dedicated image route is the only one that can serve it.
	for _, id := range []string{"google/gemini-3-pro-image", "openai/gpt-5-image"} {
		if c := got[id]; !c.isImage {
			t.Errorf("%s = %+v, want image (nested image+text output)", id, c)
		}
	}
	// text+audio still emits text, so it is servable on the chat route and must
	// NOT be marked unsupported — only a model with no text and no image output is.
	if _, ok := got["openai/gpt-audio"]; ok {
		t.Error("gpt-audio (text+audio output) should stay a chat model")
	}
}

// TestClassifyModelsFromBody_TopLevelModalitiesWin guards the fallback's
// direction: the nested object is consulted only when the top level is absent,
// so an upstream publishing both can never have the two disagree behind our back.
func TestClassifyModelsFromBody_TopLevelModalitiesWin(t *testing.T) {
	body := []byte(`{"data":[
		{"id":"both","output_modalities":["text"],"architecture":{"output_modalities":["image"]}}
	]}`)
	if c, ok := classifyModelsFromBody(body)["both"]; ok {
		t.Errorf("both = %+v, want chat: the top-level [text] must beat nested [image]", c)
	}
}

// TestClassifyModelsFromBody_Incompatible covers the two entry shapes the node
// can never serve regardless of modality. Both counts come from the live
// OpenRouter catalog: 60 `:batch` variants and 5 negative-priced meta-routers.
func TestClassifyModelsFromBody_Incompatible(t *testing.T) {
	body := []byte(`{"data":[
		{"id":"google/gemini-3.7-flash:batch","architecture":{"output_modalities":["text"]},"pricing":{"prompt":"0.000000375"}},
		{"id":"openrouter/auto","architecture":{"output_modalities":["text","image"]},"pricing":{"prompt":"-1"}},
		{"id":"openrouter/free","architecture":{"output_modalities":["text"]},"pricing":{"prompt":"0"}},
		{"id":"google/gemini-3.7-flash","architecture":{"output_modalities":["text"]},"pricing":{"prompt":"0.000000375"}}
	]}`)
	got := classifyModelsFromBody(body)

	if c := got["google/gemini-3.7-flash:batch"]; !c.incompatible || c.incompatibleReason == "" {
		t.Errorf(":batch = %+v, want incompatible with a reason", c)
	}
	// A negative price wins even though this entry also advertises image output:
	// there is no rate to sign onto a ticket, so it can't be served either way.
	if c := got["openrouter/auto"]; !c.incompatible {
		t.Errorf("openrouter/auto = %+v, want incompatible (price -1)", c)
	}
	// Zero is a legitimate free model, not a sentinel — must stay servable.
	if c, ok := got["openrouter/free"]; ok {
		t.Errorf("openrouter/free = %+v, want chat: price 0 is free, not unpriced", c)
	}
	// The un-suffixed twin of the :batch entry is untouched.
	if c, ok := got["google/gemini-3.7-flash"]; ok {
		t.Errorf("gemini-3.7-flash = %+v, want chat", c)
	}
}

// TestIncompatibleEntry_BatchIsAVariantSuffix pins the match as a variant
// suffix rather than a substring: OpenRouter model names legitimately contain
// words, and dropping every id containing "batch" would take real chat models.
func TestIncompatibleEntry_BatchIsAVariantSuffix(t *testing.T) {
	if _, bad := incompatibleEntry("moonshotai/kimi-k2.7-code:batch", nil); !bad {
		t.Error("a real :batch variant must be dropped")
	}
	for _, id := range []string{
		"vendor/batch-worker", "vendor/model-batch", "vendor/batch",
		// These are the cases that separate HasSuffix from Contains. The three
		// above contain no colon at all, so Contains(":batch") is false on them
		// too — they cannot tell the two implementations apart.
		"vendor/model:batchcompletions",
		"vendor/model:batch-preview",
	} {
		if _, bad := incompatibleEntry(id, nil); bad {
			t.Errorf("%q must NOT be dropped — ':batch' must be the TERMINAL variant, not a substring", id)
		}
	}
}

// TestIncompatibleEntry_ToleratesForeignPricingShapes guards the reason the
// pricing field is a json.RawMessage: a typed decode would fail the whole entry
// on a shape mismatch and silently drop the model from the catalog.
func TestIncompatibleEntry_ToleratesForeignPricingShapes(t *testing.T) {
	for _, pricing := range []string{
		`{"prompt":0.0000004}`, `{"prompt":null}`, `"flat"`, `[]`, `{}`,
		// A NON-NUMERIC quoted price. The `"flat"` case above fails the outer
		// unmarshal and never reaches the string arm of the coercion, so this
		// is the only input that exercises it.
		`{"prompt":"free"}`, `{"prompt":"n/a"}`,
	} {
		if _, bad := incompatibleEntry("vendor/m", []byte(pricing)); bad {
			t.Errorf("pricing %s must not mark the entry incompatible", pricing)
		}
	}
	// A numeric (unquoted) negative is still caught.
	if _, bad := incompatibleEntry("vendor/m", []byte(`{"prompt":-1}`)); !bad {
		t.Error("a numeric -1 price must be caught, not just the quoted form")
	}
	// ANY negative, not just the -1 sentinel currently observed. Pinning the
	// guard to the literal would let a future sentinel through unpriced, and a
	// negative rate can never be signed onto a ticket regardless of its value.
	for _, p := range []string{`{"prompt":-0.5}`, `{"prompt":"-2"}`} {
		if _, bad := incompatibleEntry("vendor/m", []byte(p)); !bad {
			t.Errorf("pricing %s must be caught: no negative rate is servable", p)
		}
	}
}

// TestClassifyModelsFromBody_ImagePriceWithoutModalities exercises the pricing
// half of the classification rule on its own. Every other image fixture also
// declares image output, so hasImage classifies them and this arm could be
// deleted whole without a test noticing.
func TestClassifyModelsFromBody_ImagePriceWithoutModalities(t *testing.T) {
	body := []byte(`{"data":[{"id":"grok-2-image","image_price":700000000}]}`)
	c, ok := classifyModelsFromBody(body)["grok-2-image"]
	if !ok || !c.isImage {
		t.Fatalf("grok-2-image = %+v, want an image model from image_price alone", c)
	}
	if c.imageCostUSD != 0.07 {
		t.Errorf("cost = %v, want 0.07 (700000000 / 1e10)", c.imageCostUSD)
	}
}

// TestClassifyModelsFromBody_ImagePriceOnATextModelStaysChat pins the asymmetry
// between the two arms: the modality arm deliberately dropped its !hasText
// requirement (OpenRouter ships image models as image+text), the PRICE arm
// deliberately kept it. Without this, both arms look interchangeable and a
// vision chat model whose entry carries an image price vanishes from the
// chat catalog.
func TestClassifyModelsFromBody_ImagePriceOnATextModelStaysChat(t *testing.T) {
	body := []byte(`{"data":[{"id":"m","image_price":700000000,"output_modalities":["text"]}]}`)
	if c, ok := classifyModelsFromBody(body)["m"]; ok {
		t.Errorf("m = %+v, want a chat model: it outputs TEXT, whatever it charges for images", c)
	}
}

// TestClassifyModelsFromBody_NegativeImagePriceIsUnknownCost: incompatibleEntry
// only screens pricing.prompt, so a negative image_price reaches here. It must
// read as "cost unknown" rather than becoming a negative rate.
func TestClassifyModelsFromBody_NegativeImagePriceIsUnknownCost(t *testing.T) {
	body := []byte(`{"data":[{"id":"m","image_price":-1,"output_modalities":["image"]}]}`)
	c, ok := classifyModelsFromBody(body)["m"]
	if !ok || !c.isImage {
		t.Fatalf("m = %+v, want an image model", c)
	}
	if c.imageCostUSD != 0 {
		t.Errorf("cost = %v, want 0 (unknown) — a negative price is not a cost", c.imageCostUSD)
	}
}

// TestClassifyModelsFromBody_UnparseableImagePriceIsNotAPriceSignal: an
// unreadable image_price must not count as "has a price", or a text model
// carrying one is reclassified as image-only and vanishes from the chat catalog.
func TestClassifyModelsFromBody_UnparseableImagePriceIsNotAPriceSignal(t *testing.T) {
	body := []byte(`{"data":[{"id":"m","image_price":"n/a","output_modalities":["text"]}]}`)
	if c, ok := classifyModelsFromBody(body)["m"]; ok {
		t.Errorf("m = %+v, want a chat model: an unreadable image_price is no signal at all", c)
	}
}

func TestClassifyModelsFromBody_Robust(t *testing.T) {
	if got := classifyModelsFromBody([]byte(`not json`)); got != nil {
		t.Errorf("malformed body = %+v, want nil", got)
	}
	// A stringified image_price still parses; one malformed entry doesn't nuke
	// the rest.
	body := []byte(`{"data":[
		{"id":"a","image_price":"500000000","output_modalities":["image"]},
		{"garbage":true},
		{"id":"b","output_modalities":["image"]}
	]}`)
	got := classifyModelsFromBody(body)
	if c := got["a"]; !c.isImage || c.imageCostUSD != 0.05 {
		t.Errorf("a = %+v, want image at 0.05 from a stringified price", c)
	}
	if c := got["b"]; !c.isImage {
		t.Errorf("b = %+v, want image (survives the malformed middle entry)", c)
	}
}
