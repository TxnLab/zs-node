/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import "testing"

// grokUsageJSON is the verbatim usage object an observed grok-4.5 turn
// reported: completion_tokens counts VISIBLE output only, and the 153
// reasoning tokens show up solely in total_tokens (2497 + 7 + 153 == 2657).
// Billing completion_tokens as-is charges for 7 tokens of a 160-token turn.
const grokUsageJSON = `{"prompt_tokens":2497,"completion_tokens":7,"total_tokens":2657,` +
	`"prompt_tokens_details":{"text_tokens":2497,"audio_tokens":0,"image_tokens":0,"cached_tokens":128},` +
	`"completion_tokens_details":{"reasoning_tokens":153,"audio_tokens":0,` +
	`"accepted_prediction_tokens":0,"rejected_prediction_tokens":0},` +
	`"num_sources_used":0,"cost_in_usd_ticks":57364000}`

// openAIUsageJSON is the opposite convention: completion_tokens already
// CONTAINS the reasoning tokens, so total == prompt + completion. Adding
// reasoning here would bill it twice.
const openAIUsageJSON = `{"prompt_tokens":2497,"completion_tokens":160,"total_tokens":2657,` +
	`"completion_tokens_details":{"reasoning_tokens":153}}`

// TestExtractUsageChunk_ReasoningExcludedByUpstream covers the streaming chat
// path — the one the reported breakage was observed on. Both terminal-chunk
// shapes are exercised: OpenAI's standalone usage-only chunk and the
// GLM/z.ai-style chunk that bundles usage onto the final content chunk.
func TestExtractUsageChunk_ReasoningExcludedByUpstream(t *testing.T) {
	t.Run("standalone usage chunk", func(t *testing.T) {
		frame := []byte(`{"choices":[],"usage":` + grokUsageJSON + `}`)
		usage, choicesEmpty, ok := extractUsageChunk(frame)
		if !ok || !choicesEmpty {
			t.Fatalf("extractUsageChunk ok=%v choicesEmpty=%v, want true/true", ok, choicesEmpty)
		}
		if usage.CompletionTokens != 160 {
			t.Fatalf("CompletionTokens = %d, want 160 (7 visible + 153 reasoning)", usage.CompletionTokens)
		}
		if usage.PromptTokens != 2497 {
			t.Fatalf("PromptTokens = %d, want 2497", usage.PromptTokens)
		}
		if usage.CachedTokens() != 128 {
			t.Fatalf("CachedTokens() = %d, want 128", usage.CachedTokens())
		}
		if usage.ReasoningTokens() != 153 {
			t.Fatalf("ReasoningTokens() = %d, want 153 retained for logging", usage.ReasoningTokens())
		}
	})

	t.Run("usage bundled on final content chunk", func(t *testing.T) {
		frame := []byte(`{"choices":[{"index":0,"delta":{"content":"hi"},"finish_reason":"stop"}],` +
			`"usage":` + grokUsageJSON + `}`)
		usage, choicesEmpty, ok := extractUsageChunk(frame)
		if !ok || choicesEmpty {
			t.Fatalf("extractUsageChunk ok=%v choicesEmpty=%v, want true/false", ok, choicesEmpty)
		}
		if usage.CompletionTokens != 160 {
			t.Fatalf("CompletionTokens = %d, want 160", usage.CompletionTokens)
		}
	})
}

// TestExtractUsageChunk_ReasoningIncludedNotDoubleCounted is the guard against
// the obvious wrong fix — unconditionally adding reasoning_tokens, which would
// over-bill every OpenAI reasoning request by the reasoning count.
func TestExtractUsageChunk_ReasoningIncludedNotDoubleCounted(t *testing.T) {
	frame := []byte(`{"choices":[],"usage":` + openAIUsageJSON + `}`)
	usage, _, ok := extractUsageChunk(frame)
	if !ok {
		t.Fatal("extractUsageChunk returned ok=false")
	}
	if usage.CompletionTokens != 160 {
		t.Fatalf("CompletionTokens = %d, want 160 unchanged (reasoning already inside completion_tokens)",
			usage.CompletionTokens)
	}
}

// TestExtractUsageFromNonStream_Reasoning covers the non-streaming chat path.
func TestExtractUsageFromNonStream_Reasoning(t *testing.T) {
	body := []byte(`{"id":"x","object":"chat.completion","choices":[],"usage":` + grokUsageJSON + `}`)
	usage, ok := extractUsageFromNonStream(body)
	if !ok {
		t.Fatal("extractUsageFromNonStream returned ok=false")
	}
	if usage.CompletionTokens != 160 {
		t.Fatalf("CompletionTokens = %d, want 160", usage.CompletionTokens)
	}
}

// TestExtractResponsesUsage_Reasoning covers the Responses terminal event,
// which spells the breakdown output_tokens_details instead of
// completion_tokens_details.
func TestExtractResponsesUsage_Reasoning(t *testing.T) {
	frame := []byte(`{"type":"response.completed","response":{"usage":{` +
		`"input_tokens":2497,"output_tokens":7,"total_tokens":2657,` +
		`"input_tokens_details":{"cached_tokens":128},` +
		`"output_tokens_details":{"reasoning_tokens":153}}}}`)
	usage, ok := extractResponsesUsage(frame)
	if !ok {
		t.Fatal("extractResponsesUsage returned ok=false")
	}
	if usage.CompletionTokens != 160 {
		t.Fatalf("CompletionTokens = %d, want 160", usage.CompletionTokens)
	}
	if usage.CachedTokens() != 128 {
		t.Fatalf("CachedTokens() = %d, want 128", usage.CachedTokens())
	}
	if usage.ReasoningTokens() != 153 {
		t.Fatalf("ReasoningTokens() = %d, want 153", usage.ReasoningTokens())
	}
}

// TestExtractResponsesUsage_NativeSurfaceLeftAlone pins the asymmetry between
// xAI's two surfaces, using an observed grok-4.5 /v1/responses turn. Its
// chat-completions API reports completion_tokens as visible output only, but
// its Responses API follows the OpenAI convention — output_tokens already
// CONTAINS reasoning, and total == input + output exactly (12205 + 529 =
// 12734). A node with translate_responses_to_chat=false (the
// openai_passthrough default) reaches both surfaces natively, so the fix for
// the chat surface must not perturb this one.
//
// No provider allow-list is needed because the corroboration test fails here
// on its own: total-input is 529, less than output+reasoning (556), so no
// credit is applied. Were the rule to fire, this surface would over-bill by
// the reasoning count on every request.
func TestExtractResponsesUsage_NativeSurfaceLeftAlone(t *testing.T) {
	frame := []byte(`{"type":"response.completed","response":{"usage":{` +
		`"input_tokens":12205,"input_tokens_details":{"cached_tokens":1408},` +
		`"output_tokens":529,"output_tokens_details":{"reasoning_tokens":27},` +
		`"total_tokens":12734,"num_sources_used":0,"num_server_side_tools_used":0,` +
		`"cost_in_usd_ticks":251904000,` +
		`"context_details":{"input_tokens":12205,"output_tokens":529}}}}`)
	usage, ok := extractResponsesUsage(frame)
	if !ok {
		t.Fatal("extractResponsesUsage returned ok=false")
	}
	if usage.CompletionTokens != 529 {
		t.Fatalf("CompletionTokens = %d, want 529 unchanged — reasoning is already inside output_tokens; "+
			"crediting it again would over-bill this surface by the reasoning count", usage.CompletionTokens)
	}
	if usage.CachedTokens() != 1408 {
		t.Fatalf("CachedTokens() = %d, want 1408", usage.CachedTokens())
	}
	if usage.ReasoningTokens() != 27 {
		t.Fatalf("ReasoningTokens() = %d, want 27 retained for logging", usage.ReasoningTokens())
	}
}

// TestAddUsage_AggregateDoesNotDoubleCountReasoning pins the tool-loop
// aggregation contract: callers hand addUsage an ALREADY-normalized
// CompletionTokens plus the reasoning count for logging, and the reasoning must
// be summed separately rather than folded into the total a second time.
func TestAddUsage_AggregateDoesNotDoubleCountReasoning(t *testing.T) {
	iter := chatUsage{
		PromptTokens:            2497,
		CompletionTokens:        160, // normalized at the stitcher boundary
		TotalTokens:             2657,
		CompletionTokensDetails: &completionTokensDetails{ReasoningTokens: 153},
	}
	var agg chatUsage
	addUsage(&agg, iter)
	addUsage(&agg, iter)

	if agg.CompletionTokens != 320 {
		t.Fatalf("aggregate CompletionTokens = %d, want 320 (2 x 160, reasoning not re-added)",
			agg.CompletionTokens)
	}
	if agg.ReasoningTokens() != 306 {
		t.Fatalf("aggregate ReasoningTokens() = %d, want 306", agg.ReasoningTokens())
	}
	// Re-normalizing an aggregate must be a no-op — the property that makes it
	// safe to apply the rule at a boundary and again downstream.
	if got := agg.normalizeOutputTokens().CompletionTokens; got != 320 {
		t.Fatalf("re-normalized aggregate = %d, want 320", got)
	}
}

// TestNormalizeOutputTokens_NoUsageIsUntouched guards the refund-in-full path:
// a genuine pre-output failure reports nothing, and must stay at zero so
// chargeFor still settles the request for 0.
func TestNormalizeOutputTokens_NoUsageIsUntouched(t *testing.T) {
	var zero chatUsage
	if got := zero.normalizeOutputTokens(); got.CompletionTokens != 0 || got.PromptTokens != 0 {
		t.Fatalf("zero usage normalized to %+v, want all zero", got)
	}
}
