/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

// discoveryProvider wraps scriptedProvider with a fixed DiscoveredModels
// snapshot so tests can exercise the auto-discovery branch of
// acceptsImageInput (LM Studio / llama.cpp populate modalities; the
// OpenAI passthrough / z.ai does not).
type discoveryProvider struct {
	*scriptedProvider
	discovered map[string]llm.DiscoveredModel
}

func (p *discoveryProvider) DiscoveredModels(context.Context) (map[string]llm.DiscoveredModel, error) {
	return p.discovered, nil
}

// TestAcceptsImageInput pins the modality-resolution rule the Responses
// tool loop uses to gate image feedback: discovery overlaid with an
// operator-declared context.input_modalities (config wins), text-only when
// no signal exists at all.
func TestAcceptsImageInput(t *testing.T) {
	textImage := []string{"text", "image"}
	textOnly := []string{"text"}

	tests := []struct {
		name       string
		discovered []string // upstream-discovered input modalities for "gpt-test"
		configMods []string // operator-declared context.input_modalities (nil = unset)
		want       bool
	}{
		{name: "no signal at all → text-only", want: false},
		{name: "config declares image", configMods: textImage, want: true},
		{name: "config declares text-only", configMods: textOnly, want: false},
		{name: "auto-discovered image, no config", discovered: textImage, want: true},
		{name: "auto-discovered text-only, no config", discovered: textOnly, want: false},
		{name: "config text-only overrides discovered image", discovered: textImage, configMods: textOnly, want: false},
		{name: "config image overrides discovered text-only", discovered: textOnly, configMods: textImage, want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prov := &discoveryProvider{scriptedProvider: &scriptedProvider{}}
			if tc.discovered != nil {
				prov.discovered = map[string]llm.DiscoveredModel{
					"gpt-test": {InputModalities: tc.discovered},
				}
			}
			srv := newToolLoopServer(t, prov, tools.NewRegistry())
			if tc.configMods != nil {
				m := srv.cfg.Zs.Models["gpt-test"]
				m.Context = &config.ModelContextConfig{InputModalities: tc.configMods}
				srv.cfg.Zs.Models["gpt-test"] = m
			}
			if got := srv.acceptsImageInput(context.Background(), "gpt-test"); got != tc.want {
				t.Errorf("acceptsImageInput = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAppendResponsesToolOutputs_ImageFeedbackGate confirms the gate
// actually withholds the input_image item when the model can't see images,
// while still recording the tool's function_call_output status — and feeds
// it back when allowed.
func TestAppendResponsesToolOutputs_ImageFeedbackGate(t *testing.T) {
	body := []byte(`{"model":"m","input":[{"type":"message","role":"user","content":"draw a cat"}]}`)
	results := []prototools.ToolResult{{ToolCallID: "call_1", Content: `{"status":"completed"}`}}
	attachments := [][]prototools.ImageAttachment{{{B64: "QUJD", MIME: "image/png"}}}

	t.Run("suppressed for text-only model", func(t *testing.T) {
		out, err := appendResponsesToolOutputs(body, nil, results, attachments, false, 0, true)
		if err != nil {
			t.Fatalf("append: %v", err)
		}
		s := string(out)
		if strings.Contains(s, "input_image") {
			t.Errorf("input_image fed back to a text-only model:\n%s", s)
		}
		if strings.Contains(s, prototools.ImageToolFeedbackNote) {
			t.Errorf("feedback note present despite suppression:\n%s", s)
		}
		if !strings.Contains(s, "function_call_output") {
			t.Errorf("tool status missing — model must still see the call ran:\n%s", s)
		}
	})

	t.Run("fed back for image-capable model", func(t *testing.T) {
		out, err := appendResponsesToolOutputs(body, nil, results, attachments, true, 0, true)
		if err != nil {
			t.Fatalf("append: %v", err)
		}
		s := string(out)
		if !strings.Contains(s, "input_image") {
			t.Errorf("input_image not fed back to an image-capable model:\n%s", s)
		}
		if !strings.Contains(s, "data:image/png;base64,QUJD") {
			t.Errorf("image data URL missing:\n%s", s)
		}
	})
}

// TestModelEmitsReasoning pins the reasoning-capability resolution the
// Responses tool loop uses to gate reasoning replay: discovery (LM Studio
// publishes it; vLLM / llama.cpp / openai_passthrough do not) overlaid with an
// operator-declared context.reasoning (config wins), false when no signal
// exists at all — a non-reasoning backend's "reasoning" must not be replayed.
func TestModelEmitsReasoning(t *testing.T) {
	bp := func(b bool) *bool { return &b }
	tests := []struct {
		name            string
		discovered      *bool // discovered reasoning.supported (nil = no signal)
		configReasoning *bool // operator-declared context.reasoning.supported (nil = unset)
		want            bool
	}{
		{name: "no signal at all → false", want: false},
		{name: "config declares supported", configReasoning: bp(true), want: true},
		{name: "config declares unsupported", configReasoning: bp(false), want: false},
		{name: "auto-discovered supported, no config", discovered: bp(true), want: true},
		{name: "auto-discovered unsupported, no config", discovered: bp(false), want: false},
		{name: "config unsupported overrides discovered supported", discovered: bp(true), configReasoning: bp(false), want: false},
		{name: "config supported overrides discovered unsupported", discovered: bp(false), configReasoning: bp(true), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prov := &discoveryProvider{scriptedProvider: &scriptedProvider{}}
			if tc.discovered != nil {
				prov.discovered = map[string]llm.DiscoveredModel{
					"gpt-test": {Reasoning: &llm.DiscoveredReasoning{Supported: *tc.discovered}},
				}
			}
			srv := newToolLoopServer(t, prov, tools.NewRegistry())
			if tc.configReasoning != nil {
				m := srv.cfg.Zs.Models["gpt-test"]
				m.Context = &config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{Supported: *tc.configReasoning}}
				srv.cfg.Zs.Models["gpt-test"] = m
			}
			if got := srv.modelEmitsReasoning(context.Background(), "gpt-test"); got != tc.want {
				t.Errorf("modelEmitsReasoning = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestModelSupportsTools pins the tool_use-capability resolution the built-in
// tools gate uses to decide whether to offer hayai tools: discovery (LM Studio
// publishes it; vLLM / llama.cpp / openai_passthrough do not) overlaid with an
// operator-declared context.tool_use (config wins). The default is INVERTED
// from the reasoning gate — only an explicit false suppresses; no signal (the
// common case) keeps offering, since tool calling is the norm.
func TestModelSupportsTools(t *testing.T) {
	bp := func(b bool) *bool { return &b }
	tests := []struct {
		name          string
		discovered    *bool // discovered tool_use (nil = no signal)
		configToolUse *bool // operator-declared context.tool_use (nil = unset)
		want          bool
	}{
		{name: "no signal at all → offers (unknown ≠ false)", want: true},
		{name: "config declares supported", configToolUse: bp(true), want: true},
		{name: "config declares unsupported", configToolUse: bp(false), want: false},
		{name: "auto-discovered supported, no config", discovered: bp(true), want: true},
		{name: "auto-discovered unsupported, no config", discovered: bp(false), want: false},
		{name: "config unsupported overrides discovered supported", discovered: bp(true), configToolUse: bp(false), want: false},
		{name: "config supported overrides discovered unsupported", discovered: bp(false), configToolUse: bp(true), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			prov := &discoveryProvider{scriptedProvider: &scriptedProvider{}}
			if tc.discovered != nil {
				prov.discovered = map[string]llm.DiscoveredModel{
					"gpt-test": {ToolUse: tc.discovered},
				}
			}
			srv := newToolLoopServer(t, prov, tools.NewRegistry())
			if tc.configToolUse != nil {
				m := srv.cfg.Zs.Models["gpt-test"]
				m.Context = &config.ModelContextConfig{ToolUse: tc.configToolUse}
				srv.cfg.Zs.Models["gpt-test"] = m
			}
			if got := srv.modelSupportsTools(context.Background(), "gpt-test"); got != tc.want {
				t.Errorf("modelSupportsTools = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAppendResponsesToolOutputs_ReasoningGate confirms the gate drops replayed
// reasoning items for a non-reasoning backend while preserving the
// function_call and its function_call_output — and keeps reasoning when the
// model is a reasoning model.
func TestAppendResponsesToolOutputs_ReasoningGate(t *testing.T) {
	body := []byte(`{"model":"m","input":[{"type":"message","role":"user","content":"what's new"}]}`)
	results := []prototools.ToolResult{{ToolCallID: "call_1", Content: `{"status":"completed"}`}}
	items := []json.RawMessage{
		json.RawMessage(`{"id":"a92c","type":"reasoning","summary":[{"type":"summary_text","text":"I should web-search"}]}`),
		json.RawMessage(`{"id":"fc_1","type":"function_call","call_id":"call_1","name":"zs_web_search","arguments":"{}"}`),
	}

	t.Run("stripped for non-reasoning model", func(t *testing.T) {
		out, err := appendResponsesToolOutputs(body, items, results, nil, false, 0, false)
		if err != nil {
			t.Fatalf("append: %v", err)
		}
		s := string(out)
		if strings.Contains(s, `"reasoning"`) {
			t.Errorf("reasoning replayed to a non-reasoning model:\n%s", s)
		}
		// The function_call item and its output must survive the strip — order
		// stays function_call → function_call_output.
		if !strings.Contains(s, "zs_web_search") {
			t.Errorf("function_call item dropped:\n%s", s)
		}
		if !strings.Contains(s, "function_call_output") {
			t.Errorf("function_call_output missing:\n%s", s)
		}
	})

	t.Run("kept for reasoning model", func(t *testing.T) {
		out, err := appendResponsesToolOutputs(body, items, results, nil, false, 0, true)
		if err != nil {
			t.Fatalf("append: %v", err)
		}
		if !strings.Contains(string(out), `"reasoning"`) {
			t.Errorf("reasoning dropped for a reasoning model:\n%s", out)
		}
	})
}

// TestAppendResponsesToolOutputs_ClampsFedBackImages confirms that when a
// produced image is fed back into a body that already carries the user's
// uploads, the accumulated input_image count is trimmed to the model's
// max_input_images — keeping the just-produced image and the newest upload,
// dropping the oldest. This is the node-side guard against the vision
// upstream's "At most N image(s) may be provided in one prompt." 400.
func TestAppendResponsesToolOutputs_ClampsFedBackImages(t *testing.T) {
	// Two user uploads (oldest=AAAA, newest=BBBB) + a prompt; the tool then
	// produces a third image (QUJD). With a cap of 2, the oldest upload drops.
	body := []byte(`{"model":"m","input":[{"type":"message","role":"user","content":[` +
		`{"type":"input_text","text":"look at these"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,AAAA","detail":"auto"},` +
		`{"type":"input_image","image_url":"data:image/png;base64,BBBB","detail":"auto"}]}]}`)
	results := []prototools.ToolResult{{ToolCallID: "call_1", Content: `{"status":"completed"}`}}
	attachments := [][]prototools.ImageAttachment{{{B64: "QUJD", MIME: "image/png"}}}

	out, err := appendResponsesToolOutputs(body, nil, results, attachments, true, 2, true)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	s := string(out)
	if n := strings.Count(s, `"input_image"`); n != 2 {
		t.Errorf("input_image count = %d, want 2 (clamped):\n%s", n, s)
	}
	// Freshly produced image and the newest upload survive; the oldest drops.
	if !strings.Contains(s, "base64,QUJD") {
		t.Errorf("produced image must be retained:\n%s", s)
	}
	if !strings.Contains(s, "base64,BBBB") {
		t.Errorf("newest upload must be retained:\n%s", s)
	}
	if strings.Contains(s, "base64,AAAA") {
		t.Errorf("oldest upload should have been dropped:\n%s", s)
	}
	// The user's prompt text is a sibling part — it must survive the drop.
	if !strings.Contains(s, "look at these") {
		t.Errorf("sibling input_text dropped along with the image:\n%s", s)
	}
}

// TestMaxInputImagesFor pins the config resolution: the operator-declared
// context.max_input_images surfaces as the per-prompt cap, 0 when unset.
func TestMaxInputImagesFor(t *testing.T) {
	srv := newToolLoopServer(t, &scriptedProvider{}, tools.NewRegistry())
	if got := srv.maxInputImagesFor("gpt-test"); got != 0 {
		t.Errorf("unset max_input_images = %d, want 0", got)
	}
	m := srv.cfg.Zs.Models["gpt-test"]
	m.Context = &config.ModelContextConfig{MaxInputImages: 2}
	srv.cfg.Zs.Models["gpt-test"] = m
	if got := srv.maxInputImagesFor("gpt-test"); got != 2 {
		t.Errorf("max_input_images = %d, want 2", got)
	}
	if got := srv.maxInputImagesFor("unknown-model"); got != 0 {
		t.Errorf("unknown model cap = %d, want 0", got)
	}
}

// TestReplayReasoningItems pins the policy layered over modelEmitsReasoning:
// the translate path always replays, because RequestToChat folds reasoning onto
// the assistant message as reasoning_content — a field with no id and no
// position to corrupt — rather than replaying an item whose id the runtime may
// regenerate. Stripping there costs a reasoning model its plan across tool
// rounds for no protective benefit.
//
// The translate cases WRAP THE PROVIDER rather than setting
// llm.openai.translate_responses_to_chat, because that is what actually decides
// it — buildProvider wraps `provider: local` and `provider: vertexai` without
// consulting the knob, so a gate reading the knob is off on the two backends
// that always translate. Setting the config field here must NOT flip the gate.
func TestReplayReasoningItems(t *testing.T) {
	bp := func(b bool) *bool { return &b }
	tests := []struct {
		name            string
		translate       bool
		configReasoning *bool
		want            bool
	}{
		{name: "native path, no signal → strip (unchanged)", want: false},
		{name: "native path, declared reasoning → replay", configReasoning: bp(true), want: true},
		{name: "native path, declared non-reasoning → strip", configReasoning: bp(false), want: false},
		// The reported failure: an undeclared reasoning model on the translate
		// path was silently losing its thinking every tool round.
		{name: "translate path, no signal → replay", translate: true, want: true},
		{name: "translate path, declared reasoning → replay", translate: true, configReasoning: bp(true), want: true},
		// Even an explicit false does not strip here: the field is only ever
		// populated from this same upstream's own output, so there is nothing
		// foreign to feed back.
		{name: "translate path, declared non-reasoning → replay", translate: true, configReasoning: bp(false), want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var provider llm.Provider = &discoveryProvider{scriptedProvider: &scriptedProvider{}}
			if tc.translate {
				provider = llm.WrapWithResponsesTranslation(provider, nil)
			}
			srv := newToolLoopServer(t, provider, tools.NewRegistry())
			// Deliberately the opposite of the composition, to prove the gate
			// no longer reads it: false on the wrapped provider, true on the
			// bare one.
			knob := !tc.translate
			srv.cfg.LLM.OpenAI.TranslateResponsesToChat = &knob
			if tc.configReasoning != nil {
				m := srv.cfg.Zs.Models["gpt-test"]
				m.Context = &config.ModelContextConfig{Reasoning: &config.ModelReasoningConfig{Supported: *tc.configReasoning}}
				srv.cfg.Zs.Models["gpt-test"] = m
			}
			if got := srv.replayReasoningItems(context.Background(), "gpt-test"); got != tc.want {
				t.Errorf("replayReasoningItems = %v, want %v", got, tc.want)
			}
		})
	}
}
