/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// abBackend is a fake that can complete the two-turn tool conversation over
// chat completions, which is the translated leg's requirement.
func abBackend(t *testing.T) *fakeBackend {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	return f
}

func compareT(t *testing.T, f *fakeBackend) *ResponsesPathComparison {
	t.Helper()
	cmp := CompareResponsesPaths(t.Context(), Target{BaseURL: f.URL()}, f.URL(), "m", false)
	if cmp == nil {
		t.Fatal("nil comparison")
	}
	return cmp
}

// Both routes working means the native one wins: emulating costs
// previous_response_id and the reasoning knob, which the translator strips.
func TestResponsesPaths_BothWork(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = true
	f.abToolCall = true

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathWorks {
		t.Errorf("native = %s (%s), want works", cmp.Native.Verdict, cmp.Native.Detail)
	}
	if cmp.Translated.Verdict != PathWorks {
		t.Errorf("translated = %s (%s), want works", cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if cmp.Recommend == nil || *cmp.Recommend {
		t.Errorf("recommend = %v, want false — native preserves what the translator strips", cmp.Recommend)
	}
}

// The common self-hosted case: no /v1/responses at all.
func TestResponsesPaths_NativeUnavailable(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = false

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathUnavailable {
		t.Errorf("native = %s, want unavailable", cmp.Native.Verdict)
	}
	if cmp.Translated.Verdict != PathWorks {
		t.Errorf("translated = %s (%s), want works", cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if cmp.Recommend == nil || !*cmp.Recommend {
		t.Errorf("recommend = %v, want true", cmp.Recommend)
	}
}

// The case the endpoint matrix cannot see: /v1/responses answers a trivial
// request but falls over on a tool round-trip. Report.TranslateResponsesToChat
// would say "native works" here and be wrong.
func TestResponsesPaths_NativeToolsBroken(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = true
	f.abResponsesToolFails = true

	// The weak signal says native is fine...
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	if !rep.Endpoints.Responses.OK {
		t.Fatal("precondition: a plain POST /responses should succeed here")
	}
	if rep.TranslateResponsesToChat() {
		t.Fatal("precondition: the endpoint matrix should read this backend as having native Responses")
	}

	// ...but the two-turn conversation proves otherwise.
	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathBroken {
		t.Errorf("native = %s (%s), want broken — /responses rejects tools[]",
			cmp.Native.Verdict, cmp.Native.Detail)
	}
	if cmp.Translated.Verdict != PathWorks {
		t.Errorf("translated = %s (%s), want works", cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if cmp.Recommend == nil || !*cmp.Recommend {
		t.Errorf("recommend = %v, want true — the native route can't carry a tool call", cmp.Recommend)
	}
}

// Turn 2 is the half that matters, and this is what it proves: the translator
// must coalesce the assistant turn into ONE message carrying tool_calls,
// immediately followed by the matching role:"tool" result. Emitting anything
// else draws an opaque 400 from strict upstreams (GLM/z.ai's `1210`).
func TestResponsesPaths_TranslatedTurn2MessageShape(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = false

	var turn2 chatRequest
	seen := 0
	f.onChat = func(req chatRequest) {
		seen++
		if req.hasToolResult() {
			turn2 = req
		}
	}

	cmp := compareT(t, f)
	if cmp.Translated.Verdict != PathWorks {
		t.Fatalf("translated = %s (%s), want works", cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if len(turn2.Messages) == 0 {
		t.Fatalf("turn 2 never reached the backend (%d chat requests seen)", seen)
	}

	var roles []string
	for _, m := range turn2.Messages {
		roles = append(roles, m.Role)
	}
	if len(turn2.Messages) != 3 {
		t.Fatalf("turn 2 carried %d messages (%v), want 3: user, assistant+tool_calls, tool", len(roles), roles)
	}
	if turn2.Messages[0].Role != "user" {
		t.Errorf("message 0 role = %q, want user", turn2.Messages[0].Role)
	}
	if turn2.Messages[1].Role != "assistant" || len(turn2.Messages[1].ToolCalls) == 0 {
		t.Errorf("message 1 = %q with %d tool_calls, want one assistant message carrying the call",
			turn2.Messages[1].Role, len(turn2.Messages[1].ToolCalls))
	}
	if turn2.Messages[2].Role != "tool" {
		t.Errorf("message 2 role = %q, want tool immediately after the assistant that requested it",
			turn2.Messages[2].Role)
	}
	if turn2.Messages[2].ToolCallID != "call_1" {
		t.Errorf("tool_call_id = %q, want call_1 — the call id must survive the round-trip",
			turn2.Messages[2].ToolCallID)
	}
}

// No tool call anywhere means there is nothing to compare, and recommending a
// setting from that would be guessing.
func TestResponsesPaths_NoToolCallOnEitherPath(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = false // accepts tools[], never emits a call
	f.hasResponses = false

	cmp := compareT(t, f)
	if cmp.Translated.Verdict != PathBroken {
		t.Errorf("translated = %s, want broken — turn 1 produced no function_call", cmp.Translated.Verdict)
	}
	if cmp.Recommend != nil {
		t.Errorf("recommend = %v, want nil (inconclusive)", *cmp.Recommend)
	}
	if cmp.Reason == "" {
		t.Error("an inconclusive comparison must still say why")
	}
}

// A turn the output cap cut short is not a broken route. A reasoning model
// spends its budget planning before the first call token, so truncation shows up
// on BOTH legs at once and the old code called that two broken routes — pointing
// the operator at tool calling that the same run may have already proved works.
//
// The distinguishing assertion is the verdict, not the recommendation: a broken
// pair and a truncated pair both recommend nothing, so only the verdict (and the
// advice keyed off it) separates "your backend is wrong" from "ask again".
func TestResponsesPaths_TruncatedTurn1IsNotBroken(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = true
	f.abTruncated = true         // native: status incomplete, no function_call
	f.toolCallInResponse = false // translated: no tool_calls...
	f.finishReason = "length"    // ...because it ran out of room

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathInconclusive {
		t.Errorf("native = %s (%s), want inconclusive", cmp.Native.Verdict, cmp.Native.Detail)
	}
	if cmp.Translated.Verdict != PathInconclusive {
		t.Errorf("translated = %s (%s), want inconclusive — ChatToResponse maps finish_reason length to status incomplete",
			cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if !cmp.Inconclusive() {
		t.Error("Inconclusive() = false — callers key their advice off this")
	}
	if cmp.Recommend != nil {
		t.Errorf("recommend = %v, want nil", *cmp.Recommend)
	}
	if strings.Contains(cmp.Reason, "neither route completed a two-turn tool call") {
		t.Errorf("reason = %q — asserts a failure that was never observed", cmp.Reason)
	}
}

// A truncated turn 1 buys more room once and carries on. This is the case a
// bigger constant could not have fixed: how long a reasoning model thinks before
// its first call token varies between runs of the same model, so the cap that
// worked yesterday reports "no verdict" today. The retry keys on the one signal
// that identifies the cap as the obstacle.
func TestResponsesPaths_TruncatedTurn1RetriesWithMoreRoom(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = true
	f.toolCallInResponse = true
	f.abToolCall = true
	// Needs more than the first budget, less than the retry's.
	f.abTruncatedBelow = abMaxOutputTokens + 1

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathWorks {
		t.Errorf("native = %s (%s), want works — the retry should have bought enough room",
			cmp.Native.Verdict, cmp.Native.Detail)
	}
	// Turn 2 only runs when turn 1 produced a call, so reaching it is the proof
	// the retried attempt is the one that counted.
	if len(cmp.Native.Turns) != 2 {
		t.Errorf("turns = %d, want 2 — turn 2 never ran, so turn 1 never produced a call", len(cmp.Native.Turns))
	}
}

// The escalation is bounded: still truncated at the larger budget is still no
// verdict, and the detail has to name both attempts rather than implying one cap.
func TestResponsesPaths_RetryStillTruncatedStaysInconclusive(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = true
	f.toolCallInResponse = true
	f.abTruncatedBelow = abRetryOutputTokens * 2 // never enough

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathInconclusive {
		t.Fatalf("native = %s (%s), want inconclusive", cmp.Native.Verdict, cmp.Native.Detail)
	}
	for _, want := range []string{fmt.Sprint(abMaxOutputTokens), fmt.Sprint(abRetryOutputTokens)} {
		if !strings.Contains(cmp.Native.Detail, want) {
			t.Errorf("detail = %q, want it to name the %s-token attempt", cmp.Native.Detail, want)
		}
	}
}

// The retry must fire ONLY on truncation. A turn that finished and produced no
// call has answered the question, and paying to ask it again would turn every
// genuinely-broken route into two requests instead of one.
func TestResponsesPaths_UntruncatedNoCallIsNotRetried(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = false
	f.toolCallInResponse = false // answers cleanly, never calls

	cmp := compareT(t, f)
	if cmp.Translated.Verdict != PathBroken {
		t.Fatalf("translated = %s, want broken", cmp.Translated.Verdict)
	}
	if len(cmp.Translated.Turns) != 1 {
		t.Errorf("turns = %d, want 1 — a finished answer is not retried", len(cmp.Translated.Turns))
	}
	// One request per leg: the native route 404s, the translated one answers
	// turn 1 conclusively. A retry on either would show up as a third.
	if cmp.Calls != 2 {
		t.Errorf("calls = %d, want 2 (one per leg) — a finished answer must not buy a second attempt", cmp.Calls)
	}
}

// A working translation does not convict an untested native route. This is the
// shape that reached an operator as a FAIL — "config false, backend recommends
// true" — off the back of a native turn 1 that merely ran out of tokens. Acting
// on it costs previous_response_id and the reasoning knob, both of which the
// translator strips, on a route nothing observed failing.
func TestResponsesPaths_InconclusiveNativeDoesNotRecommendSwitching(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = true
	f.abTruncated = true        // native turn 1: incomplete, no function_call
	f.toolCallInResponse = true // translated leg completes both turns

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathInconclusive {
		t.Fatalf("precondition: native = %s (%s), want inconclusive", cmp.Native.Verdict, cmp.Native.Detail)
	}
	if cmp.Translated.Verdict != PathWorks {
		t.Fatalf("precondition: translated = %s (%s), want works", cmp.Translated.Verdict, cmp.Translated.Detail)
	}
	if cmp.Recommend != nil {
		t.Errorf("recommend = %v, want nil — the native route was never tested, so nothing here argues against it",
			*cmp.Recommend)
	}
	if !cmp.Inconclusive() {
		t.Error("Inconclusive() = false — one leg working does not make the untested leg a failure")
	}
}

// The distinction that keeps the fix honest: a native route that is genuinely
// ABSENT still recommends the translation. That is the llama.cpp / older-vLLM
// case the whole comparison exists to answer, and withholding it would trade one
// wrong answer for another.
func TestResponsesPaths_UnavailableNativeStillRecommendsTranslation(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = false

	cmp := compareT(t, f)
	if cmp.Native.Verdict != PathUnavailable {
		t.Fatalf("precondition: native = %s, want unavailable", cmp.Native.Verdict)
	}
	if cmp.Recommend == nil || !*cmp.Recommend {
		t.Errorf("recommend = %v, want true — no native route exists to protect", cmp.Recommend)
	}
	if cmp.Inconclusive() {
		t.Error("Inconclusive() = true for a comparison that reached a recommendation")
	}
}

// The other side of the same line: a route that answered in full and simply
// produced no call IS broken, and must stay that way. Without this, widening the
// truncation guard would silently swallow the real defect.
func TestResponsesPaths_UntruncatedNoCallIsStillBroken(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.hasResponses = false
	f.toolCallInResponse = false // answers cleanly, never calls the tool

	cmp := compareT(t, f)
	if cmp.Translated.Verdict != PathBroken {
		t.Errorf("translated = %s, want broken — the turn finished and produced no call", cmp.Translated.Verdict)
	}
	if cmp.Inconclusive() {
		t.Error("Inconclusive() = true for a route that gave a complete answer")
	}
}

func TestResponsesHitOutputCap(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"native cap", `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"}}`, true},
		{"native filtered", `{"status":"incomplete","incomplete_details":{"reason":"content_filter"}}`, false},
		// The translated leg: ChatToResponse maps finish_reason "length" to
		// status "incomplete" and emits no incomplete_details, so status alone
		// has to carry it.
		{"translated cap", `{"status":"incomplete","output":[]}`, true},
		{"completed", `{"status":"completed","output":[]}`, false},
		{"no status", `{"output":[]}`, false},
		{"garbage", `not json`, false},
	}
	for _, tc := range tests {
		if got := responsesHitOutputCap([]byte(tc.body)); got != tc.want {
			t.Errorf("%s: responsesHitOutputCap(%s) = %v, want %v", tc.name, tc.body, got, tc.want)
		}
	}
}

// The comparison is billable work on a metered backend, so its cost has to be
// bounded and predictable.
func TestResponsesPaths_CallBudget(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = true
	f.abToolCall = true

	cmp := compareT(t, f)
	// The happy path is exactly two turns per leg. Asserting the number rather
	// than a ceiling is what keeps a retry from silently becoming unconditional:
	// every escalation here is conditional, so a backend that answers cleanly
	// must pay for none of them.
	if cmp.Calls != 4 {
		t.Errorf("comparison sent %d requests on a backend that answered everything, want 4", cmp.Calls)
	}
	// Worst case, per leg: turn 1, the turn-1 truncation retry, turn 2, and the
	// turn-2 reasoning-attribution retry. Both escalations are one-shot, so the
	// ceiling is bounded rather than a ladder.
	if cmp.Calls > 8 {
		t.Errorf("comparison sent %d requests, want at most 8", cmp.Calls)
	}
}

// A model that only takes tool_choice:"auto" must not fail the comparison for
// that reason — the tool probe already diagnosed it, and repeating it here
// would mask the Responses answer.
func TestResponsesPaths_DoesNotForceWhenUnsupported(t *testing.T) {
	f := abBackend(t)
	f.hasResponses = false
	f.rejectForcedToolChoice = true

	cmp := compareT(t, f) // forceToolChoice=false, matching what the tool probe learned
	if cmp.Translated.Verdict != PathWorks {
		t.Errorf("translated = %s (%s), want works — the comparison should not force a tool call",
			cmp.Translated.Verdict, cmp.Translated.Detail)
	}
}

// abTarget must pick a tool-capable model, and say nothing rather than pick a
// useless one.
func TestABTarget(t *testing.T) {
	yes, no := true, false
	rep := &Report{Models: []Model{
		{ID: "a", ToolsAccepted: &no},
		{ID: "b", ToolsAccepted: &yes, ForcedToolChoice: &yes},
	}}
	if id, forced := abTarget(rep, ""); id != "b" || !forced {
		t.Errorf("abTarget(auto) = (%q, %v), want (b, true)", id, forced)
	}
	if id, _ := abTarget(rep, "a"); id != "a" {
		t.Errorf("abTarget(explicit) = %q, want a — an explicit choice is honored", id)
	}
	if id, _ := abTarget(rep, "missing"); id != "" {
		t.Errorf("abTarget(unknown) = %q, want empty", id)
	}
	if id, _ := abTarget(&Report{Models: []Model{{ID: "a", ToolsAccepted: &no}}}, ""); id != "" {
		t.Errorf("abTarget(no tool-capable model) = %q, want empty", id)
	}
}

// parseResponsesOutput feeds turn 2, so it has to replay items verbatim —
// re-serializing would drop opaque per-call fields (Gemini's
// thought_signature) that the upstream requires echoed back.
func TestParseResponsesOutput(t *testing.T) {
	body := []byte(`{"output":[
      {"type":"reasoning","id":"rs_1","summary":[]},
      {"type":"function_call","id":"fc_1","call_id":"call_9","name":"t",
       "arguments":"{}","extra_content":{"google":{"thought_signature":"abc"}}},
      {"type":"message","id":"msg_1","role":"assistant","content":[]}]}`)

	ids, items, reasoning := parseResponsesOutput(body)
	if len(ids) != 1 || ids[0] != "call_9" {
		t.Errorf("call ids = %v, want [call_9]", ids)
	}
	// Reasoning is replayed on BOTH legs now — that is what lets the
	// comparison see a path that drops or rejects the model's thinking.
	if len(items) != 3 {
		t.Fatalf("replayed %d items, want 3 (reasoning included)", len(items))
	}
	if reasoning != 1 {
		t.Errorf("reasoningItems = %d, want 1", reasoning)
	}
	raw, err := json.Marshal(items[1])
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(raw) {
		t.Fatal("replayed item is not valid JSON")
	}
	var round map[string]any
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	if _, ok := round["extra_content"]; !ok {
		t.Error("extra_content was dropped — an opaque per-call field must survive the replay verbatim")
	}
}

func TestWithoutReasoningItems(t *testing.T) {
	in := []any{
		json.RawMessage(`{"type":"reasoning","id":"rs_1"}`),
		json.RawMessage(`{"type":"function_call","call_id":"c1"}`),
		json.RawMessage(`{"type":"message","role":"assistant"}`),
	}
	out := withoutReasoningItems(in)
	if len(out) != 2 {
		t.Fatalf("kept %d items, want 2", len(out))
	}
	for _, it := range out {
		if strings.Contains(string(it.(json.RawMessage)), `"reasoning"`) {
			t.Errorf("reasoning item survived: %s", it)
		}
	}
}

// A reasoning model whose thinking survives the native leg but not the
// translated one degrades across tool rounds, which a plain 2xx check cannot
// see. The note is what makes that visible.
func TestReasoningNotes_FlagsTranslationDroppingReasoning(t *testing.T) {
	c := &ResponsesPathComparison{
		Native:     PathResult{Verdict: PathWorks, ReasoningItems: 2},
		Translated: PathResult{Verdict: PathWorks, ReasoningItems: 0},
	}
	notes := c.ReasoningNotes()
	if len(notes) != 1 || !strings.Contains(notes[0], "loses its thinking") {
		t.Fatalf("expected a dropped-reasoning note, got %v", notes)
	}

	// Both legs carrying reasoning is the healthy case — say nothing.
	c.Translated.ReasoningItems = 2
	if notes := c.ReasoningNotes(); len(notes) != 0 {
		t.Errorf("expected no note when both legs carry reasoning, got %v", notes)
	}

	// An unavailable translated leg carries nothing by definition; that is not
	// evidence the translation drops reasoning.
	c.Translated = PathResult{Verdict: PathUnavailable}
	if notes := c.ReasoningNotes(); len(notes) != 0 {
		t.Errorf("expected no note for an unavailable leg, got %v", notes)
	}
}

func TestReasoningNotes_FlagsRejectedEcho(t *testing.T) {
	// Both legs carry reasoning, so the dropped-reasoning note stays silent and
	// only the echo note fires.
	c := &ResponsesPathComparison{
		Native:     PathResult{Verdict: PathBroken, ReasoningItems: 1, ReasoningEchoRejected: true},
		Translated: PathResult{Verdict: PathWorks, ReasoningItems: 1},
	}
	notes := c.ReasoningNotes()
	if len(notes) != 1 || !strings.Contains(notes[0], "rejected its own reasoning") {
		t.Fatalf("expected a rejected-echo note, got %v", notes)
	}
}
