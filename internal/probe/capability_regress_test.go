/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package probe

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The cases in this file are all the same shape of bug, and all three were
// reported by operators as "your tests say my backend can't do X, but it does
// X fine": the probe asked ONE question, got a 4xx, and recorded a capability
// verdict that the 4xx didn't actually support. Each one baked a wrong value
// into a generated config.
//
// The last section is the same bug read backwards — a 2xx that didn't support
// the capability verdict either.

// --- false negative 1: tool_choice:"required" ------------------------------

// A deployment that takes tools[] with "auto" and refuses "required" can tool
// call. Recording tool_use: false from the forced request means the node stops
// advertising a capability the backend has, and tool-using clients route away.
func TestCapability_ToolsAcceptedOnlyWithAuto(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectForcedToolChoice = true
	f.toolCallInResponse = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolUse == nil || !*m.ToolUse {
		t.Fatalf("tool_use = %v, want true — the backend accepts tools[] with tool_choice:\"auto\"", m.ToolUse)
	}
	if m.ToolsAccepted == nil || !*m.ToolsAccepted {
		t.Errorf("tools_accepted = %v, want true", m.ToolsAccepted)
	}
	if m.ToolCallsEmitted == nil || !*m.ToolCallsEmitted {
		t.Errorf("tool_calls_emitted = %v, want true", m.ToolCallsEmitted)
	}
	// The one real limitation must still be reported: a client that forces a
	// call gets a 4xx here.
	if m.ForcedToolChoice == nil || *m.ForcedToolChoice {
		t.Errorf("forced_tool_choice = %v, want false", m.ForcedToolChoice)
	}
	if !hasFinding(rep, `tools accepted only with tool_choice: "auto"`) {
		t.Errorf("expected a forced-tool-choice finding, got %+v", rep.Findings)
	}
	if hasFinding(rep, "backend rejected tool calling") {
		t.Error("recorded a tool-rejection finding for a backend that accepts tools")
	}
}

// When "required" is accepted and ignored, the obvious workaround — naming the
// function — has to be ESTABLISHED, not assumed. Kronk is the case that forced
// this: applyToolChoice implements "none" and a menu-narrowing "function" and no
// "required" at all, so naming a function restricts which tools are offered
// without constraining generation, and the model answers in prose anyway
// (verified live). Advising it there sends the operator to a second silent
// failure.
func TestCapability_NamedToolChoiceProbedWhenRequiredIsIgnored(t *testing.T) {
	tests := []struct {
		name        string
		honorsNamed bool
		want        bool
	}{
		{"named function forces a call", true, true},
		{"neither form forces a call", false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			// Accepts every form, emits only for the named one (or never).
			f.honorsOnlyNamedToolChoice = true
			if !tc.honorsNamed {
				f.honorsOnlyNamedToolChoice = false
				f.toolCallInResponse = false
			}
			rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

			m := rep.Model("m")
			if m == nil {
				t.Fatal("model missing")
			}
			// Precondition: this is the accepted-but-ignored state, not a rejection.
			if m.ForcedToolChoiceAccepted == nil || !*m.ForcedToolChoiceAccepted {
				t.Fatalf("forced_tool_choice_accepted = %v, want true", m.ForcedToolChoiceAccepted)
			}
			if m.ForcedToolChoice == nil || *m.ForcedToolChoice {
				t.Fatalf("forced_tool_choice = %v, want false", m.ForcedToolChoice)
			}
			if m.NamedToolChoice == nil {
				t.Fatalf("named_tool_choice = nil, want %v — the leg must run once "+
					"\"required\" comes back ignored", tc.want)
			}
			if *m.NamedToolChoice != tc.want {
				t.Errorf("named_tool_choice = %v, want %v", *m.NamedToolChoice, tc.want)
			}
		})
	}
}

// The named leg costs a call, so it must run ONLY where its answer changes the
// advice. A backend that honors "required" needs no workaround, and one that
// rejects the form outright would just draw a second rejection.
//
// Each case asserts the PRECONDITION it depends on before the absence. Without
// that, disabling the forced-choice probe wholesale satisfies "NamedToolChoice
// is nil" and this test passes for a reason unrelated to the gate it names.
func TestCapability_NamedToolChoiceNotProbedWhenPointless(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(*fakeBackend)
		wantAcc bool // ForcedToolChoiceAccepted
		wantFtc bool // ForcedToolChoice
	}{
		{"required is honored", func(f *fakeBackend) { f.toolCallInResponse = true }, true, true},
		{"required is rejected", func(f *fakeBackend) {
			f.rejectForcedToolChoice = true
			f.toolCallInResponse = true
		}, false, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			tc.setup(f)
			rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

			m := rep.Model("m")
			if m == nil {
				t.Fatal("model missing")
			}
			if m.ForcedToolChoiceAccepted == nil || *m.ForcedToolChoiceAccepted != tc.wantAcc {
				t.Fatalf("forced_tool_choice_accepted = %v, want %v — the required leg "+
					"must have reached a verdict for the absence below to mean anything",
					m.ForcedToolChoiceAccepted, tc.wantAcc)
			}
			if m.ForcedToolChoice == nil || *m.ForcedToolChoice != tc.wantFtc {
				t.Fatalf("forced_tool_choice = %v, want %v", m.ForcedToolChoice, tc.wantFtc)
			}
			if m.NamedToolChoice != nil {
				t.Errorf("named_tool_choice = %v, want nil — the leg ran where its "+
					"answer could not change the advice", *m.NamedToolChoice)
			}
		})
	}
}

// An inconclusive named leg must stay nil, and the advice must say so. These are
// the two arms nothing could reach before: with no fixture able to reject or
// truncate the NAMED form specifically, "the workaround was refused" and "the
// workaround works" were the same observation, and returning boolPtr(true) from
// the rejection branch went undetected — which would tell an operator to prefer
// a form the backend 4xx's.
func TestCapability_NamedToolChoiceInconclusiveIsNotAVerdict(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*fakeBackend)
	}{
		{"named form is rejected", func(f *fakeBackend) { f.rejectNamedToolChoice = true }},
		{"named form is truncated", func(f *fakeBackend) { f.truncateNamedToolChoice = true }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			// "required" accepted and ignored, so the named leg runs.
			f.toolCallInResponse = false
			tc.setup(f)
			rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

			m := rep.Model("m")
			if m == nil {
				t.Fatal("model missing")
			}
			if m.ForcedToolChoice == nil || *m.ForcedToolChoice {
				t.Fatalf("forced_tool_choice = %v, want false — the named leg only "+
					"runs from the accepted-and-ignored state", m.ForcedToolChoice)
			}
			if m.NamedToolChoice != nil {
				t.Errorf("named_tool_choice = %v, want nil — an inconclusive leg is "+
					"not evidence either way", *m.NamedToolChoice)
			}
			assertNamedHint(t, rep, "could not be established")
		})
	}
}

// The probe-side hint reaches operators through `zs-node init` (findings are
// copied verbatim into the plan's notes) and through `doctor --json`, while the
// doctor table renders its own twin. Two functions stating the same three-way
// fact in near-identical prose agree today only because they were written
// together — so pin this one directly rather than trusting the CLI's copy.
func TestCapability_NamedToolChoiceHintMatchesTheVerdict(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(*fakeBackend)
		wantIn  string
		wantOut []string
	}{
		{
			name:   "named form works",
			setup:  func(f *fakeBackend) { f.honorsOnlyNamedToolChoice = true },
			wantIn: "does force a call on this backend", wantOut: []string{"no working way", "could not be established"},
		},
		{
			name:   "neither form works",
			setup:  func(f *fakeBackend) { f.toolCallInResponse = false },
			wantIn: "no working way", wantOut: []string{"does force a call", "could not be established"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			tc.setup(f)
			rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
			assertNamedHint(t, rep, tc.wantIn, tc.wantOut...)
		})
	}
}

// assertNamedHint finds the accepted-but-not-honored finding and checks its
// hint. It asserts the finding EXISTS first: every "must not contain" below is
// satisfied by a finding that was never emitted.
func assertNamedHint(t *testing.T, rep *Report, wantIn string, wantOut ...string) {
	t.Helper()
	const summary = `tool_choice: "required" is accepted but not honored`
	var hint string
	var found bool
	for _, fd := range rep.Findings {
		if fd.Summary == summary {
			hint, found = fd.Hint, true
		}
	}
	if !found {
		t.Fatalf("no %q finding: %+v", summary, rep.Findings)
	}
	if !strings.Contains(hint, wantIn) {
		t.Errorf("hint = %q, want it to contain %q", hint, wantIn)
	}
	for _, bad := range wantOut {
		if strings.Contains(hint, bad) {
			t.Errorf("hint = %q, must not claim %q", hint, bad)
		}
	}
}

// The named leg must carry the adapted param policy like every other sub-probe.
//
// The VERDICT is not the thing to assert here, and asserting it is the trap:
// postChat re-adapts on its own (see its loop over paramPolicyFields), so a leg
// that drops m.params still reaches the right answer and any outcome-based test
// passes either way. What it loses is the round trip — a rejection plus a retry
// where one call would do, on exactly the reasoning backends whose calls are
// slowest and, on a metered gateway, billed. So assert the COST: the adapted
// step must never appear for this leg.
func TestCapability_NamedToolChoiceCarriesTheParamPolicy(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectMaxTokens = true
	f.honorsOnlyNamedToolChoice = true

	var buf bytes.Buffer
	tr := NewTracer(&buf, nil)
	rep := interrogateT(t, f.URL(), traceOpts(tr))
	if err := tr.Close(); err != nil {
		t.Fatalf("close tracer: %v", err)
	}

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	// Precondition: the fixture really did force an adaptation, or the absence
	// asserted below is guaranteed by the fixture rather than by the code.
	if m.RejectsMaxTokens == nil || !*m.RejectsMaxTokens {
		t.Fatalf("rejects_max_tokens = %v, want true", m.RejectsMaxTokens)
	}
	got := steps(readTrace(t, buf.Bytes()))
	if !got["tool_use.named"] {
		t.Fatalf("the named leg never ran; saw %v", got)
	}
	if got["tool_use.named.adapted"] {
		t.Error("the named leg sent the un-adapted request shape and had to retry — " +
			"it must carry m.params like every other sub-probe")
	}
}

// The named leg must be COUNTED, not just made. ActiveCalls drives the cost
// confirmation an operator sees before a metered run and the call count doctor
// reports afterwards, and every existing assertion on it is a bound
// (len(trace) >= ActiveCalls, ActiveCalls <= 55) — so an uncounted call is
// invisible in both directions. Asserted as a difference between two runs that
// are identical except for whether the leg fires.
func TestCapability_NamedToolChoiceIsCounted(t *testing.T) {
	run := func(t *testing.T, honorsRequired bool) *Report {
		t.Helper()
		f := vLLMBackend(t, "m", 4096)
		f.toolCallInResponse = honorsRequired
		return interrogateT(t, f.URL(), offlineOpts(ModeFull))
	}

	withLeg := run(t, false) // "required" ignored → the named leg runs
	without := run(t, true)  // "required" honored → it does not

	// Precondition: the two runs really do differ in whether the leg fired.
	if m := withLeg.Model("m"); m == nil || m.NamedToolChoice == nil {
		t.Fatalf("the named leg did not run in the first case: %+v", withLeg.Models)
	}
	if m := without.Model("m"); m == nil || m.NamedToolChoice != nil {
		t.Fatalf("the named leg ran in the second case: %+v", without.Models)
	}

	if diff := withLeg.ActiveCalls - without.ActiveCalls; diff != 1 {
		t.Errorf("active calls differ by %d (%d vs %d), want exactly 1 — the named "+
			"leg's request must be counted",
			diff, withLeg.ActiveCalls, without.ActiveCalls)
	}
}

// Both forms rejected is still a real negative — the auto fallback must not
// turn every rejection into an acceptance.

// Both forms rejected is still a real negative — the auto fallback must not
// turn every rejection into an acceptance.
func TestCapability_ToolsRejectedBothForms(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectTools = true
	f.rejectForcedToolChoice = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.ToolUse == nil || *m.ToolUse {
		t.Fatalf("tool_use = %v, want false — neither tool_choice form was accepted", m)
	}
	if m.ToolsAccepted == nil || *m.ToolsAccepted {
		t.Errorf("tools_accepted = %v, want false", m.ToolsAccepted)
	}
	if !hasFinding(rep, "backend rejected tool calling") {
		t.Errorf("expected a tool-rejection finding, got %+v", rep.Findings)
	}
}

// Acceptance and emission are different facts with different fixes: a vLLM
// whose --tool-call-parser doesn't match the chat template accepts the request
// and never emits a call.
func TestCapability_ToolCallsEmittedIsSeparateFromAccepted(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = false
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolsAccepted == nil || !*m.ToolsAccepted {
		t.Errorf("tools_accepted = %v, want true", m.ToolsAccepted)
	}
	if m.ToolCallsEmitted == nil || *m.ToolCallsEmitted {
		t.Errorf("tool_calls_emitted = %v, want false", m.ToolCallsEmitted)
	}
	if !hasFinding(rep, "tool calls accepted but not emitted") {
		t.Errorf("expected an accepted-but-not-emitted finding, got %+v", rep.Findings)
	}
}

// --- false negative 2: reasoning without the reasoning_effort knob ---------

// The operator's report: "laguna is producing reasoning traces and passes 100%
// tools use just fine but your tests fail". A vLLM serving a reasoning model
// emits reasoning natively and rejects reasoning_effort as an unknown argument.
// Deriving the verdict from the effort ladder alone declared it a non-reasoning
// model, which silently disables the Responses tool loop's reasoning replay.
func TestCapability_ReasoningEmittedWithoutEffortKnob(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectReasoning = true     // the knob is unknown here
	f.emitReasoningAlways = true // but the model reasons anyway
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if !m.Reasoning.Supported {
		t.Error("reasoning.supported = false for a backend that emits reasoning content")
	}
	// Advertising an effort the backend rejects turns into a 400 for any client
	// that sets it — responsestochat forwards reasoning.effort as
	// reasoning_effort — so the list must stay empty.
	if len(m.Reasoning.AllowedEfforts) != 0 {
		t.Errorf("allowed_efforts = %v, want empty — every tier was rejected", m.Reasoning.AllowedEfforts)
	}
	if m.ReasoningEmitted == nil || !*m.ReasoningEmitted {
		t.Errorf("reasoning_emitted = %v, want true", m.ReasoningEmitted)
	}
	if m.ReasoningEffortAccepted == nil || *m.ReasoningEffortAccepted {
		t.Errorf("reasoning_effort_accepted = %v, want false", m.ReasoningEffortAccepted)
	}
	if !hasFinding(rep, "emits reasoning but rejects the reasoning_effort knob") {
		t.Errorf("expected a reasoning-without-knob finding, got %+v", rep.Findings)
	}
}

// OpenAI reports reasoning only through usage.completion_tokens_details, with
// no message field at all.
func TestCapability_ReasoningTokensCountAsEmitted(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectReasoning = true
	f.emitReasoningAlways = true
	f.emitReasoningTokens = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.ReasoningEmitted == nil || !*m.ReasoningEmitted {
		t.Fatalf("reasoning_emitted = %v, want true from usage.completion_tokens_details.reasoning_tokens", m)
	}
	if m.Reasoning == nil || !m.Reasoning.Supported {
		t.Errorf("reasoning.supported = %v, want true", m.Reasoning)
	}
}

// The baseline needs a real output budget. On a runtime that counts reasoning
// against max_tokens, the probe's usual 1-16 tokens truncates the model before
// any reasoning reaches the response — so a too-small budget reproduces the
// very false negative the baseline exists to prevent.
func TestCapability_ReasoningBaselineBudget(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectReasoning = true
	f.emitReasoningAlways = true
	f.reasoningMinTokens = 64 // more than the 16 the other probes ask for
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.ReasoningEmitted == nil || !*m.ReasoningEmitted {
		t.Fatalf("reasoning_emitted = %v — the baseline probe must ask for enough tokens "+
			"that a reasoning model isn't truncated before it emits any", m)
	}
}

// Every tier rejected must not erase a baseline that was established by its own
// successful request.
//
// This case is CONCLUSIVE — an empty reasoningEfforts map answers every tier
// with a structured 400, which is a real per-tier verdict. It was named
// "...LadderInconclusive" for a while and asserted nothing of the sort, which
// left the genuinely-inconclusive path (below) with no coverage at all.
func TestCapability_ReasoningLadderAllRejectedKeepsBaseline(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.emitReasoningAlways = true
	f.reasoningEfforts = map[string]bool{} // no tier accepted → structured 400s
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil || !m.Reasoning.Supported {
		t.Fatalf("reasoning.supported = %v, want true — the baseline stands on its own", m)
	}
	if len(m.Reasoning.AllowedEfforts) != 0 {
		t.Errorf("allowed_efforts = %v, want empty", m.Reasoning.AllowedEfforts)
	}
	// Asked and answered, every one — so every one is a rejection a consumer is
	// entitled to act on.
	if got, want := strings.Join(m.EffortsRefused, ","), strings.Join(effortTiers, ","); got != want {
		t.Errorf("efforts_refused = %q, want the full ladder %q", got, want)
	}
	if m.ReasoningEffortAccepted == nil || *m.ReasoningEffortAccepted {
		t.Errorf("reasoning_effort_accepted = %v, want false — the ladder ran to completion",
			m.ReasoningEffortAccepted)
	}
}

// One tier answers with an HTML 500 — a verdict about nothing. It must NOT be
// recorded as a refusal, and it must NOT cost the tiers behind it.
//
// EffortsRefused is what `init --from` and `doctor` both read as "the backend
// refuses this tier". Counting a tier the probe got no answer for as refused
// meant a single upstream blip deleted that tier from an operator's declared
// config and told them the backend had rejected it, in a note quoting a 400 that
// never happened. Sent is not answered.
//
// The ladder used to ABORT on that 500, on the reasoning that a partial ladder
// must not become the allowed set. Measured against a real backend that cost too
// much: Kronk 500s an unrecognized `reasoning_effort` value instead of 400ing it,
// so one bad tier took every standard tier behind it down and the probe reported
// "rejects the reasoning_effort knob" for a deployment that takes medium fine.
// Now it continues, and the ladder is only inconclusive when NOTHING answered —
// so `none`, which sits after the erroring tier, has to come back accepted.
func TestCapability_ReasoningLadderContinuesPastAnUnansweredTier(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.emitReasoningAlways = true
	f.reasoningEfforts = map[string]bool{"none": true} // only "none" 200s; the rest 400
	f.effortServerError = "minimal"                    // ...and this one answers nothing
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	// The invariant this test was written for, unchanged: sent is not answered.
	for _, tier := range m.EffortsRefused {
		if tier == "minimal" {
			t.Errorf("efforts_refused = %v — minimal answered with a 500, which is not a rejection",
				m.EffortsRefused)
		}
	}
	// What the abort used to throw away. "none" is probed after "minimal", so
	// its presence is the proof the ladder kept going.
	if got := strings.Join(m.Reasoning.AllowedEfforts, ","); got != "none" {
		t.Errorf("allowed_efforts = %q, want \"none\" — the tiers after the unanswered one are "+
			"still worth asking, and none of them is a guess: each answered 2xx for itself", got)
	}
	if m.ReasoningEffortAccepted == nil || !*m.ReasoningEffortAccepted {
		t.Errorf("reasoning_effort_accepted = %v, want true — a tier was accepted, so the knob works",
			m.ReasoningEffortAccepted)
	}
	if !m.Reasoning.Supported {
		t.Error("reasoning.supported = false — the baseline was established by its own request")
	}
}

// The other side: when NOTHING answers, there is still no verdict, and the
// finding must not claim the knob was rejected. This is the shape a wedged
// backend makes, and the one the abort was originally protecting against.
func TestCapability_ReasoningLadderAllUnansweredClaimsNoRejection(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.emitReasoningAlways = true
	f.effortServerErrorAll = true // every tier 500s: no verdict anywhere
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if len(m.EffortsRefused) != 0 {
		t.Errorf("efforts_refused = %v, want none — nothing answered", m.EffortsRefused)
	}
	if len(m.Reasoning.AllowedEfforts) != 0 {
		t.Errorf("allowed_efforts = %v, want empty", m.Reasoning.AllowedEfforts)
	}
	if m.ReasoningEffortAccepted != nil {
		t.Errorf("reasoning_effort_accepted = %v, want nil — nothing decided this",
			m.ReasoningEffortAccepted)
	}
	// A sick backend must not cost the whole ladder in requests either.
	var asked int
	for _, tier := range effortTiers {
		if f.sawEffort(tier) {
			asked++
		}
	}
	if asked > maxConsecutiveUndeterminedTiers {
		t.Errorf("asked %d tiers of a backend answering nothing; want at most %d",
			asked, maxConsecutiveUndeterminedTiers)
	}

	var found *Finding
	for i := range rep.Findings {
		if strings.HasPrefix(rep.Findings[i].Summary, "emits reasoning") {
			found = &rep.Findings[i]
		}
	}
	if found == nil {
		t.Fatal("no reasoning finding at all — the operator gets no signal")
	}
	if strings.Contains(found.Summary, "rejects") || strings.Contains(found.Detail, "rejected") {
		t.Errorf("finding claims a rejection nothing observed: %q / %q", found.Summary, found.Detail)
	}
}

// The tool probe has to buy enough tokens for a reasoning model to THINK and
// then call. Measured on a local Qwen3.6-35B: at 128 both legs came back
// finish_reason "length" with all 128 tokens spent on reasoning and no call, so
// the probe learned nothing about a backend whose tool calling works.
//
// reasoningMinTokens models exactly that — the fake withholds the call until the
// budget clears the thinking — so this fails if toolProbeTokens is sized for the
// call alone again.
func TestCapability_ToolProbeBudgetCoversThinkingThenCalling(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	f.thinksBeforeCallingTokens = 512 // more than a call-sized budget, less than 1024

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	m := rep.Model("m")
	if m == nil || m.ToolCallsEmitted == nil {
		t.Fatalf("tool_calls_emitted = nil — the probe truncated before the model could call: %+v", m)
	}
	if !*m.ToolCallsEmitted {
		t.Error("tool_calls_emitted = false for a backend that emits them once given room")
	}
}

// When it DOES truncate, the verdict is still withheld — but the reason has to
// survive, or the model shows no emission row and the Responses A/B quietly
// drops to tool_choice:"auto" with nothing saying why.
func TestCapability_TruncatedToolProbeRecordsWhy(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	f.thinksBeforeCallingTokens = toolProbeTokens * 2 // never fits, whatever the cap

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	m := rep.Model("m")
	if m == nil || m.ToolsAccepted == nil || !*m.ToolsAccepted {
		t.Fatalf("precondition: the backend accepts tools[]: %+v", m)
	}
	if m.ToolCallsEmitted != nil {
		t.Errorf("tool_calls_emitted = %v, want nil — a truncated response is not a verdict", *m.ToolCallsEmitted)
	}
	if m.ToolCallsUndetermined == "" {
		t.Error("no reason recorded — indistinguishable from a model that was never probed")
	}
}

// A backend that serves the endpoint matrix and then stops is ONE event, and
// calling it N embedding models is the expensive way to get it wrong: Embedding
// drops a model from the catalog, from every capability check, and from a config
// `zs-node init` generates. Observed live — a Kronk OOM'd mid-probe, kept
// answering /v1/models and /v1/kronk/*, and 500'd every inference after the
// second one; both of the operator's 35B chat models came out "embedding".
func TestCapability_BackendWedgeIsOneFindingNotNEmbeddings(t *testing.T) {
	f := vLLMBackend(t, "a", 4096)
	f.models = append(f.models, map[string]any{
		"id": "b", "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	f.wedgeAfterChats = 2 // the matrix gets its answers; every model probe fails
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	for _, id := range []string{"a", "b"} {
		if m := rep.Model(id); m == nil || m.Embedding {
			t.Errorf("%s: embedding = true — a backend that stopped answering is not two embedding models", id)
		}
	}
	var backendFinding, perModel int
	for _, fd := range rep.Findings {
		switch {
		case strings.HasPrefix(fd.Summary, "the backend stopped answering"):
			backendFinding++
		case strings.HasPrefix(fd.Summary, "does not serve chat completions"):
			perModel++
		}
	}
	if backendFinding != 1 {
		t.Errorf("backend findings = %d, want exactly 1: %+v", backendFinding, rep.Findings)
	}
	if perModel != 0 {
		t.Errorf("per-model 'does not serve chat' findings = %d, want 0 — that verdict is the mislabel", perModel)
	}
}

// The partial case, and the sharper one: the run holds direct evidence against
// its own conclusion. The endpoint matrix completed a plain chat request against
// this exact model seconds earlier, so a later 500 from it is the backend
// degrading, not a model that turns out not to serve chat.
func TestCapability_MatrixProvenModelIsNeverCalledAnEmbedding(t *testing.T) {
	f := vLLMBackend(t, "a", 4096) // "a" is the matrix representative
	f.models = append(f.models, map[string]any{
		"id": "b", "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	f.wedgeAfterChats = 2
	f.wedgeAfterChatsFor = "a" // only "a" breaks, so this stays the partial path
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if rep.Endpoints.Model != "a" {
		t.Fatalf("precondition: matrix model = %q, want a", rep.Endpoints.Model)
	}
	if !rep.Endpoints.ChatCompletions.OK {
		t.Fatal("precondition: the matrix should have completed a chat request")
	}
	m := rep.Model("a")
	if m == nil || m.Embedding {
		t.Errorf("embedding = true for a model this same run got a 200 chat completion out of")
	}
	if m.ChatProbeFailed == "" {
		t.Error("the failure went unrecorded — it must still be visible, just not as an embedding verdict")
	}
	if rep.Model("b").Embedding {
		t.Error("b was collateral: it answered fine")
	}
	var saw bool
	for _, fd := range rep.Findings {
		if strings.HasPrefix(fd.Summary, "chat probe failed after this same model") {
			saw = true
		}
		if strings.HasPrefix(fd.Summary, "does not serve chat completions") {
			t.Errorf("claimed a non-chat model the matrix had already disproved: %q", fd.Detail)
		}
	}
	if !saw {
		t.Errorf("no finding at all — the missing capability rows need a reason: %+v", rep.Findings)
	}
}

// A wedged runtime does not fail uniformly, and the mixed shape is the one that
// defeated the guard: one model answers with an HTML 500 while the rest simply
// stop answering. Only the 5xx half was ever recorded, so four dead models
// counted as "1 of 4 failed", the all-failed branch stood down, and the ONE
// model that had produced evidence was the one called an embedding — dropped
// from the catalog and from the config `zs-node init` writes.
//
// Had all four returned 500s the old code got this right, which is what made it
// look correct.
func TestCapability_MixedWedgeIsStillOneBackendFinding(t *testing.T) {
	f := vLLMBackend(t, "a", 4096)
	for _, id := range []string{"b", "c", "d"} {
		f.models = append(f.models, map[string]any{
			"id": id, "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	}
	f.wedgeAfterChats = 2 // the matrix gets its answers; every model probe fails
	// "a" and "b" 500, "c" and "d" die at the transport level. "b" is the one
	// that matters: "a" is the matrix representative, so the endpoint-matrix
	// evidence already shielded it from the embedding verdict, while "b" had
	// nothing standing between it and being dropped from the catalog.
	f.wedgeHangsUpFor = map[string]bool{"c": true, "d": true}

	opts := offlineOpts(ModeFull)
	opts.MaxActiveModels = 4 // pinned so the pool can't narrow under a default change
	rep := interrogateT(t, f.URL(), opts)

	for _, id := range []string{"a", "b", "c", "d"} {
		m := rep.Model(id)
		if m == nil {
			t.Fatalf("%s: missing from the report", id)
		}
		if m.Embedding {
			t.Errorf("%s: embedding = true — a backend that stopped answering is not four embedding models", id)
		}
	}
	// The transport failures must be RECORDED, not merely un-verdicted: leaving
	// no trace is what made them count as healthy in the first place.
	for _, id := range []string{"c", "d"} {
		if m := rep.Model(id); m.ChatProbeNoAnswer == "" {
			t.Errorf("%s: chat_probe_no_answer is empty — a model that never answered is indistinguishable from one that did", id)
		}
	}
	for _, id := range []string{"a", "b"} {
		if m := rep.Model(id); m.ChatProbeFailed == "" {
			t.Errorf("%s: chat_probe_failed is empty — the 5xx half must still be recorded", id)
		}
	}
	var backendFinding, perModel int
	var backendDetail string
	for _, fd := range rep.Findings {
		switch {
		case strings.HasPrefix(fd.Summary, "the backend stopped answering"):
			backendFinding++
			backendDetail = fd.Detail
		case strings.HasPrefix(fd.Summary, "does not serve chat completions"):
			perModel++
		}
	}
	if backendFinding != 1 {
		t.Errorf("backend findings = %d, want exactly 1: %+v", backendFinding, rep.Findings)
	}
	// Both failure shapes are present here, so which one the finding QUOTES is a
	// live choice rather than the only option available. It must be the 5xx:
	// that is a status, and often an error page, the operator can search their
	// own logs for, where a transport error only says the socket went away.
	// Counting findings alone leaves that preference free to invert.
	if !strings.Contains(backendDetail, "HTTP 500") {
		t.Errorf("backend detail = %q, want it to quote the 5xx — it is the searchable "+
			"half of a mixed wedge, and a transport error is not", backendDetail)
	}
	if perModel != 0 {
		t.Errorf("per-model 'does not serve chat' findings = %d, want 0 — that verdict is the mislabel", perModel)
	}
}

// The partial transport case: one model stops answering while the rest of the
// backend is fine. There is no backend-wide event to report, so the run owes the
// operator a per-model reason — and it must not be an embedding verdict, because
// a connection that died carries no evidence about the model behind it.
func TestCapability_UnansweredModelIsReportedNotCalledAnEmbedding(t *testing.T) {
	f := vLLMBackend(t, "a", 4096) // "a" is the matrix representative
	f.models = append(f.models, map[string]any{
		"id": "b", "object": "model", "max_model_len": 4096, "owned_by": "vllm"})
	f.wedgeAfterChats = 2
	f.wedgeAfterChatsFor = "b" // only "b" breaks, and it breaks by not answering
	f.wedgeHangsUpFor = map[string]bool{"b": true}
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	b := rep.Model("b")
	if b == nil {
		t.Fatal("b: missing from the report")
	}
	if b.Embedding {
		t.Error("b: embedding = true for a model whose connection died before it could say anything")
	}
	if b.ChatProbeNoAnswer == "" {
		t.Error("b: chat_probe_no_answer is empty — the failure left no trace at all")
	}
	if b.ChatProbeFailed != "" {
		t.Errorf("b: chat_probe_failed = %q — a transport error is not a server error; keeping them apart is what "+
			"stops a dropped connection from reaching the embedding verdict", b.ChatProbeFailed)
	}
	if rep.Model("a").Embedding || rep.Model("a").ChatProbeNoAnswer != "" {
		t.Error("a was collateral: it answered fine")
	}
	var saw bool
	for _, fd := range rep.Findings {
		if strings.HasPrefix(fd.Summary, "chat probe got no answer") {
			saw = true
			if fd.Model != "b" {
				t.Errorf("finding names model %q, want b", fd.Model)
			}
			// Exactly warn, not merely "not info". Error would fail doctor
			// outright on a PARTIAL wedge, turning one unreachable model into a
			// hard CI failure for a backend that is serving everything else.
			if fd.Severity != SeverityWarn {
				t.Errorf("severity = %q, want warn — this is a gap in the run, not a "+
					"fact about the model, and not a reason to fail the whole exam",
					fd.Severity)
			}
		}
		if strings.HasPrefix(fd.Summary, "the backend stopped answering") {
			t.Errorf("claimed a backend-wide outage from one model: %q", fd.Detail)
		}
	}
	if !saw {
		t.Errorf("no finding at all — the missing capability rows need a reason: %+v", rep.Findings)
	}
}

// A model that neither reasons nor takes the knob is still correctly reported
// as a non-reasoning model — the baseline must not turn every model into one.
func TestCapability_NoReasoningStaysUnsupported(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectReasoning = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if m.Reasoning.Supported {
		t.Error("reasoning.supported = true for a backend that neither emits reasoning nor takes the knob")
	}
	if m.ReasoningEmitted == nil || *m.ReasoningEmitted {
		t.Errorf("reasoning_emitted = %v, want false", m.ReasoningEmitted)
	}
}

// --- false negative 3: a degenerate probe image ----------------------------

// Reported against xAI's grok-4.5, which takes images perfectly well: the probe
// sent a 1×1 fully-transparent PNG, the backend refused it during image
// preprocessing, and that got recorded as "this model is text-only" — which the
// doctor then reported as a config-vs-backend FAILURE.
//
// A rejection of one degenerate image is not a statement about image support.
func TestCapability_VisionSurvivesMinimumImageSize(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectSmallImages = true // accepts the 32×32 probe image, refuses the 1×1
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if !containsString(m.InputModalities, "image") {
		t.Fatalf("input_modalities = %v, want image — the backend accepts ordinary images "+
			"and only refused a degenerate one", m.InputModalities)
	}
}

// The other half: when a backend refuses BOTH probe images but its complaint is
// about the image rather than the capability, the probe must record nothing and
// leave the field to the catalog. Writing a negative from an unrecognized error
// is what un-advertises a capability the operator has.
func TestCapability_ImageComplaintIsNotACapabilityVerdict(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectImages = true
	f.rejectImageMessage = "Invalid image: unable to decode the provided image data"
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if containsString(m.InputModalities, "image") {
		t.Errorf("input_modalities = %v — nothing established image support", m.InputModalities)
	}
	if m.origin("input_modalities") == OriginProbe {
		t.Errorf("the probe claimed input_modalities (%v) from an error about the IMAGE, "+
			"not about the model's capability", m.InputModalities)
	}
	if !hasFinding(rep, "image input left undecided") {
		t.Errorf("expected an inconclusive-vision finding, got %+v", rep.Findings)
	}
}

// A genuine capability rejection must still be recorded — the guard above must
// not blind the probe to the case it exists for (a text-only deployment).
func TestCapability_TextOnlyStillDetected(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectImages = true // default message names the capability
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if containsString(m.InputModalities, "image") {
		t.Errorf("input_modalities = %v, want no image", m.InputModalities)
	}
	if m.origin("input_modalities") != OriginProbe {
		t.Errorf("origin = %q, want probe — a stated capability rejection IS a verdict",
			m.origin("input_modalities"))
	}
	if m.ImageRejection == "" {
		t.Error("the upstream's own message was not recorded — the doctor quotes it")
	}
}

// rejectsImageInput is the gate on all of the above, so pin its judgement
// directly against the two families of message.
func TestRejectsImageInput(t *testing.T) {
	cases := []struct {
		msg  string
		want bool
	}{
		// About the model — a real verdict.
		{"This model does not support image input", true},
		{"model is text-only", true},
		{"Unsupported content type 'image_url' for this model", true},
		{"this model doesn't support image inputs", true},
		// About the image — not a verdict.
		{"Invalid image: unable to decode the provided image data", false},
		{"image dimensions are below the minimum supported size", false},
		{"The image is too small", false},
		{"unsupported image format: only jpeg and png are accepted", false},
		{"failed to download the image from the provided url", false},
		{"invalid base64 in image_url", false},
		// Unrecognized — inconclusive, never a negative.
		{"something went sideways", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := rejectsImageInput(tc.msg); got != tc.want {
			t.Errorf("rejectsImageInput(%q) = %v, want %v", tc.msg, got, tc.want)
		}
	}
}

// containsString is a small readability helper for the modality assertions.
func containsString(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// --- false negative 4: the probe's own request shape ------------------------

// OpenAI's reasoning models reject max_tokens ("use max_completion_tokens")
// and a non-default temperature. The probe sent both on every request, so the
// chat floor 400'd and the ENTIRE active suite aborted — against a backend the
// node's own startup gate (which sends neither field) boots against happily.
func TestEndpoints_ChatFloorSurvivesRequestShapeRejection(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectMaxTokens = true
	f.rejectTemperature = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if !rep.Endpoints.ChatCompletions.OK {
		t.Fatalf("chat floor failed against a serveable backend: %+v", rep.Endpoints.ChatCompletions)
	}
	if hasFinding(rep, "POST /chat/completions failed") {
		t.Error("recorded a chat-floor failure for a backend that serves chat fine")
	}
	if rep.HasErrors() {
		t.Errorf("error-severity findings against a serveable backend: %+v", rep.Findings)
	}
	// The whole point: the suite must keep going and actually probe the model.
	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.Embedding {
		t.Error("model marked as an embedding model — the request-shape 4xx was read as 'not a chat model'")
	}
	if m.ToolsAccepted == nil {
		t.Error("capabilities were never probed — the suite aborted at the floor")
	}
	if m.RejectsMaxTokens == nil || !*m.RejectsMaxTokens {
		t.Errorf("rejects_max_tokens = %v, want true", m.RejectsMaxTokens)
	}
	if !hasFinding(rep, "backend rejects max_tokens and temperature") {
		t.Errorf("expected a request-shape finding, got %+v", rep.Findings)
	}
}

// The adaptation must carry across every sub-probe, not be rediscovered (or
// worse, forgotten) by each one.
func TestCapability_RequestShapeAdaptationCarriesForward(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.rejectMaxTokens = true
	f.emitReasoningAlways = true
	f.toolCallInResponse = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolsAccepted == nil || !*m.ToolsAccepted {
		t.Errorf("tools_accepted = %v — the tool probe re-sent max_tokens and got rejected", m.ToolsAccepted)
	}
	if m.ReasoningEmitted == nil || !*m.ReasoningEmitted {
		t.Errorf("reasoning_emitted = %v — the reasoning baseline re-sent max_tokens", m.ReasoningEmitted)
	}
}

// rejectsParam has to tell "this field is unsupported" from "this field's
// VALUE is out of range". Confusing them would silently disable probeMaxOutput,
// which deliberately provokes the ceiling message.
func TestRejectsParam_IgnoresValueCeilings(t *testing.T) {
	cases := []struct {
		msg   string
		param string
		want  bool
	}{
		{"Unsupported parameter: 'max_tokens' is not supported with this model. Use 'max_completion_tokens' instead.", "max_tokens", true},
		{"Unsupported value: 'temperature' does not support 0 with this model. Only the default (1) is supported.", "temperature", true},
		{"unrecognized request argument supplied: max_tokens", "max_tokens", true},
		// The ceiling probeMaxOutput provokes — must NOT re-shape the request.
		{"max_tokens must be at most 4096", "max_tokens", false},
		{"This model's maximum context length is 8192 tokens, however you requested max_tokens", "max_tokens", false},
		// The cases the ceiling guard actually exists for: a ceiling message
		// that ALSO carries rejection wording. Without the guard these read as
		// "the field is unsupported", the probe renames it to
		// max_completion_tokens, and probeMaxOutput silently stops discovering
		// the ceiling it was provoking.
		{"max_tokens is not supported to be greater than 4096 for this model", "max_tokens", false},
		{"Invalid parameter: max_tokens exceeds the maximum of 8192", "max_tokens", false},
		{"Unsupported value: max_tokens must be at most 2048", "max_tokens", false},
		{"tool calling is not enabled on this server", "max_tokens", false},
		{"unrecognized request argument supplied: reasoning_effort", "temperature", false},
	}
	for _, tc := range cases {
		if got := rejectsParam(tc.msg, tc.param); got != tc.want {
			t.Errorf("rejectsParam(%q, %q) = %v, want %v", tc.msg, tc.param, got, tc.want)
		}
	}
}

// The ceiling probe must still work on a backend that renamed the field —
// otherwise fixing the shape rejection would break max-output discovery.
func TestCapability_MaxOutputCeilingUnderRenamedField(t *testing.T) {
	f := vLLMBackend(t, "m", 0)
	f.rejectMaxTokens = true
	f.maxOutputTokenCeil = 2048
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.MaxOutputTokens != 2048 {
		t.Errorf("max_output_tokens = %d, want 2048 — the ceiling must be read through max_completion_tokens too",
			m.MaxOutputTokens)
	}
}

// A runtime with no reasoning parser configured leaves the chain-of-thought in
// the visible content channel. That must count as "this model reasons" —
// reading it as a non-reasoning model un-advertises a real capability AND
// silently disables Responses tool-loop reasoning replay.
func TestResponseHasReasoning_InlineThinkCounts(t *testing.T) {
	body := []byte(`{"choices":[{"index":0,"message":{"role":"assistant",
	  "content":"<think>let me work through this</think>The answer is 42."}}]}`)
	if !responseHasReasoning(body) {
		t.Error("inline <think> not recognized as reasoning")
	}
	if !responseHasInlineReasoning(body) {
		t.Error("responseHasInlineReasoning did not flag an inline block")
	}
}

// Absence of an inline tag is not evidence of anything — the well-behaved case
// uses the structured field, which must keep working on its own.
func TestResponseHasReasoning_InlineIsPositiveSignalOnly(t *testing.T) {
	structured := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"hi","reasoning_content":"thought"}}]}`)
	if !responseHasReasoning(structured) {
		t.Error("structured reasoning stopped being detected")
	}
	if responseHasInlineReasoning(structured) {
		t.Error("structured reasoning was misread as inline")
	}
	plain := []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"just an answer"}}]}`)
	if responseHasReasoning(plain) || responseHasInlineReasoning(plain) {
		t.Error("a plain answer was read as reasoning")
	}
}

// An enumerated allow-list is a capability statement, not a complaint about the
// bytes sent. z.ai answers a text-only model this way, and reading it as
// inconclusive made doctor report "image input could not be established"
// against a config that had correctly declared input_modalities: ["text"].
func TestRejectsImageInput_EnumeratedAllowListIsConclusive(t *testing.T) {
	conclusive := []string{
		"messages.content.type is invalid, allowed values: ['text']",
		`content.type must be one of "text"`,
		"allowed types: [text]",
	}
	for _, msg := range conclusive {
		if !rejectsImageInput(msg) {
			t.Errorf("rejectsImageInput(%q) = false, want true — the allow-list names the model's content types", msg)
		}
	}

	// An allow-list that DOES offer an image part says the opposite, and a
	// complaint about the bytes is still about the bytes.
	inconclusive := []string{
		"messages.content.type is invalid, allowed values: ['text', 'image_url']",
		"content.type must be one of text, image_url",
		"invalid image: could not decode",
		"image too small",
		// No allow-list at all, and no capability wording: still no verdict.
		"unexpected error processing request",
	}
	for _, msg := range inconclusive {
		if rejectsImageInput(msg) {
			t.Errorf("rejectsImageInput(%q) = true, want false — this is not a capability verdict", msg)
		}
	}
}

// The window bound stops an unrelated later mention of "image" from flipping a
// genuine text-only allow-list, and vice versa.
func TestRejectsImageInput_AllowListWindowIsBounded(t *testing.T) {
	long := "allowed values: ['text']. " + strings.Repeat("x", 200) + " image"
	if !rejectsImageInput(long) {
		t.Error("a distant mention of image defeated a text-only allow-list")
	}
}

// A reasoning model spends its output budget thinking before it ever starts a
// tool call, so a tight cap truncates the response and "tool calls emitted"
// reads false for a backend that emits them fine. glm-5.2 burns ~22 reasoning
// tokens on the probe prompt; the old 16-token forced leg could never reach the
// call. Truncation is evidence about the budget, not about the parser.
func TestResponseHitLengthCap(t *testing.T) {
	for _, reason := range []string{"length", "max_tokens", "max_output_tokens"} {
		body := []byte(`{"choices":[{"index":0,"finish_reason":"` + reason + `","message":{"role":"assistant","content":""}}]}`)
		if !responseHitLengthCap(body) {
			t.Errorf("finish_reason %q not recognized as a truncation", reason)
		}
	}
	done := []byte(`{"choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"hi"}}]}`)
	if responseHitLengthCap(done) {
		t.Error("a completed response was read as truncated")
	}
	if responseHitLengthCap([]byte(`not json`)) {
		t.Error("unparseable body read as truncated")
	}
}

// The probe must not write tool_calls_emitted: false off a truncated response,
// and must stay silent rather than warn about a parser it has no evidence
// against.
func TestCapability_TruncatedToolCallIsNotAParserVerdict(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = false // accepts tools[], returns no call...
	f.finishReason = "length"    // ...because it ran out of budget

	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))
	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolCallsEmitted != nil {
		t.Errorf("tool_calls_emitted = %v recorded from a truncated response, want no verdict", *m.ToolCallsEmitted)
	}
	if hasFinding(rep, "tool calls accepted but not emitted") {
		t.Errorf("warned about the tool-call parser on a truncated response: %+v", rep.Findings)
	}
	// Tools were still accepted — that part IS established.
	if m.ToolsAccepted == nil || !*m.ToolsAccepted {
		t.Errorf("tools_accepted = %v, want true", m.ToolsAccepted)
	}
}

// An emission verdict without an acceptance verdict is a state the probe must
// never produce. capability.go writes ToolCallsEmitted only inside the branch
// that has already set ToolsAccepted, so `ToolCallsEmitted != nil` implies
// `ToolsAccepted != nil` — and the pair is what makes the verdict readable at
// all. On its own, "no tool calls came back" says nothing: the backend may have
// refused tools[] outright, which is a different defect with a different fix.
// reportToolCallsEmitted in internal/cli is built on the implication (it returns
// early unless tools were accepted), so a probe change that broke it would give
// operators an emission row with no acceptance row above it and no hint that the
// two disagree.
//
// Swept across the tool-probe outcome space rather than asserted once, because
// the branch that would break this is the ERROR path — the shapes where the
// probe records nothing, or records only half.
//
// This assertion used to live in internal/cli as
// TestDoctor_ToolCallsEmittedIsNeverSoleEvidence, guarding a doctor-side
// predicate that restated the row conditions a second time (ND9-c deleted it).
// It is a fact about what this package writes, so it belongs here.
func TestCapability_EmissionVerdictNeverWithoutAcceptance(t *testing.T) {
	tests := []struct {
		name string
		tune func(*fakeBackend)
		// wantVerdict marks the shapes that MUST record an emission verdict.
		// Without it the implication is satisfiable by never recording one at
		// all, and a probe that stopped writing ToolCallsEmitted entirely would
		// pass every case here.
		wantVerdict bool
	}{
		{"calls emitted", func(f *fakeBackend) { f.toolCallInResponse = true }, true},
		{"accepted, no call", func(f *fakeBackend) { f.toolCallInResponse = false }, true},
		{"tools rejected", func(f *fakeBackend) { f.rejectTools = true }, false},
		{"markup leaked instead of a parsed call", func(f *fakeBackend) {
			f.toolCallInResponse = false
			f.leakToolCallMarkup = true
		}, true},
		{"truncated before any call", func(f *fakeBackend) {
			f.toolCallInResponse = false
			f.finishReason = "length"
		}, false},
		{"untrustworthy 500 on the tool request", func(f *fakeBackend) { f.toolHTML500 = true }, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := vLLMBackend(t, "m", 4096)
			tc.tune(f)

			m := interrogateT(t, f.URL(), offlineOpts(ModeFull)).Model("m")
			if m == nil {
				t.Fatal("model missing")
			}
			if m.ToolCallsEmitted != nil && m.ToolsAccepted == nil {
				t.Errorf("tool_calls_emitted = %v with tool_use unrecorded — an emission verdict "+
					"nothing can interpret", *m.ToolCallsEmitted)
			}
			if got := m.ToolCallsEmitted != nil; got != tc.wantVerdict {
				t.Errorf("recorded an emission verdict = %v, want %v", got, tc.wantVerdict)
			}
		})
	}
}

// The tool probe must ASK for the call it is trying to observe. The shared "hi"
// prompt does not, and a backend that treats tool_choice:"required" leniently
// (z.ai answers 200) then returns no tool_calls simply because nothing warranted
// one — which the probe reported as a broken tool-call parser.
func TestToolProbe_PromptAsksForTheCall(t *testing.T) {
	if !strings.Contains(toolProbePrompt, "zs_probe_echo") {
		t.Errorf("toolProbePrompt %q does not name the tool it offers", toolProbePrompt)
	}
	if toolProbePrompt == probePrompt {
		t.Error("the tool probe reuses the unmotivated shared prompt")
	}
}

// The two tool legs ask different questions and must use different prompts.
// The emission leg asks for the call (otherwise a lenient backend returns none
// and the parser gets blamed); the forcing leg deliberately does NOT, because a
// prompt that warrants a call cannot tell "required was honored" from "the model
// would have called anyway".
func TestToolProbe_LegsUseTheirOwnPrompts(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true

	seen := map[string]string{} // tool_choice -> prompt
	f.onChat = func(req chatRequest) {
		if len(req.Tools) == 0 || len(req.Messages) == 0 {
			return
		}
		var content, choice string
		_ = json.Unmarshal(req.Messages[0].Content, &content)
		_ = json.Unmarshal(req.ToolChoice, &choice)
		seen[choice] = content
	}
	interrogateT(t, f.URL(), offlineOpts(ModeFull))

	if got := seen["auto"]; got != toolProbePrompt {
		t.Errorf(`the "auto" (emission) leg sent %q, want the motivated prompt %q`, got, toolProbePrompt)
	}
	if got := seen["required"]; got != probePrompt {
		t.Errorf(`the "required" (forcing) leg sent %q, want the unmotivated prompt %q`, got, probePrompt)
	}
}

// A backend that accepts tool_choice:"required" and ignores it is worse for a
// client than one that rejects it — the client gets a plain answer where it
// required a call, with no error to notice. The two must be distinguishable.
func TestToolProbe_AcceptedButNotHonoredIsDistinctFromRejected(t *testing.T) {
	// Accepted and honored: the fake emits a call for any tools[] request.
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = true
	m := interrogateT(t, f.URL(), offlineOpts(ModeFull)).Model("m")
	if m.ForcedToolChoiceAccepted == nil || !*m.ForcedToolChoiceAccepted ||
		m.ForcedToolChoice == nil || !*m.ForcedToolChoice {
		t.Errorf("honored: accepted=%v honored=%v, want true/true", m.ForcedToolChoiceAccepted, m.ForcedToolChoice)
	}

	// Rejected outright.
	f2 := vLLMBackend(t, "m", 4096)
	f2.toolCallInResponse = true
	f2.rejectForcedToolChoice = true
	m2 := interrogateT(t, f2.URL(), offlineOpts(ModeFull)).Model("m")
	if m2.ForcedToolChoiceAccepted == nil || *m2.ForcedToolChoiceAccepted {
		t.Errorf("rejected: accepted=%v, want false", m2.ForcedToolChoiceAccepted)
	}
	if m2.ForcedToolChoice == nil || *m2.ForcedToolChoice {
		t.Errorf("rejected: honored=%v, want false", m2.ForcedToolChoice)
	}
	// Tool calling itself still works — that is the whole point of the split.
	if m2.ToolUse == nil || !*m2.ToolUse {
		t.Errorf("rejected: tool_use=%v, want true", m2.ToolUse)
	}
}

// Real over-limit wordings from the providers this probe now runs against,
// hosted included. The table is the regression guard for two distinct traps.
//
// The dated-model-id row is the one that motivated whole-token parsing: hosted
// providers name the model in the rejection, model ids carry dates, and a
// digit-run scan mines "20250929" out of claude-sonnet-4-5-20250929 — a number
// that beats the real cap and lands nonsense in the operator's config. It only
// became reachable when the probe stopped being gated to self-hosted runtimes.
//
// The context-length rows are the other trap: that number is the WINDOW, and
// recording it as an output cap makes the operator unroutable.
func TestParseTokenCeiling_RealProviderWordings(t *testing.T) {
	cases := []struct {
		name     string
		msg      string
		wantVal  uint64
		wantKind tokenCeilingKind
	}{
		{
			name:     "anthropic names a dated model id",
			msg:      "max_tokens: 1073741824 > 64000, which is the maximum allowed number of output tokens for claude-sonnet-4-5-20250929",
			wantVal:  64000,
			wantKind: ceilingOutput,
		},
		{
			name:     "anthropic opus, smaller cap than the date",
			msg:      "max_tokens: 1073741824 > 4096, which is the maximum allowed number of output tokens for claude-3-opus-20240229",
			wantVal:  4096,
			wantKind: ceilingOutput,
		},
		{
			name:     "openai names a dated model id",
			msg:      "max_tokens is too large: 1073741824. This model supports at most 16384 completion tokens, however you requested 1073741824 tokens for gpt-4o-2024-08-06.",
			wantVal:  16384,
			wantKind: ceilingOutput,
		},
		{
			// The year component alone beats a small cap and is well inside the
			// credible bound, so the bound cannot save this one — only refusing
			// to mine digits out of an identifier does. Without whole-token
			// parsing this yields 2024.
			name:     "a small cap loses to the year in a dated model id",
			msg:      "This model supports at most 1024 completion tokens for gpt-4o-mini-2024-07-18.",
			wantVal:  1024,
			wantKind: ceilingOutput,
		},
		{
			name:     "vllm quotes the context length, not an output cap",
			msg:      "This model's maximum context length is 32768 tokens. However, you requested 1073741832 tokens (8 in the messages, 1073741824 in the completion). Please reduce the length of the messages or completion.",
			wantVal:  32768,
			wantKind: ceilingContext,
		},
		{
			name:     "plain max_tokens ceiling",
			msg:      "max_tokens must be at most 8192",
			wantVal:  8192,
			wantKind: ceilingOutput,
		},
		{
			name:     "a large context window is credible; the same number as an output cap would not be",
			msg:      "This model's maximum context length is 10485760 tokens.",
			wantVal:  10485760,
			wantKind: ceilingContext,
		},
		{
			name:     "unrecognized wording is evidence about nothing",
			msg:      "Internal server error while processing request 4815162342",
			wantVal:  0,
			wantKind: ceilingNone,
		},
		{
			name:     "the bare status errText renders for a non-JSON body",
			msg:      "HTTP 400",
			wantVal:  0,
			wantKind: ceilingNone,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotVal, gotKind := parseTokenCeiling(tc.msg)
			if gotVal != tc.wantVal || gotKind != tc.wantKind {
				t.Errorf("parseTokenCeiling = (%d, %v), want (%d, %v)",
					gotVal, gotKind, tc.wantVal, tc.wantKind)
			}
		})
	}
}

// An out-of-bounds figure is refused rather than recorded: an "output cap" far
// above anything a model honors is a number the parser mis-attributed, not a
// limit worth advertising.
func TestParseTokenCeiling_RejectsIncredibleValues(t *testing.T) {
	// 10485760 is a real context window but an absurd output cap.
	if v, k := parseTokenCeiling("max_tokens must be at most 10485760"); k != ceilingNone || v != 0 {
		t.Errorf("got (%d, %v), want no verdict — that figure is not a credible output ceiling", v, k)
	}
	// The same figure IS credible as a window.
	if v, k := parseTokenCeiling("maximum context length is 10485760 tokens"); k != ceilingContext || v != 10485760 {
		t.Errorf("got (%d, %v), want (10485760, ceilingContext)", v, k)
	}
}

// --- false positive 1: a 2xx from a permissive gateway ---------------------

// The mirror image of everything above, and the one that shipped. The effort
// ladder asked "does this tier return 2xx?" and read yes as support. api.x.ai
// answers 2xx to reasoning_effort "minimal" and "xhigh" on grok-4.5 — both its
// own docs and its models.dev card say low/medium/high — so the wizard wrote
// two tiers into the config that the backend accepts and ignores. Nothing
// errors: the client offers the user a setting, the user pays for a request
// that reasons exactly as it would have anyway, and no log anywhere says so.
//
// A 4xx is evidence about that request, not about the capability. This is the
// same sentence with the status flipped.
const permissiveGatewayCatalog = `{
  "xai": {
    "id": "xai", "name": "xAI", "api": "http://127.0.0.1/v1",
    "models": { "grok-4.5": {
      "id": "grok-4.5", "family": "grok", "tool_call": true, "reasoning": true,
      "reasoning_options": [{ "type": "effort", "values": ["low", "medium", "high"] }],
      "modalities": { "input": ["text"], "output": ["text"] },
      "limit": { "context": 500000, "output": 64000 },
      "cost": { "input": 2, "output": 6 }
    }}
  }
}`

// catalogServer serves a models.dev document and returns its URL.
func catalogServer(t *testing.T, doc string) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, doc)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// effortsAsked records every reasoning_effort value the probe actually sent, so
// a test can assert on the QUESTIONS rather than only on the answers. The
// distinction is the whole fix: asserting the recorded list alone would pass
// against a fake that simply refused the tiers it was never told about.
func effortsAsked(f *fakeBackend) *[]string {
	asked := &[]string{}
	f.onChat = func(r chatRequest) {
		if r.ReasoningEffort != "" {
			*asked = append(*asked, r.ReasoningEffort)
		}
	}
	return asked
}

func TestCapability_EffortLadderBoundedByModelCard(t *testing.T) {
	f := vLLMBackend(t, "grok-4.5", 500000)
	f.emitReasoning = true
	// reasoningEfforts nil means EVERY tier is accepted — the permissive
	// gateway, and the only fixture that can reproduce the bug.
	asked := effortsAsked(f)
	rep := interrogateT(t, f.URL(), Options{Mode: ModeFull, CatalogURL: catalogServer(t, permissiveGatewayCatalog)})

	m := rep.Model("grok-4.5")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if got := strings.Join(m.Reasoning.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed_efforts = %q, want \"low,medium,high\" — the backend 2xx'd every tier, "+
			"but acceptance is not capability and the card documents three", got)
	}
	if m.Reasoning.DefaultEffort != "medium" {
		t.Errorf("default_effort = %q, want medium", m.Reasoning.DefaultEffort)
	}
	// The load-bearing half: the undocumented tiers were never SENT. Without
	// this the test passes on the old code as soon as a fake starts refusing
	// them, which is precisely the fake this bug proves reality is not.
	if got := strings.Join(*asked, ","); got != "low,medium,high" {
		t.Errorf("efforts asked about = %q, want \"low,medium,high\" — a tier the card "+
			"doesn't document is a question whose 2xx the probe cannot interpret", got)
	}
	if len(m.EffortsRefused) != 0 {
		t.Errorf("efforts_refused = %v, want none — this backend accepted everything it was asked", m.EffortsRefused)
	}
	if !hasFinding(rep, "reasoning efforts probed against the model card") {
		t.Errorf("expected a card-bounded finding so the operator can widen the list, got %+v", rep.Findings)
	}
}

// Bounding the ladder must not cost the probe its actual job. OriginProbe still
// outranks OriginCatalog because a deployment can LACK what the card claims —
// so a documented tier this backend rejects is still dropped.
func TestCapability_CardBoundedLadderStillNarrows(t *testing.T) {
	const cardWithNone = `{
	  "xai": {
	    "id": "xai", "name": "xAI", "api": "http://127.0.0.1/v1",
	    "models": { "grok-4.3": {
	      "id": "grok-4.3", "family": "grok", "tool_call": true, "reasoning": true,
	      "reasoning_options": [{ "type": "effort", "values": ["none", "low", "medium", "high"] }],
	      "modalities": { "input": ["text"], "output": ["text"] },
	      "limit": { "context": 500000, "output": 64000 },
	      "cost": { "input": 2, "output": 6 }
	    }}
	  }
	}`
	f := vLLMBackend(t, "grok-4.3", 500000)
	f.emitReasoning = true
	f.reasoningEfforts = map[string]bool{"low": true, "medium": true, "high": true} // "none" 400s
	asked := effortsAsked(f)
	rep := interrogateT(t, f.URL(), Options{Mode: ModeFull, CatalogURL: catalogServer(t, cardWithNone)})

	m := rep.Model("grok-4.3")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if got := strings.Join(m.Reasoning.AllowedEfforts, ","); got != "low,medium,high" {
		t.Errorf("allowed_efforts = %q, want \"low,medium,high\" — the card lists none, this backend refuses it", got)
	}
	// It was asked about, which is what makes dropping it a verdict rather than
	// an omission — and what lets the doctor call it a rejection.
	if got := strings.Join(*asked, ","); got != "none,low,medium,high" {
		t.Errorf("efforts asked about = %q, want the card's four", got)
	}
	if got := strings.Join(m.EffortsRefused, ","); got != "none" {
		t.Errorf("efforts_refused = %q, want \"none\" — the one tier that answered no", got)
	}
}

// No card, no bound: a self-hosted model models.dev has never heard of still
// gets the full built-in taxonomy, because there is nothing better to go on.
func TestCapability_NoModelCardWalksFullLadder(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.emitReasoning = true
	asked := effortsAsked(f)
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil || m.Reasoning == nil {
		t.Fatalf("no reasoning recorded: %+v", m)
	}
	if got, want := strings.Join(*asked, ","), strings.Join(effortTiers, ","); got != want {
		t.Errorf("efforts asked about = %q, want the full taxonomy %q", got, want)
	}
	if got, want := strings.Join(m.Reasoning.AllowedEfforts, ","), strings.Join(effortTiers, ","); got != want {
		t.Errorf("allowed_efforts = %q, want %q", got, want)
	}
	if hasFinding(rep, "reasoning efforts probed against the model card") {
		t.Errorf("card-bounded finding raised with no card in play: %+v", rep.Findings)
	}
}

// A card that names tiers the backend rejects wholesale still lands on the
// reasons-but-no-knob branch — bounding the ladder must not change the verdict
// for a deployment whose runtime doesn't implement reasoning_effort at all.
func TestCapability_CardBoundedLadderRejectedEntirely(t *testing.T) {
	f := vLLMBackend(t, "grok-4.5", 500000)
	f.rejectReasoning = true     // the knob is unknown here
	f.emitReasoningAlways = true // but the model reasons anyway
	rep := interrogateT(t, f.URL(), Options{Mode: ModeFull, CatalogURL: catalogServer(t, permissiveGatewayCatalog)})

	m := rep.Model("grok-4.5")
	if m == nil || m.Reasoning == nil || !m.Reasoning.Supported {
		t.Fatalf("reasoning.supported = %v, want true — the baseline stands on its own", m)
	}
	if len(m.Reasoning.AllowedEfforts) != 0 {
		t.Errorf("allowed_efforts = %v, want empty — every tier was rejected", m.Reasoning.AllowedEfforts)
	}
	if !hasFinding(rep, "emits reasoning but rejects the reasoning_effort knob") {
		t.Errorf("expected the reasoning-without-knob finding, got %+v", rep.Findings)
	}
}

// models.dev splits one question across two shapes: `effort` enumerates the
// depth tiers and `toggle` says reasoning can be turned off. A card carrying
// both names the off switch in neither's values, so bounding the ladder to the
// effort values alone would stop probing the disable knob on every such model.
//
// The expansion is ladder-only. What the CATALOG claims stays the card's own
// values — widening that would advertise a tier nothing verified, which is the
// bug this whole section exists to prevent.
func TestCatalog_EffortLadderCoversTheOffSwitch(t *testing.T) {
	withToggle := catalogEntry{
		Reasoning: true,
		ReasoningOptions: []struct {
			Type   string   `json:"type"`
			Values []string `json:"values"`
		}{
			{Type: "toggle"},
			{Type: "effort", Values: []string{"low", "medium", "high"}},
		},
	}
	if got := strings.Join(withToggle.effortLadder(), ","); got != "low,medium,high,off,none" {
		t.Errorf("effortLadder = %q, want the card's tiers plus both off-switch spellings", got)
	}
	if got := strings.Join(withToggle.effortValues(), ","); got != "low,medium,high" {
		t.Errorf("effortValues = %q, want the card verbatim — the toggle expansion is for the probe, "+
			"not for what the catalog advertises", got)
	}

	// A bare toggle names no tiers, so it bounds nothing: the probe falls back
	// to the full taxonomy rather than being narrowed to off/none.
	bare := catalogEntry{
		Reasoning: true,
		ReasoningOptions: []struct {
			Type   string   `json:"type"`
			Values []string `json:"values"`
		}{{Type: "toggle"}},
	}
	if got := bare.effortLadder(); len(got) != 0 {
		t.Errorf("effortLadder = %v, want none — a bare toggle is not a taxonomy", got)
	}

	// And a card that already spells its off switch as an effort value (xai's
	// grok-4.3) must not grow a duplicate.
	spelled := catalogEntry{
		Reasoning: true,
		ReasoningOptions: []struct {
			Type   string   `json:"type"`
			Values []string `json:"values"`
		}{
			{Type: "toggle"},
			{Type: "effort", Values: []string{"none", "low", "high"}},
		},
	}
	if got := strings.Join(spelled.effortLadder(), ","); got != "none,low,high,off" {
		t.Errorf("effortLadder = %q, want no duplicate none", got)
	}
}

// A runtime with no tool-call parser doesn't just fail to emit calls — it
// returns the model's raw template markup as the answer. That is a conclusive
// verdict where "accepted but not emitted" is only a suspicion, so it must be
// reported as a warning naming the real cause.
func TestCapability_ToolCallMarkupLeakIsReportedAsAVerdict(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = false
	f.leakToolCallMarkup = true
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolCallMarkupLeak == nil || !*m.ToolCallMarkupLeak {
		t.Errorf("tool_call_markup_leak = %v, want true", m.ToolCallMarkupLeak)
	}
	if !hasFinding(rep, "tool calls are emitted as text, not parsed") {
		t.Errorf("expected the definitive leak finding, got %+v", rep.Findings)
	}
	// The vague form must NOT also fire — an operator seeing both would not
	// know which one to act on.
	if hasFinding(rep, "tool calls accepted but not emitted") {
		t.Error("the speculative finding was emitted alongside the conclusive one")
	}
}

// The converse: a backend that simply declines to call must keep the softer,
// non-committal finding, or every quiet model looks like a broken deployment.
func TestCapability_NoMarkupMeansNoLeakVerdict(t *testing.T) {
	f := vLLMBackend(t, "m", 4096)
	f.toolCallInResponse = false
	rep := interrogateT(t, f.URL(), offlineOpts(ModeFull))

	m := rep.Model("m")
	if m == nil {
		t.Fatal("model missing")
	}
	if m.ToolCallMarkupLeak != nil {
		t.Errorf("tool_call_markup_leak = %v, want unset — absence of markup proves nothing", *m.ToolCallMarkupLeak)
	}
	if hasFinding(rep, "tool calls are emitted as text, not parsed") {
		t.Error("claimed a markup leak with no markup in the response")
	}
	if !hasFinding(rep, "tool calls accepted but not emitted") {
		t.Errorf("lost the softer finding, got %+v", rep.Findings)
	}
}
