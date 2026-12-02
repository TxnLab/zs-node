/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

// Tests for the tool-loop spend gate's calibrated projection (projectNextInput
// + noteInputObservation).
//
// READ THIS BEFORE ADDING A CASE. projectNextInput ends with a cap at
// tokenize's bound, and that cap is a SECOND MECHANISM that will happily
// produce the "right" answer for the wrong reason. A first version of this
// file asserted the safety factor, the image term and the ratio clamp on
// fixtures where the cap was firing — every one of those assertions passed with
// the thing it named deleted from the code. So:
//
//   - Any assertion about the FORMULA must use a fixture where the cap cannot
//     fire. est <= bound only once projectionSafetyFactor/ratio <= 1/2, i.e.
//     ratio >= 2.3, so formula fixtures use a ratio of 4.0 or the 6.0 ceiling
//     and assert a hardcoded expected value.
//   - Expected values are hand-computed literals, not the production formula
//     re-typed. A mirrored predicate would track any change to the code and
//     assert nothing.
//
// The economics are asymmetric, so the coverage is too: projecting too HIGH
// cuts a paying user's answer short (the grok-4.6 regression), while projecting
// too LOW lets a tool loop bill past its reserve and the operator eats it.

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/tokenize"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/tools"
)

// ---------- fixtures ----------

// projTextBytes is the text size every formula fixture uses. It is deliberately
// odd so that textBytes/ratio*safetyFactor does not divide evenly and the
// math.Ceil is observable.
const projTextBytes = 60001

// projBoundV1 is InputTokenBound of a projTextBytes-byte image-free body:
// ceil(60001/2) + 0 + 32.
const projBoundV1 = 30001 + 32

// bodyOfTextBytes builds a valid, image-free chat body of exactly n bytes, so a
// test can state the byte count the bound will see rather than discover it.
func bodyOfTextBytes(t *testing.T, n int) []byte {
	t.Helper()
	prefix := `{"model":"gpt-test","messages":[{"role":"user","content":"`
	suffix := `"}]}`
	if n < len(prefix)+len(suffix) {
		t.Fatalf("bodyOfTextBytes: %d is shorter than the JSON envelope", n)
	}
	body := []byte(prefix + strings.Repeat("a", n-len(prefix)-len(suffix)) + suffix)
	if len(body) != n {
		t.Fatalf("bodyOfTextBytes: built %d bytes, want %d", len(body), n)
	}
	if !json.Valid(body) {
		t.Fatal("bodyOfTextBytes: built an invalid JSON body")
	}
	return body
}

// ratioRC returns an admitted rc whose banked observation yields exactly the
// given bytes-per-token ratio.
func ratioRC(ratio float64) *requestContext {
	rc := admittedRC(1_000_000, 50, 0, false)
	rc.obsTextTokens = 100_000
	rc.obsTextBytes = uint64(ratio * 100_000)
	return rc
}

// ---------- the regression ----------

// TestToolLoopBudgetForceFinal_Grok46Regression is the live incident, replayed
// with its real numbers. A grok-4.6 tool loop had billed 9,515 actual prompt
// tokens over two rounds and was about to send a 170,880-byte body. The bound
// projected 85,472 for it, pushing the total past the 89,526 budget and forcing
// a premature final answer; the round then actually billed 42,854 — the bound
// was almost exactly 2x reality, because it assumes 2 bytes/token against prose
// that runs ~4.
//
// The second half is what keeps this honest: it pins that the OLD behaviour
// really would have forced here, so a revert cannot leave this test passing.
func TestToolLoopBudgetForceFinal_Grok46Regression(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.InputBudgetTolerance = 0.10
	s.cfg.Zs.Reserve.EnforceInputBudget = true

	const (
		reservedInput = 81_387 // reserve log: input_count
		aggIn         = 9_515  // rounds 0+1 actual: 2,649 + 6,866
		bodyBytes     = 170_880
	)
	body := bodyOfTextBytes(t, bodyBytes)

	if got := tokenize.InputTokenBound(body); got != 85_472 {
		t.Fatalf("bound = %d, want the 85,472 from the incident log", got)
	}
	if got := inputBudget(reservedInput, 0.10); got != 89_526 {
		t.Fatalf("budget = %d, want the 89,526 from the incident log", got)
	}

	// Round 1 measured 4.0 bytes/token (27,464 text bytes cost 6,866 tokens).
	rc := admittedRC(reservedInput, 50, 0, false)
	rc.obsTextBytes, rc.obsTextTokens = 27_464, 6_866
	if _, forced := s.toolLoopBudgetForceFinal(rc, body, aggIn); forced {
		t.Errorf("forced a final answer; projection %d + aggIn %d must fit budget 89,526",
			projectNextInput(rc, body), aggIn)
	}
	// ceil(170880/4.0*1.15) + 0 + 32.
	if got, want := projectNextInput(rc, body), uint64(49_128+32); got != want {
		t.Errorf("projection = %d, want %d (the round really cost 42,854)", got, want)
	}

	stale := admittedRC(reservedInput, 50, 0, false)
	if _, forced := s.toolLoopBudgetForceFinal(stale, body, aggIn); !forced {
		t.Error("uncalibrated projection did not force — the regression this test guards is gone")
	}
}

// ---------- the formula, on fixtures where the cap cannot fire ----------

// TestProjectNextInput_ExactValue pins the whole arithmetic at a realistic
// ratio: ceil(60001/4.0*1.15) + 0 + 32 = 17251 + 32. One literal, and it fails
// if the safety factor moves in either direction, if math.Ceil becomes Floor,
// if FlatMargin is dropped, or if the ratio is inverted.
func TestProjectNextInput_ExactValue(t *testing.T) {
	body := bodyOfTextBytes(t, projTextBytes)
	got := projectNextInput(ratioRC(4.0), body)
	if want := uint64(17_251 + 32); got != want {
		t.Errorf("projection = %d, want %d", got, want)
	}
	if got >= projBoundV1 {
		t.Fatalf("fixture is invalid: projection %d reached the bound %d, so the cap "+
			"is producing this value and the formula is untested", got, projBoundV1)
	}
}

// TestProjectNextInput_CeilingClampValue pins maxObservedBytesPerToken's VALUE,
// not merely its existence. An earlier version compared ratio 6.0 against ratio
// 60.0, which holds for any ceiling <= 6.0 and let the constant be lowered to
// 4.0 unnoticed.
func TestProjectNextInput_CeilingClampValue(t *testing.T) {
	body := bodyOfTextBytes(t, projTextBytes)
	// ceil(60001/6.0*1.15) + 32.
	const want = uint64(11_501 + 32)

	if got := projectNextInput(ratioRC(6.0), body); got != want {
		t.Errorf("at the ceiling: projection = %d, want %d", got, want)
	}
	// Anything above the ceiling must clamp down to exactly the same value.
	for _, r := range []float64{6.5, 12.0, 60.0, 10_000.0} {
		if got := projectNextInput(ratioRC(r), body); got != want {
			t.Errorf("ratio %.1f: projection = %d, want the clamped %d", r, got, want)
		}
	}
	// And a ratio just below the ceiling must NOT be clamped — otherwise the
	// assertions above would also pass with the ceiling set far lower.
	if got := projectNextInput(ratioRC(5.0), body); got <= want {
		t.Errorf("ratio 5.0 projected %d, which is not above the clamped %d — the "+
			"ceiling has been lowered past 5.0", got, want)
	}
}

// TestProjectNextInput_SubBoundRatiosCollapseToBound pins the property that
// makes a floor clamp unnecessary — the claim maxObservedBytesPerToken's
// comment makes. Every ratio below ~2.3 is absorbed by the cap, so no floor
// could change an outcome; and the 2.4 case proves the cap is not simply
// firing for everything.
func TestProjectNextInput_SubBoundRatiosCollapseToBound(t *testing.T) {
	body := bodyOfTextBytes(t, projTextBytes)
	for _, r := range []float64{0.25, 0.5, 1.0, 2.0, 2.29} {
		if got := projectNextInput(ratioRC(r), body); got != projBoundV1 {
			t.Errorf("ratio %.2f: projection = %d, want the bound %d", r, got, projBoundV1)
		}
	}
	if got := projectNextInput(ratioRC(2.4), body); got >= projBoundV1 {
		t.Errorf("ratio 2.40: projection = %d, want strictly below the bound %d — the "+
			"cap is swallowing every case and the formula is untested", got, projBoundV1)
	}
}

// imageBody builds a body carrying one declared-1024x768 high-detail image and
// exactly wantText bytes of non-URL text. 1024x768 tiles to 2x2, so both bound
// versions price it at 85 + 170*4 = 765 tokens.
func imageBody(t *testing.T, wantText int) []byte {
	t.Helper()
	const url = "https://example.com/i.png"
	prefix := `{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"text","text":"`
	mid := `"},{"type":"image_url","width":1024,"height":768,"image_url":{"url":"` + url + `"}}]}]}`
	// mid carries the URL, whose bytes are excluded from the text term, so add
	// them back rather than charging the padding for them.
	pad := wantText - len(prefix) - len(mid) + len(url)
	if pad < 0 {
		t.Fatalf("imageBody: %d is shorter than the envelope", wantText)
	}
	body := []byte(prefix + strings.Repeat("a", pad) + mid)
	if got := len(body) - len(url); got != wantText {
		t.Fatalf("imageBody: text bytes = %d, want %d", got, wantText)
	}
	if !json.Valid(body) {
		t.Fatal("imageBody: built an invalid JSON body")
	}
	return body
}

const imageBodyTiles = 85 + 170*4 // 1024x768 high detail

// TestProjectNextInput_ImageTokensAddedUnscaled pins that the vision term is
// carried into the projection at full value. It is already token arithmetic;
// scaling it by a prose bytes-per-token ratio — or dropping it, which an
// earlier version of this test could not detect — under-projects every vision
// request, and that is the direction where the operator eats the difference.
func TestProjectNextInput_ImageTokensAddedUnscaled(t *testing.T) {
	body := imageBody(t, 20_000)

	// Sanity: the fixture really carries the tile charge we are about to assert.
	if _, img := tokenize.InputTokenSplitVersion(body, tokenize.BoundVersion1); img != imageBodyTiles {
		t.Fatalf("fixture image tokens = %d, want %d", img, imageBodyTiles)
	}

	// ceil(20000/6.0*1.15) + 765 + 32.
	got := projectNextInput(ratioRC(6.0), body)
	if want := uint64(3_834 + imageBodyTiles + 32); got != want {
		t.Errorf("projection = %d, want %d", got, want)
	}
	if bound := tokenize.InputTokenBound(body); got >= bound {
		t.Fatalf("fixture is invalid: projection %d reached the bound %d", got, bound)
	}
}

// ---------- bound-version consistency ----------

// nestedZeroDimsBody is the one body shape where v1 and v2 disagree without
// needing real image bytes: v1 adopts the nested width/height of 0 and falls
// back to 2048x2048 (2805 tokens), while v2 treats below-1 as absent and keeps
// the outer 1000x1000 (2x2 tiles, 765 tokens).
func nestedZeroDimsBody() []byte {
	return []byte(`{"model":"gpt-test","messages":[{"role":"user","content":[{"type":"image_url",` +
		`"width":1000,"height":1000,"image_url":{"url":"https://x/y.png","width":0,"height":0}}]}]}`)
}

const (
	nestedZeroTilesV1 = 85 + 170*16 // 2048x2048 fallback
	nestedZeroTilesV2 = 85 + 170*4  // real 1000x1000
)

// TestProjectNextInput_FollowsDeclaredBoundVersion pins that the bound, the
// split and the caller's declared reserve version are all the SAME version.
// Every other test in this file runs v1 (admittedRC leaves InputBoundVersion
// zero), so without this one the version argument is a free variable and can be
// hardcoded to either value unnoticed.
func TestProjectNextInput_FollowsDeclaredBoundVersion(t *testing.T) {
	body := nestedZeroDimsBody()
	if v1, v2 := tokenize.InputTokenBoundVersion(body, tokenize.BoundVersion1),
		tokenize.InputTokenBoundVersion(body, tokenize.BoundVersion2); v1 == v2 {
		t.Fatalf("fixture no longer diverges between bound versions (both %d)", v1)
	}

	// With no observation the projection IS the bound, which pins that `bound`
	// is computed with the caller's version.
	for _, v := range []uint8{tokenize.BoundVersion1, tokenize.BoundVersion2} {
		rc := admittedRC(1_000_000, 50, 0, false)
		rc.admitted.InputBoundVersion = v
		if got, want := projectNextInput(rc, body), tokenize.InputTokenBoundVersion(body, v); got != want {
			t.Errorf("v%d: uncalibrated projection = %d, want that version's bound %d", v, got, want)
		}
	}

	// With an observation the tile term comes from the split, which must use
	// the same version. The two versions must differ by exactly the tile gap.
	proj := map[uint8]uint64{}
	for _, v := range []uint8{tokenize.BoundVersion1, tokenize.BoundVersion2} {
		rc := ratioRC(6.0)
		rc.admitted.InputBoundVersion = v
		proj[v] = projectNextInput(rc, body)
	}
	if gap := proj[tokenize.BoundVersion1] - proj[tokenize.BoundVersion2]; gap != nestedZeroTilesV1-nestedZeroTilesV2 {
		t.Errorf("v1 projected %d and v2 projected %d (gap %d), want a gap of exactly %d",
			proj[tokenize.BoundVersion1], proj[tokenize.BoundVersion2], gap,
			nestedZeroTilesV1-nestedZeroTilesV2)
	}
}

// TestNoteInputObservation_FollowsDeclaredBoundVersion pins the same for the
// recording side: the tile tokens netted out of `actual` must be the declared
// version's, or a v2 caller's vision round banks a ratio computed against v1's
// 2048x2048 fallback.
func TestNoteInputObservation_FollowsDeclaredBoundVersion(t *testing.T) {
	body := nestedZeroDimsBody()
	const actual = 4_000
	for _, tc := range []struct {
		version uint8
		want    uint64
	}{
		{tokenize.BoundVersion1, actual - nestedZeroTilesV1},
		{tokenize.BoundVersion2, actual - nestedZeroTilesV2},
	} {
		rc := admittedRC(1_000_000, 50, 0, false)
		rc.admitted.InputBoundVersion = tc.version
		rc.noteInputObservation(body, actual)
		if rc.obsTextTokens != tc.want {
			t.Errorf("v%d: banked %d text tokens, want %d", tc.version, rc.obsTextTokens, tc.want)
		}
	}
}

// ---------- guards ----------

func TestProjectNextInput_NoObservationFallsBackToBound(t *testing.T) {
	body := bodyOfTextBytes(t, projTextBytes)
	rc := admittedRC(1_000_000, 50, 0, false)
	if got := projectNextInput(rc, body); got != projBoundV1 {
		t.Errorf("no observation: projection = %d, want the bound %d", got, projBoundV1)
	}
	// Bytes with no tokens cannot form a ratio.
	rc.obsTextBytes, rc.obsTextTokens = 1000, 0
	if got := projectNextInput(rc, body); got != projBoundV1 {
		t.Errorf("bytes-only observation: projection = %d, want the bound %d", got, projBoundV1)
	}
	// Tokens with no bytes would divide by zero, and the consequence is
	// ARCH-DEPENDENT, which makes this assertion weaker than it looks: the
	// ratio is 0.0, textBytes/0.0 is +Inf, and uint64(math.Ceil(+Inf)) is
	// implementation-defined in Go. Measured on arm64 with the cap disabled:
	// 18446744073709551615, i.e. it saturates and the bound cap pulls it back,
	// so this passes with the guard deleted. On amd64 — what most CI runners
	// use — it wraps to 0, the projection becomes bare FlatMargin, and the gate
	// never forces again for the rest of the request, billing past the reserve.
	//
	// So the guard IS load-bearing, and this assertion does NOT pin it on
	// either arch: here the cap produces the expected value, and on amd64 the
	// guard would. Nothing distinguishes the two. Do not delete the guard
	// because a mutation pass reports it as surviving.
	rc.obsTextBytes, rc.obsTextTokens = 0, 250
	if got := projectNextInput(rc, body); got != projBoundV1 {
		t.Errorf("tokens-only observation: projection = %d, want the bound %d", got, projBoundV1)
	}
}

// TestObservedRatio pins the guard that projectNextInput's zero-observation
// path depends on, as a boolean — see observedRatio's doc for why asserting it
// through the projection instead is architecture-dependent and therefore not a
// pin at all.
func TestObservedRatio(t *testing.T) {
	for _, tc := range []struct {
		name        string
		bytes, toks uint64
		wantOK      bool
		wantRatio   float64
	}{
		{"no observation", 0, 0, false, 0},
		{"tokens with no bytes", 0, 250, false, 0},
		{"bytes with no tokens", 1000, 0, false, 0},
		{"prose", 4000, 1000, true, 4.0},
		{"at the ceiling", 6000, 1000, true, 6.0},
		{"above the ceiling clamps", 600_000, 1000, true, 6.0},
		{"below the bound assumption is not floored", 1000, 1000, true, 1.0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rc := admittedRC(1_000_000, 50, 0, false)
			rc.obsTextBytes, rc.obsTextTokens = tc.bytes, tc.toks
			ratio, ok := observedRatio(rc)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v", ok, tc.wantOK)
			}
			if ok && ratio != tc.wantRatio {
				t.Errorf("ratio = %v, want %v", ratio, tc.wantRatio)
			}
		})
	}
}

func TestSaturatingAddU64(t *testing.T) {
	const max = ^uint64(0)
	for _, tc := range []struct{ a, b, want uint64 }{
		{0, 0, 0},
		{2, 3, 5},
		{max - 1, 1, max},
		{max - 1, 5, max},
		{max, max, max},
	} {
		if got := saturatingAddU64(tc.a, tc.b); got != tc.want {
			t.Errorf("saturatingAddU64(%d, %d) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestNoteInputObservation(t *testing.T) {
	textBody := bodyOfTextBytes(t, 4096)

	t.Run("banks text bytes and tokens", func(t *testing.T) {
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(textBody, 1_024)
		if rc.obsTextTokens != 1_024 || rc.obsTextBytes != 4_096 {
			t.Errorf("banked bytes=%d tokens=%d, want 4096/1024", rc.obsTextBytes, rc.obsTextTokens)
		}
	})

	t.Run("accumulates across rounds", func(t *testing.T) {
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(textBody, 1_024)
		rc.noteInputObservation(textBody, 2_048)
		if rc.obsTextBytes != 8_192 || rc.obsTextTokens != 3_072 {
			t.Errorf("after two rounds: bytes=%d tokens=%d, want 8192/3072",
				rc.obsTextBytes, rc.obsTextTokens)
		}
	})

	t.Run("ignores zero actual", func(t *testing.T) {
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(textBody, 0)
		if rc.obsTextBytes != 0 || rc.obsTextTokens != 0 {
			t.Errorf("banked a zero-token round: bytes=%d tokens=%d", rc.obsTextBytes, rc.obsTextTokens)
		}
	})

	t.Run("ignores a body with no text bytes", func(t *testing.T) {
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(nil, 1_024)
		if rc.obsTextBytes != 0 || rc.obsTextTokens != 0 {
			t.Errorf("banked tokens against zero bytes: bytes=%d tokens=%d",
				rc.obsTextBytes, rc.obsTextTokens)
		}
	})

	t.Run("no-op without admission", func(t *testing.T) {
		rc := &requestContext{ticketID: "t"}
		rc.noteInputObservation(textBody, 1_024)
		if rc.obsTextBytes != 0 || rc.obsTextTokens != 0 {
			t.Error("banked an observation with no admitted ticket")
		}
	})

	t.Run("subtracts image tokens from actual", func(t *testing.T) {
		body := imageBody(t, 2_000)
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(body, imageBodyTiles+500)
		if rc.obsTextTokens != 500 {
			t.Errorf("obsTextTokens = %d, want 500 (the %d tile tokens removed)",
				rc.obsTextTokens, imageBodyTiles)
		}
		if rc.obsTextBytes != 2_000 {
			t.Errorf("obsTextBytes = %d, want 2000", rc.obsTextBytes)
		}
	})

	t.Run("discards an observation with no text signal", func(t *testing.T) {
		body := imageBody(t, 2_000)
		rc := admittedRC(100_000, 50, 0, false)
		rc.noteInputObservation(body, imageBodyTiles)
		if rc.obsTextTokens != 0 || rc.obsTextBytes != 0 {
			t.Errorf("banked a text-free observation: bytes=%d tokens=%d",
				rc.obsTextBytes, rc.obsTextTokens)
		}
	})

	// The case above only pins the guard AT equality, which leaves `<=` free to
	// be tightened to `==`. Below equality is the case that actually happens —
	// the node's tile estimate is independent of what the upstream billed, and
	// v1 prices an un-annotated image at a 2048x2048 fallback the upstream may
	// have billed a fraction of. Under `==` these underflow to ~1.8e19 and pin
	// the ratio near zero for the rest of the request.
	t.Run("discards an actual below the tile charge without underflowing", func(t *testing.T) {
		for _, actual := range []uint64{0, 1, imageBodyTiles / 2, imageBodyTiles - 1} {
			rc := admittedRC(100_000, 50, 0, false)
			rc.noteInputObservation(imageBody(t, 2_000), actual)
			if rc.obsTextTokens != 0 || rc.obsTextBytes != 0 {
				t.Errorf("actual=%d (tile charge %d): banked bytes=%d tokens=%d, want nothing",
					actual, imageBodyTiles, rc.obsTextBytes, rc.obsTextTokens)
			}
		}
	})
}

// TestToolLoopBudgetForceFinal_ExactlyAtBudgetDoesNotForce pins the boundary of
// the gate's own comparison. `projected <= budget` returns unforced, so landing
// exactly on the budget must be served — the reserve covers it. Without this,
// `<=` can be tightened to `<` unnoticed, which cuts off a loop that fits.
func TestToolLoopBudgetForceFinal_ExactlyAtBudgetDoesNotForce(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.InputBudgetTolerance = 0
	s.cfg.Zs.Reserve.EnforceInputBudget = true

	body := bodyOfTextBytes(t, projTextBytes)
	rc := ratioRC(4.0)
	next := projectNextInput(rc, body)

	// Tolerance 0, so budget == InputCount. Size the reserve so aggIn + next
	// lands exactly on it.
	const aggIn = 1_000
	rc.admitted.InputCount = aggIn + next
	if got := inputBudget(rc.admitted.InputCount, 0); got != aggIn+next {
		t.Fatalf("budget = %d, want exactly %d", got, aggIn+next)
	}
	if _, forced := s.toolLoopBudgetForceFinal(rc, body, aggIn); forced {
		t.Errorf("forced at exactly budget (aggIn %d + next %d == budget %d)",
			aggIn, next, rc.admitted.InputCount)
	}
	// One token over must force, or the case above proves nothing.
	rc.admitted.InputCount--
	if _, forced := s.toolLoopBudgetForceFinal(rc, body, aggIn); !forced {
		t.Error("did not force one token over budget")
	}
}

// ---------- end to end: the call sites are actually wired ----------
//
// Everything above hand-sets rc.obsTextBytes/obsTextTokens, so none of it can
// notice that nothing in production populates them. Deleting all three
// noteInputObservation call sites left the whole suite green — the fix would
// have shipped inert. These tests drive the real loops and observe the gate's
// only externally visible effect: whether the next upstream request carried
// tool_choice:"none".

// bigToolResult is large enough that folding it into the body moves the bound
// by thousands of tokens, which is what makes bound-vs-calibrated observable.
var bigToolResult = `{"results":"` + strings.Repeat("word ", 1600) + `"}`

// tokenizingProvider is a stub upstream that reports prompt_tokens derived from
// the request it ACTUALLY received, at a fixed bytes-per-token rate.
//
// A fixture reporting a flat token count per round would bank a ratio unrelated
// to the bodies the loop is really sending — the round-0 body is ~1 KB and the
// round-2 body is ~17 KB, so one number cannot describe both — and the
// calibration under test would be fed nonsense. Deriving it from len(req) is
// what makes bytesPerToken mean what it says.
type tokenizingProvider struct {
	*scriptedProvider
	bytesPerToken int
	// Each builder receives the round's derived prompt tokens and the 0-based
	// call index, so a fixture can end the loop with a plain answer instead of
	// running to the iteration cap.
	chat       func(promptTokens, call int) []byte
	responses  func(promptTokens, call int) []byte
	chatStream func(promptTokens, call int) [][]byte
}

func (p *tokenizingProvider) tokensFor(req []byte) int {
	return len(req) / p.bytesPerToken
}

func (p *tokenizingProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	p.lastChatBodies = append(p.lastChatBodies, append([]byte(nil), req...))
	i := p.chatCalls
	p.chatCalls++
	return p.chat(p.tokensFor(req), i), nil
}

func (p *tokenizingProvider) Response(_ context.Context, req []byte) ([]byte, error) {
	p.lastRespBodies = append(p.lastRespBodies, append([]byte(nil), req...))
	i := p.respondCalls
	p.respondCalls++
	return p.responses(p.tokensFor(req), i), nil
}

func (p *tokenizingProvider) ChatCompletionStream(_ context.Context, req []byte, emit llm.FrameEmitter) error {
	p.lastChatBodies = append(p.lastChatBodies, append([]byte(nil), req...))
	i := p.chatStreamCalls
	p.chatStreamCalls++
	for _, frame := range p.chatStream(p.tokensFor(req), i) {
		if err := emit(frame); err != nil {
			return err
		}
	}
	return nil
}

// expectedBanked recomputes, from the request bodies the provider actually
// received, what noteInputObservation must have banked: every body's full
// length as text bytes (these fixtures carry no images) and len/rate tokens.
// Derived from the recorded bodies rather than from the production formula, so
// it cannot track a change to the code it is checking.
func expectedBanked(bodies [][]byte, bytesPerToken int) (wantBytes, wantTokens uint64) {
	for _, b := range bodies {
		wantBytes += uint64(len(b))
		wantTokens += uint64(len(b) / bytesPerToken)
	}
	return wantBytes, wantTokens
}

func chatToolCallRound(promptTokens int) []byte {
	return []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":null,` +
		`"tool_calls":[{"id":"c","type":"function","function":{"name":"zs_web_search",` +
		`"arguments":"{\"query\":\"q` + itoa(promptTokens) + `\"}"}}]},"finish_reason":"tool_calls"}],` +
		`"usage":{"prompt_tokens":` + itoa(promptTokens) + `,"completion_tokens":5,"total_tokens":` +
		itoa(promptTokens+5) + `}}`)
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// forcedRounds reports, for each upstream request the provider saw, whether it
// carried tool_choice:"none".
func forcedRounds(bodies [][]byte) []bool {
	out := make([]bool, len(bodies))
	for i, b := range bodies {
		out[i] = strings.Contains(string(b), `"tool_choice":"none"`)
	}
	return out
}

func anyForced(f []bool) bool {
	for _, v := range f {
		if v {
			return true
		}
	}
	return false
}

// calibratedReserve is sized so that, after one big tool result is folded in,
// the raw bound projects past the budget but a realistic ~4 bytes/token
// projection does not.
const calibratedReserve = 9_000

// streamCalibratedReserve sizes the six-round streaming fixture. It is tighter
// relative to the work done than calibratedReserve so that the compounding
// aggregate-vs-delta error actually crosses the budget; see the test's comment.
const streamCalibratedReserve = 34_000

// TestToolLoop_Chat_NonStream_CalibrationPreventsForcedRound is the wiring
// test. Both halves run the identical fixture and differ ONLY in the prompt
// tokens the upstream reports for round 0 — that is, only in the observation
// the loop banks. If the calibration is not wired, both behave like the bound
// and the first half fails.
func TestToolLoop_Chat_NonStream_CalibrationPreventsForcedRound(t *testing.T) {
	run := func(t *testing.T, bytesPerToken int) []bool {
		t.Helper()
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    bytesPerToken,
			chat:             func(pt, _ int) []byte { return chatToolCallRound(pt) },
		}
		srv := newToolLoopServer(t, prov, reg)
		forceBudget(srv)
		sendChatReserved(t, srv,
			`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`,
			calibratedReserve)
		return forcedRounds(prov.lastChatBodies)
	}

	// An upstream that really does tokenize at 2 bytes/token: the observation
	// agrees with the bound, so the gate still forces. This is the control — it
	// proves the fixture is sized to reach the budget at all, so the calibrated
	// half below cannot pass vacuously.
	dense := run(t, 2)
	if !anyForced(dense) {
		t.Fatalf("control: a 2 bytes/token upstream never forced (%v) — the fixture is not "+
			"sized to reach the budget, so this test proves nothing", dense)
	}

	// A realistic 4 bytes/token upstream: identical bodies, half the real cost,
	// and the loop must be allowed to continue.
	sparse := run(t, 4)
	if anyForced(sparse) {
		t.Errorf("a 4 bytes/token upstream was still forced (%v) — the observation is not "+
			"reaching the spend gate", sparse)
	}
}

// TestToolLoop_NonStream_BudgetGateIsLiveOnTheFirstGatedRound pins WHICH round
// the gate first applies to, not merely that some round was gated.
//
// The gate is skipped on i == 0 so the first upstream call always runs. That
// makes i == 1 the first round it can act on, and nothing else in the suite
// distinguishes `i > 0` from `i > 1`: the calibration tests use anyForced,
// which cannot see a one-iteration slip. A slip hands the loop an extra
// fully-unguarded round — billed, past the reserve, at the operator's expense.
// The streaming twin is already covered, because its leak tests assert which
// round was forced.
func TestToolLoop_NonStream_BudgetGateIsLiveOnTheFirstGatedRound(t *testing.T) {
	// A reserve small enough that round 1's grown body crosses it outright, so
	// the very first gated iteration must be forced.
	const tightReserve = 1_500

	newRC := func(t *testing.T, body string) *requestContext {
		t.Helper()
		rc := newRequestContext([]byte(body), nil, "TX", "TKT", nil)
		rc.admitted = &ConsumedTicket{Model: "gpt-test", InputCount: tightReserve, MaxOutputCount: 64}
		rc.hayaiNames = map[string]prototools.BuiltinToolType{
			"zs_web_search": prototools.BuiltinToolType("zs_web_search"),
		}
		return rc
	}

	t.Run("chat", func(t *testing.T) {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    2,
			chat:             func(pt, _ int) []byte { return chatToolCallRound(pt) },
		}
		srv := newToolLoopServer(t, prov, reg)
		forceBudget(srv)
		_, _, _, _ = srv.runToolLoopChatNonStream(t.Context(), newRC(t,
			`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`))

		forced := forcedRounds(prov.lastChatBodies)
		if len(forced) < 2 {
			t.Fatalf("only %d upstream calls, need at least 2 to observe the first gated round", len(forced))
		}
		if forced[0] {
			t.Error("round 0 was gated; the first call must always run ungated")
		}
		if !forced[1] {
			t.Errorf("round 1 was not forced (%v) — the gate skipped its first eligible "+
				"round, giving away an unguarded upstream call", forced)
		}
	})

	t.Run("responses", func(t *testing.T) {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    2,
			responses:        func(pt, _ int) []byte { return responsesToolCallRound(pt) },
		}
		srv := newToolLoopServer(t, prov, reg)
		forceBudget(srv)
		_, _, _, _ = srv.runToolLoopResponsesNonStream(t.Context(), newRC(t,
			`{"model":"gpt-test","input":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`))

		forced := forcedRounds(prov.lastRespBodies)
		if len(forced) < 2 {
			t.Fatalf("only %d upstream calls, need at least 2", len(forced))
		}
		if forced[0] {
			t.Error("round 0 was gated; the first call must always run ungated")
		}
		if !forced[1] {
			t.Errorf("round 1 was not forced (%v)", forced)
		}
	})
}

// chatFinalAnswer ends a tool loop cleanly.
func chatFinalAnswer(promptTokens int) []byte {
	return []byte(`{"choices":[{"index":0,"message":{"role":"assistant","content":"done"},` +
		`"finish_reason":"stop"}],"usage":{"prompt_tokens":` + itoa(promptTokens) +
		`,"completion_tokens":2,"total_tokens":` + itoa(promptTokens+2) + `}}`)
}

func responsesFinalAnswer(promptTokens int) []byte {
	return []byte(`{"id":"resp_1","object":"response","status":"completed","output":[` +
		`{"type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}],` +
		`"usage":{"input_tokens":` + itoa(promptTokens) + `,"output_tokens":2,"total_tokens":` +
		itoa(promptTokens+2) + `}}`)
}

// TestToolLoop_BanksPerRoundNotAggregate pins the banked observation EXACTLY on
// all three call sites, by driving each loop directly and reading rc afterwards.
//
// The forced-round tests elsewhere in this file infer the calibration from
// whether a later round carried tool_choice:"none", which only detects an error
// large enough to cross the budget. That is margin-dependent and, worse,
// ONE-SIDED: over-banking crosses the budget and is caught, while under-banking
// moves away from it and is not — and under-banking is the direction where the
// operator eats the difference. Asserting the value itself is neither.
//
// Concretely, banking the running aggregate instead of the round's own cost
// makes obsTextTokens t0 + (t0+t1) rather than t0 + t1, and scaling it by 9/10
// changes it outright; no margin can hide either.
func TestToolLoop_BanksPerRoundNotAggregate(t *testing.T) {
	const rate = 4

	t.Run("chat", func(t *testing.T) {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    rate,
			chat: func(pt, call int) []byte {
				if call == 0 {
					return chatToolCallRound(pt)
				}
				return chatFinalAnswer(pt)
			},
		}
		srv := newToolLoopServer(t, prov, reg)

		rc := newRequestContext([]byte(`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],`+
			`"tools":[{"type":"zs_web_search"}]}`), nil, "TX", "TKT", nil)
		rc.admitted = &ConsumedTicket{Model: "gpt-test", InputCount: 1_000_000, MaxOutputCount: 64}
		rc.hayaiNames = map[string]prototools.BuiltinToolType{
			"zs_web_search": prototools.BuiltinToolType("zs_web_search"),
		}
		if _, _, _, err := srv.runToolLoopChatNonStream(t.Context(), rc); err != nil {
			t.Fatalf("loop: %v", err)
		}
		if len(prov.lastChatBodies) != 2 {
			t.Fatalf("upstream calls = %d, want 2", len(prov.lastChatBodies))
		}
		wantBytes, wantTokens := expectedBanked(prov.lastChatBodies, rate)
		if rc.obsTextBytes != wantBytes || rc.obsTextTokens != wantTokens {
			t.Errorf("banked bytes=%d tokens=%d, want %d/%d (aggregate banking would give %d tokens)",
				rc.obsTextBytes, rc.obsTextTokens, wantBytes, wantTokens,
				uint64(len(prov.lastChatBodies[0])/rate)*2+uint64(len(prov.lastChatBodies[1])/rate))
		}
	})

	t.Run("responses", func(t *testing.T) {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    rate,
			responses: func(pt, call int) []byte {
				if call == 0 {
					return responsesToolCallRound(pt)
				}
				return responsesFinalAnswer(pt)
			},
		}
		srv := newToolLoopServer(t, prov, reg)

		rc := newRequestContext([]byte(`{"model":"gpt-test","input":[{"role":"user","content":"q"}],`+
			`"tools":[{"type":"zs_web_search"}]}`), nil, "TX", "TKT", nil)
		rc.admitted = &ConsumedTicket{Model: "gpt-test", InputCount: 1_000_000, MaxOutputCount: 64}
		rc.hayaiNames = map[string]prototools.BuiltinToolType{
			"zs_web_search": prototools.BuiltinToolType("zs_web_search"),
		}
		if _, _, _, err := srv.runToolLoopResponsesNonStream(t.Context(), rc); err != nil {
			t.Fatalf("loop: %v", err)
		}
		if len(prov.lastRespBodies) != 2 {
			t.Fatalf("upstream calls = %d, want 2", len(prov.lastRespBodies))
		}
		wantBytes, wantTokens := expectedBanked(prov.lastRespBodies, rate)
		if rc.obsTextBytes != wantBytes || rc.obsTextTokens != wantTokens {
			t.Errorf("banked bytes=%d tokens=%d, want %d/%d",
				rc.obsTextBytes, rc.obsTextTokens, wantBytes, wantTokens)
		}
	})

	// The streaming site is the one that computes a delta rather than reading a
	// per-round figure, so it is the one most able to be subtly wrong.
	t.Run("chat stream", func(t *testing.T) {
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    rate,
			chatStream: func(pt, call int) [][]byte {
				if call == 0 {
					return chatStreamToolCallRound(pt)
				}
				return chatStreamContentFrames("done")
			},
		}
		srv := newToolLoopServer(t, prov, reg)

		rc := newToolLoopRC(t, "TKT-CALIB")
		rc.admitted.InputCount = 1_000_000
		rc.hayaiNames = map[string]prototools.BuiltinToolType{
			"zs_web_search": prototools.BuiltinToolType("zs_web_search"),
		}
		// httptest.NewRecorder is a Flusher; a plain ResponseWriter would make
		// newSSEWriter fail before the loop ever runs and the assertions below
		// would then be testing nothing.
		srv.runStreamWithTools(httptest.NewRecorder(), t.Context(), rc, streamChat)

		if len(prov.lastChatBodies) != 2 {
			t.Fatalf("upstream calls = %d, want 2", len(prov.lastChatBodies))
		}
		// chatStreamContentFrames' usage frame is a fixed 20 prompt tokens, not
		// derived from the body, so only round 0 is rate-derived here.
		wantBytes := uint64(len(prov.lastChatBodies[0]) + len(prov.lastChatBodies[1]))
		wantTokens := uint64(len(prov.lastChatBodies[0])/rate + 20)
		if rc.obsTextBytes != wantBytes || rc.obsTextTokens != wantTokens {
			t.Errorf("banked bytes=%d tokens=%d, want %d/%d",
				rc.obsTextBytes, rc.obsTextTokens, wantBytes, wantTokens)
		}
	})
}

// KNOWN UNTESTED BRANCH — the `perr == nil` half of the streaming
// observation's guard (stream_tool_loop.go). Recorded here rather than left for
// the next mutation pass to rediscover.
//
// Two attempts to pin it were withdrawn because each passed for the wrong
// reason, which is worse than no test:
//
//  1. Making the failed attempt report inflated usage does force a round — but
//     via aggIn, not via a poisoned ratio. aggUsage is the BILLING accumulator
//     and advances on the usage frame whether or not the round is banked for
//     calibration, so the fixture proved something the guard has no part in.
//  2. At a fixed provider bytes-per-token rate, double-banking the retried body
//     yields the SAME ratio (2B bytes over 2T tokens), so removing the guard is
//     genuinely unobservable through the gate's behaviour.
//
// Be precise about WHY it is unreachable, because the obvious reading is wrong:
// the errored branch itself is well covered — the image-cap retry runs in
// TestToolLoop_{Responses,Chat}_Stream_AutoClampsOnUpstreamLimitError and the
// policy-refusal / open-unconfirmed metrics tests. What no test produces is
// that branch *carrying usage*, because the "At most N image(s)" rejection is
// pre-response, so no usage frame ever arrives and PromptTokens has not moved.
//
// The branch is therefore defensive, not load-bearing today: on a terminal
// error the loop returns and rc is discarded, and on the image-cap retry the
// re-sent body is re-measured anyway. It is kept because the retry re-sends a
// DIFFERENT (image-clamped) body, so a future upstream whose rate differs
// between the two attempts would make banking the failed one actively wrong.
// Pinning it needs a provider stub that emits a usage frame and THEN fails,
// plus a per-call bytes-per-token rate so the two attempts disagree. Worth
// building if that retry path grows.

func responsesToolCallRound(promptTokens int) []byte {
	return []byte(`{"id":"resp_1","object":"response","status":"completed","output":[` +
		`{"type":"function_call","id":"fc_1","call_id":"c","name":"zs_web_search",` +
		`"arguments":"{\"query\":\"q` + itoa(promptTokens) + `\"}"}],` +
		`"usage":{"input_tokens":` + itoa(promptTokens) + `,"output_tokens":5,"total_tokens":` +
		itoa(promptTokens+5) + `}}`)
}

// TestToolLoop_Responses_NonStream_CalibrationPreventsForcedRound is the
// Responses twin — a separate call site, so a separate test.
func TestToolLoop_Responses_NonStream_CalibrationPreventsForcedRound(t *testing.T) {
	run := func(t *testing.T, bytesPerToken int) []bool {
		t.Helper()
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    bytesPerToken,
			responses:        func(pt, _ int) []byte { return responsesToolCallRound(pt) },
		}
		srv := newToolLoopServer(t, prov, reg)
		forceBudget(srv)
		sendResponsesReserved(t, srv,
			`{"model":"gpt-test","input":[{"role":"user","content":"q"}],"tools":[{"type":"zs_web_search"}]}`,
			calibratedReserve)
		return forcedRounds(prov.lastRespBodies)
	}

	dense := run(t, 2)
	if !anyForced(dense) {
		t.Fatalf("control: a 2 bytes/token upstream never forced (%v)", dense)
	}
	sparse := run(t, 4)
	if anyForced(sparse) {
		t.Errorf("a 4 bytes/token upstream was still forced (%v)", sparse)
	}
}

func chatStreamToolCallRound(promptTokens int) [][]byte {
	return [][]byte{
		[]byte(`{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"c","type":"function",` +
			`"function":{"name":"zs_web_search","arguments":"{\"query\":\"q` + itoa(promptTokens) + `\"}"}}]}}]}`),
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":` + itoa(promptTokens) +
			`,"completion_tokens":5,"total_tokens":` + itoa(promptTokens+5) + `}}`),
		[]byte(`[DONE]`),
	}
}

// TestToolLoop_Chat_Stream_CalibrationPreventsForcedRound covers the third call
// site, which is also the only one that computes a DELTA — aggUsage accumulates
// INSIDE the iteration, so the round's own cost is the difference across the
// call.
//
// The iteration cap is raised and the reserve tightened on purpose. Banking the
// running aggregate instead of the delta over-counts round N's tokens by every
// prior round's, which drags the measured ratio DOWN and the projection UP; over
// three rounds that is only ~11% and the margin absorbs it, so a short fixture
// asserts nothing. Over six rounds the error compounds past 40% and the wrong
// arithmetic forces a round the right arithmetic does not. Verified by mutation:
// with the delta replaced by the aggregate, the 4-bytes/token leg fails.
func TestToolLoop_Chat_Stream_CalibrationPreventsForcedRound(t *testing.T) {
	run := func(t *testing.T, bytesPerToken int) []bool {
		t.Helper()
		reg := tools.NewRegistry()
		reg.Register(&stubTool{typ: "zs_web_search", content: bigToolResult})
		prov := &tokenizingProvider{
			scriptedProvider: &scriptedProvider{},
			bytesPerToken:    bytesPerToken,
			chatStream:       func(pt, _ int) [][]byte { return chatStreamToolCallRound(pt) },
		}
		srv := newToolLoopServer(t, prov, reg)
		forceBudget(srv)
		srv.cfg.Zs.BuiltinTools.MaxIterations = 6
		sendChatReserved(t, srv,
			`{"model":"gpt-test","messages":[{"role":"user","content":"q"}],"stream":true,"tools":[{"type":"zs_web_search"}]}`,
			streamCalibratedReserve)
		return forcedRounds(prov.lastChatBodies)
	}

	dense := run(t, 2)
	if !anyForced(dense) {
		t.Fatalf("control: a 2 bytes/token upstream never forced (%v)", dense)
	}
	sparse := run(t, 4)
	if anyForced(sparse) {
		t.Errorf("a 4 bytes/token upstream was still forced (%v) — the streaming call site "+
			"is not banking the per-round delta", sparse)
	}
}
