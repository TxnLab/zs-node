/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

// usageProbeProvider is a minimal Provider whose ChatCompletionStream emits a
// scripted set of frames (and/or returns a scripted error), so VerifyUsageReporting
// can be exercised without a real backend.
type usageProbeProvider struct {
	frames  [][]byte
	err     error
	lastReq []byte
}

func (p *usageProbeProvider) ChatCompletionStream(_ context.Context, req []byte, emit FrameEmitter) error {
	p.lastReq = append([]byte(nil), req...)
	if p.err != nil {
		return p.err
	}
	for _, f := range p.frames {
		if err := emit(f); err != nil {
			return err
		}
	}
	return nil
}

// Unused Provider methods.
func (p *usageProbeProvider) ChatCompletion(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *usageProbeProvider) Response(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *usageProbeProvider) ResponseStream(context.Context, []byte, FrameEmitter) error {
	return errors.New("not used")
}
func (p *usageProbeProvider) ListModels(context.Context) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *usageProbeProvider) GetModel(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *usageProbeProvider) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	return nil, nil
}

// probeSentinels is every failure verdict VerifyUsageReporting can return on a
// provider call that itself succeeded.
var probeSentinels = []error{
	ErrNoUsageReported, ErrZeroUsageReported, ErrStreamAbortedBeforeUsage,
	// The stall verdict is in this set for the same reason as the others and
	// one more: main.go RETRIES on it and on nothing else, so an
	// identity-collapse here would not merely mislabel a failure, it would make
	// the daemon re-run a metered inference for a definitive verdict.
	ErrProbeStalledBeforeFirstFrame,
}

func isProbeSentinel(err error) bool {
	for _, s := range probeSentinels {
		if errors.Is(err, s) {
			return true
		}
	}
	return false
}

// The verdicts must be distinct values, asserted here and NOT in the table
// below. An adversary collapsed two of them into one
// (`ErrZeroUsageReported = ErrNoUsageReported`) and the whole module stayed
// green: the table derives its expectation with `errors.Is(tc.wantErr, s)`, so
// when two sentinels are the same value `want` and `got` flip together and the
// comparison still holds. That is the self-referential shape — an assertion
// computed from the thing under test cannot fail. The table still checks every
// sentinel per case, which catches a branch RETURNING the wrong verdict; only
// identity-collapse needs this test.
func TestProbeSentinelsAreDistinct(t *testing.T) {
	for i, a := range probeSentinels {
		for j, b := range probeSentinels {
			if i == j {
				continue
			}
			if errors.Is(a, b) {
				t.Errorf("probeSentinels[%d] and [%d] are the same error; the verdicts must stay distinct: %v", i, j, a)
			}
		}
	}
}

// stallingProvider emits a scripted prefix of frames and then blocks until the
// caller's context expires — the shape of a backend that has accepted the
// request and is loading weights (zero frames), and of one that is decoding
// slowly (frames, then a deadline).
type stallingProvider struct{ frames [][]byte }

func (p *stallingProvider) ChatCompletionStream(ctx context.Context, _ []byte, emit FrameEmitter) error {
	for _, f := range p.frames {
		if err := emit(f); err != nil {
			return err
		}
	}
	<-ctx.Done()
	return ctx.Err()
}
func (p *stallingProvider) ChatCompletion(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *stallingProvider) Response(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *stallingProvider) ResponseStream(context.Context, []byte, FrameEmitter) error {
	return errors.New("not used")
}
func (p *stallingProvider) ListModels(context.Context) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *stallingProvider) GetModel(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *stallingProvider) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	return nil, nil
}

// THE ZERO-FRAME CONDITION IS THE ENTIRE DISCRIMINATOR, so it is asserted in
// both directions. Only the first case may be retried by main.go; the second is
// the 73s slow-reasoning-model case the tree deliberately fails, and if it ever
// starts reporting the stall sentinel the boot gate silently stops enforcing
// it — a regression with no other symptom, since both shapes look like "the
// probe timed out" in a log.
func TestVerifyUsageReporting_StallIsOnlyBeforeTheFirstFrame(t *testing.T) {
	// A content delta: a real frame, but not a usage object.
	delta := []byte(`{"choices":[{"delta":{"content":"p"}}]}`)

	t.Run("no frames is a retryable stall", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := VerifyUsageReporting(ctx, &stallingProvider{}, "m", nil)
		if !errors.Is(err, ErrProbeStalledBeforeFirstFrame) {
			t.Fatalf("want ErrProbeStalledBeforeFirstFrame, got %v", err)
		}
		// It must not also read as a billing verdict — main.go branches on the
		// type, and a stall says nothing about whether the backend can bill.
		if errors.Is(err, ErrNoUsageReported) {
			t.Error("a stall must not also satisfy ErrNoUsageReported: the backend never got the chance to report")
		}
	})

	t.Run("frames then a deadline is NOT a stall", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		err := VerifyUsageReporting(ctx, &stallingProvider{frames: [][]byte{delta}}, "m", nil)
		if err == nil {
			t.Fatal("want an error: the deadline expired without usage")
		}
		if errors.Is(err, ErrProbeStalledBeforeFirstFrame) {
			t.Fatal("a backend that emitted a frame is decoding, so this is slow generation — " +
				"retrying it would make the boot gate stop failing the 73s reasoning-model case")
		}
	})
}

// scriptedProvider answers each successive call from a list of behaviours, and
// counts the calls. The COUNT is what most of the gate test asserts on: the
// retry policy is not visible in the returned error, so a gate that retried
// everything — or nothing — would look identical from the verdict alone.
type scriptedProvider struct {
	calls int
	do    []func(ctx context.Context, emit FrameEmitter) error
}

func (p *scriptedProvider) ChatCompletionStream(ctx context.Context, _ []byte, emit FrameEmitter) error {
	p.calls++
	if p.calls > len(p.do) {
		return errors.New("scriptedProvider: unexpected extra call")
	}
	return p.do[p.calls-1](ctx, emit)
}
func (p *scriptedProvider) ChatCompletion(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedProvider) Response(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedProvider) ResponseStream(context.Context, []byte, FrameEmitter) error {
	return errors.New("not used")
}
func (p *scriptedProvider) ListModels(context.Context) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedProvider) GetModel(context.Context, string) ([]byte, error) {
	return nil, errors.New("not used")
}
func (p *scriptedProvider) DiscoveredModels(context.Context) (map[string]DiscoveredModel, error) {
	return nil, nil
}

func TestUsageProbeGate_RetriesOnlyAStall(t *testing.T) {
	stall := func(ctx context.Context, _ FrameEmitter) error { <-ctx.Done(); return ctx.Err() }
	usage := func(_ context.Context, emit FrameEmitter) error {
		return emit([]byte(`{"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}

	// The real budgets are 60s and 20m, so every case that must actually ENTER
	// the gate runs through the unexported twin with millisecond budgets. Going
	// through VerifyUsageReporting twice by hand instead — which an earlier
	// version of this test did — satisfies `calls == 2` without the retry branch
	// ever executing, and a review proved it: replacing the retry with an
	// unconditional `return err` left the package green.
	const (
		strict = 20 * time.Millisecond
		load   = 2 * time.Second // ample; the pass arrives immediately
	)

	t.Run("a stall is retried once and can then pass", func(t *testing.T) {
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{stall, usage}}
		if err := usageProbeGate(context.Background(), p, "m", true, strict, load, nil); err != nil {
			t.Fatalf("want the retry to carry the gate, got %v", err)
		}
		if p.calls != 2 {
			t.Errorf("provider calls = %d, want 2 — the retry must have run", p.calls)
		}
	})

	t.Run("a stall that stalls again is reported as the retried stall", func(t *testing.T) {
		// The wrap text is the operator's only signal that a second, much
		// longer wait was already spent, so it is asserted rather than the
		// sentinel alone.
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{stall, stall}}
		err := usageProbeGate(context.Background(), p, "m", true, strict, strict, nil)
		if !errors.Is(err, ErrProbeStalledBeforeFirstFrame) {
			t.Fatalf("want a stall verdict, got %v", err)
		}
		if !strings.Contains(err.Error(), "after a retry for a suspected weight load") {
			t.Errorf("error text must say the retry was spent, got %q", err)
		}
		if p.calls != 2 {
			t.Errorf("provider calls = %d, want 2", p.calls)
		}
	})

	t.Run("a stall is NOT retried where there are no weights to load", func(t *testing.T) {
		// A remote API has nothing to wait for, so twenty minutes would buy a
		// hung LB a boot hang while the WARN asserted a load that cannot happen.
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{stall, usage}}
		err := usageProbeGate(context.Background(), p, "m", false, strict, load, nil)
		if !errors.Is(err, ErrProbeStalledBeforeFirstFrame) {
			t.Fatalf("want the stall returned unretried, got %v", err)
		}
		if p.calls != 1 {
			t.Errorf("provider calls = %d, want 1 — a backend with no weights gets no retry", p.calls)
		}
	})

	t.Run("a stall is NOT retried once the caller's own context is done", func(t *testing.T) {
		// The stall verdict is raised off the ATTEMPT deadline, which inherits
		// the parent's — so a dead parent produces a stall that has nothing to
		// do with weights, and retrying it would return in microseconds while
		// claiming a weight load.
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{stall, usage}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond)
		defer cancel()
		err := usageProbeGate(ctx, p, "m", true, time.Minute, load, nil)
		if !errors.Is(err, ErrProbeStalledBeforeFirstFrame) {
			t.Fatalf("want the stall returned unretried, got %v", err)
		}
		if strings.Contains(err.Error(), "after a retry") {
			t.Errorf("an expired parent must not spend the retry, got %q", err)
		}
		if p.calls != 1 {
			t.Errorf("provider calls = %d, want 1", p.calls)
		}
	})

	t.Run("a definitive verdict is NOT retried", func(t *testing.T) {
		// A completed stream with no usage: fatal, and known on the first
		// attempt. Retrying it would re-bill a metered backend to re-learn a
		// verdict already in hand — and would mask nothing, since the second
		// answer is the same.
		noUsage := func(_ context.Context, emit FrameEmitter) error {
			return emit([]byte(`{"choices":[{"delta":{"content":"p"}}]}`))
		}
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{noUsage}}
		err := UsageProbeGate(context.Background(), p, "m", true, nil)
		if !errors.Is(err, ErrNoUsageReported) {
			t.Fatalf("want ErrNoUsageReported, got %v", err)
		}
		if p.calls != 1 {
			t.Errorf("provider calls = %d, want 1 — only a stall may be retried", p.calls)
		}
	})

	t.Run("the gate passes on the first attempt without retrying", func(t *testing.T) {
		p := &scriptedProvider{do: []func(context.Context, FrameEmitter) error{usage}}
		if err := UsageProbeGate(context.Background(), p, "m", true, nil); err != nil {
			t.Fatalf("want pass, got %v", err)
		}
		if p.calls != 1 {
			t.Errorf("provider calls = %d, want 1", p.calls)
		}
	})
}

// The retry budget must be strictly longer than the budget it backstops, or the
// branch exists while buying nothing. Pinned as a relationship rather than as
// two literals so re-tuning either stays honest.
func TestUsageProbeLoadTimeoutExceedsTheStrictBudget(t *testing.T) {
	if UsageProbeLoadTimeout <= UsageProbeTimeout {
		t.Fatalf("UsageProbeLoadTimeout (%s) must exceed UsageProbeTimeout (%s): the retry exists to "+
			"cover a weight load that does not fit the strict budget", UsageProbeLoadTimeout, UsageProbeTimeout)
	}
}

func TestVerifyUsageReporting(t *testing.T) {
	refusal := &ProviderRefusalError{Status: http.StatusForbidden, Code: ZeroDataRetentionCode, Message: "nope"}

	cases := []struct {
		name    string
		frames  [][]byte
		err     error
		wantErr error    // sentinel to match, or nil for "no error", or the refusal
		wantAny bool     // when true, just require a non-nil error
		wantMsg []string // substrings the error text must carry
	}{
		{
			name: "nonzero usage chunk passes",
			frames: [][]byte{
				[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte(`{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}`),
				[]byte("[DONE]"),
			},
			wantErr: nil,
		},
		{
			name: "usage bundled on final content chunk (GLM shape) passes",
			frames: [][]byte{
				[]byte(`{"choices":[{"finish_reason":"stop","delta":{"content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2}}`),
				[]byte("[DONE]"),
			},
			wantErr: nil,
		},
		{
			name: "responses-shape usage passes",
			frames: [][]byte{
				[]byte(`{"type":"response.completed","response":{"usage":{"input_tokens":4,"output_tokens":1}}}`),
			},
			wantErr: nil,
		},
		{
			// The diagnostic payload is the point of this branch: it is what
			// separates "this backend does not report usage" from "the stream
			// was cut short", and an operator has no other way to tell.
			name: "no usage chunk fails, and says the stream completed",
			frames: [][]byte{
				[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte("[DONE]"),
			},
			wantErr: ErrNoUsageReported,
			wantMsg: []string{"observed 2 frames", "stream completed"},
		},
		{
			name: "no usage and no [DONE] says the stream was cut",
			frames: [][]byte{
				[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
			},
			wantErr: ErrNoUsageReported,
			wantMsg: []string{"observed 1 frames", "ended without [DONE]"},
		},
		{
			// An unparseable frame must not read as "a usage object with all
			// counts zero" — that would turn a garbage stream into the wrong
			// verdict. [DONE] is intercepted before frameUsage, so this is the
			// only non-JSON payload that reaches it.
			name: "unparseable frame is not a usage object",
			frames: [][]byte{
				[]byte(`not json at all`),
				[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte("[DONE]"),
			},
			wantErr: ErrNoUsageReported,
		},
		{
			// The godoc on frameIsDone/frameUsage advertises tolerance for a
			// "data:" prefix; nothing exercised it.
			name: "data: prefixed frames are understood",
			frames: [][]byte{
				[]byte(`data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}`),
				[]byte("data: [DONE]"),
			},
			wantErr: nil,
		},
		{
			name: "all-zero usage still fails (would bill zero), but as its own verdict",
			frames: [][]byte{
				[]byte(`{"choices":[],"usage":{"prompt_tokens":0,"completion_tokens":0}}`),
				[]byte("[DONE]"),
			},
			wantErr: ErrZeroUsageReported,
		},
		{
			// The shape that produced the misdiagnosis this split exists for:
			// Kronk aborts a stream mid-generation (an MTP runtime failure), so
			// finishSlot takes its error branch, the standalone usage chunk is
			// never built, and the SSE body ends after the error frame with no
			// [DONE]. Content already forwarded means the passthrough's
			// first-frame-only guard forwards the error frame verbatim rather
			// than typing it, so the probe sees a clean EOF.
			name: "mid-stream abort is not a billing verdict (kronk shape)",
			frames: [][]byte{
				[]byte(`{"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte(`{"error":{"message":"MTP verify: target pre-norm rows unavailable","type":"server_error","code":"server_error"}}`),
			},
			wantErr: ErrStreamAbortedBeforeUsage,
			// Surfacing the upstream's own text IS the fix — discarding it is
			// what made the original failure undiagnosable. The sentinel alone
			// cannot tell whether it survived.
			wantMsg: []string{"MTP verify: target pre-norm rows unavailable"},
		},
		{
			// Precedence: an abort explains a missing usage chunk, so it wins
			// over the all-zero verdict. Nothing exercised both at once, which
			// left the branch ORDER free.
			name: "abort wins over an all-zero usage object",
			frames: [][]byte{
				[]byte(`{"error":{"message":"boom","type":"server_error"}}`),
				[]byte(`{"choices":[],"usage":{"prompt_tokens":0,"completion_tokens":0}}`),
			},
			wantErr: ErrStreamAbortedBeforeUsage,
			wantMsg: []string{"boom"},
		},
		{
			// aborted is documented as the FIRST error frame's message.
			name: "the first error frame's message is the one reported",
			frames: [][]byte{
				[]byte(`{"error":{"message":"first cause","type":"server_error"}}`),
				[]byte(`{"error":{"message":"second cause","type":"server_error"}}`),
			},
			wantErr: ErrStreamAbortedBeforeUsage,
			wantMsg: []string{"first cause"},
		},
		{
			// Any nonzero usage wins, not the last one seen. A backend that
			// reports real counts and then a zeroed terminal stub must still
			// boot — last-wins would flip it to ErrZeroUsageReported.
			name: "a later all-zero usage does not undo a real one",
			frames: [][]byte{
				[]byte(`{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}`),
				[]byte(`{"choices":[],"usage":{"prompt_tokens":0,"completion_tokens":0}}`),
				[]byte("[DONE]"),
			},
			wantErr: nil,
		},
		{
			// An error frame that arrives BEFORE any usage must not mask a
			// stream that nonetheless went on to report usage — billing works,
			// so the probe passes. Ordering matters here: aborted is recorded
			// first and must lose to a later nonzero usage.
			name: "error frame followed by real usage still passes",
			frames: [][]byte{
				[]byte(`{"error":{"message":"transient hiccup","type":"server_error"}}`),
				[]byte(`{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}`),
				[]byte("[DONE]"),
			},
			wantErr: nil,
		},
		{
			// "error": null on a successful Responses reply must not read as an
			// abort. This is the case a hand-rolled mirror of
			// upstreamErrorFromErrorFrame would have gotten wrong.
			name: "explicit null error is not an abort",
			frames: [][]byte{
				[]byte(`{"error":null,"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte("[DONE]"),
			},
			wantErr: ErrNoUsageReported,
		},
		{
			// A content chunk carrying an "error" field alongside real choices
			// is not an error frame.
			name: "error field alongside choices is not an abort",
			frames: [][]byte{
				[]byte(`{"error":{"message":"ignored"},"choices":[{"delta":{"content":"ok"}}]}`),
				[]byte("[DONE]"),
			},
			wantErr: ErrNoUsageReported,
		},
		{
			name:    "provider refusal propagates (xAI ZDR)",
			err:     refusal,
			wantErr: refusal,
		},
		{
			name:    "transport error propagates",
			err:     errors.New("dial tcp: connection refused"),
			wantAny: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := &usageProbeProvider{frames: tc.frames, err: tc.err}
			err := VerifyUsageReporting(context.Background(), p, "m", nil)

			switch {
			case tc.wantAny:
				if err == nil {
					t.Fatal("want a non-nil error")
				}
			case tc.wantErr == nil:
				if err != nil {
					t.Fatalf("want nil, got %v", err)
				}
			case isProbeSentinel(tc.wantErr):
				// Assert the EXACT sentinel and that the other two do not also
				// match. Checking only the wanted one would pass just as well if
				// all three were the same error, which is the bug this split
				// exists to prevent.
				for _, s := range probeSentinels {
					want := errors.Is(tc.wantErr, s)
					if got := errors.Is(err, s); got != want {
						t.Fatalf("errors.Is(err, %v) = %v, want %v (err = %v)", s, got, want, err)
					}
				}
			default: // refusal sentinel
				var got *ProviderRefusalError
				if !errors.As(err, &got) {
					t.Fatalf("want *ProviderRefusalError, got %v", err)
				}
			}

			for _, sub := range tc.wantMsg {
				if err == nil || !strings.Contains(err.Error(), sub) {
					t.Errorf("error text %q does not carry %q", err, sub)
				}
			}
		})
	}
}

// The probe must force stream_options.include_usage onto its request, mirroring
// the serving path, so a backend that only emits usage when asked is exercised
// correctly.
func TestVerifyUsageReporting_ForcesStreamOptions(t *testing.T) {
	p := &usageProbeProvider{frames: [][]byte{
		[]byte(`{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`),
	}}
	if err := VerifyUsageReporting(context.Background(), p, "m", nil); err != nil {
		t.Fatalf("VerifyUsageReporting: %v", err)
	}
	if !containsSub(p.lastReq, "stream_options") {
		t.Errorf("probe request did not carry stream_options: %s", p.lastReq)
	}
	if !containsSub(p.lastReq, `"stream":true`) {
		t.Errorf("probe request was not a streaming request: %s", p.lastReq)
	}
}

func containsSub(b []byte, sub string) bool {
	return len(b) > 0 && len(sub) > 0 && indexOfSub(string(b), sub) >= 0
}

func indexOfSub(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
