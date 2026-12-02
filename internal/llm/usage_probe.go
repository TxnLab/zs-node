/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// The three ways the probe can fail while the provider itself reported success.
// They are separate sentinels because they call for opposite operator actions,
// and collapsing them cost a real boot: a Kronk serving an MTP model aborted the
// stream mid-generation, and the node answered with ErrNoUsageReported — a
// confident claim about the BACKEND'S BILLING CAPABILITY, when the backend bills
// fine and its runtime had failed. The upstream's own error text was on the wire
// at the time and was discarded.
//
// Only ErrNoUsageReported is a statement about billing capability, so only it
// carries the "use an OpenAI-compatible backend" advice.
var (
	// ErrNoUsageReported: the stream ran to completion and never reported usage
	// at all. The node bills streaming work from that chunk, so a backend that
	// never sends it would settle every streaming request for the estimated
	// fallback at best, leaving the operator with no authoritative accounting.
	ErrNoUsageReported = errors.New("backend returned no usage on a streaming completion; the node cannot bill streaming work against it (use an OpenAI-compatible backend that reports token usage in the terminal stream chunk)")

	// ErrZeroUsageReported: a usage object arrived with every count zero. The
	// backend is wired correctly and would still bill nothing, so it is fatal
	// too — but the fix is the model/runtime, not the choice of backend.
	ErrZeroUsageReported = errors.New("backend reported an all-zero usage object on a streaming completion; streaming work would bill as zero")

	// ErrStreamAbortedBeforeUsage: an in-band error frame arrived, so the stream
	// failed before it could report usage. This says nothing about billing.
	ErrStreamAbortedBeforeUsage = errors.New("the backend aborted the stream before reporting usage; this is an upstream runtime failure, not a billing-capability problem")

	// ErrProbeStalledBeforeFirstFrame: the budget expired with NOT ONE frame
	// received. Like the abort above this is not a billing verdict, and unlike
	// every other outcome here it is genuinely ambiguous — the backend may be
	// hung, or it may be loading weights and not yet decoding.
	//
	// It exists because those two cannot be told apart from a single attempt,
	// and collapsing them into "fatal" fails a node whose only fault is a large
	// model. Measured 2026-09-02 on an H200 CVM: a 48GB GGUF took 4m2.7s to
	// reach VRAM off an encrypted volume (~200 MB/s) and then generated in ~4s,
	// so the first request costs 247s against a 60s budget while the backend is
	// working perfectly. No operator setting shortens that — it is disk
	// throughput times file size.
	//
	// THE ZERO-FRAME CONDITION IS THE WHOLE DISCRIMINATOR, and it is what keeps
	// this from reopening a case the tree deliberately closed. A backend that
	// has emitted frames is demonstrably decoding, so a deadline there is SLOW
	// GENERATION — the 73s reasoning-model case — whose fix is the operator's
	// runtime config (`max_tokens`, `enable_thinking: false`) and which must
	// still fail the boot. Only a stall before the first frame is retried.
	ErrProbeStalledBeforeFirstFrame = errors.New("the backend accepted the request but sent no frame before the probe's budget expired; it may be loading weights, or it may be hung")
)

// UsageProbeTimeout bounds the startup usage-reporting inference. Generous
// enough for a cold model on a local runtime AND a metered remote backend
// (openai_passthrough to z.ai / OpenAI / xAI, where network RTT plus
// provider-side cold queueing dominate — the probe sends no max_tokens, so an
// uncapped reply to "ping" adds a little more), short enough that an unreachable
// or hung backend still fails the boot promptly.
//
// It lives here rather than in main.go so the live test can run the gate under
// the SAME budget the daemon uses. It could not before, and the gap was not
// academic: measured against a local Kronk serving a 35B reasoning model, the
// first request after start decoded at ~5.6 tok/s and took 73s, while warm
// requests decoded at ~66 tok/s and took 6-8s. The boot probe is by construction
// the first request, so a test on a 10-minute context passes against precisely
// the backend that fails to boot.
const UsageProbeTimeout = 60 * time.Second

// UsageProbeLoadTimeout bounds the ONE retry granted after a stall before the
// first frame (ErrProbeStalledBeforeFirstFrame) — the window in which a large
// model finishes reaching VRAM.
//
// It is deliberately NOT a wider UsageProbeTimeout. Keeping the two separate is
// what preserves the strict budget's real job — it is the window in which a
// STALL is detected, and detecting one quickly is what keeps the slow-generation
// case (frames flowing, no stall, fatal at 60s) distinct from this one. Widening
// the single budget instead would erase that distinction for every node in order
// to serve the few with large models.
//
// BE PRECISE ABOUT WHAT THE RETRY MEASURES, because the obvious description is
// wrong and was written here first: it is NOT a warm request. Measured
// 2026-09-02 on the H200 CVM, the engine log shows ONE load spanning both
// attempts — attempt 1 starts it at 05:44:41, attempt 2 arrives at 05:45:40 and
// WAITS on the load already in flight, which completes at 05:51:49. So the
// deciding attempt runs under THIS budget and spans the tail of the load plus
// the generation. Nothing here measures warm behaviour, and no claim should say
// it does. The first attempt's work is not wasted, which is the property that
// makes one retry sufficient — but that is because the load continues, not
// because it finished.
//
// SIZED FROM THE WORST OBSERVED RATE, not the best, and the spread is wide:
// 48GB has taken 4m2.7s (~200 MB/s) and 7m8s (~115 MB/s) on the same CVM and
// the same file, while 73GB took 4m48s. At the slow end 20 minutes covers
// ~138GB, about what a single H200 holds; at 10 minutes it covered only ~69GB,
// which the 73GB model already exceeds. A boot gate that refuses a healthy node
// is worse than one that takes longer to refuse a broken one, so this is sized
// for the bad case. The price is that a hung backend now fails boot in
// UsageProbeTimeout + this — say ~21 minutes — after a SINGLE WARN at the
// one-minute mark and then silence. That silence is the most likely reason an
// operator kills a boot that was about to succeed, which is the very outcome
// the retry exists to prevent, so the wait emits a periodic progress line.
//
// A knob was considered and rejected — see the node AGENTS.md rule this sits
// under. An operator who could set it would have to know their disk throughput
// times their file size, and the measurements above show even we cannot predict
// the first of those to within a factor of two on identical hardware.
const UsageProbeLoadTimeout = 20 * time.Minute

// usageProbeHeartbeat is how often the load retry says it is still waiting.
// Unexported: it changes no verdict and no budget, it only keeps a long wait
// legible. One minute matches the strict budget, so the operator sees a line at
// roughly the same cadence the first attempt took.
const usageProbeHeartbeat = time.Minute

// UsageProbeGate runs the startup usage-reporting gate exactly as the daemon
// runs it: one attempt under UsageProbeTimeout, and — ONLY on a stall before
// the first frame — one retry under UsageProbeLoadTimeout.
//
// IT EXISTS SO THERE IS ONE DEFINITION OF "THE GATE" rather than two. main.go
// and TestLive_Kronk_UsageProbe both call this, because the moment the retry
// lived in main.go the live test stopped running what the daemon runs — the
// same parity gap UsageProbeTimeout's godoc documents, where a test on a laxer
// budget passed against precisely the backend that failed to boot. Here it
// would have failed in the other direction, refusing a backend the daemon
// accepts, which is no better and harder to argue with.
//
// The retry is granted for exactly one outcome and every other verdict is
// returned on the first attempt — see ErrProbeStalledBeforeFirstFrame for why
// that one is ambiguous and the rest are not, and why retrying more would just
// re-bill a metered backend for a verdict already known.
func UsageProbeGate(ctx context.Context, p Provider, modelID string, loadsWeights bool, log *slog.Logger) error {
	return usageProbeGate(ctx, p, modelID, loadsWeights, UsageProbeTimeout, UsageProbeLoadTimeout, log)
}

// usageProbeGate is UsageProbeGate with its two budgets as arguments, and it
// exists for exactly one reason: the retry branch is otherwise UNTESTABLE. The
// real budgets are 60s and 20m, so a unit test can neither wait one out nor
// force a stall by expiring the PARENT — the `ctx.Err() != nil` guard below
// makes an expired parent take the no-retry path, correctly. A review found the
// subtest named for the retry passing without ever entering this function.
//
// The budgets are the only things parameterized, and the exported entry point
// above is the single place the real constants are named, so a test cannot
// quietly assert a budget the daemon does not use.
func usageProbeGate(ctx context.Context, p Provider, modelID string, loadsWeights bool, strict, load time.Duration, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	err := usageProbeAttempt(ctx, p, modelID, strict, log)
	// NO RETRY WHERE THERE ARE NO WEIGHTS TO LOAD. The retry's entire
	// justification is a model reaching VRAM, which happens only on a runtime
	// the operator hosts. Against a remote API there is nothing to wait for, so
	// a zero-frame deadline means the upstream is unresponsive — and granting
	// it twenty minutes would turn a wedged LB or a blackholed connection into
	// a twenty-minute boot hang while the WARN asserted a weight load that
	// cannot be happening. That also keeps UsageProbeTimeout's promise that a
	// hung backend fails the boot promptly true where it can still be kept.
	if !loadsWeights {
		return err
	}
	// `ctx.Err() != nil` IS PART OF THE CONDITION, not belt-and-braces. The
	// stall verdict is raised off the ATTEMPT context's deadline, and an
	// attempt context inherits its parent's — so a caller whose own ctx has
	// already expired (a bounded boot, a cancelled daemon) produces a stall
	// that has nothing to do with weights. Retrying there runs the second
	// attempt against an already-dead context: it returns in milliseconds and
	// reports "may be loading weights", asserting a false cause on the boot
	// gate. That is precisely the misdiagnosis the four-verdict split exists to
	// prevent, so the retry is granted only while the parent is still live.
	if !errors.Is(err, ErrProbeStalledBeforeFirstFrame) || ctx.Err() != nil {
		return err
	}
	log.Warn("usage-reporting probe: no frame within the budget — the backend may still be loading weights onto the device; retrying once",
		slog.String("model", modelID),
		slog.Duration("budget", strict),
		slog.Duration("load_budget", load))

	// The long budget covers the LOAD, and this attempt runs INSIDE it rather
	// than after it: measured on the H200 CVM, the retry arrives while the load
	// attempt 1 started is still running and waits on that same load. So the
	// first attempt's work is not discarded — which is why one retry suffices —
	// but do not read this as a warm request, because it is not.
	// A HEARTBEAT, because twenty minutes of silence on a boot that has already
	// warned once reads as a hang. An operator watching `docker logs` has no
	// other signal that the node is waiting on purpose, and killing it here
	// produces exactly the failed boot the retry was added to avoid.
	//
	// WARN, not INFO, and the reason is the failure mode: an operator running
	// `logging.level: warn` would get the retry WARN and then twenty minutes of
	// silence, i.e. precisely the state this exists to prevent, at the level
	// most likely to be configured on a production node.
	//
	// It says "waiting on the backend", not "waiting for the first frame". The
	// gate does not observe the retry attempt's frames — once the load finishes
	// and generation starts, a first-frame claim is simply false, and asserting
	// an unobserved state in a log line is how it becomes a remembered fact.
	stopBeat := make(chan struct{})
	defer close(stopBeat)
	go func() {
		t := time.NewTicker(usageProbeHeartbeat)
		defer t.Stop()
		start := time.Now()
		for {
			select {
			case <-stopBeat:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				log.Warn("usage-reporting probe: still waiting on the backend (a large model may still be loading); the node is not hung",
					slog.String("model", modelID),
					slog.Duration("waited", time.Since(start).Round(time.Second)),
					slog.Duration("load_budget", load))
			}
		}
	}()

	if err := usageProbeAttempt(ctx, p, modelID, load, log); err != nil {
		return fmt.Errorf("after a retry for a suspected weight load: %w", err)
	}
	// Deliberately does NOT say "the first attempt was a weight load". The gate
	// observed a stall and then a pass; it never established the cause, and the
	// sentinel itself is careful to say "may be". A log line that drops the
	// hedge is how an unestablished cause becomes a remembered fact.
	log.Info("usage-reporting probe passed on the retry (the first attempt sent no frame in time)",
		slog.String("model", modelID))
	return nil
}

// usageProbeAttempt runs one attempt under its own budget.
func usageProbeAttempt(ctx context.Context, p Provider, modelID string, budget time.Duration, log *slog.Logger) error {
	attemptCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return VerifyUsageReporting(attemptCtx, p, modelID, log)
}

// usageProbePrompt is the fixed, content-free prompt the startup probe sends.
// It is synthetic by construction — no operator or user data reaches the
// upstream from this verification, which matters for a not-yet-ZDR-confirmed
// xAI backend (the per-request ZDR guard fires on the response inside
// ChatCompletionStream and refuses, so the probe surfaces that too).
const usageProbePrompt = "ping"

// VerifyUsageReporting runs one minimal streaming chat completion against the
// given model and confirms the backend reports token usage — the node's
// billing depends on it. It mirrors the serving path: the request has
// stream_options.include_usage forced on (inject.InjectStreamOptionsIncludeUsage)
// and goes through the real Provider.ChatCompletionStream, so provider auth,
// retries, and the xAI zero-data-retention guard all apply exactly as they
// would for a live request.
//
// Returns:
//   - nil when a usage object with a nonzero prompt/completion count arrived.
//   - the provider's error verbatim when the call itself failed — notably a
//     *ProviderRefusalError from the xAI ZDR guard (the ZDR check is this
//     probe's response-handling), or a transport/upstream error, so the caller
//     can report the real cause. A probe deadline, a pre-stream non-2xx, a
//     first-frame error and a 2xx non-SSE body all land here.
//   - ErrProbeStalledBeforeFirstFrame when the deadline arrived with no frame
//     at all. Wrapped around the provider's error rather than replacing it,
//     since the caller (UsageProbeGate) decides whether to retry and the
//     operator still needs the underlying cause when it does not.
//   - otherwise one of the three sentinels above, distinguishing an upstream
//     abort from an all-zero usage object from a backend that genuinely never
//     reports usage. Only the last is a billing-capability verdict.
func VerifyUsageReporting(ctx context.Context, p Provider, modelID string, log *slog.Logger) error {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	// Deliberately minimal: model + messages + stream, nothing else. In
	// particular NO max_tokens and NO temperature — OpenAI reasoning models
	// (o-series / gpt-5, a documented openai_passthrough target) hard-reject
	// both ("use max_completion_tokens", "temperature must be 1"), and those
	// 400s would surface as a fatal boot error against a perfectly usable
	// backend. `max_completion_tokens` isn't a safe substitute either — not
	// every OpenAI-compatible runtime recognizes it. The trivial "ping" prompt
	// keeps every model's reply short, and the probe's own context timeout
	// bounds the worst case, so an uncapped generation is a negligible cost.
	body, err := json.Marshal(map[string]any{
		"model":    modelID,
		"messages": []any{map[string]any{"role": "user", "content": usageProbePrompt}},
		"stream":   true,
	})
	if err != nil {
		return fmt.Errorf("build usage-probe request: %w", err)
	}
	// Force the usage chunk on exactly as the serving path does. A failure here
	// is non-fatal to the probe — send the un-augmented body and rely on the
	// scan; matches handlers.go's fail-open injection.
	if augmented, _, ierr := inject.InjectStreamOptionsIncludeUsage(body); ierr == nil {
		body = augmented
	}

	var (
		frames   int
		sawUsage bool   // a usage object with at least one nonzero count
		sawAny   bool   // a usage object at all, including an all-zero one
		sawDone  bool   // the [DONE] sentinel, i.e. the stream ran to completion
		aborted  string // the first in-band error frame's message
	)
	emit := func(frame []byte) error {
		frames++
		if frameIsDone(frame) {
			sawDone = true
			return nil
		}
		if present, nonzero := frameUsage(frame); present {
			sawAny = true
			sawUsage = sawUsage || nonzero
		}
		// Reused rather than reimplemented: a second predicate agreeing with
		// this one proves nothing, and the case a mirror would miss is real —
		// a successful Responses reply serializes "error": null, which this
		// function already skips. Status/header/method/url are the retry and
		// reshape inputs the handler needs and the probe does not.
		if aborted == "" {
			if uerr := upstreamErrorFromErrorFrame(http.StatusOK, frame, nil, "", ""); uerr != nil {
				aborted = uerr.Message
			}
		}
		return nil
	}
	if err := p.ChatCompletionStream(ctx, body, emit); err != nil {
		// Classified BEFORE returning, because the frame count is the evidence
		// and it is in scope only here. `ctx.Err()` rather than errors.Is on the
		// returned error because whether a provider wraps the cause is
		// per-provider.
		//
		// NOTE WHAT THIS CANNOT SEE: `ctx` here is one attempt's context, and it
		// inherits its parent's deadline, so a DeadlineExceeded may be OUR
		// budget or the caller's. This function cannot tell them apart and does
		// not try — it reports the observable fact (deadline, no frames). Only
		// UsageProbeGate knows which context it owns, so the "is the parent
		// still live" half of the decision lives there. An earlier comment here
		// claimed this test proved the budget was ours; it does not.
		if frames == 0 && errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return fmt.Errorf("%w: %w", ErrProbeStalledBeforeFirstFrame, err)
		}
		return err
	}
	if sawUsage {
		log.Debug("usage-reporting probe passed", slog.String("model", modelID))
		return nil
	}

	switch {
	case aborted != "":
		// The upstream's own message is the operator's actual cause, and it is
		// counts-and-diagnostics text built by the backend, not prompt content —
		// the same class parseUpstreamError already surfaces on the non-stream
		// path. upstreamErrorFromErrorFrame has already capped it.
		return fmt.Errorf("%w: upstream reported: %s", ErrStreamAbortedBeforeUsage, aborted)
	case sawAny:
		return ErrZeroUsageReported
	default:
		// Frame count and [DONE] are the evidence that separates "this backend
		// does not report usage" from "the stream was cut short". Both are
		// fatal; only the first is the backend's fault, and an operator reading
		// the log has no other way to tell them apart.
		return fmt.Errorf("%w (observed %d frames, stream %s)", ErrNoUsageReported,
			frames, map[bool]string{true: "completed", false: "ended without [DONE]"}[sawDone])
	}
}

// frameIsDone reports whether an SSE payload is the [DONE] sentinel. Tolerates
// a "data:" prefix for the same reason frameUsage does.
func frameIsDone(frame []byte) bool {
	return bytes.Equal(probePayload(frame), []byte("[DONE]"))
}

// probePayload strips the optional "data:" prefix. Frames arrive as the JSON
// payload only on the Provider emit contract, but tolerate a prefix defensively.
func probePayload(frame []byte) []byte {
	payload := bytes.TrimSpace(frame)
	if rest, ok := bytes.CutPrefix(payload, []byte("data:")); ok {
		payload = bytes.TrimSpace(rest)
	}
	return payload
}

// frameUsage reports whether an SSE payload (the raw JSON chunk
// ChatCompletionStream hands each emit) carries a usage object, and whether any
// of its counts is nonzero. It accepts both usage shapes seen in the wild — a
// standalone empty-choices chunk (OpenAI/vLLM) and usage bundled onto the final
// content chunk (GLM/z.ai) — and both the chat (prompt_/completion_) and
// Responses (input_/output_) spellings, since a translated backend may surface
// either.
//
// present and nonzero are separate because an all-zero usage stub and no usage
// at all bill identically (zero) but mean opposite things to an operator: the
// first is a wired-up backend whose runtime produced nothing, the second is a
// backend that cannot report usage at all.
func frameUsage(frame []byte) (present, nonzero bool) {
	payload := probePayload(frame)
	var shaped struct {
		Usage    *probeUsage `json:"usage"`
		Response *struct {
			Usage *probeUsage `json:"usage"`
		} `json:"response"`
	}
	if json.Unmarshal(payload, &shaped) != nil {
		return false, false
	}
	u := shaped.Usage
	if u == nil && shaped.Response != nil {
		u = shaped.Response.Usage
	}
	if u == nil {
		return false, false
	}
	return true, u.nonzero()
}

type probeUsage struct {
	PromptTokens     uint64 `json:"prompt_tokens"`
	CompletionTokens uint64 `json:"completion_tokens"`
	InputTokens      uint64 `json:"input_tokens"`
	OutputTokens     uint64 `json:"output_tokens"`
}

func (u *probeUsage) nonzero() bool {
	return u != nil && (u.PromptTokens > 0 || u.CompletionTokens > 0 ||
		u.InputTokens > 0 || u.OutputTokens > 0)
}
