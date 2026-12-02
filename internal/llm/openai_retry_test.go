/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// fastRetry is a tiny, jitter-bounded policy so the retry-loop tests don't
// spend real wall-clock time: a few attempts with sub-millisecond-ish delays.
func fastRetry(p *OpenAIPassthrough) *OpenAIPassthrough {
	return p.WithRetry(2, time.Millisecond, 10*time.Millisecond, 500*time.Millisecond)
}

func TestOpenAIPassthrough_Stream_RetriesOn429ThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		if n == 1 {
			// First attempt: transient overload, non-SSE error body.
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"overloaded","code":"1305","type":"server_error"}}`))
			return
		}
		// Retry: succeed with a real SSE stream.
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"ok\"}\n\n")
		flusher.Flush()
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer srv.Close()

	p := fastRetry(NewOpenAIPassthrough(srv.URL, "sk", 0, nil))
	var frames [][]byte
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if err != nil {
		t.Fatalf("err = %v, want nil after successful retry", err)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Fatalf("upstream called %d times, want 2 (1 fail + 1 retry)", got)
	}
	if len(frames) != 2 || string(frames[0]) != `{"delta":"ok"}` {
		t.Fatalf("frames = %q, want the retried stream's content", frames)
	}
}

func TestOpenAIPassthrough_Stream_RetryExhaustion(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"busy","code":"1305"}}`))
	}))
	defer srv.Close()

	p := fastRetry(NewOpenAIPassthrough(srv.URL, "sk", 0, nil))
	err := p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		t.Fatalf("emit called with %q; no frame should be emitted on exhaustion", f)
		return nil
	})
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want *UpstreamError", err)
	}
	if uerr.Status != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want 503", uerr.Status)
	}
	if len(uerr.Body) == 0 {
		t.Errorf("uerr.Body is empty, want raw upstream body")
	}
	// maxRetries=2 → 1 initial + 2 retries = 3 attempts.
	if got := atomic.LoadInt32(&calls); got != 3 {
		t.Fatalf("upstream called %d times, want 3 (maxRetries+1)", got)
	}
}

func TestOpenAIPassthrough_NonRetryableStatusNotRetried(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusInternalServerError} {
		var calls int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			atomic.AddInt32(&calls, 1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"error":{"message":"nope","code":"bad"}}`))
		}))

		p := fastRetry(NewOpenAIPassthrough(srv.URL, "sk", 0, nil))
		err := p.ChatCompletionStream(context.Background(), []byte(`{}`), func(f []byte) error { return nil })
		var uerr *UpstreamError
		if !errors.As(err, &uerr) {
			t.Fatalf("status %d: err = %v, want *UpstreamError", status, err)
		}
		if got := atomic.LoadInt32(&calls); got != 1 {
			t.Errorf("status %d: upstream called %d times, want 1 (not retryable)", status, got)
		}
		srv.Close()
	}
}

func TestOpenAIPassthrough_Stream_MidStreamDropNotRetried(t *testing.T) {
	// Upstream accepts (text/event-stream), emits one frame, then drops the
	// connection without [DONE]. The safety invariant: once pumping starts we
	// never retry, even though no terminal frame arrived — a retry would
	// re-emit the already-delivered frame.
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		flusher, _ := w.(http.Flusher)
		_, _ = io.WriteString(w, "data: {\"delta\":\"partial\"}\n\n")
		flusher.Flush()
		// Handler returns here → connection closes mid-stream, no [DONE].
	}))
	defer srv.Close()

	p := fastRetry(NewOpenAIPassthrough(srv.URL, "sk", 0, nil))
	var frames [][]byte
	_ = p.ChatCompletionStream(context.Background(), []byte(`{"stream":true}`), func(f []byte) error {
		frames = append(frames, append([]byte(nil), f...))
		return nil
	})
	if got := atomic.LoadInt32(&calls); got != 1 {
		t.Fatalf("upstream called %d times, want 1 (no retry once pumping began)", got)
	}
	if len(frames) != 1 || string(frames[0]) != `{"delta":"partial"}` {
		t.Fatalf("frames = %q, want the single emitted frame", frames)
	}
}

func TestOpenAIPassthrough_PostJSON_RetriesOn503ThenSucceeds(t *testing.T) {
	var calls int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&calls, 1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"busy"}}`))
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"id":"ok"}`))
	}))
	defer srv.Close()

	p := fastRetry(NewOpenAIPassthrough(srv.URL, "sk", 0, nil))
	body, err := p.ChatCompletion(context.Background(), []byte(`{}`))
	if err != nil {
		t.Fatalf("err = %v, want nil after successful retry", err)
	}
	if string(body) != `{"id":"ok"}` {
		t.Errorf("body = %s, want the retried success body", body)
	}
	if got := atomic.LoadInt32(&calls); got != 2 {
		t.Errorf("upstream called %d times, want 2", got)
	}
}

func TestOpenAIPassthrough_CtxCancelAbortsBackoff(t *testing.T) {
	// Always-429 upstream with a long base delay; a short ctx deadline must
	// abort during the backoff sleep rather than running the full budget.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":{"message":"busy"}}`))
	}))
	defer srv.Close()

	// base 500ms, totalCap 5s: a non-aborting run would sleep ~seconds.
	p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).WithRetry(3, 500*time.Millisecond, time.Second, 5*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := p.ChatCompletionStream(ctx, []byte(`{}`), func(f []byte) error { return nil })
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	if elapsed > 400*time.Millisecond {
		t.Fatalf("took %s, want prompt abort (< 400ms) — backoff didn't honor ctx", elapsed)
	}
}

func TestNextBackoff(t *testing.T) {
	p := &OpenAIPassthrough{retry: retryPolicy{
		maxRetries: 2,
		baseDelay:  100 * time.Millisecond,
		maxDelay:   2 * time.Second,
		totalCap:   5 * time.Second,
	}}

	// Retry-After under maxDelay is honored as-is.
	if d, ok := p.nextBackoff(0, 250*time.Millisecond, 0); !ok || d != 250*time.Millisecond {
		t.Errorf("retryAfter honored: got (%s, %v), want (250ms, true)", d, ok)
	}
	// Retry-After above maxDelay is clamped to maxDelay.
	if d, ok := p.nextBackoff(0, 30*time.Second, 0); !ok || d != 2*time.Second {
		t.Errorf("retryAfter clamp: got (%s, %v), want (2s, true)", d, ok)
	}
	// No Retry-After: full-jitter exponential in (0, base<<attempt], clamped.
	for attempt := 0; attempt < 2; attempt++ {
		ceil := p.retry.baseDelay << attempt
		d, ok := p.nextBackoff(attempt, 0, 0)
		if !ok || d <= 0 || d > ceil {
			t.Errorf("jitter attempt %d: got (%s, %v), want (0, %s]", attempt, d, ok, ceil)
		}
	}
	// Budget exhausted once attempt reaches maxRetries.
	if _, ok := p.nextBackoff(2, 0, 0); ok {
		t.Errorf("attempt==maxRetries should refuse retry")
	}
	// Total-cap exhausted: a delay that would exceed totalCap refuses.
	if _, ok := p.nextBackoff(0, 1*time.Second, 4500*time.Millisecond); ok {
		t.Errorf("slept+delay over totalCap should refuse retry")
	}

	// baseDelay == 0 (a WithRetry caller that bypassed the validator) must not
	// produce a zero-delay retry — the floor keeps the loop from spinning.
	zp := &OpenAIPassthrough{retry: retryPolicy{maxRetries: 2, totalCap: time.Second}}
	if d, ok := zp.nextBackoff(0, 0, 0); !ok || d < minRetryBackoff {
		t.Errorf("zero baseDelay: got (%s, %v), want (>=%s, true)", d, ok, minRetryBackoff)
	}
}

func TestParseRetryAfter(t *testing.T) {
	mk := func(v string) http.Header {
		h := http.Header{}
		if v != "" {
			h.Set("Retry-After", v)
		}
		return h
	}
	if got := parseRetryAfter(mk("120")); got != 120*time.Second {
		t.Errorf("delta-seconds: got %s, want 120s", got)
	}
	if got := parseRetryAfter(mk("0")); got != 0 {
		t.Errorf("zero seconds: got %s, want 0", got)
	}
	if got := parseRetryAfter(mk("-5")); got != 0 {
		t.Errorf("negative seconds: got %s, want 0", got)
	}
	if got := parseRetryAfter(mk("")); got != 0 {
		t.Errorf("missing: got %s, want 0", got)
	}
	if got := parseRetryAfter(mk("not-a-date")); got != 0 {
		t.Errorf("garbage: got %s, want 0", got)
	}
	if got := parseRetryAfter(nil); got != 0 {
		t.Errorf("nil header: got %s, want 0", got)
	}
	// HTTP-date in the past clamps to 0.
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(mk(past)); got != 0 {
		t.Errorf("past http-date: got %s, want 0", got)
	}
	// HTTP-date in the future yields a positive (roughly correct) duration.
	future := time.Now().Add(2 * time.Minute).UTC().Format(http.TimeFormat)
	if got := parseRetryAfter(mk(future)); got <= 30*time.Second || got > 2*time.Minute {
		t.Errorf("future http-date: got %s, want ~2m", got)
	}
}

// TestOpenAIPassthrough_ACIRefusalEscapesTheRetryBudget covers the two RETRY
// sites, which nothing did.
//
// The predicate (IsACIVerificationRefusal) and the two server-side
// normalization sites each have their own test; both retry branches had none —
// so deleting `&& !IsACIVerificationRefusal(uerr)` from either left the whole
// suite green while making the AGENTS.md invariant about them false. The
// consequence is the one aciVerificationRefusalCodes' comment exists to prevent:
// a 503 meaning "no verified upstream was available" is retried to exhaustion —
// pointlessly, since the constraint is on the request and will be refused
// identically — and then normalized to `provider_overloaded`, so a
// security-relevant refusal reaches the operator as a capacity blip.
//
// THE HIT COUNT IS THE ASSERTION. Both paths surface the same typed error
// whether or not it was retried first, so a test that only inspected the error
// passes on an implementation that burned the entire budget.
func TestOpenAIPassthrough_ACIRefusalEscapesTheRetryBudget(t *testing.T) {
	// 503 + an ACI refusal code. The status is deliberately inside
	// IsRetryableStatus; the code is what must take it back out.
	serve := func(hits *int32, code string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			atomic.AddInt32(hits, 1)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":{"message":"no verified upstream","code":"` + code + `"}}`))
		}
	}

	for _, tc := range []struct {
		name     string
		code     string
		wantHits int32
	}{
		// Every code on the exception list, so adding one to the table
		// without wiring it cannot pass here.
		{"upstream_verification_failed", "upstream_verification_failed", 1},
		{"session_not_accepted", "session_not_accepted", 1},
		// THE POSITIVE CONTROL, and it is not optional: without it this test
		// passes on a build whose retry loop is broken outright, which would
		// make every "want 1" come out right for the wrong reason.
		// 1 attempt + 3 retries.
		{"an ordinary 503 IS retried", "1305", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("postStream", func(t *testing.T) {
				var hits int32
				srv := httptest.NewServer(serve(&hits, tc.code))
				defer srv.Close()
				p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).
					WithRetry(3, time.Millisecond, 5*time.Millisecond, time.Second)

				err := p.postStream(context.Background(), "/chat/completions",
					[]byte(`{"model":"m","stream":true}`), func([]byte) error { return nil })
				assertACIRetryOutcome(t, err, tc.code, hits, tc.wantHits)
			})

			t.Run("postJSON", func(t *testing.T) {
				var hits int32
				srv := httptest.NewServer(serve(&hits, tc.code))
				defer srv.Close()
				p := NewOpenAIPassthrough(srv.URL, "sk", 0, nil).
					WithRetry(3, time.Millisecond, 5*time.Millisecond, time.Second)

				_, err := p.postJSON(context.Background(), "/responses", []byte(`{"model":"m"}`))
				assertACIRetryOutcome(t, err, tc.code, hits, tc.wantHits)
			})
		})
	}
}

func assertACIRetryOutcome(t *testing.T, err error, code string, hits, wantHits int32) {
	t.Helper()
	var uerr *UpstreamError
	if !errors.As(err, &uerr) {
		t.Fatalf("err = %v, want a typed *UpstreamError", err)
	}
	if uerr.Code != code {
		t.Errorf("code = %q, want %q", uerr.Code, code)
	}
	if hits == wantHits {
		return
	}
	if wantHits == 1 {
		t.Errorf("the upstream was called %d times for an ACI serving-constraint refusal, "+
			"want 1 — the refusal's status is inside the retry budget, so it is retried "+
			"pointlessly and then reaches the operator as provider_overloaded", hits)
		return
	}
	t.Errorf("the upstream was called %d times, want %d — an ordinary transient 503 must "+
		"still be retried", hits, wantHits)
}
