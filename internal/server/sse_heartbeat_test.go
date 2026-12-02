/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/wire"
)

const keepAliveComment = ": zs-keepalive\n\n"

// TestSSEWriter_HeartbeatFiresWhenIdle: a stream that writes nothing after its
// headers gets periodic plaintext keepalive comment frames, so an intermediary
// idle timeout can't reset a byte-silent prefill.
func TestSSEWriter_HeartbeatFiresWhenIdle(t *testing.T) {
	rec := httptest.NewRecorder()
	sse := &sseWriter{w: rec, flusher: rec, timer: &cryptoTimer{}}

	stop := sse.startHeartbeat(context.Background(), 15*time.Millisecond)
	time.Sleep(100 * time.Millisecond) // ~6 intervals of pure silence
	stop()

	if n := strings.Count(rec.Body.String(), keepAliveComment); n == 0 {
		t.Fatalf("expected keepalive comment frames during idle stream, got none: %q", rec.Body.String())
	}
}

// TestSSEWriter_HeartbeatDisabledWhenIntervalZero: interval <= 0 is the "off"
// switch (operator sets sse_keepalive_interval: 0) and must emit nothing and
// leak no goroutine.
func TestSSEWriter_HeartbeatDisabledWhenIntervalZero(t *testing.T) {
	rec := httptest.NewRecorder()
	sse := &sseWriter{w: rec, flusher: rec, timer: &cryptoTimer{}}

	stop := sse.startHeartbeat(context.Background(), 0)
	time.Sleep(40 * time.Millisecond)
	stop() // must not block — the no-op stop returns immediately

	if got := rec.Body.String(); got != "" {
		t.Fatalf("expected no output with heartbeat disabled, got %q", got)
	}
}

// TestSSEWriter_NoKeepAliveAfterDone: once [DONE] is written the consumer stops
// reading, so a heartbeat that wins the race for the lock must skip its write.
func TestSSEWriter_NoKeepAliveAfterDone(t *testing.T) {
	rec := httptest.NewRecorder()
	sse := &sseWriter{w: rec, flusher: rec, timer: &cryptoTimer{}}

	if err := sse.writeDone(); err != nil {
		t.Fatalf("writeDone: %v", err)
	}
	// Simulate a heartbeat tick that fires after done — it must be a no-op.
	sse.writeKeepAlive()

	body := rec.Body.String()
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("expected [DONE] sentinel, got %q", body)
	}
	if strings.Contains(body, keepAliveComment) {
		t.Fatalf("keepalive emitted after [DONE]: %q", body)
	}
}

// TestSSEWriter_ConcurrentFramesAndHeartbeat exercises the mutex under -race:
// real sealed content frames written from the main goroutine must never
// interleave with keepalive comments written from the heartbeat goroutine, and
// every sealed frame must survive intact.
func TestSSEWriter_ConcurrentFramesAndHeartbeat(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := wire.NewResponseSealer(id.Recipient(), "TX-HB", "TKT-HB")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	sse, err := newSSEWriter(rec, sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}
	sse.writeHeaders()

	// Aggressive interval so the heartbeat goroutine contends with every frame.
	stop := sse.startHeartbeat(context.Background(), time.Millisecond)

	const frames = 200
	for i := 0; i < frames; i++ {
		if err := sse.writeFrame([]byte("delta")); err != nil {
			t.Fatalf("writeFrame %d: %v", i, err)
		}
	}
	if err := sse.writeDone(); err != nil {
		t.Fatalf("writeDone: %v", err)
	}
	stop()

	body := rec.Body.String()
	// Every sealed content frame must be present and uncorrupted. Interleaving
	// would have split a "event: zs\ndata: <b64>\n\n" frame around a keepalive.
	if n := strings.Count(body, "event: "+wire.StreamEventMarker+"\ndata: "); n != frames {
		t.Fatalf("got %d intact sealed frames, want %d (corruption implies a missing lock)", n, frames)
	}
	if !strings.Contains(body, "data: [DONE]\n\n") {
		t.Fatalf("missing [DONE] terminator: %q", body)
	}
	// The terminator is the final bytes — no keepalive may trail it.
	if !strings.HasSuffix(body, "data: [DONE]\n\n") {
		t.Fatalf("output continued after [DONE] terminator: %q", body[strings.LastIndex(body, "data: [DONE]"):])
	}
}
