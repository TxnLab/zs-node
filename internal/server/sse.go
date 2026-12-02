/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/wire"
)

// sseWriter emits hayai-sealed SSE frames to the client. Data frames are
// wrapped in the hayai `event: zs` shape per §5.3. The [DONE] sentinel is
// always written in plaintext (§5.3 allows plaintext frames inline with an
// encrypted stream).
type sseWriter struct {
	w       http.ResponseWriter
	flusher http.Flusher
	sealer  *wire.ResponseSealer
	timer   *cryptoTimer // per-request crypto-time accumulator; may be nil

	// mu serializes all writes to w + flushes. The heartbeat goroutine
	// (startHeartbeat) writes concurrently with the main generation goroutine,
	// and http.ResponseWriter is not safe for concurrent writes — mu keeps a
	// keepalive from ever interleaving mid-frame with a real (possibly sealed)
	// frame.
	mu sync.Mutex
	// lastWriteNanos is the UnixNano of the last real (non-heartbeat) frame
	// write. The heartbeat only fires when the stream has been silent for a
	// full interval, so an actively-streaming response emits no keepalive noise.
	lastWriteNanos atomic.Int64
	// done is set once the terminal [DONE] sentinel is written; the heartbeat
	// checks it so no keepalive lands after the stream has been closed.
	done atomic.Bool
	// receiptWritten is set once the zs-receipt frame is written. The receipt's
	// body_hash covers only the frames before it, so a sealed frame after it
	// is content nobody priced (SPEC §5.3), and the SDKs drop it unopened. An
	// upstream can still send one: a usage chunk or a late error after its own
	// [DONE], which is where the receipt goes out.
	receiptWritten atomic.Bool
}

// closed reports whether the stream is past its receipt or its [DONE], after
// which a sealed frame is dropped rather than written.
func (s *sseWriter) closed() bool {
	return s.receiptWritten.Load() || s.done.Load()
}

func newSSEWriter(w http.ResponseWriter, sealer *wire.ResponseSealer, timer *cryptoTimer) (*sseWriter, error) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		return nil, fmt.Errorf("response writer does not support flushing")
	}
	if sealer == nil {
		return nil, fmt.Errorf("sse writer requires a response sealer")
	}
	return &sseWriter{w: w, flusher: flusher, sealer: sealer, timer: timer}, nil
}

// writeHeaders writes the SSE response status and streaming-friendly
// headers, including X-Zs-Response-Key.
func (s *sseWriter) writeHeaders() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.w.Header().Set("Content-Type", "text/event-stream")
	s.w.Header().Set("Cache-Control", "no-store")
	s.w.Header().Set("Connection", "keep-alive")
	s.w.Header().Set("X-Accel-Buffering", "no")
	s.w.Header().Set(wire.ResponseKeyHeader, s.sealer.WrappedKeyHeader())
	s.w.WriteHeader(http.StatusOK)
	s.flusher.Flush()
	s.lastWriteNanos.Store(time.Now().UnixNano())
}

// writeFrame emits a single sealed SSE frame carrying `data`. The [DONE]
// sentinel must be passed through writeDone — this method treats its
// argument as a normal data payload.
func (s *sseWriter) writeFrame(data []byte) error {
	if s.closed() {
		return nil
	}
	t0 := time.Now()
	sealed, err := s.sealer.SealStreamFrame(data)
	s.timer.recordEncrypt(time.Since(t0))
	if err != nil {
		return fmt.Errorf("seal frame: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", wire.StreamEventMarker, sealed); err != nil {
		return err
	}
	s.flusher.Flush()
	s.lastWriteNanos.Store(time.Now().UnixNano())
	return nil
}

// writeDone emits the plaintext [DONE] sentinel. Protocol §5.3 requires
// that non-hayai frames pass through unchanged — [DONE] is always plaintext.
func (s *sseWriter) writeDone() error {
	// Mark done first so a heartbeat tick that wins the race for mu skips its
	// write rather than emitting a keepalive after the [DONE] terminator (the
	// consumer stops reading the instant it sees [DONE]). An error path that
	// runs after the upstream's own [DONE] would otherwise write a second one.
	if s.done.Swap(true) {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := fmt.Fprint(s.w, "data: [DONE]\n\n"); err != nil {
		return err
	}
	s.flusher.Flush()
	return nil
}

// writeReceiptFrame emits the UsageReceipt as a final SSE frame with event
// type `zs-receipt`. Sealed under the same K_response as the data frames;
// FrameAAD index continues the monotonic sequence so the proxy's reordering/
// dropping guarantees extend through the receipt.
func (s *sseWriter) writeReceiptFrame(data []byte) error {
	if s.closed() {
		return nil
	}
	t0 := time.Now()
	sealed, err := s.sealer.SealStreamFrame(data)
	s.timer.recordEncrypt(time.Since(t0))
	if err != nil {
		return fmt.Errorf("seal receipt frame: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Set before the write, so a failed write still closes the stream: the
	// receipt may have reached the client in part.
	s.receiptWritten.Store(true)
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", wire.StreamEventReceipt, sealed); err != nil {
		return err
	}
	s.flusher.Flush()
	s.lastWriteNanos.Store(time.Now().UnixNano())
	return nil
}

// writeSettleGroupFrame emits the operator-pre-signed atomic settle
// group as a sealed SSE frame with event type `zs-settle-group`.
// Carries the analogue of the X-Zs-Settle-Group header used on
// non-streaming responses; needed because for streams the response
// headers are sent at stream-start (before the receipt is computable).
//
// Sealed under the header AAD, not the frame AAD, so it does not advance the
// frame index: it is the stream's stand-in for a response header, emitted at
// most once, and the receipt frame that follows must land on the index the
// content frames left off at. It must be sealed at all because the group names
// the payer address (gtxn[1] sender, both txns' ForeignAccounts), which a relay
// would otherwise read straight off the wire. That these transactions later go
// on chain is no defense — the relay also holds the client's IP, and the chain
// does not.
func (s *sseWriter) writeSettleGroupFrame(b64 string) error {
	if s.closed() {
		return nil
	}
	t0 := time.Now()
	sealed, err := s.sealer.SealHeader(wire.SealedHeaderSettleGroup, []byte(b64))
	s.timer.recordEncrypt(time.Since(t0))
	if err != nil {
		return fmt.Errorf("seal settle group frame: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := fmt.Fprintf(s.w, "event: %s\ndata: %s\n\n", wire.StreamEventSettleGroup, sealed); err != nil {
		return err
	}
	s.flusher.Flush()
	s.lastWriteNanos.Store(time.Now().UnixNano())
	return nil
}

// startHeartbeat launches a goroutine that emits a plaintext SSE comment frame
// (": zs-keepalive") whenever the stream has been byte-silent for a full
// interval — the window between admission (headers flushed) and the model's
// first token, or any long inter-token gap. Without it a slow-prefill stream is
// completely silent for the whole prefill, and an L7 reverse proxy / load
// balancer fronting the node or a relay resets the idle HTTP/2 stream with
// RST_STREAM(INTERNAL_ERROR) at its idle timeout (commonly ~60-120s).
//
// The comment frame is transparent end-to-end: a relay forwards it verbatim,
// the proxy passes it through without advancing its AEAD frame index or the
// receipt body_hash, and the client's SSE parser drops comment-only blocks
// before the frame counter — so it never perturbs the sealed-frame sequence.
// This is the same plaintext-inline allowance the [DONE] sentinel uses (§5.3).
//
// It returns a stop func that signals the goroutine and blocks until it has
// exited, so callers `defer stop()` for leak-free, write-after-return-free
// cleanup. interval <= 0 disables the heartbeat and returns a no-op stop.
func (s *sseWriter) startHeartbeat(ctx context.Context, interval time.Duration) func() {
	if interval <= 0 {
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	s.lastWriteNanos.Store(time.Now().UnixNano())
	go func() {
		defer close(done)
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-stop:
				return
			case now := <-t.C:
				if s.done.Load() {
					return
				}
				// Only emit if the stream has genuinely been idle for a full
				// interval — real frames reset the clock, so an active stream
				// sends no keepalive noise.
				if now.UnixNano()-s.lastWriteNanos.Load() < int64(interval) {
					continue
				}
				s.writeKeepAlive()
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

// writeKeepAlive emits a single plaintext SSE comment frame under mu. It does
// not advance lastWriteNanos: the heartbeat clock tracks real traffic, so a
// keepalive should not itself defer the next keepalive during a long silence.
func (s *sseWriter) writeKeepAlive() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.done.Load() {
		return
	}
	if _, err := io.WriteString(s.w, ": zs-keepalive\n\n"); err != nil {
		return
	}
	s.flusher.Flush()
}
