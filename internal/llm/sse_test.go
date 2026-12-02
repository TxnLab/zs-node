/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// collectFrames pumps body through the shared framer and returns the delivered
// frames as strings.
func collectFrames(t *testing.T, body string) ([]string, error) {
	t.Helper()
	var got []string
	err := pumpSSEFrames(context.Background(), strings.NewReader(body), func(f []byte) error {
		got = append(got, string(f))
		return nil
	})
	return got, err
}

func TestPumpSSEFrames_Framing(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
	}{
		{
			name: "one frame per blank line",
			body: "data: {\"a\":1}\n\ndata: {\"b\":2}\n\ndata: [DONE]\n\n",
			want: []string{`{"a":1}`, `{"b":2}`, "[DONE]"},
		},
		{
			name: "multi-line data joins with newline",
			body: "data: line1\ndata: line2\n\n",
			want: []string{"line1\nline2"},
		},
		{
			name: "CRLF line endings",
			body: "data: {\"a\":1}\r\n\r\n",
			want: []string{`{"a":1}`},
		},
		{
			// The SSE spec discards an event the stream ended before
			// blank-line-terminating, and that is what happens when EOF
			// arrives on the read AFTER the last data line. Unchanged from
			// the three per-provider framers this replaces — real upstreams
			// terminate every frame, so nothing in production depends on it.
			name: "frame left unterminated at EOF is discarded",
			body: "data: {\"a\":1}\n",
			want: nil,
		},
		{
			// ... but when EOF arrives WITH the last line's bytes, the same
			// pending frame is flushed instead. Also unchanged: the leniency
			// exists so a stream cut off mid-line still delivers what it sent.
			name: "unterminated final line without a newline is flushed at EOF",
			body: "data: {\"a\":1}",
			want: []string{`{"a":1}`},
		},
		{
			name: "non-data fields are dropped",
			body: ": zs-keepalive\nevent: message\nid: 7\nretry: 100\ndata: {\"a\":1}\n\n",
			want: []string{`{"a":1}`},
		},
		{
			// The field check is anchored at position 0. A `data:` appearing
			// anywhere else on a non-data line is part of that line's value,
			// and treating it as a match would splice the field name into the
			// frame. The four lines above happen to contain no "data:"
			// substring at all, so they cannot pin the anchoring on their own.
			name: "data: elsewhere on a non-data line is not a match",
			body: "id: metadata:7\ndata: {\"a\":1}\n\n",
			want: []string{`{"a":1}`},
		},
		{
			// TrimSpace would make this the blank line that terminates a
			// frame; TrimRight over "\r\n" leaves it an ignored SSE field,
			// which is what the spec says and what the upstream meant.
			name: "whitespace-only line does not terminate a frame",
			body: "data: {\"a\":1}\n   \ndata: {\"b\":2}\n\n",
			want: []string{"{\"a\":1}\n{\"b\":2}"},
		},
		{
			name: "only the first space after data: is stripped",
			body: "data:  padded\n\n",
			want: []string{" padded"},
		},
		{
			// The sentinel is a payload, not a terminator: an upstream that
			// sends its usage chunk after [DONE] must still have it delivered,
			// because the receipt is computed from what the pump hands back.
			name: "[DONE] does not end the stream",
			body: "data: [DONE]\n\ndata: {\"usage\":{\"prompt_tokens\":3}}\n\n",
			want: []string{"[DONE]", `{"usage":{"prompt_tokens":3}}`},
		},
		{
			name: "blank lines with nothing pending emit nothing",
			body: "\n\n\n",
			want: nil,
		},
		{
			// The EOF flush is guarded on having something pending. Without
			// the guard a stream ending on a non-data line delivers a
			// zero-length frame, which downstream reads as a malformed chunk.
			name: "non-data final line without a newline emits nothing",
			body: ": zs-keepalive",
			want: nil,
		},
		{
			name: "empty body emits nothing",
			body: "",
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := collectFrames(t, tc.body)
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if len(got) != len(tc.want) {
				t.Fatalf("frames = %q, want %q", got, tc.want)
			}
			for i := range got {
				if got[i] != tc.want[i] {
					t.Errorf("frame %d = %q, want %q", i, got[i], tc.want[i])
				}
			}
		})
	}
}

func TestPumpSSEFrames_LargeFrameSurvives(t *testing.T) {
	// bufio.Scanner's 64KB line cap is why this reads with ReadBytes: a big
	// tool-call frame must arrive whole, not truncated or split.
	payload := strings.Repeat("x", 256*1024)
	got, err := collectFrames(t, "data: "+payload+"\n\n")
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d frames, want 1", len(got))
	}
	if got[0] != payload {
		t.Errorf("frame truncated: got %d bytes, want %d", len(got[0]), len(payload))
	}
}

func TestPumpSSEFrames_DeliverErrorAborts(t *testing.T) {
	// Both delivery sites propagate: the blank-line terminator and the flush
	// at EOF. The caller's error comes back verbatim — the handler's stream
	// paths abort on their own sentinels through here.
	tests := []struct {
		name string
		body string
	}{
		{name: "at a blank-line terminator", body: "data: a\n\ndata: b\n\n"},
		{name: "at the EOF flush", body: "data: a"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sentinel := errors.New("stop here")
			var delivered int
			err := pumpSSEFrames(context.Background(), strings.NewReader(tc.body),
				func([]byte) error {
					delivered++
					return sentinel
				})
			if !errors.Is(err, sentinel) {
				t.Fatalf("err = %v, want the deliver error verbatim", err)
			}
			if delivered != 1 {
				t.Errorf("delivered %d frames, want 1 — pumping must stop at the first error", delivered)
			}
		})
	}
}

// stickyErrReader yields head and then fails every subsequent Read with the
// same error — how an http response body behaves once the connection drops.
//
// Which of the pump's three read-error exits that reaches is decided by head,
// not by how the error is delivered: bufio.Reader accumulates a partial line
// across Reads and hands those bytes back TOGETHER with the sticky error, so an
// error arriving with the final bytes is the same path through the pump as one
// arriving on the next call. head therefore ends on a frame terminator (the
// 0-byte-read exit), on a line that trims to empty (the blank-line branch), or
// mid-frame (the tail block).
type stickyErrReader struct {
	head  string
	reads atomic.Int64
	err   error
}

func (r *stickyErrReader) Read(p []byte) (int, error) {
	r.reads.Add(1)
	if r.head != "" {
		n := copy(p, r.head)
		r.head = r.head[n:]
		return n, nil
	}
	return 0, r.err
}

// pumpUntilReturn runs the pump on its own goroutine so a reintroduced spin
// fails this test in seconds rather than hanging until the package's timeout
// takes every other result in internal/llm with it. A read-count bound cannot
// do that job: it is only ever evaluated after the pump returns, which is
// exactly what a spin never does.
func pumpUntilReturn(t *testing.T, r io.Reader, deliver FrameEmitter) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- pumpSSEFrames(context.Background(), r, deliver) }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatal("pumpSSEFrames did not return: it is spinning on a read error instead of terminating")
		return nil
	}
}

func TestPumpSSEFrames_ReadErrorIsReturnedNotSpun(t *testing.T) {
	// bufio.Reader clears its stored error after handing it back, so a pump
	// that doesn't terminate on a non-EOF read re-issues the failing Read
	// forever — a live spin that only a cancelled context breaks, by which
	// point the handler can no longer tell an upstream drop from a client
	// hang-up and bills the payer for it.
	//
	// The stream ends on a frame terminator, so this is the exit where the
	// read returns nothing at all. The other two read-error exits are the two
	// tests below; each one is the only cover for its exit.
	reset := errors.New("connection reset by peer")
	r := &stickyErrReader{head: "data: {\"a\":1}\n\n", err: reset}
	var got []string
	err := pumpUntilReturn(t, r, func(f []byte) error {
		got = append(got, string(f))
		return nil
	})
	if !errors.Is(err, reset) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if len(got) != 1 || got[0] != `{"a":1}` {
		t.Errorf("frames = %q, want the one complete frame that did arrive", got)
	}
	if n := r.reads.Load(); n > 8 {
		t.Errorf("underlying reads = %d, want a bounded few", n)
	}
}

func TestPumpSSEFrames_ReadErrorMidFrameDropsThePartial(t *testing.T) {
	// The tail-block exit, where the flush is guarded on EOF: a stream that
	// died mid-frame has no complete frame to hand over, so the partial is
	// dropped and the error is what the caller acts on. EOF at the same point
	// flushes instead — pinned by the framing table's "unterminated final line
	// without a newline is flushed at EOF".
	reset := errors.New("connection reset by peer")
	r := &stickyErrReader{head: "data: {\"a\":1}", err: reset}
	var got [][]byte
	err := pumpUntilReturn(t, r, func(f []byte) error {
		got = append(got, f)
		return nil
	})
	if !errors.Is(err, reset) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if len(got) != 0 {
		t.Errorf("frames = %q, want none — the frame was never terminated and the read failed", got)
	}
}

func TestPumpSSEFrames_ReadErrorAfterATerminatorStillDeliversTheFrame(t *testing.T) {
	// The blank-line branch's error exit: the line that trims to empty
	// terminates the pending frame and the read fails on the same line (a
	// stream cut off after a bare CR). The completed frame is owed to the
	// caller; the error still has to come back after it.
	reset := errors.New("connection reset by peer")
	r := &stickyErrReader{head: "data: {\"a\":1}\n\r", err: reset}
	var got []string
	err := pumpUntilReturn(t, r, func(f []byte) error {
		got = append(got, string(f))
		return nil
	})
	if !errors.Is(err, reset) {
		t.Fatalf("err = %v, want the read error", err)
	}
	if len(got) != 1 || got[0] != `{"a":1}` {
		t.Errorf("frames = %q, want the frame the terminator completed", got)
	}
}

func TestPumpSSEFrames_WrappedEOFIsACleanEnd(t *testing.T) {
	// io.EOF reaches the pump wrapped by intermediate readers, so the check
	// unwraps. Comparing with == instead would report a stream that ended
	// normally as a failure — and per endOfStream's own reasoning that failure
	// is refunded as operator-side, on a request that actually completed.
	r := &stickyErrReader{head: "data: {\"a\":1}\n\n", err: fmt.Errorf("read body: %w", io.EOF)}
	var got []string
	err := pumpUntilReturn(t, r, func(f []byte) error {
		got = append(got, string(f))
		return nil
	})
	if err != nil {
		t.Fatalf("err = %v, want nil for a wrapped io.EOF", err)
	}
	if len(got) != 1 {
		t.Errorf("frames = %q, want 1", got)
	}
}

func TestPumpSSEFrames_EachFrameOwnsItsBytes(t *testing.T) {
	// The server retains frames to compute the receipt's body_hash, so
	// recycling one backing array across frames (pendingData[:0]) would let a
	// later frame overwrite an earlier one after it was handed over.
	var got [][]byte
	err := pumpSSEFrames(context.Background(),
		strings.NewReader("data: aaaa\n\ndata: bbbb\n\n"),
		func(f []byte) error {
			got = append(got, f)
			return nil
		})
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d frames, want 2", len(got))
	}
	if string(got[0]) != "aaaa" || string(got[1]) != "bbbb" {
		t.Errorf("frames = %q %q — an earlier frame was overwritten by a later one", got[0], got[1])
	}
}

func TestPumpSSEFrames_CancelledContextStopsPumping(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	var delivered int
	err := pumpSSEFrames(ctx, strings.NewReader("data: a\n\ndata: b\n\ndata: c\n\n"),
		func([]byte) error {
			delivered++
			cancel()
			return nil
		})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if delivered != 1 {
		t.Errorf("delivered %d frames after cancel, want 1", delivered)
	}
}
