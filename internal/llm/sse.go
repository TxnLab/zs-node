/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
)

// pumpSSEFrames reads an accepted text/event-stream body line-by-line and
// invokes deliver once per complete `data:` frame (blank-line terminated, or
// flushed at EOF). Multi-line `data:` spans are rejoined with "\n" as the SSE
// spec does; every other SSE field (`event:`, `id:`, `retry:`, comments) is
// dropped — the node re-emits only the data payload, which is what
// OpenAI-compatible clients read. The `[DONE]` sentinel is just another payload
// here; terminating on it is the caller's decision, and an upstream that sends
// a usage chunk after it must still have that chunk delivered.
//
// Read with bufio.Reader.ReadBytes, never bufio.Scanner: Scanner's 64KB line
// cap truncates large tool-call frames, and a silently split frame is
// unrecoverable downstream (see node/AGENTS.md and the proxy's SSE pump).
//
// The field check is anchored (`HasPrefix`, not `Contains`) and lines are
// trimmed with TrimRight over "\r\n" rather than TrimSpace: an all-whitespace
// line is an SSE field the pump ignores, NOT the blank line that terminates a
// frame, and payload whitespace is the upstream's to send.
//
// Each delivered frame owns its backing array — `pendingData` is reset to nil
// rather than re-sliced, so a caller that retains a frame (the server buffers
// them for the receipt's body_hash) never sees it overwritten by the next one.
//
// deliver is where each provider's per-frame behaviour lives (usage synthesis,
// in-band error conversion, diagnostics), so this stays a pure framer: it does
// not own or close r, and returns deliver's error verbatim so an aborting
// caller sees its own error, not a wrapped one. ctx is re-checked every
// iteration so a cancelled request stops pumping at the next line boundary.
func pumpSSEFrames(ctx context.Context, r io.Reader, deliver FrameEmitter) error {
	rdr := bufio.NewReader(r)
	var pendingData []byte
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		line, err := rdr.ReadBytes('\n')
		if len(line) == 0 && err != nil {
			return endOfStream(err)
		}
		trimmed := bytes.TrimRight(line, "\r\n")

		// Blank line terminates a frame.
		if len(trimmed) == 0 {
			if len(pendingData) > 0 {
				if emitErr := deliver(pendingData); emitErr != nil {
					return emitErr
				}
				pendingData = nil
			}
			if err != nil {
				return endOfStream(err)
			}
			continue
		}

		if bytes.HasPrefix(trimmed, []byte("data:")) {
			payload := bytes.TrimPrefix(trimmed, []byte("data:"))
			payload = bytes.TrimPrefix(payload, []byte(" "))
			if len(pendingData) > 0 {
				pendingData = append(pendingData, '\n')
			}
			pendingData = append(pendingData, payload...)
		}

		if err != nil {
			// EOF mid-frame still delivers what arrived — a stream cut off
			// after a complete data line has said something worth forwarding.
			// A failed read has not: the frame is incomplete and the error is
			// the thing the caller needs.
			if errors.Is(err, io.EOF) && len(pendingData) > 0 {
				if emitErr := deliver(pendingData); emitErr != nil {
					return emitErr
				}
			}
			return endOfStream(err)
		}
	}
}

// endOfStream maps a terminating read error onto the pump's return value: EOF
// is how an SSE body ends normally, anything else (connection reset, h2 stream
// error, a body read failing under a cancelled request) is a failure the caller
// must see.
//
// Returning it is also the only thing that stops the pump. bufio.Reader CLEARS
// its stored error after handing it back, so the next ReadBytes re-issues the
// failing Read and a loop that merely `continue`s here spins at ~30M
// iterations/sec until the request context is cancelled. The cost of that was
// never only CPU: arriving at the handler as a cancelled context makes an
// upstream drop indistinguishable from a client hang-up, and billStreamFailure
// then charges the payer for a stream the upstream killed. Surfaced as an error
// instead, it reads as statusless — operator-side — and refunds in full.
func endOfStream(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}
