/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"context"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// wsHandler is the minimal scaffolding to mock ComfyUI's WS endpoint.
// The handler function receives the accepted conn and is responsible
// for sending whatever frames the test wants, then closing normally.
func wsHandler(t *testing.T, handler func(ctx context.Context, conn *websocket.Conn)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/ws") {
			t.Errorf("unexpected ws path: %q", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			t.Errorf("ws accept: %v", err)
			return
		}
		// Background ctx for the handler — Close at the end drops the
		// connection in lockstep with the test goroutine returning.
		handler(r.Context(), conn)
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}))
}

func TestSubscribe_AwaitHappyPath(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// queue our prompt
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_start","data":{"prompt_id":"p1"}}`))
		// executing node 6
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":"6","prompt_id":"p1"}}`))
		// terminal: node=null
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatalf("Await = %v, want nil", err)
	}
}

func TestSubscribe_AwaitExecutionSuccessTerminal(t *testing.T) {
	// Modern ComfyUI / Comfy Cloud emits execution_success as the terminal
	// event instead of executing(node:null). Await must return nil on it.
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_start","data":{"prompt_id":"p1"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":"6","prompt_id":"p1"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executed","data":{"node":"6","prompt_id":"p1"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_success","data":{"prompt_id":"p1","timestamp":1700000000}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatalf("Await = %v, want nil", err)
	}
}

func TestSubscribe_OutputsHarvestedFromExecutedFrames(t *testing.T) {
	// Comfy Cloud doesn't expose /history/<id>, so image refs MUST be
	// recoverable from the `executed` WS frames alone. Mirror what the
	// cloud actually sends.
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executed","data":{"node":"76","prompt_id":"p1","output":{"images":[`+
				`{"filename":"out_00001_.png","subfolder":"","type":"output"},`+
				`{"filename":"out_00002_.png","subfolder":"","type":"output"}`+
				`]}}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_success","data":{"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatalf("Await = %v, want nil", err)
	}
	got := sub.Outputs()
	if len(got["76"]) != 2 {
		t.Fatalf("Outputs[76] len = %d, want 2 (got %+v)", len(got["76"]), got)
	}
	if got["76"][0].Filename != "out_00001_.png" || got["76"][1].Filename != "out_00002_.png" {
		t.Errorf("Outputs filenames = %+v", got["76"])
	}
}

func TestSubscribe_ExecutedFromOtherPromptIgnored(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executed","data":{"node":"76","prompt_id":"other","output":{"images":[`+
				`{"filename":"stale.png","subfolder":"","type":"output"}]}}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_success","data":{"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(sub.Outputs()) != 0 {
		t.Errorf("Outputs = %+v, want empty (other prompt should not contribute)", sub.Outputs())
	}
}

func TestSubscribe_ExecutionSuccessIgnoresOtherPromptID(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// some other prompt finishes first — must NOT terminate our wait
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_success","data":{"prompt_id":"other"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_success","data":{"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatalf("Await = %v, want nil", err)
	}
}

func TestSubscribe_IgnoresUnrelatedPromptID(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// some other prompt completes first — must NOT terminate our wait
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"other"}}`))
		// now ours
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Fatalf("Await = %v, want nil", err)
	}
}

func TestSubscribe_ProgressCallback(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress","data":{"value":1,"max":20,"node":"3","prompt_id":"p1"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress","data":{"value":20,"max":20,"node":"3","prompt_id":"p1"}}`))
		// progress for someone else — must not call our callback
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress","data":{"value":5,"max":10,"node":"3","prompt_id":"other"}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	var mu sync.Mutex
	var got []int
	cb := func(node string, value, max int) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, value)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", cb, nil); err != nil {
		t.Fatalf("Await = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || got[0] != 1 || got[1] != 20 {
		t.Errorf("progress values = %v, want [1 20]", got)
	}
}

// progress_state aggregates the whole prompt; once one arrives the legacy
// per-node `progress` is ignored so the two don't fight.
func TestSubscribe_ProgressStateAggregatesAndSupersedes(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// One node finished (10/10), one running (5/20) → 15/30.
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress_state","data":{"prompt_id":"p1","nodes":{
				"3":{"value":10,"max":10,"state":"finished"},
				"6":{"value":5,"max":20,"state":"running"}}}}`))
		// A legacy progress AFTER progress_state must be ignored.
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress","data":{"value":99,"max":100,"node":"6","prompt_id":"p1"}}`))
		// progress_state for another prompt — ignored.
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"progress_state","data":{"prompt_id":"other","nodes":{
				"3":{"value":1,"max":10,"state":"running"}}}}`))
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	var mu sync.Mutex
	var got [][2]int
	cb := func(_ string, value, max int) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, [2]int{value, max})
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", cb, nil); err != nil {
		t.Fatalf("Await = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != [2]int{15, 30} {
		t.Errorf("progress_state aggregate = %v, want [[15 30]] (legacy progress + other prompt ignored)", got)
	}
}

// Binary preview frames are decoded (both the plain PREVIEW_IMAGE=1 and the
// WITH_METADATA=4 layouts) and forwarded to onPreview with a sniffed mime.
func TestSubscribe_PreviewCallback(t *testing.T) {
	// Minimal JPEG SOI + PNG magic so http.DetectContentType classifies them.
	jpeg := []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10}
	png := []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}

	// event=1: [u32 1][u32 fmt][img]
	frame1 := make([]byte, 8+len(jpeg))
	binary.BigEndian.PutUint32(frame1[0:4], 1)
	binary.BigEndian.PutUint32(frame1[4:8], 1) // JPEG
	copy(frame1[8:], jpeg)

	// event=4: [u32 4][u32 metaLen][metaJSON][img]
	meta := []byte(`{"node_id":"6","prompt_id":"p1"}`)
	frame4 := make([]byte, 8+len(meta)+len(png))
	binary.BigEndian.PutUint32(frame4[0:4], 4)
	binary.BigEndian.PutUint32(frame4[4:8], uint32(len(meta)))
	copy(frame4[8:], meta)
	copy(frame4[8+len(meta):], png)

	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageBinary, frame1)
		// Space the previews past previewMinInterval so the source throttle
		// doesn't drop the second one.
		time.Sleep(previewMinInterval + 100*time.Millisecond)
		_ = conn.Write(ctx, websocket.MessageBinary, frame4)
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	var mu sync.Mutex
	var mimes []string
	prev := func(mime string, data []byte) {
		mu.Lock()
		defer mu.Unlock()
		if len(data) == 0 {
			t.Errorf("preview data empty for mime %q", mime)
		}
		mimes = append(mimes, mime)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, prev); err != nil {
		t.Fatalf("Await = %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(mimes) != 2 || mimes[0] != "image/jpeg" || mimes[1] != "image/png" {
		t.Errorf("preview mimes = %v, want [image/jpeg image/png]", mimes)
	}
}

func TestSubscribe_ExecutionError(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// exception_message + current_inputs deliberately include text
		// that would be sensitive — the error returned from Await must
		// NOT contain any of it.
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_error","data":{
				"prompt_id":"p1",
				"node_id":"6",
				"node_type":"CLIPTextEncode",
				"exception_type":"ValueError",
				"exception_message":"a cat sitting on a mat is invalid",
				"current_inputs":{"text":"a cat sitting on a mat"}
			}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = sub.Await(ctx, "p1", nil, nil)
	if err == nil {
		t.Fatal("Await = nil, want error")
	}
	// Safe fields surface:
	if !strings.Contains(err.Error(), "CLIPTextEncode") {
		t.Errorf("error missing node_type: %v", err)
	}
	if !strings.Contains(err.Error(), "ValueError") {
		t.Errorf("error missing exception_type: %v", err)
	}
	// Sensitive fields must NOT surface:
	if strings.Contains(err.Error(), "a cat") {
		t.Errorf("error leaked prompt text from current_inputs/exception_message: %v", err)
	}
	if strings.Contains(err.Error(), "invalid") {
		t.Errorf("error leaked exception_message: %v", err)
	}
}

// TestSubscribe_ErrorPathsCannotLeakPrompt — defensive lock-down of
// the no-prompt-in-logs invariant for every WS-error branch in Await.
// A future maintainer adding `exception_message` "for diagnostics"
// would break this test. The events_test above proves the
// execution_error path; this proves the surrounding paths (decode
// failure, interrupted, ws-closed) won't surface prompt content
// either.
func TestSubscribe_ErrorPathsCannotLeakPrompt(t *testing.T) {
	const prompt = "SENSITIVE-PROMPT-DO-NOT-LEAK-ZZQ"

	t.Run("execution_interrupted", func(t *testing.T) {
		// ComfyUI's interrupted event carries `executed[]` which can
		// include node outputs. The Await decoder must keep it out of
		// the error string.
		srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
			_ = conn.Write(ctx, websocket.MessageText, []byte(`{
				"type":"execution_interrupted",
				"data":{
					"prompt_id":"p1",
					"node_id":"3",
					"node_type":"KSampler",
					"executed":["`+prompt+`"]
				}
			}`))
		})
		defer srv.Close()

		c, _ := New(srv.URL, nil)
		sub, err := c.Subscribe(context.Background(), "cid-1")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = sub.Await(ctx, "p1", nil, nil)
		if err == nil {
			t.Fatal("Await = nil, want interrupted error")
		}
		if strings.Contains(err.Error(), prompt) {
			t.Errorf("error leaked sensitive payload: %v", err)
		}
	})

	t.Run("ws decode failure", func(t *testing.T) {
		// Send a frame whose top-level shape doesn't decode into the
		// outer {type,data} envelope. The decode-error path must not
		// echo the raw frame in the error.
		srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
			_ = conn.Write(ctx, websocket.MessageText, []byte(prompt))
		})
		defer srv.Close()

		c, _ := New(srv.URL, nil)
		sub, err := c.Subscribe(context.Background(), "cid-1")
		if err != nil {
			t.Fatal(err)
		}
		defer sub.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		err = sub.Await(ctx, "p1", nil, nil)
		if err == nil {
			t.Fatal("Await = nil, want decode error")
		}
		if strings.Contains(err.Error(), prompt) {
			t.Errorf("error leaked raw frame: %v", err)
		}
	})
}

func TestSubscribe_ExecutionInterrupted(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"execution_interrupted","data":{"prompt_id":"p1","node_id":"3","node_type":"KSampler","executed":[]}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = sub.Await(ctx, "p1", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "interrupted") {
		t.Errorf("Await = %v, want interrupted error", err)
	}
}

func TestSubscribe_DropsBinaryPreviewFrames(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// Simulate a preview-image binary frame between two text events.
		_ = conn.Write(ctx, websocket.MessageBinary, []byte{0x89, 'P', 'N', 'G', 0, 1, 2, 3})
		_ = conn.Write(ctx, websocket.MessageText,
			[]byte(`{"type":"executing","data":{"node":null,"prompt_id":"p1"}}`))
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := sub.Await(ctx, "p1", nil, nil); err != nil {
		t.Errorf("Await = %v, want nil (binary frame should have been dropped)", err)
	}
}

func TestSubscribe_AwaitContextCancellation(t *testing.T) {
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		// Block until handler ctx is done — server stays connected but
		// sends nothing relevant.
		<-ctx.Done()
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}
	defer sub.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err = sub.Await(ctx, "p1", nil, nil)
	if err == nil {
		t.Fatal("Await = nil, want context error")
	}
	if !strings.Contains(err.Error(), "deadline exceeded") && !strings.Contains(err.Error(), "context canceled") {
		t.Errorf("Await error = %v, want context error", err)
	}
}

func TestSubscribe_CloseUnblocksReader(t *testing.T) {
	// Server hangs forever; verify Close unblocks the reader goroutine
	// and that a subsequent Await sees the closed channel.
	srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
		<-ctx.Done()
	})
	defer srv.Close()

	c, _ := New(srv.URL, nil)
	sub, err := c.Subscribe(context.Background(), "cid-1")
	if err != nil {
		t.Fatal(err)
	}

	// Close from another goroutine after a short delay.
	go func() {
		time.Sleep(50 * time.Millisecond)
		_ = sub.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = sub.Await(ctx, "p1", nil, nil)
	if err == nil {
		t.Fatal("Await = nil, want WS-closed error")
	}
	if !strings.Contains(err.Error(), "ws closed") {
		t.Errorf("Await error = %v, want ws-closed", err)
	}

	// Idempotent close.
	if err := sub.Close(); err != nil {
		t.Errorf("second Close = %v, want nil", err)
	}
}

// parkedReaders counts the Subscription.read goroutines currently blocked
// handing an event to s.events. It reads the live stack rather than draining
// s.events, because draining is precisely what frees a parked reader — a test
// that consumed the buffer would then watch it exit through the next failing
// Read and pass whether or not Close can reach one on its own.
//
// Both blocked spellings count: "select" is the guarded send this file's
// termination signal introduced, "chan send" the naked one it replaced. Reading
// only the first would make this pass by describing the fix instead of testing
// it. A reader waiting on the connection instead is in "IO wait", which is the
// point CloseNow already covers.
func parkedReaders() int {
	buf := make([]byte, 1<<16)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	n := 0
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		if !strings.Contains(g, "comfyui.(*Subscription).read(") {
			continue
		}
		// No closing bracket in the match: a long-parked goroutine's state
		// carries a duration ("[select, 2 minutes]").
		if strings.Contains(g, "[select") || strings.Contains(g, "[chan send") {
			n++
		}
	}
	return n
}

func waitForReaders(t *testing.T, want int, what string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if got := parkedReaders(); got == want {
			return
		} else if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s: parked readers = %d, want %d", what, got, want)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestSubscribe_CloseUnblocksReaderParkedOnSend(t *testing.T) {
	// The other blocking point, and the one CloseNow alone cannot reach.
	// Await is the sole consumer and returns on the first terminal event,
	// while the provider still has its /history fallback and one /view round
	// trip per output image to go before the deferred Close fires — and
	// ComfyUI keeps broadcasting to every connected client throughout. Past
	// the 32-frame buffer the reader parks mid-send, holding itself and those
	// frames for the life of the process.
	//
	// Run for BOTH sends: the text one and the preview one are separate parks,
	// and previewMinInterval puts a preview-only flood 24s away from filling
	// the buffer on its own — so the preview park is reached the way production
	// reaches it, with status frames taking the 32 slots first.
	status := []byte(`{"type":"status","data":{}}`)
	// event=1: [u32 1][u32 fmt][JPEG SOI], the shape decodePreview forwards.
	preview := make([]byte, 8+6)
	binary.BigEndian.PutUint32(preview[0:4], 1)
	binary.BigEndian.PutUint32(preview[4:8], 1)
	copy(preview[8:], []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10})

	tests := []struct {
		name string
		// tail is the 33rd frame — the one with no room left to land in.
		tail func(ctx context.Context, conn *websocket.Conn) error
	}{
		{"text frame", func(ctx context.Context, conn *websocket.Conn) error {
			return conn.Write(ctx, websocket.MessageText, status)
		}},
		{"binary preview frame", func(ctx context.Context, conn *websocket.Conn) error {
			return conn.Write(ctx, websocket.MessageBinary, preview)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := wsHandler(t, func(ctx context.Context, conn *websocket.Conn) {
				for range 32 {
					if err := conn.Write(ctx, websocket.MessageText, status); err != nil {
						return
					}
				}
				if err := tc.tail(ctx, conn); err != nil {
					return
				}
				<-ctx.Done()
			})
			defer srv.Close()

			// parkedReaders reads the process-wide stack, so start from a clean
			// baseline: a reader another subtest left parked would otherwise be
			// miscounted as this one's, turning a leak there into a confusing
			// pass-then-fail here.
			waitForReaders(t, 0, "a clean baseline before subscribing")

			c, _ := New(srv.URL, nil)
			sub, err := c.Subscribe(context.Background(), "cid-park")
			if err != nil {
				t.Fatal(err)
			}
			// Nobody calls Await, so nothing drains the buffer.
			waitForReaders(t, 1, "the reader to park on a send")

			if err := sub.Close(); err != nil {
				t.Fatalf("Close = %v, want nil", err)
			}
			waitForReaders(t, 0, "the parked reader to exit")

			// The done exit stores no read error: it is a caller teardown, not
			// a connection failure, and Await's channel-closed branch reports
			// the two differently.
			sub.doneMu.Lock()
			readErr := sub.readErr
			sub.doneMu.Unlock()
			if readErr != nil {
				t.Errorf("readErr = %v, want nil on the Close-driven exit", readErr)
			}

			// Still idempotent with a channel close inside closeOnce.
			if err := sub.Close(); err != nil {
				t.Errorf("second Close = %v, want nil", err)
			}
		})
	}
}

func TestSubscribe_DialErrorRedactsAPIKey(t *testing.T) {
	// Comfy Cloud carries &token=<APIKey> on the WS handshake URL, and
	// coder/websocket wraps that URL into transport-level dial errors.
	// Point the client at an address guaranteed to fail to dial, then
	// confirm the secret is scrubbed from the returned error.
	const secret = "supersecret-token-1234"

	// 127.0.0.1:1 — TCP port 1 is reserved (tcpmux) and effectively
	// always closed on a developer/CI machine, producing a dial error
	// whose message includes the full URL.
	c, err := NewWithOptions("http://127.0.0.1:1", Options{APIKey: secret})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = c.Subscribe(ctx, "cid-redact")
	if err == nil {
		t.Fatal("Subscribe = nil err, want dial failure")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error message leaks API key: %v", err)
	}
	if !strings.Contains(err.Error(), "<redacted>") {
		t.Fatalf("error = %v, want <redacted> marker", err)
	}
}
