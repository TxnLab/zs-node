/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package comfyui

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/coder/websocket"
)

// ProgressFn is the optional callback for sampling-progress updates. It is
// invoked synchronously from Await (the caller's goroutine); the caller is
// responsible for any synchronization it needs.
type ProgressFn func(node string, value, max int)

// PreviewFn is the optional callback for intermediate render frames (ComfyUI's
// binary latent-preview frames). data is the raw image bytes, mime the sniffed
// content type. Invoked synchronously from Await like ProgressFn. The reader
// throttles previews at the source (previewMinInterval) so a fast sampler
// doesn't flood the caller.
type PreviewFn func(mime string, data []byte)

// previewMinInterval bounds how often ComfyUI's binary preview frames are
// surfaced — a fast sampler emits one every step, which would flood the sealed
// SSE stream (each preview is a full image). One every 750ms is a smooth
// progressive reveal without the spam.
const previewMinInterval = 750 * time.Millisecond

// eventPreview is the internal wsEvent type marking a decoded binary preview
// frame (ComfyUI's binaries carry no JSON "type"). Prefixed with __ so it can
// never collide with a real ComfyUI text-event type.
const eventPreview = "__preview"

// ComfyUI BinaryEventTypes (protocol.py): the leading big-endian uint32 of
// every binary WS frame. We render the two compressed-image variants and drop
// the rest (e.g. UNENCODED_PREVIEW_IMAGE=2 is raw RGB, not a renderable image).
const (
	binEventPreviewImage             = 1 // [u32 1][u32 fmt(1=JPEG,2=PNG)][img]
	binEventPreviewImageWithMetadata = 4 // [u32 4][u32 metaLen][metaJSON][img]
)

// previewFrame is a decoded binary preview carried through the events channel
// so the callback still fires on Await's goroutine (not the reader's).
type previewFrame struct {
	mime string
	data []byte
}

// Subscription is an open WebSocket connection scoped to a single
// ComfyUI client_id. Open one with Subscribe BEFORE submitting prompts
// that use the same client_id (otherwise the terminal `executing` event
// can arrive before we're listening). Then call Await per prompt to
// block until that prompt terminates. Close when done.
//
// One Subscription is intended to serve one prompt at a time — Await is
// not safe to call concurrently for different prompt_ids.
type Subscription struct {
	conn *websocket.Conn

	events chan wsEvent

	closeOnce sync.Once
	closeErr  error

	// done is closed by Close (inside closeOnce, so exactly once) and is the
	// reader's only termination signal other than a failing Read.
	//
	// CloseNow tears down the connection, which unblocks a reader parked in
	// Read — but it cannot move one parked on `s.events <- …`, and the deferred
	// close(s.events) is behind that. The window is ordinary rather than
	// exotic: Await returns on the first terminal event while ComfyUI keeps
	// broadcasting status frames to every connected client, and the provider's
	// deferred Close doesn't fire until after the /history fallback and one
	// /view round trip per output image. Past the 32-frame buffer the reader
	// parks, and without this signal it holds itself and those frames — preview
	// frames are full images, bounded only by the 8 MiB read limit — for the
	// life of the process.
	done chan struct{}

	doneMu  sync.Mutex
	readErr error // populated by reader goroutine on exit

	// outputs collects ImageRefs from `executed` WS frames, keyed by
	// node id (stable across runs of the same workflow). Populated
	// from Await; only safe to read after Await returns. Comfy Cloud
	// returns 404 on /history/<id>, so this is the primary path to
	// recover output references on cloud; self-hosted ComfyUI also
	// sends them so the same code path works there.
	outputs map[string][]ImageRef
}

type wsEvent struct {
	typ  string
	body json.RawMessage
	// preview is non-nil only when typ == eventPreview (a decoded binary
	// preview frame); body is nil in that case.
	preview *previewFrame
}

// Subscribe dials the WebSocket endpoint for clientID and starts reading
// events in a background goroutine. Returns once the WS upgrade
// completes. Caller MUST call Close.
func (c *Client) Subscribe(ctx context.Context, clientID string) (*Subscription, error) {
	conn, _, err := websocket.Dial(ctx, c.WebSocketURL(clientID), nil)
	if err != nil {
		// coder/websocket wraps the dialed URL into transport-level
		// errors, and on Comfy Cloud that URL carries &token=<API_KEY>.
		// Scrub before wrapping so the secret never reaches a log sink.
		return nil, fmt.Errorf("comfyui: ws dial: %w", c.scrubAPIKey(err))
	}
	// ComfyUI's binary preview frames can be large; the default 32 KiB
	// read limit is too small. 8 MiB is well above any preview we'd see.
	conn.SetReadLimit(8 << 20)

	s := &Subscription{
		conn:    conn,
		events:  make(chan wsEvent, 32),
		done:    make(chan struct{}),
		outputs: make(map[string][]ImageRef),
	}
	go s.read()
	return s, nil
}

// Outputs returns the image references harvested from `executed` WS
// frames during Await, keyed by ComfyUI node id. Order within each
// node mirrors the order ComfyUI emitted. Returns an empty map (not
// nil) if no output-bearing `executed` frame arrived for the awaited
// prompt — fall back to /history in that case. Safe to call after
// Await returns.
func (s *Subscription) Outputs() map[string][]ImageRef {
	return s.outputs
}

// read pumps WS frames into the events channel. Background goroutine.
// On any error (including a Close-induced read error) it records the
// error under doneMu and closes the events channel; Await callers see
// the channel close and surface the stored error. A Close that lands
// while it is parked on a send exits through s.done with no error stored
// — see that field for why the send cannot be left naked.
func (s *Subscription) read() {
	defer close(s.events)
	// Background ctx here: lifetime is owned by Close(), which calls
	// conn.Close to unblock this Read. Threading the Subscribe ctx
	// through would conflate dial-timeout with connection-lifetime.
	ctx := context.Background()
	var lastPreview time.Time // source-side preview throttle (this goroutine only)
	for {
		typ, data, err := s.conn.Read(ctx)
		if err != nil {
			s.doneMu.Lock()
			s.readErr = err
			s.doneMu.Unlock()
			return
		}
		if typ == websocket.MessageBinary {
			// ComfyUI sends binary preview-image frames during sampling.
			// Throttle at the source so a per-step sampler doesn't flood the
			// channel (and the sealed stream) with full images; then decode
			// and forward through the channel so the callback fires on
			// Await's goroutine, not here.
			if !lastPreview.IsZero() && time.Since(lastPreview) < previewMinInterval {
				continue
			}
			if pf := decodePreview(data); pf != nil {
				lastPreview = time.Now()
				select {
				case s.events <- wsEvent{typ: eventPreview, preview: pf}:
				case <-s.done:
					return
				}
			}
			continue
		}
		var msg struct {
			Type string          `json:"type"`
			Data json.RawMessage `json:"data"`
		}
		if err := json.Unmarshal(data, &msg); err != nil {
			// Deliberately don't include `data` in the error — an
			// execution_error frame carries current_inputs which can
			// echo the prompt text.
			s.doneMu.Lock()
			s.readErr = fmt.Errorf("comfyui: ws decode: %w", err)
			s.doneMu.Unlock()
			return
		}
		select {
		case s.events <- wsEvent{typ: msg.Type, body: msg.Data}:
		case <-s.done:
			return
		}
	}
}

// decodePreview parses a ComfyUI binary WS frame into a renderable preview,
// or nil for a frame we don't surface (unknown event type, non-image variant,
// or a truncated/empty payload). Layout per ComfyUI protocol.py / server.py:
// a leading big-endian uint32 event type, then per-variant bytes. The image
// content type is sniffed from the bytes (authoritative even when the header's
// declared format is absent, as in the WITH_METADATA variant).
func decodePreview(b []byte) *previewFrame {
	if len(b) < 8 {
		return nil
	}
	switch binary.BigEndian.Uint32(b[0:4]) {
	case binEventPreviewImage:
		// [u32 event][u32 image-format][image bytes]
		img := b[8:]
		if len(img) == 0 {
			return nil
		}
		return &previewFrame{mime: sniffImageMIME(img), data: img}
	case binEventPreviewImageWithMetadata:
		// [u32 event][u32 metaLen][metaJSON][image bytes]
		metaLen := int(binary.BigEndian.Uint32(b[4:8]))
		start := 8 + metaLen
		if metaLen < 0 || start > len(b) {
			return nil
		}
		img := b[start:]
		if len(img) == 0 {
			return nil
		}
		return &previewFrame{mime: sniffImageMIME(img), data: img}
	default:
		return nil
	}
}

// Await blocks until promptID terminates: returns nil on successful
// completion (an `executing` event with node==null for our prompt_id),
// returns a non-nil error on execution_error, execution_interrupted,
// context cancellation, or WS-level failure.
//
// Progress is forwarded to onProgress when non-nil: the aggregated
// whole-workflow `progress_state` is preferred, and once one arrives the
// legacy per-node `progress` is ignored (older ComfyUI that sends only
// `progress` still drives onProgress). Binary latent previews are decoded and
// forwarded to onPreview when non-nil. Other event types (status,
// execution_start, execution_cached, executed) are silently dropped.
func (s *Subscription) Await(ctx context.Context, promptID string, onProgress ProgressFn, onPreview PreviewFn) error {
	sawProgressState := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev, ok := <-s.events:
			if !ok {
				s.doneMu.Lock()
				err := s.readErr
				s.doneMu.Unlock()
				if err != nil {
					return fmt.Errorf("comfyui: ws closed: %w", err)
				}
				return errors.New("comfyui: ws closed before completion")
			}
			switch ev.typ {
			case "executing":
				var d struct {
					Node     *string `json:"node"`
					PromptID string  `json:"prompt_id"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				if d.Node == nil {
					// Legacy terminal signal — older self-hosted ComfyUI
					// announces completion by sending executing(node:null).
					// Modern builds (incl. Comfy Cloud) emit
					// execution_success instead; the case below handles
					// that. We keep this for back-compat.
					return nil
				}

			case "executed":
				// ComfyUI emits one `executed` frame per output node
				// (SaveImage, PreviewImage, ...) carrying its image
				// refs inline. Cloud doesn't expose /history/<id>, so
				// this is how we recover the refs to pass to /view.
				var d struct {
					PromptID string `json:"prompt_id"`
					Node     string `json:"node"`
					Output   struct {
						Images []ImageRef `json:"images,omitempty"`
					} `json:"output"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				if len(d.Output.Images) > 0 {
					s.outputs[d.Node] = append(s.outputs[d.Node], d.Output.Images...)
				}

			case "execution_success":
				// Modern ComfyUI / Comfy Cloud terminal event. Body shape
				// is {"prompt_id": "...", "timestamp": ...}; we only need
				// the id to match. Without this case Await blocks
				// indefinitely against any current ComfyUI deployment.
				var d struct {
					PromptID string `json:"prompt_id"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				return nil

			case eventPreview:
				if onPreview != nil && ev.preview != nil {
					onPreview(ev.preview.mime, ev.preview.data)
				}

			case "progress_state":
				// Modern ComfyUI's aggregated whole-prompt signal: a map of the
				// non-pending nodes, each with its own value/max. Sum them for a
				// whole-workflow fraction (finished nodes contribute value==max).
				// Preferred over the per-node `progress` event below.
				if onProgress == nil {
					continue
				}
				var d struct {
					PromptID string `json:"prompt_id"`
					Nodes    map[string]struct {
						Value float64 `json:"value"`
						Max   float64 `json:"max"`
						State string  `json:"state"`
					} `json:"nodes"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				sawProgressState = true
				var sumV, sumM float64
				running := ""
				for id, n := range d.Nodes {
					sumV += n.Value
					sumM += n.Max
					if n.State == "running" && running == "" {
						running = id
					}
				}
				if sumM > 0 {
					onProgress(running, int(sumV+0.5), int(sumM+0.5))
				}

			case "progress":
				// Legacy per-node signal. Ignored once progress_state has taken
				// over (modern ComfyUI sends both; they'd otherwise fight).
				if onProgress == nil || sawProgressState {
					continue
				}
				var d struct {
					Value    int    `json:"value"`
					Max      int    `json:"max"`
					Node     string `json:"node"`
					PromptID string `json:"prompt_id"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				onProgress(d.Node, d.Value, d.Max)

			case "execution_error":
				// Intentionally omit exception_message, current_inputs,
				// and current_outputs from the decoded struct — those
				// fields can carry the prompt or partial outputs. Node
				// id, node_type, and exception_type are graph metadata,
				// safe to surface.
				var d struct {
					PromptID      string `json:"prompt_id"`
					NodeID        string `json:"node_id"`
					NodeType      string `json:"node_type"`
					ExceptionType string `json:"exception_type"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				return fmt.Errorf("comfyui: execution_error in node %q (%s): %s",
					d.NodeID, d.NodeType, d.ExceptionType)

			case "execution_interrupted":
				var d struct {
					PromptID string `json:"prompt_id"`
				}
				if err := json.Unmarshal(ev.body, &d); err != nil {
					continue
				}
				if d.PromptID != promptID {
					continue
				}
				return errors.New("comfyui: execution interrupted")
			}
		}
	}
}

// Close shuts down the WebSocket. Safe to call concurrently with Await,
// and idempotent. Returns the close error from the first call; subsequent
// calls return that same stored error.
//
// Uses CloseNow (TCP-level teardown) rather than the graceful close
// handshake: we're done with the conn and have no need to wait up to 5s
// for the peer's close-frame ack, which a hung or unresponsive ComfyUI
// would never send. CloseNow only reaches a reader blocked in Read, so
// s.done is closed alongside it for the reader's other blocking point.
func (s *Subscription) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.closeErr = s.conn.CloseNow()
	})
	return s.closeErr
}
