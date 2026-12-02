/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/wire"
)

// RelayDirectory resolves an on-chain operator id to its node base URL for
// transport-privacy relay forwarding (SPEC.md § 3f). It is the relay's SSRF
// boundary: the relay forwards ONLY to base URLs this directory hands back, so
// it can never be steered at an arbitrary host. The production implementation
// is CachedRelayDirectory; tests inject a fake via server.Options.
type RelayDirectory interface {
	// BaseURL returns the node's base URL, or ("", false) when
	// (operatorID, nodeID) is not a currently-registered node.
	BaseURL(ctx context.Context, operatorID, nodeID uint64) (string, bool)
}

// nodeRef is the composite (operator id, node id) key for the relay
// directory — a base URL belongs to a node, identified by both ids.
type nodeRef struct {
	operatorID uint64
	nodeID     uint64
}

// defaultRelayMaxInflight bounds the number of relay circuits a node forwards
// concurrently. Each circuit holds two connections (client←relay, relay→target)
// for the full stream lifetime with no write timeout, so the per-IP rate
// bucket — which limits request *rate*, not held connections — is not enough on
// its own; this semaphore caps the connection budget a slow-loris of opened-
// but-idle relay circuits can consume. The cap is per Server, so a node
// serving two rails holds up to twice it.
const defaultRelayMaxInflight = 256

// relayDirectoryTTL bounds how stale the cached operator directory may get
// before the next BaseURL lookup refreshes it. The operator set changes rarely
// (registration is on-chain and infrequent), so a few minutes of staleness is
// fine and keeps the relay hot path off algod on every request.
const relayDirectoryTTL = 5 * time.Minute

// relayDirectoryRefreshTimeout bounds a single on-chain directory refresh.
const relayDirectoryRefreshTimeout = 20 * time.Second

// relayDirectoryFailBackoff caps how often a failed refresh re-hits algod.
// Without it, a cold directory during an algod outage turns every relay
// request into its own (refreshMu-serialized, up-to-20s) FetchAllOperators
// attempt — N queued requests become N sequential blocking fetches, tying up
// relay capacity. Recording the failure time and short-circuiting within this
// window means callers get a fast 404 until algod recovers (same outcome as
// before, minus the pile-up).
const relayDirectoryFailBackoff = 10 * time.Second

// CachedRelayDirectory is the production RelayDirectory: a lazily-refreshed
// snapshot of (operator id, node id) → base URL, read from the ZeroSignalEscrow
// contract via escrow.FetchAllNodes. Safe for concurrent use.
type CachedRelayDirectory struct {
	// fetch reads the current node set. In production it wraps
	// escrow.FetchAllNodes; tests inject a fake to drive the
	// cache/staleness/backoff logic without algod.
	fetch       func(context.Context) ([]escrow.NodeRecord, error)
	ttl         time.Duration
	failBackoff time.Duration
	log         *slog.Logger

	mu         sync.RWMutex
	byNode     map[nodeRef]string
	fetchedAt  time.Time
	lastFailAt time.Time // last failed-refresh time; gates failBackoff

	refreshMu sync.Mutex // serializes refreshes so a miss storm fans into one fetch
}

// NewCachedRelayDirectory constructs a CachedRelayDirectory. sender is any
// address valid for a read-only simulate (the node's signing address works).
func NewCachedRelayDirectory(appID uint64, ac algod.Client, sender string, log *slog.Logger) *CachedRelayDirectory {
	if log == nil {
		log = slog.Default()
	}
	return &CachedRelayDirectory{
		fetch: func(ctx context.Context) ([]escrow.NodeRecord, error) {
			return escrow.FetchAllNodes(ctx, appID, ac, sender)
		},
		ttl:         relayDirectoryTTL,
		failBackoff: relayDirectoryFailBackoff,
		log:         log,
	}
}

// BaseURL implements RelayDirectory. It serves from the cache when fresh and
// refreshes synchronously (once, under refreshMu) when stale or never loaded.
func (d *CachedRelayDirectory) BaseURL(ctx context.Context, operatorID, nodeID uint64) (string, bool) {
	key := nodeRef{operatorID: operatorID, nodeID: nodeID}
	d.mu.RLock()
	fresh := d.byNode != nil && time.Since(d.fetchedAt) < d.ttl
	url, ok := d.byNode[key]
	d.mu.RUnlock()
	if fresh {
		return url, ok
	}
	d.refresh(ctx)
	d.mu.RLock()
	defer d.mu.RUnlock()
	url, ok = d.byNode[key]
	return url, ok
}

func (d *CachedRelayDirectory) refresh(ctx context.Context) {
	d.refreshMu.Lock()
	defer d.refreshMu.Unlock()
	// Another goroutine may have refreshed (or just failed) while we waited.
	d.mu.RLock()
	stillStale := d.byNode == nil || time.Since(d.fetchedAt) >= d.ttl
	backoff := !d.lastFailAt.IsZero() && time.Since(d.lastFailAt) < d.failBackoff
	d.mu.RUnlock()
	if !stillStale || backoff {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, relayDirectoryRefreshTimeout)
	defer cancel()
	recs, err := d.fetch(rctx)
	if err != nil {
		// Keep the prior snapshot (possibly nil) — a transient algod blip
		// shouldn't blank the directory — but record the failure so the next
		// requests back off instead of each launching their own 20s fetch.
		// Unknown ids 404 until it recovers.
		d.mu.Lock()
		d.lastFailAt = time.Now()
		d.mu.Unlock()
		d.log.Warn("relay directory refresh failed; keeping prior snapshot", slog.Any("err", err))
		return
	}
	m := make(map[nodeRef]string, len(recs))
	for _, r := range recs {
		if r.BaseURL != "" {
			m[nodeRef{operatorID: r.OperatorID, nodeID: r.NodeID}] = r.BaseURL
		}
	}
	d.mu.Lock()
	d.byNode = m
	d.fetchedAt = time.Now()
	d.lastFailAt = time.Time{} // clear the backoff on a good refresh
	d.mu.Unlock()
}

// relayHopByHop are response headers that must not be forwarded back through
// the relay. Mirrors the proxy's hop-by-hop set; Access-Control-* is stripped
// too because CORS is the proxy↔browser contract, set by the proxy, not the
// target node.
var relayHopByHop = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Te":                  {},
	"Trailers":            {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

// relayHopMarkerKey is wire.RelayHopHeader in canonical form, hoisted so the
// per-header copy loop doesn't re-canonicalize a constant on every response.
var relayHopMarkerKey = http.CanonicalHeaderKey(wire.RelayHopHeader)

// handleRelay forwards an inner request to another operator on a client's
// behalf (transport privacy, SPEC.md § 3f). The relay is byte-transparent: it
// does NOT decrypt, verify admission, or touch the keystore — it resolves the
// target id to a base URL via its on-chain directory, reconstructs the inner
// request, forwards it verbatim, and streams the response back unchanged
// (sealed SSE frames and the plaintext [DONE] sentinel pass through intact).
func (s *Server) handleRelay(w http.ResponseWriter, r *http.Request) {
	// Stamp the response-side relay marker FIRST — before the drain shed,
	// before header validation, before the forward — so its presence means
	// exactly "this node's relay handler ran", uniformly on the success path
	// and every error path below. w.Header() stays a live map until the first
	// WriteHeader, so every return below inherits it for free.
	//
	// Its ABSENCE is the caller's evidence that the request died at this
	// node's front door (CDN / ingress / LB) and never reached us — the
	// distinction that did not exist before 9.1, when a code-less 504 from our
	// gateway and a code-less 504 we faithfully copied back from the target
	// were byte-identical, so neither hop was ever charged and a relay behind
	// a broken gateway stayed in rotation forever. A conditional stamp would
	// reintroduce exactly that ambiguity, so this is unconditional.
	//
	// Deliberate consequence worth knowing: the perIP throttle wraps this
	// handler, so a rate-limited 429 is written BEFORE we run and carries no
	// marker. What a caller does with that differs by path, because the
	// throttle's body carries code "rate_limited":
	//
	//   - transient.Classify sees a non-empty, non-relay code and returns
	//     terminal/AttrNone, and NarrowRelayed short-circuits on any attributed
	//     verdict — so the marker rules never look at it. The dispatch path
	//     therefore does NOT read a throttle as a relay fault.
	//   - the discovery probe DOES, because there marker-absence outranks the
	//     body (proxy details.go): it only picks an error type, so it can act on
	//     the stronger evidence and rotate to another relay.
	//
	// The probe's reading is the one we want, and the dispatch path's is a known
	// gap rather than a designed behavior — closing it would mean letting the
	// narrowing flip retryability, which it must not do. If a pre-handler
	// refusal ever needs callers to rotate on the dispatch path too, the fix is
	// to answer it with a relay_* code (which Classify already attributes to the
	// relay), not to widen the marker rule.
	// See wire.RelayHopHeader, transient.NarrowRelayed, SPEC.md §3f/§10.
	w.Header().Set(wire.RelayHopHeader, wire.RelayHopHeaderValue)
	// Shed new relay circuits while draining. relay_busy is the right code
	// rather than a drain-specific one: callers already rotate to a different
	// relay on it, so a draining node sheds its transport role with zero new
	// client-visible failures. Circuits already open are left alone — the
	// forward they are carrying belongs to somebody's paid inference.
	if s.Draining() {
		w.Header().Set("Retry-After", "15")
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", protorelay.CodeBusy,
			"this relay is shutting down and is not accepting new circuits")
		return
	}
	// Validate the relay headers up front (cheap, no I/O) so a flood of
	// malformed requests can't even momentarily occupy a circuit slot.
	targetStr := r.Header.Get(wire.RelayTargetHeader)
	targetNodeStr := r.Header.Get(wire.RelayTargetNodeHeader)
	innerPath := r.Header.Get(wire.RelayPathHeader)
	innerMethod := strings.ToUpper(r.Header.Get(wire.RelayMethodHeader))

	targetID, err := strconv.ParseUint(targetStr, 10, 64)
	if targetStr == "" || err != nil {
		// Routing metadata only (target id / inner path+method, never the
		// client's IP-of-origin or any prompt content — the body is never read
		// on a rejected request) so an operator can tell a misconfigured relay
		// client from a scanner. Offending values are truncated to bound spam.
		s.log.Warn("relay request rejected", slog.String("reason", protorelay.CodeBadTarget),
			slog.String("target", truncate(targetStr, 64)))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", protorelay.CodeBadTarget,
			"missing or invalid "+wire.RelayTargetHeader)
		return
	}
	targetNodeID, err := strconv.ParseUint(targetNodeStr, 10, 64)
	if targetNodeStr == "" || err != nil {
		s.log.Warn("relay request rejected", slog.String("reason", protorelay.CodeBadTarget),
			slog.Uint64("target_operator_id", targetID),
			slog.String("target_node", truncate(targetNodeStr, 64)))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", protorelay.CodeBadTarget,
			"missing or invalid "+wire.RelayTargetNodeHeader)
		return
	}
	if !protorelay.IsAllowedInnerPath(innerPath) {
		s.log.Warn("relay request rejected", slog.String("reason", protorelay.CodeBadPath),
			slog.String("inner_path", truncate(innerPath, 128)))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", protorelay.CodeBadPath,
			"inner path is not relay-forwardable")
		return
	}
	if innerMethod != http.MethodGet && innerMethod != http.MethodPost {
		s.log.Warn("relay request rejected", slog.String("reason", protorelay.CodeBadMethod),
			slog.String("inner_method", truncate(innerMethod, 16)))
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", protorelay.CodeBadMethod,
			"inner method must be GET or POST")
		return
	}

	// Bound concurrent circuits (held-connection cap; see the semaphore note).
	// Acquired only after validation so garbage requests never count against
	// the budget — the directory lookup + forward below are the held work.
	select {
	case s.relaySem <- struct{}{}:
		defer func() { <-s.relaySem }()
	default:
		writeOpenAIError(w, http.StatusServiceUnavailable, "service_unavailable", protorelay.CodeBusy,
			"relay is at capacity; retry shortly")
		return
	}

	baseURL, ok := s.relayDir.BaseURL(r.Context(), targetID, targetNodeID)
	if !ok || baseURL == "" {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", protorelay.CodeUnknownTarget,
			"target is not a known on-chain node")
		return
	}

	targetURL := strings.TrimRight(baseURL, "/") + innerPath

	// Only POST inner requests carry a body (a sealed inference envelope or a
	// sealed reserve envelope); a relayed discovery GET has none.
	var outBody io.Reader
	if innerMethod == http.MethodPost {
		outBody = r.Body
	}
	outReq, err := http.NewRequestWithContext(r.Context(), innerMethod, targetURL, outBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "proxy_error", protorelay.CodeBuildRequest, err.Error())
		return
	}
	// Forward only the headers the target needs; never the relay routing
	// headers, never any client-identifying header (the relay's whole purpose
	// is to hide the client). Content-Type carries the inner envelope MIME;
	// Accept carries text/event-stream for streaming inference.
	if ct := r.Header.Get("Content-Type"); ct != "" {
		outReq.Header.Set("Content-Type", ct)
	}
	if ac := r.Header.Get("Accept"); ac != "" {
		outReq.Header.Set("Accept", ac)
	}

	resp, err := s.relayClient.Do(outReq)
	if err != nil {
		s.log.Warn("relay forward failed",
			slog.Uint64("target_operator_id", targetID),
			slog.Uint64("target_node_id", targetNodeID),
			slog.String("inner_path", innerPath),
			slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "proxy_error", protorelay.CodeUpstreamUnreachable,
			"relay could not reach the target operator")
		return
	}
	defer resp.Body.Close()

	// Copy the target's response status + headers (Content-Type, every
	// X-Zs-* header, Retry-After on a 429, etc.) minus hop-by-hop and CORS,
	// then stream the body back with incremental flushing — no re-framing, so
	// the AEAD frame-index binding and the plaintext [DONE] survive.
	copyRelayResponseHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	streamRelayBody(w, resp.Body)
}

func copyRelayResponseHeaders(dst, src http.Header) {
	for k, vs := range src {
		ck := http.CanonicalHeaderKey(k)
		if _, hop := relayHopByHop[ck]; hop {
			continue
		}
		if strings.HasPrefix(ck, "Access-Control-") {
			continue
		}
		// Our own hop marker, never the target's. This copy ASSIGNS rather
		// than appends, so without the skip a target echoing X-Zs-Relay-Hop
		// would overwrite ours — and a malicious one could SET it on a
		// response we never actually forwarded, exonerating a relay that
		// black-holed the request. The marker is this relay's statement about
		// itself; nothing upstream may edit it in either direction.
		if ck == relayHopMarkerKey {
			continue
		}
		dst[ck] = append([]string(nil), vs...)
	}
}

// streamRelayBody copies body to w, flushing after every chunk so streaming
// responses (SSE) reach the client without buffering. It interprets nothing —
// bytes pass through verbatim, which is what keeps the relay AAD-transparent.
//
// The headers are flushed before the first read. A target writes its
// streaming headers before it calls its upstream, and the payer's
// response.started marks their arrival; held until the first body bytes, they
// would wait on the upstream's first token, and a relayed turn would report
// its whole time to first frame as time before the response started.
func streamRelayBody(w http.ResponseWriter, body io.Reader) {
	flusher, _ := w.(http.Flusher)
	if flusher != nil {
		flusher.Flush()
	}
	buf := make([]byte, 32*1024)
	for {
		n, rerr := body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return // includes io.EOF
		}
	}
}
