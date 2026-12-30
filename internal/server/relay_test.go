/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/ed25519"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/escrow"
	protorelay "github.com/TxnLab/zerosignal/go/relay"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
)

// fakeRelayDir is a static RelayDirectory for tests, keyed by operator id.
// The node id is accepted (to satisfy the interface) but ignored — these
// tests exercise the relay handler's forwarding/error behavior, not
// node-level address resolution (the directory's own (op,node) keying is
// covered by the CachedRelayDirectory tests below).
type fakeRelayDir map[uint64]string

func (f fakeRelayDir) BaseURL(_ context.Context, operatorID, _ uint64) (string, bool) {
	u, ok := f[operatorID]
	return u, ok
}

// relayPriv generates a throwaway signing key for the keystore. The relay
// handler never touches the keystore, but NewWithOptions wants one.
func relayPriv(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

// newRelayServer builds a minimal Server with the relay route registered via an
// injected directory. No escrow/algod needed — relaying is keystore- and
// admission-free by construction.
func newRelayServer(t *testing.T, dir RelayDirectory) *Server {
	t.Helper()
	// AllowPrivateRelayTargets: tests forward to httptest servers on 127.0.0.1,
	// which the default-on SSRF dial guard would refuse — the localnet/dev opt-out.
	cfg := &config.Config{Zs: config.HayaiConfig{TicketTTL: 30 * time.Second, AllowPrivateRelayTargets: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return NewWithOptions(cfg, log, &fakeProvider{}, testKeystoreFromPrivKey(t, relayPriv(t)), Options{RelayDirectory: dir})
}

// TestRelay_OnlyShape_RelaysButPromptRoutes404 pins the relay-only node
// shape that main.go produces from zs.relay_only: true — no text
// provider AND no image provider, but a relay directory. The relay route
// forwards; every prompt-carrying route 404s with the no-backend code.
// Relay-only is the intersection of two already-supported nil-provider
// modes, so this guards against a future refactor coupling the relay
// route to a configured inference backend.
func TestRelay_OnlyShape_RelaysButPromptRoutes404(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", wire.EncryptedContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ciphertext":"c"}`))
	}))
	defer target.Close()

	// AllowPrivateRelayTargets: forwards to a 127.0.0.1 httptest target (dev opt-out).
	cfg := &config.Config{Zs: config.HayaiConfig{TicketTTL: 30 * time.Second, AllowPrivateRelayTargets: true}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	// nil text provider; Options leaves ImageProvider unset → nil image
	// provider. RelayDirectory injected so the relay route registers.
	s := NewWithOptions(cfg, log, nil, testKeystoreFromPrivKey(t, relayPriv(t)),
		Options{RelayDirectory: fakeRelayDir{7: target.URL}})

	// Relay route still forwards.
	relayReq := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED"))
	relayReq.Header.Set("Content-Type", wire.EncryptedContentType)
	relayReq.Header.Set(wire.RelayTargetHeader, "7")
	relayReq.Header.Set(wire.RelayTargetNodeHeader, "1")
	relayReq.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
	relayReq.Header.Set(wire.RelayMethodHeader, "POST")
	relayRec := httptest.NewRecorder()
	s.Handler().ServeHTTP(relayRec, relayReq)
	if relayRec.Code != http.StatusOK {
		t.Fatalf("relay status = %d, body = %s", relayRec.Code, relayRec.Body.String())
	}

	// Every prompt-carrying route 404s — no inference backend configured.
	for _, tc := range []struct{ path, code string }{
		{"/v1/chat/completions", "text_inference_not_supported"},
		{"/v1/responses", "text_inference_not_supported"},
		{"/v1/images/generations", "image_generation_not_supported"},
		{"/v1/images/edits", "image_generation_not_supported"},
	} {
		req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader("{}"))
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: status = %d, want 404", tc.path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), tc.code) {
			t.Errorf("%s: body = %s, want code %q", tc.path, rec.Body.String(), tc.code)
		}
	}
}

// TestRelay_BlocksPrivateTarget pins the SSRF dial guard: with the default
// (guard on) a relay refuses to forward to a target whose BaseURL resolves to a
// loopback/private address (httptest binds 127.0.0.1) — returning 502
// upstream_unreachable without ever connecting — and the
// allow_private_relay_targets dev opt-out restores the localnet forward. A
// malicious operator registering a loopback BaseURL must not be able to turn a
// relay into a prober against its own LAN.
func TestRelay_BlocksPrivateTarget(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", wire.EncryptedContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ciphertext":"c"}`))
	}))
	defer target.Close()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	relayPOST := func(s *Server) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED"))
		req.Header.Set("Content-Type", wire.EncryptedContentType)
		req.Header.Set(wire.RelayTargetHeader, "7")
		req.Header.Set(wire.RelayTargetNodeHeader, "1")
		req.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
		req.Header.Set(wire.RelayMethodHeader, "POST")
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}

	// Guard ON (default): the forward to the 127.0.0.1 target is refused at dial.
	blocked := NewWithOptions(
		&config.Config{Zs: config.HayaiConfig{TicketTTL: 30 * time.Second}},
		log, nil, testKeystoreFromPrivKey(t, relayPriv(t)),
		Options{RelayDirectory: fakeRelayDir{7: target.URL}})
	if rec := relayPOST(blocked); rec.Code != http.StatusBadGateway {
		t.Fatalf("guarded relay status = %d, want 502; body = %s", rec.Code, rec.Body.String())
	} else if !strings.Contains(rec.Body.String(), protorelay.CodeUpstreamUnreachable) {
		t.Errorf("guarded relay body = %s, want code %q", rec.Body.String(), protorelay.CodeUpstreamUnreachable)
	}
	if n := hits.Load(); n != 0 {
		t.Errorf("guarded relay reached the private target %d time(s); the dial must be refused", n)
	}

	// Opt-out ON: the same forward succeeds (localnet / dev).
	allowed := NewWithOptions(
		&config.Config{Zs: config.HayaiConfig{TicketTTL: 30 * time.Second, AllowPrivateRelayTargets: true}},
		log, nil, testKeystoreFromPrivKey(t, relayPriv(t)),
		Options{RelayDirectory: fakeRelayDir{7: target.URL}})
	if rec := relayPOST(allowed); rec.Code != http.StatusOK {
		t.Fatalf("opt-out relay status = %d, want 200; body = %s", rec.Code, rec.Body.String())
	}
	if n := hits.Load(); n != 1 {
		t.Errorf("opt-out relay target hits = %d, want 1", n)
	}
}

// TestRelay_OnlyShape_ReserveRejectsUnsupportedModel pins that a reserve
// sent straight to a relay-only node (no models, nil text/image provider,
// nil oracle) returns a clean 400 unsupported_model instead of panicking
// on the nil dependencies — a relay serves no inference, so it prices no
// model. (Clients use a relay by routing their reserve *through*
// /v1/zs/relay to the target; a reserve aimed at the relay itself is an
// error path that must still fail gracefully.)
func TestRelay_OnlyShape_ReserveRejectsUnsupportedModel(t *testing.T) {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	// A node with an ephemeral sealing key (so the sealed reserve opens) but no
	// models, no default pricing, nil providers, nil oracle, nil escrow — the
	// reserve must reach the model check and fail there, not earlier.
	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID: 7,
		TicketTTL:  30 * time.Second,
	}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := NewWithOptions(cfg, log, nil, testKeystoreFromPrivKey(t, relayPriv(t)),
		Options{RelayDirectory: fakeRelayDir{7: "http://unused.invalid"}, Ephemeral: newSealOnlyEphemeral(id), Deployment: testDeployment(t, 1)})

	rec := postReserve(t, s, ticket.ReserveRequest{
		Model:          "gpt-4",
		InputCount:     1,
		MaxOutputCount: 1,
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("reserve status = %d, body = %s; want 400 (relay-only node serves no models)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unsupported_model") {
		t.Errorf("reserve body = %s, want unsupported_model code", rec.Body.String())
	}
}

// captured records what a target server saw.
type captured struct {
	method      string
	path        string
	contentType string
	accept      string
	body        string
	relayHdrs   []string // any X-Zs-Relay-* headers that leaked through
}

func TestRelay_ForwardsPostAndCopiesResponse(t *testing.T) {
	var got captured
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = captured{
			method:      r.Method,
			path:        r.URL.Path,
			contentType: r.Header.Get("Content-Type"),
			accept:      r.Header.Get("Accept"),
			body:        string(b),
		}
		for k := range r.Header {
			if strings.HasPrefix(k, "X-Zs-Relay-") {
				got.relayHdrs = append(got.relayHdrs, k)
			}
		}
		// Mimic a sealed non-streaming inference response.
		w.Header().Set("Content-Type", wire.EncryptedContentType)
		w.Header().Set(wire.ResponseKeyHeader, "wrapped-key-xyz")
		w.Header().Set(wire.ReceiptHeader, "receipt-abc")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"nonce":"n","ciphertext":"c","algorand_tx_id":"TX"}`))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{7: target.URL})

	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED-ENVELOPE-BYTES"))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(wire.RelayTargetHeader, "7")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
	req.Header.Set(wire.RelayMethodHeader, "POST")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	// Inner request reconstructed verbatim against the target.
	if got.method != http.MethodPost || got.path != "/v1/chat/completions" {
		t.Errorf("target saw %s %s, want POST /v1/chat/completions", got.method, got.path)
	}
	if got.body != "SEALED-ENVELOPE-BYTES" {
		t.Errorf("target body = %q, want the sealed envelope verbatim", got.body)
	}
	if got.contentType != wire.EncryptedContentType {
		t.Errorf("target Content-Type = %q, want %q", got.contentType, wire.EncryptedContentType)
	}
	if got.accept != "text/event-stream" {
		t.Errorf("target Accept = %q, want text/event-stream (forwarded for streaming)", got.accept)
	}
	// The relay routing headers must NOT leak to the target.
	if len(got.relayHdrs) != 0 {
		t.Errorf("relay headers leaked to target: %v", got.relayHdrs)
	}
	// Response headers copied back so the proxy can unseal + settle.
	if rec.Header().Get(wire.ResponseKeyHeader) != "wrapped-key-xyz" {
		t.Errorf("response key header not copied back: %q", rec.Header().Get(wire.ResponseKeyHeader))
	}
	if rec.Header().Get(wire.ReceiptHeader) != "receipt-abc" {
		t.Errorf("receipt header not copied back")
	}
	if !strings.Contains(rec.Body.String(), `"ciphertext":"c"`) {
		t.Errorf("response body not forwarded: %s", rec.Body.String())
	}
}

// The hop marker must ride every response the handler produces, so a caller
// can read its ABSENCE as "the request died at this node's front door and the
// handler never ran" (SPEC §10). Presence on a successful forward is the
// baseline half of that contract.
func TestRelay_SetsHopMarkerOnForward(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", wire.EncryptedContentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ciphertext":"c"}`))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{7: target.URL})
	rec := relayRoundTrip(t, s, 7, "/v1/chat/completions")

	if got := rec.Header().Get(wire.RelayHopHeader); got != wire.RelayHopHeaderValue {
		t.Fatalf("%s = %q, want %q on a forwarded response",
			wire.RelayHopHeader, got, wire.RelayHopHeaderValue)
	}
}

// The negative control the whole design turns on: when the TARGET answers a
// bare code-less 504, the marker must still be present, because this relay did
// its job and merely copied the status back. If the marker were conditional on
// a 2xx, a caller would blame the relay for the target's broken gateway —
// precisely the mis-attribution this header exists to prevent.
func TestRelay_HopMarkerPresentOnTargetCodelessError(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusGatewayTimeout)
		_, _ = w.Write([]byte("<html><body>504 Gateway Timeout</body></html>"))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{7: target.URL})
	rec := relayRoundTrip(t, s, 7, "/v1/chat/completions")

	if rec.Code != http.StatusGatewayTimeout {
		t.Fatalf("status = %d, want the target's 504 copied verbatim", rec.Code)
	}
	if got := rec.Header().Get(wire.RelayHopHeader); got != wire.RelayHopHeaderValue {
		t.Fatalf("%s = %q, want %q — the relay forwarded, so a code-less 504 "+
			"from the TARGET must not read as this relay's front door failing",
			wire.RelayHopHeader, got, wire.RelayHopHeaderValue)
	}
}

// A target must be able to neither forge nor erase the marker: the header-copy
// step ASSIGNS, so without the explicit skip a target echoing this key would
// overwrite the relay's own value. The forge direction is the dangerous one —
// it would let a relay that black-holed a request present itself as having
// forwarded.
func TestRelay_HopMarkerSurvivesTargetSpoof(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(wire.RelayHopHeader, "bogus-target-value")
		w.Header().Add(wire.RelayHopHeader, "second-bogus-value")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ciphertext":"c"}`))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{7: target.URL})
	rec := relayRoundTrip(t, s, 7, "/v1/chat/completions")

	vals := rec.Header().Values(wire.RelayHopHeader)
	if len(vals) != 1 || vals[0] != wire.RelayHopHeaderValue {
		t.Fatalf("%s = %v, want exactly [%q] — a target must not be able to "+
			"overwrite or multiply the relay's own marker",
			wire.RelayHopHeader, vals, wire.RelayHopHeaderValue)
	}
}

// A Trailer header announces trailers on the target's connection, not on the
// relay's, and the relay sends none. Forwarded, it made the relay's own HTTP/2
// server register every name the target listed. The target sets a
// Content-Length because net/http's client removes Trailer from a chunked
// response itself, which would pass this test without the relay's filter.
func TestRelay_DropsTargetTrailerHeader(t *testing.T) {
	const body = `{"ciphertext":"c"}`
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Add("Trailer", "X-One, X-Two")
		w.Header().Add("Trailer", "X-Three")
		w.Header().Set(wire.ResponseKeyHeader, "wrapped-key-xyz")
		_, _ = w.Write([]byte(body))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{7: target.URL})
	rec := relayRoundTrip(t, s, 7, "/v1/chat/completions")

	if got := rec.Header().Values("Trailer"); len(got) != 0 {
		t.Errorf("Trailer = %q, want the target's header dropped", got)
	}
	if got := rec.Header().Get(wire.ResponseKeyHeader); got != "wrapped-key-xyz" {
		t.Errorf("%s = %q, want the target's value copied", wire.ResponseKeyHeader, got)
	}
	if rec.Code != http.StatusOK || rec.Body.String() != body {
		t.Errorf("got %d %q, want the target's response", rec.Code, rec.Body.String())
	}
}

// Every error path the handler owns must carry the marker too. These responses
// all have protocol error codes of their own, so the marker is redundant for
// attribution — but "the handler ran" has to be an unconditional invariant, or
// a later conditional stamp reintroduces the ambiguity.
func TestRelay_HopMarkerOnHandlerErrorPaths(t *testing.T) {
	s := newRelayServer(t, fakeRelayDir{1: "http://127.0.0.1:1"})
	tests := []struct {
		name        string
		target      string
		targetNode  string
		innerPath   string
		innerMethod string
		wantStatus  int
	}{
		{"bad target", "not-a-number", "1", "/v1/chat/completions", "POST", http.StatusBadRequest},
		{"bad target node", "1", "nope", "/v1/chat/completions", "POST", http.StatusBadRequest},
		{"bad inner path", "1", "1", "/v1/zs/relay", "POST", http.StatusBadRequest},
		{"bad inner method", "1", "1", "/v1/chat/completions", "TRACE", http.StatusBadRequest},
		{"unknown target", "99", "1", "/v1/chat/completions", "POST", http.StatusNotFound},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED"))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			req.Header.Set(wire.RelayTargetHeader, tc.target)
			req.Header.Set(wire.RelayTargetNodeHeader, tc.targetNode)
			req.Header.Set(wire.RelayPathHeader, tc.innerPath)
			req.Header.Set(wire.RelayMethodHeader, tc.innerMethod)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d (body %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if got := rec.Header().Get(wire.RelayHopHeader); got != wire.RelayHopHeaderValue {
				t.Fatalf("%s = %q, want %q — the handler ran, so it must say so "+
					"on every path it owns", wire.RelayHopHeader, got, wire.RelayHopHeaderValue)
			}
		})
	}
}

// relayRoundTrip drives one POST /v1/zs/relay at the given target for
// innerPath and returns the recorder, so the marker assertions above stay
// about the header rather than the request-shaping boilerplate.
func relayRoundTrip(t *testing.T, s *Server, targetID uint64, innerPath string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED"))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	req.Header.Set(wire.RelayTargetHeader, strconv.FormatUint(targetID, 10))
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, innerPath)
	req.Header.Set(wire.RelayMethodHeader, http.MethodPost)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	return rec
}

func TestRelay_StreamsSSEThrough(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		fl, _ := w.(http.Flusher)
		for _, frame := range []string{"event: zs\ndata: AAA\n\n", "event: zs\ndata: BBB\n\n", "data: [DONE]\n\n"} {
			_, _ = io.WriteString(w, frame)
			if fl != nil {
				fl.Flush()
			}
		}
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{1: target.URL})
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("SEALED"))
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	req.Header.Set(wire.RelayTargetHeader, "1")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/responses")
	req.Header.Set(wire.RelayMethodHeader, "POST")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	body := rec.Body.String()
	// Byte-transparent: every frame survives, including the plaintext [DONE].
	for _, want := range []string{"data: AAA", "data: BBB", "data: [DONE]"} {
		if !strings.Contains(body, want) {
			t.Errorf("streamed body missing %q; got:\n%s", want, body)
		}
	}
	// Sanity: frames were not coalesced/reframed (blank-line boundaries kept).
	if n := strings.Count(body, "\n\n"); n < 3 {
		t.Errorf("expected >=3 frame boundaries, got %d in:\n%s", n, body)
	}
}

// The target's headers must reach the caller while the target is still silent:
// a node writes its streaming headers before it calls its upstream, so a relay
// holding them for the first body bytes would add the upstream's time to first
// token to every relayed turn's header arrival.
func TestRelay_FlushesHeadersBeforeTheFirstBodyBytes(t *testing.T) {
	release := make(chan struct{})
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(wire.ResponseKeyHeader, "wrapped-key-xyz")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "event: zs\ndata: AAA\n\ndata: [DONE]\n\n")
	}))
	defer target.Close()
	defer close(release)

	relaySrv := httptest.NewServer(newRelayServer(t, fakeRelayDir{1: target.URL}).Handler())
	defer relaySrv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, relaySrv.URL+wire.RelayPath, strings.NewReader("SEALED"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", wire.EncryptedContentType)
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set(wire.RelayTargetHeader, "1")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
	req.Header.Set(wire.RelayMethodHeader, http.MethodPost)

	// Do returns once the response headers arrive; the target has written no
	// body yet and won't until release closes, after this returns.
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("headers did not arrive while the target held its body: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	if got := resp.Header.Get(wire.ResponseKeyHeader); got != "wrapped-key-xyz" {
		t.Errorf("%s = %q, want the target's value", wire.ResponseKeyHeader, got)
	}

	release <- struct{}{}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "data: AAA") || !strings.Contains(string(body), "data: [DONE]") {
		t.Errorf("body = %q, want the target's frames", body)
	}
}

func TestRelay_GETDiscoveryForwardedWithoutBody(t *testing.T) {
	var got captured
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got = captured{method: r.Method, path: r.URL.Path, body: string(b)}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{2: target.URL})
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
	req.Header.Set(wire.RelayTargetHeader, "2")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/zs/details")
	req.Header.Set(wire.RelayMethodHeader, "GET")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got.method != http.MethodGet || got.path != "/v1/zs/details" {
		t.Errorf("target saw %s %s, want GET /v1/zs/details", got.method, got.path)
	}
	if got.body != "" {
		t.Errorf("GET inner request should have no body, got %q", got.body)
	}
}

func TestRelay_GETDiscoveryForwardsQuery(t *testing.T) {
	// The per-model deep details probe (SPEC §3c) rides /v1/zs/details with
	// a ?model=&expand= query. The allow-list gates the PATH; the query must
	// reach the target verbatim (regression: an exact-match allow-list would
	// 400 the query-bearing inner path with relay_bad_path).
	var gotPath, gotQuery string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer target.Close()

	s := newRelayServer(t, fakeRelayDir{3: target.URL})
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
	req.Header.Set(wire.RelayTargetHeader, "3")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/zs/details?model=alpha&expand=coordinates,digest")
	req.Header.Set(wire.RelayMethodHeader, "GET")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if gotPath != "/v1/zs/details" {
		t.Errorf("target path = %q, want /v1/zs/details", gotPath)
	}
	if gotQuery != "model=alpha&expand=coordinates,digest" {
		t.Errorf("forwarded query = %q, want model=alpha&expand=coordinates,digest", gotQuery)
	}
}

func TestRelay_RejectsBadRequests(t *testing.T) {
	s := newRelayServer(t, fakeRelayDir{5: "http://unused.example"})

	cases := []struct {
		name       string
		target     string
		path       string
		method     string
		wantStatus int
	}{
		{"unknown target", "999", "/v1/chat/completions", "POST", http.StatusNotFound},
		{"missing target", "", "/v1/chat/completions", "POST", http.StatusBadRequest},
		{"non-numeric target", "abc", "/v1/chat/completions", "POST", http.StatusBadRequest},
		{"disallowed path", "5", "/admin", "POST", http.StatusBadRequest},
		{"relay-to-relay chaining", "5", wire.RelayPath, "POST", http.StatusBadRequest},
		{"traversal path", "5", "/v1/models/../admin", "POST", http.StatusBadRequest},
		{"bad method", "5", "/v1/chat/completions", "DELETE", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
			if tc.target != "" {
				req.Header.Set(wire.RelayTargetHeader, tc.target)
			}
			// Always present so target-parse cases (not node-parse) are what
			// these assertions exercise; the directory ignores the node id.
			req.Header.Set(wire.RelayTargetNodeHeader, "1")
			req.Header.Set(wire.RelayPathHeader, tc.path)
			req.Header.Set(wire.RelayMethodHeader, tc.method)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Errorf("status = %d, want %d (body %s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
		})
	}
}

func TestRelay_BusyWhenSemaphoreFull(t *testing.T) {
	s := newRelayServer(t, fakeRelayDir{7: "http://unused.example"})
	// Saturate the held-connection budget. Validation passes (valid headers)
	// so the request reaches the semaphore acquire and is rejected there.
	for i := 0; i < cap(s.relaySem); i++ {
		s.relaySem <- struct{}{}
	}
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, strings.NewReader("x"))
	req.Header.Set(wire.RelayTargetHeader, "7")
	req.Header.Set(wire.RelayTargetNodeHeader, "1")
	req.Header.Set(wire.RelayPathHeader, "/v1/chat/completions")
	req.Header.Set(wire.RelayMethodHeader, "POST")
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (relay at capacity)", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "relay_busy") {
		t.Errorf("body = %s, want a relay_busy error", rec.Body.String())
	}
}

func relayTestLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestCachedRelayDirectory_RefreshAndCache(t *testing.T) {
	var calls atomic.Int64
	recs := []escrow.NodeRecord{{OperatorID: 7, NodeID: 1, BaseURL: "https://op7.example"}}
	d := &CachedRelayDirectory{
		fetch: func(context.Context) ([]escrow.NodeRecord, error) {
			calls.Add(1)
			return recs, nil
		},
		ttl:         time.Minute,
		failBackoff: relayDirectoryFailBackoff,
		log:         relayTestLogger(),
	}
	// Cold miss → one refresh, returns the mapped URL.
	if url, ok := d.BaseURL(context.Background(), 7, 1); !ok || url != "https://op7.example" {
		t.Fatalf("cold lookup = %q,%v; want the mapped URL", url, ok)
	}
	// Unknown id is served from the fresh snapshot — no second fetch.
	if _, ok := d.BaseURL(context.Background(), 999, 1); ok {
		t.Errorf("unknown id resolved unexpectedly")
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("fetch called %d times, want 1 (fresh snapshot reused within TTL)", got)
	}
}

func TestCachedRelayDirectory_BackoffHoldsOnRepeatedFailure(t *testing.T) {
	var calls atomic.Int64
	d := &CachedRelayDirectory{
		fetch: func(context.Context) ([]escrow.NodeRecord, error) {
			calls.Add(1)
			return nil, errors.New("algod unreachable")
		},
		ttl:         time.Nanosecond, // always stale → would refetch every lookup
		failBackoff: time.Hour,       // long window so the backoff clearly holds
		log:         relayTestLogger(),
	}
	for i := 0; i < 5; i++ {
		if _, ok := d.BaseURL(context.Background(), 1, 1); ok {
			t.Fatal("expected a miss while algod is down")
		}
	}
	if got := calls.Load(); got != 1 {
		t.Errorf("fetch called %d times, want 1 (failBackoff must collapse the cold-start storm)", got)
	}
}

func TestCachedRelayDirectory_FailingRefreshKeepsPriorSnapshot(t *testing.T) {
	var calls atomic.Int64
	var fail atomic.Bool
	recs := []escrow.NodeRecord{{OperatorID: 1, NodeID: 1, BaseURL: "https://op1.example"}}
	d := &CachedRelayDirectory{
		fetch: func(context.Context) ([]escrow.NodeRecord, error) {
			calls.Add(1)
			if fail.Load() {
				return nil, errors.New("algod unreachable")
			}
			return recs, nil
		},
		ttl:         time.Nanosecond, // always stale → every lookup attempts a refresh
		failBackoff: 0,               // no backoff window → the retry is never suppressed
		log:         relayTestLogger(),
	}
	// Warm the snapshot.
	if url, ok := d.BaseURL(context.Background(), 1, 1); !ok || url != "https://op1.example" {
		t.Fatalf("warm lookup = %q,%v", url, ok)
	}
	// Algod goes down: the stale-triggered refresh fails but must NOT blank
	// the cached snapshot — unknown ids 404, known ids keep resolving.
	fail.Store(true)
	if url, ok := d.BaseURL(context.Background(), 1, 1); !ok || url != "https://op1.example" {
		t.Errorf("failing refresh blanked the snapshot: %q,%v", url, ok)
	}
	if got := calls.Load(); got < 2 {
		t.Errorf("fetch called %d times, want >=2 (warm + the failing refresh attempt)", got)
	}
}

func TestRelay_RouteAbsentWithoutDirectory(t *testing.T) {
	// No RelayDirectory injected and escrow_app_id==0 → no directory → the
	// relay route must not be registered (404 from the mux, not the handler).
	cfg := &config.Config{Zs: config.HayaiConfig{TicketTTL: 30 * time.Second}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	s := NewWithOptions(cfg, log, &fakeProvider{}, testKeystoreFromPrivKey(t, relayPriv(t)), Options{})
	if s.relayDir != nil {
		t.Fatal("expected nil relayDir when no escrow + no injected directory")
	}
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Errorf("relay route should be absent (404), got %d", rec.Code)
	}
}
