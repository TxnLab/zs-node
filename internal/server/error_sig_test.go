/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs"

	"github.com/TxnLab/zs-node/internal/ratelimit"
)

// errorAsked is a request as the payer that sent it holds it.
type errorAsked struct {
	method, path, query, contentType string
	body                             []byte
}

// signedBy reports whether rec carries node (42, 7)'s signature over the error
// in rec for the request a, as newSigningDetailsServer's node signs it.
func (a errorAsked) signedBy(t *testing.T, pub ed25519.PublicKey, rec *httptest.ResponseRecorder) error {
	t.Helper()
	return ticket.NodeError{
		Method: a.method, Path: a.path, RawQuery: a.query, ContentType: a.contentType,
		RequestHash: sha256.Sum256(a.body),
		Status:      rec.Code, RetryAfter: rec.Header().Get("Retry-After"), Body: rec.Body.Bytes(),
	}.VerifyFor(rec.Header().Get(wire.ErrorSigHeader), pub, 42, 7, testDeployment(t, 1))
}

func (a errorAsked) request() *http.Request {
	url := a.path
	if a.query != "" {
		url += "?" + a.query
	}
	var body io.Reader
	if a.body != nil {
		body = bytes.NewReader(a.body)
	}
	r := httptest.NewRequest(a.method, url, body)
	if a.contentType != "" {
		r.Header.Set("Content-Type", a.contentType)
	}
	return r
}

// Every request that carries a value no one else sends gets its refusal signed,
// and every other route's stays unsigned: a signature there would be good for
// another payer's request too, or read as the target's when it is a relay's.
func TestSignErrors_ByRoute(t *testing.T) {
	junk := []byte("not a sealed request")
	post := func(path, ct string) errorAsked {
		return errorAsked{method: http.MethodPost, path: path, contentType: ct, body: junk}
	}
	for _, tc := range []struct {
		name   string
		asked  errorAsked
		signed bool
	}{
		{"reserve", post("/v1/zs/reserve", wire.SealedReserveContentType), true},
		{"settle ack", post(wire.SettleAckPath, wire.EncryptedContentType), true},
		{"chat", post("/v1/chat/completions", wire.EncryptedContentType), true},
		{"responses", post("/v1/responses", wire.EncryptedContentType), true},
		{"image generation", post("/v1/images/generations", wire.EncryptedContentType), true},
		{"image edit", post("/v1/images/edits", wire.EncryptedContentType), true},
		{"wrong content type", post("/v1/chat/completions", "application/json"), true},
		{"no content type", post("/v1/zs/reserve", ""), true},
		{"empty body", errorAsked{method: http.MethodPost, path: "/v1/zs/reserve"}, true},
		{"details", errorAsked{method: http.MethodGet, path: "/v1/zs/details", query: "nonce=zz"}, true},

		{"relay", post(wire.RelayPath, wire.EncryptedContentType), false},
		{"attestation", errorAsked{method: http.MethodGet, path: "/v1/zs/attestation"}, false},
		{"a model's entry", errorAsked{method: http.MethodGet, path: "/v1/models/none"}, false},
		{"no such route", post("/v1/zs/none", ""), false},
		{"wrong method", errorAsked{method: http.MethodDelete, path: "/v1/zs/reserve"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, pub := newSigningDetailsServer(t, nil)
			rec := httptest.NewRecorder()
			s.Handler().ServeHTTP(rec, tc.asked.request())
			if rec.Code < 400 {
				t.Fatalf("status = %d, want an error", rec.Code)
			}
			err := tc.asked.signedBy(t, pub, rec)
			if tc.signed && err != nil {
				t.Errorf("= %d %s: %v", rec.Code, rec.Body, err)
			}
			if !tc.signed && rec.Header().Get(wire.ErrorSigHeader) != "" {
				t.Errorf("= %d %s: signed", rec.Code, rec.Body)
			}
		})
	}
}

// A relay picks what it forwards, so each part of the request it could change
// has to break the signature.
func TestSignErrors_CoversTheRequestAsReceived(t *testing.T) {
	s, pub := newSigningDetailsServer(t, nil)
	sent := errorAsked{
		method: http.MethodPost, path: "/v1/zs/reserve",
		contentType: wire.SealedReserveContentType, body: []byte("a reserve no one can open"),
	}
	for name, forward := range map[string]func(*errorAsked){
		"another body":         func(a *errorAsked) { a.body = []byte("another") },
		"another content type": func(a *errorAsked) { a.contentType = "text/plain" },
		"a query":              func(a *errorAsked) { a.query = "x=1" },
		"another route":        func(a *errorAsked) { a.path = "/v1/chat/completions" },
	} {
		got := sent
		forward(&got)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, got.request())
		if err := got.signedBy(t, pub, rec); err != nil {
			t.Fatalf("%s: the node did not sign what it received: %v", name, err)
		}
		if sent.signedBy(t, pub, rec) == nil {
			t.Errorf("%s: the signature holds for the request the payer sent", name)
		}
	}
}

// refusingWith is a handler that answers without reading the body.
func refusingWith(refuse func(http.ResponseWriter)) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { refuse(w) }
}

// countedBody is a body of size bytes that counts those read from it.
type countedBody struct{ size, read int64 }

func (b *countedBody) Read(p []byte) (int, error) {
	n := min(int64(len(p)), b.size-b.read)
	b.read += n
	if n == 0 {
		return 0, io.EOF
	}
	return int(n), nil
}

// The errors answered before any handler of ours reads the body.
func TestSignErrors_OutsideTheHandler(t *testing.T) {
	asked := errorAsked{
		method: http.MethodPost, path: "/v1/zs/reserve",
		contentType: wire.SealedReserveContentType, body: bytes.Repeat([]byte("x"), 4<<10),
	}
	// The limit is on the address that sent the request. Through a relay that is
	// the relay's, so signing this would let one refuse a payer by tripping it.
	t.Run("the limit per address", func(t *testing.T) {
		s, _ := newSigningDetailsServer(t, nil)
		lim, err := ratelimit.NewLocal(t.Context(), map[string]ratelimit.Policy{"reserve_per_ip": {RPS: 0.001, Burst: 1}}, ratelimit.LocalConfig{})
		if err != nil {
			t.Fatal(err)
		}
		s.limiter = lim
		h := s.middleware(s.perIP("reserve_per_ip", http.HandlerFunc(s.handleReserve)))
		h.ServeHTTP(httptest.NewRecorder(), asked.request())
		body := &countedBody{size: 4 << 10}
		r := asked.request()
		r.Body = io.NopCloser(body)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" || rec.Body.Len() == 0 {
			t.Fatalf("= %d %v %s, want a 429 with a Retry-After", rec.Code, rec.Header(), rec.Body)
		}
		if sig := rec.Header().Get(wire.ErrorSigHeader); sig != "" {
			t.Errorf("signed: %s", sig)
		}
		if body.read != 0 {
			t.Errorf("read %d bytes of a throttled request", body.read)
		}
	})
	// As the limit per payer answers, which is about the request itself.
	t.Run("a wait", func(t *testing.T) {
		s, pub := newSigningDetailsServer(t, nil)
		rec := httptest.NewRecorder()
		s.middleware(refusingWith(func(w http.ResponseWriter) { writeRateLimited(w, time.Second, 1) })).ServeHTTP(rec, asked.request())
		if err := asked.signedBy(t, pub, rec); err != nil {
			t.Error(err)
		}
		rec.Header().Set("Retry-After", "86400")
		if asked.signedBy(t, pub, rec) == nil {
			t.Error("the signature does not cover Retry-After")
		}
	})
	t.Run("panic", func(t *testing.T) {
		s, pub := newSigningDetailsServer(t, nil)
		rec := httptest.NewRecorder()
		s.middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") })).ServeHTTP(rec, asked.request())
		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("= %d, want 500", rec.Code)
		}
		if err := asked.signedBy(t, pub, rec); err != nil {
			t.Error(err)
		}
	})
}

// What signErrors leaves alone: a success, whatever its shape, and a sealed
// error, which the payer checks by opening it.
func TestSignErrors_PassesOtherAnswersThrough(t *testing.T) {
	asked := errorAsked{method: http.MethodPost, path: "/v1/chat/completions", body: []byte("b")}
	for name, tc := range map[string]struct {
		h    http.HandlerFunc
		code int
		body string
	}{
		"implicit 200": {func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }, 200, "ok"},
		"sealed error": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set(wire.ResponseKeyHeader, "k")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("sealed"))
		}, 502, "sealed"},
		"an error after a stream started": {func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte("late"))
		}, 200, "late"},
		"nothing written": {func(http.ResponseWriter, *http.Request) {}, 200, ""},
	} {
		s, _ := newSigningDetailsServer(t, nil)
		rec := httptest.NewRecorder()
		s.middleware(tc.h).ServeHTTP(rec, asked.request())
		if rec.Code != tc.code || rec.Body.String() != tc.body || rec.Header().Get(wire.ErrorSigHeader) != "" {
			t.Errorf("%s: = %d %q signed=%q, want %d %q unsigned", name, rec.Code, rec.Body, rec.Header().Get(wire.ErrorSigHeader), tc.code, tc.body)
		}
	}
}

// A stream must reach the payer frame by frame, not when the handler returns.
func TestSignErrors_DoesNotHoldBackAStream(t *testing.T) {
	s, _ := newSigningDetailsServer(t, nil)
	release := make(chan struct{})
	ts := httptest.NewServer(s.middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("first\n"))
		w.(http.Flusher).Flush()
		<-release
	})))
	defer ts.Close()
	defer close(release)
	resp, err := http.Post(ts.URL+"/v1/chat/completions", "", strings.NewReader("b"))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if line, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("read %q, %v before the handler returned", line, err)
	}
}

// A details request without a nonce is anyone's, so its error is too.
func TestSignErrors_DetailsNeedsANonce(t *testing.T) {
	s, pub := newSigningDetailsServer(t, nil)
	h := s.middleware(refusingWith(func(w http.ResponseWriter) { writeRateLimited(w, time.Second, 1) }))
	for query, signed := range map[string]bool{"": false, "model=a": false, "nonce=": true, "model=a&nonce=b": true} {
		asked := errorAsked{method: http.MethodGet, path: "/v1/zs/details", query: query}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, asked.request())
		if got := rec.Header().Get(wire.ErrorSigHeader) != ""; got != signed {
			t.Errorf("%q: signed = %v, want %v", query, got, signed)
		}
		if err := asked.signedBy(t, pub, rec); signed && err != nil {
			t.Errorf("%q: %v", query, err)
		}
	}
}

// The signature covers the whole error, however the handler went about it, and
// nothing is sent ahead of it.
func TestSignErrors_HoldsBackAWholeError(t *testing.T) {
	asked := errorAsked{method: http.MethodPost, path: "/v1/chat/completions", body: []byte("b")}
	for name, refuse := range map[string]func(http.ResponseWriter){
		"flushed midway": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("one "))
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte("two"))
		},
		"a second status": func(w http.ResponseWriter) {
			w.WriteHeader(http.StatusBadRequest)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("one two"))
		},
	} {
		s, pub := newSigningDetailsServer(t, nil)
		rec := httptest.NewRecorder()
		s.middleware(refusingWith(refuse)).ServeHTTP(rec, asked.request())
		if rec.Code != http.StatusBadRequest || rec.Body.String() != "one two" {
			t.Errorf("%s: = %d %q", name, rec.Code, rec.Body)
		}
		if err := asked.signedBy(t, pub, rec); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Anyone can send a body to be refused, so what is read only to sign for it is
// bounded, and one whose length already rules a signature out is not read.
func TestSignErrors_ReadsNoMoreThanItCanSignFor(t *testing.T) {
	const limit = 2 * maxReserveBodyBytes
	for name, tc := range map[string]struct {
		path           string
		size, declared int64
		read           int64
		signed         bool
	}{
		"at the limit":                {"/v1/zs/reserve", limit, limit, limit, true},
		"declared over":               {"/v1/zs/reserve", limit + 1, limit + 1, 0, false},
		"undeclared and over":         {"/v1/zs/reserve", 100 * limit, -1, limit + 1, false},
		"over another route's limit":  {"/v1/chat/completions", limit + 1, limit + 1, limit + 1, true},
		"undeclared, on that one too": {"/v1/chat/completions", limit + 1, -1, limit + 1, true},
		// The most each handler takes, which an image edit comes near.
		"a full settle ack":       {wire.SettleAckPath, maxSettleAckBodyBytes, maxSettleAckBodyBytes, maxSettleAckBodyBytes, true},
		"a full chat":             {"/v1/chat/completions", MaxInferenceBodyBytes, MaxInferenceBodyBytes, MaxInferenceBodyBytes, true},
		"a full response":         {"/v1/responses", MaxInferenceBodyBytes, MaxInferenceBodyBytes, MaxInferenceBodyBytes, true},
		"a full image generation": {"/v1/images/generations", MaxInferenceBodyBytes, MaxInferenceBodyBytes, MaxInferenceBodyBytes, true},
		"a full image edit":       {"/v1/images/edits", MaxImageEditBodyBytes, MaxImageEditBodyBytes, MaxImageEditBodyBytes, true},
	} {
		s, _ := newSigningDetailsServer(t, nil)
		body := &countedBody{size: tc.size}
		r := httptest.NewRequest(http.MethodPost, tc.path, body)
		r.ContentLength = tc.declared
		rec := httptest.NewRecorder()
		s.middleware(refusingWith(func(w http.ResponseWriter) { writeRateLimited(w, time.Second, 1) })).ServeHTTP(rec, r)
		if rec.Code != http.StatusTooManyRequests || rec.Body.Len() == 0 {
			t.Errorf("%s: = %d %s, want the refusal either way", name, rec.Code, rec.Body)
		}
		if signed := rec.Header().Get(wire.ErrorSigHeader) != ""; signed != tc.signed || body.read != tc.read {
			t.Errorf("%s: signed = %v after reading %d, want %v after %d", name, signed, body.read, tc.signed, tc.read)
		}
	}
}

// Over a real connection, where a body the handler closed unread can still be
// hashed only if signErrors keeps it open. The handler's own limit does not
// decide what is signed: one refused for its size is signed for up to twice it.
func TestSignErrors_BodyTheHandlerDidNotRead(t *testing.T) {
	s, pub := newSigningDetailsServer(t, nil)
	refuse := func(w http.ResponseWriter, r *http.Request) {
		_ = r.Body.Close()
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "too_large", "too large")
	}
	ts := httptest.NewServer(s.middleware(http.HandlerFunc(refuse)))
	defer ts.Close()
	for _, tc := range []struct {
		size   int
		signed bool
	}{{0, true}, {maxReserveBodyBytes + 1, true}, {2 * maxReserveBodyBytes, true}, {2*maxReserveBodyBytes + 1, false}} {
		asked := errorAsked{method: http.MethodPost, path: "/v1/zs/reserve", contentType: "text/plain", body: bytes.Repeat([]byte("x"), tc.size)}
		resp, err := http.Post(ts.URL+asked.path, asked.contentType, bytes.NewReader(asked.body))
		if err != nil {
			t.Fatal(err)
		}
		rec := &httptest.ResponseRecorder{Code: resp.StatusCode, HeaderMap: resp.Header, Body: new(bytes.Buffer)}
		_, _ = rec.Body.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if rec.Code != http.StatusRequestEntityTooLarge || !strings.Contains(rec.Body.String(), "too_large") {
			t.Fatalf("%d bytes: = %d %s, want the refusal either way", tc.size, rec.Code, rec.Body)
		}
		if err := asked.signedBy(t, pub, rec); (err == nil) != tc.signed {
			t.Errorf("%d bytes: signed = %v (%v), want %v", tc.size, err == nil, err, tc.signed)
		}
	}
}

// The error still goes out when it cannot be signed. A payer that asked
// directly takes it as it stands.
func TestSignErrors_UnsignedWhenItCannotSign(t *testing.T) {
	asked := errorAsked{method: http.MethodPost, path: "/v1/zs/reserve", body: []byte("b")}
	for name, breakIt := range map[string]func(*Server, *http.Request){
		"no signer":     func(s *Server, _ *http.Request) { s.answerSigner = nil },
		"no deployment": func(s *Server, _ *http.Request) { s.deployment = ticket.DeploymentID{} },
		"signer fails":  func(s *Server, _ *http.Request) { s.answerSigner = failingSigner{} },
		"body cut short": func(_ *Server, r *http.Request) {
			r.Body = io.NopCloser(io.MultiReader(strings.NewReader("b"), errReader{net.ErrClosed}))
		},
	} {
		s, _ := newSigningDetailsServer(t, nil)
		r := asked.request()
		breakIt(s, r)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, r)
		if rec.Code < 400 || rec.Body.Len() == 0 || rec.Header().Get(wire.ErrorSigHeader) != "" {
			t.Errorf("%s: = %d %s signed=%q, want the error unsigned", name, rec.Code, rec.Body, rec.Header().Get(wire.ErrorSigHeader))
		}
	}
}

// Through a relay the payer checks the target's signature over what it asked
// the relay to forward, so the relay must pass the method, the query, the body
// and the Content-Type on as sent, and the signature back.
func TestSignErrors_SurvivesARelay(t *testing.T) {
	target, pub := newSigningDetailsServer(t, nil)
	ts := httptest.NewServer(target.Handler())
	defer ts.Close()
	relay := newRelayServer(t, fakeRelayDir{42: ts.URL}).Handler()
	for _, asked := range []errorAsked{
		{method: http.MethodPost, path: "/v1/zs/reserve", contentType: wire.SealedReserveContentType, body: []byte("junk")},
		{method: http.MethodPost, path: "/v1/zs/reserve", body: []byte("junk")},
		{method: http.MethodGet, path: "/v1/zs/details", query: "model=a%2Fb&nonce=zz"},
	} {
		req := httptest.NewRequest(http.MethodPost, wire.RelayPath, bytes.NewReader(asked.body))
		req.Header.Set(wire.RelayTargetHeader, "42")
		req.Header.Set(wire.RelayTargetNodeHeader, "7")
		req.Header.Set(wire.RelayPathHeader, strings.TrimSuffix(asked.path+"?"+asked.query, "?"))
		req.Header.Set(wire.RelayMethodHeader, asked.method)
		if asked.contentType != "" {
			req.Header.Set("Content-Type", asked.contentType)
		}
		rec := httptest.NewRecorder()
		relay.ServeHTTP(rec, req)
		if err := asked.signedBy(t, pub, rec); err != nil {
			t.Errorf("%s %s = %d %s: %v", asked.method, asked.path, rec.Code, rec.Body, err)
		}
	}
}

// The payer SDK's own check, over a node at a base URL with a path (as a node
// serving two rails registers its second), reached through a relay. The code
// and the DetailsHTTPError come through only when the signature verifies.
func TestSignErrors_ThePayerAcceptsThem(t *testing.T) {
	target, pub := newSigningDetailsServer(t, nil)
	rail := http.NewServeMux()
	rail.Handle("/sol/v1/zs/reserve", http.StripPrefix("/sol", target.Handler()))
	rail.Handle("/sol/v1/zs/details", http.StripPrefix("/sol", target.middleware(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { writeRateLimited(w, time.Second, 1) }))))
	ts := httptest.NewServer(rail)
	defer ts.Close()
	relay := httptest.NewServer(newRelayServer(t, fakeRelayDir{42: ts.URL + "/sol"}).Handler())
	defer relay.Close()
	hop := &zs.RelayHop{BaseURL: relay.URL, TargetID: 42, TargetNodeID: 7, RelayID: 5, RelayProtoVersion: wire.ProtoVersion}

	seal, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	op := zs.Operator{
		ID: 42, NodeID: 7, TicketSigningKey: pub, ProtoVersion: wire.ProtoVersion, BaseURL: ts.URL + "/sol",
		EphemeralRecipient: seal.Recipient(), EphemeralExpiry: time.Now().Add(time.Hour).Unix(),
	}
	rc := &zs.HTTPReserveClient{HTTPClient: http.DefaultClient, Deployment: testDeployment(t, 1)}
	_, err = rc.Reserve(t.Context(), op, ticket.ReserveRequest{Model: "alpha", InputCount: 1, MaxOutputCount: 1}, hop)
	var refused *zs.ReserveHTTPError
	if !errors.As(err, &refused) || refused.Code != "node_ephemeral_unavailable" {
		t.Errorf("reserve = %v, want the node's node_ephemeral_unavailable", err)
	}

	_, err = zs.NewDetailsClient(http.DefaultClient, 0).Fetch(t.Context(), zs.DetailsTarget{
		BaseURL: op.BaseURL, OperatorID: 42, NodeID: 7, SigningKey: pub, Deployment: testDeployment(t, 1),
	}, hop)
	var status *zs.DetailsHTTPError
	if !errors.As(err, &status) || status.Status != http.StatusTooManyRequests {
		t.Errorf("details = %v, want the node's own 429", err)
	}
}

type failingSigner struct{}

func (failingSigner) SignBytes(context.Context, string, []byte) ([]byte, error) {
	return nil, errors.New("no key")
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }
