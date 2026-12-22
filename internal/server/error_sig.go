/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"bytes"
	"crypto/sha256"
	"hash"
	"io"
	"log/slog"
	"net/http"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// signedErrorRoutes are the requests whose plaintext errors this node signs
// (proto SPEC § 10 "Signed errors"), each with the body size its handler takes.
//
// A signature is only worth something for a request no one else sends, or a
// relay could replay the error to another payer: a sealed body differs on every
// send, and a details query carries a nonce. /v1/models has nothing of the kind,
// and no payer checks a signature on the attestation GET, whose nonce binds the
// evidence itself. The relay route is left out because its errors are this
// node's as a relay, and a payer reads a signed one as the target's.
var signedErrorRoutes = map[string]int64{
	"POST /v1/zs/reserve":         maxReserveBodyBytes,
	"POST " + wire.SettleAckPath:  maxSettleAckBodyBytes,
	"POST /v1/chat/completions":   MaxInferenceBodyBytes,
	"POST /v1/responses":          MaxInferenceBodyBytes,
	"POST /v1/images/generations": MaxInferenceBodyBytes,
	"POST /v1/images/edits":       MaxImageEditBodyBytes,
	"GET /v1/zs/details":          0,
}

// signErrors returns w and a finish to call once the handler is done, through
// which a plaintext error answered to r carries this node's signature. It
// returns w as it is, with a finish that does nothing, for a request whose
// errors go unsigned.
//
// It wraps the whole chain, so that a panic's 500 and the mux's own 404 are
// signed like a handler's error. An error about whoever sent the request, rather
// than the request, opts out with leaveUnsigned.
func (s *Server) signErrors(w http.ResponseWriter, r *http.Request) (http.ResponseWriter, func()) {
	bodyLimit, ok := signedErrorRoutes[r.Method+" "+r.URL.Path]
	if !ok || s.answerSigner == nil || s.deployment.IsZero() {
		return w, func() {}
	}
	// Twice what the handler takes, so that a body refused for its size is still
	// signed for unless it is far over. One that says it is over is never read
	// for a signature it can't get.
	signLimit := 2 * bodyLimit
	if r.ContentLength > signLimit {
		return w, func() {}
	}
	if r.Method == http.MethodGet && !r.URL.Query().Has("nonce") {
		return w, func() {}
	}
	body := &hashedBody{body: r.Body, sum: sha256.New()}
	r.Body = body
	ew := &errorSigner{ResponseWriter: w}
	asked := ticket.NodeError{
		Method:      r.Method,
		Path:        r.URL.Path,
		RawQuery:    r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
	}
	return ew, func() {
		if ew.status == 0 {
			return
		}
		if body.drain(signLimit) {
			e := asked
			body.sum.Sum(e.RequestHash[:0])
			e.Status, e.RetryAfter, e.Body = ew.status, w.Header().Get("Retry-After"), ew.buf.Bytes()
			sig, err := e.Sign(r.Context(), s.answerSigner, s.cfg.Zs.SigningAddr, s.deployment, s.cfg.Zs.OperatorID, s.cfg.Zs.NodeID)
			if err != nil {
				s.log.Error("could not sign an error answer", slog.String("path", asked.Path), slog.Any("err", err))
			} else {
				w.Header().Set(wire.ErrorSigHeader, sig)
			}
		}
		w.WriteHeader(ew.status)
		_, _ = w.Write(ew.buf.Bytes())
	}
}

// errorSigner holds back a plaintext error, whose signature is a header over
// its whole body, and passes everything else straight through. A sealed error
// passes: opening it is the payer's check.
type errorSigner struct {
	http.ResponseWriter
	started  bool
	unsigned bool // set by leaveUnsigned
	status   int  // of the error held back, 0 for none
	buf      bytes.Buffer
}

// leaveUnsigned sends the error about to be written to w without a signature,
// for one that is about the address the request came from. Through a relay that
// is the relay's, which would otherwise get a signed refusal for the payer by
// tripping its own limit, and could serve the request from a second address
// meanwhile.
func leaveUnsigned(w http.ResponseWriter) {
	for {
		switch v := w.(type) {
		case *errorSigner:
			v.unsigned = true
			return
		case interface{ Unwrap() http.ResponseWriter }:
			w = v.Unwrap()
		default:
			return
		}
	}
}

func (e *errorSigner) WriteHeader(code int) {
	if e.started {
		// Passed on for net/http to log, unless the first was held back.
		if e.status == 0 {
			e.ResponseWriter.WriteHeader(code)
		}
		return
	}
	e.started = true
	if !e.unsigned && code >= http.StatusBadRequest && e.Header().Get(wire.ResponseKeyHeader) == "" {
		e.status = code
		return
	}
	e.ResponseWriter.WriteHeader(code)
}

func (e *errorSigner) Write(p []byte) (int, error) {
	e.started = true
	if e.status != 0 {
		return e.buf.Write(p)
	}
	return e.ResponseWriter.Write(p)
}

func (e *errorSigner) Flush() {
	if e.status != 0 {
		return
	}
	e.started = true
	if f, ok := e.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// hashedBody hashes a request body as the handler reads it, so that an error
// can be signed over the whole body without the node ever keeping it.
type hashedBody struct {
	body io.ReadCloser
	sum  hash.Hash
	n    int64
	eof  bool
}

func (b *hashedBody) Read(p []byte) (int, error) {
	n, err := b.body.Read(p)
	b.sum.Write(p[:n])
	b.n += int64(n)
	b.eof = b.eof || err == io.EOF
	return n, err
}

// Close leaves the body open, since a handler that closes it early may still
// answer with an error that drain has to read the rest for. net/http closes it
// once the request is done.
func (b *hashedBody) Close() error { return nil }

// drain reads what the handler left and reports whether the hash covers the
// whole body. It gives up on one over limit. The server's read timeout bounds
// how long a slow one takes.
func (b *hashedBody) drain(limit int64) bool {
	if !b.eof {
		// One byte over, or a body of exactly limit would end unseen.
		_, _ = io.CopyN(io.Discard, b, limit+1-b.n)
	}
	return b.eof && b.n <= limit
}
