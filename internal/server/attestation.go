/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/tee"
)

// AttestationEvidenceURL is the canonical path of the TEE evidence
// endpoint advertised on /v1/zs/details. Centralized so the
// handler route and the advertisement string never drift.
const AttestationEvidenceURL = "/v1/zs/attestation"

// handleAttestation serves the cached TEE evidence bundle, or with
// ?nonce= a freshly minted one (serveNoncedAttestation). Plaintext JSON,
// no envelope, like the other /v1/zs/* discovery surfaces.
//
// Status codes without ?nonce= (see serveNoncedAttestation for the rest):
//   - 200 — fresh bundle returned.
//   - 404 attestation_disabled — node has tee.mode=none (or no
//     refresher wired). The proxy should not have called this in
//     the first place; emitted as a defensive 404 so a stale
//     advertisement doesn't loop.
//   - 503 attestation_unavailable — the refresher has never
//     successfully minted a bundle (cold start, persistent NRAS
//     failure, hardware error). The proxy retries on its next
//     details poll.
//   - 503 stale_attestation — bundle exists but is older than
//     2× the configured refresh interval. The proxy demotes the
//     operator until fresh evidence shows up.
func (s *Server) handleAttestation(w http.ResponseWriter, r *http.Request) {
	if s.tee == nil {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error",
			"attestation_disabled",
			"this node does not run in TEE mode")
		return
	}
	// Parsed here rather than with r.URL.Query(), which drops pairs it
	// cannot parse: `?nonce=<hex>;x` or `?nonce=%zz` would then reach the
	// cached bundle, which SPEC §3e forbids for any challenge. Any parse
	// error refuses, because a dropped pair's key may itself be escaped
	// (`?%6eonce=%zz`), so the raw query cannot say whether it was a nonce.
	q, qerr := url.ParseQuery(r.URL.RawQuery)
	if qerr != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error",
			"invalid_nonce", "the query string could not be parsed")
		return
	}
	// Has, not Get: `?nonce=` with an empty value is a malformed challenge,
	// and serving the cached bundle for it would be the downgrade the
	// nonce rules forbid.
	if q.Has("nonce") {
		if vals := q["nonce"]; len(vals) != 1 {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error",
				"invalid_nonce", "send exactly one nonce parameter")
			return
		}
		s.serveNoncedAttestation(w, r, q.Get("nonce"))
		return
	}
	// Single read-lock acquisition: a refresh racing with this handler
	// could otherwise flip "no bundle" to "fresh bundle" between the
	// availability and staleness checks.
	snap := s.tee.Snapshot()
	if !snap.HasBundle {
		s.log.Warn("attestation requested before warmup",
			slog.String("mode", s.tee.Mode()),
			slog.Any("last_err", snap.LastErr))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error",
			"attestation_unavailable",
			"attestation evidence has not yet been minted")
		return
	}
	if snap.Stale {
		s.log.Warn("attestation evidence is stale",
			slog.String("mode", s.tee.Mode()),
			slog.Any("last_err", snap.LastErr))
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error",
			"stale_attestation",
			"attestation evidence is older than 2× refresh interval")
		return
	}
	w.Header().Set("Content-Type", inject.AttestationContentType)
	if err := json.NewEncoder(w).Encode(snap.Bundle); err != nil {
		s.log.Error("encode attestation bundle", slog.Any("err", err))
	}
}

// serveNoncedAttestation answers `?nonce=<64 hex>` with a freshly minted
// bundle whose aux binding hashes that nonce. Every failure returns an
// error, never the cached bundle (SPEC §3e); a caller that skipped the
// nonce-echo check would otherwise take an unchallenged bundle for an
// answer. The result is not cached; see Refresher.MintWithNonce.
//
// Status codes:
//   - 400 invalid_nonce — empty, repeated, not hex, not 32 bytes, all zero,
//     or in a query string that does not parse.
//   - 429 attestation_rate_limited — the node-wide
//     zs.rate_limits.attestation_nonce bucket is spent, or tee.MaxNonceMints
//     challenged mints are already running. The unchallenged path is not
//     limited by either.
//   - 501 nonce_unsupported — this provider cannot mint on demand (stub mode).
//   - 503 attestation_unavailable — the mint failed.
func (s *Server) serveNoncedAttestation(w http.ResponseWriter, r *http.Request, raw string) {
	nonce, err := parseNonce(raw)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error",
			"invalid_nonce", err.Error())
		return
	}
	// Checked before the rate limit so a request that cannot mint does not
	// spend the node-wide token other callers need. MintWithNonce enforces
	// both again; this is only about who pays for the token.
	if err := s.tee.NonceMintable(); err != nil {
		s.writeNonceMintError(w, err)
		return
	}
	// One bucket for the whole node: requests arrive through relays, so the
	// client IP is a relay's.
	dec := ratelimit.Allow(r.Context(), s.limiter, "attestation_nonce", "", 1)
	if !dec.Allowed {
		// The bucket is node-wide, so one caller can drain it for everyone.
		// The denial counter is the operator's only sign of that.
		s.rlm.RecordDenied("attestation_nonce")
		setRateLimitHeaders(w, dec.RetryAfter, dec.Limit)
		writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error",
			"attestation_rate_limited",
			"challenged attestation limit reached; retry after Retry-After seconds, "+
				"or read the unchallenged bundle from the same path without ?nonce=")
		return
	}
	bundle, err := s.tee.MintWithNonce(r.Context(), nonce)
	if err != nil {
		s.writeNonceMintError(w, err)
		return
	}
	w.Header().Set("Content-Type", inject.AttestationContentType)
	if err := json.NewEncoder(w).Encode(bundle); err != nil {
		s.log.Error("encode challenged attestation bundle", slog.Any("err", err))
	}
}

func (s *Server) writeNonceMintError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, tee.ErrNonceBusy):
		// Counted with the bucket denials: a caller holding every mint slot
		// drains the endpoint as surely as one spending every token.
		s.rlm.RecordDenied("attestation_nonce")
		setRateLimitHeaders(w, time.Second, 0)
		writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error",
			"attestation_rate_limited",
			"too many challenged attestations in progress; retry after Retry-After seconds")
	case errors.Is(err, tee.ErrNonceUnsupported):
		writeOpenAIError(w, http.StatusNotImplemented, "invalid_request_error",
			"nonce_unsupported",
			"this node's attestation provider cannot answer a freshness challenge")
	default:
		// The nonce is NOT logged. It is caller-chosen and unauthenticated,
		// so it is a value an attacker controls landing in the operator's
		// log sink; the failure is diagnosable without it. A caller hanging
		// up mid-mint is not a node failure, and any caller could otherwise
		// buy a WARN per request.
		if errors.Is(err, context.Canceled) {
			s.log.Debug("challenged attestation mint abandoned by the caller")
		} else {
			s.log.Warn("challenged attestation mint failed",
				slog.String("mode", s.tee.Mode()), slog.Any("err", err))
		}
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error",
			"attestation_unavailable",
			"this node could not mint attestation evidence for that challenge")
	}
}

// parseNonce accepts exactly 32 bytes of hex, the one form both the
// attestation and the details routes take. A longer value would have to be
// truncated for the attestation, and the caller would verify a commitment to a
// prefix of its nonce without noticing. All zero is refused because
// attest.AuxBinding hashes it the same as no nonce.
func parseNonce(raw string) (*[32]byte, error) {
	b, err := hex.DecodeString(raw)
	if err != nil {
		return nil, errors.New("nonce must be hex")
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("nonce must be 32 bytes (64 hex characters), got %d", len(b))
	}
	var n [32]byte
	copy(n[:], b)
	if n == ([32]byte{}) {
		return nil, errors.New("nonce must not be all zero — that value hashes " +
			"identically to no challenge at all, so it would prove nothing")
	}
	return &n, nil
}
