/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/tee"
)

// newServerWithTEE wires a server with the given (optional) tee
// refresher. Mirrors newTestServer but exposes the TEE Options field.
// pubkey, when non-empty, overrides the auto-generated identity's
// recipient string — useful for asserting bundle.NodePubkey.
// fixedKey builds the boundKey getter tee.NewStubProvider now takes —
// evidence binds the node's rotating ephemeral recipient, and these
// tests pin it to a constant.
func fixedKey(s string) func() string { return func() string { return s } }

func newServerWithTEE(t *testing.T, refresher *tee.Refresher) (*Server, *age.X25519Identity) {
	return newServerWithTEELimiter(t, refresher, nil)
}

// newServerWithTEELimiter is newServerWithTEE with the rate limiter exposed.
// A nil limiter is permissive (ratelimit.Allow tolerates it), which is what
// every test that is not about the budget wants.
func newServerWithTEELimiter(t *testing.T, refresher *tee.Refresher, lim ratelimit.Limiter) (*Server, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatalf("gen identity: %v", err)
	}
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID: 7,
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	emptyKS, _ := keystore.New(context.Background())
	srv := NewWithOptions(cfg, log, &fakeProvider{}, emptyKS, Options{TEE: refresher, Limiter: lim})
	return srv, id
}

func TestAttestation_DisabledReturns404(t *testing.T) {
	srv, _ := newServerWithTEE(t, nil)

	req := httptest.NewRequest(http.MethodGet, "/v1/zs/attestation", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"attestation_disabled"`) {
		t.Errorf("expected attestation_disabled error code; got %s", w.Body.String())
	}
}

func TestAttestation_ColdStartReturns503Unavailable(t *testing.T) {
	// A refresher exists but has never successfully minted a bundle.
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := tee.NewRefresher(provider, time.Minute, "", quietServerLogger())
	// Deliberately do NOT WarmUp.

	srv, _ := newServerWithTEE(t, r)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/attestation", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"attestation_unavailable"`) {
		t.Errorf("expected attestation_unavailable error code; got %s", w.Body.String())
	}
}

func TestAttestation_FreshReturns200(t *testing.T) {
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := tee.NewRefresher(provider, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}

	srv, _ := newServerWithTEE(t, r)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/attestation", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if got, want := w.Header().Get("Content-Type"), inject.AttestationContentType; got != want {
		t.Errorf("Content-Type = %q, want %q", got, want)
	}
	var bundle inject.TEEEvidenceBundle
	if err := json.Unmarshal(w.Body.Bytes(), &bundle); err != nil {
		t.Fatalf("unmarshal: %v\nbody: %s", err, w.Body.String())
	}
	if bundle.Mode != config.TEEModeStub {
		t.Errorf("Mode = %q, want stub", bundle.Mode)
	}
	if !bundle.Stub {
		t.Errorf("Stub flag should be set on stub-mode bundle")
	}
	if bundle.NodePubkey != "age1abc" {
		t.Errorf("NodePubkey = %q, want age1abc", bundle.NodePubkey)
	}
	if bundle.OperatorID != 7 {
		t.Errorf("OperatorID = %d, want 7", bundle.OperatorID)
	}
	if bundle.ReportData == "" {
		t.Errorf("ReportData should be populated")
	}
}

func TestAttestation_StaleReturns503Stale(t *testing.T) {
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, 100*time.Millisecond)
	r := tee.NewRefresher(provider, 100*time.Millisecond, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}
	// Forcibly age the bundle past 2× interval.
	r.OverrideGeneratedAtForTest(time.Now().Add(-300 * time.Millisecond))

	srv, _ := newServerWithTEE(t, r)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/attestation", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"stale_attestation"`) {
		t.Errorf("expected stale_attestation error code; got %s", w.Body.String())
	}
}

func TestDetails_TEEAdvertisedWhenEnabled(t *testing.T) {
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := tee.NewRefresher(provider, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warmup: %v", err)
	}

	srv, _ := newServerWithTEE(t, r)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var details inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &details); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if details.TEE == nil {
		t.Fatalf("expected TEE advertisement, got nil; body = %s", w.Body.String())
	}
	if details.TEE.Mode != config.TEEModeStub {
		t.Errorf("TEE.Mode = %q, want stub", details.TEE.Mode)
	}
	if details.TEE.EvidenceURL != AttestationEvidenceURL {
		t.Errorf("TEE.EvidenceURL = %q, want %q", details.TEE.EvidenceURL, AttestationEvidenceURL)
	}
	if details.TEE.AttestedAt.IsZero() {
		t.Errorf("TEE.AttestedAt should be populated after WarmUp")
	}
}

func TestDetails_TEEOmittedWhenDisabled(t *testing.T) {
	srv, _ := newServerWithTEE(t, nil)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), `"tee"`) {
		t.Errorf("non-TEE details emitted tee field: %s", w.Body.String())
	}
	var details inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &details); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if details.TEE != nil {
		t.Errorf("TEE should be nil when disabled, got %+v", details.TEE)
	}
}

func TestDetails_TEEAttestedAtZeroWhenColdStart(t *testing.T) {
	// Refresher is wired in but no bundle yet — the advertisement still
	// goes out (so the proxy knows TEE is configured) but AttestedAt is
	// the zero value, which the proxy treats as stale.
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := tee.NewRefresher(provider, time.Minute, "", quietServerLogger())
	// No WarmUp.

	srv, _ := newServerWithTEE(t, r)
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil)
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)

	var details inject.OperatorDetails
	if err := json.Unmarshal(w.Body.Bytes(), &details); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if details.TEE == nil {
		t.Fatalf("TEE advertisement should still be present even before warmup")
	}
	if details.TEE.Mode != config.TEEModeStub {
		t.Errorf("TEE.Mode = %q, want stub", details.TEE.Mode)
	}
	if !details.TEE.AttestedAt.IsZero() {
		t.Errorf("AttestedAt should be zero when no bundle has been minted; got %v", details.TEE.AttestedAt)
	}
}

func quietServerLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}
