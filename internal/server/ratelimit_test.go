/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/ratelimit"
)

// denialCount reads the current value of the
// zs_ratelimit_denied_total counter for the given bucket. Same-
// package access to Server.rlm keeps the test free of /metrics
// scraping.
func denialCount(t *testing.T, srv *Server, bucket string) float64 {
	t.Helper()
	return testutil.ToFloat64(srv.rlm.denied.WithLabelValues(bucket))
}

// newReserveServerWithLimiter wires a Server like newReserveServer
// but with a rate limiter constructed from the supplied policies. The
// returned cleanup must be called via t.Cleanup so the limiter's
// janitor goroutine drains.
func newReserveServerWithLimiter(t *testing.T, maxActive int, policies map[string]ratelimit.Policy) (_ *Server, signingPub ed25519.PublicKey, operatorID uint64) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	signingAddr, pub, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ownerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	operatorID = 7
	cfg := &config.Config{
		Zs: config.HayaiConfig{
			OperatorID:       operatorID,
			OwnerAddr:        ownerAddr,
			SigningAddr:      signingAddr,
			MaxActiveTickets: maxActive,
			TicketTTL:        30 * time.Second,
			Models: map[string]config.ModelConfig{
				"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	lim, err := ratelimit.NewLocal(ctx, policies, ratelimit.LocalConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lim.Close)
	srv := NewWithOptions(cfg, log, &fakeProvider{}, ks, Options{
		Oracle:     newFakeOracle(testAlgoUSD),
		Limiter:    lim,
		Ephemeral:  newSealOnlyEphemeral(id),
		Deployment: testDeployment(t, 1),
	})
	return srv, pub, operatorID
}

// reserveRequestWithIP serves /v1/zs/reserve with the given
// RemoteAddr so the per-IP middleware sees the requested client IP.
// httptest.NewRecorder doesn't set RemoteAddr by itself, so each call
// site has to plumb it explicitly.
func reserveRequestWithIP(t *testing.T, srv *Server, body any, ip string) *httptest.ResponseRecorder {
	t.Helper()
	if rr, ok := body.(ticket.ReserveRequest); ok {
		if rr.ProxyRecipient == "" {
			idn, err := age.GenerateX25519Identity()
			if err != nil {
				t.Fatal(err)
			}
			rr.ProxyRecipient = idn.Recipient().String()
		}
		if rr.Deployment.IsZero() && rr.PayerSig == "" {
			rr.Deployment = srv.deployment
		}
		body = rr
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := wire.SealReserveRequest(b, nodeSealRecipient(srv))
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/v1/zs/reserve", bytes.NewReader(sealed))
	req.Header.Set("Content-Type", wire.SealedReserveContentType)
	req.RemoteAddr = ip
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

func TestRateLimit_PerIP_ReserveDenies(t *testing.T) {
	t.Parallel()
	// Burst 1, 0.001 RPS — practically refills only after the test
	// has long finished, so the second hit is denied deterministically.
	policies := map[string]ratelimit.Policy{
		"reserve_per_ip": {RPS: 0.001, Burst: 1},
	}
	srv, _, _ := newReserveServerWithLimiter(t, 4, policies)

	body := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
	}

	// First hit from this IP — admitted.
	rec := reserveRequestWithIP(t, srv, body, "192.0.2.10:443")
	if rec.Code != http.StatusOK {
		t.Fatalf("first call status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Second hit from same IP — rate-limited.
	rec = reserveRequestWithIP(t, srv, body, "192.0.2.10:443")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second call status = %d; want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got == "" {
		t.Errorf("Retry-After missing on 429")
	} else if n, err := strconv.Atoi(got); err != nil || n < 1 {
		t.Errorf("Retry-After = %q (parsed %d); want >=1", got, n)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte(`"code":"rate_limited"`)) {
		t.Errorf("body missing rate_limited code: %s", rec.Body.String())
	}
	if got := rec.Header().Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q; want %q", got, "1")
	}

	// Different IP — admitted (per-IP buckets are independent).
	rec = reserveRequestWithIP(t, srv, body, "192.0.2.11:443")
	if rec.Code != http.StatusOK {
		t.Errorf("different-IP call status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Denial counter reflects the one 429 we just observed.
	if got := denialCount(t, srv, "reserve_per_ip"); got != 1 {
		t.Errorf("zs_ratelimit_denied_total{bucket=reserve_per_ip} = %v; want 1", got)
	}
}

func TestRateLimit_PerAccount_ReserveDenies(t *testing.T) {
	t.Parallel()
	// Per-IP loose, per-account tight — verifies that the per-account
	// inline check fires even when each request comes from a fresh
	// IP. Account is the PayerAddr.
	policies := map[string]ratelimit.Policy{
		"reserve_per_ip":      {RPS: 100, Burst: 100},
		"reserve_per_account": {RPS: 0.001, Burst: 1},
	}
	srv, _, _ := newReserveServerWithLimiter(t, 4, policies)

	payerAddr, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	body := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		PayerAddr:      payerAddr,
	}

	rec := reserveRequestWithIP(t, srv, body, "192.0.2.10:443")
	if rec.Code != http.StatusOK {
		t.Fatalf("first call (same account) status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Second call, different IP, same PayerAddr — per-account bucket
	// is now empty for this address, so we should be denied.
	rec = reserveRequestWithIP(t, srv, body, "192.0.2.99:443")
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second call (same account, different IP) status = %d, body = %s; want 429",
			rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-RateLimit-Limit"); got != "1" {
		t.Errorf("X-RateLimit-Limit = %q; want %q", got, "1")
	}
	if got := denialCount(t, srv, "reserve_per_account"); got != 1 {
		t.Errorf("zs_ratelimit_denied_total{bucket=reserve_per_account} = %v; want 1", got)
	}

	// A different PayerAddr from any IP should still be admitted.
	otherPayer, _, _, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	body2 := body
	body2.PayerAddr = otherPayer
	rec = reserveRequestWithIP(t, srv, body2, "192.0.2.99:443")
	if rec.Code != http.StatusOK {
		t.Errorf("different-account call status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestRateLimit_PerAccount_SkippedWhenNoPayerAddr(t *testing.T) {
	t.Parallel()
	// Tight per-account bucket but PayerAddr is empty (ticket-only
	// admission, no escrow). The per-account check must be skipped;
	// only per-IP applies.
	policies := map[string]ratelimit.Policy{
		"reserve_per_ip":      {RPS: 100, Burst: 100},
		"reserve_per_account": {RPS: 0.001, Burst: 1},
	}
	// max-active high so we don't accidentally trip the unrelated
	// ticket-store cap during this loop.
	srv, _, _ := newReserveServerWithLimiter(t, 32, policies)

	body := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		// PayerAddr left empty — escrow is nil in this test setup.
	}
	for i := 0; i < 5; i++ {
		rec := reserveRequestWithIP(t, srv, body, "192.0.2.10:443")
		if rec.Code != http.StatusOK {
			t.Fatalf("hit %d status = %d, body = %s; want 200", i, rec.Code, rec.Body.String())
		}
	}
}

func TestRateLimit_HealthzExempt(t *testing.T) {
	t.Parallel()
	// Even with reserve_per_ip and discovery_per_ip set tight, /healthz
	// must pass through unlimited — k8s liveness probes from one IP at
	// 1Hz would otherwise trip it.
	policies := map[string]ratelimit.Policy{
		"reserve_per_ip":   {RPS: 0.001, Burst: 1},
		"discovery_per_ip": {RPS: 0.001, Burst: 1},
	}
	srv, _, _ := newReserveServerWithLimiter(t, 4, policies)

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = "192.0.2.10:443"
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("/healthz hit %d status = %d", i, w.Code)
		}
	}
}

func TestRateLimit_NilLimiterPassThrough(t *testing.T) {
	t.Parallel()
	// Server constructed without a limiter — the existing test
	// helpers (newReserveServer) take this path. Repeated reserves
	// from the same IP must still all admit (the only cap is
	// MaxActiveTickets, which we set high here).
	srv, _, _ := newReserveServer(t, 32)
	body := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
	}
	for i := 0; i < 5; i++ {
		rec := reserveRequestWithIP(t, srv, body, "192.0.2.10:443")
		if rec.Code != http.StatusOK {
			t.Fatalf("hit %d status = %d", i, rec.Code)
		}
	}
}

// TestRateLimit_LLMPath_PerIP_DeniesBeforeAdmission proves the per-IP
// middleware on /v1/chat/completions short-circuits before any
// envelope/admission work — i.e. a 429 fires without consuming any
// ticket. We don't need a valid envelope to assert this, since the
// middleware runs before the body is read.
func TestRateLimit_LLMPath_PerIP_DeniesBeforeAdmission(t *testing.T) {
	t.Parallel()
	policies := map[string]ratelimit.Policy{
		"llm_per_ip": {RPS: 0.001, Burst: 1},
	}
	srv, _, _ := newReserveServerWithLimiter(t, 4, policies)

	post := func() *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader([]byte("{}")))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "192.0.2.10:443"
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, req)
		return w
	}
	// First hit: bucket admits at the middleware layer; the inner
	// handler then rejects (bad envelope etc.) — we don't care
	// about that status, only that it isn't 429.
	rec := post()
	if rec.Code == http.StatusTooManyRequests {
		t.Fatalf("first call already 429; want middleware to admit first call")
	}
	// Second hit from same IP: middleware denies.
	rec = post()
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second call status = %d; want 429", rec.Code)
	}
	if got := rec.Header().Get("Retry-After"); got == "" {
		t.Errorf("Retry-After missing on 429")
	}
}
