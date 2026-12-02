/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/tee"
)

// noncingProvider is a Provider that also answers challenges (StubProvider
// does not). It records every mint, challenged or not, so a test can check
// that an unchallenged GET is served from cache.
type noncingProvider struct {
	mints  []string // hex of each nonce, "" for an unnonced mint
	failed bool
	// failErr, when set, replaces the error a failed mint returns.
	failErr error
}

func (p *noncingProvider) Mode() string     { return "dstack-tdx" }
func (p *noncingProvider) BoundKey() string { return "age1test" }

func (p *noncingProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return p.mint("")
}

func (p *noncingProvider) RefreshWithNonce(_ context.Context, n *[32]byte) (inject.TEEEvidenceBundle, error) {
	return p.mint(hex.EncodeToString(n[:]))
}

func (p *noncingProvider) mint(nonce string) (inject.TEEEvidenceBundle, error) {
	p.mints = append(p.mints, nonce)
	if p.failed {
		if p.failErr != nil {
			return inject.TEEEvidenceBundle{}, p.failErr
		}
		return inject.TEEEvidenceBundle{}, context.DeadlineExceeded
	}
	return inject.TEEEvidenceBundle{
		Mode:           "dstack-tdx",
		NodePubkey:     "age1test",
		OperatorID:     7,
		Nonce:          nonce,
		GeneratedAt:    time.Now().UTC(),
		RefreshSeconds: 60,
	}, nil
}

func noncingServer(t *testing.T, p *noncingProvider, lim ratelimit.Limiter) *Server {
	t.Helper()
	r := tee.NewRefresher(p, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	srv, _ := newServerWithTEELimiter(t, r, lim)
	return srv
}

func getAttestation(t *testing.T, srv *Server, query string) *httptest.ResponseRecorder {
	t.Helper()
	return getAttestationFrom(t, srv, query, "")
}

func getAttestationFrom(t *testing.T, srv *Server, query, remoteAddr string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/zs/attestation"+query, nil)
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w
}

const testNonceHex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"

// A challenged mint must not reach the cached bundle, which every
// unchallenged caller receives and which is persisted to disk. Checked
// before and after the challenge, so a cache that was already wrong cannot
// pass by accident.
func TestAttestationNonce_DoesNotPolluteTheSharedBundle(t *testing.T) {
	p := &noncingProvider{}
	srv := noncingServer(t, p, nil)

	before := getAttestation(t, srv, "")
	if before.Code != http.StatusOK {
		t.Fatalf("plain attestation: status = %d, body = %s", before.Code, before.Body.String())
	}

	challenged := getAttestation(t, srv, "?nonce="+testNonceHex)
	if challenged.Code != http.StatusOK {
		t.Fatalf("challenged attestation: status = %d, body = %s", challenged.Code, challenged.Body.String())
	}
	var got inject.TEEEvidenceBundle
	if err := json.Unmarshal(challenged.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode challenged bundle: %v", err)
	}
	if got.Nonce != testNonceHex {
		t.Errorf("challenged bundle echoed nonce %q, want %q; the challenger's "+
			"VerifyAux refuses a bundle whose echo differs from its nonce",
			got.Nonce, testNonceHex)
	}

	after := getAttestation(t, srv, "")
	var plain inject.TEEEvidenceBundle
	if err := json.Unmarshal(after.Body.Bytes(), &plain); err != nil {
		t.Fatalf("decode plain bundle: %v", err)
	}
	if plain.Nonce != "" {
		t.Fatalf("the challenged mint reached the shared cache (nonce %q)", plain.Nonce)
	}
	// And the plain path served the cache rather than re-minting, which is what
	// keeps a challenge from adding churn to the refresh loop.
	if want := []string{"", testNonceHex}; !equalStrings(p.mints, want) {
		t.Errorf("mints = %v, want %v — an unchallenged GET must be served from cache", p.mints, want)
	}
}

// Every malformed challenge gets a 400, never the cached bundle; a caller
// that skipped the nonce-echo check would otherwise take the cached bundle
// for an answer.
func TestAttestationNonce_RefusesRatherThanDowngrades(t *testing.T) {
	cases := []struct {
		name  string
		query string
	}{
		{"not hex", "?nonce=zzzz"},
		{"too short", "?nonce=" + hex.EncodeToString(make([]byte, 16))},
		// A longer value would have to be truncated, and the caller would
		// verify a commitment to a prefix of its nonce.
		{"too long", "?nonce=" + testNonceHex + "00"},
		// Hashes the same as no nonce.
		{"all zero", "?nonce=" + hex.EncodeToString(make([]byte, 32))},
		// An empty value used to fall through to the cached bundle.
		{"empty", "?nonce="},
		// Which one the caller meant is unknowable.
		{"repeated", "?nonce=" + testNonceHex + "&nonce=" + testNonceHex},
		// r.URL.Query() drops pairs it cannot parse, so these reached the
		// cached bundle.
		{"semicolon in the query", "?nonce=" + testNonceHex + ";x"},
		{"bad escape", "?nonce=%zz"},
		// The key is escaped, so the raw query never spells "nonce" and the
		// parsed one has dropped the pair.
		{"escaped key, bad value", "?%6eonce=%zz"},
		{"escaped key, semicolon", "?n%6Fnce=" + testNonceHex + ";x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &noncingProvider{}
			srv := noncingServer(t, p, nil)
			w := getAttestation(t, srv, c.query)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400; body = %s", w.Code, w.Body.String())
			}
			if !strings.Contains(w.Body.String(), `"invalid_nonce"`) {
				t.Errorf("body = %s, want code invalid_nonce", w.Body.String())
			}
			if len(p.mints) != 1 {
				t.Errorf("mints = %v; a malformed challenge must not reach the guest agent", p.mints)
			}
		})
	}
}

// A failed challenged mint is a 503, not the cached bundle.
func TestAttestationNonce_MintFailureRefuses(t *testing.T) {
	p := &noncingProvider{}
	srv := noncingServer(t, p, nil)
	p.failed = true

	// More failures than there are slots: a failed mint must give its slot
	// back, or the challenge after the cap reads 429 instead of 503.
	for i := range tee.MaxNonceMints + 1 {
		w := getAttestation(t, srv, "?nonce="+testNonceHex)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("challenge %d: status = %d, want 503; body = %s", i, w.Code, w.Body.String())
		}
		if !strings.Contains(w.Body.String(), `"attestation_unavailable"`) {
			t.Errorf("body = %s, want attestation_unavailable", w.Body.String())
		}
		if strings.Contains(w.Body.String(), `"node_pubkey"`) {
			t.Errorf("a failed challenge returned a bundle: %s", w.Body.String())
		}
	}
}

// The attestation_nonce denial series exists at zero from boot, so a dashboard
// shows a flat line rather than a gap until the first denial. Read through
// Gather, not WithLabelValues, which would create the series itself.
func TestRateLimitMetrics_AttestationNonceSeriesFromBoot(t *testing.T) {
	reg := prometheus.NewRegistry()
	newRateLimitMetrics(reg)
	families, err := reg.Gather()
	if err != nil {
		t.Fatalf("Gather: %v", err)
	}
	for _, f := range families {
		if f.GetName() != "zs_ratelimit_denied_total" {
			continue
		}
		for _, m := range f.GetMetric() {
			for _, l := range m.GetLabel() {
				if l.GetName() == "bucket" && l.GetValue() == "attestation_nonce" {
					if v := m.GetCounter().GetValue(); v != 0 {
						t.Errorf("attestation_nonce series = %v at boot, want 0", v)
					}
					return
				}
			}
		}
	}
	t.Error("no zs_ratelimit_denied_total{bucket=\"attestation_nonce\"} series at boot")
}

// A caller hanging up mid-mint is not a node failure, so it must not log a
// WARN: any caller could otherwise buy one per request. Every other mint
// failure is logged once at WARN.
func TestAttestationNonce_CallerHangUpIsNotAWarning(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantWarns int
	}{
		{"caller hung up", fmt.Errorf("mint: %w", context.Canceled), 0},
		{"mint failed", errors.New("agent unreachable"), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &noncingProvider{}
			srv := noncingServer(t, p, nil)
			p.failed, p.failErr = true, tc.err
			var buf bytes.Buffer
			srv.log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

			w := getAttestation(t, srv, "?nonce="+testNonceHex)
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), `"attestation_unavailable"`) {
				t.Fatalf("status = %d, body = %s; want 503 attestation_unavailable", w.Code, w.Body.String())
			}
			if got := strings.Count(buf.String(), "level=WARN"); got != tc.wantWarns {
				t.Errorf("WARN lines = %d, want %d; log:\n%s", got, tc.wantWarns, buf.String())
			}
		})
	}
}

// blockingProvider holds every challenged mint until release is closed, so
// a test can fill tee.MaxNonceMints.
type blockingProvider struct {
	started chan struct{}
	release chan struct{}
}

func (p *blockingProvider) Mode() string     { return "dstack-tdx" }
func (p *blockingProvider) BoundKey() string { return "age1test" }
func (p *blockingProvider) Refresh(context.Context) (inject.TEEEvidenceBundle, error) {
	return inject.TEEEvidenceBundle{Mode: "dstack-tdx", NodePubkey: "age1test", GeneratedAt: time.Now().UTC()}, nil
}
func (p *blockingProvider) RefreshWithNonce(_ context.Context, n *[32]byte) (inject.TEEEvidenceBundle, error) {
	p.started <- struct{}{}
	<-p.release
	return inject.TEEEvidenceBundle{Mode: "dstack-tdx", Nonce: hex.EncodeToString(n[:])}, nil
}

// TestAttestationNonce_CapsConcurrentMints pins tee.MaxNonceMints: with that
// many mints in progress, another challenge is refused at once rather than
// queued against the guest agent.
func TestAttestationNonce_CapsConcurrentMints(t *testing.T) {
	p := &blockingProvider{started: make(chan struct{}), release: make(chan struct{})}
	r := tee.NewRefresher(p, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	srv, _ := newServerWithTEE(t, r)

	done := make(chan int, tee.MaxNonceMints)
	for range tee.MaxNonceMints {
		go func() { done <- getAttestation(t, srv, "?nonce="+testNonceHex).Code }()
		<-p.started
	}
	w := getAttestation(t, srv, "?nonce="+testNonceHex)
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), `"attestation_rate_limited"`) {
		t.Errorf("challenge over the cap: status = %d, body = %s; want 429 attestation_rate_limited",
			w.Code, w.Body.String())
	}
	if got := w.Header().Get("Retry-After"); got != "1" {
		t.Errorf("Retry-After = %q, want 1: a 429 without it leaves the caller guessing", got)
	}
	if got := denialCount(t, srv, "attestation_nonce"); got != 1 {
		t.Errorf("zs_ratelimit_denied_total{bucket=attestation_nonce} = %v, want 1: "+
			"a caller holding every mint slot must show on /metrics", got)
	}
	close(p.release)
	for range tee.MaxNonceMints {
		if code := <-done; code != http.StatusOK {
			t.Errorf("an in-flight challenge finished with %d", code)
		}
	}

	// The slots come back once the mints finish.
	go func() { <-p.started }()
	if w := getAttestation(t, srv, "?nonce="+testNonceHex); w.Code != http.StatusOK {
		t.Errorf("challenge after the mints drained: status = %d, body = %s; want 200",
			w.Code, w.Body.String())
	}
}

// A challenge refused for being over the concurrency cap must not spend the
// node-wide rate-limit token: with burst 1, the next challenge after the
// cap clears still succeeds.
func TestAttestationNonce_BusyDoesNotSpendTheToken(t *testing.T) {
	lim, err := ratelimit.NewLocal(context.Background(),
		map[string]ratelimit.Policy{"attestation_nonce": {RPS: 0.001, Burst: tee.MaxNonceMints + 1}},
		ratelimit.LocalConfig{IdleEviction: time.Minute, MaxKeys: 10})
	if err != nil {
		t.Fatalf("limiter: %v", err)
	}
	t.Cleanup(lim.Close)
	p := &blockingProvider{started: make(chan struct{}), release: make(chan struct{})}
	r := tee.NewRefresher(p, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	srv, _ := newServerWithTEE(t, r)
	srv.limiter = lim

	done := make(chan int, tee.MaxNonceMints)
	for range tee.MaxNonceMints {
		go func() { done <- getAttestation(t, srv, "?nonce="+testNonceHex).Code }()
		<-p.started
	}
	for range 3 {
		if w := getAttestation(t, srv, "?nonce="+testNonceHex); w.Code != http.StatusTooManyRequests {
			t.Fatalf("challenge over the cap: status = %d, want 429", w.Code)
		}
	}
	close(p.release)
	for range tee.MaxNonceMints {
		<-done
	}
	go func() { <-p.started }()
	if w := getAttestation(t, srv, "?nonce="+testNonceHex); w.Code != http.StatusOK {
		t.Errorf("the busy refusals spent the rate-limit token: status = %d, body = %s",
			w.Code, w.Body.String())
	}
}

// A provider that cannot mint on demand says so rather than serving the cache.
// StubProvider is the real instance: it mints synthetic evidence, where a
// challenge would prove the liveness of nothing.
func TestAttestationNonce_UnsupportedProviderRefuses(t *testing.T) {
	provider := tee.NewStubProvider(fixedKey("age1abc"), 7, time.Minute)
	r := tee.NewRefresher(provider, time.Minute, "", quietServerLogger())
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatalf("warm up: %v", err)
	}
	srv, _ := newServerWithTEE(t, r)

	w := getAttestation(t, srv, "?nonce="+testNonceHex)
	if w.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501; body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"nonce_unsupported"`) {
		t.Errorf("body = %s, want nonce_unsupported", w.Body.String())
	}
}

// Each challenge mints a quote, so challenges are rate limited. Asserted
// after the burst is spent, so a limiter that allows everything fails. The
// second request comes from a different address, so a per-IP bucket fails
// too: the bucket must be node-wide, since callers arrive through relays.
func TestAttestationNonce_IsRateLimited(t *testing.T) {
	lim, err := ratelimit.NewLocal(context.Background(),
		map[string]ratelimit.Policy{"attestation_nonce": {RPS: 1, Burst: 1}},
		ratelimit.LocalConfig{IdleEviction: time.Minute, MaxKeys: 10})
	if err != nil {
		t.Fatalf("limiter: %v", err)
	}
	defer lim.Close()

	p := &noncingProvider{}
	srv := noncingServer(t, p, lim)

	if w := getAttestationFrom(t, srv, "?nonce="+testNonceHex, "192.0.2.1:1234"); w.Code != http.StatusOK {
		t.Fatalf("first challenge: status = %d, body = %s", w.Code, w.Body.String())
	}
	w := getAttestationFrom(t, srv, "?nonce="+testNonceHex, "198.51.100.7:1234")
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("second challenge from another address: status = %d, want 429; body = %s",
			w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"attestation_rate_limited"`) {
		t.Errorf("body = %s, want attestation_rate_limited", w.Body.String())
	}
	if w.Header().Get("Retry-After") == "" {
		t.Error("429 has no Retry-After header")
	}
	if got := denialCount(t, srv, "attestation_nonce"); got != 1 {
		t.Errorf("zs_ratelimit_denied_total{bucket=attestation_nonce} = %v, want 1", got)
	}

	// The unchallenged path stays open, so spending the budget denies other
	// callers only the freshness challenge, never attestation.
	if plain := getAttestation(t, srv, ""); plain.Code != http.StatusOK {
		t.Errorf("the plain bundle was collateral damage of the nonce budget: status = %d, body = %s",
			plain.Code, plain.Body.String())
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
