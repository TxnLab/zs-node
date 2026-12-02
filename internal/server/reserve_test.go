/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/oracle"
)

// fakeOracle implements oracle.Client for tests. Holds a fixed price;
// optionally errors so tests can drive the oracle_unavailable path.
type fakeOracle struct {
	price float64
	at    time.Time
	err   atomic.Value // error, or nil
	// calls counts Price reads, for a test that a request reads once.
	calls atomic.Int64
}

func newFakeOracle(price float64) *fakeOracle {
	return &fakeOracle{price: price, at: time.Now()}
}

func (f *fakeOracle) Price(_ context.Context) (float64, time.Time, error) {
	f.calls.Add(1)
	if v := f.err.Load(); v != nil {
		if e, ok := v.(error); ok && e != nil {
			// Mirror oracle.Cached.Price: ErrStale carries the
			// last-known value + timestamp (the cache was populated and
			// then drifted), so callers that ignore the error would see
			// a stale-but-non-zero price — the exact production hazard
			// reserve.go must guard against. ErrNotYetPopulated returns
			// the zero value, like a cache that has never warmed.
			if errors.Is(e, oracle.ErrStale) {
				return f.price, f.at, e
			}
			return 0, time.Time{}, e
		}
	}
	return f.price, f.at, nil
}

func (f *fakeOracle) setErr(err error) {
	if err == nil {
		f.err.Store((error)(nil))
		return
	}
	f.err.Store(err)
}

// Satisfy the Snapshot interface used by /v1/zs/details for
// stale-but-last-known reporting. Like oracle.Cached, a cache that never
// warmed keeps no quote.
func (f *fakeOracle) Snapshot() (float64, time.Time, bool) {
	if e, ok := f.err.Load().(error); ok && errors.Is(e, oracle.ErrNotYetPopulated) {
		return 0, time.Time{}, false
	}
	return f.price, f.at, true
}

// oracleUnused returns a fake oracle the test isn't expected to
// consult (for NewWithOptions where the server needs a non-nil Oracle
// but the test path shouldn't reach it). If reached, the test will
// fail because the stubbed err is a sentinel.
var _ oracle.Client = (*fakeOracle)(nil)

// Test pricing: USD/1M rates convert directly to microUSDC/1M
// (ceil(usd_per_1m * 1e6)). 0.1 USD/1M → 100_000 microUSDC/1M;
// 0.5 USD/1M → 500_000 microUSDC/1M. Use these everywhere instead of
// re-deriving in each test. The numeric microUSDC charges produced by
// the math are identical to the prior per-1K test rates (100 / 500
// microUSDC/1K) — `tokens * rate_per_1m / 1_000_000` collapses to the
// same integer charges, just rebased onto realistic provider-style
// per-million pricing. testAlgoUSD is retained for the oracle fake;
// it no longer participates in inference pricing but the reserve
// handler still reads the oracle so it can echo algo_usd_price for
// ALGO-fee USD display on the client side.
const (
	testInputRateUSDPer1M    = 0.1
	testOutputRateUSDPer1M   = 0.5
	testAlgoUSD              = 1.0
	testInputRateMicroPer1M  = 100_000
	testOutputRateMicroPer1M = 500_000
)

// newReserveServer returns a server configured with ticket-gated admission
// turned on, the given max-active-tickets cap, and a fixed fake model in
// the pricing table.
func newReserveServer(t *testing.T, maxActive int) (_ *Server, signingPub ed25519.PublicKey, operatorID uint64) {
	t.Helper()
	s, pub, opID, _ := newReserveServerWithOracle(t, maxActive, newFakeOracle(testAlgoUSD))
	return s, pub, opID
}

// newReserveServerWithOracle is the same as newReserveServer but lets
// the test inject a fake oracle (for oracle-unavailable tests etc.).
func newReserveServerWithOracle(t *testing.T, maxActive int, fo *fakeOracle) (_ *Server, signingPub ed25519.PublicKey, operatorID uint64, oracleRef *fakeOracle) {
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
			// Mirror config.defaults(): the token component of the
			// per-request minimum charge is on at 1000 tokens, the
			// µALGO component is off. Tests that need otherwise set
			// s.cfg.Hayai.MinCharge.* themselves.
			MinCharge: config.MinChargeConfig{OutputTokens: 1000},
		},
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ks := testKeystoreFromPrivKey(t, priv)
	return NewWithOptions(cfg, log, &fakeProvider{}, ks, Options{Oracle: fo, Ephemeral: newSealOnlyEphemeral(id), Deployment: testDeployment(t, 1)}), pub, operatorID, fo
}

// setContext layers a ModelContextConfig onto an existing Models entry
// without clobbering its pricing — the common pattern in
// reserve-ceiling tests, where newReserveServer has already seeded
// Models["gpt-test"] with pricing and the test just wants to add a
// per-model context cap on top.
func setContext(s *Server, model string, c config.ModelContextConfig) {
	entry := s.cfg.Zs.Models[model]
	entry.Context = &c
	s.cfg.Zs.Models[model] = entry
}

// setPricing is the pricing counterpart to setContext — drops in a
// ModelPricing entry on the named model, creating the Models[model]
// entry if it didn't exist. Lets tests express "this model is now
// servable at these rates" in one line without the bare-block pattern.
func setPricing(s *Server, model string, p config.ModelPricing) {
	entry := s.cfg.Zs.Models[model]
	entry.Pricing = &p
	s.cfg.Zs.Models[model] = entry
}

// postReserve marshals body, ensures a ProxyRecipient is set on
// ReserveRequest bodies (the node requires one — tests that aren't
// exercising the missing-recipient path shouldn't have to wire a
// fresh age identity), seals it to the node's identity, and POSTs to
// /v1/zs/reserve. As of protocol 3.0 the reserve body rides the wire
// age-sealed (SealedReserveContentType), so the helper mirrors what the
// proxy/client do. An unsigned ReserveRequest naming no deployment names the
// node's, as every payer does; a signed one must carry it when signed, and a
// test of the unbound refusal posts through postReserveRaw.
func postReserve(t *testing.T, s *Server, body any) *httptest.ResponseRecorder {
	t.Helper()
	if rr, ok := body.(ticket.ReserveRequest); ok {
		if rr.ProxyRecipient == "" {
			rr.ProxyRecipient = testProxyIdentity().Recipient().String()
		}
		if rr.Deployment.IsZero() && rr.PayerSig == "" {
			rr.Deployment = s.deployment
		}
		body = rr
	}
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return postReserveRaw(t, s, b)
}

// testProxyIdentity is the ephemeral age identity postReserve declares as
// proxy_recipient when a test doesn't supply one. Fixed for the package so
// decodeReserve can open the sealed 200 response the node seals back to it.
var testProxyIdentity = sync.OnceValue(func() *age.X25519Identity {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		panic(err)
	}
	return id
})

// decodeReserve opens a sealed 200 reserve response sealed to testProxyIdentity
// and unmarshals the inner ticket.ReserveResponse. Tests that set their own
// proxy_recipient use decodeReserveWith.
func decodeReserve(t *testing.T, rec *httptest.ResponseRecorder) ticket.ReserveResponse {
	t.Helper()
	return decodeReserveWith(t, rec, testProxyIdentity())
}

func decodeReserveWith(t *testing.T, rec *httptest.ResponseRecorder, id age.Identity) ticket.ReserveResponse {
	t.Helper()
	if got := rec.Header().Get("Content-Type"); got != wire.SealedReserveResponseContentType {
		t.Fatalf("reserve response content-type = %q, want %q", got, wire.SealedReserveResponseContentType)
	}
	plaintext, err := wire.OpenReserveResponse(rec.Body.Bytes(), id)
	if err != nil {
		t.Fatalf("open sealed reserve response: %v", err)
	}
	var resp ticket.ReserveResponse
	if err := json.Unmarshal(plaintext, &resp); err != nil {
		t.Fatalf("parse reserve response: %v", err)
	}
	return resp
}

// postReserveRaw seals raw inner-plaintext bytes to the node's identity
// and POSTs them as a SealedReserveEnvelope, without auto-injecting
// proxy_recipient. Used by tests that deliberately exercise validation of
// that field (or need to send a malformed inner body — the seal preserves
// the bytes so the node's post-decrypt parse/validation still runs on them).
func postReserveRaw(t *testing.T, s *Server, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	sealed, err := wire.SealReserveRequest(body, nodeSealRecipient(s))
	if err != nil {
		t.Fatal(err)
	}
	return postSealedReserve(t, s, sealed, wire.SealedReserveContentType)
}

// postSealedReserve POSTs already-sealed bytes with an explicit
// Content-Type — the low-level helper the sealed-transport tests use to
// drive the content-type guard and the envelope-open failure paths.
func postSealedReserve(t *testing.T, s *Server, sealed []byte, contentType string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/v1/zs/reserve", bytes.NewReader(sealed))
	req.Header.Set("Content-Type", contentType)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, req)
	return w
}

func TestReserve_HappyPath(t *testing.T) {
	s, pub, operatorID := newReserveServer(t, 4)
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		Stream:         false,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}

	resp := decodeReserve(t, rec)

	// Ticket must verify under the signing pubkey of this operator.
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}

	// Echoed shape fields.
	if resp.Ticket.Model != "gpt-test" {
		t.Errorf("model = %q", resp.Ticket.Model)
	}
	if resp.Ticket.InputCount != 100 {
		t.Errorf("input_tokens = %d", resp.Ticket.InputCount)
	}
	if resp.Ticket.MaxOutputCount != 50 {
		t.Errorf("max_output_tokens = %d", resp.Ticket.MaxOutputCount)
	}
	if resp.Ticket.InputRate != testInputRateMicroPer1M || resp.Ticket.OutputRate != testOutputRateMicroPer1M {
		t.Errorf("rates = (%d,%d), want (%d,%d)", resp.Ticket.InputRate, resp.Ticket.OutputRate,
			testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
	// Rate-based max_price = ceil(100 * 100_000 / 1_000_000) + ceil(50 * 500_000 / 1_000_000)
	//                      = ceil(10) + ceil(25) = 35 microUSDC (no output round-up).
	// min_price = max(token component, µALGO component) = max(ceil(1000 * 500_000 / 1M), 0) = 500
	//   (default min_charge.output_tokens = 1000; this fixture doesn't enable algo_txns).
	// max_price is bumped to cover the floor: max(35, 500) = 500.
	const wantMinPrice = 500
	if resp.Ticket.MinPrice != wantMinPrice {
		t.Errorf("min_price = %d, want %d", resp.Ticket.MinPrice, wantMinPrice)
	}
	if resp.Ticket.MaxPrice != wantMinPrice {
		t.Errorf("max_price = %d, want %d (rate-based 35 bumped to cover min_price)", resp.Ticket.MaxPrice, wantMinPrice)
	}
	if resp.Ticket.OperatorID != operatorID {
		t.Errorf("operator_id = %d, want %d", resp.Ticket.OperatorID, operatorID)
	}
	if resp.Ticket.ExpiresAt <= time.Now().Unix() {
		t.Errorf("expires_at should be in the future, got %d (now %d)", resp.Ticket.ExpiresAt, time.Now().Unix())
	}
	if resp.Ticket.CommitK == "" {
		t.Error("commit_k is empty")
	}

	// Reserve must have landed a slot — one active ticket.
	if got := s.tickets.Active(); got != 1 {
		t.Errorf("tickets.Active() = %d, want 1", got)
	}
}

// tierPricing is the long-context (surcharge) fixture shared by the tier reserve
// tests: base $0.1/$0.5, a threshold at 5000 input tokens, and high rates
// $0.2/$1.0 with a $0.15 high-tier cache-read discount (200000/1000000/150000
// microUSDC after conversion).
func tierPricing() config.ModelPricing {
	return config.ModelPricing{
		InputRate:  config.Rate(testInputRateUSDPer1M),  // 0.1 -> 100_000 micro
		OutputRate: config.Rate(testOutputRateUSDPer1M), // 0.5 -> 500_000 micro
		LongContext: &config.LongContextPricing{
			ThresholdTokens: 5000,
			InputRate:       config.Rate(0.2),  // 200_000 micro
			OutputRate:      config.Rate(1.0),  // 1_000_000 micro
			CacheReadRate:   config.Rate(0.15), // 150_000 micro
		},
	}
}

// TestReserve_LongContext_Tier2 pins the long-context surcharge end-to-end: a
// reserve whose input_count reaches the operator's threshold signs the HIGH rates
// onto the ticket at BOTH pinning sites (the client-visible signed ticket AND the
// store entry that drives settle billing) and sizes max_price on them.
func TestReserve_LongContext_Tier2(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	setPricing(s, "gpt-test", tierPricing())

	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 10_000, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}

	// Signed ticket (pinning site 2) carries the HIGH rates.
	if resp.Ticket.InputRate != 200_000 || resp.Ticket.OutputRate != 1_000_000 || resp.Ticket.CacheReadRate != 150_000 {
		t.Fatalf("tier-2 signed rates = (%d,%d,%d), want (200000,1000000,150000)",
			resp.Ticket.InputRate, resp.Ticket.OutputRate, resp.Ticket.CacheReadRate)
	}
	// max_price sized on the high rates: rateBased = ceil(10000*200000/1e6) +
	// ceil(50*1000000/1e6) = 2000 + 50 = 2050; base = max(2050, min_price) = 2050;
	// no fee here.
	if resp.Ticket.MaxPrice != 2050 {
		t.Errorf("max_price = %d, want 2050 (sized on the high tier)", resp.Ticket.MaxPrice)
	}
	// min_price is deliberately sized on the BASE rates even in the high tier: it
	// is a fixed-cost floor, not a per-token price, so the surcharge has nothing to
	// apply to — and keeping it base-sized is what stops a request the settle path
	// steps back down (settleTokenRates) from being floored at a tier-inflated
	// minimum. ceil(1000 * 500_000 / 1M) = 500, NOT the high tier's 1000.
	if resp.Ticket.MinPrice != 500 {
		t.Errorf("min_price = %d, want 500 (sized on the BASE output rate, not the high tier's 1000)",
			resp.Ticket.MinPrice)
	}

	// Store entry (pinning site 1, drives settle billing) also carries the high rates.
	stored, err := s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if stored.InputRate != 200_000 || stored.OutputRate != 1_000_000 || stored.CacheReadRate != 150_000 {
		t.Errorf("stored rates = (%d,%d,%d), want (200000,1000000,150000)",
			stored.InputRate, stored.OutputRate, stored.CacheReadRate)
	}
	// The BASE tier rides along so settleTokenRates can step this ticket back
	// down without re-reading config (see BaseTierRates). Every TestSettleTokenRates_*
	// case builds this struct by hand, so this is the only thing proving reserve
	// actually populates it — without it they'd all pass against a dead field.
	// Base is $0.1/$0.5 with an unset base cache_read collapsing to the base input.
	wantBase := BaseTierRates{
		ThresholdTokens: 5000,
		InputRate:       testInputRateMicroPer1M,
		OutputRate:      testOutputRateMicroPer1M,
		CacheReadRate:   testInputRateMicroPer1M,
	}
	if stored.BaseTier != wantBase {
		t.Errorf("stored base tier = %+v, want %+v", stored.BaseTier, wantBase)
	}
}

// TestReserve_LongContext_Tier1 pins that a sub-threshold reserve against the same
// tier-advertising operator keeps the BASE rates — the tier is decided by
// input_count, not merely by being configured.
func TestReserve_LongContext_Tier1(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	setPricing(s, "gpt-test", tierPricing())

	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1000, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	// Below the threshold: base rates. The unset base cache_read_rate resolves to
	// the base input rate.
	if resp.Ticket.InputRate != testInputRateMicroPer1M || resp.Ticket.OutputRate != testOutputRateMicroPer1M {
		t.Fatalf("tier-1 rates = (%d,%d), want (%d,%d)",
			resp.Ticket.InputRate, resp.Ticket.OutputRate, testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
	if resp.Ticket.CacheReadRate != testInputRateMicroPer1M {
		t.Errorf("tier-1 cache_read_rate = %d, want %d (unset base collapses to base input)",
			resp.Ticket.CacheReadRate, testInputRateMicroPer1M)
	}
}

func TestGrossUpForFee(t *testing.T) {
	const maxU64 = ^uint64(0)
	cases := []struct {
		name    string
		baseMax uint64
		feeBps  uint64
		want    uint64
		wantErr bool
	}{
		{"zero fee passes through", 500, 0, 500, false},
		{"zero base stays zero", 0, 1000, 0, false}, // free model
		{"10pct on 500", 500, 1000, 550, false},     // ceil(500*1000/10000) = 50
		{"10pct on $5", 5_000_000, 1000, 5_500_000, false},
		{"20pct cap on $5", 5_000_000, 2000, 6_000_000, false},
		{"ceil rounds up", 505, 1000, 556, false},    // ceil(505*1000/10000) = ceil(50.5) = 51
		{"overflow rejected", maxU64, 1000, 0, true}, // baseMax*feeBps overflows the product guard
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := grossUpForFee(tc.baseMax, tc.feeBps)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want error, got %d", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("grossUpForFee(%d, %d) = %d, want %d", tc.baseMax, tc.feeBps, got, tc.want)
			}
		})
	}
}

func TestReserve_CommitMatchesStoredKey(t *testing.T) {
	// Reserve returns commit_k = sha256(K). The K that lands in the ticket
	// store must be the exact preimage — this is the contract that lets the
	// proxy verify the operator used the pre-committed key to seal.
	s, _, _ := newReserveServer(t, 4)
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	resp := decodeReserve(t, rec)

	stored, err := s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(stored.Key[:])
	if base64.StdEncoding.EncodeToString(h[:]) != resp.Ticket.CommitK {
		t.Error("commit_k does not match sha256(stored K) — commitment is broken")
	}
}

func TestReserve_UnknownModel(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	req := ticket.ReserveRequest{Model: "nope", InputCount: 1, MaxOutputCount: 1}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unsupported_model") {
		t.Errorf("missing unsupported_model error code: %s", rec.Body.String())
	}
}

func TestReserve_DefaultPricing_AcceptsDiscoveredModel(t *testing.T) {
	// With default_pricing set and a model surfaced via provider discovery
	// but absent from model_pricing, the reserve should succeed using the
	// default rate.
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.DefaultPricing = &config.ModelPricing{
		InputRate:  config.Rate(testInputRateUSDPer1M),
		OutputRate: config.Rate(testOutputRateUSDPer1M),
	}
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"discovered-only-model": {},
	}

	req := ticket.ReserveRequest{Model: "discovered-only-model", InputCount: 1, MaxOutputCount: 1}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReserve_DefaultPricing_RejectsUndiscoveredModel(t *testing.T) {
	// A model neither listed in model_pricing nor surfaced by discovery
	// should still be rejected even when default_pricing is set — the
	// default doesn't open the model surface, it only prices what
	// discovery already exposes.
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.DefaultPricing = &config.ModelPricing{
		InputRate:  config.Rate(testInputRateUSDPer1M),
		OutputRate: config.Rate(testOutputRateUSDPer1M),
	}
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"only-this": {},
	}

	req := ticket.ReserveRequest{Model: "totally-unknown", InputCount: 1, MaxOutputCount: 1}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "unsupported_model") {
		t.Errorf("body = %s", rec.Body.String())
	}
}

func TestReserve_DefaultPricing_PlaceholderEntryInherits(t *testing.T) {
	// An empty model_pricing entry inherits default_pricing — operator
	// can list a model explicitly without retyping rates that match the
	// default.
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.DefaultPricing = &config.ModelPricing{
		InputRate:  config.Rate(testInputRateUSDPer1M),
		OutputRate: config.Rate(testOutputRateUSDPer1M),
	}
	setPricing(s, "placeholder", config.ModelPricing{})

	// Discovery deliberately empty — explicit-keys path must work even
	// when the LLM runtime is mute.
	req := ticket.ReserveRequest{Model: "placeholder", InputCount: 1, MaxOutputCount: 1}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestReserve_FreeModel_ExplicitEntry(t *testing.T) {
	// An all-zero model_pricing entry (no default_pricing) is a free
	// model: reserve succeeds and the ticket pins zero rates / zero
	// max_price. The ticket still signs and verifies normally.
	s, pub, _ := newReserveServer(t, 4)
	setPricing(s, "free-model", config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)})

	req := ticket.ReserveRequest{Model: "free-model", InputCount: 123, MaxOutputCount: 456, Stream: true}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	if resp.Ticket.InputRate != 0 || resp.Ticket.OutputRate != 0 {
		t.Errorf("rates = (%d,%d), want (0,0)", resp.Ticket.InputRate, resp.Ticket.OutputRate)
	}
	if resp.Ticket.MaxPrice != 0 {
		t.Errorf("max_price = %d, want 0", resp.Ticket.MaxPrice)
	}
}

func TestReserve_FreeNode_DefaultPricingZero(t *testing.T) {
	// default_pricing of {0,0} makes every discovered model free.
	s, pub, _ := newReserveServer(t, 4)
	s.cfg.Zs.DefaultPricing = &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)}
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{"free-discovered": {}}

	req := ticket.ReserveRequest{Model: "free-discovered", InputCount: 10, MaxOutputCount: 10}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	if resp.Ticket.InputRate != 0 || resp.Ticket.OutputRate != 0 || resp.Ticket.MaxPrice != 0 {
		t.Errorf("ticket = (in=%d,out=%d,max=%d), want all 0",
			resp.Ticket.InputRate, resp.Ticket.OutputRate, resp.Ticket.MaxPrice)
	}
}

func TestReserve_NoCapacity(t *testing.T) {
	s, _, _ := newReserveServer(t, 1)
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1}
	if rec := postReserve(t, s, req); rec.Code != http.StatusOK {
		t.Fatalf("first reserve status = %d", rec.Code)
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second reserve status = %d, want 429; body=%s", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Error("missing Retry-After header on 429")
	}
	// The literal, not transient.BusyCodeNoCapacity: payers re-ask only on this
	// exact string, so a renamed constant must fail here.
	if !strings.Contains(rec.Body.String(), `"code":"no_capacity"`) {
		t.Errorf("429 body = %s, want code no_capacity", rec.Body.String())
	}
}

// TestReserve_NoCapacity_PerModel: a per-model cap lower than the
// global default capped at the Models[m] entry exhausts that model's
// pool while leaving other models reservable. Verifies the 429 is
// per-model — a second model with its own pool admits in parallel.
func TestReserve_NoCapacity_PerModel(t *testing.T) {
	s, _, _ := newReserveServer(t, 4) // global cap 4
	// Add a second priced model and pin gpt-test's cap to 1.
	gptEntry := s.cfg.Zs.Models["gpt-test"]
	gptEntry.MaxActiveTickets = 1
	s.cfg.Zs.Models["gpt-test"] = gptEntry
	s.cfg.Zs.Models["other-model"] = config.ModelConfig{
		Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)},
	}

	gptReq := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 1}
	if rec := postReserve(t, s, gptReq); rec.Code != http.StatusOK {
		t.Fatalf("first gpt-test reserve status = %d", rec.Code)
	}
	// gpt-test is at its per-model cap (1) — second must 429.
	rec := postReserve(t, s, gptReq)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("second gpt-test reserve status = %d, want 429; body=%s", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra == "" {
		t.Error("missing Retry-After header on 429")
	}
	// other-model has its own pool (global default 4) — must succeed even
	// though gpt-test is at cap.
	otherReq := ticket.ReserveRequest{Model: "other-model", InputCount: 1, MaxOutputCount: 1}
	if rec := postReserve(t, s, otherReq); rec.Code != http.StatusOK {
		t.Fatalf("other-model reserve status = %d body=%s; want 200 (independent pool)", rec.Code, rec.Body.String())
	}
}

// TestReserve_PerModelExpiresAfter — declare a model with a longer
// per-model expires_after and confirm the signed Ticket.ExpiresAt
// reflects it, while the global TicketTTL still bounds local
// admission. Mirrors the image-gen operator config shape (a model with
// a long per-model expires_after for slow generations).
func TestReserve_PerModelExpiresAfter(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	// Patch the existing gpt-test entry to declare a 10-minute
	// per-model expires_after. (Real operators would do this on an
	// image-gen model; the per-model knob is model-agnostic.)
	entry := s.cfg.Zs.Models["gpt-test"]
	entry.ExpiresAfter = 10 * time.Minute
	s.cfg.Zs.Models["gpt-test"] = entry

	before := time.Now().Unix()
	rec := postReserve(t, s, ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     1,
		MaxOutputCount: 1,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}

	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}

	// Signed expiry should be ~10min past reserve time (allow 5s slack).
	want := before + int64((10 * time.Minute).Seconds())
	if got := resp.Ticket.ExpiresAt; got < want-5 || got > want+5 {
		t.Errorf("ticket.ExpiresAt = %d, want ~%d (10m after %d)", got, want, before)
	}
}

// TestReserve_TicketTTLInheritedWhenExpiresAfterUnset — the default
// path: a chat model with no per-model expires_after gets the global
// TicketTTL (30s in tests) as its signed expiry. Byte-identical to
// pre-split behavior.
func TestReserve_TicketTTLInheritedWhenExpiresAfterUnset(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	before := time.Now().Unix()
	rec := postReserve(t, s, ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     1,
		MaxOutputCount: 1,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// TicketTTL in newReserveServer is 30s. Signed expiry should match.
	want := before + 30
	if got := resp.Ticket.ExpiresAt; got < want-5 || got > want+5 {
		t.Errorf("ticket.ExpiresAt = %d, want ~%d (30s after %d)", got, want, before)
	}
}

func TestReserve_ContextWindow_MaxOutputAtOrAboveWindow(t *testing.T) {
	// max_output_tokens >= context_window leaves no room for input under
	// the ceiling-override model (input would underflow), so the node
	// rejects with context_length_exceeded.
	s, _, _ := newReserveServer(t, 4)
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 100})
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 100}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "context_length_exceeded") {
		t.Errorf("missing context_length_exceeded: %s", rec.Body.String())
	}
}

func TestReserve_ContextWindow_CapsInputTokens(t *testing.T) {
	// The node CAPS the caller's input_tokens at contextWindow −
	// max_output_tokens (today's worst case) but no longer OVERRIDES it to
	// the ceiling: a realistic small value survives (so a tiny question no
	// longer locks a full-window reserve), while an inflated value is capped
	// (the caller can't reserve above the window). A caller that under-declares
	// is caught by the inference-time input-budget check, not here.
	s, _, _ := newReserveServer(t, 4)
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1000})

	// Small realistic value survives verbatim (ceil is 950).
	small := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50})
	if small.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", small.Code, small.Body.String())
	}
	if got, want := decodeReserve(t, small).Ticket.InputCount, uint64(100); got != want {
		t.Errorf("small input: ticket.input_tokens = %d; want %d (preserved, not overridden)", got, want)
	}

	// Inflated value is capped at contextWindow − max_output = 950.
	big := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 5000, MaxOutputCount: 50})
	if big.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", big.Code, big.Body.String())
	}
	bigTicket := decodeReserve(t, big).Ticket
	if got, want := bigTicket.InputCount, uint64(950); got != want {
		t.Errorf("big input: ticket.input_tokens = %d; want %d (capped at window − max_output)", got, want)
	}
	// The input-budget check reads the stored count, so it must be the signed
	// one: storing the caller's 5000 would admit a prompt the price never covered.
	consumed, err := s.tickets.Consume(bigTicket.TicketID)
	if err != nil {
		t.Fatalf("Consume: %v", err)
	}
	if consumed.InputCount != bigTicket.InputCount {
		t.Errorf("stored input_count = %d; want the signed %d", consumed.InputCount, bigTicket.InputCount)
	}
}

func TestReserve_ContextWindow_NeverRaisesInputTokens(t *testing.T) {
	// A payer refuses a signed input_count above its own count + 10%, so a
	// node that raised a tiny declared input would make the ticket
	// unreservable. 1 is the smallest text count, so any floor shows; the
	// tool-loop settings are production's, so headroom the payer already folded
	// into its count can't be added again here unnoticed.
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.Reserve.ToolHeadroomPerIteration = 4000
	s.cfg.Zs.BuiltinTools.MaxIterations = 20
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1_000_000})
	rec := postReserve(t, s, ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 50})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}
	if got, want := decodeReserve(t, rec).Ticket.InputCount, uint64(1); got != want {
		t.Errorf("ticket.input_tokens = %d; want %d (passed through, not raised)", got, want)
	}
}

func TestReserve_ContextWindow_MaxOutputCap(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 100_000, MaxOutputTokens: 256})
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 10, MaxOutputCount: 257}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "context_length_exceeded") {
		t.Errorf("missing context_length_exceeded: %s", rec.Body.String())
	}
}

func TestReserve_ContextWindow_MaxOutputOnly(t *testing.T) {
	// ContextWindow=0 means "unbounded on the sum"; MaxOutputTokens>0 is
	// still a standalone cap. A request with a huge sum but an
	// in-cap max output must reserve successfully, while one that
	// overshoots only max_output must be rejected.
	s, _, _ := newReserveServer(t, 4)
	setContext(s, "gpt-test", config.ModelContextConfig{MaxOutputTokens: 256})

	// In-cap max_output with a huge input → reserve succeeds.
	okReq := ticket.ReserveRequest{Model: "gpt-test", InputCount: 999_999, MaxOutputCount: 256}
	if rec := postReserve(t, s, okReq); rec.Code != http.StatusOK {
		t.Fatalf("in-cap reserve status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}

	// Over-cap max_output → 400 context_length_exceeded.
	overReq := ticket.ReserveRequest{Model: "gpt-test", InputCount: 10, MaxOutputCount: 257}
	rec := postReserve(t, s, overReq)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("over-cap status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "context_length_exceeded") {
		t.Errorf("missing context_length_exceeded: %s", rec.Body.String())
	}
}

func TestReserve_ContextWindow_Unset_NoOp(t *testing.T) {
	// Absence of an entry for the model → unbounded. Happy-path reserve
	// must still succeed just like it did before the sizing check landed.
	s, _, _ := newReserveServer(t, 4)
	// No ModelContextWindows configured.
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 999_999, MaxOutputCount: 999_999}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}
}

func TestReserve_ContextWindow_DiscoveryFallback_CapsInputTokens(t *testing.T) {
	// No zs.model_context_windows entry, but the provider surfaces
	// a ContextWindow via DiscoveredModels. The reserve ceiling falls
	// back to discovery so an inflated input_tokens is capped at
	// discovered − max_output_tokens.
	s, _, _ := newReserveServer(t, 4)
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"gpt-test": {ContextWindow: 1000},
	}
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 5000, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if got, want := resp.Ticket.InputCount, uint64(950); got != want {
		t.Errorf("ticket.input_tokens = %d; want %d (capped at discovered − max_output_tokens)", got, want)
	}
}

func TestReserve_ContextWindow_DiscoveryFallback_MaxOutputAtOrAboveWindow(t *testing.T) {
	// Same rejection rule as the explicit-config path: a max_output
	// that leaves no room for input under the discovered ceiling
	// returns 400 context_length_exceeded.
	s, _, _ := newReserveServer(t, 4)
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"gpt-test": {ContextWindow: 100},
	}
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 100}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d body=%s; want 400", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "context_length_exceeded") {
		t.Errorf("missing context_length_exceeded: %s", rec.Body.String())
	}
}

func TestReserve_ContextWindow_ExplicitOverridesDiscovery(t *testing.T) {
	// Both sources declare a ceiling; the explicit
	// zs.model_context_windows entry wins so operators can tighten
	// below the discovered catalog as a defense-in-depth lever.
	s, _, _ := newReserveServer(t, 4)
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"gpt-test": {ContextWindow: 100_000},
	}
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 1000})
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 5000, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if got, want := resp.Ticket.InputCount, uint64(950); got != want {
		t.Errorf("ticket.input_tokens = %d; want %d (explicit cap 1000 wins, not discovered 100000)", got, want)
	}
}

func TestReserve_ContextWindow_ExplicitZeroIsOptOut(t *testing.T) {
	// An explicit ModelContextWindows entry with ContextWindow == 0
	// is the operator's deliberate opt-out from input-ceiling
	// enforcement — discovery MUST NOT fill in (operator's intent
	// wins). The proxy's input_tokens passes through verbatim.
	s, _, _ := newReserveServer(t, 4)
	fp, ok := s.provider.(*fakeProvider)
	if !ok {
		t.Fatal("provider not *fakeProvider")
	}
	fp.discovered = map[string]llm.DiscoveredModel{
		"gpt-test": {ContextWindow: 1000},
	}
	setContext(s, "gpt-test", config.ModelContextConfig{})
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 7, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if got, want := resp.Ticket.InputCount, uint64(7); got != want {
		t.Errorf("ticket.input_tokens = %d; want %d (proxy value preserved on explicit opt-out)", got, want)
	}
}

func TestReserve_ValidationErrors(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	cases := []struct {
		name string
		req  ticket.ReserveRequest
	}{
		{"missing model", ticket.ReserveRequest{InputCount: 1, MaxOutputCount: 1}},
		{"zero input tokens", ticket.ReserveRequest{Model: "gpt-test", InputCount: 0, MaxOutputCount: 1}},
		{"zero max output", ticket.ReserveRequest{Model: "gpt-test", InputCount: 1, MaxOutputCount: 0}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rec := postReserve(t, s, c.req)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
			}
		})
	}
}

// TestReserve_ReturnsWrappedResponseKey confirms the response's
// wrapped_response_key unwraps with the proxy's age identity to the
// exact K_response the node stored under the ticket id. This is the
// pre-condition for the proxy computing a valid admission tag on its
// next request.
func TestReserve_ReturnsWrappedResponseKey(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	proxyID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     10,
		MaxOutputCount: 10,
		ProxyRecipient: proxyID.Recipient().String(),
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, proxyID)
	if resp.WrappedResponseKey == "" {
		t.Fatal("wrapped_response_key is empty")
	}

	k, err := wire.UnwrapResponseKey(resp.WrappedResponseKey, proxyID)
	if err != nil {
		t.Fatalf("unwrap: %v", err)
	}
	stored, err := s.tickets.Peek(resp.Ticket.TicketID)
	if err != nil {
		t.Fatalf("peek: %v", err)
	}
	if k != stored.Key {
		t.Error("unwrapped K_response does not match the node's stored key for this ticket")
	}
}

// TestReserve_MissingProxyRecipient_400 rejects reserves that omit
// proxy_recipient. Without it, the node cannot deliver K_response
// back to the proxy, which means the proxy cannot compute an
// admission tag on the subsequent request — every sealed request
// would fail admission_tag_invalid. Reject at reserve time so the
// error surfaces once, up-front.
func TestReserve_MissingProxyRecipient_400(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	body := []byte(`{"model":"gpt-test","input_count":10,"max_output_count":10}`)
	rec := postReserveRaw(t, s, body)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "proxy_recipient") {
		t.Errorf("expected proxy_recipient in error body, got %s", rec.Body.String())
	}
}

// TestReserve_MalformedProxyRecipient_400 rejects non-age-recipient
// strings. Parsing happens up-front before any ticket allocation so
// a typo can't burn capacity.
func TestReserve_MalformedProxyRecipient_400(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     10,
		MaxOutputCount: 10,
		ProxyRecipient: "not-an-age-recipient",
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "invalid_proxy_recipient") {
		t.Errorf("expected invalid_proxy_recipient code in body, got %s", rec.Body.String())
	}
}

// TestReserve_PlaintextContentType_415: a 3.0 node is sealed-only. A
// plaintext application/json reserve (the pre-3.0 shape) is rejected with
// 415 bad_content_type — the belt-and-suspenders backstop behind the
// version filter.
func TestReserve_PlaintextContentType_415(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	b, err := json.Marshal(ticket.ReserveRequest{Model: "gpt-test", InputCount: 10, MaxOutputCount: 10})
	if err != nil {
		t.Fatal(err)
	}
	rec := postSealedReserve(t, s, b, ticket.ReserveContentType) // application/json — plaintext
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("status = %d, want 415; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "bad_content_type") {
		t.Errorf("expected bad_content_type in body, got %s", rec.Body.String())
	}
}

// TestReserve_MalformedEnvelope_400: a body that isn't a SealedReserveEnvelope
// — or one sealed to a different identity than the node's — fails to open and
// returns 400 bad_reserve_envelope (plaintext, no key to seal an error with).
func TestReserve_MalformedEnvelope_400(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)

	t.Run("not an envelope", func(t *testing.T) {
		rec := postSealedReserve(t, s, []byte("definitely not an envelope"), wire.SealedReserveContentType)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "bad_reserve_envelope") {
			t.Errorf("expected bad_reserve_envelope, got %s", rec.Body.String())
		}
	})

	t.Run("sealed to a different identity", func(t *testing.T) {
		other, err := age.GenerateX25519Identity()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := wire.SealReserveRequest(
			[]byte(`{"model":"gpt-test","input_count":10,"max_output_count":10}`),
			other.Recipient(),
		)
		if err != nil {
			t.Fatal(err)
		}
		rec := postSealedReserve(t, s, sealed, wire.SealedReserveContentType)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), "bad_reserve_envelope") {
			t.Errorf("expected bad_reserve_envelope, got %s", rec.Body.String())
		}
	})
}

// TestReserve_MalformedInnerJSON_400: the envelope opens cleanly but the
// inner plaintext isn't a valid ReserveRequest JSON → 400 bad_body.
func TestReserve_MalformedInnerJSON_400(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	rec := postReserveRaw(t, s, []byte("this is not json"))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "bad_body") {
		t.Errorf("expected bad_body, got %s", rec.Body.String())
	}
}

// TestReserve_EphemeralNil_503: the reserve handler depends on the ephemeral
// sealing-key manager to open the sealed body (mandatory forward secrecy — there
// is no long-lived identity fallback). With no manager, the endpoint 503s rather
// than crashing or accepting plaintext.
func TestReserve_EphemeralNil_503(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	// Seal to the node's real recipient first, then drop the manager — the open
	// must fail closed at the ephemeral guard, before any decrypt.
	sealed, err := wire.SealReserveRequest(
		[]byte(`{"model":"gpt-test","input_count":10,"max_output_count":10}`),
		nodeSealRecipient(s),
	)
	if err != nil {
		t.Fatal(err)
	}
	s.ephemeral = nil
	rec := postSealedReserve(t, s, sealed, wire.SealedReserveContentType)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "node_ephemeral_unavailable") {
		t.Errorf("expected node_ephemeral_unavailable, got %s", rec.Body.String())
	}
}

// TestReserve_BodyTooLarge_413: the reserve endpoint is unauthenticated (no
// ticket at reserve time), so it caps the body with a MaxBytesReader. An
// oversized body is rejected with 413 before the age-open, so a flood of
// oversized bodies can't be buffered whole.
func TestReserve_BodyTooLarge_413(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	huge := bytes.Repeat([]byte("A"), maxReserveBodyBytes+1)
	rec := postSealedReserve(t, s, huge, wire.SealedReserveContentType)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "reserve_body_too_large") {
		t.Errorf("expected reserve_body_too_large, got %s", rec.Body.String())
	}
}

func TestComputeMaxPrice_Overflow(t *testing.T) {
	// 2^63 × 2 overflows uint64 during the checked multiply inside
	// ceilMulDiv; must be rejected rather than producing a wrap-
	// around price the operator would under-charge on.
	_, err := computeMaxPrice(1<<63, 1, effectiveRates{InputMicroUSDCPer1M: 2, OutputMicroUSDCPer1M: 1})
	if err == nil {
		t.Fatal("want overflow error")
	}
}

func TestComputeMaxPrice_ZeroRates(t *testing.T) {
	// A free model: both pinned rates 0 → rate-based max_price is 0 no
	// matter how many tokens are reserved. (The per-request min_price
	// floor — layered on by the caller — is also 0 for a free model, so
	// the ticket ends up with max_price == min_price == 0.)
	mp, err := computeMaxPrice(1_000_000, 1_000_000, effectiveRates{})
	if err != nil {
		t.Fatalf("computeMaxPrice: %v", err)
	}
	if mp != 0 {
		t.Errorf("max_price = %d, want 0", mp)
	}
}

func TestComputeEffectiveRates_CacheReadRate(t *testing.T) {
	// The cache-read USD rate converts to microUSDC/1M like the others
	// (ceil(usd*1e6)); config already resolved an unset rate to InputRate.
	rates, err := computeEffectiveRates(config.ResolvedPricing{
		InputRate:     0.15,
		OutputRate:    0.60,
		CacheReadRate: 0.0375,
	})
	if err != nil {
		t.Fatalf("computeEffectiveRates: %v", err)
	}
	if rates.InputMicroUSDCPer1M != 150_000 || rates.OutputMicroUSDCPer1M != 600_000 {
		t.Fatalf("input/output rates = %d/%d, want 150000/600000", rates.InputMicroUSDCPer1M, rates.OutputMicroUSDCPer1M)
	}
	if rates.CacheReadMicroUSDCPer1M != 37_500 {
		t.Errorf("cache_read rate = %d, want 37500", rates.CacheReadMicroUSDCPer1M)
	}
}

// TestComputeMaxPrice_IgnoresCacheReadRate pins D3: the max-price ceiling is
// computed from the flat input/output rates only, independent of the (always
// <= input) cache-read rate, so the ceiling is unchanged from pre-cache.
func TestComputeMaxPrice_IgnoresCacheReadRate(t *testing.T) {
	r := effectiveRates{InputMicroUSDCPer1M: 150_000, OutputMicroUSDCPer1M: 600_000, CacheReadMicroUSDCPer1M: 1}
	withCache, err := computeMaxPrice(1_000_000, 1_000_000, r)
	if err != nil {
		t.Fatalf("computeMaxPrice: %v", err)
	}
	noCache, err := computeMaxPrice(1_000_000, 1_000_000, effectiveRates{InputMicroUSDCPer1M: 150_000, OutputMicroUSDCPer1M: 600_000})
	if err != nil {
		t.Fatalf("computeMaxPrice: %v", err)
	}
	if withCache != noCache || withCache != 750_000 {
		t.Errorf("max_price with cache rate = %d, without = %d; want both 750000 (input 150000 + output 600000)", withCache, noCache)
	}
}

func TestUsdRateToMicroUSDCPer1M(t *testing.T) {
	tests := []struct {
		name     string
		usdPer1M float64
		want     uint64
		wantErr  bool
	}{
		{"zero usd rate", 0, 0, false},
		{"openai mini input", 0.15, 150_000, false},  // $0.15/1M → 150_000 microUSDC/1M
		{"openai mini output", 0.60, 600_000, false}, // $0.60/1M → 600_000 microUSDC/1M
		{"opus output", 75, 75_000_000, false},       // $75/1M → 75_000_000 microUSDC/1M
		{"sub-microUSDC ceils", 0.0000005, 1, false}, // 0.5 microUSDC ceils to 1
		{"tiny ceils to 1", 0.0000001, 1, false},     // 0.1 microUSDC ceils to 1
		{"NaN errors", math.NaN(), 0, true},
		{"negative errors", -0.0001, 0, true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := usdRateToMicroUSDCPer1M(tc.usdPer1M)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr = %v", err, tc.wantErr)
			}
			if err == nil && got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestComputeMaxPrice_ExactPerToken(t *testing.T) {
	// Rates: 100_000 microUSDC per 1M input, 500_000 microUSDC per 1M
	// output (i.e. $0.10/1M and $0.50/1M). Both legs billed exactly per
	// token with ceiling division by 1M — no output round-up. The
	// per-request minimum charge is layered on by the caller, not here.
	r := effectiveRates{InputMicroUSDCPer1M: 100_000, OutputMicroUSDCPer1M: 500_000}

	tests := []struct {
		name            string
		inputTokens     uint64
		maxOutputTokens uint64
		want            uint64
	}{
		{"output_1", 100, 1, 10 + 1},          // ceil(100*100_000/1M)=10; ceil(1*500_000/1M)=1
		{"output_50", 100, 50, 10 + 25},       // ceil(50*500_000/1M)=25
		{"output_999", 100, 999, 10 + 500},    // ceil(999*500_000/1M)=500 (499.5→500)
		{"output_1000", 100, 1000, 10 + 500},  // ceil(1000*500_000/1M)=500
		{"output_1200", 100, 1200, 10 + 600},  // ceil(1200*500_000/1M)=600 — no round-up to 2000
		{"output_2001", 100, 2001, 10 + 1001}, // ceil(2001*500_000/1M)=1001 (1000.5→1001)
		{"input_1", 1, 1000, 1 + 500},         // ceil(1*100_000/1M)=1
		{"input_1000", 1000, 1000, 100 + 500}, // ceil(1000*100_000/1M)=100
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := computeMaxPrice(tc.inputTokens, tc.maxOutputTokens, r)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %d, want %d", got, tc.want)
			}
		})
	}
}

func TestReserve_TicketMaxOutputTokensUnchanged(t *testing.T) {
	// CRITICAL: the proxy's validateTicketShape compares the ticket's
	// MaxOutputTokens against its request — it must carry the exact
	// requested value verbatim.
	s, _, _ := newReserveServer(t, 4)
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 1200, // deliberately not a multiple of 1000
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MaxOutputCount != 1200 {
		t.Errorf("ticket.MaxOutputTokens = %d, want 1200 (proxy rejects tickets whose value differs from the request)",
			resp.Ticket.MaxOutputCount)
	}
	// Rate-based max_price: ceil(100*100_000/1M) + ceil(1200*500_000/1M)
	//                     = 10 + 600 = 610 (no output round-up). min_price
	// (default token component) = ceil(1000*500_000/1M) = 500 < 610, so no
	// bump.
	if resp.Ticket.MaxPrice != 610 {
		t.Errorf("max_price = %d, want 610 (exact rate-based, no output round-up)", resp.Ticket.MaxPrice)
	}
}

// Oracle failures are non-fatal for reserve: inference pricing is
// USDC and converts USD → microUSDC directly, no oracle in the path.
// The ALGO/USD rate is read for client-side ALGO-fee USD display
// only; if it's unavailable the response just omits algo_usd_price
// and the proxy does its own oracle work (or does without).
func TestReserve_OracleUnavailable_StillSucceeds(t *testing.T) {
	s, _, _, fo := newReserveServerWithOracle(t, 4, newFakeOracle(testAlgoUSD))
	fo.setErr(oracle.ErrStale)

	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 100,
		ProxyRecipient: id.Recipient().String(),
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, id)
	if resp.AlgoUSDPrice != 0 {
		t.Errorf("AlgoUSDPrice = %v, want 0 when oracle is unavailable", resp.AlgoUSDPrice)
	}
	// Inference pricing must still pin sensible microUSDC rates.
	if resp.Ticket.InputRate != testInputRateMicroPer1M || resp.Ticket.OutputRate != testOutputRateMicroPer1M {
		t.Errorf("rates = (%d,%d), want (%d,%d)", resp.Ticket.InputRate, resp.Ticket.OutputRate,
			testInputRateMicroPer1M, testOutputRateMicroPer1M)
	}
}

// TestReserve_MinPrice_DefaultsToTokenFloor is the back-compat anchor:
// with no min_charge block configured, a paid-model ticket pins
// min_price = the token component (ceil(1000 × output_rate / 1M)) — the
// same effective floor the node used to bake into max_price via the
// hard-coded 1000-token output round-up. A pre-min_charge node behaved
// exactly this way; this just makes it explicit on the wire.
func TestReserve_MinPrice_DefaultsToTokenFloor(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	// newReserveServer leaves MinCharge at its defaults: OutputTokens=1000, AlgoTxns=0.
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	// ceil(1000 * 500_000 / 1M) = 500 (testOutputRateMicroPer1M = 500_000).
	const wantTokenFloor = 500
	if resp.Ticket.MinPrice != wantTokenFloor {
		t.Errorf("min_price = %d, want %d (default token component)", resp.Ticket.MinPrice, wantTokenFloor)
	}
}

// TestReserve_MinPrice_AlgoComponentWins: enabling algo_txns adds the
// µALGO component; when it exceeds the token component, min_price is the
// µALGO value.
func TestReserve_MinPrice_AlgoComponentWins(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	s.cfg.Zs.MinCharge.AlgoTxns = 9
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("ticket verify: %v", err)
	}
	// token component = 500; µALGO component = ceil(9 * 1000 * testAlgoUSD=1.0) = 9000.
	// min_price = max(500, 9000) = 9000.
	const wantMinPrice = 9000
	if resp.Ticket.MinPrice != wantMinPrice {
		t.Errorf("min_price = %d, want %d (µALGO component dominates)", resp.Ticket.MinPrice, wantMinPrice)
	}
}

// TestReserve_MinPrice_TokenComponentDisabled: output_tokens: 0 with
// algo_txns: 0 → min_price 0 (operator explicitly opted out of the
// near-zero-bill protection).
func TestReserve_MinPrice_TokenComponentDisabled(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.MinCharge.OutputTokens = 0
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MinPrice != 0 {
		t.Errorf("min_price = %d, want 0 (both components disabled)", resp.Ticket.MinPrice)
	}
}

// TestReserve_MinPrice_FreeModel: an explicitly free model bypasses the
// floor — both components evaluate to 0 — even with algo_txns enabled.
func TestReserve_MinPrice_FreeModel(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.MinCharge.AlgoTxns = 9
	setPricing(s, "free-model", config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)})
	req := ticket.ReserveRequest{Model: "free-model", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	if resp.Ticket.MinPrice != 0 {
		t.Errorf("min_price = %d, want 0 for a free model", resp.Ticket.MinPrice)
	}
	if resp.Ticket.MaxPrice != 0 {
		t.Errorf("max_price = %d, want 0 for a free model", resp.Ticket.MaxPrice)
	}
}

// TestReserve_MinPrice_OracleStale: when the oracle is stale at reserve
// time, only the µALGO component disables for that cycle — the token
// component is config-only and survives. Reserve still succeeds.
func TestReserve_MinPrice_OracleStale(t *testing.T) {
	fo := newFakeOracle(testAlgoUSD)
	fo.setErr(oracle.ErrStale)
	s, _, _, _ := newReserveServerWithOracle(t, 4, fo)
	s.cfg.Zs.MinCharge.AlgoTxns = 9
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// µALGO component → 0 (oracle stale); token component = 500 survives.
	const wantTokenFloor = 500
	if resp.Ticket.MinPrice != wantTokenFloor {
		t.Errorf("min_price = %d, want %d (token component survives oracle outage)", resp.Ticket.MinPrice, wantTokenFloor)
	}
}

// TestReserve_MinPrice_BumpsMaxPrice: when min_price exceeds the rate-
// derived max_price (tiny paid request), the node bumps max_price up to
// the floor so the contract escrows enough USDC to settle at it.
func TestReserve_MinPrice_BumpsMaxPrice(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	s.cfg.Zs.MinCharge.AlgoTxns = 9
	// Tiny request: rate-based max_price = ceil(100*100_000/1M) +
	// ceil(50*500_000/1M) = 10 + 25 = 35 microUSDC, far below the
	// 9000-microUSDC µALGO floor.
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d; body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	const wantFloor = 9000
	if resp.Ticket.MinPrice != wantFloor {
		t.Errorf("min_price = %d, want %d", resp.Ticket.MinPrice, wantFloor)
	}
	if resp.Ticket.MaxPrice != wantFloor {
		t.Errorf("max_price = %d, want %d (bumped to cover min_price)", resp.Ticket.MaxPrice, wantFloor)
	}
}

// TestReserve_MinPrice_TamperingFailsVerify: MinPrice is signed into
// the ticket, so flipping it after reception breaks Verify.
func TestReserve_MinPrice_TamperingFailsVerify(t *testing.T) {
	s, pub, _ := newReserveServer(t, 4)
	s.cfg.Zs.MinCharge.AlgoTxns = 9
	req := ticket.ReserveRequest{Model: "gpt-test", InputCount: 100, MaxOutputCount: 50}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	resp := decodeReserve(t, rec)
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err != nil {
		t.Fatalf("verify before tamper: %v", err)
	}
	resp.Ticket.MinPrice++
	if err := resp.Ticket.VerifyFor(pub, testDeployment(t, 1)); err == nil {
		t.Fatal("verify succeeded after MinPrice tampered; signature should cover the field")
	}
}

// TestReserve_ImageToolBudget_ExcludedFromContextCheck guards that the image
// tool budget (now priced in microUSDC on MaxPrice, NOT folded into
// max_output_tokens) does not count against the chat model's context window:
// max_output_tokens carries only the real chat output, so a model that easily
// fits its chat output must not trip context_length_exceeded.
func TestReserve_ImageToolBudget_ExcludedFromContextCheck(t *testing.T) {
	s, _, _ := newReserveServer(t, 4)
	setContext(s, "gpt-test", config.ModelContextConfig{ContextWindow: 128_000})
	// gpt-test is a CHAT model that offers the zs_image_generation tool.
	entry := s.cfg.Zs.Models["gpt-test"]
	entry.ImageTools = &config.ImageToolsConfig{
		Generation: &config.ImageToolConfig{Enabled: bptr(true), Model: "sdxl", Rate: config.Rate(0.10)},
	}
	s.cfg.Zs.Models["gpt-test"] = entry

	// max_output_tokens carries only the real chat output (4096, well under the
	// 128k window); the 2-image tool budget rides MaxPrice in microUSDC. The
	// reserve must succeed.
	req := ticket.ReserveRequest{
		Model:           "gpt-test",
		InputCount:      491,
		MaxOutputCount:  4096,
		ImageToolBudget: 2,
	}
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s; want 200 (image budget must not count against context)", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	// max_output_tokens stays the chat-only value (no synthetic fold).
	if resp.Ticket.MaxOutputCount != 4096 {
		t.Errorf("ticket max_output_tokens = %d, want 4096", resp.Ticket.MaxOutputCount)
	}
	// The caller's realistic input (491) survives — it's well under the
	// ceiling (128000 − 4096) so the cap doesn't apply. The point of this test
	// is that the image budget doesn't push the SUM over the window; it doesn't
	// change input_tokens.
	if resp.Ticket.InputCount != 491 {
		t.Errorf("ticket input_tokens = %d, want 491 (preserved, under the ceiling)", resp.Ticket.InputCount)
	}
	// The image tool budget rode MaxPrice, so MaxPrice must exceed the
	// chat-only ceiling.
	if resp.Ticket.MaxPrice == 0 {
		t.Error("ticket max_price = 0, want > 0 (chat + image budget)")
	}
}
