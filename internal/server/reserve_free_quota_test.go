/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/config"
)

// freeReserveServer is newSignedReserveServer plus a declared FREE model —
// both rates explicitly 0, which is what makes the reserve price out at
// max_price 0 and therefore consult the free-ticket quota. The default
// MinCharge in the test config is zero, so no floor lifts the price off 0.
func freeReserveServer(t *testing.T) (*Server, uint64, uint64, *fakeAllowanceReader) {
	t.Helper()
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.Models["free-test"] = config.ModelConfig{
		Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)},
	}
	r := newFakeAllowanceReader()
	s.freeQuota = newFreeQuotaGate(r, "NODE-SIGNING", nil)
	return s, opID, nodeID, r
}

func signedFreeReserve(t *testing.T, signer edSigner, payerAddr string, opID, nodeID uint64) ticket.ReserveRequest {
	t.Helper()
	req := ticket.ReserveRequest{
		Model:          "free-test",
		InputCount:     100,
		MaxOutputCount: 50,
		ProxyRecipient: testProxyIdentity().Recipient().String(),
		PayerIssuedAt:  time.Now().Unix(),
		Deployment:     testDeployment(t, 1),
	}
	if err := req.Sign(context.Background(), signer, payerAddr, opID, nodeID); err != nil {
		t.Fatalf("sign reserve: %v", err)
	}
	return req
}

// Sanity: the free model really does price at 0 (otherwise the rest of this
// file would be testing a gate that never runs), and a payer with allowance
// left is served.
func TestReserveFreeQuota_AllowanceRemaining_200(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	payerAddr, signer := newPayer(t)
	r.set(payerAddr, escrow.FreeAllowance{Remaining: 2, WindowEndsAt: uint64(time.Now().Add(time.Hour).Unix()), CapPerDay: 20})

	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if got := decodeReserve(t, rec).Ticket.MaxPrice; got != 0 {
		t.Fatalf("free model priced at max_price = %d, want 0 — the quota gate would never engage", got)
	}
	if n := r.calls.Load(); n != 1 {
		t.Fatalf("allowance reads = %d, want 1", n)
	}
	// The issued ticket was charged against the cached projection.
	view, err := s.freeQuota.Allowance(context.Background(), payerAddr)
	if err != nil || view.Remaining != 1 {
		t.Fatalf("remaining after issue = %d (err=%v), want 1", view.Remaining, err)
	}
}

// A payer that has spent its window is refused up front instead of being handed
// an open group that reverts on chain. 403, not 429: the cap is payer-scoped and
// network-wide, so "back off and retry / try another operator" — what a 429 tells
// a client — is futile. Same shape as payer_not_opted_in.
func TestReserveFreeQuota_Exhausted_403(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	payerAddr, signer := newPayer(t)
	resetsAt := time.Now().Add(90 * time.Minute)
	r.set(payerAddr, escrow.FreeAllowance{Remaining: 0, WindowEndsAt: uint64(resetsAt.Unix()), CapPerDay: 20})

	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "free_quota_exhausted") {
		t.Fatalf("want free_quota_exhausted, got %s", rec.Body.String())
	}
	ra := rec.Header().Get("Retry-After")
	secs, err := strconv.Atoi(ra)
	if err != nil {
		t.Fatalf("Retry-After = %q, want whole seconds", ra)
	}
	// Should point at the window reset (~90 min), not a fixed token value.
	if secs < 5_000 || secs > 5_500 {
		t.Fatalf("Retry-After = %ds, want ~5400 (the window reset)", secs)
	}
	// Retry-After is conventionally read only on 429/503, so the reset must also
	// be in the message — that's the copy a client actually shows the user.
	if !strings.Contains(rec.Body.String(), "resets in ") {
		t.Fatalf("message should name the reset time, got %s", rec.Body.String())
	}
	// A refused reserve consumes no slot.
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
}

// The quota gates FREE reserves only — a paid model never consults it.
func TestReserveFreeQuota_PaidModelSkipsGate(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	payerAddr, signer := newPayer(t)
	r.set(payerAddr, escrow.FreeAllowance{Remaining: 0, WindowEndsAt: uint64(time.Now().Add(time.Hour).Unix()), CapPerDay: 20})

	// gpt-test is the priced model from newEscrowServer.
	rec := postReserve(t, s, signedReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusOK {
		t.Fatalf("paid reserve from an exhausted payer: status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if n := r.calls.Load(); n != 0 {
		t.Fatalf("paid reserve consulted the free-quota gate %d times, want 0", n)
	}
}

// A failed allowance read fails closed as 503 — admitting an unverified free
// reserve just moves the refusal to a revert the caller pays for.
func TestReserveFreeQuota_ChainError_503(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	r.setErr(errors.New("algod unreachable"))
	payerAddr, signer := newPayer(t)

	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "free_quota_unavailable") {
		t.Fatalf("want free_quota_unavailable, got %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("503 should carry Retry-After")
	}
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
}

func TestReserveFreeQuota_ColdMissBudgetExhausted_503(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	g := newFreeQuotaGate(r, "NODE-SIGNING", nil)
	// Burst 0 → the first cold miss is denied, fail-closed.
	g.budget = newColdMissBudget(0, 0, coldMissMaxInFlight, nil)
	s.freeQuota = g
	payerAddr, signer := newPayer(t)

	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "free_quota_unavailable") {
		t.Fatalf("want free_quota_unavailable, got %s", rec.Body.String())
	}
	if n := r.calls.Load(); n != 0 {
		t.Fatalf("budget-denied miss still hit chain %d times, want 0", n)
	}
}

func TestHumanizeWait(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "0s"},
		{30 * time.Second, "30s"},
		{90 * time.Second, "2m"}, // rounds up — never invites an early retry
		{59*time.Minute + 1*time.Second, "60m"},
		{time.Hour, "1h"},
		{time.Hour + 30*time.Minute, "1h 30m"},
		{2*time.Hour - time.Second, "2h"}, // 59m59s rounds to 60m → carries into the hour
		{23*time.Hour + 59*time.Minute, "23h 59m"},
		{24 * time.Hour, "24h"},
	}
	for _, c := range cases {
		if got := humanizeWait(c.d); got != c.want {
			t.Errorf("humanizeWait(%v) = %q, want %q", c.d, got, c.want)
		}
	}
}

// StartFreeQuotaGate must not arm the gate against an escrow app that predates
// the free-ticket quota. This is the node-ahead-of-contract rollout case: the
// ARC-56 compiled into the binary always has freeTicketAllowance, so without
// the probe every allowance read would fail and the fail-closed branch would
// return 503 for EVERY free reserve — a total free-model outage caused by a
// contract that is behaving correctly. Fail-open is right here: an app that
// can't enforce the cap also can't revert an open() for it.
func TestStartFreeQuotaGate_UnsupportedApp_LeavesGateOffAndFreeReservesWork(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	s.freeQuota = nil // undo the test harness's direct wiring
	r.supported = false
	s.freeQuotaEscrow = r

	if err := s.StartFreeQuotaGate(context.Background()); err != nil {
		t.Fatalf("StartFreeQuotaGate: %v", err)
	}
	if s.freeQuota != nil {
		t.Fatal("gate armed against an app with no free-ticket quota")
	}

	// The load-bearing assertion: free reserves still succeed.
	payerAddr, signer := newPayer(t)
	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusOK {
		t.Fatalf("free reserve with the gate off: status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
	if n := r.calls.Load(); n != 0 {
		t.Fatalf("gate is off but %d allowance reads happened", n)
	}
}

func TestStartFreeQuotaGate_SupportedApp_ArmsGate(t *testing.T) {
	s, opID, nodeID, r := freeReserveServer(t)
	s.freeQuota = nil
	r.supported = true
	s.freeQuotaEscrow = r

	if err := s.StartFreeQuotaGate(context.Background()); err != nil {
		t.Fatalf("StartFreeQuotaGate: %v", err)
	}
	if s.freeQuota == nil {
		t.Fatal("gate not armed against an app that supports the quota")
	}
	// It probed as the node's signing address, same as the allowance reads.
	if got := r.sender(); got != s.cfg.Zs.SigningAddr {
		t.Fatalf("probe sender = %q, want the node's signing address %q", got, s.cfg.Zs.SigningAddr)
	}

	payerAddr, signer := newPayer(t)
	r.set(payerAddr, escrow.FreeAllowance{Remaining: 0, WindowEndsAt: uint64(time.Now().Add(time.Hour).Unix()), CapPerDay: 20})
	rec := postReserve(t, s, signedFreeReserve(t, signer, payerAddr, opID, nodeID))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("armed gate: status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
}

// A transport failure at boot (algod down) is NOT "unsupported" — it propagates
// so the caller can decide, rather than silently disabling the cap forever.
func TestStartFreeQuotaGate_ProbeError_Propagates(t *testing.T) {
	s, _, _, r := freeReserveServer(t)
	s.freeQuota = nil
	r.supportErr = errors.New("algod unreachable")
	s.freeQuotaEscrow = r

	if err := s.StartFreeQuotaGate(context.Background()); err == nil {
		t.Fatal("want the probe error to propagate")
	}
	if s.freeQuota != nil {
		t.Fatal("gate must stay off when the probe failed")
	}
}
