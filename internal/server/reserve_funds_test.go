/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// The funds gate is a no-op unless zs.require_payer_optin is set — a signed
// reserve from a payer the gate would reject still succeeds when the knob is
// off (and no opt-in probe runs).
func TestReserveFunds_DisabledByDefault(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	c := newFakeOptInChecker() // nobody opted in
	s.fundsGate = newPayerFundsGate(c, nil)

	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("knob off: status = %d, body = %s", rec.Code, rec.Body.String())
	}
	if n := c.calls.Load(); n != 0 {
		t.Fatalf("knob off must not probe opt-in; calls = %d", n)
	}
}

func TestReserveFunds_NotOptedIn_403(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.RequirePayerOptIn = true
	c := newFakeOptInChecker() // payer not opted in
	s.fundsGate = newPayerFundsGate(c, nil)

	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("not opted in: status = %d, want 403, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "payer_not_opted_in") {
		t.Fatalf("want payer_not_opted_in, got %s", rec.Body.String())
	}
	// A refused reserve consumes no slot and released its replay claim.
	if got := s.tickets.Active(); got != 0 {
		t.Fatalf("Active() = %d, want 0", got)
	}
}

func TestReserveFunds_OptedIn_200(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.RequirePayerOptIn = true
	c := newFakeOptInChecker()
	s.fundsGate = newPayerFundsGate(c, nil)

	payerAddr, signer := newPayer(t)
	c.set(payerAddr, true)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("opted in: status = %d, want 200, body = %s", rec.Code, rec.Body.String())
	}
}

// A transient opt-in probe failure (algod down) fails closed as 503, not a
// hard refusal — admitting an unverified payer would reopen the hole.
func TestReserveFunds_ChainError_503(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.RequirePayerOptIn = true
	c := newFakeOptInChecker()
	c.setErr(errors.New("algod unreachable"))
	s.fundsGate = newPayerFundsGate(c, nil)

	payerAddr, signer := newPayer(t)
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("chain error: status = %d, want 503, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "payer_optin_unavailable") {
		t.Fatalf("want payer_optin_unavailable, got %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("503 should carry Retry-After")
	}
}

func TestReserveFunds_ColdMissBudgetExhausted_503(t *testing.T) {
	s, opID, nodeID := newSignedReserveServer(t)
	s.cfg.Zs.RequirePayerOptIn = true
	c := newFakeOptInChecker()
	g := newPayerFundsGate(c, nil)
	// Burst 0 → the first cold miss is denied, fail-closed.
	g.budget = newColdMissBudget(0, 0, coldMissMaxInFlight, nil)
	s.fundsGate = g

	payerAddr, signer := newPayer(t)
	c.set(payerAddr, true) // would pass, but the budget denies the read
	req := signedReserve(t, signer, payerAddr, opID, nodeID)
	rec := postReserve(t, s, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("budget exhausted: status = %d, want 503, body = %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "payer_optin_unavailable") {
		t.Fatalf("want payer_optin_unavailable, got %s", rec.Body.String())
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("503 should carry Retry-After")
	}
	if got := c.calls.Load(); got != 0 {
		t.Fatalf("budget must deny BEFORE the chain read; calls = %d", got)
	}
}
