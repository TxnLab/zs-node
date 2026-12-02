/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// newTestEphemeralManager builds an ephemeralManager backed by a real keystore
// signer (the same SignBytes path production uses) and a generated on-chain
// signing key. It returns the manager plus the (operator id, node id) /
// signing address so callers can verify the advertisement against the chain
// anchor. There is no long-lived identity anymore — forward secrecy is
// mandatory.
func newTestEphemeralManager(t *testing.T) (m *ephemeralManager, signingAddr string, operatorID, nodeID uint64) {
	t.Helper()
	signingAddr, _, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ks := testKeystoreFromPrivKey(t, priv)
	operatorID = 42
	nodeID = 7
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err = NewEphemeralManager(ks, signingAddr, operatorID, nodeID, testDeployment(t, 1), log)
	if err != nil {
		t.Fatalf("NewEphemeralManager: %v", err)
	}
	return m, signingAddr, operatorID, nodeID
}

// currentRecipient returns the manager's current (preferred) sealing recipient.
func currentRecipient(t *testing.T, m *ephemeralManager) age.Recipient {
	t.Helper()
	ids := m.Identities()
	if len(ids) == 0 {
		t.Fatal("Identities() returned none")
	}
	cur, ok := ids[0].(*age.X25519Identity)
	if !ok {
		t.Fatalf("first identity is %T, want *age.X25519Identity", ids[0])
	}
	return cur.Recipient()
}

// newSealOnlyEphemeral wraps a fixed X25519 identity as an ephemeralManager's
// current key — no signer, just a pre-built (unsigned) advertisement with a
// fresh window so handleDetails won't 503. Enough for the decrypt path in tests
// now that mandatory forward secrecy removed the long-lived identity; tests that
// need a real chain-verifiable advertisement use newTestEphemeralManager.
func newSealOnlyEphemeral(id *age.X25519Identity) *ephemeralManager {
	now := time.Now()
	return &ephemeralManager{
		current: id,
		adv: &ticket.EphemeralAdvertisement{
			AgePubkey: id.Recipient().String(),
			Expiry:    now.Add(advTTL).Unix(),
			IssuedAt:  now.Unix(),
		},
	}
}

// nodeSealRecipient returns the recipient a test client seals requests to: the
// server's current in-memory ephemeral key (there is no long-lived fallback).
func nodeSealRecipient(s *Server) age.Recipient {
	return s.ephemeral.current.Recipient()
}

// TestEphemeralManager_AdvertisementVerifies is the smoke test: the manager
// mints a signed advertisement at construction, and that block verifies under
// the operator's on-chain signing key for the chain-resolved operator id —
// including the new IssuedAt-bound lifetime check (Expiry-IssuedAt == advTTL).
func TestEphemeralManager_AdvertisementVerifies(t *testing.T) {
	m, signingAddr, operatorID, nodeID := newTestEphemeralManager(t)

	adv := m.Advertisement()
	if adv == nil {
		t.Fatal("Advertisement() returned nil; expected a signed block minted at construction")
	}
	if adv.AgePubkey == "" {
		t.Fatal("advertisement has empty age pubkey")
	}
	if adv.SigV2 == "" {
		t.Fatal("advertisement has empty bound signature")
	}
	if adv.IssuedAt == 0 {
		t.Fatal("advertisement has zero issued_at; rotate must stamp it")
	}
	if lifetime := adv.Expiry - adv.IssuedAt; lifetime != int64(advTTL.Seconds()) {
		t.Fatalf("advertised lifetime %ds != advTTL %ds", lifetime, int64(advTTL.Seconds()))
	}

	// The advertised recipient must be the manager's current key.
	if got := currentRecipient(t, m).(*age.X25519Recipient).String(); got != adv.AgePubkey {
		t.Fatalf("advertised recipient %q != current key recipient %q", adv.AgePubkey, got)
	}

	// Verify against the chain anchor (the signing address resolves the
	// Ed25519 verify key) for the chain-resolved operator id.
	pub, err := ticket.DecodeAlgorandAddress(signingAddr)
	if err != nil {
		t.Fatalf("DecodeAlgorandAddress: %v", err)
	}
	now := time.Unix(adv.Expiry-1, 0) // unexpired
	if err := adv.VerifyFor(pub, now, operatorID, nodeID, ticket.DefaultEphemeralSkew, testDeployment(t, 1)); err != nil {
		t.Fatalf("advertisement Verify failed: %v", err)
	}
}

// TestEphemeralManager_IdentitiesAreEphemeralOnly asserts the decrypt set holds
// ONLY ephemeral keys (current, then previous-in-overlap) and never a durable
// fallback — mandatory forward secrecy has no anchor to fall back to.
func TestEphemeralManager_IdentitiesAreEphemeralOnly(t *testing.T) {
	m, _, _, _ := newTestEphemeralManager(t)

	// Fresh manager: exactly one identity (current), no previous, no anchor.
	if got := len(m.Identities()); got != 1 {
		t.Fatalf("fresh manager Identities() = %d, want exactly 1 (current only)", got)
	}

	// After one rotation, current + previous-in-overlap = 2, still no anchor.
	if err := m.rotate(context.Background(), time.Now()); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if got := len(m.Identities()); got != 2 {
		t.Fatalf("post-rotation Identities() = %d, want 2 (current + previous-in-overlap)", got)
	}
}

// TestEphemeralManager_RotateOverlapAndDrop covers the forward-secrecy core:
// after a rotation the prior key is decryptable during the overlap window and
// truly zeroed afterward, so an envelope sealed to it fails to decrypt once the
// window passes. Drives rotate() with explicit timestamps (the unexported
// constants are in-package) rather than waiting on the real ticker.
func TestEphemeralManager_RotateOverlapAndDrop(t *testing.T) {
	m, _, _, _ := newTestEphemeralManager(t)

	// Seal a payload to the epoch-0 (initial current) recipient.
	epoch0 := m.Identities()[0].(*age.X25519Identity)
	const payload = "epoch-0-secret"
	var sealed bytes.Buffer
	w, err := age.Encrypt(&sealed, epoch0.Recipient())
	if err != nil {
		t.Fatalf("age.Encrypt: %v", err)
	}
	if _, err := io.WriteString(w, payload); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	// Rotate at t0: epoch-0 becomes previous, decryptable until t0+overlap.
	t0 := time.Now()
	if err := m.rotate(context.Background(), t0); err != nil {
		t.Fatalf("rotate: %v", err)
	}

	// Sanity: epoch-0 is no longer current but is still in the identity set
	// during the overlap window, so the sealed payload still opens.
	r, err := age.Decrypt(bytes.NewReader(sealed.Bytes()), m.Identities()...)
	if err != nil {
		t.Fatalf("decrypt during overlap window failed: %v", err)
	}
	if got, _ := io.ReadAll(r); string(got) != payload {
		t.Fatalf("overlap decrypt mismatch: %q", got)
	}

	// Advance past the overlap window by rotating again at t0+overlap+1m: the
	// epoch-0 key (now the even-older previous) must be zeroed, so the sealed
	// epoch-0 payload can no longer be opened by any identity the manager holds
	// (current + the t0 key now in overlap — there is no anchor).
	if err := m.rotate(context.Background(), t0.Add(overlapWindow+time.Minute)); err != nil {
		t.Fatalf("second rotate: %v", err)
	}
	if _, err := age.Decrypt(bytes.NewReader(sealed.Bytes()), m.Identities()...); err == nil {
		t.Fatal("epoch-0 envelope decrypted after its key was dropped; forward secrecy broken")
	}
}

// TestEphemeralManager_ConcurrentDecryptRotateRace exercises the crypto hot
// path under the race detector: many concurrent OpenReserveRequest calls (each
// of which reads the current/previous key bytes inside age.Decrypt) overlapping
// repeated rotate() calls (which zero demoted keys). The manager holds its read
// lock across the age-open and zeroes only under the write lock, so this must be
// race-free. Run with -race. The body is sealed to the epoch-0 current key; once
// continuous rotation ages that key out it stops opening, so readers tolerate a
// decrypt error but never a payload MISMATCH (which would mean corruption) — the
// point is the concurrent read/zero access pattern, not always-success.
func TestEphemeralManager_ConcurrentDecryptRotateRace(t *testing.T) {
	m, _, _, _ := newTestEphemeralManager(t)

	const payload = "concurrent-decrypt-proof"
	sealed, err := wire.SealReserveRequest([]byte(payload), currentRecipient(t, m))
	if err != nil {
		t.Fatalf("SealReserveRequest: %v", err)
	}

	ctx := context.Background()
	stop := make(chan struct{})

	// Writer: rotate continuously (each rotation demotes + later zeroes a key)
	// until the readers finish.
	var writerWG sync.WaitGroup
	writerWG.Add(1)
	go func() {
		defer writerWG.Done()
		for {
			select {
			case <-stop:
				return
			default:
				if rerr := m.rotate(ctx, time.Now()); rerr != nil {
					t.Errorf("rotate: %v", rerr)
					return
				}
			}
		}
	}()

	// Readers: open the sealed body repeatedly. A decrypt error is acceptable
	// (the epoch-0 key may have rotated out and been zeroed); a payload mismatch
	// on a successful open is not.
	const readers, iters = 8, 200
	var readerWG sync.WaitGroup
	for i := 0; i < readers; i++ {
		readerWG.Add(1)
		go func() {
			defer readerWG.Done()
			for j := 0; j < iters; j++ {
				got, oerr := m.OpenReserveRequest(sealed)
				if oerr == nil && string(got) != payload {
					t.Errorf("decrypted %q, want %q", got, payload)
					return
				}
			}
		}()
	}
	readerWG.Wait()
	close(stop)
	writerWG.Wait()
}
