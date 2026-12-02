/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// Ephemeral-key forward-secrecy timing (SPEC.md § 3c, § 4, § 8). Forward
// secrecy is mandatory — there is no long-lived anchor identity to fall back
// to — so this is the ONLY sealing key the node offers. The timing is
// deliberately short to tighten both forward secrecy and the relay-staleness
// band (the window in which a relay can replay a still-unexpired previous-key
// advertisement, = advTTL − rotationPeriod).
//
// A key is *current* for rotationPeriod, then demoted to *previous* and stays
// decryptable for overlapWindow, then is zeroed — decryptable for
// rotationPeriod+overlapWindow total. The advertised expiry is creation +
// advTTL, so a sealing party stops preferring a key advTTL after it was
// minted. Sealing margin = staleness band = advTTL − rotationPeriod = 5m.
//
// Invariant: advTTL + verify-skew < rotationPeriod + overlapWindow, so a key
// is never advertised (preferred by a sealing party) past the point this node
// can still decrypt envelopes sealed to it. The signing-side verify skew is
// ticket.DefaultEphemeralSkew (60s): 25m + 1m = 26m < 30m holds. The signed
// lifetime the verifier caps (ticket.MaxEphemeralLifetime, 40m) clears advTTL
// with margin; re-derive both if this timing changes.
const (
	rotationPeriod = 20 * time.Minute
	overlapWindow  = 10 * time.Minute
	advTTL         = 25 * time.Minute
)

// EphemeralRotationPeriod and EphemeralOverlapWindow re-export the rotation /
// overlap timing for main.go's startup log line (the daemon constructs the
// manager and wants to log the effective cadence without duplicating the
// constant). Exported only for that diagnostic; the manager reads the
// unexported constants directly.
const (
	EphemeralRotationPeriod = rotationPeriod
	EphemeralOverlapWindow  = overlapWindow
)

// ephemeralManager owns the node's short-lived age sealing identity and the
// signed advertisement of its public recipient. It gives forward secrecy by
// key-erasure: the underlying X25519 private key is generated in memory, never
// persisted, and zeroed once it ages out of the decrypt overlap window. There
// is NO long-lived anchor identity — the node holds no persistent age key at
// all — so the only thing a sealing party can seal to is a since-rotatable
// ephemeral recipient, and forward secrecy has no downgrade path.
//
// The ephemeral key seals INBOUND request envelopes only
// (wire.DecryptRequest + wire.OpenReserveRequest). It plays no role in ticket
// signing, receipt signing, response sealing, or settlement — those run off
// the durable on-chain signing key. So a node restart (which drops the
// in-memory ephemeral key — that IS the forward secrecy) leaves already-served
// and unsettled tickets unaffected.
//
// All mutable fields are guarded by mu. The signer, signing address, and
// operator id are immutable after construction.
type ephemeralManager struct {
	// Immutable after New.
	signer      ticket.BytesSigner
	signingAddr string
	operatorID  uint64
	nodeID      uint64
	// deployment binds each advertisement's ephemeral_sig_v2, the only
	// signature /v1/zs/details publishes. Never zero: NewEphemeralManager
	// refuses one.
	deployment ticket.DeploymentID
	log        *slog.Logger
	// onRotate, if set, is invoked after each successful rotation by the
	// Start loop. Guarded by mu because main.go registers it after Start
	// (the subscriber — the TEE refresher — is constructed later).
	onRotate func()

	mu       sync.RWMutex
	current  *age.X25519Identity
	previous *age.X25519Identity
	// previousValidUntil is the wall-clock instant after which previous is
	// no longer offered to age.Decrypt and (if still set) is zeroed. Zero
	// value means there is no previous key.
	previousValidUntil time.Time
	// adv is the cached, signed advertisement of current's recipient.
	adv *ticket.EphemeralAdvertisement
	// previousTimer fires overlapWindow after a rotation to zero the demoted
	// key even if no decrypt/rotate happens in the meantime. Held so a
	// subsequent rotation can stop the stale timer before scheduling a new
	// one.
	previousTimer *time.Timer
}

// NewEphemeralManager constructs the manager and immediately generates +
// signs the first current key, so an advertisement is available before the
// server listens (cold start is fail-closed: if the signer is unavailable the
// first rotate errors and the daemon exits). signer/signingAddr are the
// node's on-chain Ed25519 signing key (the same key that signs tickets /
// receipts); (operatorID, nodeID) bind the advertisement to this exact node —
// both enter the signed canonical bytes, so a sibling node's advertisement can
// never validate as this one's even under a shared signing key. There is no
// long-lived identity argument — the node keeps no persistent age key.
// Exported so main.go (package main) can build it; the *ephemeralManager type
// stays unexported (only the server package and tests reference its methods,
// threaded via server.Options).
//
// A zero deployment is refused: since 9.14 payers verify only the bound
// signature, so a manager without one would advertise a key no payer seals
// to, and the node would boot serving nothing.
func NewEphemeralManager(signer ticket.BytesSigner, signingAddr string, operatorID, nodeID uint64, deployment ticket.DeploymentID, log *slog.Logger) (*ephemeralManager, error) {
	if deployment.IsZero() {
		return nil, errors.New("ephemeral manager: no escrow deployment to bind the advertisement to")
	}
	if log == nil {
		log = slog.Default()
	}
	m := &ephemeralManager{
		signer:      signer,
		signingAddr: signingAddr,
		operatorID:  operatorID,
		nodeID:      nodeID,
		deployment:  deployment,
		log:         log,
	}
	if err := m.rotate(context.Background(), time.Now()); err != nil {
		return nil, err
	}
	return m, nil
}

// rotate generates a fresh current key in memory, demotes the old current to
// previous (decryptable until now+overlapWindow), zeroes any even-older
// previous immediately, and rebuilds + signs the advertisement for the new
// current. The fresh key is NEVER written to disk — forward secrecy depends on
// the private half being unrecoverable, so persisting it would defeat the
// feature.
func (m *ephemeralManager) rotate(ctx context.Context, now time.Time) error {
	fresh, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	adv := &ticket.EphemeralAdvertisement{
		AgePubkey: fresh.Recipient().String(),
		Expiry:    now.Add(advTTL).Unix(),
		// IssuedAt = mint time; signed, so the verifier can bound the
		// [IssuedAt, Expiry] window (ticket.MaxEphemeralLifetime) and attribute
		// relay staleness (ticket.FreshnessTarget). Expiry−IssuedAt == advTTL.
		IssuedAt:   now.Unix(),
		Deployment: m.deployment,
	}
	// Sign outside the lock — the keystore SignBytes is pure CPU but the
	// BytesSigner seam could be backed by an HSM / remote signer, and we
	// don't want to hold the decrypt-path lock across it. The signature
	// commits only to immutable inputs (operator id, node id, the fresh
	// recipient, expiry, issued-at), so signing before taking the lock is safe.
	if err := adv.Sign(ctx, m.signer, m.signingAddr, m.operatorID, m.nodeID); err != nil {
		// Zero the just-generated key we're about to drop — it never became
		// current, so nothing else references it.
		wire.ZeroEphemeralIdentity(fresh)
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// An even-older previous (from the rotation before last) must be gone by
	// now — zero it defensively in case its AfterFunc hasn't fired yet, then
	// stop that pending timer so it can't double-fire.
	if m.previous != nil {
		wire.ZeroEphemeralIdentity(m.previous)
		m.previous = nil
	}
	if m.previousTimer != nil {
		m.previousTimer.Stop()
		m.previousTimer = nil
	}

	// Demote the outgoing current to previous for the overlap window so
	// in-flight envelopes sealed to it still decrypt.
	if m.current != nil {
		m.previous = m.current
		m.previousValidUntil = now.Add(overlapWindow)
		demoted := m.previous
		m.previousTimer = time.AfterFunc(overlapWindow, func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			// Only zero if this is still the same demoted key — a later
			// rotation may have already replaced/zeroed it.
			if m.previous == demoted {
				wire.ZeroEphemeralIdentity(m.previous)
				m.previous = nil
				m.previousValidUntil = time.Time{}
			}
		})
	}

	m.current = fresh
	m.adv = adv

	// Successful rotations are otherwise silent; emit DEBUG-only operational
	// visibility so an operator can confirm the in-memory key actually rotates
	// (the startup INFO line only fires once, and there is no other signal
	// short of polling /v1/zs/details). Privacy invariant: log ONLY
	// non-sensitive fields — the operator id and the new advertised expiry.
	// NEVER the recipient (adv.AgePubkey) or any private key material. Fires on
	// the initial mint (from NewEphemeralManager) and every rotation thereafter.
	m.log.Debug("ephemeral sealing key rotated",
		slog.Uint64("operator_id", m.operatorID),
		slog.Uint64("node_id", m.nodeID),
		slog.Time("expiry", time.Unix(adv.Expiry, 0)),
		slog.Bool("has_previous", m.previous != nil))
	return nil
}

// identitiesLocked returns the age identities to try, in preference order, for
// decrypting an inbound envelope: current, then previous (only while still
// inside the overlap window and non-nil). There is no long-lived fallback —
// the node holds no persistent age key, so these two are the entire decrypt
// set. age.Decrypt tries each in order and the first whose stanza opens the
// header wins.
//
// The caller MUST hold m.mu (read or write). It does NOT mutate: zeroing an
// aged-out previous key is the exclusive job of rotate and the overlap
// AfterFunc, both under the WRITE lock, so a key whose backing bytes a
// concurrent decrypt may still be reading is never wiped out from under it.
// An aged-out previous is simply not offered here; its bytes are erased by the
// AfterFunc (at overlapWindow) or the next rotate, whichever fires first.
func (m *ephemeralManager) identitiesLocked(now time.Time) []age.Identity {
	ids := make([]age.Identity, 0, 2)
	if m.current != nil {
		ids = append(ids, m.current)
	}
	if m.previous != nil && now.Before(m.previousValidUntil) {
		ids = append(ids, m.previous)
	}
	return ids
}

// DecryptRequest age-decrypts an inbound request envelope, trying the current,
// previous-in-overlap, and long-lived identities in order. It holds the READ
// lock across the whole age-open so a concurrent rotation / overlap-drop (which
// zeroes a demoted key under the WRITE lock) cannot wipe key bytes that
// age.Decrypt is mid-read — the data race a naive "snapshot the slice, decrypt
// after unlocking" pattern reintroduces on the crypto hot path. Concurrent
// decrypts share the read lock; only a rotation briefly blocks them.
func (m *ephemeralManager) DecryptRequest(envelopeJSON []byte) (*wire.DecryptedRequest, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return wire.DecryptRequest(envelopeJSON, m.identitiesLocked(time.Now())...)
}

// OpenReserveRequest age-opens a sealed reserve envelope under the same
// read-locked identity set as DecryptRequest (see that method for why the lock
// is held across the age-open rather than snapshotting the identities first).
func (m *ephemeralManager) OpenReserveRequest(envelopeJSON []byte) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return wire.OpenReserveRequest(envelopeJSON, m.identitiesLocked(time.Now())...)
}

// OpenSettleAck age-opens a sealed settle ack under the same read-locked
// identity set as DecryptRequest.
func (m *ephemeralManager) OpenSettleAck(envelopeJSON []byte) (wire.SettleAck, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return wire.OpenSettleAck(envelopeJSON, m.identitiesLocked(time.Now())...)
}

// Identities returns a snapshot of the current decrypt-preference identity set
// for inspection (tests, diagnostics). It is NOT safe to age.Decrypt with the
// returned pointers concurrently with rotation: once the read lock is released
// a rotation may demote and zero one of the keys, racing the read. Production
// decrypt paths MUST use DecryptRequest / OpenReserveRequest, which hold the
// lock across the age-open.
func (m *ephemeralManager) Identities() []age.Identity {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.identitiesLocked(time.Now())
}

// Advertisement returns the cached, signed advertisement of the current
// ephemeral recipient (nil if none has been minted yet). The returned pointer
// is the live cached block; callers must treat it as read-only.
func (m *ephemeralManager) Advertisement() *ticket.EphemeralAdvertisement {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.adv
}

// OnRotate registers a callback invoked after every successful rotation
// performed by the Start loop (not the constructor's initial mint, which
// happens before anything can subscribe). Safe to call after Start — main.go
// registers it later, once the subscriber exists. A second call replaces the
// first; there is only ever one subscriber.
//
// That subscriber is the TEE evidence refresher: confidential-mode attestation
// is key-bound to the *current* sealing recipient, so evidence minted for the
// outgoing key is worthless to a relying proxy the instant this fires. The
// callback must not block or re-enter the manager — tee.Refresher.Trigger is a
// non-blocking channel poke, which is the shape to keep.
func (m *ephemeralManager) OnRotate(fn func()) {
	m.mu.Lock()
	m.onRotate = fn
	m.mu.Unlock()
}

// Start runs the rotation loop in a background goroutine: every
// rotationPeriod it generates a fresh current key and re-signs the
// advertisement. It exits when ctx is cancelled. Modeled on the oracle / TEE
// refresher start pattern in main.go. now is taken from time.Now() at runtime
// here (production code), so the loop self-paces against the wall clock.
func (m *ephemeralManager) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(rotationPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if err := m.rotate(ctx, time.Now()); err != nil {
					// Non-fatal: the prior current key stays serving and
					// advertised (its 25-min expiry covers the 20-min serving
					// window with room to spare), so a transient signer
					// failure doesn't strand requests. The next tick retries.
					// No key material in the log — err is a signer/keygen
					// error, never request content.
					m.log.Warn("ephemeral key rotation failed; keeping current key",
						slog.Any("err", err))
					continue
				}
				// Read under the lock, invoke outside it — the callback
				// must never run while m.mu is held.
				m.mu.RLock()
				cb := m.onRotate
				m.mu.RUnlock()
				if cb != nil {
					cb()
				}
			}
		}
	}()
}
