/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package tee implements the node-side surface for confidential-mode
// attestation. A Provider mints fresh evidence bundles on demand; a
// Refresher owns a Provider, runs a background refresh loop, persists
// the most recent bundle to disk, and serves it to the HTTP handler
// for /v1/zs/attestation. v1 ships StubProvider for laptop dev;
// real TDX/SEV-SNP/EAT providers land in subsequent slices behind the
// same Provider interface, so the rest of the stack is provider-
// agnostic. See proto/TEE.md for the threat model and node/docs/tee.md
// for the operator-facing reference.
package tee

import (
	"context"
	"errors"
	"fmt"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
)

// Provider mints fresh TEE evidence bundles for the local node. The
// returned bundle's GeneratedAt is set by the provider, NOT by the
// Refresher — the timestamp is what the proxy compares against
// `2 × RefreshSeconds` for staleness, and only the provider knows the
// real time of attestation (especially when the report is fetched
// from a slow vendor service).
//
// ctx is for cancellation; the call is expected to complete within a
// few seconds even when reaching out to NRAS or the local
// /dev/tdx_guest device.
type Provider interface {
	// Mode returns one of "stub", "nvidia-cc-tdx", "nvidia-cc-snp".
	// Must match the bundle's Mode field. Always equals the
	// configured tee.mode of the running node.
	Mode() string

	// BoundKey returns the key the NEXT Refresh would bind evidence
	// to — the node's current ephemeral age recipient. Empty means
	// no key is available right now (startup before the first mint,
	// or a transient mid-rotation gap), in which case Refresh fails.
	//
	// The Refresher compares this against the key its cached bundle
	// already binds, so a rotation that slipped past the rotation
	// hook is still detected and re-minted rather than leaving the
	// node advertising evidence for a key it no longer holds.
	BoundKey() string

	// Refresh produces a fresh evidence bundle. Implementations
	// MUST populate Mode, NodePubkey, OperatorID, ReportData,
	// GeneratedAt, and RefreshSeconds on success. CPUReport / GPUEAT
	// are populated by real providers; StubProvider leaves them
	// empty and sets Stub=true.
	//
	// Implementations MUST bind to the key BoundKey reports at call
	// time and MUST fail rather than mint evidence bound to no key.
	Refresh(ctx context.Context) (inject.TEEEvidenceBundle, error)
}

// ErrNoBoundKey is returned by Refresh when the node currently holds
// no ephemeral sealing key to bind evidence to. Transient by nature
// (startup ordering, a mid-rotation gap), so the Refresher treats it
// as a normal refresh failure and retries on the short failure
// cadence rather than propagating it as fatal.
var ErrNoBoundKey = errors.New("tee: no ephemeral sealing key to bind attestation evidence to")

// ReportData computes the binding nonce embedded in the attestation
// report's report_data / REPORT_DATA / nonce field. See attest.ReportData
// for the derivation, why the bound key is the rotating ephemeral rather
// than the on-chain signing address, and why the arithmetic lives in the
// protocol module — the proxy and client/ recompute it to decide whether
// to route, and a divergent copy here would produce
// `key_binding_mismatch` on evidence that is perfectly valid.
//
// Kept as a local alias rather than pushing attest onto every call site:
// the node's callers pass a key they got from Provider.BoundKey, and the
// indirection is one line against a package rename across the tee
// package's whole surface.
func ReportData(nodePubkey string, operatorID uint64) []byte {
	return attest.ReportData(nodePubkey, operatorID)
}

// ReportDataB64 is the base64-encoded form of ReportData, suitable
// for the bundle's ReportData JSON field.
func ReportDataB64(nodePubkey string, operatorID uint64) string {
	return attest.ReportDataB64(nodePubkey, operatorID)
}

// StartupChecker is implemented by providers whose platform can be
// probed for presence before the first mint. The caller runs it once
// at startup and treats failure as FATAL.
//
// It is a separate optional interface rather than a Provider method
// because it answers a different question with different consequences.
// Refresh failing is routine — a mid-rotation gap, a slow agent — and
// the Refresher is built to retry it. CheckAvailable failing means the
// platform this mode needs is not here at all, which no amount of
// retrying fixes, and which must not be allowed to look like a node
// serving happily with its evidence quietly unverifiable.
type StartupChecker interface {
	CheckAvailable(ctx context.Context) error
}

// NewProvider constructs the configured TEE provider. Returns
// (nil, nil) when tee.mode is unset / "none" — the caller treats nil
// as "TEE disabled" (no advertisement, /v1/zs/attestation returns
// 404). Returns a typed error for unimplemented modes so an operator
// who configures nvidia-cc-tdx in a build that ships no verifier for
// it fails fast at startup rather than silently serving plaintext.
//
// It takes the whole *config.Config rather than just cfg.TEE because
// the posture block (inject.TEEPosture) is derived from the LLM
// config: what the payer is told about where plaintext terminates has
// to come from the same values the validator gated, not from a second
// description of the deployment.
//
// boundKey reports the node's current ephemeral age recipient. It is
// a func, not a string, because that key rotates every
// server.EphemeralRotationPeriod — capturing it once would pin
// evidence to a key the node stops holding minutes later. It may
// return "" transiently; Refresh then fails with ErrNoBoundKey and
// the Refresher retries.
// upstreamFn reports this node's current upstream-attestation pointers (nil
// on every node that verifies no upstream). It is a function because the
// lease behind it is re-appraised and can be revoked; see Refresh.
//
// The STUB provider is deliberately not given it: stub mode mints synthetic
// evidence for local development, and attaching a real upstream verdict to a
// fake quote would produce a bundle whose two halves make incompatible
// claims.
// aux carries the 9.9 model-set commitment — the node id and a live view of the
// catalog to measure. See AuxInputs; the STUB provider is deliberately not given
// it, for the same reason it gets no upstream verdict.
func NewProvider(cfg *config.Config, boundKey func() string, operatorID uint64, aux AuxInputs, upstreamFn func() *inject.UpstreamAttestation) (Provider, error) {
	switch cfg.TEE.Mode {
	case "", config.TEEModeNone:
		return nil, nil
	case config.TEEModeStub:
		return NewStubProvider(boundKey, operatorID, cfg.TEE.Attestation.RefreshInterval), nil
	case config.TEEModeDstackTDX:
		return NewDstackProvider(boundKey, operatorID, aux, cfg.TEE.Attestation.RefreshInterval, cfg.TEEPosture(), cfg.TEE.Attestation.PCCSURL, upstreamFn), nil
	case config.TEEModeNvidiaCCTDX, config.TEEModeNvidiaCCSEVSNP:
		return nil, fmt.Errorf("tee.mode=%q is not yet implemented in this build — %q and %q are; see https://github.com/TxnLab/zs-node/blob/main/docs/tee.md",
			cfg.TEE.Mode, config.TEEModeStub, config.TEEModeDstackTDX)
	default:
		// validate() should reject unknown modes before we get
		// here; this branch is defense in depth.
		return nil, fmt.Errorf("unknown tee.mode=%q", cfg.TEE.Mode)
	}
}
