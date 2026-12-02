/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
)

// StubProvider produces a well-formed-but-untrusted TEEEvidenceBundle
// bound to the node's current ephemeral age recipient. It exists so
// the whole confidential-mode pipeline (config gate,
// /v1/zs/attestation handler, /details surface, proxy verifier
// path, UI badge, routing filter) can be exercised on a developer
// laptop without H100 hardware or an Intel TDX host. The CPUReport
// and GPUEAT fields are intentionally empty — production proxies
// MUST reject Stub == true unless explicitly opted in.
//
// Evidence values are stable for a given bound key; they change when
// the ephemeral rotates (and GeneratedAt advances on every mint).
type StubProvider struct {
	boundKey   func() string
	operatorID uint64
	refresh    time.Duration
	now        func() time.Time // injectable for tests
}

// NewStubProvider returns a StubProvider that binds each minted
// bundle to whatever boundKey reports at mint time. refreshInterval
// is what the bundle advertises as RefreshSeconds; passing zero falls
// back to one hour.
//
// Panics if boundKey is nil — that is a wiring bug, not a runtime
// condition. An empty *return* from boundKey is the runtime case and
// is handled in Refresh: evidence bound to no key would hash to
// sha256(be64(operator_id)) with no key in the input, which a relying
// proxy could accept as internally consistent, so Refresh fails with
// ErrNoBoundKey instead of minting it.
func NewStubProvider(boundKey func() string, operatorID uint64, refreshInterval time.Duration) *StubProvider {
	if boundKey == nil {
		panic("tee.NewStubProvider: boundKey must not be nil")
	}
	if refreshInterval <= 0 {
		refreshInterval = time.Hour
	}
	return &StubProvider{
		boundKey:   boundKey,
		operatorID: operatorID,
		refresh:    refreshInterval,
		now:        time.Now,
	}
}

// Mode returns config.TEEModeStub.
func (p *StubProvider) Mode() string { return config.TEEModeStub }

// BoundKey reports the ephemeral recipient the next Refresh would
// bind to, or "" when the node currently holds none.
func (p *StubProvider) BoundKey() string { return p.boundKey() }

// Refresh produces a stub bundle bound to the current ephemeral
// recipient. CPUReport and GPUEAT are empty by construction.
func (p *StubProvider) Refresh(_ context.Context) (inject.TEEEvidenceBundle, error) {
	key := p.boundKey()
	if key == "" {
		return inject.TEEEvidenceBundle{}, ErrNoBoundKey
	}
	return inject.TEEEvidenceBundle{
		Mode:           config.TEEModeStub,
		NodePubkey:     key,
		OperatorID:     p.operatorID,
		ReportData:     ReportDataB64(key, p.operatorID),
		GeneratedAt:    p.now().UTC(),
		RefreshSeconds: int(p.refresh.Seconds()),
		Stub:           true,
	}, nil
}
