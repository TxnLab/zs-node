/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"strings"
	"testing"
)

// Each challenged attestation makes the enclave mint a quote. The server
// tests build their own limiter, so nothing else notices this bucket's
// default, its gate on the limiter, or its validation going away; the
// limiter treats a missing bucket as unlimited.
func TestRateLimits_AttestationNonce(t *testing.T) {
	if got := defaults().Zs.RateLimits.AttestationNonce; got != (RateLimitBucket{RPS: 1, Burst: 5}) {
		t.Errorf("default attestation_nonce = %+v, want 1 rps / burst 5", got)
	}

	on := true
	only := RateLimitsConfig{Enabled: &on, AttestationNonce: RateLimitBucket{RPS: 1, Burst: 5}}
	if !only.Active() {
		t.Error("a config whose only live bucket is attestation_nonce builds no limiter")
	}

	bad := RateLimitsConfig{AttestationNonce: RateLimitBucket{RPS: -1, Burst: 5}}
	err := validateRateLimits(&bad)
	if err == nil || !strings.Contains(err.Error(), "zs.rate_limits.attestation_nonce.rps") {
		t.Errorf("negative attestation_nonce rps: err = %v, want one naming the field", err)
	}
}
