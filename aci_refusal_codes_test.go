/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"net/http"
	"testing"

	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// TestACIRefusalCodes_TheTwoCopiesAgree.
//
// The ACI/1 refusal codes exist twice: as the spec constants in
// upstreamattest (CodeUpstreamVerificationFailed / CodeSessionNotAccepted) and
// as bare literals in llm's aciVerificationRefusalCodes, which is the copy every
// live branch reads. They cannot be shared directly — llm must not import
// upstreamattest, or the gateway's HTTP client and its Intel chain verifier end
// up behind every provider in the tree — so the constants have no consumer at
// all and the live copy is the untethered one.
//
// THIS TEST IS THE TETHER, and it lives in the root package because that is the
// only one importing both. Without it, a code renamed on the spec side leaves
// the retry and normalization exemptions silently keyed to a string the gateway
// no longer sends: the whole guard goes inert with every suite green, which is
// the "a derived constant is unpinned" shape.
func TestACIRefusalCodes_TheTwoCopiesAgree(t *testing.T) {
	for _, code := range []string{
		upstreamattest.CodeUpstreamVerificationFailed,
		upstreamattest.CodeSessionNotAccepted,
	} {
		t.Run(code, func(t *testing.T) {
			uerr := &llm.UpstreamError{Status: http.StatusServiceUnavailable, Code: code}
			if !llm.IsACIVerificationRefusal(uerr) {
				t.Errorf("llm does not recognize %q as a verification refusal. The spec-side "+
					"constant and llm's own literal list have diverged, so both the retry "+
					"exemption and the error-code exemption are keyed to a string the "+
					"gateway no longer sends — inert, with nothing else failing.", code)
			}
		})
	}

	// The negative control. Without it a build where IsACIVerificationRefusal
	// returned true unconditionally would pass every case above — and that
	// build would exempt every transient 503 in the node from both the retry
	// budget and overload normalization.
	for _, code := range []string{"", "1305", "provider_overloaded", "rate_limit_exceeded"} {
		if llm.IsACIVerificationRefusal(&llm.UpstreamError{Status: http.StatusServiceUnavailable, Code: code}) {
			t.Errorf("IsACIVerificationRefusal accepted %q; every transient 503 would then "+
				"escape the retry budget and the overload mapping", code)
		}
	}
}
