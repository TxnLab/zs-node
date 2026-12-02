/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"log/slog"
	"strings"
	"sync"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// enrichDigestDeep writes the WHOLE verdict, never a delta.
//
// Its two reads — advertisedModels' and its own — are of the snapshot POINTER,
// not of one value, so a publish landing between them leaves the entry carrying
// halves of two different verdicts. inject.OperatorDetailsModel's own godoc
// calls those halves mutually exclusive.
//
// This is asserted from a DIRTY entry rather than a zero one, because that is
// the only way to tell "writes the right value" from "leaves whatever was
// already there". Every field the opposite verdict would have set is
// pre-populated with the wrong answer, so a missing clear shows up as a
// contradiction rather than as a zero value.
func TestEnrichDigestDeep_RewritesBothHalvesFromADirtyEntry(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)

	t.Run("a verifiable verdict clears an unverifiable entry", func(t *testing.T) {
		srv := snapshotServer(t, map[string]weightsResult{
			"m": {Digest: digest, Trust: config.WeightsTrustRuntimeAttested, RegistryMatch: config.WeightsRegistryMatched},
		})
		m := &inject.OperatorDetailsModel{
			ID: "m",
			// What advertisedModels would have written from the EARLIER snapshot.
			WeightsUnverifiable:       true,
			WeightsUnverifiableReason: "no_local_weights",
		}
		srv.enrichDigestDeep(t.Context(), m)

		if m.WeightsUnverifiable {
			t.Error("weights_unverifiable stayed true beside a runtime_attested digest — the two " +
				"halves are mutually exclusive and this entry claims both")
		}
		if m.WeightsUnverifiableReason != "" {
			t.Errorf("reason %q survived onto a verifiable entry", m.WeightsUnverifiableReason)
		}
		if m.WeightsDigest != digest {
			t.Errorf("weights_digest = %q, want %q — the deep path must publish the digest it "+
				"took its trust tier from, not whatever an earlier snapshot left", m.WeightsDigest, digest)
		}
	})

	t.Run("an unverifiable verdict clears a digest", func(t *testing.T) {
		srv := snapshotServer(t, map[string]weightsResult{
			"m": {Reason: "no_local_weights"},
		})
		m := &inject.OperatorDetailsModel{ID: "m", WeightsDigest: digest}
		srv.enrichDigestDeep(t.Context(), m)

		if !m.WeightsUnverifiable {
			t.Error("weights_unverifiable was not set")
		}
		if m.WeightsDigest != "" {
			t.Errorf("weights_digest %q survived beside unverifiable:true", m.WeightsDigest)
		}
	})
}

// The publish must be atomic from a reader's point of view: the snapshot is
// handed over through an atomic.Pointer precisely so no reader ever sees a map
// mid-fill. Storing before the loop turns that into a shared mutable map, which
// -race can see only if something actually reads while the pass runs.
func TestWeightsSnapshot_PublishIsAtomicUnderReaders(t *testing.T) {
	digest := "sha256:" + strings.Repeat("cd", 32)
	p := &flakyAttestingProvider{
		fakeProvider: &fakeProvider{discovered: map[string]llm.DiscoveredModel{"m": {ContextWindow: 4096}}},
		failures:     1,
		err:          refusedDial(),
		integrity:    map[string]llm.ModelWeightsIntegrity{"m": {Digest: digest, Verified: true}},
	}
	srv := bootRetryServer(t, p, digest)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				m := &inject.OperatorDetailsModel{ID: "m"}
				srv.enrichDigestDeep(t.Context(), m)
				// A reader must never observe the contradictory pair, whichever
				// snapshot it caught.
				if m.WeightsUnverifiable && m.WeightsDigest != "" {
					t.Errorf("observed a digest beside unverifiable:true — the snapshot was read "+
						"mid-publish: %q", m.WeightsDigest)
					return
				}
			}
		}()
	}

	srv.ComputeWeightsDigestsAtBoot(t.Context())
	close(stop)
	wg.Wait()
}

func snapshotServer(t *testing.T, snap map[string]weightsResult) *Server {
	t.Helper()
	cfg := weightsCfg(map[string]config.ModelConfig{"m": {Pricing: priced(), Source: "hf:org/repo"}})
	srv := New(cfg, slog.New(slog.DiscardHandler), &fakeProvider{}, mustEmptyKeystore(t))
	srv.weightsDigests.Store(&snap)
	return srv
}
