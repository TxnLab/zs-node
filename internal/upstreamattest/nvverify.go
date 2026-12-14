/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/x509"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// nvBudget bounds the NVIDIA half of one replica's appraisal. Its network
// steps are RIM fetches, cached for the process, and OCSP queries, cached
// for a day, so a warm refresh makes few or none.
const nvBudget = 30 * time.Second

// nvOCSPParallel bounds one replica's OCSP queries in flight.
const nvOCSPParallel = 8

// NewNVIDIAVerifier returns a TinfoilPolicy.VerifyGPUs: each GPU's
// measurements against the RIMs NVIDIA signs for its driver and VBIOS, and
// every certificate behind them and behind the GPU's own chain against
// NVIDIA's OCSP responder. apiKey (NODE_NVIDIA_ATTESTATION_KEY) is sent to
// the RIM service when set; it requires none today.
//
// It is NVIDIA's local verifier's procedure, which is what Tinfoil's enclave
// runs once at boot, run here on every appraisal against our nonce.
func NewNVIDIAVerifier(apiKey string) func(ctx context.Context, gpus []*NVIDIAGPU, now time.Time) error {
	v := &nvVerifier{
		rims: &nvRIMStore{client: chainHTTPClient, apiKey: apiKey},
		ocsp: &nvOCSP{client: chainHTTPClient},
	}
	return v.verify
}

type nvVerifier struct {
	rims *nvRIMStore
	ocsp *nvOCSP
}

// verify returns a refusal if any GPU earns one, and otherwise the first
// availability failure, so an NVIDIA outage at one step cannot stand in for a
// refusal another step would reach.
func (v *nvVerifier) verify(ctx context.Context, gpus []*NVIDIAGPU, now time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, nvBudget)
	defer cancel()

	var unavailable error
	// note keeps an availability failure for later and returns a refusal.
	note := func(err error) error {
		if err != nil && unreachable(err) {
			if unavailable == nil {
				unavailable = err
			}
			return nil
		}
		return err
	}
	type pair struct{ cert, issuer *x509.Certificate }
	var revocable []pair
	seen := map[string]bool{}
	revocation := func(chain []*x509.Certificate, from int) {
		for i := from; i < len(chain)-1; i++ {
			if k := nvOCSPKey(chain[i], chain[i+1]); !seen[k] {
				seen[k] = true
				revocable = append(revocable, pair{chain[i], chain[i+1]})
			}
		}
	}

	for _, g := range gpus {
		driver, err := v.rims.get(ctx, g.driverRIMID(), now)
		if err := note(err); err != nil {
			return err
		}
		vbios, err := v.rims.get(ctx, g.vbiosRIMID(), now)
		if err := note(err); err != nil {
			return err
		}
		if driver != nil && vbios != nil {
			if err := nvCompare(g, driver, vbios); err != nil {
				return err
			}
			revocation(driver.chain, 0)
			revocation(vbios.chain, 0)
		}
		// The leaf is the firmware's per-boot key, which NVIDIA's responder
		// does not track; the BROM certificate and the CAs above it are.
		revocation(g.chain, 1)
	}
	// A cold boot asks about every GPU's BROM certificate, one per chip, so in
	// series an eight-GPU replica's queries could outrun the budget and read as
	// an outage.
	errs := make([]error, len(revocable))
	sem := make(chan struct{}, nvOCSPParallel)
	var wg sync.WaitGroup
	for i, p := range revocable {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			errs[i] = v.ocsp.check(ctx, p.cert, p.issuer, now)
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err := note(err); err != nil {
			return err
		}
	}
	return unavailable
}

// gpuSummary records what the verdict's GPUs run, each value the sorted
// distinct ones across them.
func gpuSummary(gpus []*NVIDIAGPU, m map[string]string) {
	distinct := func(f func(*NVIDIAGPU) string) string {
		var vs []string
		for _, g := range gpus {
			vs = append(vs, f(g))
		}
		slices.Sort(vs)
		return strings.Join(slices.Compact(vs), ",")
	}
	m["gpus"] = strconv.Itoa(len(gpus))
	m["gpu_arch"] = distinct(func(g *NVIDIAGPU) string { return g.chip })
	m["gpu_driver"] = distinct(func(g *NVIDIAGPU) string { return g.driver })
	m["gpu_vbios"] = distinct(func(g *NVIDIAGPU) string { return g.vbios })
}
