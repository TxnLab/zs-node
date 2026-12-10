/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	tdxverify "github.com/google/go-tdx-guest/verify"

	"github.com/TxnLab/zerosignal/go/attest"
)

// ErrChainUnavailable means Intel's PCS could not be reached, so no
// verdict was reached at all.
//
// DISTINCT FROM A CHAIN FAILURE, and the two lead to opposite actions.
// "The chain does not verify" is a claim that the upstream's evidence is
// forged; this one is a claim about our own connectivity and says nothing
// about the upstream. A caller that folds them together turns one Intel
// outage into "the gateway is lying" — the same conflation
// proto/go/zs guards against for the same reason.
//
// The boot gate treats both as fatal (there is no prior verdict to keep),
// while the lease refresher must not: an unreachable Intel is not grounds
// to tear down a lease whose keyset has not expired.
var ErrChainUnavailable = errors.New("upstreamattest: Intel PCS unreachable")

const (
	// chainBudget bounds the WHOLE verification. go-tdx-guest fetches
	// four artifacts sequentially, so the per-fetch timeout below can
	// otherwise outlast any deadline the caller meant to impose — the
	// lesson internal/tee's collateralBudget records.
	chainBudget = 20 * time.Second

	// chainFetchTimeout bounds ONE PCS request under that budget.
	chainFetchTimeout = 6 * time.Second

	// chainMaxBody is a memory backstop against a wedged endpoint, not a
	// shape assertion: the largest artifact is an issuer chain well under
	// 100 KB.
	chainMaxBody = 4 << 20
)

// chainHTTPClient carries no Timeout: deadlines come from the per-request
// context, per the project convention. Redirects are not followed — the
// default would chase up to ten hops, so an intercepted response could
// steer the fetch elsewhere while every error still named Intel.
var chainHTTPClient = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

// NewChainVerifier returns a Policy.VerifyChain.
//
// IT FETCHES FROM INTEL'S PCS DIRECTLY, not from tee.attestation.pccs_url,
// and the asymmetry with internal/tee is deliberate. That knob defaults to
// Phala's mirror because it picks the source a browser payer can ALSO
// reach, for collateral this node PUBLISHES about itself. Here we are the
// consumer, judging a Phala deployment — so taking the revocation and TCB
// documents from Phala's own mirror would let the party under appraisal
// choose which vintage we judge them by. Intel direct costs a CORS
// constraint we do not have and closes that.
//
// There is no cache and no stale-serve tier, unlike the proxy's copy: this
// runs once at boot and once per refresh_interval, per quote appraised. That
// is one quote for a router, and every admitted replica's under
// tinfoil-gateway/v1 (44 on 2026-12-10, appraised in 3.8 s at
// gatewayAppraisalConcurrency). A cache keyed by FMSPC is the change to make
// if that count outgrows the refresh timeout. The refresh cadence is itself
// the retry.
// It takes NO context of its own: the appraisal's context is passed per call,
// so the boot budget, the refresher's per-cycle timeout and SIGTERM all reach
// the Intel fetch. Capturing one at construction — which is what this used to
// do — meant none of them did: boot's 90s deadline could not bound a step that
// claimed to be inside it, and an ordinary shutdown could block for the 20s
// chainBudget with nothing able to abort it.
func NewChainVerifier() func(ctx context.Context, quote []byte) error {
	return verifyChain
}

func verifyChain(ctx context.Context, quote []byte) error {
	ctx, cancel := context.WithTimeout(ctx, chainBudget)
	defer cancel()

	g := &chainGetter{ctx: ctx}
	opts := tdxverify.DefaultOptions()
	opts.TrustedRoots = attest.IntelSGXRootCAs()

	// BOTH ON. Without collateral, verification degrades to "the
	// embedded PCK chain signs this quote and roots at Intel" — which a
	// revoked platform, or one at a TCB level Intel has since withdrawn,
	// satisfies perfectly.
	opts.GetCollateral = true
	opts.CheckRevocations = true

	// Replaces trust.DefaultHTTPSGetter, which is a RetryHTTPSGetter with
	// its own 2-minute budget over a bare http.Get on http.DefaultClient
	// — no timeout at all, and a context consulted only BETWEEN retries.
	// On exactly the condition this code must survive (PCS silent after
	// accepting the connection) that blocks for minutes inside a boot
	// gate.
	opts.Getter = g

	if err := rawTdxQuote(quote, opts); err != nil {
		// ASK THE GETTER RATHER THAN READ THE ERROR. The library
		// flattens "could not fetch" and "does not verify" into one
		// string, and they mean opposite things about the upstream.
		// The getter is per-call, so this cannot race, and it is exact
		// rather than a match on a message the library may reword.
		if fetchErr := g.err(); fetchErr != nil {
			return fmt.Errorf("%w: %v", ErrChainUnavailable, fetchErr)
		}
		return fmt.Errorf("upstreamattest: tdx quote chain: %w", err)
	}

	return chainVerdict(g.count(), g.err())
}

// rawTdxQuote is tdxverify.RawTdxQuote with a panic turned into a refusal:
// the library panics on some short or inconsistent quotes, and a Tinfoil
// document arrives over an unpinned fetch.
func rawTdxQuote(quote []byte, opts *tdxverify.Options) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed quote: %v", r)
		}
	}()
	return tdxverify.RawTdxQuote(quote, opts)
}

// chainVerdict is the two boundary assertions on the library's SUCCESS path.
//
// A SEPARATE FUNCTION SO IT CAN BE TESTED. Both guards are unreachable through
// verifyChain's own options — GetCollateral is an edit, not an input, and the
// current go-tdx-guest always surfaces a fetch failure as a verification
// failure, so every test that feeds a quote lands in the error branch above.
// Inlined, they were two unexecuted lines guarding the exact future they were
// written for.
//
// fetches counts SUCCEEDED fetches, not attempts. Counting attempts made the
// first guard unable to detect its own condition: the counter incremented before
// each request, so a run where every fetch FAILED still reported a non-zero
// count, and if the library ever treats a collateral fetch failure as non-fatal
// this would return a pass having read no revocation or TCB data at all.
func chainVerdict(fetches int, fetchErr error) error {
	// A PASS THAT CONSULTED NO COLLATERAL IS NOT A PASS. A genuine quote
	// verifies either way, so the only observable difference is that no PCS
	// request was made — which is to say, the check did nothing.
	if fetches == 0 {
		return errors.New("upstreamattest: chain verification consulted no Intel collateral, " +
			"so revocation and TCB checks were skipped — not a verdict to admit an upstream on")
	}
	// The recorded fetch error is consulted on the success path too, for the
	// same reason: reading it only in the failure branch assumed the library
	// always surfaces a fetch failure as a verification failure, which is its
	// behavior today and not a property this code should depend on.
	// ErrChainUnavailable rather than a hard refusal, because a fetch that did
	// not happen reached no verdict — the distinction the lease branches on.
	if fetchErr != nil {
		return fmt.Errorf("%w: the chain verified, but at least one collateral fetch failed "+
			"(%v), so revocation or TCB data may not have been read", ErrChainUnavailable, fetchErr)
	}
	return nil
}

// chainGetter is a trust.HTTPSGetter for ONE verification, recording
// whether any fetch failed so the caller can tell an outage from a
// refusal.
type chainGetter struct {
	ctx context.Context

	mu       sync.Mutex
	fetches  int
	fetchErr error
}

func (g *chainGetter) Get(url string) (map[string][]string, []byte, error) {
	if err := g.ctx.Err(); err != nil {
		g.record(err)
		return nil, nil, err
	}
	header, body, err := g.get(url)
	if err != nil {
		g.record(err)
		return header, body, err
	}
	// Counted only on SUCCESS. Incrementing before the request made
	// verifyChain's zero-fetch guard blind to the case it exists for — a run
	// where every fetch failed still looked like collateral had been consulted.
	g.mu.Lock()
	g.fetches++
	g.mu.Unlock()
	return header, body, err
}

func (g *chainGetter) get(url string) (map[string][]string, []byte, error) {
	ctx, cancel := context.WithTimeout(g.ctx, chainFetchTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := chainHTTPClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	// A non-2xx is recorded as a FETCH failure, not a verification one:
	// Intel answering 500 is evidence about Intel, not about the quote.
	if resp.StatusCode >= 300 {
		return nil, nil, fmt.Errorf("GET %s returned %d", url, resp.StatusCode)
	}

	// One byte past the cap, so truncation is detectable. A plain
	// LimitReader returns a short body with a nil error, which the
	// library would then fail to parse — reported as a bad document
	// rather than as our own cap.
	body, err := io.ReadAll(io.LimitReader(resp.Body, chainMaxBody+1))
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", url, err)
	}
	if len(body) > chainMaxBody {
		return nil, nil, fmt.Errorf("%s returned more than %d bytes", url, chainMaxBody)
	}
	return resp.Header, body, nil
}

// record keeps the FIRST failure. go-tdx-guest aborts collateral
// gathering at the first failed Get, so the first is the one that ended
// the attempt; a later one would describe a fetch that never mattered.
func (g *chainGetter) record(err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.fetchErr == nil {
		g.fetchErr = err
	}
}

func (g *chainGetter) err() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fetchErr
}

func (g *chainGetter) count() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.fetches
}
