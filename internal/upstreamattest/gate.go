/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"fmt"
	"time"
)

// Gate is one configured ACI/1 upstream, and Run is the whole check.
//
// ONE function for both the boot gate and every lease refresh, rather than
// a strict boot path and a cheaper periodic one. The cheap version is the
// tempting shape — re-fetch the report, confirm not_after moved — and it is
// exactly how a redeploy onto unappraised code inherits the previous
// verdict. Every refresh therefore re-runs the policy from scratch.
type Gate struct {
	Client *Client
	Policy Policy

	// DeclaredModels are the ids this node advertises, which the
	// catalog gate holds to Policy.RequireUpstreamProviders. Empty
	// means the gate cannot run and Run refuses: a node that declares
	// nothing has nothing to serve, so this is a misconfiguration
	// rather than a vacuous pass.
	DeclaredModels []string

	// nonce overrides the fresh-nonce source, and is unexported and
	// test-only for the reason TestGate_EachRunSendsAFreshNonce states: a
	// reused nonce reduces the whole binding to "this enclave existed
	// once", which a recording satisfies. No production construction site
	// sets it, and the default path is what that test exercises.
	//
	// It exists because the captured gateway report is bound to the nonce it
	// was captured with, so without a seam here NO test can reach the steps
	// AFTER the appraisal — which is where the pin, the catalog gate and the
	// rollback live.
	nonce func() (string, error)
}

// Run performs a full appraisal and leaves the client pinned to the
// channel it verified.
//
// STEP ORDER IS THE PROPERTY. The catalog gate runs LAST, after the pin is
// installed, so the model list it judges came from the enclave just
// appraised rather than from whatever happened to terminate TLS. Hoisting
// it — the obvious optimization, since a catalog refusal is the cheapest
// way to fail — would let an interposer answer the one question that
// decides where prompts go.
func (g *Gate) Run(ctx context.Context, now time.Time) (*Verdict, error) {
	if len(g.DeclaredModels) == 0 {
		return nil, fmt.Errorf("upstreamattest: no declared models to gate; " +
			"an upstream verifier over an empty catalog asserts nothing")
	}

	newNonce := g.nonce
	if newNonce == nil {
		newNonce = Nonce
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}
	rep, err := g.Client.FetchAttestation(ctx, nonce)
	if err != nil {
		return nil, err
	}

	v, err := Appraise(ctx, rep, nonce, g.Policy, now)
	if err != nil {
		return nil, err
	}

	ks, err := rep.Attestation.Keyset()
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: decode keyset: %w", err)
	}
	live, err := g.Client.LiveSPKI(ctx)
	if err != nil {
		return nil, err
	}
	if err := v.BindChannel(ks, g.Client.Host(), live); err != nil {
		return nil, err
	}
	if err := g.pinAndGateCatalog(ctx, v); err != nil {
		return nil, err
	}
	return v, nil
}

// pinAndGateCatalog installs v's pin and reads the catalog through it.
//
// THE PIN IS INSTALLED BEFORE THE CATALOG GATE AND ROLLED BACK IF IT FAILS.
//
// Both halves are load-bearing and they pull in opposite directions. The pin
// must come first, because /v1/models has to be read through it — otherwise the
// list of who-serves-what comes from whatever answers that hostname rather than
// from the appraised enclave, and the catalog gate is the check that keeps
// prompts out of the gateway's non-Phala backends.
//
// But a failed run must leave no new pin. Without the rollback, a refresh that
// appraised a NEW deployment, pinned it, and then failed the catalog gate on a
// 5xx left the client bound to that deployment while the error was classified
// unreachable — so the OLD verdict (old keyset digest, old carve-outs) stayed
// live alongside the NEW pin, with the one check that would have caught the
// mismatch being the one that got skipped.
//
// SPLIT OUT OF Run SO IT CAN BE TESTED. Reaching this through Run needs a signed
// report whose keyset names a host a test can serve on, and the captured fixture
// names the four real gateway domains — so every line here, both rollback call
// sites included, was unexecuted. Taking a *Verdict rather than a report is what
// makes it drivable: the pin and the catalog are all it needs, and neither comes
// from the signed document.
func (g *Gate) pinAndGateCatalog(ctx context.Context, v *Verdict) error {
	previous := g.Client.PinnedSPKI()
	g.Client.PinSPKI(v.SPKI)
	rollback := func() {
		if previous != "" && previous != v.SPKI {
			g.Client.PinSPKI(previous)
		}
	}

	models, err := g.Client.FetchModels(ctx)
	if err != nil {
		rollback()
		return err
	}
	if err := CheckModelProviders(models, g.DeclaredModels, g.Policy.RequireUpstreamProviders); err != nil {
		rollback()
		return err
	}
	return nil
}
