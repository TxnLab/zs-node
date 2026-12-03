/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
	"github.com/TxnLab/zs-node/internal/upstreamgate"
)

const secUpstream = "Upstream attestation"

// newUpstreamGate is upstreamgate.New's shape, so a test can hand doctor an
// appraiser that needs no live upstream.
type newUpstreamGate func(*config.Config, string) (upstreamattest.Appraiser, *upstreamattest.Client, error)

// checkUpstreamAttestation runs the appraisal the daemon runs before it serves
// (upstreamgate), so doctor fails where the daemon refuses to start. Boot is
// fatal on every failure, an unreachable upstream or vendor included, since a
// node with no first verdict has nothing to advertise; the row fails the same.
func checkUpstreamAttestation(ctx context.Context, rep *doctorReport, cfg *config.Config) {
	checkUpstreamAttestationWith(ctx, rep, cfg, upstreamgate.New)
}

func checkUpstreamAttestationWith(ctx context.Context, rep *doctorReport, cfg *config.Config, newGate newUpstreamGate) {
	ua := cfg.TEE.UpstreamAttestation
	if !ua.Enabled() {
		return
	}
	const label = "upstream appraisal"
	// The key the daemon would use; a placeholder for an unset env var would
	// draw a 401 that means nothing, and checkAPIKey already reports it.
	apiKey := cfg.LLM.OpenAI.APIKey
	if apiKey == apiKeyPlaceholder {
		apiKey = ""
	}
	gate, _, err := newGate(cfg, apiKey)
	if err != nil {
		rep.fail(secUpstream, label, "the daemon builds the same appraisal at boot and refuses to start on this.", err.Error())
		return
	}

	ctx, cancel := context.WithTimeout(ctx, upstreamgate.BootBudget)
	defer cancel()
	v, err := gate.Run(ctx, time.Now())
	if err != nil {
		rep.fail(secUpstream, label,
			"the daemon runs this same appraisal before it serves, and refuses to start while it fails. "+
				"A network error or a 5xx from the upstream, AMD or Intel is an outage to retry; anything else is a refusal of what the upstream runs.",
			err.Error())
		return
	}
	detail := fmt.Sprintf("%s at %s, keyset %s, verdict valid until %s",
		ua.Protocol, cfg.LLM.OpenAI.BaseURL, shortDigest(v.KeysetDigest), v.NotAfter.UTC().Format(time.RFC3339))
	if v.RepoCommit != "" {
		detail += ", release " + v.RepoCommit
	}
	rep.ok(secUpstream, label, detail)
	// A pass carrying concessions is a weaker statement than one without, as
	// the daemon's boot log says too.
	for _, c := range v.CarveOuts {
		rep.warn(secUpstream, "policy concession",
			"the appraisal passed because tee.upstream_attestation.allow_root_backdoor_env permits this; the measurement does not pin what runs, and payers see the concession.",
			c)
	}
	for _, l := range v.LegacyModelRepos {
		rep.warn(secUpstream, "model enclave pin",
			"admitted on the entry's old repository label, which no longer names what the router verifies; "+
				"list the config-registry project in tee.upstream_attestation.require_model_repos instead, as a later release will refuse the label.",
			l)
	}
}

func shortDigest(d string) string {
	if len(d) > 16 {
		return d[:16] + "…"
	}
	return d
}
