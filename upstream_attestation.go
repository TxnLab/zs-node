/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
	"github.com/TxnLab/zs-node/internal/upstreamgate"
)

// The Attestors must satisfy the provider's seam. Asserted at the wiring rather
// than in either package: llm does not import upstreamattest (that dependency
// would put a gateway HTTP client and an Intel chain verifier behind every
// provider in the tree) and upstreamattest does not import llm, so this file is
// the only place the two meet.
var (
	_ llm.UpstreamAttestor = (*upstreamattest.Attestor)(nil)
	_ llm.UpstreamAttestor = (*upstreamattest.TinfoilAttestor)(nil)
	_ llm.UpstreamAttestor = (*upstreamattest.TinfoilGatewayAttestor)(nil)
)

// buildUpstreamGate is upstreamgate.New, a variable so a test can drive
// setUpUpstreamAttestation's protocol dispatch and transport check without
// the network.
var buildUpstreamGate = upstreamgate.New

// setUpUpstreamAttestation runs the boot gate for the configured protocol and
// returns the live verifier, or (nil, nil) when the feature is not configured.
//
// FATAL ON FAILURE, unlike verifyZDRCoverage's fail-open. That check asks
// whether a zero-retention route EXISTS and a bad minute at openrouter.ai must
// not down the fleet; this one establishes the claim the node is about to
// advertise, and a node that starts without it advertises evidence it does not
// have. There is no degraded mode: the tier is either backed or not offered.
//
// It runs BEFORE the provider is built, which is not an ordering preference.
// The provider needs the pinned transport and the attestor, and both come out
// of this appraisal — so a provider constructed first would necessarily exist,
// briefly, able to send prompts over an unpinned channel.
//
// The appraisal itself comes from upstreamgate, which doctor runs too.
func setUpUpstreamAttestation(
	ctx context.Context,
	cfg *config.Config,
	log *slog.Logger,
) (*upstreamAttestation, error) {
	gate, client, err := buildUpstreamGate(cfg, cfg.LLM.OpenAI.APIKey)
	if err != nil || gate == nil {
		return nil, err
	}
	ulog := log.With(slog.String("component", "upstreamattest"))
	if gw, ok := gate.(*upstreamattest.TinfoilGatewayGate); ok {
		gw.Log = ulog
	}

	bootCtx, cancel := context.WithTimeout(ctx, upstreamgate.BootBudget)
	defer cancel()
	start := time.Now()
	v, err := gate.Run(bootCtx, start)
	if err != nil {
		return nil, err
	}
	lease := upstreamattest.NewLease(gate, v, cfg.TEE.UpstreamAttestation.ResolvedRefreshInterval(), ulog)

	var out *upstreamAttestation
	switch cfg.TEE.UpstreamAttestation.Protocol {
	case config.TEEUpstreamProtocolTinfoilGatewayV1:
		// No pin: the gateway is no enclave. Each prompt is sealed to an
		// admitted enclave's key instead, by the transport.
		return bootedTinfoilGateway(cfg, client, lease, v, time.Since(start), log), nil
	case config.TEEUpstreamProtocolTinfoilV3:
		out = bootedTinfoil(cfg, client, lease, v, log)
	default:
		out = bootedACI(cfg, client, lease, v, log, ulog)
	}

	// The pinned transport must exist by now — the gate installs it before
	// it returns — and a nil here would mean the provider falls back to the
	// default transport, which is the whole attack the pin exists to close.
	out.Transport = client.PinnedTransport()
	if out.Transport == nil {
		return nil, fmt.Errorf("the appraisal passed but installed no pinned transport; " +
			"refusing to send prompts over an unpinned channel")
	}
	return out, nil
}

// bootedACI is the ACI half of setUpUpstreamAttestation after the appraisal.
func bootedACI(cfg *config.Config, client *upstreamattest.Client, lease *upstreamattest.Lease, v *upstreamattest.Verdict, log, ulog *slog.Logger) *upstreamAttestation {
	log.Info("aci upstream appraised",
		slog.String("base_url", cfg.LLM.OpenAI.BaseURL),
		slog.String("keyset_digest", v.KeysetDigest),
		slog.String("compose_hash", v.ComposeHash),
		slog.String("os_image_hash", v.OSImageHash),
		slog.String("app_id", v.AppID),
		slog.Time("lease_expires_at", v.NotAfter),
		slog.Any("carve_outs", v.CarveOuts),
	)
	// A pass carrying concessions is a weaker statement than a pass
	// without, and this is the only place an operator is told which one
	// they got. It is a WARN rather than an Info line because the
	// concession is theirs to have made, and the appraisal it bought is
	// published to payers either way.
	for _, c := range v.CarveOuts {
		log.Warn("aci upstream appraisal conceded a policy rule; a clean result "+
			"here does not mean the measurement pins what runs",
			slog.String("carve_out", c))
	}

	return &upstreamAttestation{
		Protocol:  inject.UpstreamProtocolACI1,
		ReportURL: strings.TrimRight(cfg.LLM.OpenAI.BaseURL, "/") + upstreamattest.PathAttestation,
		Lease:     lease,
		Attestor:  upstreamattest.NewAttestor(client, lease, ulog),
		Verdict:   v,
	}
}

// bootedTinfoil is the Tinfoil half of setUpUpstreamAttestation after the
// appraisal.
func bootedTinfoil(cfg *config.Config, client *upstreamattest.Client, lease *upstreamattest.Lease, v *upstreamattest.Verdict, log *slog.Logger) *upstreamAttestation {
	log.Info("tinfoil upstream appraised",
		slog.String("base_url", cfg.LLM.OpenAI.BaseURL),
		slog.String("release", v.RepoCommit),
		slog.String("release_digest", v.ImageDigest),
		slog.String("keyset_digest", v.KeysetDigest),
		slog.Time("lease_expires_at", v.NotAfter),
	)
	return newTinfoilUpstreamAttestation(client, lease, v)
}

// newTinfoilUpstreamAttestation is bootedTinfoil without the log line, so a
// test can build one without a live router.
func newTinfoilUpstreamAttestation(client *upstreamattest.Client, lease *upstreamattest.Lease, v *upstreamattest.Verdict) *upstreamAttestation {
	return &upstreamAttestation{
		Protocol: inject.UpstreamProtocolTinfoilV3,
		// The document hangs off the host root and needs no key, so this
		// is a URL a payer can genuinely fetch with a nonce of their own.
		ReportURL: client.HostRoot() + upstreamattest.TinfoilAttestationPath,
		Lease:     lease,
		Attestor:  upstreamattest.NewTinfoilAttestor(lease),
		Verdict:   v,
	}
}

// bootedTinfoilGateway is the tinfoil-gateway/v1 half of
// setUpUpstreamAttestation after the appraisal.
func bootedTinfoilGateway(cfg *config.Config, client *upstreamattest.Client, lease *upstreamattest.Lease, v *upstreamattest.Verdict, took time.Duration, log *slog.Logger) *upstreamAttestation {
	// took against the budget is the headroom the appraisal of every replica
	// has; a refresh runs the same appraisal under the lease's own timeout.
	log.Info("tinfoil gateway enclaves appraised",
		slog.String("base_url", cfg.LLM.OpenAI.BaseURL),
		slog.Int("enclaves", len(v.Enclaves)),
		slog.Duration("took", took),
		slog.Duration("budget", upstreamgate.BootBudget),
		slog.String("releases", v.RepoCommit),
		slog.String("keyset_digest", v.KeysetDigest),
		slog.Time("lease_expires_at", v.NotAfter),
	)
	return newTinfoilGatewayUpstreamAttestation(client, lease, v)
}

// newTinfoilGatewayUpstreamAttestation is bootedTinfoilGateway without the
// log line.
func newTinfoilGatewayUpstreamAttestation(client *upstreamattest.Client, lease *upstreamattest.Lease, v *upstreamattest.Verdict) *upstreamAttestation {
	return &upstreamAttestation{
		Protocol: inject.UpstreamProtocolTinfoilGatewayV1,
		// The gateway relays a replica's document for the enclave= a payer
		// names, from Enclaves, with the payer's own nonce.
		ReportURL: client.HostRoot() + upstreamattest.TinfoilAttestationPath,
		Lease:     lease,
		Attestor:  upstreamattest.NewTinfoilGatewayAttestor(lease),
		Verdict:   v,
		Transport: upstreamattest.NewGatewayTransport(lease, nil),
	}
}

// Evidence reports what the node should publish about its upstream right
// now, for the TEE evidence bundle. Nil when a is nil or the lease is not
// live.
//
// POINTERS AND DIGESTS, NEVER THE UPSTREAM'S EVIDENCE. The report is ~51 KB
// and the session blobs ~267 KB, so carrying them would bloat every
// /v1/zs/attestation fetch — and it would be weaker evidence besides: a payer
// re-fetching report_url with THEIR OWN nonce gets a freshness guarantee that
// a recording of ours cannot provide. The node's own verdict is deliberately
// absent: this block is not bound into report_data, and a verdict is the one
// thing a payer must never take from the party under appraisal.
//
// It returns nil on a revoked or lapsed lease rather than the last good
// verdict. Publishing that would advertise evidence the node has stopped
// being able to produce, and the whole point of the honesty field below is
// that the advertisement cannot outrun the appraisal.
func (a *upstreamAttestation) Evidence(baseURL string) *inject.UpstreamAttestation {
	if a == nil {
		return nil
	}
	v, err := a.Lease.Verdict()
	if err != nil {
		return nil
	}
	return &inject.UpstreamAttestation{
		Protocol:       a.Protocol,
		BaseURL:        baseURL,
		ReportURL:      a.ReportURL,
		KeysetDigest:   v.KeysetDigest,
		VerifiedAt:     v.VerifiedAt,
		LeaseExpiresAt: v.NotAfter,
		// THE HONESTY FIELD. Copied so a consumer cannot mutate the
		// live verdict's slice, and carried even when empty is the
		// normal case — an appraisal that conceded nothing publishes
		// nothing here, and one that conceded says so.
		CarveOuts: append([]string(nil), v.CarveOuts...),
		Enclaves:  v.PublishedEnclaves(),
	}
}

// upstreamAttestation is what the boot gate hands the rest of the daemon.
type upstreamAttestation struct {
	// Protocol and ReportURL are what Evidence publishes: the verifier
	// class a payer must recognize, and where that protocol's document
	// lives.
	Protocol  string
	ReportURL string

	Lease *upstreamattest.Lease

	// Attestor is held as the CONSUMER's interface, not as the concrete
	// type, so the provider wiring can be driven against a stub. The
	// wiring is the part that silently reverts: a passthrough built
	// without it forwards prompts with no constraint pinned and no receipt
	// checked, and every other test in the tree still passes.
	Attestor llm.UpstreamAttestor

	Verdict *upstreamattest.Verdict

	// Transport is the SPKI-pinned RoundTripper the LLM provider must use.
	// Sending inference over anything else would leave the channel binding
	// decorating the appraisal while the prompts themselves travelled
	// wherever the web PKI allowed.
	Transport http.RoundTripper
}
