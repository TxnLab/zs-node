/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	// Embed the IANA timezone database so zs_get_time can resolve named
	// zones (e.g. "Asia/Tokyo") regardless of whether the runtime image has
	// /usr/share/zoneinfo — the node ships FROM scratch. This is the binary's
	// only consumer of named timezones, so the embed (≈450 KB) is what makes
	// the feature deployment-independent instead of relying on a Dockerfile
	// zoneinfo copy.
	_ "time/tzdata"

	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/gcplog"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/algodcache"
	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/build"
	"github.com/TxnLab/zs-node/internal/cli"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/eviction"
	"github.com/TxnLab/zs-node/internal/favicon"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/llm/comfyui"
	"github.com/TxnLab/zs-node/internal/llm/comfyui/builtin"
	"github.com/TxnLab/zs-node/internal/nfd"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/publicip"
	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/server"
	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/tee"
	nodetls "github.com/TxnLab/zs-node/internal/tls"
	"github.com/TxnLab/zs-node/internal/tls/dns"
	"github.com/TxnLab/zs-node/internal/tls/ipsync"
	"github.com/TxnLab/zs-node/internal/tools"
	"github.com/TxnLab/zs-node/internal/tools/gettime"
	"github.com/TxnLab/zs-node/internal/tools/imageedit"
	"github.com/TxnLab/zs-node/internal/tools/imagegen"
	"github.com/TxnLab/zs-node/internal/tools/imagesearch"
	"github.com/TxnLab/zs-node/internal/tools/webread"
	"github.com/TxnLab/zs-node/internal/tools/websearch"
)

// teeEgressWarning returns the egress built-in tools a confidential node is
// about to serve, or nil when there is nothing to warn about.
//
// Split out of buildToolRegistry so the condition is testable. It is the
// entire replacement for the startup refusal validateTEE no longer performs,
// so an edit that quietly made it unreachable would remove the operator's only
// notice while every other test stayed green.
func teeEgressWarning(cfg *config.Config) []string {
	if !cfg.TEE.Enabled() {
		return nil
	}
	return cfg.EgressBuiltinTools()
}

// buildToolRegistry constructs the enabled tool registry from config.
// Returns nil when the built-in tools subsystem is globally disabled.
// Per-tool disables short-circuit the individual constructors. Every
// enabled tool advertises itself on /v1/zs/details and is
// dispatched from the chat→tool→chat loop in the request handler.
func buildToolRegistry(cfg *config.Config, log *slog.Logger) *tools.Registry {
	if !cfg.Zs.BuiltinTools.IsEnabled() {
		log.Info("builtin tools: disabled by config")
		return nil
	}
	reg := tools.NewRegistry()
	if cfg.Zs.BuiltinTools.WebSearch.IsEnabled() {
		reg.Register(websearch.New(websearch.Config{
			MaxResults: cfg.Zs.BuiltinTools.WebSearch.MaxResults,
			SafeSearch: websearch.SafeSearch(cfg.Zs.BuiltinTools.WebSearch.SafeSearch),
			Timeout:    cfg.Zs.BuiltinTools.WebSearch.Timeout,
			Logger:     log,
		}))
	}
	if cfg.Zs.BuiltinTools.ImageSearch.IsEnabled() {
		reg.Register(imagesearch.New(imagesearch.Config{
			MaxResults: cfg.Zs.BuiltinTools.ImageSearch.MaxResults,
			SafeSearch: imagesearch.SafeSearch(cfg.Zs.BuiltinTools.ImageSearch.SafeSearch),
			Timeout:    cfg.Zs.BuiltinTools.ImageSearch.Timeout,
			Logger:     log,
		}))
	}
	if cfg.Zs.BuiltinTools.WebRead.IsEnabled() {
		if cfg.Zs.BuiltinTools.WebRead.AllowPrivateTargets {
			// Loud, because this turns every readable URL into a potential
			// probe of the operator's own LAN and cloud metadata endpoint.
			// Mirrors the relay forwarder's dev opt-out.
			log.Warn("builtin tools: web_read SSRF guard DISABLED " +
				"(zs.builtin_tools.web_read.allow_private_targets=true) — dev/localnet only, never production")
		}
		reg.Register(webread.New(webread.Config{
			MaxBytes:            cfg.Zs.BuiltinTools.WebRead.MaxBytes,
			MaxDownload:         cfg.Zs.BuiltinTools.WebRead.MaxDownload,
			MaxConcurrent:       cfg.Zs.BuiltinTools.WebRead.MaxConcurrent,
			Timeout:             cfg.Zs.BuiltinTools.WebRead.Timeout,
			AllowPrivateTargets: cfg.Zs.BuiltinTools.WebRead.AllowPrivateTargets,
		}))
	}
	// zs_get_time is always registered when the built-in tools subsystem
	// is enabled — it has no per-tool knob (it just reports the node's
	// clock). Because it's unconditional, the registry is always non-empty
	// past this point; the only "no built-in tools" path is builtin_tools
	// being globally disabled, handled by the early return above.
	reg.Register(gettime.New(gettime.Config{Logger: log}))
	// Image tools: registered only when the node actually has an
	// image backend configured AND at least one chat model declares the
	// matching image_tools surface — so a node without image capacity
	// never advertises them, and the proxy's RequestedTools selection
	// routes image-tool requests only to capable operators. The tools are
	// stateless singletons; the image provider is threaded per-request via
	// tools.ImageToolDeps in the server's tool loop (config validation
	// guarantees a provider exists when image_tools is enabled).
	if cfg.ImageLLM.Provider != "" {
		var genOn, editOn bool
		for _, m := range cfg.Zs.Models {
			if m.ImageTools == nil {
				continue
			}
			if m.ImageTools.Generation.IsEnabled() {
				genOn = true
			}
			if m.ImageTools.Edit.IsEnabled() {
				editOn = true
			}
		}
		if genOn {
			reg.Register(imagegen.New(imagegen.Config{Logger: log}))
		}
		if editOn {
			reg.Register(imageedit.New(imageedit.Config{Logger: log}))
		}
	}
	// A confidential node may serve these: the egress is caller-authored,
	// so validateTEE does not gate it (Config.EgressBuiltinTools carries
	// the argument). Worth saying out loud once, since the posture and
	// retention tier this node publishes describe the inference route
	// only, and the operator is the one who decides whether the option is
	// on the menu at all.
	if egress := teeEgressWarning(cfg); len(egress) > 0 {
		log.Warn("builtin tools: this node serves egress tools under tee.mode — "+
			"a caller that lists one in tools[] sends prompt-derived content outside the enclave for that request; "+
			"the published posture and retention tier describe the inference route only. "+
			"zs_get_time is unaffected. Set zs.builtin_tools.{web_search,image_search,web_read}.enabled: false to withhold them",
			slog.String("tee_mode", cfg.TEE.Mode),
			slog.String("tee_dataflow", cfg.TEE.ResolvedDataflow()),
			slog.Any("egress_tools", egress))
	}
	names := make([]string, 0, reg.Len())
	for _, d := range reg.List() {
		names = append(names, string(d.Type))
	}
	log.Info("builtin tools registered",
		slog.Int("count", reg.Len()),
		slog.Any("tools", names),
		slog.Int("max_iterations", cfg.Zs.BuiltinTools.MaxIterations))
	return reg
}

// buildRateLimitPolicies maps the named buckets in RateLimitsConfig
// onto the ratelimit.Policy form the limiter consumes. Disabled
// buckets (RPS or Burst at zero) are dropped — the limiter treats
// unknown buckets as pass-through, so the middleware naturally falls
// through to the inner handler.
func buildRateLimitPolicies(c config.RateLimitsConfig) map[string]ratelimit.Policy {
	out := make(map[string]ratelimit.Policy)
	add := func(name string, b config.RateLimitBucket) {
		if !b.Enabled() {
			return
		}
		out[name] = ratelimit.Policy{RPS: b.RPS, Burst: b.Burst}
	}
	add("reserve_per_ip", c.ReservePerIP)
	add("reserve_per_account", c.ReservePerAccount)
	add("llm_per_ip", c.LLMPerIP)
	add("discovery_per_ip", c.DiscoveryPerIP)
	add("relay_per_ip", c.RelayPerIP)
	add("attestation_nonce", c.AttestationNonce)
	return out
}

// The boot-time account prechecks (owner USDC opt-in, signing-address ALGO
// floor) and the on-chain operator/node box load live in internal/preflight —
// shared with the admin subcommands and the `zs-node init` wizard, which needs
// the same reads in a reporting (non-fatal) shape.

// resolveACMEDomainsFromNFD fills in cfg.Server.TLS.ACME.Domains
// when the operator left it empty. The default is the NFD's public-
// suffix apex (e.g. patrick.algo.xyz on mainnet, patrick.dotalgo.io
// on testnet), or "<label>.<suffix>" when zs.nfd_record_name is set
// (e.g. node1.base.algo.xyz). Operators who want other subdomains or
// SANs override by listing FQDNs explicitly. A non-empty Domains list
// passes through unchanged.
//
// Network identification uses cfg.Algod.Network (validated to match
// testnet/mainnet by validateTLSCrossRefs). The NFD app id is
// validated non-zero by main() before this call runs.
func resolveACMEDomainsFromNFD(ctx context.Context, cfg *config.Config, svc *nfd.Service) error {
	if cfg.Server.TLS.Mode != config.TLSModeACME {
		return nil
	}
	if len(cfg.Server.TLS.ACME.Domains) > 0 {
		return nil
	}
	rec, err := svc.Resolve(ctx, strconv.FormatUint(cfg.Zs.NFDAppID, 10), nfd.ViewBrief)
	if err != nil {
		return fmt.Errorf("resolve operator nfd %d: %w", cfg.Zs.NFDAppID, err)
	}
	if rec == nil || rec.Name == "" {
		return fmt.Errorf("operator nfd %d returned no name", cfg.Zs.NFDAppID)
	}
	fqdn, err := nfd.RecordFQDN(cfg.Algod.Network, rec.Name, cfg.Zs.NFDRecordName)
	if err != nil {
		return fmt.Errorf("public dns fqdn for %s on %q: %w", rec.Name, cfg.Algod.Network, err)
	}
	cfg.Server.TLS.ACME.Domains = []string{fqdn}
	return nil
}

// defaultACMEEmail is the Let's Encrypt account contact used when the
// operator left server.tls.acme.email empty: operator_<id>@<public DNS
// suffix> (operator_42@algo.xyz on mainnet, operator_42@dotalgo.io on
// testnet). It need not be deliverable — it's only the ACME registration
// contact for cert-expiry notices — but pinning it to the operator id
// keeps each node's ACME account distinct without operator config.
func defaultACMEEmail(operatorID uint64, network string) (string, error) {
	suffix, err := nfd.PublicDomainSuffix(network)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("operator_%d@%s", operatorID, suffix), nil
}

// loadOperatorFromChain fetches the operator box for cfg.Hayai.OperatorID and
// populates OwnerAddr, SigningAddr, and NFDAppID on cfg.Hayai.
// Skips fields that are already set (explicit config overrides win over chain).
// seedSettleDay primes the settle-day tracker from this node's on-chain box so
// the first settle group composed after a restart sizes its op-up fee to the
// real revenue-ring gap instead of assuming a cold fixed headroom. Best-effort:
// a read failure (or a node that has never settled) leaves the tracker unknown,
// which is the pre-tracker behavior.
func seedSettleDay(log *slog.Logger, esc *escrow.Client, operatorID, nodeID uint64, tracker *settlement.SettleDayTracker) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	node, err := escrow.ReadNodeBox(ctx, esc.AppID, operatorID, nodeID, esc.Algod)
	if err != nil || node == nil {
		log.Warn("settlement: settle-day seed unavailable; first settle group funds fixed op-up headroom",
			slog.Any("err", err))
		return
	}
	tracker.Seed(node.BucketsLastDay)
	log.Debug("settlement: settle-day seeded", slog.Uint64("buckets_last_day", node.BucketsLastDay))
}

// interruptBoot makes the slow startup checks abortable, and returns the
// function that takes the handler back down. THAT FUNCTION'S BOOL IS NOT
// OPTIONAL to read: it reports whether the boot was aborted, and a caller that
// ignores it continues past the checks on a dead context. The checks themselves
// cannot report it — verifyZDRCoverage classifies a cancelled corpus fetch as
// advisory and returns nil, which is right for its own question and silent
// about this one.
//
// It is also synchronous: stop() waits for the handler goroutine to exit, so a
// signal delivered as the handler is torn down has either already cancelled
// (and is reported) or cannot cancel at all. Returning without that wait leaves
// a cancel in flight that lands after the caller has decided the boot is fine.
//
// It exists because the usage probe's load retry can hold the boot for
// UsageProbeTimeout + UsageProbeLoadTimeout — over twenty minutes against a
// large model or a wedged backend — and until this, the only signal handler in
// runDaemon was installed after the listeners were already serving. Before that
// point SIGINT and SIGTERM carry their DEFAULT disposition, so an operator's
// Ctrl-C during the probe killed the process outright: no deferred cleanup, and
// in particular no orderly settlement-driver stop or SQLite close, on a driver
// that has been running since well before this check. The window was
// sub-second's worth of risk when the probe was bounded at 60s; it is not now.
//
// Cancelling the driver context rather than exiting is deliberate — the probes
// return promptly on a dead context and runDaemon unwinds through the same
// `return 1` path every other startup failure uses, so there is exactly one
// shutdown path rather than a fast one for impatient operators.
func interruptBoot(cancel context.CancelFunc, log *slog.Logger) (stop func() (aborted bool)) {
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	exited := make(chan struct{})
	var aborted bool
	go func() {
		defer close(exited)
		select {
		case sig := <-sigCh:
			log.Warn("shutdown signal received during startup checks — aborting the boot",
				slog.String("signal", sig.String()))
			aborted = true
			cancel()
		case <-done:
		}
	}()
	return func() bool {
		signal.Stop(sigCh)
		close(done)
		// close(exited) happens-before this receive, which is what makes the
		// plain `aborted` read race-free.
		<-exited
		return aborted
	}
}

// usageProbeProviders answers BOTH questions the startup usage gate asks about
// a provider, and it is one table rather than two lists on purpose: membership
// is "is this provider in scope for the hard gate", and the value is "does it
// load model weights on THIS host", which decides whether the gate may spend its
// load retry. Written as two independent conditions they drift, and the drift is
// silent in the direction that hurts — a runtime added to the scope list but not
// the retry list boots exactly as it does today until someone gives it a 70GB
// model.
//
// `openai_passthrough` is deliberately in scope with false. It may front OpenAI
// or a local vLLM and nothing here can tell which, so it gets the strict budget:
// granting twenty minutes would turn a wedged load balancer into a twenty-minute
// boot hang while the WARN asserted a weight load that cannot be happening. An
// operator fronting a local engine can still name it (`kronk` / `llamacpp` /
// `lmstudio`) and get the retry.
//
// Absent entirely (vertexai, and anything unrecognized) means no gate at all —
// see verifyUsageReporting's own godoc for why vertexai is exempt.
var usageProbeProviders = map[string]bool{
	"openai_passthrough": false,
	"lmstudio":           true,
	"llamacpp":           true,
	"kronk":              true,
	"local":              true,
}

// verifyUsageReporting runs the startup usage-reporting probe (see the call
// site) and returns an error the caller treats as fatal. It is a no-op for
// providers/modes where it doesn't apply:
//   - relay-only / image-only nodes have no text provider (provider == nil).
//   - vertexai has its own usage guarantees (and forces include_usage in its
//     responses translation); the runtime never-bill-zero fallback still
//     protects it, so it's out of scope for the hard gate.
//
// It probes ONE representative chat model — usage reporting is a backend/runtime
// property, not per-model. When the backend is reachable but exposes no model to
// probe (an external openai-family backend with nothing loaded), it warns and
// proceeds: the HealthMonitor already advertises nothing / 503s reserves, and
// the never-bill-zero fallback covers the first real requests. The supervised
// local provider always has its configured model up by this point
// (providerWaitReady blocked on it).
func verifyUsageReporting(ctx context.Context, cfg *config.Config, provider llm.Provider, health *llm.HealthMonitor, log *slog.Logger) error {
	if provider == nil {
		return nil
	}
	loadsWeights, inScope := usageProbeProviders[cfg.LLM.Provider]
	if !inScope {
		return nil // vertexai and anything else: skip the hard gate
	}

	model := representativeChatModel(cfg, health)
	if model == "" {
		log.Warn("startup usage-reporting probe skipped: backend advertises no model to probe yet — the node cannot verify it reports token usage until a model is loaded (streaming receipts fall back to estimated usage until then)")
		return nil
	}

	// The probe is a real (tiny, one-word "ping") streaming inference against
	// the operator's own backend, so on a metered upstream (OpenAI / xAI / z.ai
	// via openai_passthrough) it costs a negligible-but-nonzero amount per boot.
	// Say so, so a restart loop's upstream charges aren't a mystery.
	log.Info("running startup usage-reporting probe (a minimal real inference; on a metered backend this is a tiny per-boot charge)",
		slog.String("model", model), slog.String("provider", cfg.LLM.Provider))
	// The gate — including its one retry for a suspected weight load — lives in
	// llm.UsageProbeGate so the live test runs the same thing rather than a
	// hand-mirrored copy of it.
	if err := llm.UsageProbeGate(ctx, provider, model, loadsWeights, log); err != nil {
		return fmt.Errorf("model %q: %w", model, err)
	}
	log.Info("startup usage-reporting probe passed", slog.String("model", model))
	return nil
}

// verifyZDRCoverage runs the startup zero-data-retention coverage check and
// returns an error the caller treats as fatal. Only an upstream that ENFORCES
// privacy per request is in scope — today that means an OpenRouter base_url on
// either the text or the image route, each checked against its own declared
// models, since an operator can point the two at different upstreams.
//
// The three-way verdict from llm.VerifyOpenRouterZDRCoverage is resolved here,
// and the branch is on the TYPE: only a definite ErrNoZDREndpoint is fatal.
// Everything else — an unreachable corpus, a partial one, a parse failure —
// warns and proceeds. Two reasons that is the right default rather than
// timidity. The check is a courtesy: inject.EnforceUpstreamPrivacy already pins
// the constraint on every outbound body, so a node that skipped this still
// cannot leak, it just discovers an uncoverable model per request instead of at
// boot. And the failure it would otherwise cause is a fleet-wide one — every
// OpenRouter node reads the same public URL, so a bad minute at openrouter.ai
// would take all of them down at once.
// `client` is nil in production — llm.VerifyOpenRouterZDRCoverage then builds
// one bounded by ZDRCoverageTimeout. It is a parameter so a test can drive this
// JOIN (config → routes → check → verdict) against a canned corpus rather than
// the public URL. Without that seam the join had no test at all: both halves
// were covered in isolation, so the whole boot gate could be replaced by
// `return nil` with every one of their assertions still green.
func verifyZDRCoverage(ctx context.Context, cfg *config.Config, log *slog.Logger, client *http.Client) error {
	return checkZDRRoutes(ctx, zdrCoverageRoutes(cfg), log,
		func(ctx context.Context, models []string) error {
			return llm.VerifyOpenRouterZDRCoverage(ctx, client, models)
		})
}

// zdrRoute is one prompt-carrying route and the models it would check.
type zdrRoute struct {
	name   string
	models []string
}

// zdrCoverageRoutes returns the routes whose upstream ENFORCES privacy per
// request, each with its own declared models. Split out from the loop so the
// gating is testable on its own: forcing it open makes a purely local node fetch
// OpenRouter's corpus every boot and refuse to start because its local model ids
// are not in it, which is a scoping bug no amount of coverage-check testing
// would notice.
func zdrCoverageRoutes(cfg *config.Config) []zdrRoute {
	var out []zdrRoute
	if cfg.LLM.EnforcesUpstreamPrivacy() {
		if m := declaredTextModels(cfg); len(m) > 0 {
			out = append(out, zdrRoute{"text", m})
		}
	}
	if cfg.ImageLLM.EnforcesUpstreamPrivacy() {
		if m := declaredImageModels(cfg); len(m) > 0 {
			out = append(out, zdrRoute{"image", m})
		}
	}
	return out
}

// checkZDRRoutes resolves the coverage check's three-way verdict for each route.
// It takes the check as a parameter so the BRANCH can be tested without a
// network: llm's own suite proves the check returns the right verdict, and this
// is the caller that decides what each verdict costs — which is where a
// collapse to `case err != nil` turns a transient failure at a public URL into a
// fleet-wide boot failure, every OpenRouter node at once.
func checkZDRRoutes(ctx context.Context, routes []zdrRoute, log *slog.Logger, check func(context.Context, []string) error) error {
	for _, r := range routes {
		checkCtx, cancel := context.WithTimeout(ctx, llm.ZDRCoverageTimeout)
		err := check(checkCtx, r.models)
		cancel()

		switch {
		case err == nil:
			log.Info("zero-data-retention coverage confirmed for every declared model",
				slog.String("route", r.name), slog.Int("models", len(r.models)))
		case errors.Is(err, llm.ErrNoZDREndpoint):
			return fmt.Errorf("%s route: %w", r.name, err)
		default:
			log.Warn("could not verify zero-data-retention coverage; proceeding, since every request still pins the constraint",
				slog.String("route", r.name), slog.Any("err", err))
		}
	}
	return nil
}

// verifyWatermarkCoverage runs the startup watermark check over every declared
// text model on an xAI route, and returns an error the caller treats as fatal.
//
// xAI's watermark setting is per model: a team set to "Custom", or one where
// xAI locks a model on, can be clean on one model and watermarked on another.
// So every declared model is probed, the usage probe's model included. That
// probe ran the same guard, but over a stream, and xAI documents the header
// only on non-streaming examples; an absent header passes, so a stream that
// omitted it would let a watermarked model boot silently. Models the node only
// advertises through default_pricing discovery are not probed; the per-request
// guard refuses them.
func verifyWatermarkCoverage(ctx context.Context, cfg *config.Config, provider llm.Provider, log *slog.Logger) error {
	if provider == nil {
		return nil
	}
	return checkWatermarkModels(ctx, watermarkProbeModels(cfg), log,
		func(ctx context.Context, model string) error {
			return llm.VerifyNoWatermark(ctx, provider, model)
		})
}

// watermarkProbeModels returns the declared text models the watermark check
// must probe: none off an xAI route.
func watermarkProbeModels(cfg *config.Config) []string {
	if !cfg.LLM.RefusesWatermarkedOutput() {
		return nil
	}
	return declaredTextModels(cfg)
}

// checkWatermarkModels probes each model in turn and resolves the verdict by
// TYPE. Two refusals are fatal: a watermarked response, and a ZDR refusal,
// which the usage probe treats as fatal too. Any other failure warns and
// proceeds, since the per-request guard still refuses a watermarked response;
// making a timeout or a 5xx fatal would let a bad minute at xAI keep every xAI
// node from starting. A timeout also stops the loop: each probe has its own
// budget, so an unresponsive upstream would otherwise hold boot for one budget
// per model. A cancelled context stops the loop and returns nil, because the
// caller's abort check reports it.
func checkWatermarkModels(ctx context.Context, models []string, log *slog.Logger, check func(context.Context, string) error) error {
	if len(models) == 0 {
		return nil
	}
	log.Info("running startup watermark probe on every declared xAI model (one minimal real inference each; a tiny per-boot charge per model)",
		slog.Int("models", len(models)))
	for _, m := range models {
		if ctx.Err() != nil {
			return nil
		}
		probeCtx, cancel := context.WithTimeout(ctx, llm.UsageProbeTimeout)
		err := check(probeCtx, m)
		cancel()
		if err == nil {
			continue
		}
		if refusal, ok := errors.AsType[*llm.ProviderRefusalError](err); ok &&
			(refusal.Code == llm.WatermarkedOutputCode || refusal.Code == llm.ZeroDataRetentionCode) {
			return fmt.Errorf("model %q: %w", m, err)
		}
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, context.DeadlineExceeded) {
			log.Warn("upstream did not answer the watermark probe in time; skipping the remaining models, since every request is still checked",
				slog.String("model", m), slog.Any("err", err))
			return nil
		}
		log.Warn("could not check model for output watermarking; proceeding, since every request is still checked",
			slog.String("model", m), slog.Any("err", err))
	}
	log.Info("startup watermark probe finished", slog.Int("models", len(models)))
	return nil
}

// declaredTextModels lists the operator's non-image model ids — the same
// "config is the authoritative I-serve-this signal" the advertising path uses.
func declaredTextModels(cfg *config.Config) []string {
	var out []string
	for id := range cfg.Zs.Models {
		if !cfg.Zs.IsImageModel(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// declaredImageModels lists the operator's image model ids.
func declaredImageModels(cfg *config.Config) []string {
	var out []string
	for id := range cfg.Zs.Models {
		if cfg.Zs.IsImageModel(id) {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// representativeChatModel picks one model for the usage probe: the first
// non-image entry the operator declared (config is the authoritative "I serve
// this" signal), else a model the HealthMonitor discovered from the backend.
// Returns "" when nothing is available to probe.
func representativeChatModel(cfg *config.Config, health *llm.HealthMonitor) string {
	ids := make([]string, 0, len(cfg.Zs.Models))
	for id := range cfg.Zs.Models {
		if cfg.Zs.IsImageModel(id) {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) > 0 {
		sort.Strings(ids)
		return ids[0]
	}
	if health != nil {
		discovered := make([]string, 0)
		for id := range health.Discovered() {
			discovered = append(discovered, id)
		}
		if len(discovered) > 0 {
			sort.Strings(discovered)
			return discovered[0]
		}
	}
	return ""
}

// responsesRouteModels is every chat model the operator declared, since a
// gateway can serve /v1/responses for some models and not others. With none
// declared it falls back to representativeChatModel's discovered pick, or
// nothing.
func responsesRouteModels(cfg *config.Config, health *llm.HealthMonitor) []string {
	if ids := cfg.Zs.TextModelIDs(); len(ids) > 0 {
		return ids
	}
	if m := representativeChatModel(cfg, health); m != "" {
		return []string{m}
	}
	return nil
}

func loadOperatorFromChain(ctx context.Context, cfg *config.Config) error {
	if cfg.Zs.EscrowAppID == 0 {
		return fmt.Errorf("zs.escrow_app_id is required to load operator data from chain")
	}
	ac, err := algod.NewClient(cfg.Algod.ResolvedEndpoint, cfg.Algod.ResolvedToken)
	if err != nil {
		return fmt.Errorf("algod client: %w", err)
	}
	return preflight.LoadOperatorFromChain(ctx, cfg, ac)
}

// ipSyncFamilyMode maps an ip_sync ipv4/ipv6 config knob (a YAML
// tri-state) to the ipsync loop's per-family mode: omitted (nil) →
// auto-detect, explicit true → required (warn if the family has no
// public address), explicit false → off.
func ipSyncFamilyMode(p *bool) ipsync.FamilyMode {
	switch {
	case p == nil:
		return ipsync.FamilyAuto
	case *p:
		return ipsync.FamilyRequired
	default:
		return ipsync.FamilyOff
	}
}

// ipsyncEscrowAdapter satisfies ipsync.escrowClient by delegating to the
// shared *escrow.Client + algod client already wired in main. Pulled out
// so the syncer package doesn't import the full NodeRecord shape (it only
// needs the BaseURL field) and so tests can substitute a fake.
type ipsyncEscrowAdapter struct {
	client *escrow.Client
	algod  algod.Client
}

func (a *ipsyncEscrowAdapter) ReadNodeBaseURL(ctx context.Context, operatorID, nodeID uint64) (string, error) {
	rec, err := escrow.ReadNodeBox(ctx, a.client.AppID, operatorID, nodeID, a.algod)
	if err != nil {
		return "", err
	}
	if rec == nil {
		return "", fmt.Errorf("node %d/%d not found on chain", operatorID, nodeID)
	}
	return rec.BaseURL, nil
}

func (a *ipsyncEscrowAdapter) ComposeUpdateNodeURL(ctx context.Context, args escrow.UpdateNodeURLArgs, signer transaction.TransactionSigner, signerAddr string) (escrow.CallResult, error) {
	return a.client.ComposeUpdateNodeURL(ctx, args, signer, signerAddr)
}

// printUsage prints the top-level CLI help: the daemon invocation, the admin
// subcommands dispatched in main(), and the daemon's own flags. Each
// subcommand carries its own -h/--help for its flags. Mirrors the
// per-subcommand usage style in internal/cli.
func printUsage(w io.Writer) {
	fmt.Fprint(w, `zs-node — ZeroSignal operator node: the LLM-serving daemon plus its admin tools.

Usage:
  zs-node [flags]            run the node daemon (default when no command is given)
  zs-node <command> [args]   run an admin subcommand

Commands:
  init               interrogate an LLM backend and generate a validated config.yaml
  doctor             check an existing config against the live backend and the chain
  nfd-dns            seed steady-state A/SRV DNS records into the operator's NFD (u.dns)
  settlement         inspect/repair the settlement ledger and clear stale on-chain tickets
  fund-signer        show a Solana node's signing key, its SOL and how much to send
  tee                emit or verify the measured compose for a confidential-mode deploy
  install-service    install zs-node as an OS service (systemd on Linux, launchd on macOS)
  uninstall-service  remove the installed OS service
  version            print the build identity and wire version (also -version, --version)
  help               show this help (also -h, --help)

Run "zs-node <command> -h" for a subcommand's own flags.

Daemon flags:
  -config PATH   path to YAML config file (default $NODE_CONFIG, else "config.yaml")
  -port N        listen port override (0 = use config)
  -times         log per-request encrypt/decrypt durations
`)
}

func main() {
	// Best-effort, at-most-once-daily "newer version available" notice to
	// stderr. Runs ahead of both the subcommand dispatch and the daemon path so
	// every entry point is covered; fully guarded + fail-silent (see
	// maybeNotifyUpdate). Placed before any os.Exit below so it fires for the
	// fast-path subcommands (version/help) too.
	maybeNotifyUpdate()

	// Subcommand dispatch. Admin tools that share the daemon's config
	// (keystore, algod, NFD service) live under internal/cli and are
	// exposed as `zs-node <subcommand> ...`. Each subcommand exits
	// the process directly so it never falls through to the daemon's
	// startup path. `help` / -h / --help print the top-level usage; a
	// bare word `help` is handled here because the flag package treats
	// only the dashed forms as a help request.
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			os.Exit(cli.RunInit(os.Args[2:]))
		case "doctor":
			os.Exit(cli.RunDoctor(os.Args[2:]))
		case "nfd-dns":
			os.Exit(cli.RunNFDDNS(os.Args[2:]))
		case "settlement":
			os.Exit(cli.RunSettlement(os.Args[2:]))
		case "fund-signer":
			os.Exit(cli.RunFundSigner(os.Args[2:]))
		case "tee":
			os.Exit(cli.RunTEE(os.Args[2:]))
		case "install-service":
			os.Exit(cli.RunInstallService(os.Args[2:]))
		case "uninstall-service":
			os.Exit(cli.RunUninstallService(os.Args[2:]))
		// The dashed forms are handled here rather than by flag.Parse
		// because dispatch runs first — reaching the flag package at all
		// would fail on an unregistered flag before printing anything.
		case "version", "-version", "--version":
			// Two independently-versioned axes, matching `zs-proxy version`:
			// the build identity and the wire generation. The wire version is
			// the real compatibility surface — a peer filters on its major
			// (SPEC § 3c) — while the build identity is never parsed.
			fmt.Println(build.CLIVersion())
			fmt.Printf("proto: %s\n", wire.ProtoVersion)
			os.Exit(0)
		case "help", "-h", "--help":
			printUsage(os.Stdout)
			os.Exit(0)
		}
	}

	os.Exit(runDaemon())
}

// relaySubmitsTxns reports whether a relay-only node still submits on-chain
// txns of its own: ACME DNS-01 challenges and ip_sync u.dns / baseUrl updates
// are both signed and fee-paid by the signing address, so such a relay needs an
// ALGO float even though it never settles.
func relaySubmitsTxns(cfg *config.Config) bool {
	return cfg.Server.TLS.Mode == config.TLSModeACME || cfg.Server.TLS.IPSync.Enabled
}

// signingBalanceThresholds returns the balance monitor's two spendable
// thresholds in microAlgos, or lamports on Solana; 0 leaves that log line
// off.
//
// The low-balance WARN is armed for any node that needs a signing float — a
// target, or a relay that submits txns of its own. A relay that submits none
// (relay_only with neither ACME nor ip_sync) may legitimately hold ~0 ALGO, and
// "balance is low; refill…" would be noise; its gauges still publish.
//
// The routing-floor ERROR is armed only for a node that serves inference:
// proxies and clients skip a TARGET whose signing account is under
// selection.MinSignerSpendableMicroAlgos, but a relay pays no fee for the
// requests it forwards and stays relay-eligible at any balance.
//
// A function rather than an inline block so the arming rules are testable; the
// monitor's own tests only reach them through this wiring.
func signingBalanceThresholds(cfg *config.Config) (warnBelow, routingFloor uint64) {
	warn, floor := cfg.Zs.SigningBalance.WarnBelowMicroAlgos(), selection.MinSignerSpendableMicroAlgos
	if cfg.Chain.Solana() {
		warn, floor = cfg.Zs.SigningBalance.WarnBelowLamports(), selection.MinSignerSpendableLamports
	}
	if !cfg.Zs.RelayOnly || relaySubmitsTxns(cfg) {
		warnBelow = warn
	}
	if !cfg.Zs.RelayOnly {
		routingFloor = floor
	}
	return warnBelow, routingFloor
}

// teeStartupCheckTimeout bounds the one-shot platform probe. The check
// is local IPC (a unix socket to the guest agent), so a slow answer is
// a wedged agent rather than a busy one, and the boot should not hang
// on it.
const teeStartupCheckTimeout = 30 * time.Second

// runTEEStartupCheck probes the TEE platform once, before the refresher
// starts, and returns an error the caller treats as FATAL.
//
// It is a function rather than an inline block because the fatal-ness
// is the property worth testing and an inline block cannot be. The
// refresher's WarmUp below only WARNS — correctly, since a transient
// mint failure must not down a node — so if this degraded to a warning
// too, "the guest-agent socket was never mounted" would leave the node
// serving happily while advertising a TEE whose evidence no relying
// party can ever accept, with nothing in its own logs saying why.
//
// A provider that implements no StartupChecker has no platform to
// probe (stub mode on a laptop), and returns nil.
func runTEEStartupCheck(ctx context.Context, p tee.Provider) error {
	checker, ok := p.(tee.StartupChecker)
	if !ok {
		return nil
	}
	checkCtx, cancel := context.WithTimeout(ctx, teeStartupCheckTimeout)
	defer cancel()
	return checker.CheckAvailable(checkCtx)
}

// runDaemon runs the node and returns the process exit code.
//
// EVERY failure path in this function must `return`, never `os.Exit` —
// os.Exit skips deferred functions, and the defers registered below
// are the only things that reap the supervised llama-server child and
// tear down the background workers + settlement DB handle in order.
// That is not hypothetical: the on-chain-eviction shutdown route ends in
// the same failure return as a listener error, so an os.Exit here makes
// the documented-as-load-bearing teardown dead code on a designed path.
// TestRunDaemon_NoOsExit in main_test.go enforces this mechanically.
//
// The daemon owns its own flag parsing: main() has already dispatched
// the `zs-node <subcommand>` forms, so anything reaching here is a
// daemon invocation.
func runDaemon() int {
	configPath := flag.String("config", defaultConfigPath(), "path to YAML config file")
	trackTimes := flag.Bool("times", false, "log per-request encrypt/decrypt durations")
	port := flag.Int("port", 0, "listen port override (0 = use config)")
	// Show the subcommands + flags on a flag error, or on a -h/--help that
	// reaches Parse in a non-leading position (e.g. `zs-node --config x -h`);
	// the leading-position forms are caught by the dispatch switch above.
	flag.Usage = func() { printUsage(flag.CommandLine.Output()) }
	flag.Parse()

	// Bootstrap default logger for the two failure paths below, which run
	// before there is a config to build the real logger from. Without it those
	// two lines go to slog's built-in handler — unstructured text with no
	// severity field, which a collector that classifies by stream buckets as
	// ERROR regardless of level. ERROR happens to be right for these two, but
	// the format would be wrong (plain text interleaved with JSON), so honor
	// NODE_LOGGING_FORMAT; the empty value falls through to newLogger's text
	// branch, matching the config default. Replaced below once cfg is loaded.
	slog.SetDefault(newLogger(config.LoggingConfig{
		Level:  "info",
		Format: os.Getenv("NODE_LOGGING_FORMAT"),
	}))

	cfg, err := config.Load(*configPath)
	if err != nil {
		slog.Default().Error("config load failed", slog.Any("err", err))
		return 1
	}

	if *port != 0 {
		host, _, err := net.SplitHostPort(cfg.Server.Listen)
		if err != nil {
			slog.Default().Error("cannot parse configured listen",
				slog.String("listen", cfg.Server.Listen), slog.Any("err", err))
			return 1
		}
		cfg.Server.Listen = net.JoinHostPort(host, strconv.Itoa(*port))
	}

	log := newLogger(cfg.Logging)
	// Make the configured logger the process default so EVERY line the node
	// emits carries the operator's level, format, and (in json mode) the
	// gcplog severity mapping. Without this, anything reaching slog.Default()
	// — this package's own calls, the nil-logger fallbacks in internal/llm,
	// internal/tools, internal/oracle et al, and the standard log package used
	// by dependencies — lands on slog's built-in handler as unstructured
	// stderr text with no severity, which collectors bucket as ERROR. Call it
	// here and only here: it is global process state, so library code must
	// never touch it.
	slog.SetDefault(log)

	// Replay the notices config.Load deferred. Load runs before the logger
	// exists, so it collects rather than logs (see config.Config.diags); this
	// is where they finally reach the operator, at their true level.
	for _, d := range cfg.Diagnostics() {
		log.LogAttrs(context.Background(), d.Level, d.Msg, d.Attrs...)
	}

	// Warn when algod.endpoint silently overrides an algod.network preset —
	// easy config footgun (declared network = mainnet but endpoint left
	// pointing at testnet-legacy means settlement verification runs against
	// the wrong chain and the operator won't know until a dispute).
	if cfg.Algod.EndpointOverrides() {
		log.Warn("algod.endpoint overrides algod.network preset",
			slog.String("network", cfg.Algod.Network),
			slog.String("endpoint", cfg.Algod.Endpoint),
			slog.String("resolved_endpoint", cfg.Algod.ResolvedEndpoint),
		)
	}

	// The upstream attestation gate runs BEFORE the provider is constructed,
	// because the provider needs the appraisal's two outputs: the pinned
	// transport and the receipt verifier. Building it first would create a
	// provider that could, briefly, send prompts over an unpinned channel.
	//
	// IT RUNS UNDER ITS OWN SIGNAL-AWARE CONTEXT, not Background.
	//
	// driverCtx does not exist yet and interruptBoot — which makes the other
	// slow startup checks abortable — is installed further down, so this gate
	// would otherwise do up to 90 seconds of network work (an attestation
	// fetch, a TLS probe, and the vendors' collateral reads) with SIGINT and SIGTERM at their
	// default disposition. It is the second-longest thing in boot, which is
	// exactly the window interruptBoot exists to close. Nothing durable is live
	// this early, so the cost of getting it wrong is an unkillable Ctrl-C rather
	// than lost state — but there is no reason to have that window at all.
	bootSignalCtx, stopBootSignals := signal.NotifyContext(
		context.Background(), os.Interrupt, syscall.SIGTERM)
	upstream, err := setUpUpstreamAttestation(bootSignalCtx, cfg, log)
	stopBootSignals()
	if err != nil {
		// FATAL, unlike verifyZDRCoverage's fail-open. This establishes
		// the claim the node advertises; starting without it would
		// advertise evidence the node does not hold.
		log.Error("upstream attestation failed; refusing to start",
			slog.String("protocol", cfg.TEE.UpstreamAttestation.Protocol),
			slog.String("base_url", cfg.LLM.OpenAI.BaseURL),
			slog.Any("err", err))
		return 1
	}

	provider, providerStop, providerWaitReady, err := buildProvider(cfg, log, upstream)
	if err != nil {
		log.Error("provider init failed", slog.Any("err", err))
		return 1
	}
	// Registered immediately after construction, ahead of EVERY subsequent
	// failure return, because for provider: local the llama-server child is
	// already spawned by the line above — anything that returns past this
	// point without running Stop orphans it holding VRAM. That includes the
	// image-provider build directly below, which does real runtime work
	// (comfyui.LoadTemplate reads and parses a file from disk), so it is a
	// reachable failure, not a theoretical one.
	//
	// Registration position is what determines coverage: a defer runs only
	// if execution reached the statement that registered it, so registering
	// here covers every init return below, including the ones that precede
	// the combined teardown block further down. Execution ORDER is the
	// opposite — defers run LIFO, so this one fires last, after that block.
	// That is also the order we want: the health monitors stop probing
	// before the backend they probe is killed.
	//
	// All of this only holds because every failure path here returns instead
	// of calling os.Exit, which would skip defers entirely; see runDaemon's
	// docstring.
	defer func() {
		if providerStop != nil {
			if err := providerStop(); err != nil {
				log.Warn("provider stop failed", slog.Any("err", err))
			}
		}
	}()

	imageProvider, err := buildImageProvider(cfg, log)
	if err != nil {
		log.Error("image provider init failed", slog.Any("err", err))
		return 1
	}
	if imageProvider != nil {
		log.Info("image provider configured",
			slog.String("backend", cfg.ImageLLM.Provider),
			slog.String("base_url", imageProviderBaseURL(cfg)),
			slog.Any("models", cfg.Zs.ImageModelIDs()))
	}

	// driverCtx parents every background worker the node starts, for both
	// rails. The deferred cleanup cancels it FIRST, then tears down each rail
	// (the second first) and the workers they share.
	driverCtx, cancelDriver := context.WithCancel(context.Background())
	var rails []*railRun
	var providerHealth *llm.HealthMonitor
	var imageProviderHealth *llm.HealthMonitor
	defer func() {
		cancelDriver()
		for _, r := range slices.Backward(rails) {
			r.teardown()
		}
		if upstream != nil {
			upstream.Lease.Stop()
		}
		if providerHealth != nil {
			providerHealth.Stop()
		}
		if imageProviderHealth != nil {
			imageProviderHealth.Stop()
		}
	}()

	// The upstream lease's refresh loop. No warm-up: the boot gate above
	// already ran the full appraisal synchronously and refused to start
	// without it, so unlike every other refresher here this one begins
	// holding a verdict rather than looking for its first.
	if upstream != nil {
		upstream.Lease.Start(driverCtx)
	}

	// Upstream-LLM health monitor: probes the provider on a fixed
	// cadence so /v1/zs/details advertises only the models the
	// backend currently serves and /v1/zs/reserve refuses reserves
	// while the backend is down (the "vLLM was shut down" case). Warm
	// up synchronously at boot — driverCtx parent so a Ctrl+C during
	// the probe propagates instead of running out the timeout — then
	// run the loop alongside the oracle/tee refreshers. A failed
	// warm-up is non-fatal: the node advertises no models until the
	// first successful background probe.
	//
	// In image-only operator mode (llm.provider == "") the text
	// provider is nil; the monitor is skipped and the server treats
	// every text route as unsupported.
	if provider != nil {
		// ZDR is enforced per-request by the provider (WithRequireZDR) and,
		// definitively, by the startup usage probe (a real inference whose
		// response the guard inspects) — so the HealthMonitor no longer carries
		// a separate ZDR gate.
		providerHealth = llm.NewHealthMonitor(
			provider,
			cfg.LLM.HealthCheck.Interval,
			cfg.LLM.HealthCheck.Timeout,
			cfg.LLM.HealthCheck.FailureThreshold,
			log.With(slog.String("component", "llm-health")),
		)
		hcWarmCtx, hcWarmCancel := context.WithTimeout(driverCtx, cfg.LLM.HealthCheck.Timeout+time.Second)
		if err := providerHealth.WarmUp(hcWarmCtx); err != nil {
			log.Warn("upstream LLM health warm-up failed; node will advertise no models until the first successful probe",
				slog.Any("err", err))
		}
		hcWarmCancel()
		providerHealth.Start(driverCtx)
		log.Info("upstream LLM health check enabled",
			slog.Duration("interval", cfg.LLM.HealthCheck.Interval),
			slog.Duration("timeout", cfg.LLM.HealthCheck.Timeout),
			slog.Int("failure_threshold", cfg.LLM.HealthCheck.FailureThreshold))
	}

	// Image-provider health monitor: same role for the image backend
	// (ComfyUI / ComfyUI Cloud). The probe is provider.DiscoveredModels,
	// which for comfyui.Provider hits /system_stats — see the comment
	// in internal/llm/comfyui/provider.go. Shares cfg.LLM.HealthCheck
	// cadence/timeout knobs with the text monitor; we'd add a separate
	// image_llm.health_check block only if operators end up wanting
	// divergent cadence in practice.
	if imageProvider != nil {
		imageProviderHealth = llm.NewHealthMonitor(
			imageProvider,
			cfg.LLM.HealthCheck.Interval,
			cfg.LLM.HealthCheck.Timeout,
			cfg.LLM.HealthCheck.FailureThreshold,
			log.With(slog.String("component", "image-llm-health")),
		)
		imgWarmCtx, imgWarmCancel := context.WithTimeout(driverCtx, cfg.LLM.HealthCheck.Timeout+time.Second)
		if err := imageProviderHealth.WarmUp(imgWarmCtx); err != nil {
			log.Warn("image LLM health warm-up failed; node will advertise no image models until the first successful probe",
				slog.Any("err", err))
		}
		imgWarmCancel()
		imageProviderHealth.Start(driverCtx)
		log.Info("image LLM health check enabled",
			slog.Duration("interval", cfg.LLM.HealthCheck.Interval),
			slog.Duration("timeout", cfg.LLM.HealthCheck.Timeout),
			slog.Int("failure_threshold", cfg.LLM.HealthCheck.FailureThreshold))
	}

	// Built-in tools drive the chat→tool→chat inference loop, so they're
	// pointless on a relay-only node (which serves no inference) and would
	// otherwise advertise tool capabilities on /v1/zs/details that the
	// node can't actually exercise. Leave toolRegistry nil there.
	var toolRegistry *tools.Registry
	var favicons *favicon.Fetcher
	if !cfg.Zs.RelayOnly {
		toolRegistry = buildToolRegistry(cfg, log)
		// Favicons decorate a tool round's source chips. Gated on the same
		// relay-only check for the same reason — a relay runs no tool loop —
		// and on the built-in tools block, since there are no rounds to
		// decorate without it. New returns nil when disabled and every
		// method is nil-safe, so favicons stays nil in that case.
		if cfg.Zs.BuiltinTools.IsEnabled() && cfg.Zs.BuiltinTools.Favicons.IsEnabled() {
			if cfg.Zs.BuiltinTools.Favicons.AllowPrivateTargets {
				// Same class of warning as web_read's: a source URL that
				// resolves inward turns a decoration into a probe of the
				// operator's LAN and cloud metadata endpoint.
				log.Warn("builtin tools: favicon SSRF guard DISABLED " +
					"(zs.builtin_tools.favicons.allow_private_targets=true) — dev/localnet only, never production")
			}
			favicons = favicon.New(favicon.Config{
				Enabled:             true,
				Timeout:             cfg.Zs.BuiltinTools.Favicons.Timeout,
				MaxBytes:            cfg.Zs.BuiltinTools.Favicons.MaxBytes,
				CacheMaxBytes:       cfg.Zs.BuiltinTools.Favicons.CacheMaxBytes,
				CacheTTL:            cfg.Zs.BuiltinTools.Favicons.CacheTTL,
				AllowPrivateTargets: cfg.Zs.BuiltinTools.Favicons.AllowPrivateTargets,
			})
		}
	}

	// Rate limiter (optional). When the YAML block is absent or every
	// bucket is disabled, limiter stays nil and the middleware /
	// inline checks are no-ops — equivalent to the pre-rate-limit
	// behavior. The janitor goroutine is parented on driverCtx, so
	// the existing shutdown path tears it down without an explicit
	// Close().
	var limiter ratelimit.Limiter
	if cfg.Zs.RateLimits.Active() {
		policies := buildRateLimitPolicies(cfg.Zs.RateLimits)
		lim, err := ratelimit.NewLocal(driverCtx, policies, ratelimit.LocalConfig{
			IdleEviction: cfg.Zs.RateLimits.IdleEviction,
			MaxKeys:      cfg.Zs.RateLimits.MaxKeys,
		})
		if err != nil {
			log.Error("rate limiter init failed", slog.Any("err", err))
			return 1
		}
		limiter = lim
		log.Info("rate limits enabled",
			slog.Int("buckets", len(policies)),
			slog.Duration("idle_eviction", cfg.Zs.RateLimits.IdleEviction),
			slog.Int("max_keys", cfg.Zs.RateLimits.MaxKeys))
	}

	// One pool for every rail's tickets: see server.SlotPool.
	slots := server.NewSlotPool()

	// bootRail is the boot of one rail: its chain, keys, escrow, settlement
	// and Server. It runs once for the node's own config, and once more for
	// rails.solana's on a node serving both rails, which differs only in its
	// chain and identity (config.Config.SolanaRail). It registers the rail on
	// rails before it starts anything that needs stopping (the chain load and
	// keystore check before that start nothing), so the deferred cleanup above
	// stops whatever it started. A non-zero return is runDaemon's exit code.
	dualRail := cfg.SolanaRail() != nil
	bootRail := func(cfg *config.Config, log *slog.Logger) int {
		var err error

		// The chain load and the keystore are each rail's own. sol is set on a
		// Solana node, and every Algorand-only step below is skipped on it:
		// each talks to algod, the escrow app or an NFD. ks is the Algorand
		// keystore, nil on Solana; signer is the rail's signing key either way.
		var ks *keystore.KeyStore
		var sol *solanaWiring
		var signer ticket.BytesSigner
		if cfg.Chain.Solana() {
			sol, err = loadSolana(cfg, log)
			if err != nil {
				log.Error("solana node boot failed", slog.Any("err", err))
				return 1
			}
			signer = sol.keys
		} else {
			// Load operator addresses from chain before the keystore check so that
			// SigningAddr is resolved even when omitted from config.
			chainCtx, chainCancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = loadOperatorFromChain(chainCtx, cfg)
			chainCancel()
			if err != nil {
				log.Error("operator chain load failed", slog.Any("err", err))
				return 1
			}
			log.Info("operator loaded from chain",
				slog.Uint64("operator_id", cfg.Zs.OperatorID),
				slog.String("owner_addr", cfg.Zs.OwnerAddr),
				slog.String("signing_addr", cfg.Zs.SigningAddr),
			)

			// Keystore loads the operator's signing-Algorand mnemonic from any
			// of the standard provider chain (env vars + cloud secret URLs).
			ks, err = keystore.LoadFromEnv(context.Background())
			if err != nil {
				log.Error("keystore load failed", slog.Any("err", err))
				return 1
			}
			if !ks.HasAccount(cfg.Zs.SigningAddr) {
				log.Error("keystore: signing address not loaded — node cannot sign tickets/receipts/settlements",
					slog.String("signing_addr", cfg.Zs.SigningAddr),
					slog.Any("loaded_addresses", ks.Addresses()),
					slog.String("hint", "load the mnemonic for this address via a *_MNEMONIC env var or ZS_MNEMONIC_URLS — see https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md"),
				)
				return 1
			}
			signer = ks
		}

		// Relay-only mode: the node has no inference backend of its own and
		// only forwards transport-privacy relay traffic + answers discovery
		// GETs. The chain operator load and keystore signing-key check above
		// still ran (a relay must prove it controls the configured operator's
		// signing key, so it can't impersonate another node), but the
		// inference / settlement wiring below is skipped — a relay never
		// serves a prompt, so it never settles, needs no USDC opt-in, and
		// reads no price oracle.
		relayOnly := cfg.Zs.RelayOnly
		if relayOnly {
			log.Info("relay-only mode: no text or image inference backend configured — serving /v1/zs/relay forwarding + discovery GETs only; settlement, oracle, USDC precheck, and built-in tools are disabled",
				slog.Uint64("operator_id", cfg.Zs.OperatorID),
				slog.String("signing_addr", cfg.Zs.SigningAddr),
				slog.Uint64("escrow_app_id", cfg.Zs.EscrowAppID))
		}

		var opts server.Options
		var settlementDriver *settlement.Driver
		var settlementJanitor *settlement.Janitor
		var settlementStore settlement.Store
		var oracleRefresher *oracle.Refresher
		var teeRefresher *tee.Refresher
		// attestedCatalog publishes the Server to the TEE minter, which is built
		// before it. Atomic because the refresher reads it from its own goroutine
		// while runDaemon stores it.
		var attestedCatalog atomic.Pointer[server.Server]
		var signingBalanceMon *balance.Monitor
		var ipSyncer *ipsync.Syncer
		var selfWatcher *eviction.SelfWatcher
		var solNudger solanaNudger
		// rail.evicted is closed by the self-eviction watchdog when this rail's
		// operator is confirmed gone from chain; see watchEvictions. evictedOnce
		// guards the close so the watchdog can only ever fire it once.
		rail := &railRun{cfg: cfg, evicted: make(chan struct{})}
		rails = append(rails, rail)
		var evictedOnce sync.Once
		// The rail's teardown, run by runDaemon's deferred cleanup after it
		// cancels driverCtx: Driver.run observes ctx.Done() and closes its done
		// channel, then Stop() returns once the run loop drains. Close the store
		// LAST — the driver may still be mid-call during Stop(), so closing the
		// DB handle first would surface errors in already-in-flight MarkSettled.
		// It closes over the variables above, so it stops whatever this rail's
		// boot got as far as starting.
		//
		// The oracle refresher shuts down alongside the driver — they're
		// both independent background goroutines that share driverCtx for
		// cancellation, and neither reaches into the store.
		rail.teardown = func() {
			if settlementDriver != nil {
				settlementDriver.Stop()
			}
			if settlementJanitor != nil {
				settlementJanitor.Stop()
			}
			if oracleRefresher != nil {
				oracleRefresher.Stop()
			}
			if teeRefresher != nil {
				teeRefresher.Stop()
			}
			if signingBalanceMon != nil {
				signingBalanceMon.Stop()
			}
			if ipSyncer != nil {
				ipSyncer.Stop()
			}
			if selfWatcher != nil {
				selfWatcher.Stop()
			}
			if settlementStore != nil {
				if err := settlementStore.Close(); err != nil {
					log.Warn("settlement store close failed", slog.Any("err", err))
				}
			}
		}
		var algodClient algod.Client
		var escrowClient *escrow.Client
		if sol != nil {
			// The Solana driver is built over the Server, after it, so the nudger
			// reaches it once it is.
			sol.options(&opts, &solNudger)
		} else {
			algodClient, escrowClient, err = buildEscrowWiring(cfg)
			if err != nil {
				log.Error("escrow wiring init failed", slog.Any("err", err))
				return 1
			}
			opts.Algod = algodClient
			opts.Escrow = escrowClient
		}

		// Derive the operator-scoped secret that keys the OpenAI safety_identifier
		// HMAC, only when the operator opted in (zs.inject_safety_identifier,
		// default off). "Probe once, degrade": if the key can't be derived from the
		// signing key, warn and leave the feature disabled (the server injects
		// nothing on an empty key) rather than fail boot.
		if cfg.Zs.InjectSafetyIdentifier {
			if key, err := server.DeriveSafetyIDKey(context.Background(), signer, cfg.Zs.SigningAddr); err != nil {
				log.Warn("safety_identifier injection disabled: key derivation failed", slog.Any("err", err))
			} else {
				opts.SafetyIDKey = key
			}
		}

		// Surface the escrow config the node actually read from chain at boot.
		// This is the cache that drives ComposeOpenGroup's refs. The hay_* fields
		// are DEPRECATED (the HAY fee discount is retired, so open() no longer wires
		// any HAY/oracle/staking refs) but still logged as public chain config for
		// diagnostics. All fields are public chain config — safe to log. A Solana
		// node's boot logged its own.
		if escrowClient != nil {
			log.Info("escrow config loaded",
				slog.Uint64("escrow_app_id", cfg.Zs.EscrowAppID),
				slog.Uint64("operator_id", cfg.Zs.OperatorID),
				slog.Uint64("node_id", cfg.Zs.NodeID),
				slog.Uint64("usdc_asset_id", escrowClient.UsdcAssetID),
				slog.Uint64("hay_asset_id", escrowClient.HayAssetID),
				slog.Uint64("hay_oracle_app_id", escrowClient.HayOracleAppID),
				slog.Uint64("staking_app_id", escrowClient.StakingAppID),
				slog.Uint64("protocol_fee_bps", escrowClient.ProtocolFeeBps),
				slog.Uint64("ticket_mbr", escrowClient.TicketMbr),
				slog.String("treasury", escrowClient.Treasury),
			)
		}

		// Boot-time precheck: owner must be opted into USDC and the signing
		// address must hold enough ALGO to pay fees. Failing fast here surfaces
		// a recoverable mis-config before requests start landing — every settle
		// would otherwise reject silently. Timeout matches loadOperatorFromChain.
		//
		// Relay-only mode skips the USDC opt-in (a relay never settles, so the
		// owner receives no payouts) but still needs ALGO on the signing address
		// IF the node submits on-chain txns of its own — ACME DNS-01 challenges
		// and ip_sync u.dns / baseUrl updates are both signed and fee-paid by
		// the signing address. So a relay keeps the signing-balance check when
		// either is enabled, and skips the precheck entirely otherwise.
		//
		// A Solana node's boot checked the accounts a served ticket needs
		// (preflight.LoadSolanaNode), and an owner whose USDC account can't take a
		// payout has it held in the vault (SolanaPayouts), so only the signing
		// key's SOL is checked here: it pays every open, settle and payout fee.
		switch {
		case sol != nil:
			if relayOnly {
				break
			}
			verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = preflight.VerifySolanaSigningBalance(verifyCtx, sol.rail.RPC, sol.rail.Signing)
			verifyCancel()
			if err != nil {
				log.Error("signing-balance precheck failed", slog.Any("err", err))
				return 1
			}
		case !relayOnly:
			verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = preflight.VerifyOperatorAccounts(verifyCtx, cfg, algodClient, escrowClient.UsdcAssetID)
			verifyCancel()
			if err != nil {
				log.Error("operator account precheck failed", slog.Any("err", err))
				return 1
			}
		case relaySubmitsTxns(cfg):
			verifyCtx, verifyCancel := context.WithTimeout(context.Background(), 15*time.Second)
			err = preflight.VerifySigningBalance(verifyCtx, cfg, algodClient)
			verifyCancel()
			if err != nil {
				log.Error("relay signing-balance precheck failed (required for ACME / ip_sync on-chain updates)", slog.Any("err", err))
				return 1
			}
		}
		// Signing-address balance monitor: polls the hot signing address's
		// balance on a fixed cadence and publishes spendable ALGO on /metrics
		// (zs_signing_balance_algos; SOL and zs_signing_balance_sol on Solana) plus
		// de-duped logs when spendable drops below the configured threshold or the
		// routing floor, so an operator can refill before the address drains and
		// on-chain settlement / ACME / ip_sync txns start failing at admission.
		// Runs for every node that holds a signing key, gated only on a positive
		// poll interval. Advisory: it never gates serving. Warm up synchronously so
		// the first scrape reflects reality; a failed warm-up is non-fatal (the
		// gauges read 0 until the first good poll, and the last-success-timestamp
		// gauge stays 0 so staleness shows). Which thresholds are armed is
		// signingBalanceThresholds' call.
		if cfg.Zs.SigningBalance.PollInterval > 0 {
			warnBelow, routingFloor := signingBalanceThresholds(cfg)
			sbLog := log.With(slog.String("component", "signing-balance"))
			if sol != nil {
				signingBalanceMon = balance.NewSolanaMonitor(sol.rail.RPC, sol.rail.Signing,
					cfg.Zs.SigningBalance.PollInterval, cfg.Zs.SigningBalance.Timeout, warnBelow, sbLog)
			} else {
				signingBalanceMon = balance.NewMonitor(
					algodClient,
					cfg.Zs.SigningAddr,
					cfg.Zs.SigningBalance.PollInterval,
					cfg.Zs.SigningBalance.Timeout,
					warnBelow,
					sbLog,
				)
			}
			signingBalanceMon.WithRoutingFloor(routingFloor)
			sbWarmCtx, sbWarmCancel := context.WithTimeout(driverCtx, cfg.Zs.SigningBalance.Timeout+time.Second)
			if err := signingBalanceMon.WarmUp(sbWarmCtx); err != nil {
				log.Warn("signing-address balance warm-up failed; the zs_signing_balance_* gauges read 0 until the first successful poll",
					slog.Any("err", err))
			}
			sbWarmCancel()
			signingBalanceMon.Start(driverCtx)
			opts.SigningBalance = signingBalanceMon
			// warn_below_algos reflects the EFFECTIVE threshold: 0 when the WARN
			// is disabled or suppressed (pure relay), so the log doesn't promise
			// an alert that won't fire.
			u := signingBalanceMon.Unit()
			log.Info("signing-address balance monitor enabled",
				slog.Duration("poll_interval", cfg.Zs.SigningBalance.PollInterval),
				slog.Float64("warn_below_"+u.Key, float64(warnBelow)/float64(u.Scale)),
				slog.Float64("routing_floor_"+u.Key, float64(routingFloor)/float64(u.Scale)))
		}

		// ALGO/USD price oracle (SPEC.md §3a "Rate derivation"). Warm
		// up synchronously at boot so the first reserve carries the
		// network-fee component of the minimum charge; a failure here is
		// non-fatal — the background refresher will retry, and until it
		// succeeds reserves price without that component (SPEC.md §3a
		// "Oracle outage"). Skipped in relay-only mode: there are no
		// reserves to price, so opts.Oracle stays nil (the reserve handler
		// nil-checks it).
		//
		// A Solana node's oracle reads SOL/USD under the same zs.oracle knobs
		// (min_algo_usd included), for the lamport component (SolanaRail.SOLUSD).
		if !relayOnly {
			oracleCache := oracle.NewCached(cfg.Zs.Oracle.MaxStaleness, cfg.Zs.Oracle.MinAlgoUSD)
			oracleFetcher := oracle.NewCoinGeckoFetcherFor(oracleCoin(sol), cfg.Zs.Oracle.HTTPTimeout, cfg.Zs.Oracle.Endpoint)
			oracleRefresher = oracle.NewRefresher(oracleCache, oracleFetcher, cfg.Zs.Oracle.RefreshInterval, log.With(slog.String("component", "oracle"), slog.String("coin", oracleCoin(sol))))
			// driverCtx parent so a Ctrl+C during warmup propagates instead of
			// running out the timeout.
			warmCtx, warmCancel := context.WithTimeout(driverCtx, cfg.Zs.Oracle.HTTPTimeout+time.Second)
			if err := oracleRefresher.WarmUp(warmCtx, cfg.Zs.Oracle.HTTPTimeout); err != nil {
				log.Warn("oracle warm-up failed; reserves omit the network-fee floor until the first successful fetch",
					slog.Any("err", err))
			}
			warmCancel()
			oracleRefresher.Start(driverCtx)
			attachOracle(sol, &opts, oracleCache)
		}

		// The backend is shared: each rail's Server reads the one health monitor
		// for it.
		opts.ProviderHealth = providerHealth
		opts.ImageProviderHealth = imageProviderHealth

		// Ephemeral sealing-key manager: rotates an in-memory age identity on a
		// fixed cadence and serves an anchor-signed advertisement of its public
		// recipient so sealing parties get forward secrecy by key-erasure
		// (SPEC.md § 3c / § 4 / § 8). The advertisement is signed by the same
		// on-chain Ed25519 signing key (the keystore) that signs tickets /
		// receipts. The first key is minted synchronously in the constructor so a
		// recipient is advertised before the first request.
		//
		// Skipped in relay-only mode: a relay forwards opaque envelope bytes and
		// never decrypts, so it has nothing to seal toward and no forward-secrecy
		// concern — consistent with the other relay-only wiring skips. A serving
		// node REQUIRES the manager: its prompt + reserve paths 503 without it.
		//
		// ephemeralRecipient / onEphemeralRotate escape this block for the TEE
		// refresher below, which key-binds its evidence to the current sealing
		// recipient and must re-mint when that key rotates. They are funcs
		// because *ephemeralManager is unexported — main.go can hold a value of
		// that type but cannot name it in a declaration outside this scope. Both
		// keep their no-op defaults in relay-only mode, which is unreachable with
		// TEE on anyway (validateTEE requires an engine inside the CVM; relay-only
		// forbids any provider, and an empty provider satisfies neither arm).
		ephemeralRecipient := func() string { return "" }
		onEphemeralRotate := func(func()) {}
		// Fatal like the escrow config read: every payer binds its reserve and
		// its ephemeral check to the deployment, so a node that cannot name
		// one would be refused by all of them.
		if sol != nil {
			// The boot derived the deployment from the cluster's genesis and the
			// program (sol.options), so only the manager is built here, under it.
			// A relay never decrypts, as on Algorand.
			if !relayOnly {
				err = bindEphemeral(sol.keys, cfg, &opts, log)
			}
		} else {
			err = bindDeployment(algodClient, ks, cfg, &opts, relayOnly, log)
		}
		if err != nil {
			log.Error("deployment binding init failed", slog.Any("err", err))
			return 1
		}
		if !relayOnly {
			ephemeralMgr := opts.Ephemeral
			ephemeralMgr.Start(driverCtx)
			ephemeralRecipient = func() string {
				adv := ephemeralMgr.Advertisement()
				if adv == nil {
					return ""
				}
				return adv.AgePubkey
			}
			onEphemeralRotate = ephemeralMgr.OnRotate
			log.Info("ephemeral sealing-key forward secrecy enabled",
				slog.Duration("rotation_period", server.EphemeralRotationPeriod),
				slog.Duration("overlap_window", server.EphemeralOverlapWindow))
		}

		// TEE attestation refresher (proto/TEE.md). Disabled when
		// tee.mode is unset / "none" — provider is nil and the server
		// skips the /v1/zs/attestation handler logic / details
		// advertisement.
		//
		// Constructed AFTER the ephemeral manager on purpose: the evidence is
		// key-bound to the node's current ephemeral age recipient — the key
		// requests are actually sealed to — so the provider needs a live handle
		// on it. Binding the on-chain signing address instead would attest only
		// that the enclave controls the operator *identity*, leaving the hop to
		// the *decryption* key operator-attested (SPEC §3e).
		//
		// Because that key rotates every server.EphemeralRotationPeriod, evidence
		// is re-minted on rotation via the OnRotate poke below, not just on the
		// configured interval (which defaults to 1h — 3× too slow). A missed poke
		// is self-healing: the refresher also compares its cached bundle's bound
		// key against the live one each cycle.
		// The upstream supplier is a CLOSURE, read on every mint, so a bundle
		// always carries the lease as it stands — including nothing at all
		// once a receipt has revoked it.
		//
		// The model set is a closure over a pointer published later: the
		// provider is built here (runTEEStartupCheck and the refresher need it),
		// but the catalog lives on the Server, built below. WarmUp therefore
		// attests an empty catalog. Once the Server exists,
		// attestedCatalog.Store publishes it and the Trigger after it re-mints
		// with the live catalog. An empty-catalog bundle verifies
		// (attest.HAppPending is not zero), so the node still publishes
		// evidence meanwhile.
		aux := tee.AuxInputs{
			NodeID: cfg.Zs.NodeID,
			Models: func() []inject.ModelEntry {
				srv := attestedCatalog.Load()
				if srv == nil {
					return nil
				}
				return srv.AttestedModels(driverCtx)
			},
		}
		teeProvider, teeErr := tee.NewProvider(cfg, ephemeralRecipient, cfg.Zs.OperatorID, aux,
			func() *inject.UpstreamAttestation { return upstream.Evidence(cfg.LLM.OpenAI.BaseURL) })
		if teeErr != nil {
			log.Error("tee provider init failed", slog.Any("err", teeErr))
			return 1
		}
		if teeProvider != nil {
			if err := runTEEStartupCheck(driverCtx, teeProvider); err != nil {
				log.Error("tee platform unavailable",
					slog.String("mode", teeProvider.Mode()), slog.Any("err", err))
				return 1
			}
			teeRefresher = tee.NewRefresher(
				teeProvider,
				cfg.TEE.Attestation.RefreshInterval,
				cfg.TEE.Attestation.EvidenceCachePath,
				log.With(slog.String("component", "tee")),
			)
			if err := teeRefresher.LoadCached(); err != nil {
				log.Warn("tee attestation cache load failed", slog.Any("err", err))
			}
			onEphemeralRotate(teeRefresher.Trigger)
			// driverCtx parent so a Ctrl+C during warmup propagates instead
			// of running out the 30s timeout. After a warmup failure, the
			// background refresher retries on failureRetryBase, not the
			// configured interval — see internal/tee.run().
			teeWarmCtx, teeWarmCancel := context.WithTimeout(driverCtx, 30*time.Second)
			if err := teeRefresher.WarmUp(teeWarmCtx); err != nil {
				log.Warn("tee attestation warm-up failed; refresher will keep retrying",
					slog.Any("err", err))
			}
			teeWarmCancel()
			teeRefresher.Start(driverCtx)
			opts.TEE = teeRefresher
			// Log the *effective* refresh interval — stub mode allows the
			// config field to be 0 (validation skips it), and both the
			// provider and refresher clamp 0 → 1h. Logging the raw config
			// value here would tell operators "0s" while the real cadence
			// is 1h. Refresher.Interval() exposes the post-clamp value.
			log.Info("tee attestation enabled",
				slog.String("mode", teeProvider.Mode()),
				slog.Duration("refresh_interval", teeRefresher.Interval()),
				slog.Duration("rebind_on_rotation", server.EphemeralRotationPeriod),
				slog.String("evidence_cache_path", cfg.TEE.Attestation.EvidenceCachePath))
		}

		// Settlement ledger + driver: the handler writes served entries
		// into the store; the driver ticks in the background and fires
		// the operator-side settle transaction for each. Skipped entirely
		// in relay-only mode — a relay serves no prompts, so nothing is
		// ever marked served and there is no ledger to drive (opts.Settlement
		// and opts.Nudger stay nil; the receipt/markServed path nil-checks
		// both).
		//
		// Store choice:
		//   - SettlementDBPath unset → in-memory (ephemeral; test /
		//     local dev ergonomics).
		//   - SettlementDBPath set → durable SQLite at that path. A
		//     crash between MarkServed and MarkSettled is recovered
		//     on the next startup by Driver.Recover(), which polls
		//     algod for any settling entries' recorded txids and
		//     resolves them (confirmed → MarkSettled; unconfirmed →
		//     flip back to served for a fresh submission attempt).
		if !relayOnly {
			if path := cfg.Zs.SettlementDBPath; path != "" {
				sqliteStore, openErr := settlement.OpenSQLiteStore(path)
				if openErr != nil {
					log.Error("settlement sqlite open failed",
						slog.String("path", path),
						slog.Any("err", openErr))
					return 1
				}
				log.Info("settlement store: sqlite", slog.String("path", path))
				settlementStore = sqliteStore
			} else {
				log.Warn("settlement store: in-memory (not durable — set zs.settlement_db_path for crash recovery)")
				settlementStore = settlement.NewMemoryStore()
			}
			opts.Settlement = settlementStore
		}
		if !relayOnly && sol == nil {
			// Shared between the driver (writer) and the server (reader): the day
			// this node last settled, which sizes the atomic settle group's op-up
			// fee without a box read on the response hot path. Seeded from the node
			// box so the first settle after a restart is sized correctly; a read
			// failure just leaves it unknown (fixed headroom).
			settleDay := &settlement.SettleDayTracker{}
			opts.SettleDay = settleDay
			seedSettleDay(log, escrowClient, cfg.Zs.OperatorID, cfg.Zs.NodeID, settleDay)

			var lapseGrace time.Duration
			if cfg.Zs.SettlementLapseGraceSeconds > 0 {
				lapseGrace = time.Duration(cfg.Zs.SettlementLapseGraceSeconds) * time.Second
			}
			settlementDriver, err = settlement.NewDriver(settlement.DriverConfig{
				Log:                      log.With(slog.String("component", "settlement")),
				Store:                    settlementStore,
				Escrow:                   escrowClient,
				Confirmer:                algodClient,
				BoxChecker:               escrowClient,
				StateReader:              escrowClient,
				SettleDay:                settleDay,
				Signer:                   algo.SignWithAccountForATC(ks, cfg.Zs.SigningAddr),
				SignerAddr:               cfg.Zs.SigningAddr,
				OperatorOwnerAddr:        cfg.Zs.OwnerAddr,
				OperatorID:               cfg.Zs.OperatorID,
				NodeID:                   cfg.Zs.NodeID,
				PollInterval:             2 * time.Second,
				MaxAttempts:              30,
				RetryDelay:               30 * time.Second,
				ConfirmationTimeout:      30 * time.Second,
				ConfirmationPollInterval: 500 * time.Millisecond,
				LapseGraceSeconds:        lapseGrace,
			})
			if err != nil {
				log.Error("settlement driver init failed", slog.Any("err", err))
				return 1
			}
			// Crash recovery. Against SQLite this is the live path: the two
			// "submitted, outcome unknown" statuses left by a prior process are
			// reconciled against algod here, each with its own resolution —
			//
			//   settling:       confirmed → ticket box still there ? pending_lapse
			//                               : settled
			//                   unconfirmed → back to served, fresh attempt
			//   lapse_settling: confirmed → settled (no box check — settleLapsed
			//                               finalizes outright)
			//                   unconfirmed → back to pending_lapse, retried by
			//                               drainLapseReady
			//
			// served / pending_lapse need no recovery at all: the driver's
			// work-list IS a store query every tick (ClaimNextDue and
			// ClaimNextLapseDue), not an in-memory queue, so a crashed-mid-flight
			// entry is simply re-picked. Against the in-memory store the whole
			// thing is a no-op by construction (fresh map each boot).
			//
			// Must run BEFORE Start below — Recover and drainReady mutate the
			// same entries. A failure is fatal, so this returns rather than
			// exits; that in turn is why Driver.Stop tolerates a never-Started
			// driver, since the deferred teardown runs on the way out.
			if err := settlementDriver.Recover(driverCtx); err != nil {
				log.Error("settlement recover failed", slog.Any("err", err))
				return 1
			}
			opts.Nudger = settlementDriver
			settlementDriver.Start(driverCtx)
		}
		if !relayOnly {
			// Settlement-store janitor: periodically purges terminal-state
			// (settled / failed) rows older than SettlementRetention so the
			// SQLite file doesn't grow without bound. Disabled (no goroutine)
			// when either knob is non-positive — operators who want the legacy
			// "keep forever" behavior set a negative retention. The janitor
			// only ever DELETEs terminal rows, so it runs concurrently with
			// the driver without lock contention beyond SQLite's normal write
			// serialization. Parented on driverCtx so the existing shutdown
			// chain tears it down.
			if cfg.Zs.SettlementRetention > 0 && cfg.Zs.SettlementRetentionInterval > 0 {
				settlementJanitor = settlement.NewJanitor(
					settlementStore,
					cfg.Zs.SettlementRetention,
					cfg.Zs.SettlementRetentionInterval,
					log.With(slog.String("component", "settlement-janitor")),
				)
				settlementJanitor.Start(driverCtx)
				log.Info("settlement janitor enabled",
					slog.Duration("retention", cfg.Zs.SettlementRetention),
					slog.Duration("interval", cfg.Zs.SettlementRetentionInterval))
			} else {
				log.Info("settlement janitor disabled",
					slog.Duration("retention", cfg.Zs.SettlementRetention),
					slog.Duration("interval", cfg.Zs.SettlementRetentionInterval))
			}
		}

		// Operator-lifecycle background work over the escrow contract: the
		// on-by-default self-eviction watchdog exits the node if THIS operator is
		// removed (admin-evicted, admin-unregistered, or voluntarily unregistered)
		// on chain. Runs for any escrow-configured node — relay or full. The node
		// already loads its signing key, so no extra wiring is needed. Parented on
		// driverCtx so the existing shutdown chain tears it down. (Permissionless
		// eviction of OTHER operators was removed — eviction is now an admin-only
		// slashing action, not a node-driven sweep.) A Solana node reads its
		// Operator account under the program instead.
		var chainClient eviction.SelfChecker
		switch {
		case sol != nil:
			chainClient = &eviction.SolanaChainClient{RPC: sol.rail.RPC, Program: sol.rail.Program}
		case cfg.Zs.EscrowAppID != 0:
			chainClient = &eviction.ChainClient{Escrow: escrowClient}
		}
		if chainClient != nil {

			// Self-eviction watchdog (on by default): if our own operator record is
			// confirmed gone, trigger a graceful, non-zero shutdown so a
			// supervisor surfaces it — an unregistered operator can't settle.
			switch {
			case !cfg.Zs.SelfEviction.Enabled:
				// disabled by config; nothing to do
			case cfg.Zs.OperatorID == 0:
				log.Warn("self-eviction watchdog enabled but operator_id is 0 — cannot self-check; skipping")
			default:
				selfWatcher, err = eviction.NewSelfWatcher(chainClient, eviction.SelfWatcherConfig{
					OperatorID: cfg.Zs.OperatorID,
					Interval:   cfg.Zs.SelfEviction.Interval,
					Threshold:  cfg.Zs.SelfEviction.Threshold,
				}, func() { evictedOnce.Do(func() { close(rail.evicted) }) },
					log.With(slog.String("component", "self-eviction")))
				if err != nil {
					log.Error("self-eviction watchdog init failed", slog.Any("err", err))
					return 1
				}
				selfWatcher.Start(driverCtx)
				log.Info("operator self-eviction watchdog started",
					slog.Uint64("operator_id", cfg.Zs.OperatorID),
					slog.Duration("interval", cfg.Zs.SelfEviction.Interval),
					slog.Int("threshold", cfg.Zs.SelfEviction.Threshold))
			}
		}

		// Built once for the node and shared: a payer's per-IP budget and the
		// tools' caches don't depend on which rail it pays on.
		opts.Tools, opts.Favicons, opts.Limiter = toolRegistry, favicons, limiter

		// NFD-management service. Internal-only — no HTTP routes. Internal
		// callers (DNS / cert subsystems, future operator-self-care flows)
		// reach it via Server.NFD(). Every Algorand node constructs it: the
		// node always connects to a network and the keystore always carries a
		// signing address. NFDs are Algorand apps, so a Solana node has none,
		// and its config refuses the ACME and ip_sync modes that write one.
		var nfdService *nfd.Service
		if sol == nil {
			nfdService, err = nfd.NewService(nfd.Options{
				Network:     cfg.Algod.Network,
				APIURL:      cfg.Zs.NFD.APIURL,
				Algod:       algodClient,
				Keystore:    ks,
				SigningAddr: cfg.Zs.SigningAddr,
				Logger:      log.With(slog.String("component", "nfd")),
			})
			if err != nil {
				log.Error("nfd service init failed", slog.Any("err", err))
				return 1
			}
			opts.NFD = nfdService
			log.Info("nfd service ready",
				slog.String("network", cfg.Algod.Network),
				slog.String("api_url", cfg.Zs.NFD.APIURL),
				slog.Uint64("operator_nfd_app_id", cfg.Zs.NFDAppID))
		}
		if imageProvider != nil {
			opts.ImageProvider = imageProvider
		}

		// ACME mode requires the operator's NFD on chain — DNS-01 writes
		// _acme-challenge TXT records into u.dns on that NFD. Fail fast at
		// boot rather than letting CertMagic spin trying to provision a
		// cert it will never get. loadOperatorFromChain populates this
		// when EscrowAppID is set; if either input is missing we end up
		// here with NFDAppID == 0.
		if cfg.Server.TLS.Mode == config.TLSModeACME && cfg.Zs.NFDAppID == 0 {
			log.Error("tls.mode=acme requires the operator's NFD on chain — set zs.escrow_app_id and ensure the operator is registered with an NFD, or set tls.mode=off")
			return 1
		}

		// Periodic apex-A / AAAA sync into the operator's NFD. Opt-in (off
		// by default) — each detected IP change submits one on-chain u.dns
		// update signed by the NFD owner, so we don't enable it
		// automatically. validateTLSCrossRefs already rejected
		// enabled-without-tls and unsupported-network combinations, and
		// validateTLS rejected enabled-with-no-families; the remaining
		// precondition is the resolved NFD app id, which only becomes
		// available after loadOperatorFromChain runs (mirrors the ACME
		// check immediately above).
		if cfg.Server.TLS.IPSync.Enabled {
			if cfg.Zs.NFDAppID == 0 {
				log.Error("tls.ip_sync.enabled requires the operator's NFD on chain — set zs.escrow_app_id and ensure the operator is registered with an NFD")
				return 1
			}
			// nil → auto-detect, true → required (warn if absent), false → off.
			v4Mode := ipSyncFamilyMode(cfg.Server.TLS.IPSync.IPv4)
			v6Mode := ipSyncFamilyMode(cfg.Server.TLS.IPSync.IPv6)
			ipSyncOpts := ipsync.Options{
				NFD:        nfdService,
				AppID:      cfg.Zs.NFDAppID,
				V4:         v4Mode,
				V6:         v6Mode,
				Interval:   cfg.Server.TLS.IPSync.Interval,
				TTL:        cfg.Server.TLS.IPSync.TTL,
				RecordName: nfd.RecordName(cfg.Zs.NFDRecordName),
				Logger:     log.With(slog.String("component", "tls.ip-sync")),
			}
			if v4Mode != ipsync.FamilyOff {
				ipSyncOpts.DetectV4 = publicip.DetectV4
			}
			if v6Mode != ipsync.FamilyOff {
				ipSyncOpts.DetectV6 = publicip.DetectV6
			}
			// URL reconcile: keep NodeRecord.baseUrl on chain in step
			// with the canonical https://<nfd-public-suffix>:<port> URL
			// derived from the same NFD app id and the node's listen port.
			// validateTLSCrossRefs already enforced the static preconditions
			// (acme mode, escrow_app_id != 0, supported network); the
			// remaining runtime checks are NFD name resolution and the
			// 248-byte ceiling, both done here before Start.
			urlEnabled := cfg.Server.TLS.IPSync.URLEnabled()
			var operatorURL string
			if urlEnabled {
				// Derive from driverCtx so a shutdown signal during this
				// 10s window cancels the resolve instead of waiting it out;
				// mirrors resolveACMEDomainsFromNFD's startup context shape.
				nfdCtx, cancel := context.WithTimeout(driverCtx, 10*time.Second)
				rec, err := nfdService.Resolve(nfdCtx, strconv.FormatUint(cfg.Zs.NFDAppID, 10), nfd.ViewBrief)
				cancel()
				if err != nil {
					log.Error("ip-sync url reconcile: resolve operator nfd failed",
						slog.Uint64("nfd_app_id", cfg.Zs.NFDAppID), slog.Any("err", err))
					return 1
				}
				if rec == nil || rec.Name == "" {
					log.Error("ip-sync url reconcile: operator nfd has no name",
						slog.Uint64("nfd_app_id", cfg.Zs.NFDAppID))
					return 1
				}
				built, err := nfd.BuildOperatorURL(cfg.Algod.Network, rec.Name, cfg.Zs.NFDRecordName, cfg.Server.Listen)
				if err != nil {
					log.Error("ip-sync url reconcile: build canonical url failed",
						slog.String("nfd", rec.Name), slog.String("listen", cfg.Server.Listen), slog.Any("err", err))
					return 1
				}
				if len([]byte(built)) > escrow.BaseURLMax {
					log.Error("ip-sync url reconcile: canonical url exceeds contract ceiling",
						slog.String("url", built), slog.Int("bytes", len([]byte(built))), slog.Int("max_bytes", escrow.BaseURLMax))
					return 1
				}
				operatorURL = built
				ipSyncOpts.URL = true
				ipSyncOpts.Escrow = &ipsyncEscrowAdapter{client: escrowClient, algod: algodClient}
				ipSyncOpts.OperatorID = cfg.Zs.OperatorID
				ipSyncOpts.NodeID = cfg.Zs.NodeID
				ipSyncOpts.OperatorURL = operatorURL
				ipSyncOpts.Signer = algo.SignWithAccountForATC(ks, cfg.Zs.SigningAddr)
				ipSyncOpts.SignerAddr = cfg.Zs.SigningAddr
			}
			ipSyncer, err = ipsync.New(ipSyncOpts)
			if err != nil {
				log.Error("ip-sync init failed", slog.Any("err", err))
				return 1
			}
			ipSyncer.Start(driverCtx)
			attrs := []any{
				slog.String("ipv4", v4Mode.String()),
				slog.String("ipv6", v6Mode.String()),
				slog.Duration("interval", cfg.Server.TLS.IPSync.Interval),
				slog.Duration("ttl", cfg.Server.TLS.IPSync.TTL),
				slog.Uint64("nfd_app_id", cfg.Zs.NFDAppID),
				slog.String("nfd_record_name", nfd.RecordName(cfg.Zs.NFDRecordName)),
				slog.Bool("url_sync_enabled", urlEnabled),
			}
			if urlEnabled {
				attrs = append(attrs, slog.String("operator_url", operatorURL))
			}
			log.Info("tls ip-sync enabled", attrs...)
		}

		// Both rails count against one slot pool, since they share one backend,
		// unless rails.solana gives its rail a cap of its own; and the second
		// advertises the first's weights snapshot rather than hash the same
		// weights again.
		if cfg.SharesSlotPool() {
			opts.Slots = slots
		}
		if len(rails) > 1 {
			opts.WeightsFrom = rails[0].s
		}
		// The first rail's Server owns the root /healthz, which answers for
		// the process: ready while either rail serves (see watchEvictions).
		if dualRail && len(rails) == 1 {
			opts.Ready = func() bool { return anyRailServing(rails) }
		}
		s := server.NewWithOptions(cfg, log, provider, ks, opts)
		s.SetTrackCryptoTimes(*trackTimes)
		// Publish the catalog to the TEE minter and re-mint now, replacing the
		// empty-catalog bundle WarmUp produced. The refresher's catalog poll
		// would also catch it, but only after its one-minute floor.
		attestedCatalog.Store(s)
		if teeRefresher != nil {
			teeRefresher.Trigger()
			// Re-mint on every weights publish. The Trigger above fires before
			// ComputeWeightsDigestsAtBoot has run, so that bundle attests every
			// model as unverifiable. The weights pass re-mints when it publishes
			// digests, and again if a slow-starting runtime answers later (see
			// ComputeWeightsDigestsAtBoot).
			s.SetOnWeightsPublished(teeRefresher.Trigger)
		}
		// Arm the free-ticket quota pre-check, but only if the DEPLOYED escrow app
		// implements it — a node running ahead of the on-chain contract must not
		// fail closed on every free reserve. One simulate at boot; a probe failure
		// is non-fatal (log and run without the gate, which is the pre-feature
		// behavior) so a flaky algod at startup can't keep the node down.
		if err := s.StartFreeQuotaGate(driverCtx); err != nil {
			log.Warn("free-ticket quota probe failed; running without the reserve-time pre-check",
				slog.Any("err", err))
		}
		// Eagerly warm HuggingFace coordinates+tags for the configured served set so
		// cardData.tags rides the often-polled lean /v1/zs/details list from cache
		// (no on-request HF egress). No-op when discovery is disabled (relay-only, or
		// coordinates.discover_huggingface: false); bounded + fail-open internally.
		go s.WarmHuggingFaceTags(driverCtx)
		// Compute the advisory weights-integrity digests for the configured served
		// set in the background, so multi-GB safetensors hashing never blocks boot.
		// advertisedModels reads neither weights field until the first publish (the
		// pre-feature state). It can publish a SECOND time, when a runtime that was
		// still starting finally answers — see ComputeWeightsDigestsAtBoot. A
		// relay-only node has a nil provider, which reports no integrity surface,
		// so it neither publishes nor waits. A second rail reads the first's.
		if opts.WeightsFrom == nil {
			go s.ComputeWeightsDigestsAtBoot(driverCtx)
		}
		// A Solana node's settlement runs over the Server, so it starts here.
		// Its teardown runs before the rest of the rail's, ahead of the store's
		// close: the driver and the payouts end, then the rail they send on.
		var solSettlement *solanaSettlement
		if sol != nil {
			// A relay settles nothing, so it has no ledger to drive; its rail
			// still closes.
			if !relayOnly {
				solSettlement, err = startSolanaSettlement(driverCtx, s, cfg, &solNudger, log)
				if err != nil {
					log.Error("solana settlement init failed", slog.Any("err", err))
					s.Close()
					return 1
				}
			}
			rest := rail.teardown
			rail.teardown = func() {
				solSettlement.stop()
				s.Close()
				rest()
			}
		}
		rail.s, rail.sol, rail.ks, rail.nfd, rail.log = s, sol, ks, nfdService, log
		rail.settles = settlementDriver != nil || solSettlement != nil
		rail.solSettlement = solSettlement
		return 0
	}
	if code := bootRail(cfg, railLog(log, cfg, config.RailAlgorand)); code != 0 {
		return code
	}
	if solCfg := cfg.SolanaRail(); solCfg != nil {
		if code := bootRail(solCfg, railLog(log, cfg, config.RailSolana)); code != 0 {
			return code
		}
	}
	// The node's own config is the first rail's, which owns the listener,
	// its TLS and the NFD behind it.
	primary := rails[0]
	// Per rail: one phrase can load into both keystores, so a sum would
	// count it twice.
	keyCount := func(r *railRun) int {
		switch {
		case r.ks != nil:
			return len(r.ks.Addresses())
		case r.sol != nil:
			return len(r.sol.keys.Addresses())
		}
		return 0
	}
	settles := false
	for _, r := range rails {
		settles = settles || r.settles
	}
	srv := primary.s.HTTPServer()
	privSrv := primary.s.HTTPPrivateServer()
	if len(rails) > 1 {
		base, second := cfg.SolanaRailBasePath(), rails[1].s
		srv.Handler = railHandler(srv.Handler, base, second.Handler())
		if privSrv != nil {
			privSrv.Handler = railHandler(privSrv.Handler, base, second.PrivateHandler())
		}
	}

	startAttrs := []any{
		// Recorded here so a systemd journal / GCP log answers "which build
		// was this box running" without reaching a live /v1/zs/details — the
		// question that matters most once the process is already gone.
		slog.String("version", build.DetailsVersion()),
		slog.String("listen", cfg.Server.Listen),
		slog.String("private_listen", cfg.Server.PrivateListen),
		slog.String("llm_provider", cfg.LLM.Provider),
		slog.Bool("relay_only", cfg.Zs.RelayOnly),
		slog.String("signing_addr", cfg.Zs.SigningAddr),
		slog.Int("keystore_addresses", keyCount(primary)),
		slog.Bool("settlement_driver", settles),
		slog.Bool("solana", primary.sol != nil),
	}
	if solCfg := cfg.SolanaRail(); solCfg != nil {
		startAttrs = append(startAttrs,
			slog.String("solana_rail_path", cfg.SolanaRailBasePath()),
			slog.String("solana_signing_addr", solCfg.Zs.SigningAddr),
			slog.Int("solana_keystore_addresses", keyCount(rails[1])))
	}
	switch cfg.LLM.Provider {
	case "openai_passthrough", "lmstudio", "llamacpp", "kronk":
		startAttrs = append(startAttrs, slog.String("llm_base_url", cfg.LLM.OpenAI.BaseURL))
	case "local":
		startAttrs = append(startAttrs,
			slog.String("llm_binary_path", cfg.LLM.Local.BinaryPath),
			slog.String("llm_model_id", cfg.LLM.Local.Models[0].ID),
		)
	case "vertexai":
		modelIDs := make([]string, 0, len(cfg.LLM.VertexAI.Models))
		for _, m := range cfg.LLM.VertexAI.Models {
			modelIDs = append(modelIDs, m.ID)
		}
		startAttrs = append(startAttrs,
			slog.String("llm_vertexai_project", cfg.LLM.VertexAI.Project),
			slog.String("llm_vertexai_location", cfg.LLM.VertexAI.Location),
			slog.Any("llm_vertexai_models", modelIDs),
		)
	}
	log.Info("node starting", startAttrs...)

	// Block on the local provider's readiness handshake so the HTTP
	// listener doesn't open until llama-server is serving traffic.
	// Headroom over startup_timeout absorbs the OS-level fork/exec
	// jitter without colliding with the supervisor's own timeout.
	if providerWaitReady != nil {
		readyTimeout := cfg.LLM.Local.StartupTimeout + 5*time.Second
		readyCtx, readyCancel := context.WithTimeout(context.Background(), readyTimeout)
		err := providerWaitReady(readyCtx)
		readyCancel()
		if err != nil {
			log.Error("llama-server failed to become ready", slog.Any("err", err), slog.Duration("timeout", readyTimeout))
			return 1
		}
	}

	// Startup usage-reporting probe: one minimal streaming inference to confirm
	// this backend reports token usage — the node bills streaming work from the
	// terminal usage chunk, so a backend that never sends it would serve for
	// free. Runs after providerWaitReady so the supervised local llama-server
	// child is guaranteed up. A detected-xAI backend also verifies ZDR and the
	// absence of output watermarking here for free: the probe goes through
	// Provider.ChatCompletionStream, so the per-request guards inspect the
	// probe's own response. Hard fail on any — a node that can't bill, can't
	// confirm ZDR, or serves watermarked output must not serve.
	//
	// This and the ZDR coverage and watermark checks below talk to a backend
	// and can be slow — the usage probe for over twenty minutes when its load
	// retry fires — so they run with a signal handler installed; see
	// interruptBoot.
	stopBootInterrupt := interruptBoot(cancelDriver, log)
	usageErr := verifyUsageReporting(driverCtx, cfg, provider, providerHealth, log)
	// Startup ZDR-coverage check: the per-model half of the same rule the usage
	// probe carries for xAI. It sits here rather than inside that probe because
	// the two answer different-shaped questions — usage reporting is one
	// property of the backend, while "does a zero-data-retention endpoint exist"
	// is asked of each model, and the usage probe by design exercises only one.
	var zdrErr error
	if usageErr == nil {
		zdrErr = verifyZDRCoverage(driverCtx, cfg, log, nil)
	}
	// Startup watermark check: the per-model half of the watermark guard the
	// usage probe carries for xAI, for the same reason the ZDR coverage check
	// is separate — xAI's watermark setting is per model.
	var watermarkErr error
	if usageErr == nil && zdrErr == nil {
		watermarkErr = verifyWatermarkCoverage(driverCtx, cfg, provider, log)
	}
	// Startup /v1/responses check: the protocol assumes every node serves the
	// Responses API, and nothing advertises or routes on it — so an operator
	// whose backend lacks the route is invisible to callers until their requests
	// 404. Runs last because it is the cheapest (no inference, no upstream
	// fetch) and because a node that already failed to bill, to confirm ZDR,
	// or to serve unwatermarked output has a worse problem than its route
	// table.
	var responsesErr error
	if usageErr == nil && zdrErr == nil && watermarkErr == nil {
		responsesErr = llm.VerifyResponsesRoutes(driverCtx, provider, responsesRouteModels(cfg, providerHealth), log)
	}
	aborted := stopBootInterrupt()

	// THE ABORT IS CHECKED FIRST, AND CHECKING IT IS NOT BELT-AND-BRACES.
	// No verdict above can report it. checkWatermarkModels returns nil on a
	// cancelled context for the same reason. verifyZDRCoverage classifies a
	// cancelled corpus fetch as advisory and returns nil — correct for its own
	// question, since the per-request pin still holds and one bad minute at
	// openrouter.ai must not down every OpenRouter node at once. But that means
	// a SIGTERM during the fetch (up to ZDRCoverageTimeout per route, so a real
	// window on every boot) would otherwise leave BOTH checks reporting success
	// on a driverCtx that is already cancelled, and the daemon would go on to
	// bind its listeners with the settlement driver, the janitor, the oracle
	// refresher and every health monitor already stopped: a node serving
	// inference and issuing tickets it can never settle, with the operator's
	// signal consumed and nothing left watching for another.
	//
	// driverCtx.Err() as well as `aborted` because the point is the CONTEXT's
	// state, not who ended it; a second canceller added later is covered without
	// an edit here.
	if aborted || driverCtx.Err() != nil {
		log.Error("startup aborted before the node began serving", slog.Any("err", driverCtx.Err()))
		return 1
	}
	if usageErr != nil {
		log.Error("startup usage-reporting probe failed", slog.Any("err", usageErr))
		return 1
	}
	if zdrErr != nil {
		log.Error("startup zero-data-retention coverage check failed", slog.Any("err", zdrErr))
		return 1
	}
	if watermarkErr != nil {
		log.Error("startup output-watermark check failed", slog.Any("err", watermarkErr))
		return 1
	}
	if responsesErr != nil {
		log.Error("startup /v1/responses check failed", slog.Any("err", responsesErr))
		return 1
	}
	for _, r := range rails {
		if r.solSettlement != nil {
			r.solSettlement.startPayouts(driverCtx, r.log)
		}
	}

	// Default acme.email to operator_<id>@<public DNS suffix> when the
	// operator left it empty. TLS validation lets an empty email through
	// in ACME mode (it's only the Let's Encrypt account contact); fill it
	// before BuildServerTLSConfig reads cfg.Server.TLS. The network is
	// already validated to testnet/mainnet for ACME mode, so the suffix
	// lookup cannot fail here.
	if cfg.Server.TLS.Mode == config.TLSModeACME && cfg.Server.TLS.ACME.Email == "" {
		email, err := defaultACMEEmail(cfg.Zs.OperatorID, cfg.Algod.Network)
		if err != nil {
			log.Error("acme email default failed", slog.Any("err", err))
			return 1
		}
		cfg.Server.TLS.ACME.Email = email
		log.Info("acme email defaulted from operator id", slog.String("email", email))
	}

	// Resolve a default acme.domains apex from the operator's NFD when
	// the operator left domains empty. Has to happen after the NFD
	// service is built but before BuildServerTLSConfig reads
	// cfg.Server.TLS — TLS validation already lets an empty list
	// through in ACME mode.
	if cfg.Server.TLS.Mode == config.TLSModeACME && len(cfg.Server.TLS.ACME.Domains) == 0 {
		domCtx, domCancel := context.WithTimeout(context.Background(), 15*time.Second)
		err := resolveACMEDomainsFromNFD(domCtx, cfg, primary.nfd)
		domCancel()
		if err != nil {
			log.Error("acme domains resolution failed", slog.Any("err", err))
			return 1
		}
		log.Info("acme domains resolved from nfd",
			slog.Uint64("nfd_app_id", cfg.Zs.NFDAppID),
			slog.Any("domains", cfg.Server.TLS.ACME.Domains))
	}

	// TLS bring-up. Only the public listener is wrapped — ops endpoints
	// on the private listener stay plaintext (loopback by default). When
	// TLS is disabled, tlsCfg is nil and the listener is plaintext as
	// before. ACME mode parents its background renewal goroutines on
	// driverCtx, so shutdown propagates naturally; tlsCleanup is the
	// explicit hook to cancel that sub-context after the listeners drain.
	//
	// dns.Deps carries the NFD service into the TLS DNS provider registry
	// so the "nfd" provider can write _acme-challenge TXT entries into the
	// operator's NFD u.dns.
	tlsDNSDeps := dns.Deps{
		NFD:      primary.nfd,
		NFDAppID: cfg.Zs.NFDAppID,
		Network:  cfg.Algod.Network,
		Logger:   log.With(slog.String("component", "tls.dns")),
	}
	tlsCfg, tlsCleanup, err := nodetls.BuildServerTLSConfig(driverCtx, cfg.Server.TLS, tlsDNSDeps, log.With(slog.String("component", "tls")))
	if err != nil {
		log.Error("tls config init failed", slog.Any("err", err))
		return 1
	}

	// Public + private listeners share the same shutdown budget. Either
	// failing collapses the whole node so a half-up state (e.g. metrics
	// bound but protocol port refused) doesn't masquerade as healthy —
	// but the survivor still gets a clean Shutdown so existing requests
	// drain instead of being killed by os.Exit.
	type listener struct {
		name   string
		srv    *http.Server
		tlsCfg *stdtls.Config
	}
	listeners := []listener{{name: "public", srv: srv, tlsCfg: tlsCfg}}
	if privSrv != nil {
		listeners = append(listeners, listener{name: "private", srv: privSrv})
	}

	errCh := make(chan error, len(listeners))
	for _, l := range listeners {
		go func() {
			// net.Listen first so the "listener up" log only fires after
			// a verified bind — ListenAndServe would log success even
			// when the bind is about to fail.
			ln, err := net.Listen("tcp", l.srv.Addr)
			if err != nil {
				errCh <- fmt.Errorf("%s listener bind: %w", l.name, err)
				return
			}
			scheme := "http"
			if l.tlsCfg != nil {
				ln = stdtls.NewListener(ln, l.tlsCfg)
				scheme = "https"
			}
			log.Info("listener up",
				slog.String("scope", l.name),
				slog.String("addr", ln.Addr().String()),
				slog.String("scheme", scheme))
			if err := l.srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
				errCh <- fmt.Errorf("%s listener: %w", l.name, err)
			}
		}()
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	listenerFailed := false
	evicted := false
	triggeredBySignal := false
	select {
	case sig := <-sigCh:
		log.Info("shutdown signal received", slog.String("signal", sig.String()))
		triggeredBySignal = true
	case err := <-errCh:
		log.Error("server exited with error", slog.Any("err", err))
		listenerFailed = true
	case <-watchEvictions(driverCtx, rails, cfg.Server.DrainGrace):
		if len(rails) > 1 {
			log.Error("every rail's operator was removed from chain (evicted or unregistered) — shutting down; an unregistered operator cannot settle. Re-register each operator on its chain.")
		} else {
			log.Error("this operator was removed from chain (evicted or unregistered) — shutting down; an unregistered operator cannot settle. Re-register (createOperator) once the HAY creator gate is satisfied again.",
				slog.Uint64("operator_id", cfg.Zs.OperatorID))
		}
		evicted = true
	}

	// Graceful drain, in three stages, before any listener is closed.
	//
	// Stage 1 — quiesce, immediately: stop advertising models, refuse new
	// reservations (503 node_draining), shed new relay circuits, and fail
	// readiness so an orchestrator pulls us out of the endpoint set and the
	// fronting LB/CDN stops routing here. Without this a restarting node keeps
	// issuing tickets it will never serve, stranding each payer's escrow until
	// refundInactive, and its gateway answers 5xx to callers mid-request.
	//
	// Stage 2 — wait for ADMITTED inference to finish, up to
	// server.drain_timeout. This is the promise that matters: work a payer has
	// already paid for is never truncated by a deploy.
	//
	// A second signal skips the wait, so an operator who needs the process gone
	// now is never trapped behind a long generation. This is armed ONLY when the
	// shutdown was itself triggered by a signal: on a listener-failure or
	// eviction trigger the operator has not sent any signal yet, so their FIRST
	// SIGTERM (a normal graceful stop) must not be mistaken for "hurry up" and
	// truncate the inference still running on a surviving listener. Such a drain
	// runs to completion bounded by drain_timeout; a truly wedged one is still
	// killable with SIGKILL.
	for _, r := range rails {
		r.s.StartDrain(cfg.Server.DrainGrace)
	}
	drainCtx, stopDrain := context.WithCancel(context.Background())
	if triggeredBySignal {
		go func() {
			select {
			case sig := <-sigCh:
				log.Warn("second shutdown signal — skipping the in-flight drain",
					slog.String("signal", sig.String()))
				stopDrain()
			case <-drainCtx.Done():
			}
		}()
	}
	if left := drainRails(drainCtx, rails, cfg.Server.DrainTimeout); left > 0 {
		log.Warn("proceeding with shutdown while inference is still running",
			slog.Int("inflight", left))
	}
	stopDrain()

	// Stage 3 — close the listeners. This budget covers idle keep-alives and any
	// connection that outlived its request, NOT inference: that already drained
	// above, which is why it can stay short.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), cfg.Server.ShutdownTimeout)
	defer cancel()

	// Drain in parallel whether we got a clean signal or one listener
	// failed — the survivor (when one fails) still gets to close
	// in-flight requests inside the budget. Shutdown on a server
	// whose Serve already errored is a harmless no-op.
	var wg sync.WaitGroup
	shutdownErrs := make(chan error, len(listeners))
	for _, l := range listeners {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.srv.Shutdown(shutdownCtx); err != nil {
				shutdownErrs <- fmt.Errorf("%s listener: %w", l.name, err)
			}
		}()
	}
	wg.Wait()
	close(shutdownErrs)

	// Stop background TLS work (ACME renewal goroutines, etc.) only
	// after the listeners have drained. Manual mode returns a nil
	// cleanup so this is a no-op there.
	if tlsCleanup != nil {
		if err := tlsCleanup(); err != nil {
			log.Warn("tls cleanup failed", slog.Any("err", err))
		}
	}

	failed := listenerFailed || evicted
	for err := range shutdownErrs {
		log.Error("graceful shutdown failed", slog.Any("err", err))
		failed = true
	}
	if failed {
		return 1
	}
	return 0
}

// buildProvider constructs the configured llm.Provider and returns
// optional Stop / WaitReady hooks. Stop is non-nil for any provider
// that needs an explicit teardown (e.g. the local supervisor);
// callers MUST defer it as soon as the construction succeeds so an
// early return during init still reaps any spawned child — which in
// turn means those init failures must return, not os.Exit, since
// os.Exit skips defers entirely. WaitReady
// is non-nil only for providers that have an asynchronous readiness
// signal — main.go blocks on it before opening the HTTP listener.
//
// The local branch returns immediately after Start kicks off the
// supervise loop in the background; readiness happens in parallel
// with the chain/oracle/settlement init, then main.go gates the
// HTTP listener on WaitReady.
// openAIPassthroughFor builds the shared OpenAI-compatible transport from the
// llm.openai.* knobs. The four providers that speak that dialect all use it —
// three of them wrap it in a runtime-aware subclass, which embeds this struct
// and so inherits the retry, dump, raw-usage and ZDR behaviour configured here.
// upstream is nil whenever tee.upstream_attestation is unset, which is every
// node but a configured ACI/1 one; the two builders below no-op on nil.
func openAIPassthroughFor(cfg *config.Config, log *slog.Logger, upstream *upstreamAttestation) *llm.OpenAIPassthrough {
	p := llm.NewOpenAIPassthrough(cfg.LLM.OpenAI.BaseURL, cfg.LLM.OpenAI.APIKey, cfg.LLM.OpenAI.Timeout, log).
		WithRetry(cfg.LLM.OpenAI.MaxRetries, cfg.LLM.OpenAI.RetryBaseDelay, cfg.LLM.OpenAI.RetryMaxDelay, cfg.LLM.OpenAI.RetryTotalCap).
		WithDebugDumpErrors(cfg.LLM.OpenAI.DebugDumpErrors).
		WithRawUsageLog(cfg.LLM.OpenAI.LogRawUsage).
		WithRequireZDR(cfg.LLM.OpenAI.RequiresZeroDataRetention()).
		WithRefuseWatermark(cfg.LLM.OpenAI.RefusesWatermarkedOutput()).
		WithAllowUpstreamRetention(cfg.LLM.PermitsUpstreamRetention())
	if upstream == nil {
		return p
	}
	// BOTH, TOGETHER. The transport is what makes the prompts themselves
	// reach the appraised enclave; the attestor is what checks afterwards
	// that a verified session served them. Wiring one without the other
	// leaves either an unpinned channel under a verified claim or a pinned
	// channel to an unverified upstream.
	return p.
		WithTransport(upstream.Transport).
		WithUpstreamAttestation(upstream.Attestor)
}

// wrapResponses applies the /v1/responses emulation when this config calls for
// it — the operator's llm.openai.translate_responses_to_chat, OR a provider
// whose upstream has no Responses surface at all (local, vertexai), which is
// wrapped regardless of the knob.
//
// One decision, one place, expressed by one predicate: config.TranslatesResponses
// is what doctor reads to know whether that knob does anything on this node, so
// a second copy of the rule here is how the two drift. The runtime twin is
// llm.TranslatesResponses, which asks a constructed provider the same question
// (Server.replayReasoningItems uses it).
func wrapResponses(p llm.Provider, cfg *config.Config, log *slog.Logger) llm.Provider {
	if !cfg.LLM.TranslatesResponses() {
		return p
	}
	return llm.WrapWithResponsesTranslation(p, log)
}

// newVertexAIProvider is indirected purely as a test seam. The real
// constructor needs Application Default Credentials and mints a token before
// returning, so the vertexai branch of buildProvider is otherwise unreachable
// outside a GCP environment — and that branch owns a decision nothing else
// asserts: this backend serves /v1/responses ONLY through the translation
// wrapper, and Server.replayReasoningItems reads that wrapper's presence.
// Production never reassigns this.
var newVertexAIProvider = llm.NewVertexAIProvider

func buildProvider(cfg *config.Config, log *slog.Logger, upstream *upstreamAttestation) (llm.Provider, func() error, func(context.Context) error, error) {
	switch cfg.LLM.Provider {
	case "":
		// Image-only operator mode: no text LLM. The server then 404s
		// /v1/chat/completions and /v1/responses, mirrors how an empty
		// image_llm.provider 404s /v1/images/generations.
		// Config validation has already verified image_llm.provider is
		// set and that no text-only models are declared.
		log.Info("text LLM disabled (image-only operator mode)")
		return nil, nil, nil, nil
	case "openai_passthrough":
		return wrapResponses(openAIPassthroughFor(cfg, log, upstream), cfg, log), nil, nil, nil
	case "lmstudio":
		// The three runtime-aware subclasses take `upstream` only so the
		// embedded struct is built one way. validateUpstreamAttestation
		// refuses the combination outright — a locally-hosted runtime is
		// not an ACI/1 gateway — so it is nil on every reachable path
		// here, and passing it keeps that a config decision rather than a
		// second, silent one at this seam.
		return wrapResponses(llm.NewLMStudioProvider(openAIPassthroughFor(cfg, log, upstream), log), cfg, log), nil, nil, nil
	case "llamacpp":
		return wrapResponses(llm.NewLlamaCppProvider(openAIPassthroughFor(cfg, log, upstream), log), cfg, log), nil, nil, nil
	case "kronk":
		return wrapResponses(llm.NewKronkProvider(openAIPassthroughFor(cfg, log, upstream), log), cfg, log), nil, nil, nil
	case "local":
		// ResolveParallelSlots handles the zero=auto sentinel
		// (substitutes MaxActiveTickets) and the >=1 clamp; validation
		// already rejected negative explicit values.
		parallelSlots := cfg.LLM.Local.ResolveParallelSlots(cfg.AdmittedTickets())
		local, err := llm.NewLocalLlamaProvider(cfg.LLM.Local, parallelSlots, log)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("local provider: %w", err)
		}
		if err := local.Start(context.Background()); err != nil {
			_ = local.Stop()
			return nil, nil, nil, fmt.Errorf("local provider start: %w", err)
		}
		// Lifecycle (Stop/WaitReady) stays bound to the concrete provider —
		// wrapResponses only decorates the Provider surface.
		return wrapResponses(local, cfg, log), local.Stop, local.WaitReady, nil
	case "vertexai":
		raw, err := newVertexAIProvider(context.Background(), cfg.LLM.VertexAI, log)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("vertexai provider: %w", err)
		}
		return wrapResponses(raw, cfg, log), nil, nil, nil
	default:
		return nil, nil, nil, fmt.Errorf("unsupported llm.provider %q", cfg.LLM.Provider)
	}
}

// loadComfyUITemplate loads a workflow template from either a filesystem
// path or the embedded built-in FS. Both empty is valid and yields a
// nil *Template — the surface (gen or edit) is then disabled for the
// model, which the provider handles by returning ErrInvalidRequest on
// the corresponding endpoint. Used for both gen (text-to-image) and
// edit (image-to-image) templates; gen-only and edit-only models are
// both supported. Config validation enforces path/internal XOR when
// either is set, and the gen/edit token-factor pairing rules.
func loadComfyUITemplate(path, internal string) (*comfyui.Template, error) {
	if path == "" && internal == "" {
		return nil, nil
	}
	if internal != "" {
		return comfyui.LoadTemplateFS(builtin.FS, internal+".json")
	}
	return comfyui.LoadTemplate(path)
}

// editDefaultsFor lifts the optional image.edit_defaults block into a
// comfyui.Defaults pointer. Returns nil when the operator didn't
// declare an override; the provider's resolveEditDefaults then
// reuses ModelSpec.Defaults verbatim on the edit path.
func editDefaultsFor(d *config.ImageDefaults) *comfyui.Defaults {
	if d == nil {
		return nil
	}
	return &comfyui.Defaults{
		Width:      d.Width,
		Height:     d.Height,
		Steps:      d.Steps,
		CFG:        d.CFG,
		Checkpoint: d.Checkpoint,
	}
}

// Bounded retry policy for the openai_passthrough image backend's HTTP calls
// (transient 429/5xx + pre-response transport errors). Kept as fixed defaults
// rather than operator config to keep the image block slim — they mirror the
// text llm.openai retry defaults, with a slightly larger ceiling since an image
// call is slower. Promote to config if an operator ever needs to tune them.
const (
	imageMaxRetries     = 2
	imageRetryBaseDelay = 500 * time.Millisecond
	imageRetryMaxDelay  = 4 * time.Second
	imageRetryTotalCap  = 15 * time.Second
)

// imageProviderBaseURL returns the configured image backend's base URL for the
// startup log breadcrumb (each backend keeps its own sub-block).
func imageProviderBaseURL(cfg *config.Config) string {
	switch cfg.ImageLLM.Provider {
	case config.ImageBackendComfyUI:
		return cfg.ImageLLM.ComfyUI.BaseURL
	case config.ImageBackendComfyUICloud:
		return cfg.ImageLLM.ComfyUICloud.BaseURL
	case config.ImageBackendOpenAIPassthrough:
		return cfg.ImageLLM.OpenAI.BaseURL
	default:
		return ""
	}
}

// buildImageProvider constructs the configured llm.ImageProvider, if any.
// Returns (nil, nil) when no image backend is configured (cfg.ImageLLM.Provider
// is empty) — the server then 404s /v1/images/generations. All template
// loading happens here so a misconfigured workflow path fails at startup
// rather than on the first request.
func buildImageProvider(cfg *config.Config, log *slog.Logger) (llm.ImageProvider, error) {
	if cfg.ImageLLM.Provider == "" {
		return nil, nil
	}
	switch cfg.ImageLLM.Provider {
	case config.ImageBackendComfyUI:
		c, err := comfyui.New(cfg.ImageLLM.ComfyUI.BaseURL, nil)
		if err != nil {
			return nil, fmt.Errorf("comfyui client: %w", err)
		}
		specs := make(map[string]comfyui.ModelSpec, len(cfg.Zs.Models))
		for id, m := range cfg.Zs.Models {
			if m.Image == nil || m.Image.Backend != config.ImageBackendComfyUI {
				continue
			}
			tmpl, err := loadComfyUITemplate(m.Image.ComfyUI.TemplatePath, m.Image.ComfyUI.TemplateInternal)
			if err != nil {
				return nil, fmt.Errorf("comfyui model %q template: %w", id, err)
			}
			editTmpl, err := loadComfyUITemplate(m.Image.ComfyUI.EditTemplatePath, m.Image.ComfyUI.EditTemplateInternal)
			if err != nil {
				return nil, fmt.Errorf("comfyui model %q edit template: %w", id, err)
			}
			specs[id] = comfyui.ModelSpec{
				Template:     tmpl,
				EditTemplate: editTmpl,
				Defaults: comfyui.Defaults{
					Width:      m.Image.Defaults.Width,
					Height:     m.Image.Defaults.Height,
					Steps:      m.Image.Defaults.Steps,
					CFG:        m.Image.Defaults.CFG,
					Checkpoint: m.Image.Defaults.Checkpoint,
				},
				EditDefaults: editDefaultsFor(m.Image.EditDefaults),
				MaxN:         m.Image.MaxN,
			}
		}
		if len(specs) == 0 {
			return nil, fmt.Errorf("image_llm.provider = comfyui but no models declare image.backend = comfyui")
		}
		// data_dir (optional) enables node-side cleanup of generated
		// input/output files on a co-located/shared-volume ComfyUI.
		return comfyui.NewProvider(c, specs, log, cfg.ImageLLM.ComfyUI.DataDir), nil
	case config.ImageBackendComfyUICloud:
		// Comfy Cloud mounts the REST API at /api/* (the operator's
		// BaseURL ends in /api), but keeps the WebSocket at /ws — hence
		// the explicit WSPath override. APIKey turns on X-API-Key
		// injection and &token= on the WS handshake.
		c, err := comfyui.NewWithOptions(cfg.ImageLLM.ComfyUICloud.BaseURL, comfyui.Options{
			APIKey: cfg.ImageLLM.ComfyUICloud.APIKey,
			WSPath: "/ws",
		})
		if err != nil {
			return nil, fmt.Errorf("comfyui_cloud client: %w", err)
		}
		specs := make(map[string]comfyui.ModelSpec, len(cfg.Zs.Models))
		for id, m := range cfg.Zs.Models {
			if m.Image == nil || m.Image.Backend != config.ImageBackendComfyUICloud {
				continue
			}
			tmpl, err := loadComfyUITemplate(m.Image.ComfyUICloud.TemplatePath, m.Image.ComfyUICloud.TemplateInternal)
			if err != nil {
				return nil, fmt.Errorf("comfyui_cloud model %q template: %w", id, err)
			}
			editTmpl, err := loadComfyUITemplate(m.Image.ComfyUICloud.EditTemplatePath, m.Image.ComfyUICloud.EditTemplateInternal)
			if err != nil {
				return nil, fmt.Errorf("comfyui_cloud model %q edit template: %w", id, err)
			}
			specs[id] = comfyui.ModelSpec{
				Template:     tmpl,
				EditTemplate: editTmpl,
				Defaults: comfyui.Defaults{
					Width:      m.Image.Defaults.Width,
					Height:     m.Image.Defaults.Height,
					Steps:      m.Image.Defaults.Steps,
					CFG:        m.Image.Defaults.CFG,
					Checkpoint: m.Image.Defaults.Checkpoint,
				},
				EditDefaults: editDefaultsFor(m.Image.EditDefaults),
				MaxN:         m.Image.MaxN,
			}
		}
		if len(specs) == 0 {
			return nil, fmt.Errorf("image_llm.provider = comfyui_cloud but no models declare image.backend = comfyui_cloud")
		}
		// Comfy Cloud's per-tier concurrent-job caps (Creator 3, Pro 5)
		// are enforced by the operator setting per-model
		// max_active_tickets to match — the ticket store admits at
		// most that many in-flight requests per model. No separate
		// process-local semaphore is needed.
		//
		// Empty data dir: Cloud cleanup is via asset DELETE, not the
		// filesystem — there is no shared FS to unlink from.
		return comfyui.NewProvider(c, specs, log, ""), nil
	case config.ImageBackendOpenAIPassthrough:
		// Forward /v1/images/{generations,edits} to an upstream OpenAI image
		// API (e.g. xAI). No templates — the per-model spec is just its served
		// routes (image_rate / image_edit_rate) and max_n. ZDR is required
		// unconditionally for a detected xAI base_url (mirrors the text side).
		specs := make(map[string]llm.ImageModelSpec, len(cfg.Zs.Models))
		for id, m := range cfg.Zs.Models {
			if m.Image == nil || m.Image.Backend != config.ImageBackendOpenAIPassthrough {
				continue
			}
			specs[id] = llm.ImageModelSpec{
				ServesGen:  m.Image.UsesRate(),
				ServesEdit: m.Image.UsesEditRate(),
				MaxN:       m.Image.MaxN,
			}
		}
		if len(specs) == 0 {
			return nil, fmt.Errorf("image_llm.provider = openai_passthrough but no models declare image.backend = openai_passthrough")
		}
		return llm.NewOpenAIImageProvider(cfg.ImageLLM.OpenAI.BaseURL, cfg.ImageLLM.OpenAI.APIKey, specs, nil, log).
			WithRequireZDR(cfg.ImageLLM.OpenAI.RequiresZeroDataRetention()).
			WithRefuseWatermark(cfg.ImageLLM.OpenAI.RefusesWatermarkedOutput()).
			WithAllowUpstreamRetention(cfg.ImageLLM.PermitsUpstreamRetention()).
			WithDialect(inject.InferDialect(cfg.ImageLLM.OpenAI.BaseURL)).
			WithRetry(imageMaxRetries, imageRetryBaseDelay, imageRetryMaxDelay, imageRetryTotalCap), nil
	default:
		return nil, fmt.Errorf("unsupported image_llm.provider %q", cfg.ImageLLM.Provider)
	}
}

// genesisReader is the one algod call readDeploymentID makes.
type genesisReader interface {
	SuggestedParams(ctx context.Context) (types.SuggestedParams, error)
}

// readDeploymentID derives the escrow deployment id from the network's
// genesis hash, the same way the payer SDK does, so both sides name one
// deployment for one (network, app id) pair.
func readDeploymentID(ac genesisReader, appID uint64) (ticket.DeploymentID, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	sp, err := ac.SuggestedParams(ctx)
	if err != nil {
		return ticket.DeploymentID{}, fmt.Errorf("read genesis hash: %w", err)
	}
	return ticket.AlgorandDeploymentID(sp.GenesisHash, appID)
}

// bindDeployment sets opts.Deployment from the genesis hash and
// opts.AnswerSigner, and, on a serving node, builds the ephemeral sealing-key
// manager into opts under that same id. bindEphemeral reads the id from opts
// rather than taking one, so the manager cannot sign for a different
// deployment than the server issues tickets for (an ephemeral_sig_v2 every
// payer refuses). Relay-only nodes get no manager; they never decrypt. They
// still sign their details, or payers would drop them as relays. A serving
// node with no escrow app
// is refused earlier, at loadOperatorFromChain; NewEphemeralManager's refusal
// of a zero deployment backs that up, since payers verify only the bound
// signature and such a node could serve no one.
func bindDeployment(ac genesisReader, signer ticket.BytesSigner, cfg *config.Config, opts *server.Options, relayOnly bool, log *slog.Logger) error {
	if cfg.Zs.EscrowAppID != 0 {
		dep, err := readDeploymentID(ac, cfg.Zs.EscrowAppID)
		if err != nil {
			return fmt.Errorf("escrow deployment id: %w", err)
		}
		opts.Deployment = dep
		log.Info("escrow deployment", slog.String("deployment_id", dep.String()))
	}
	opts.AnswerSigner = signer
	if relayOnly {
		return nil
	}
	return bindEphemeral(signer, cfg, opts, log)
}

// bindEphemeral builds the ephemeral sealing-key manager into opts, under
// opts.Deployment, which must already be set.
func bindEphemeral(signer ticket.BytesSigner, cfg *config.Config, opts *server.Options, log *slog.Logger) error {
	m, err := server.NewEphemeralManager(signer, cfg.Zs.SigningAddr, cfg.Zs.OperatorID, cfg.Zs.NodeID, opts.Deployment,
		log.With(slog.String("component", "ephemeral")))
	if err != nil {
		return fmt.Errorf("ephemeral sealing-key manager: %w", err)
	}
	opts.Ephemeral = m
	return nil
}

// buildEscrowWiring assembles the algod + escrow clients the admission path
// needs. Uses the top-level `algod` block (network preset / endpoint /
// token) so admission verification and the settlement driver see the same
// chain state.
//
// The raw sdkalgod.Client is needed twice: once by proto/escrow.NewClient
// (ATC-style .Submit target) and once by proto/algod.NewClient (the
// facade the mempool watcher polls). They could share a single SDK
// client instance; the tiny duplication is fine and keeps the two
// wrappers independent.
func buildEscrowWiring(cfg *config.Config) (algod.Client, *escrow.Client, error) {
	ac, err := algod.NewClient(cfg.Algod.ResolvedEndpoint, cfg.Algod.ResolvedToken)
	if err != nil {
		return nil, nil, fmt.Errorf("algod client: %w", err)
	}
	// The escrow client's composers (ComposeOpenGroup on the reserve hot path,
	// plus settle/refund/claim) fetch SuggestedParams on every call. Serve them
	// from a short-TTL snapshot so a reserve flood can't amplify into a
	// per-request algod RPC — the only network hop left in handleReserve. Safe
	// by the validity-window argument (only LastValid binds, ~4 rounds of slack
	// at 10 s); see node/internal/algodcache. The mempool watcher keeps the raw
	// `ac` (it polls PendingTransactions, which is never cached).
	esc, err := escrow.NewClient(cfg.Zs.EscrowAppID, algodcache.New(ac, algodcache.DefaultTTL))
	if err != nil {
		return nil, nil, fmt.Errorf("escrow client: %w", err)
	}
	// Skip the TicketMBR readonly: the node's admission path uses
	// VerifyOpenAppCall (no payment-amount check, since the contract's
	// TEAL gates that), and the settlement driver doesn't compose
	// open() groups. The proxy still refreshes the full config because
	// it constructs the payment txn itself.
	//
	// Asset ids + ticket MBR ARE required:
	//   - USDC / HAY are in the AppCall's ForeignAssets array for
	//     ComposeSettleStandalone / ComposeSettleLapsed.
	//   - TicketMbr is still required by ComposeOpenGroup's config-loaded
	//     guard (the open group no longer carries a feePayment leg — the
	//     box MBR is drawn from the payer's prepaid pool — but
	//     RefreshConfig loads it regardless).
	// EscrowAppID == 0 is the ticket-only admission mode — nothing on
	// this code path touches algod, so the refresh is skipped.
	if cfg.Zs.EscrowAppID != 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// RefreshConfig (vs. RefreshAssetIDs) so the node's reserve
		// handler has c.TicketMbr loaded for ComposeOpenGroup. The
		// signing address is used as the simulate-call sender; any
		// valid on-chain address works.
		if err := esc.RefreshConfig(ctx, cfg.Zs.SigningAddr); err != nil {
			return nil, nil, fmt.Errorf("refresh escrow asset ids: %w", err)
		}
	}
	return ac, esc, nil
}

func defaultConfigPath() string {
	if v, ok := os.LookupEnv("NODE_CONFIG"); ok {
		return v
	}
	return "config.yaml"
}

func newLogger(cfg config.LoggingConfig) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(cfg.Level) {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}

	var handler slog.Handler
	if cfg.Format == "json" {
		opts.ReplaceAttr = gcplog.ReplaceAttr
		handler = slog.NewJSONHandler(os.Stderr, opts)
	} else {
		handler = slog.NewTextHandler(os.Stderr, opts)
	}
	return slog.New(handler)
}
