/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/selection"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// declaredModelIDs returns the operator-declared model ids (zs.models
// keys), sorted for stable label ordering. These seed the capacity metrics
// so every served model publishes a capacity gauge and a zero-valued denial
// series from boot, independent of traffic. Default-priced upstream ids that
// have no zs.models entry are not seeded here — they surface in the gauge
// only once they hold a slot (ticketStore.CapacitySnapshot).
func declaredModelIDs(cfg *config.Config) []string {
	ids := make([]string, 0, len(cfg.Zs.Models))
	for id := range cfg.Zs.Models {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// toolMetrics owns the Prometheus instruments covering hayai built-in
// tool execution and the surrounding tool-loop. The caller (Server)
// registers them into a private registry so we don't collide with any
// other subsystem's global state, then calls RecordCall / RecordLoop
// from the instrumentation sites.
//
// Label discipline: we label on the dimensions an operator will slice
// on in dashboards — `tool` for per-tool rates, `outcome` for loop
// success distribution. We deliberately do NOT label on model,
// ticket_id, or payer address: model drift grows cardinality as the
// provider's catalogue evolves, ticket_id is unbounded, and payer
// address leaks per-caller activity. Model lives in the structured
// logs where correlation is cheap; ticket_id too.
type toolMetrics struct {
	invocations    *prometheus.CounterVec
	errors         *prometheus.CounterVec
	duration       *prometheus.HistogramVec
	loopFinished   *prometheus.CounterVec
	loopIterations prometheus.Histogram
	loopDuration   prometheus.Histogram
}

// loopOutcome names the terminal state of a tool loop — the `outcome`
// label of zs_tool_loop_finished_total. A producer-side type, matching
// prototools.LeakSyntax / hfhub.Outcome, because this vocabulary is the
// one that had none and is the one that drifted: the emitters grew two
// values (open_unconfirmed, policy_refusal) that no hand-maintained list
// knew about, so those two series didn't exist until first occurrence.
//
// The string values are a dashboard contract. Operators alert on them by
// name, so a rename is a breaking change to every query in their stack,
// not a tidy-up.
type loopOutcome string

const (
	// outcomeOK — the model produced a final answer.
	outcomeOK loopOutcome = "ok"
	// outcomeCapExceeded — the absolute iteration cap fired.
	outcomeCapExceeded loopOutcome = "cap_exceeded"
	// outcomeStalled — the model repeated tool calls without progress.
	outcomeStalled loopOutcome = "stalled"
	// outcomeProviderError — the upstream LLM failed the round.
	outcomeProviderError loopOutcome = "provider_error"
	// outcomeAppendError — the node couldn't append a tool result to the
	// conversation, so the next iteration would have been malformed.
	outcomeAppendError loopOutcome = "append_error"
	// outcomeLeakSuppressed — unparsed tool-call markup stood in for the
	// answer on a budget-forced round, so the turn ended zero-cost with
	// nothing to ship.
	outcomeLeakSuppressed loopOutcome = "leak_suppressed"
	// outcomeOpenUnconfirmed — the watchdog cancelled because the payer's
	// open() never confirmed.
	outcomeOpenUnconfirmed loopOutcome = "open_unconfirmed"
	// outcomePolicyRefusal — a node-side policy gate (xAI ZDR) refused the
	// upstream response.
	outcomePolicyRefusal loopOutcome = "policy_refusal"
)

// toolLoopOutcomes enumerates every outcome label we emit. Listed in
// one place so newToolMetrics can pre-materialize each series at zero
// (Prometheus `rate()` can't surface a series until it's been written
// at least once, which causes a dashboard gap on the first event), and
// so the Help text is derived from the same list rather than being a
// fourth copy that can fall behind it.
var toolLoopOutcomes = []loopOutcome{
	outcomeOK,
	outcomeCapExceeded,
	outcomeStalled,
	outcomeProviderError,
	outcomeAppendError,
	outcomeLeakSuppressed,
	outcomeOpenUnconfirmed,
	outcomePolicyRefusal,
}

// toolLoopFinishedHelp renders the zs_tool_loop_finished_total Help string
// with the live label set spliced in, so an outcome added to
// toolLoopOutcomes shows up on /metrics without a second edit.
func toolLoopFinishedHelp() string {
	labels := make([]string, len(toolLoopOutcomes))
	for i, o := range toolLoopOutcomes {
		labels[i] = string(o)
	}
	return "Tool loops that reached a terminal state, by outcome (" + strings.Join(labels, "|") + ")."
}

// rateLimitBuckets enumerates every bucket name a rate-limit denial is
// recorded under. Pre-materialized at zero on registry init for the
// same dashboard reason as toolLoopOutcomes — operators want a flat
// line from boot until the first denial.
var rateLimitBuckets = []string{
	"reserve_per_ip",
	"reserve_per_account",
	"llm_per_ip",
	"discovery_per_ip",
	"relay_per_ip",
	"attestation_nonce",
}

// providerMetrics owns the upstream-LLM observability surface. Today
// it tracks one thing — non-2xx responses from the provider — but it's
// scoped as its own struct so future provider-side instruments
// (latency, retry counts) land here without bloating toolMetrics.
//
// Cardinality: labels are `model` (operator-controlled, low) and
// `code` (the OpenAI error.code from the upstream body, low — small
// enumerated set). Both are deliberately bounded: ticket / payer /
// path are intentionally absent.
type providerMetrics struct {
	upstreamRejections *prometheus.CounterVec
	inputBudgetOver    *prometheus.CounterVec
	toolCallLeaks      *prometheus.CounterVec
}

// toolCallLeakSyntaxes / toolCallLeakDispositions enumerate the label values
// of zs_tool_call_leak_total, pre-materialized at zero for the same dashboard
// reason as toolLoopOutcomes. Keep the syntax list in step with
// prototools.LeakSyntax.
var (
	// "" is a real syntax value, not a placeholder: a void round can be
	// triggered by a span that never closed, which parses to no call and
	// therefore names no syntax.
	toolCallLeakSyntaxes     = []string{"glm_xml", "hermes_json", "function_calls", "deepseek", ""}
	toolCallLeakDispositions = []string{"ignored", "recovered", "suppressed", "void_round"}
)

func newProviderMetrics(reg prometheus.Registerer) *providerMetrics {
	m := &providerMetrics{
		upstreamRejections: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_provider_upstream_rejection_total",
				Help: "Non-2xx responses returned by the upstream LLM, by model and OpenAI error.code (e.g. context_length_exceeded). A sustained non-zero rate on a model the operator advertises a context window for is the signal that the advertised window is wider than what the runtime actually serves.",
			},
			[]string{"model", "code"},
		),
		inputBudgetOver: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_input_budget_over_total",
				Help: "Requests whose measured input exceeded the reserved input_count (SPEC §3a inference-time budget check), by model, reason (initial_prompt / tool_loop / chain), and outcome (monitored = served anyway with enforcement off; rejected = plain request refused zero-cost; tool_cutoff = tool loop cut off with a final synthesis; forwarded = reserve at the context ceiling, so the upstream judged fit). A sustained rate under `monitored` is the signal to enable zs.reserve.enforce_input_budget.",
			},
			[]string{"model", "reason", "outcome"},
		),
		toolCallLeaks: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_tool_call_leak_total",
				Help: "Rounds where the upstream returned a model's native tool-call markup as visible content instead of parsing it into a structured tool call, by syntax (glm_xml / hermes_json / function_calls / deepseek, or empty when the span never closed so no syntax could be identified) and disposition (recovered = the node ran the call and continued; suppressed = the reserve input budget had already forced a final answer, so the turn ended zero-cost; ignored = the round also produced a real answer and only the markup was stripped; void_round = the upstream stopped generating for length mid-call, so the markup was stripped and nothing was run). A sustained rate under any disposition but void_round means the serving runtime has no tool-call parser configured for this model's chat template; a sustained void_round rate means max_tokens is too low for the tool calls this model makes.",
			},
			[]string{"syntax", "disposition"},
		),
	}
	reg.MustRegister(m.upstreamRejections)
	reg.MustRegister(m.inputBudgetOver)
	reg.MustRegister(m.toolCallLeaks)
	for _, syntax := range toolCallLeakSyntaxes {
		for _, disposition := range toolCallLeakDispositions {
			m.toolCallLeaks.WithLabelValues(syntax, disposition)
		}
	}
	return m
}

// RecordToolCallLeak bumps the leaked-tool-call-markup counter. syntax is a
// prototools.LeakSyntax value; disposition is ignored / recovered / suppressed.
func (m *providerMetrics) RecordToolCallLeak(syntax, disposition string) {
	m.toolCallLeaks.WithLabelValues(syntax, disposition).Inc()
}

// RecordInputBudgetOver bumps the input-budget-over counter. reason is
// initial_prompt / tool_loop / chain; outcome is monitored / rejected /
// tool_cutoff / forwarded.
func (m *providerMetrics) RecordInputBudgetOver(model, reason, outcome string) {
	m.inputBudgetOver.WithLabelValues(model, reason, outcome).Inc()
}

// registerProviderHealthGauges wires two scrape-time gauges fed by the
// upstream health monitor: zs_provider_healthy (1 when the backend
// is reachable, 0 otherwise) and zs_provider_discovered_models (the
// RAW, unfiltered count of models the backend's own model listing
// reported on the last successful probe — 0 when the backend is down).
// This is the upstream's count, not the node's — it has no relation to
// cfg.Hayai.Models, pricing, or the provenance gate, and can be smaller
// (an incomplete upstream /v1/models — z.ai is the canonical case) or
// larger (upstream models the operator never priced) than what the node
// actually serves. See registerAdvertisedModelGauges for that count.
// GaugeFuncs read the monitor's snapshot on scrape, so there's no
// callback wiring and no import cycle (the monitor lives in
// internal/llm, which already backs the server's provider seam).
func registerProviderHealthGauges(reg prometheus.Registerer, hm *llm.HealthMonitor) {
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_provider_healthy",
			Help: "1 when the upstream LLM backend is reachable, 0 when it is down (after llm.health_check.failure_threshold consecutive probe failures) or has not yet been probed successfully. While 0 the node advertises no models on /v1/zs/details and returns 503 on /v1/zs/reserve.",
		},
		func() float64 {
			if available, _, _ := hm.Snapshot(); available {
				return 1
			}
			return 0
		},
	))
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_provider_discovered_models",
			Help: "Number of models the most recent successful upstream probe found in the backend's own model listing (e.g. /v1/models) — a raw, unfiltered upstream count. This is NOT the node's advertised/served catalog; see zs_advertised_models for that. 0 while the backend is unavailable.",
		},
		func() float64 {
			_, n, _ := hm.Snapshot()
			return float64(n)
		},
	))
}

// registerImageProviderHealthGauges is the image-backend twin of
// registerProviderHealthGauges. Separate series (zs_image_provider_*)
// so operator dashboards can plot text and image reachability
// independently — a mixed node may have one backend down while the
// other is healthy. Like the text pair, zs_image_provider_discovered_models
// is the image backend's RAW upstream probe count, not what the node
// actually advertises — see registerAdvertisedModelGauges for that.
func registerImageProviderHealthGauges(reg prometheus.Registerer, hm *llm.HealthMonitor) {
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_image_provider_healthy",
			Help: "1 when the upstream image backend (ComfyUI / ComfyUI Cloud) is reachable, 0 when it is down (after llm.health_check.failure_threshold consecutive probe failures) or has not yet been probed successfully. While 0 the node advertises no image models on /v1/zs/details and returns 503 on image reserves.",
		},
		func() float64 {
			if available, _, _ := hm.Snapshot(); available {
				return 1
			}
			return 0
		},
	))
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_image_provider_discovered_models",
			Help: "Number of image models the most recent successful upstream probe found in the image backend's own model listing — a raw, unfiltered upstream count. This is NOT the node's advertised image catalog; see zs_image_advertised_models for that. 0 while the image backend is unavailable.",
		},
		func() float64 {
			_, n, _ := hm.Snapshot()
			return float64(n)
		},
	))
}

// advertisedModelsScrapeTimeout bounds the Server.advertisedModels call
// advertisedModelsCollector makes on every scrape. In production this call
// only ever reads a cached HealthMonitor snapshot (no network I/O), but
// upstreamDiscovered/imageUpstreamDiscovered fall through to a live,
// untimed provider.DiscoveredModels call when no HealthMonitor is wired
// (a test/embedding-only shape — main.go always pairs the two) — a scrape
// must not be able to hang on that fallback.
const advertisedModelsScrapeTimeout = 5 * time.Second

// Advertised-model gauge descriptors — emitted by advertisedModelsCollector
// at scrape time. The counterpart to zs_provider_discovered_models /
// zs_image_provider_discovered_models (the upstream's raw discovery
// count): these report what the node itself actually advertises on
// /v1/zs/details and /v1/models — operator-priced zs.models entries
// gated by backend reachability and the provenance gate, plus any
// default_pricing-eligible upstream-discovered ids (see
// Server.advertisedModels). Split text/image by
// ServesImageGen/ServesImageEdit to mirror the existing raw-discovery split
// — each pair is "raw upstream count" vs. "what we actually serve" for one
// backend.
var (
	advertisedModelsDesc = prometheus.NewDesc(
		"zs_advertised_models",
		"Number of text models currently advertised on /v1/zs/details and /v1/models — the node's actual served catalog (operator-priced zs.models entries gated by backend reachability and the provenance gate, plus default_pricing-eligible upstream-discovered ids). Distinct from zs_provider_discovered_models, the upstream's raw unfiltered model-listing count, which can be smaller (an incomplete upstream /v1/models) or larger (upstream models the operator never priced) than this.",
		nil, nil,
	)
	imageAdvertisedModelsDesc = prometheus.NewDesc(
		"zs_image_advertised_models",
		"Number of image-route models currently advertised (ServesImageGen or ServesImageEdit) — the node's actual served image catalog. Distinct from zs_image_provider_discovered_models, the image backend's raw upstream probe count.",
		nil, nil,
	)
)

// advertisedModelsCollector publishes the node-advertised-model-count gauges
// by computing Server.advertisedModels exactly once per scrape and
// splitting the result into text/image counts — unlike two independent
// GaugeFuncs, this avoids running the provenance gate, HF-tag merge, and
// weights-digest lookup twice per scrape (same one-snapshot-many-metrics
// shape as capacityCollector above).
type advertisedModelsCollector struct {
	snapshot func(context.Context) []inject.OperatorDetailsModel
}

func (c *advertisedModelsCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- advertisedModelsDesc
	ch <- imageAdvertisedModelsDesc
}

func (c *advertisedModelsCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), advertisedModelsScrapeTimeout)
	defer cancel()
	text, image := 0, 0
	for _, m := range c.snapshot(ctx) {
		if m.ServesImageGen || m.ServesImageEdit {
			image++
		} else {
			text++
		}
	}
	ch <- prometheus.MustNewConstMetric(advertisedModelsDesc, prometheus.GaugeValue, float64(text))
	ch <- prometheus.MustNewConstMetric(imageAdvertisedModelsDesc, prometheus.GaugeValue, float64(image))
}

// registerAdvertisedModelGauges wires advertisedModelsCollector into the
// registry. s.advertisedModels internally nil-checks providerHealth /
// imageProviderHealth (see upstreamDiscovered / imageUpstreamDiscovered),
// so this is safe to register unconditionally — same safety profile as any
// live /v1/zs/details request.
func registerAdvertisedModelGauges(reg prometheus.Registerer, s *Server) {
	reg.MustRegister(&advertisedModelsCollector{snapshot: s.advertisedModels})
}

// registerSigningBalanceGauges wires two scrape-time gauges fed by the
// signing-address balance monitor: zs_signing_balance_algos (the hot signing
// address's SPENDABLE ALGO — balance minus Algorand's min-balance — from the
// last successful poll; zs_signing_balance_sol on Solana) and zs_signing_balance_last_success_timestamp_seconds
// (when that poll ran, so alerting can tell a fresh low balance from a stalled
// poller whose reading has gone stale). The gauge reports spendable rather than
// the total because spendable is what proxies and clients route on; the part
// locked as min-balance can't pay a fee, so a total-based alert fires late.
// GaugeFuncs read the monitor's snapshot on scrape — same pattern, and same
// import direction (the monitor lives in internal/balance), as
// registerProviderHealthGauges.
func registerSigningBalanceGauges(reg prometheus.Registerer, bm *balance.Monitor) {
	help := "Hot signing address SPENDABLE ALGO (balance minus the Algorand minimum balance) from the most recent successful poll (every zs.signing_balance.poll_interval). The signing address pays the network fee on every txn the node submits — settlement claims, ACME DNS-01, ip_sync u.dns/baseUrl updates. Proxies and clients stop sending inference requests to this node while it is below 5 ALGO, so alert above that (the node's own WARN defaults to 10). Reads 0 before the first successful poll — cross-check zs_signing_balance_last_success_timestamp_seconds to distinguish 'drained' from 'never polled / stale'."
	u := bm.Unit()
	if u == balance.SOL {
		help = fmt.Sprintf("Hot signing key SPENDABLE SOL (balance minus the %d-lamport rent reserve payers subtract) from the most recent successful poll (every zs.signing_balance.poll_interval). The signing key pays the fee on every transaction the node sends — opens, settlements, payouts. Proxies and clients stop sending inference requests to this node while it is below %d lamports, one open's fees, so alert well above that (zs.signing_balance.warn_below_sol). Reads 0 before the first successful poll — cross-check zs_signing_balance_last_success_timestamp_seconds to distinguish 'drained' from 'never polled / stale'.",
			balance.SolanaSignerReserveLamports, selection.MinSignerSpendableLamports)
	}
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_signing_balance_" + u.Key,
			Help: help,
		},
		func() float64 {
			spendable, _ := bm.Spendable()
			return float64(spendable) / float64(u.Scale)
		},
	))
	reg.MustRegister(prometheus.NewGaugeFunc(
		prometheus.GaugeOpts{
			Name: "zs_signing_balance_last_success_timestamp_seconds",
			Help: "Unix time of the most recent successful signing-address balance poll; 0 before the first. A timestamp that stops advancing means polling the chain is failing and the balance gauge is stale — alert on staleness so a stuck poller isn't mistaken for a healthy balance.",
		},
		func() float64 {
			_, ts, ok := bm.Snapshot()
			if !ok {
				return 0
			}
			return float64(ts.Unix())
		},
	))
}

// RecordUpstreamRejection increments the counter for the given model
// and OpenAI error code. Empty `code` falls through as "unknown" so
// dashboards don't drop unparseable upstream bodies. Nil-safe.
func (m *providerMetrics) RecordUpstreamRejection(model, code string) {
	if m == nil {
		return
	}
	if code == "" {
		code = "unknown"
	}
	if model == "" {
		model = "unknown"
	}
	m.upstreamRejections.WithLabelValues(model, code).Inc()
}

// hfMetrics owns the observability surface for HuggingFace Hub coordinate
// discovery (the advisory ?expand=coordinates deep path, zs.coordinates.
// discover_huggingface). One counter sliced by outcome answers "is HF discovery
// working?": a rising `hit` rate means it's resolving repos, `error` means HF is
// unreachable / rate-limiting / blocking (gated), `negative` means ids that
// don't resolve to a repo, `cached` means served warm from the per-ref cache.
//
// Cardinality: the only label is `result` (4 fixed values). ref / model are
// deliberately NOT labels — catalog drift would make them unbounded; they live
// in the structured DEBUG log where correlation is cheap.
type hfMetrics struct {
	lookups *prometheus.CounterVec
}

// hfOutcomes is every `result` label, pre-materialized at zero on init so a
// dashboard query surfaces a flat line from boot rather than a gap until the
// first lookup (same reason as toolLoopOutcomes / rateLimitBuckets).
var hfOutcomes = []string{"hit", "negative", "error", "cached"}

func newHFMetrics(reg prometheus.Registerer) *hfMetrics {
	m := &hfMetrics{
		lookups: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_hf_coordinates_total",
				Help: "HuggingFace Hub coordinate lookups on the ?expand=coordinates deep path, by outcome: hit (fetched usable coordinates), negative (repo resolved to no usable coordinates / 404 / 410), error (transient — timeout / 429 / 5xx / transport / gated 401-403, not cached so it retries), cached (answered from the per-ref process cache, no network). Advisory discovery — never affects routing/pricing/settlement. Zero when discover_huggingface is off (no lookups fire).",
			},
			[]string{"result"},
		),
	}
	reg.MustRegister(m.lookups)
	for _, o := range hfOutcomes {
		m.lookups.WithLabelValues(o)
	}
	return m
}

// RecordLookup increments the HF lookup counter for the given outcome. Nil-safe.
func (m *hfMetrics) RecordLookup(result string) {
	if m == nil {
		return
	}
	m.lookups.WithLabelValues(result).Inc()
}

// rateLimitMetrics owns the public-facing throttle instruments. The
// only series operators care about for capacity / abuse alerting is
// the denial counter — a sustained non-zero rate is the signal to
// either tune the bucket or look for an attacker. Allowed-request
// volume is derivable from the existing `request` log line, so we
// don't double-count it here.
type rateLimitMetrics struct {
	denied *prometheus.CounterVec
}

func newRateLimitMetrics(reg prometheus.Registerer) *rateLimitMetrics {
	m := &rateLimitMetrics{
		denied: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_ratelimit_denied_total",
				Help: "Requests denied by the public-facing rate limiter, by bucket name.",
			},
			[]string{"bucket"},
		),
	}
	reg.MustRegister(m.denied)
	for _, b := range rateLimitBuckets {
		m.denied.WithLabelValues(b)
	}
	return m
}

// RecordDenied increments the denial counter for the given bucket.
// Nil-safe so callers don't have to guard.
func (m *rateLimitMetrics) RecordDenied(bucket string) {
	if m == nil {
		return
	}
	m.denied.WithLabelValues(bucket).Inc()
}

// capacityMetrics owns the admission-capacity observability surface — the
// "are we turning callers away?" signal. The hot instrument is the denial
// counter: a reserve rejected with 429 no_capacity because the model was
// already at its max_active_tickets ceiling. The companion gauges
// (zs_reserve_capacity_slots / zs_reserve_inflight_slots, emitted by
// capacityCollector at scrape time) carry the denominator + current load so a
// dashboard can plot utilization and free headroom and so alerting can fire
// on either signal.
//
// Cardinality: the only label is `model` — operator-declared (zs.models),
// bounded and low, exactly like providerMetrics. ticket_id / payer are
// deliberately absent (unbounded / per-caller leak).
type capacityMetrics struct {
	denied       *prometheus.CounterVec
	fundsGate    *prometheus.CounterVec
	grantRefused *prometheus.CounterVec
	freeQuota    *prometheus.CounterVec
	freeBudget   *prometheus.CounterVec
	freeTokens   prometheus.Counter
	freeCredits  *prometheus.CounterVec
	payerSlotCap *prometheus.CounterVec
	abuseBanned  prometheus.Counter
}

func newCapacityMetrics(reg prometheus.Registerer, models []string) *capacityMetrics {
	m := &capacityMetrics{
		denied: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_capacity_denied_total",
				Help: "Reserves rejected with 429 no_capacity because the model was already at its max_active_tickets concurrency ceiling, by model. A sustained non-zero rate means real callers are being turned away — raise zs.max_active_tickets, or rails.solana.zs.max_active_tickets on a Solana rail with its own cap (and the matching engine slots / VRAM), or add nodes. Distinct from zs_ratelimit_denied_total (the per-IP/account throttle).",
			},
			[]string{"model"},
		),
		fundsGate: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_funds_gate_total",
				Help: "Reserves refused by the payer prepaid-pool opt-in gate (zs.require_payer_optin), by outcome. `not_opted_in` = 403 (payer holds no escrow-app opt-in). `cold_miss_budget` = 503 fail-closed (the cold-miss budget was exhausted, denying NEW payers a chain read under a rotating-address flood — a sustained non-zero rate is the operator alert that the funds gate is under pressure). `chain_error` = the opt-in probe itself failed (transient algod). On the Solana rail the gate checks the payer's USDC token account instead, on every reserve: `usdc_account_unusable` = 403 (the account is missing, frozen, or not the payer's of the escrow's mint), and the other two outcomes count its own budget and RPC failures.",
			},
			[]string{"outcome"},
		),
		grantRefused: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_grant_refused_total",
				Help: "Reserves naming a spending grant that were refused, by outcome. A `grant_…` outcome = 403 with that code: the grant or the agent's key on it won't pay for the ticket (`grant_ticket_too_long` and `grant_operator_not_approved` are about this node: its expires_after, or its operator missing from the grant's list). `cold_miss_budget` = 503 fail-closed (too many new agents or grants at once). `chain_error` = 503, the grant could not be read.",
			},
			[]string{"outcome"},
		),
		freeQuota: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_free_quota_total",
				Help: "Reserves for a FREE model (max_price 0) refused by the per-payer daily free-ticket quota the escrow contract enforces, by outcome. `exhausted` = 403 (the payer has spent its allowance for the current 24h window; the message and Retry-After carry the reset). `cold_miss_budget` / `chain_error` = 503 fail-closed, the allowance read was budget-denied or failed (transient algod) — the same shape as the funds gate. Only free reserves are counted; paid ones never consult the gate.",
			},
			[]string{"outcome"},
		),
		freeBudget: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_free_budget_total",
				Help: "Free reserves (max_price 0) a Solana node refused under its own free tier, by outcome. `exhausted` = 429 free_budget_exhausted (the day's chain.free_daily_tokens are spent; resets at 00:00 UTC). `in_flight_cap` = 429 no_capacity (chain.free_max_in_flight free turns are already reserved or running). A sustained `exhausted` rate is demand the budget doesn't meet.",
			},
			[]string{"outcome"},
		),
		freeTokens: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "zs_free_tokens_total",
				Help: "Input plus output tokens a Solana node's free turns served, as their receipts count them: what chain.free_daily_tokens is spent by.",
			},
		),
		freeCredits: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_free_credits_total",
				Help: "Free credits a Solana node's free reserves carried, by outcome. `accepted` = verified at reserve. `invalid` = 400 free_credit_invalid (malformed, an issuer the node doesn't trust (chain.free_credit_issuers), another day, or a signature or day key that doesn't verify). `spent` = 409 free_credit_spent at reserve; `spent_at_consume` = 409 at the turn, another turn having spent it since its reserve. `issuer_barred` = 400 free_credit_invalid from an issuer that served this node two day keys for one day, which lets it link credits to payers: logged as an error when first seen, and refused for the rest of that day.",
			},
			[]string{"outcome"},
		),
		payerSlotCap: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_reserve_payer_slot_cap_denied_total",
				Help: "Reserves rejected with 429 payer_slot_cap because a single authenticated payer already held its per-model concurrent-slot cap (zs.payer_slot_cap), by model. Distinct from zs_reserve_capacity_denied_total (the model-wide pool). A sustained non-zero rate is one payer repeatedly trying to exceed its fair share — expected under abuse, but also a signal to raise the cap if it's pinching a legitimate high-parallelism payer.",
			},
			[]string{"model"},
		),
		abuseBanned: prometheus.NewCounter(
			prometheus.CounterOpts{
				Name: "zs_reserve_abuse_banned_total",
				Help: "Reserves rejected with 429 reserve_temporarily_banned because the (signature-verified) payer is in the penalty box (zs.reserve_abuse_ban) — an escalating, time-boxed ban earned by persistent reserve-and-abandon or repeated slot-cap trips. Node-local, never on-chain. A sustained non-zero rate means a payer is being actively throttled for abuse. Unlabeled: the payer address is deliberately not exported (cardinality + privacy).",
			},
		),
	}
	reg.MustRegister(m.denied, m.fundsGate, m.grantRefused, m.freeQuota, m.freeBudget, m.freeTokens, m.freeCredits, m.payerSlotCap, m.abuseBanned)
	// Pre-materialize each declared model at zero so a dashboard shows a flat
	// line from boot rather than a gap until the first denial (same reason as
	// toolLoopOutcomes / rateLimitBuckets / hfOutcomes).
	for _, id := range models {
		m.denied.WithLabelValues(id)
		m.payerSlotCap.WithLabelValues(id)
	}
	for _, outcome := range []string{"not_opted_in", "cold_miss_budget", "chain_error"} {
		m.fundsGate.WithLabelValues(outcome)
	}
	for _, outcome := range []string{"cold_miss_budget", "chain_error"} {
		m.grantRefused.WithLabelValues(outcome)
	}
	for _, outcome := range []string{"exhausted", "cold_miss_budget", "chain_error"} {
		m.freeQuota.WithLabelValues(outcome)
	}
	for _, outcome := range []string{"exhausted", "in_flight_cap"} {
		m.freeBudget.WithLabelValues(outcome)
	}
	for _, outcome := range []string{"accepted", "invalid", "spent", "spent_at_consume", "issuer_barred"} {
		m.freeCredits.WithLabelValues(outcome)
	}
	return m
}

// RecordCapacityDenied increments the no_capacity denial counter for the
// given model. Nil-safe so the reserve handler doesn't have to guard.
func (m *capacityMetrics) RecordCapacityDenied(model string) {
	if m == nil {
		return
	}
	if model == "" {
		model = "unknown"
	}
	m.denied.WithLabelValues(model).Inc()
}

// RecordFundsGate increments the funds-gate refusal counter for the given
// outcome ("not_opted_in", "usdc_account_unusable", "cold_miss_budget",
// "chain_error"). Nil-safe.
func (m *capacityMetrics) RecordFundsGate(outcome string) {
	if m == nil {
		return
	}
	m.fundsGate.WithLabelValues(outcome).Inc()
}

// RecordGrantRefused counts a reserve refused on its spending grant, by the
// grant.Reason or "cold_miss_budget" / "chain_error". Nil-safe.
func (m *capacityMetrics) RecordGrantRefused(outcome string) {
	if m == nil {
		return
	}
	m.grantRefused.WithLabelValues(outcome).Inc()
}

// RecordFreeQuota increments the free-ticket-quota refusal counter for the given
// outcome ("exhausted", "cold_miss_budget", "chain_error"). Nil-safe.
func (m *capacityMetrics) RecordFreeQuota(outcome string) {
	if m == nil {
		return
	}
	m.freeQuota.WithLabelValues(outcome).Inc()
}

// RecordFreeBudget increments the Solana free-tier refusal counter for the
// given outcome ("exhausted", "in_flight_cap"). Nil-safe.
func (m *capacityMetrics) RecordFreeBudget(outcome string) {
	if m == nil {
		return
	}
	m.freeBudget.WithLabelValues(outcome).Inc()
}

// RecordFreeCredit counts a free reserve's credit by outcome ("accepted",
// "invalid", "spent", "spent_at_consume", "issuer_barred"). Nil-safe.
func (m *capacityMetrics) RecordFreeCredit(outcome string) {
	if m == nil {
		return
	}
	m.freeCredits.WithLabelValues(outcome).Inc()
}

// RecordFreeTokens adds a free receipt's tokens. Nil-safe.
func (m *capacityMetrics) RecordFreeTokens(n uint64) {
	if m == nil {
		return
	}
	m.freeTokens.Add(float64(n))
}

// RecordPayerSlotCapDenied increments the per-payer slot-cap denial counter for
// the given model. Nil-safe.
func (m *capacityMetrics) RecordPayerSlotCapDenied(model string) {
	if m == nil {
		return
	}
	if model == "" {
		model = "unknown"
	}
	m.payerSlotCap.WithLabelValues(model).Inc()
}

// RecordAbuseBanned increments the penalty-box ban-rejection counter. Nil-safe.
func (m *capacityMetrics) RecordAbuseBanned() {
	if m == nil {
		return
	}
	m.abuseBanned.Inc()
}

// Capacity gauge descriptors — emitted by capacityCollector at scrape time
// rather than written on the admission hot path, so the published values can
// never drift from the live ticket-store counters under a missed Release
// (same scrape-time pattern as the provider-health GaugeFuncs).
var (
	capacitySlotsDesc = prometheus.NewDesc(
		"zs_reserve_capacity_slots",
		"Per-model concurrent-admission ceiling: zs.models[<id>].max_active_tickets, or the zs.max_active_tickets default when unset. The denominator for utilization (inflight / capacity).",
		[]string{"model"}, nil,
	)
	capacityInflightDesc = prometheus.NewDesc(
		"zs_reserve_inflight_slots",
		"Per-model slots currently held by admitted (reserved or in-flight) tickets, sampled at scrape time. capacity - inflight = free slots; when that reaches 0 the next reserve for the model returns 429 no_capacity (zs_reserve_capacity_denied_total ticks).",
		[]string{"model"}, nil,
	)
)

// capacityCollector publishes the per-model capacity + in-flight gauges by
// reading the ticket store's live counters on each scrape. Implementing
// prometheus.Collector (rather than a set of Gauges written from
// Reserve/Release) keeps the admission path free of metric writes and means
// the gauge can't go stale relative to the real counter.
type capacityCollector struct {
	models   []string
	snapshot func([]string) []ModelCapacity
}

func (c *capacityCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- capacitySlotsDesc
	ch <- capacityInflightDesc
}

func (c *capacityCollector) Collect(ch chan<- prometheus.Metric) {
	for _, mc := range c.snapshot(c.models) {
		ch <- prometheus.MustNewConstMetric(capacitySlotsDesc, prometheus.GaugeValue, float64(mc.Capacity), mc.Model)
		ch <- prometheus.MustNewConstMetric(capacityInflightDesc, prometheus.GaugeValue, float64(mc.InFlight), mc.Model)
	}
}

func newToolMetrics(reg prometheus.Registerer, toolNames []string) *toolMetrics {
	m := &toolMetrics{
		invocations: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_builtin_tool_invocations_total",
				Help: "Built-in tool calls dispatched to the node-local tool registry, by tool name.",
			},
			[]string{"tool"},
		),
		errors: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_builtin_tool_errors_total",
				Help: "Built-in tool invocations that returned an error, by tool name.",
			},
			[]string{"tool"},
		),
		duration: prometheus.NewHistogramVec(
			prometheus.HistogramOpts{
				Name:    "zs_builtin_tool_duration_seconds",
				Help:    "Built-in tool execution latency, by tool name.",
				Buckets: prometheus.DefBuckets,
			},
			[]string{"tool"},
		),
		loopFinished: prometheus.NewCounterVec(
			prometheus.CounterOpts{
				Name: "zs_tool_loop_finished_total",
				Help: toolLoopFinishedHelp(),
			},
			[]string{"outcome"},
		),
		loopIterations: prometheus.NewHistogram(
			prometheus.HistogramOpts{
				Name:    "zs_tool_loop_iterations",
				Help:    "Iterations consumed per completed tool loop.",
				Buckets: []float64{1, 2, 3, 4, 5, 7, 10},
			},
		),
		loopDuration: prometheus.NewHistogram(
			prometheus.HistogramOpts{
				Name:    "zs_tool_loop_duration_seconds",
				Help:    "Wall time from tool-loop start to terminal state.",
				Buckets: prometheus.DefBuckets,
			},
		),
	}
	reg.MustRegister(
		m.invocations,
		m.errors,
		m.duration,
		m.loopFinished,
		m.loopIterations,
		m.loopDuration,
	)
	// Pre-materialize label series at zero so dashboard queries surface
	// a flat line from process start rather than materializing on first
	// call.
	for _, n := range toolNames {
		m.invocations.WithLabelValues(n)
		m.errors.WithLabelValues(n)
		m.duration.WithLabelValues(n)
	}
	for _, o := range toolLoopOutcomes {
		m.loopFinished.WithLabelValues(string(o))
	}
	return m
}

// RecordCall is called once per tool.Execute invocation with the
// measured latency and the error (nil on success). Both the invocation
// counter and the duration histogram fire on every call regardless of
// outcome — a failed call still cost real wall time and the node still
// held the request open for it.
func (m *toolMetrics) RecordCall(tool string, d time.Duration, err error) {
	if m == nil {
		return
	}
	m.invocations.WithLabelValues(tool).Inc()
	if err != nil {
		m.errors.WithLabelValues(tool).Inc()
	}
	m.duration.WithLabelValues(tool).Observe(d.Seconds())
}

// RecordLoop is called from each terminal branch of the tool loop
// (happy path, cap-exceeded, upstream provider error, append error)
// with the total iterations consumed and wall time elapsed.
func (m *toolMetrics) RecordLoop(outcome loopOutcome, iterations int, d time.Duration) {
	if m == nil {
		return
	}
	m.loopFinished.WithLabelValues(string(outcome)).Inc()
	m.loopIterations.Observe(float64(iterations))
	m.loopDuration.Observe(d.Seconds())
}
