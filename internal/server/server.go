/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/httpx"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/favicon"
	"github.com/TxnLab/zs-node/internal/hfhub"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/nfd"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/ratelimit"
	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/tee"
	"github.com/TxnLab/zs-node/internal/tools"
)

// Server wires HTTP routes to the LLM provider and applies hayai envelope
// handling per the protocol (SPEC.md in the github.com/TxnLab/zerosignal
// module). The tickets field backs the reserve → pay → request admission
// flow (SPEC.md § 3a).
type Server struct {
	cfg      *config.Config
	log      *slog.Logger
	provider llm.Provider
	// imageProvider is the optional image-generation backend
	// (currently ComfyUI). Nil when the operator has not configured
	// image_llm.provider; in that case /v1/images/generations returns
	// 404 image_generation_not_supported.
	imageProvider llm.ImageProvider
	keystore      *keystore.KeyStore

	// safetyIDKey is the operator-scoped secret keying the OpenAI
	// safety_identifier HMAC (inject.SafetyIdentifierFor). Derived once at
	// startup from the node signing key (see DeriveSafetyIDKey), threaded in
	// via Options. Empty when the feature is off or derivation failed — the
	// call site injects nothing rather than falling back to a global hash.
	safetyIDKey []byte

	// hfHub is the HuggingFace Hub taxonomy client used by the
	// ?expand=coordinates deep path (enrichCoordinatesDeep). On by default;
	// nil when zs.coordinates.discover_huggingface is set false (opt-out) —
	// coordinates then come from config + runner only. Best-effort/advisory.
	hfHub *hfhub.Client

	tickets *ticketStore

	// replayGuard remembers the proxy_recipient of every signature-verified
	// reserve within the payer-signature window, so a relay cannot replay a
	// captured signed body (which would fill a payer's slot cap and
	// manufacture abandon strikes). Always constructed; only exercised for a
	// reserve that carried a verified payer_sig. See reserve_replay.go.
	replayGuard *reserveReplayGuard

	// fundsGate answers "is this payer opted into the escrow app?" from a
	// bounded TTL cache backed by a budgeted algod read, binding a reserve to a
	// scarce on-chain resource. Constructed only when escrow is wired; consulted
	// only when zs.require_payer_optin is set. See payer_funds.go.
	fundsGate *payerFundsGate

	// freeQuota answers "may this payer still open a FREE ticket?" — the escrow
	// contract caps maxPrice==0 opens per payer per 24h window, and this turns
	// the on-chain revert into an up-front 403. Consulted only on a free reserve.
	// NIL until StartFreeQuotaGate confirms the deployed app supports the quota;
	// nil means "no gate", not "refuse". See free_quota.go.
	freeQuota *freeQuotaGate
	// freeQuotaEscrow is the escrow client StartFreeQuotaGate probes with and
	// then hands to the gate. Held separately from `escrow` only so the gate's
	// construction stays a single, explicit step.
	freeQuotaEscrow freeAllowanceReader

	// grants says whether the spending grant a reserve names would pay for its
	// ticket. NIL when the deployed Algorand app has no grants, and a reserve
	// naming one is then refused: here nil means "refuse", since an open from
	// a grant would revert. See grant_gate.go.
	grants *grantGate

	// penaltyBox bans a payer that persistently grabs reserve slots without
	// paying (reserve-and-abandon) or repeatedly trips the per-payer slot cap.
	// Nil when zs.reserve_abuse_ban is off; only proven (signature-
	// verified) payers are ever struck. Node-local, never on-chain. See
	// internal/abuse.
	penaltyBox *abuse.PenaltyBox

	mux *http.ServeMux

	// privateMux carries operator-only routes (/healthz, /livez, /metrics) when
	// cfg.Server.PrivateListen is set, so they sit on a separate listener
	// the operator can keep off the public interface. When PrivateListen
	// is empty, those routes are colocated on mux instead and this stays
	// an empty mux that no listener is bound to.
	privateMux *http.ServeMux

	// algod + escrow: admission uses algod.PendingTransactionInformation
	// (keyed on the envelope's algorand_tx_id, which is the escrow.open
	// app-call txid) to fetch the pending app-call, then runs
	// proto/escrow.VerifyOpenAppCall against it. The escrow client
	// holds the app id + ABI selector and is reserved for future
	// operator-side calls (the admission path itself only needs the
	// app id, which comes from cfg.Hayai.EscrowAppID).
	algod  algod.Client
	escrow *escrow.Client
	// solana is set on a node on the Solana rail, which has no algod or
	// escrow client.
	solana *solanaReserve
	// freeBudget rations a Solana node's free turns, which open nothing.
	// Set with solana.
	freeBudget *freeBudget
	// freeCredits checks the free credits those turns carry and keeps the
	// set they were spent in. Set with solana.
	freeCredits *freeCredits

	// settlement is the durable served→settled ledger the handler
	// writes to after signing each receipt. The background driver
	// that reads this store is constructed alongside it in main.go —
	// Server only writes.
	settlement settlement.Store

	// nudger wakes the settlement driver right after a successful
	// MarkServed so Settle submits immediately instead of waiting
	// for the next driver tick.
	nudger SettlementNudger

	// settleDay is the lower bound on the day this node last settled,
	// maintained by the settlement driver. The settle-group composers read
	// it to size the group's op-up fee to the revenue-ring work the settle
	// will run: one op-up on the node's first settle of a UTC day, more after
	// idle days. nil is safe — the composers then fund a fixed op-up of
	// headroom.
	settleDay *settlement.SettleDayTracker

	// oracle supplies the live ALGO/USD price returned to the proxy
	// in ReserveResponse.AlgoUSDPrice so clients can express ALGO
	// network fees in USD. It is NOT in the inference-pricing path —
	// inference rates are converted USD → microUSDC directly.
	oracle oracle.Client

	// trackCryptoTimes enables per-request encrypt/decrypt duration
	// accounting in the middleware and handlers. Opt-in via the node's
	// -times flag; off by default.
	trackCryptoTimes bool

	// draining is set once shutdown begins (SIGTERM). It is the single input to
	// the whole quiesce: upstreamDiscovered / imageUpstreamDiscovered report the
	// backend unavailable while it is set, which is what makes /v1/zs/details
	// and /v1/models advertise zero models and handleReserve refuse — so peers
	// route away from a node that is about to disappear instead of opening
	// escrow against it. See drain.go.
	draining atomic.Bool
	// ready, when set, is what /healthz reports in place of !draining; see
	// Options.Ready.
	ready func() bool

	// drainGraceUntil is the UnixNano instant after which even ALREADY-ISSUED
	// tickets stop being admitted. Requests holding a pre-drain ticket are still
	// served until then, because their escrow is already open and refusing them
	// wastes a payment for nothing. Only meaningful while draining is set.
	drainGraceUntil atomic.Int64

	// tools is the enabled built-in tool registry. Nil or empty means
	// the tool-loop wrapper is a no-op — the handler runs the existing
	// single-shot request/response path byte-identically.
	tools *tools.Registry

	// favicons decorates a tool round's source chips with each site's own
	// mark (SPEC § 5.3.1 `action.icons`). Nil disables the decoration —
	// every method on it is nil-safe, and an absent icon renders as the
	// caller's generic fallback, so nothing branches on this.
	favicons *favicon.Fetcher

	// tee is the attestation refresher when the node opts into
	// confidential mode (cfg.TEE.Mode != none). Nil means TEE is
	// disabled — handleAttestation returns 404 attestation_disabled
	// and handleDetails omits the `tee` advertisement field. The
	// background refresh loop is owned by main.go; the server only
	// reads the cached bundle.
	tee *tee.Refresher

	// providerHealth is the background probe that tracks which models
	// the upstream LLM currently serves. When non-nil, handleDetails
	// advertises only the live set (zero models when the backend is
	// unreachable) and handleReserve refuses reserves while the backend
	// is down. Nil in tests that build a Server without it — the
	// pre-monitor behavior then applies: provider.DiscoveredModels is
	// called directly, with no availability gating. Owned/started by
	// main.go; the server only reads.
	providerHealth *llm.HealthMonitor

	// imageProviderHealth is the same role as providerHealth but for
	// the image backend (ComfyUI / ComfyUI Cloud). Independent of
	// providerHealth: an image-only node has providerHealth==nil and
	// imageProviderHealth!=nil; a text-only node has the reverse. When
	// non-nil, image-model advertising and image reserves are gated on
	// Available(). Owned/started by main.go.
	imageProviderHealth *llm.HealthMonitor

	// promReg is the private Prometheus registry backing /metrics —
	// deliberately separate from prometheus.DefaultRegisterer so third-
	// party libraries that self-register can't collide with our series.
	// tm groups the hayai tool-use instruments registered against it.
	promReg *prometheus.Registry
	tm      *toolMetrics

	// limiter is the optional per-IP / per-account rate limiter. Nil
	// means no limiting (the middleware/inline checks short-circuit
	// to pass-through). Constructed in main.go from
	// cfg.Hayai.RateLimits when at least one bucket is enabled.
	limiter ratelimit.Limiter

	// rlm groups the rate-limit Prometheus instruments. Always
	// registered; RecordDenied is a no-op when the limiter is nil
	// because no middleware fires.
	rlm *rateLimitMetrics

	// pm groups the upstream-LLM Prometheus instruments. Bumped from
	// runNonStream / runStream when the provider returns an
	// *llm.UpstreamError so operators can see when the runtime is
	// rejecting requests their advertised context window claims to
	// support.
	pm *providerMetrics

	// hfm groups the HuggingFace Hub coordinate-discovery instruments
	// (zs_hf_coordinates_total). Always registered; bumped via
	// recordHFLookup, the hfhub.Observer wired onto hfHub when discovery
	// is enabled. Stays zero when discover_huggingface is off.
	hfm *hfMetrics

	// cm groups the admission-capacity instruments — the
	// zs_reserve_capacity_denied_total counter plus the scrape-time
	// capacity/in-flight gauge collector (capacityCollector). Always
	// registered; RecordCapacityDenied is bumped from handleReserve when a
	// model is at its max_active_tickets ceiling.
	cm *capacityMetrics

	// provenanceWarned dedupes the one-shot WARN advertisedModels emits when
	// the hard identity gate drops an upstream-DISCOVERED model — one
	// advertised only via default_pricing, so it has no zs.models entry to
	// carry a source and isn't frontier-whitelisted. Configured ids are named
	// once at startup by warnProvenanceGate; the discovered set is known only
	// at runtime, so those are warned here instead — once each, keyed by id for
	// the process lifetime. Zero value (a ready sync.Map) needs no init.
	provenanceWarned sync.Map // model id (string) → struct{}

	// strippedToolWarned dedupes the one-shot WARN emitted when tool pricing
	// removes a tool from a request — otherwise the strip is silent and an
	// operator whose caller's harness broke has no signal at all. Keyed by
	// canonical tool name for the process lifetime (the actionable unit is the
	// name, not the request; a per-request line would flood the hot path).
	// strippedToolWarnN caps how many distinct keys may accumulate: the key
	// derives from caller-supplied tools[].type, so an unbounded map here would
	// be a remote memory-growth vector. Zero values need no init.
	strippedToolWarned sync.Map // canonical tool name (string) → struct{}
	strippedToolWarnN  atomic.Int64

	// nfd is the NFD-management service for internal callers (DNS /
	// cert subsystems, future operator-self-care flows). Always
	// populated by the daemon entrypoint; nil only in tests that build
	// a Server directly without wiring an NFD service. No HTTP routes
	// are registered for it — internal-Go consumers reach it via
	// accessor.
	nfd *nfd.Service

	// createdAt is the Unix timestamp surfaced in synthesized
	// /v1/models entries (`created` field). Captured once at
	// construction so all entries share the same value within a
	// process lifetime — matches what OpenAI's own API tends to do.
	createdAt int64

	// configHash is the stable operator-policy fingerprint advertised as
	// config_hash on /v1/zs/details. Computed once at construction
	// (config is immutable after Load) via cfg.PolicyHash() so the
	// discovery handler doesn't re-marshal on every probe.
	configHash string

	// weightsDigests is the startup-computed advisory weights-integrity
	// snapshot (model id → weightsResult), published by ComputeWeightsDigests
	// in a background goroutine so multi-GB safetensors hashing doesn't block
	// boot. Published at most TWICE — see ComputeWeightsDigestsAtBoot — so
	// readers must take one snapshot per response rather than assuming two
	// reads see the same one. advertisedModels reads it for the hot
	// weights_digest / weights_unverifiable fields and enrichDigestDeep for the
	// deep weights_unverifiable_reason. nil before the first publish = the
	// "pre-feature" state (neither field advertised). See SPEC §3c.
	weightsDigests atomic.Pointer[map[string]weightsResult]
	// weightsFrom, when set, is the Server whose snapshot this one reads in
	// place of its own (Options.WeightsFrom).
	weightsFrom *Server

	// onWeightsPublished is called after every weightsDigests publish, so the
	// TEE minter re-attests with the new digests right away. Without it the
	// signed catalog lists no digests until the refresher's catalog poll
	// notices, up to about 75 seconds later (catalogFloor plus one
	// catalogPoll), while /v1/zs/details already shows them.
	//
	// A func rather than a direct s.tee.Trigger() call so tests can observe
	// the publish order. Nil when TEE is disabled and in tests that build a
	// Server directly.
	onWeightsPublished func()

	// weightsRetryDelay is the first backoff step ComputeWeightsDigestsAtBoot
	// waits when the serving runtime has not started listening yet. A field
	// rather than the bare constant only so tests can exercise the retry
	// without sleeping through a real boot's worth of backoff; production
	// leaves it zero, which reads as weightsRuntimeRetryDelay.
	weightsRetryDelay time.Duration

	// relayDir resolves a target operator id to its base URL for the
	// /v1/zs/relay forwarding handler (transport privacy, SPEC.md § 3f).
	// Nil disables the relay route entirely (e.g. the escrow_app_id==0
	// test-isolation mode, where there is no on-chain directory). Production
	// gets a CachedRelayDirectory auto-built in NewWithOptions; tests inject a
	// fake via Options.RelayDirectory.
	relayDir RelayDirectory

	// relayClient is the outbound HTTP client the relay handler forwards with.
	// Timeout 0 (project convention) — long-lived SSE streams must not be cut;
	// per-request cancellation comes from the inbound request context.
	relayClient *http.Client

	// relaySem caps concurrent relay circuits (held-connection budget). See
	// defaultRelayMaxInflight. Buffered channel used as a counting semaphore.
	relaySem chan struct{}

	// ephemeral owns the node's short-lived age sealing identity and its
	// signed advertisement (mandatory forward secrecy by key-erasure, SPEC.md
	// § 3c / § 4 / § 8). unwrapRequest / handleReserve decrypt with its
	// overlapping identity set (current, then previous-in-overlap) — there is
	// no long-lived anchor fallback — and handleDetails advertises the signed
	// ephemeral recipient. Required on any serving node: a nil manager means
	// the prompt + reserve paths 503 (only relay-only nodes, which never
	// decrypt, run without it). Owned/started by main.go; the server only reads.
	ephemeral *ephemeralManager

	// deployment is this node's escrow deployment id. The daemon always has
	// one (it refuses to boot without an escrow app); zero is reachable only
	// in tests, where it refuses every reserve.
	deployment ticket.DeploymentID

	// answerSigner signs this node's answers, as Options.AnswerSigner says.
	answerSigner ticket.BytesSigner
}

// NFD returns the NFD-management service. May be nil in tests that
// construct a Server without the daemon's wiring.
func (s *Server) NFD() *nfd.Service { return s.nfd }

// freeQuotaProber is the startup probe StartFreeQuotaGate needs.
// *escrow.Client satisfies it.
type freeQuotaProber interface {
	ReadFreeQuotaMbr(ctx context.Context, senderAddr string) (uint64, error)
}

// StartFreeQuotaGate arms the free-ticket quota pre-check, but ONLY after
// confirming the deployed escrow app actually implements the quota. Call once
// at startup, after the escrow client is configured; safe to skip entirely
// (the gate simply stays off).
//
// The probe exists because the ARC-56 descriptor compiled into this binary is
// always the newest contract, so the method resolves locally no matter what is
// deployed. Without it, a node upgraded ahead of the on-chain app — or pointed
// at an older escrow_app_id — would fail every allowance read and, because the
// gate fails closed, return 503 for every FREE reserve. That turns a correct
// older contract into a total free-model outage, and the operator-facing
// symptom (free_quota_unavailable) points at algod rather than at the real
// cause. Fail-open on "app doesn't have it" is right: an app that can't enforce
// the cap also can't revert an open() for it, so there is nothing to pre-check.
//
// A transport error (algod down at boot) is returned, not swallowed — the
// caller decides whether to abort or retry. It is never treated as "unsupported".
func (s *Server) StartFreeQuotaGate(ctx context.Context) error {
	if s.freeQuotaEscrow == nil || s.cfg.Zs.SigningAddr == "" {
		return nil
	}
	prober, ok := s.freeQuotaEscrow.(freeQuotaProber)
	if !ok {
		return nil
	}
	// The probe doubles as the classification point: an app that predates the
	// quota rejects the unknown selector in its ABI router, which surfaces as a
	// LOGIC EVAL failure wrapped in ErrFreeQuotaUnsupported. Non-eval simulate
	// failures (unfunded signing address, an app id that isn't a contract at
	// all, a transient algod fault) are NOT folded into that bucket — they
	// propagate and are returned below, so a misconfiguration reads as a
	// misconfiguration instead of silently disabling the pre-check. The
	// unsupported wrap still carries the underlying failure message, and it's
	// logged: a wrong escrow_app_id pointed at some OTHER contract does reject
	// in eval, and the detail is what lets an operator tell that apart from a
	// genuinely-old ZeroSignalEscrow deploy.
	if _, err := prober.ReadFreeQuotaMbr(ctx, s.cfg.Zs.SigningAddr); err != nil {
		if !errors.Is(err, escrow.ErrFreeQuotaUnsupported) {
			return fmt.Errorf("server: probe free-ticket quota support: %w", err)
		}
		s.log.Warn("escrow app has no free-ticket quota; the reserve-time pre-check is disabled",
			slog.Uint64("escrow_app_id", s.cfg.Zs.EscrowAppID),
			slog.String("detail", err.Error()))
		return nil
	}
	s.freeQuota = newFreeQuotaGate(s.freeQuotaEscrow, s.cfg.Zs.SigningAddr, nil)
	return nil
}

// SettlementNudger is the minimal surface markServed needs from the
// settlement driver: signal that a fresh entry is in the ledger and
// the driver should drain now. *settlement.Driver satisfies this.
type SettlementNudger interface {
	Nudge()
}

// Options carries the optional escrow + settlement clients a New caller
// may supply. Older New calls that pass only (cfg, log, provider, ks)
// still work — NewWithOptions is the new constructor.
type Options struct {
	Algod  algod.Client
	Escrow *escrow.Client
	// Solana is the escrow of a node on the Solana rail, in place of Algod
	// and Escrow.
	Solana     *SolanaRail
	Settlement settlement.Store
	Nudger     SettlementNudger
	// SettleDay is shared with the settlement driver, which advances it on
	// every observed settle finalize. Optional.
	SettleDay      *settlement.SettleDayTracker
	Oracle         oracle.Client
	Tools          *tools.Registry
	Favicons       *favicon.Fetcher
	TEE            *tee.Refresher
	ProviderHealth *llm.HealthMonitor
	// ImageProviderHealth is the parallel HealthMonitor for the image
	// backend. nil disables image-model gating (tests, or operators
	// without an image backend).
	ImageProviderHealth *llm.HealthMonitor
	Limiter             ratelimit.Limiter
	NFD                 *nfd.Service
	// ImageProvider is the optional image-generation backend. When
	// non-nil, /v1/images/generations is served; when nil the route
	// returns 404. Independent of the text Provider.
	ImageProvider llm.ImageProvider

	// RelayDirectory resolves target operator ids to base URLs for the
	// /v1/zs/relay handler. Nil lets NewWithOptions auto-build a
	// CachedRelayDirectory when escrow + algod are configured; tests inject a
	// fake to exercise relaying without algod. When neither is present the
	// relay route is not registered.
	RelayDirectory RelayDirectory

	// Ephemeral is the forward-secrecy sealing-key manager (SPEC.md § 3c /
	// § 4 / § 8). Non-nil enables the decrypt-with-overlap seams and the
	// ephemeral advertisement on /v1/zs/details; nil keeps the long-lived
	// on-chain identity as the sole sealing key. main.go constructs + starts
	// it, skipping relay-only nodes (a relay forwards opaque bytes and never
	// decrypts).
	Ephemeral *ephemeralManager

	// Deployment is the escrow deployment id main.go derives at boot from the
	// network's genesis hash and the app id. It binds tickets and receipts a
	// payer asks to have bound (proto SPEC § 3a "Deployment binding").
	Deployment ticket.DeploymentID

	// AnswerSigner holds the node's ticket-signing key, which signs its
	// /v1/zs/details answers and its plaintext errors (proto SPEC § 3c "Signed
	// details", § 10 "Signed errors"). A relay-only node needs one too: payers
	// drop a node whose details are unsigned, and with it the relay. Nil is
	// reachable only in tests, where a details request with a nonce fails and
	// errors go unsigned.
	AnswerSigner ticket.BytesSigner

	// SigningBalance is the hot signing-address ALGO balance monitor. Non-nil
	// registers the scrape-time zs_signing_balance_* gauges; the server only
	// reads it (main.go owns construction + Start/Stop lifecycle).
	// nil omits the gauges (tests, or a node with the poller disabled).
	SigningBalance *balance.Monitor

	// SafetyIDKey is the operator-scoped secret keying the OpenAI
	// safety_identifier HMAC. main.go derives it (DeriveSafetyIDKey) only when
	// zs.inject_safety_identifier is on; empty disables the injection.
	SafetyIDKey []byte

	// Slots is the pool the ticket store counts each model's slots against.
	// main.go hands both rails' Servers one pool on a node serving two rails,
	// so zs.max_active_tickets bounds the shared backend. Nil gives the store
	// a pool of its own.
	Slots *SlotPool

	// WeightsFrom is the Server whose weights-digest snapshot this one
	// advertises, on a node serving two rails: both rails serve the same
	// weights, and hashing them is multi-GB work, so the second rail reads the
	// first's snapshot and never computes its own.
	WeightsFrom *Server

	// Ready, when set, is the readiness /healthz reports in place of this
	// Server's own drain state. On a node serving two rails the first rail's
	// Server owns the root /healthz, which an orchestrator reads for the whole
	// process: when only that rail's operator is evicted, its own drain must
	// not pull the process out of rotation while the other rail still serves.
	Ready func() bool
}

// SetTrackCryptoTimes toggles per-request encrypt/decrypt timing in the
// "request" log line. When false (default), the crypto_* fields are omitted
// and the timer isn't installed on request contexts.
func (s *Server) SetTrackCryptoTimes(v bool) { s.trackCryptoTimes = v }

// safetyIDKeyLabel is the fixed message the node signs to derive its
// operator-scoped safety_identifier HMAC key. Versioned so the derivation can
// change without silently reusing an old key.
const safetyIDKeyLabel = "zs:safety-identifier:v1"

// DeriveSafetyIDKey derives the operator-scoped secret that keys the OpenAI
// safety_identifier HMAC (inject.SafetyIdentifierFor). It signs a fixed label
// with the node's long-lived signing key — deterministic Ed25519, so the key
// is stable across restarts and secret to this node — and hashes the signature
// to a 32-byte key. Callers gate on zs.inject_safety_identifier and degrade
// (leave the key empty, disabling the injection) on error rather than failing
// boot.
func DeriveSafetyIDKey(ctx context.Context, signer ticket.BytesSigner, signingAddr string) ([]byte, error) {
	if signer == nil || signingAddr == "" {
		return nil, fmt.Errorf("safety_identifier key: keystore or signing_addr unavailable")
	}
	sig, err := signer.SignBytes(ctx, signingAddr, []byte(safetyIDKeyLabel))
	if err != nil {
		return nil, fmt.Errorf("safety_identifier key: sign label: %w", err)
	}
	sum := sha256.Sum256(sig)
	return sum[:], nil
}

func New(cfg *config.Config, log *slog.Logger, provider llm.Provider, ks *keystore.KeyStore) *Server {
	return NewWithOptions(cfg, log, provider, ks, Options{})
}

// NewWithOptions accepts the algod + escrow clients the mempool-watcher
// admission path needs; existing callers that don't need them keep
// calling New.
func NewWithOptions(cfg *config.Config, log *slog.Logger, provider llm.Provider, ks *keystore.KeyStore, opts Options) *Server {
	s := &Server{
		cfg:      cfg,
		log:      log,
		provider: provider,
		keystore: ks,
		// MaxActiveTicketsFor and ExpiresAfterFor are captured as
		// bound method values over &cfg.Hayai — subsequent reads of
		// cfg.Hayai.Models reflect the live map. In production
		// cfg.Hayai is effectively immutable after Load(), so the
		// closures read it without holding s.mu and there's no race.
		// Tests that mutate Models[<id>] do so single-threaded
		// between requests, which is also race-free in practice.
		tickets:     newTicketStoreWithPayerCap(cfg.Zs.MaxActiveTicketsFor, cfg.Zs.PayerSlotCapFor, cfg.Zs.TicketTTL, cfg.Zs.ExpiresAfterFor, nil),
		replayGuard: newReserveReplayGuard(reserveReplayTTL, reserveReplayMaxKeys, nil),
		mux:         http.NewServeMux(),
		privateMux:  http.NewServeMux(),
		createdAt:   time.Now().Unix(),
		configHash:  cfg.PolicyHash(),
		safetyIDKey: opts.SafetyIDKey,
	}
	// Penalty box: built when reserve-abuse banning is on (default). Only
	// the grief (abandon) signal is wired through the ticket store's sweep hook;
	// the healthy (paid-open) signal is reported by the request handlers AFTER
	// verifyPaymentGroup (recordPaidOpen), never at Consume — Consume runs
	// before payment is proven, so crediting an open there would let an unpaid
	// request pump the abandon ratio and dodge a ban. The reserve handler
	// consults Banned and reports slot-cap / not-opted-in strikes directly. Only
	// proven (signature-verified) payers reach any of these.
	if cfg.Zs.ReserveAbuseBan {
		s.penaltyBox = abuse.New(abuse.Config{}, nil)
		s.tickets.SetAbandonHook(s.penaltyBox.RecordAbandon)
	}
	if opts.Algod != nil {
		s.algod = opts.Algod
	}
	if opts.Escrow != nil {
		s.escrow = opts.Escrow
		// The funds gate reads opt-in state off the escrow client; build it only
		// when escrow is present (it is consulted only under require_payer_optin).
		s.fundsGate = newPayerFundsGate(opts.Escrow, nil)
		// Same shape for the free-ticket quota gate. It simulates as the node's
		// own signing address (the payer may be any caller address, funded or
		// not), so it needs a configured signing_addr — which the startup
		// keystore check already guarantees whenever escrow is wired.
		//
		// Left NIL until StartFreeQuotaGate confirms the DEPLOYED app implements
		// the quota. Constructing it here unconditionally would arm a gate that
		// fails closed on every free reserve against an app predating the
		// feature — see StartFreeQuotaGate.
		s.freeQuotaEscrow = opts.Escrow
		// RefreshConfig read HasGrants off the deployed program at boot, so an
		// app updated since gains grants at the node's next start.
		if opts.Escrow.HasGrants {
			s.grants = newGrantGate(algorandGrants(opts.Escrow), nil)
		} else if cfg.Zs.EscrowAppID != 0 && !cfg.Zs.RelayOnly {
			log.Info("the deployed escrow app has no spending grants; reserves naming one are refused until this node restarts on an app that has them",
				slog.Uint64("escrow_app_id", cfg.Zs.EscrowAppID))
		}
	}
	if opts.Solana != nil {
		s.solana = newSolanaReserve(*opts.Solana, log)
		s.grants = newGrantGate(solanaGrants(opts.Solana.RPC, s.solana.d), nil)
		tokens, inFlight := freeShare(opts.Solana.FreeDailyTokens, opts.Solana.FreeMaxInFlight,
			opts.Solana.FreeUncreditedShare, len(opts.Solana.FreeCreditIssuers) > 0)
		s.freeBudget = newFreeBudget(opts.Solana.FreeDailyTokens, tokens, nil)
		s.tickets.SetFreeCap(opts.Solana.FreeMaxInFlight, inFlight)
		s.freeCredits = newFreeCredits(opts.Solana.FreeCreditIssuers, opts.Deployment,
			freecredit.Node{Operator: cfg.Zs.OperatorID, Node: cfg.Zs.NodeID}, log, nil)
		s.tickets.SetCreditSpender(s.freeCredits.spend)
	}
	if opts.Settlement != nil {
		s.settlement = opts.Settlement
	}
	if opts.SettleDay != nil {
		s.settleDay = opts.SettleDay
	}
	if opts.Nudger != nil {
		s.nudger = opts.Nudger
	}
	if opts.Oracle != nil {
		s.oracle = opts.Oracle
	}
	if opts.Tools != nil {
		s.tools = opts.Tools
	}
	if opts.Favicons != nil {
		s.favicons = opts.Favicons
	}
	if opts.TEE != nil {
		s.tee = opts.TEE
	}
	if opts.ProviderHealth != nil {
		s.providerHealth = opts.ProviderHealth
	}
	if opts.ImageProviderHealth != nil {
		s.imageProviderHealth = opts.ImageProviderHealth
	}
	if opts.Limiter != nil {
		s.limiter = opts.Limiter
	}
	if opts.NFD != nil {
		s.nfd = opts.NFD
	}
	if opts.ImageProvider != nil {
		s.imageProvider = opts.ImageProvider
	}
	if opts.Ephemeral != nil {
		s.ephemeral = opts.Ephemeral
	}
	if opts.Slots != nil {
		s.tickets.SetSlotPool(opts.Slots)
	}
	s.weightsFrom = opts.WeightsFrom
	s.ready = opts.Ready
	s.deployment = opts.Deployment
	s.answerSigner = opts.AnswerSigner
	// HuggingFace Hub coordinate discovery (advisory, deep-path only). On by
	// default (opt-out via coordinates.discover_huggingface: false); nil when
	// the operator opted out so the deep path simply skips HF and keeps
	// config+runner coordinates. Tests inject a stub by setting s.hfHub directly
	// (they build the Server from a raw config, where the flag is false).
	if cfg.Zs.Coordinates.DiscoverHuggingFace {
		s.hfHub = hfhub.New(hfhub.DefaultBaseURL, nil)
		log.Info("HuggingFace coordinate discovery enabled (advisory; deep-path ?expand=coordinates only; outcomes on zs_hf_coordinates_total + DEBUG logs)")
	}
	// Transport-privacy relay wiring (SPEC.md § 3f). The relay route is
	// registered only when a directory is available: an injected fake (tests),
	// or — in production — a CachedRelayDirectory auto-built from the escrow
	// app id + algod client, or on Solana from the program's Node accounts.
	// With escrow_app_id==0 (test isolation) there is no on-chain directory,
	// so the relay route is left unregistered.
	switch {
	case opts.RelayDirectory != nil:
		s.relayDir = opts.RelayDirectory
	case s.solana != nil:
		s.relayDir = NewSolanaRelayDirectory(s.solana.rail.RPC, s.solana.rail.Program, log)
	case s.algod != nil && cfg.Zs.EscrowAppID != 0:
		s.relayDir = NewCachedRelayDirectory(cfg.Zs.EscrowAppID, s.algod, cfg.Zs.SigningAddr, log)
	}
	if s.relayDir != nil {
		// Timeout 0: long-lived streams. Tuned transport gives a short dial
		// timeout (unreachable target frees its circuit slot fast, not after
		// Go's 30s default) and a large per-host idle pool (a relay forwards
		// many concurrent circuits to the same popular operator; Go's default
		// of 2 idle conns/host would re-dial + re-TLS each one). The header
		// backstop bounds a connected-but-silent target; it is sized to
		// outlast the slowest non-streaming forward (image generations/edits,
		// whose headers wait on the full upstream call), not just admission —
		// see httpx.ForwardHeaderBackstop.
		//
		// BlockPrivateTargets is the SSRF guard: a relay forwards to whatever
		// BaseURL an on-chain OperatorRecord carries, so without it a malicious
		// operator could register a loopback/RFC1918 BaseURL and turn this relay
		// into a prober against its own LAN. The dialer refuses any resolved
		// private/loopback IP. Default on; the allow_private_relay_targets dev
		// opt-out re-enables localnet forwarding (operators run on 127.0.0.1 there).
		s.relayClient = httpx.Client(0, httpx.Options{
			ResponseHeaderTimeout: httpx.ForwardHeaderBackstop,
			BlockPrivateTargets:   !cfg.Zs.AllowPrivateRelayTargets,
		})
		s.relaySem = make(chan struct{}, defaultRelayMaxInflight)
	}
	s.promReg = prometheus.NewRegistry()
	s.promReg.MustRegister(collectors.NewGoCollector())
	s.promReg.MustRegister(collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}))
	var toolNames []string
	if s.tools != nil {
		for _, d := range s.tools.List() {
			toolNames = append(toolNames, string(d.Type))
		}
	}
	s.tm = newToolMetrics(s.promReg, toolNames)
	s.rlm = newRateLimitMetrics(s.promReg)
	s.pm = newProviderMetrics(s.promReg)
	s.hfm = newHFMetrics(s.promReg)
	// Admission-capacity surface: the denial counter (pre-materialized per
	// declared model) plus a scrape-time collector that reads the ticket
	// store's live per-model capacity / in-flight counters. Models declared
	// under zs.models seed the gauge so an idle node still publishes a
	// flat capacity line; default-priced upstream ids surface once they hold
	// a slot (see ticketStore.CapacitySnapshot).
	capacityModelIDs := declaredModelIDs(s.cfg)
	s.cm = newCapacityMetrics(s.promReg, capacityModelIDs)
	s.promReg.MustRegister(&capacityCollector{models: capacityModelIDs, snapshot: s.tickets.CapacitySnapshot})
	// Wire HF lookup observability now that both the client and the metric
	// exist (the client is built earlier, before the registry). No-op when
	// discovery is disabled (s.hfHub nil).
	if s.hfHub != nil {
		s.hfHub.SetObserver(s.recordHFLookup)
	}
	if s.providerHealth != nil {
		registerProviderHealthGauges(s.promReg, s.providerHealth)
	}
	if s.imageProviderHealth != nil {
		registerImageProviderHealthGauges(s.promReg, s.imageProviderHealth)
	}
	registerAdvertisedModelGauges(s.promReg, s)
	// Hot signing-address ALGO balance (scrape-time gauges fed by the
	// background poller main.go owns). Registered directly from opts — no
	// Server field needed since nothing but the metric reads it.
	if opts.SigningBalance != nil {
		registerSigningBalanceGauges(s.promReg, opts.SigningBalance)
	}
	s.routes()
	return s
}

func (s *Server) routes() {
	// /healthz, /livez and /metrics are intentionally NOT rate-limited.
	// Readiness/liveness probes (k8s) and Prometheus scrapes all come from
	// a single in-cluster IP at high frequency; subjecting them to a
	// per-IP bucket would trip the limiter on routine ops traffic.
	//
	// When PrivateListen is configured, ops routes also move off the
	// public listener entirely so they're not even reachable from the
	// public interface. Empty PrivateListen colocates them on the public
	// mux for back-compat with single-port deployments.
	opsMux := s.privateMux
	if s.cfg.Server.PrivateListen == "" {
		opsMux = s.mux
	}
	// Readiness (503 while draining) and liveness (200 throughout) are
	// deliberately SEPARATE endpoints — see handleLive for why collapsing
	// them onto /healthz makes an orchestrator kill its own drain.
	opsMux.HandleFunc("GET /healthz", s.handleHealth)
	opsMux.HandleFunc("GET /livez", s.handleLive)
	opsMux.Handle("GET /metrics", promhttp.HandlerFor(s.promReg, promhttp.HandlerOpts{}))

	s.mux.Handle("POST /v1/chat/completions", s.perIP("llm_per_ip", http.HandlerFunc(s.handleChatCompletions)))
	s.mux.Handle("POST /v1/responses", s.perIP("llm_per_ip", http.HandlerFunc(s.handleResponses)))
	s.mux.Handle("POST /v1/images/generations", s.perIP("llm_per_ip", http.HandlerFunc(s.handleImageGeneration)))
	s.mux.Handle("POST /v1/images/edits", s.perIP("llm_per_ip", http.HandlerFunc(s.handleImageEdit)))
	s.mux.Handle("GET /v1/models", s.perIP("discovery_per_ip", http.HandlerFunc(s.handleListModels)))
	// {id...} (trailing wildcard) not {id}: model ids carry an embedded slash
	// (e.g. "google/gemma-5.2"), which a single-segment {id} wildcard won't
	// match — net/http ServeMux would 404 before the handler runs.
	s.mux.Handle("GET /v1/models/{id...}", s.perIP("discovery_per_ip", http.HandlerFunc(s.handleGetModel)))

	s.mux.Handle("POST /v1/zs/reserve", s.perIP("reserve_per_ip", http.HandlerFunc(s.handleReserve)))
	// One ack follows each paid inference, so it shares that bucket rather
	// than adding a knob (and a config_hash field) of its own. A node that
	// cannot settle (relay-only, or no chain client) has nothing to submit.
	if s.settlement != nil && (s.algod != nil || s.solana != nil) {
		s.mux.Handle("POST "+wire.SettleAckPath, s.perIP("llm_per_ip", http.HandlerFunc(s.handleSettleAck)))
	}
	s.mux.Handle("GET /v1/zs/details", s.perIP("discovery_per_ip", http.HandlerFunc(s.handleDetails)))
	s.mux.Handle("GET /v1/zs/attestation", s.perIP("discovery_per_ip", http.HandlerFunc(s.handleAttestation)))

	// Transport-privacy relay forwarding (SPEC.md § 3f). Every node relays —
	// the route ships in the binary — but it's only registered when a relay
	// directory is available (escrow + algod configured, or a test fake);
	// the escrow_app_id==0 isolation mode leaves it off. Whether a node is
	// *used* as a relay is the client/proxy's choice (zs.privacy).
	if s.relayDir != nil {
		s.mux.Handle("POST /v1/zs/relay", s.perIP("relay_per_ip", http.HandlerFunc(s.handleRelay)))
	}
}

// upstreamDiscovered returns the model set the upstream LLM currently
// serves, preferring the health monitor's cached snapshot (the daemon)
// over a live provider probe (tests / direct construction without a
// monitor). available is false when the backend is unreachable — after
// llm.health_check.failure_threshold consecutive probe failures, or
// before the first successful probe at boot, or when a no-monitor live
// probe errors. A nil map with available==true means the provider
// exposes no model list at all (the (nil, nil) case, e.g. vertexai):
// there is no live set to gate against, so callers should not treat the
// nil as "serves nothing".
func (s *Server) upstreamDiscovered(ctx context.Context) (discovered map[string]llm.DiscoveredModel, available bool) {
	// Draining reports the backend unavailable no matter how healthy it is. This
	// one line is the whole quiesce: it makes /v1/zs/details and /v1/models
	// advertise zero models and handleReserve refuse, so a peer re-probing during
	// our shutdown routes elsewhere instead of opening escrow against a node
	// that is seconds from exiting. See drain.go.
	if s.draining.Load() {
		return nil, false
	}
	if s.providerHealth != nil {
		if !s.providerHealth.Available() {
			return nil, false
		}
		return s.providerHealth.Discovered(), true
	}
	// Image-only operator mode: no text provider was constructed (and
	// thus no monitor). Treat as unavailable so the text-model branch
	// in advertisedModels filters everything out.
	if s.provider == nil {
		return nil, false
	}
	d, err := s.provider.DiscoveredModels(ctx)
	if err != nil {
		s.log.Warn("provider DiscoveredModels failed; serving config-only model metadata",
			slog.Any("err", err))
		return nil, false
	}
	return d, true
}

// acceptsImageInput reports whether the given chat model can take image
// content on its input. The Responses tool loop uses it to decide whether
// to feed a hayai image tool's produced image back to the model (as an
// input_image item) or suppress it.
//
// Resolution mirrors advertisedModels' overlay: start from the
// upstream-discovered modalities (populated by runtimes that expose them —
// LM Studio / llama.cpp), then let an operator-declared
// context.input_modalities override (config wins). A model with no
// modality signal at all is text-only by the documented config convention
// (ModelContextConfig: "Omitting both fields implies text-only I/O"), so
// feedback is suppressed.
//
// Suppressing is safe for the client: the produced image still reaches it
// via the zs_image_*_call marker item (MarshalImageMarkerItem carries
// the base64), exactly as on the native Chat tool loop — it's only the
// model-facing echo that's withheld. This is what keeps a non-vision chat
// upstream reached via translate_responses_to_chat (e.g. z.ai's
// glm-4.x-flash) from rejecting the feed-back turn with an opaque 400.
func (s *Server) acceptsImageInput(ctx context.Context, model string) bool {
	var mods []string
	// Indexing a nil map (backend unavailable) is safe — found stays false.
	discovered, _ := s.upstreamDiscovered(ctx)
	if d, found := discovered[model]; found {
		mods = d.InputModalities
	}
	if c, ok := s.cfg.Zs.ModelContextFor(model); ok && c.InputModalities != nil {
		mods = c.InputModalities
	}
	for _, m := range mods {
		if m == "image" {
			return true
		}
	}
	return false
}

// modelEmitsReasoning reports whether the bound chat model is a reasoning
// model — i.e. its reasoning items are meaningful state to replay across a
// hayai tool round. The Responses tool loop uses it to decide whether to keep
// reasoning items when re-appending the assistant turn to the next input[].
//
// Resolution mirrors acceptsImageInput / advertisedModels' overlay: start from
// upstream discovery (LM Studio publishes a reasoning capability; vLLM /
// llama.cpp / openai_passthrough do not), then let an operator-declared
// context.reasoning override (config wins). No signal at all → false: a
// non-reasoning backend like Gemma-on-vLLM emits "reasoning" that is just plain
// text, and feeding it back into the tool loop derails the model (it re-enters
// planning and loops on duplicated / mis-ordered CoT). Operators of genuine
// reasoning models already declare context.reasoning.supported: true to
// advertise it on /v1/zs/details, and that flips the gate to keep reasoning.
func (s *Server) modelEmitsReasoning(ctx context.Context, model string) bool {
	var supported bool
	// Indexing a nil map (backend unavailable) is safe — found stays false.
	discovered, _ := s.upstreamDiscovered(ctx)
	if d, found := discovered[model]; found && d.Reasoning != nil {
		supported = d.Reasoning.Supported
	}
	if c, ok := s.cfg.Zs.ModelContextFor(model); ok && c.Reasoning != nil {
		supported = c.Reasoning.Supported // config wins over discovery
	}
	return supported
}

// replayReasoningItems reports whether the Responses tool loop should keep the
// model's reasoning items when re-appending its turn to the next input[].
//
// It is modelEmitsReasoning plus one exemption: the translate path always
// replays. modelEmitsReasoning exists to stop an ITEM whose id the runtime
// regenerates from duplicating and mis-ordering in a replayed input[] — see its
// doc. Under translate_responses_to_chat there is no such item: RequestToChat
// folds the reasoning onto the assistant message as reasoning_content, a field
// with no id and no position to corrupt, and one that is emitted only when this
// same upstream populated it in the first place (omitempty), so a backend that
// does not do reasoning never sees it.
//
// Stripping there protects nothing and costs the model its plan. Reasoning
// backends reached this way carry state across tool calls in that channel —
// z.ai requires the "complete, unmodified reasoning_content" returned — and
// without it GLM completes a couple of tool rounds, then loses the thread and
// starts narrating the tool protocol as prose instead of calling tools.
//
// "Are we translating?" is asked of the PROVIDER, not of
// llm.openai.translate_responses_to_chat. buildProvider wraps `provider: local`
// and `provider: vertexai` unconditionally without reading that knob — their
// upstreams have no Responses surface — so the knob answers "no" on exactly two
// backends that always translate, and this exemption was silently off for them.
func (s *Server) replayReasoningItems(ctx context.Context, model string) bool {
	if llm.TranslatesResponses(s.provider) {
		return true
	}
	return s.modelEmitsReasoning(ctx, model)
}

// modelSupportsTools reports whether the bound chat model may be offered the
// hayai built-in tools. They are all dispatched to the upstream as function-call
// tools, so a model that can't tool-call can't fire any of them; the gate in
// handleStreamable strips every zs_* entry (stripBuiltinTools) instead of
// rewriting them when this returns false.
//
// Resolution mirrors acceptsImageInput / modelEmitsReasoning: start from
// upstream discovery (LM Studio publishes a tool_use capability; vLLM /
// llama.cpp / openai_passthrough do not), then let an operator-declared
// context.tool_use override (config wins). The default is INVERTED from the
// reasoning gate, though: tool_use is tri-state and only an EXPLICIT false
// suppresses — unknown (no signal) and true both keep offering. Tool calling is
// the norm for modern instruction-tuned models and most capable runtimes never
// advertise it, so gating on unknown would strip tools from the common case
// (the same reasoning behind client/'s modelSupportsTools). The flag stays
// advisory on /v1/zs/details; this is request-shaping, not an operator binding.
func (s *Server) modelSupportsTools(ctx context.Context, model string) bool {
	var toolUse *bool
	// Indexing a nil map (backend unavailable) is safe — found stays false.
	discovered, _ := s.upstreamDiscovered(ctx)
	if d, found := discovered[model]; found && d.ToolUse != nil {
		toolUse = d.ToolUse
	}
	if c, ok := s.cfg.Zs.ModelContextFor(model); ok && c.ToolUse != nil {
		toolUse = c.ToolUse // config wins over discovery
	}
	return toolUse == nil || *toolUse
}

// imageUpstreamDiscovered is the image-backend counterpart of
// upstreamDiscovered. Prefers the imageProviderHealth snapshot; falls
// back to a direct probe ONLY for tests that construct a Server
// without a monitor — in production main.go always wires
// imageProviderHealth alongside imageProvider, so the direct-probe
// branch is never taken on the hot path. When no image provider is
// configured at all, returns (nil, false) so the image-model branch in
// advertisedModels filters everything out.
func (s *Server) imageUpstreamDiscovered(ctx context.Context) (discovered map[string]llm.DiscoveredModel, available bool) {
	// Same drain gate as upstreamDiscovered — an image-only node must quiesce too.
	if s.draining.Load() {
		return nil, false
	}
	if s.imageProviderHealth != nil {
		if !s.imageProviderHealth.Available() {
			return nil, false
		}
		return s.imageProviderHealth.Discovered(), true
	}
	if s.imageProvider == nil {
		return nil, false
	}
	d, err := s.imageProvider.DiscoveredModels(ctx)
	if err != nil {
		s.log.Warn("image provider DiscoveredModels failed; treating image backend as unavailable",
			slog.Any("err", err))
		return nil, false
	}
	return d, true
}

// perIP wraps next with a per-IP rate-limit check against the named
// bucket. Returns next unchanged when the limiter is nil — keeps
// rate-limit-free deployments and tests on the byte-identical path.
func (s *Server) perIP(bucket string, next http.Handler) http.Handler {
	if s.limiter == nil {
		return next
	}
	return ratelimit.PerKey(bucket, s.limiter, func(r *http.Request) string {
		return realClientIP(r)
	}, func(w http.ResponseWriter, _ *http.Request, dec ratelimit.Decision) {
		s.rlm.RecordDenied(bucket)
		leaveUnsigned(w)
		writeRateLimited(w, dec.RetryAfter, dec.Limit)
	})(next)
}

// Close stops the watches the Solana rail runs for opens and settles,
// waiting for them to end. Call it once nothing more sends on the rail: the
// listeners have shut down and the Solana driver and payouts have stopped,
// since a watch started during the wait escapes it.
func (s *Server) Close() {
	if s.solana != nil {
		s.solana.close()
	}
}

// HTTPServer returns a net/http.Server configured with the middleware chain
// and routes. Call ListenAndServe / Shutdown on it.
func (s *Server) HTTPServer() *http.Server {
	return &http.Server{
		Addr:              s.cfg.Server.Listen,
		Handler:           s.middleware(s.mux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       s.cfg.Server.ReadTimeout,
		WriteTimeout:      s.cfg.Server.WriteTimeout,
		IdleTimeout:       s.cfg.Server.IdleTimeout,
	}
}

// HTTPPrivateServer returns the listener for ops-only routes (/healthz,
// /livez, /metrics) when cfg.Server.PrivateListen is set. Returns nil when the
// private listener is disabled — in that case routes() colocates ops
// routes on the public mux and main.go skips this server entirely.
func (s *Server) HTTPPrivateServer() *http.Server {
	if s.cfg.Server.PrivateListen == "" {
		return nil
	}
	return &http.Server{
		Addr:              s.cfg.Server.PrivateListen,
		Handler:           s.privateMiddleware(s.privateMux),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       s.cfg.Server.ReadTimeout,
		WriteTimeout:      s.cfg.Server.WriteTimeout,
		IdleTimeout:       s.cfg.Server.IdleTimeout,
	}
}

// Handler exposes the public mux (with middleware) for tests.
func (s *Server) Handler() http.Handler { return s.middleware(s.mux) }

// PrivateHandler exposes the private mux (with the no-CORS middleware
// variant) for tests. When cfg.Server.PrivateListen is empty the private
// mux is empty and every request returns 404; ops routes are reachable
// on Handler instead.
func (s *Server) PrivateHandler() http.Handler { return s.privateMiddleware(s.privateMux) }

// middleware wraps next with the public-listener chain: panic recovery,
// CORS, request logging, and crypto-timer plumbing. CORS is needed so
// browser-based clients (operator dashboards, local dev tools on
// arbitrary ports) can hit the protocol routes without same-origin
// errors.
func (s *Server) middleware(next http.Handler) http.Handler {
	return s.wrapMiddleware(next, true)
}

// privateMiddleware is the same chain minus CORS. Ops routes
// (/healthz, /livez, /metrics) never serve browser clients — leaving
// Allow-Origin: * applied to /metrics would let JS on any page exfil
// the exposition format if the listener ever escaped its loopback
// default (e.g. operator opts into ":9091" for sidecar scrape).
func (s *Server) privateMiddleware(next http.Handler) http.Handler {
	return s.wrapMiddleware(next, false)
}

func (s *Server) wrapMiddleware(next http.Handler, applyCORS bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if applyCORS {
			// Deferred before the recover below, so it runs after it and signs
			// a panic's 500 too.
			var finish func()
			w, finish = s.signErrors(w, r)
			defer finish()
		}
		defer func() {
			if rec := recover(); rec != nil {
				s.log.Error("panic in handler", slog.Any("panic", rec), slog.String("path", r.URL.Path))
				writeOpenAIError(w, http.StatusInternalServerError, "server_error", "panic", "internal server error")
			}
		}()

		// Nothing this node serves may be cached. Discovery GETs
		// (/v1/zs/details, /v1/models) carry the node's rotating signed
		// ephemeral age key, live pricing, and model availability — a stale
		// browser/CDN copy makes clients seal to a key the node no longer
		// holds or quote dead pricing. Prompt responses must never be stored
		// at all (privacy invariant). no-store defeats both browser and
		// shared (CDN) caches; without an explicit directive these GETs get
		// heuristically cached and serve old responses. Set before the
		// handler so every path inherits it (the SSE writer re-asserts it).
		w.Header().Set("Cache-Control", "no-store")
		// Defense-in-depth for the CDN tier: CDN-Cache-Control (RFC 9213
		// targeted cache-control) and the legacy Surrogate-Control take
		// precedence over Cache-Control at edge caches that support them, so
		// a CDN applying its own default edge TTL still sees an explicit
		// no-store. Does NOT override an operator's force-cache rule
		// (Cloudflare "Cache Everything" / a CloudFront cache policy that
		// ignores origin headers) — that's a CDN-config fix, not ours.
		w.Header().Set("CDN-Cache-Control", "no-store")
		w.Header().Set("Surrogate-Control", "no-store")

		if applyCORS {
			writeCORSHeaders(w, r)
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}

		ctx := r.Context()
		var timer *cryptoTimer
		if s.trackCryptoTimes {
			ctx, timer = withCryptoTimer(ctx)
			r = r.WithContext(ctx)
		}

		start := time.Now()
		rw := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rw, r)

		// /healthz, /livez and /metrics are readiness/liveness probes and
		// Prometheus scrapes that come in at high frequency from
		// in-cluster IPs. They carry no diagnostic signal beyond the
		// metrics themselves, so logging them just drowns out real
		// request traffic.
		if r.URL.Path == "/healthz" || r.URL.Path == "/livez" || r.URL.Path == "/metrics" {
			return
		}
		if r.Method == http.MethodGet && r.URL.Path == "/" && rw.status == http.StatusNotFound {
			// this will be the internal LB hitting us
			return
		}

		// Discovery GETs (/v1/zs/details, /v1/models, /v1/models/{id})
		// are polled at high frequency by clients and operator dashboards
		// (model picker, live details refresh) and carry no per-request
		// diagnostic value, so they log at Debug to keep the Info stream
		// focused on inference / admission / settlement traffic.
		level := slog.LevelInfo
		if r.URL.Path == "/v1/zs/details" || r.URL.Path == "/v1/models" ||
			strings.HasPrefix(r.URL.Path, "/v1/models/") {
			level = slog.LevelDebug
		}

		attrs := []slog.Attr{
			slog.String("method", r.Method),
			slog.String("path", r.URL.Path),
			slog.Int("status", rw.status),
			slog.Duration("duration", time.Since(start)),
		}
		attrs = append(attrs, timer.logAttrs()...)
		s.log.LogAttrs(ctx, level, "request", attrs...)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (r *statusRecorder) WriteHeader(code int) {
	if !r.wroteHeader {
		r.status = code
		r.wroteHeader = true
	}
	r.ResponseWriter.WriteHeader(code)
}

// Unwrap is for leaveUnsigned, and http.ResponseController.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// writeCORSHeaders sets permissive CORS headers so browser-based clients
// can hit the node without tripping the same-origin policy. The primary
// consumer is the client/ chat app, which talks directly to the node (no
// proxy) and posts to /v1/chat/completions, /v1/responses,
// /v1/images/generations, /v1/zs/reserve, and /v1/zs/relay from the
// browser; the operator dashboard (ui/) also fetches /v1/zs/details
// directly, alongside local dev tools on arbitrary ports.
//
// Allow-Origin is an unconditional "*", NOT a reflected request Origin.
// Admission is the on-chain seal, not cookies / HTTP auth, and the node
// discards the client Authorization — so no caller makes a credentialed
// (credentials:"include") cross-origin request, and Access-Control-Allow-
// Credentials is deliberately omitted. With credentials mode unused, "*" is
// legal (the spec forbids "*" only alongside Allow-Credentials:true) and is
// the cache-safe choice: a reflected per-Origin Allow-Origin is poison
// behind any shared / edge cache that ignores Vary (an operator CDN with
// "Cache Everything") — it serves site A's Allow-Origin to site B, producing
// cross-site CORS errors. "*" is correct for every origin, so a cached copy
// can never break another site. Still echoes Access-Control-Request-Headers
// so any header a client asks for in preflight is accepted; that response is
// cache-keyed by its own Vary and only varies on the preflight path.
func writeCORSHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
	if reqHdrs := r.Header.Get("Access-Control-Request-Headers"); reqHdrs != "" {
		h.Set("Access-Control-Allow-Headers", reqHdrs)
		h.Add("Vary", "Access-Control-Request-Headers")
	} else {
		h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-Requested-With")
	}
	// Receipt + atomic-settle headers must be CORS-exposed so browser
	// clients can read them off buffered responses (notably
	// /v1/images/generations, whose receipt rides the X-Zs-Receipt
	// header rather than an end-of-stream SSE frame). Without this the
	// client's verifyReceipt path never fires and the per-message cost
	// summary stays blank on image-gen turns. Streaming surfaces are
	// unaffected — those receipts live inside the sealed SSE body.
	//
	// X-Zs-Relay-Hop is here for a sharper reason: a browser cannot read a
	// response header that isn't exposed, and for that header ABSENCE is the
	// signal (SPEC §10 — a missing marker from a >=9.1 relay means the request
	// died at its front door). So omitting it here does NOT degrade
	// gracefully, it INVERTS: every relayed response would read as
	// "marker absent" and the client would charge every relay for every
	// code-less 5xx. It must stay in lockstep with wire.RelayHopHeader.
	//
	// X-Zs-Error-Sig inverts the same way: hidden, every signed error a relay
	// carries reads as one the relay forged.
	h.Set("Access-Control-Expose-Headers", "Content-Type, Retry-After, X-Zs-Response-Key, X-Zs-Receipt, X-Zs-Settle-Group, "+
		wire.RelayHopHeader+", "+wire.ErrorSigHeader)
	h.Set("Access-Control-Max-Age", "600")
}
