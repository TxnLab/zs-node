/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/algorand/go-algorand-sdk/v2/crypto"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/imageprice"
	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/tokenize"
	prototools "github.com/TxnLab/zerosignal/go/tools"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/build"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/llm/comfyui"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/provenance"
	"github.com/TxnLab/zs-node/internal/tools/imagecommon"
)

type streamKind int

const (
	streamChat streamKind = iota
	streamResponses
)

// MaxInferenceBodyBytes caps the size of an inbound request body on the
// JSON-envelope inference routes: /v1/chat/completions, /v1/responses, and
// /v1/images/generations. These endpoints buffer the whole body via
// io.ReadAll before any admission check, so an anonymous, direct-to-node
// caller with a large (or malformed-Content-Length) body could otherwise
// drive the process toward OOM. The proxy already caps the pre-envelope
// plaintext at 16 MiB (proxy.MaxClientBodyBytes) and envelope wrapping adds
// only tens of bytes of nonce + tag, so any well-formed request arrives well
// under this ceiling; the 2x headroom covers base64 vision inputs on chat /
// responses without rejecting anything the proxy would have passed.
const MaxInferenceBodyBytes = 32 << 20

// MaxImageEditBodyBytes caps the size of an inbound /v1/images/edits
// request body. The proxy already caps the pre-envelope plaintext at
// 16 MiB (proxy.MaxClientBodyBytes); envelope wrapping adds tens of
// bytes of nonce + tag, so any well-formed request from the proxy
// arrives well under this ceiling. The cap is here purely as defense
// in depth against direct-to-node clients with a malformed Content-
// Length and against the io.ReadAll allocation surface — multipart
// bodies are binary, often megabytes, and unbounded reads on this
// route would otherwise be a trivial OOM vector.
const MaxImageEditBodyBytes = 32 << 20

func kindLabel(k streamKind) string {
	switch k {
	case streamChat:
		return "chat"
	case streamResponses:
		return "responses"
	default:
		return "?"
	}
}

// requestContext is the result of unwrapping the inbound encrypted envelope.
// Every prompt-carrying request is encrypted; non-envelope POSTs never reach
// this struct. When the ticket-gated admission flow (§3a) is engaged,
// admitted carries the pre-committed response key K that the sealer must use
// so the proxy's commit_k verification holds.
//
// payerAddr is the verified-on-chain sender of the payment transaction that
// admitted this request. It is populated after payment verification and
// drives OpenAI safety_identifier injection (§3a, "OpenAI
// safety_identifier") when the operator opts in via
// zs.inject_safety_identifier (default off). Empty string when admission
// ran without on-chain payment verification (e.g. ticket-only
// configurations); the injection step then sees nothing and is a no-op.
// atomicSettleTxIDKey identifies the slot on requestContext where
// the operator-side gtxn[0] txid of the pre-signed atomic settle
// group is stashed by attachSettleGroupHeader / emitStreamSettleGroup.
// markServed reads this slot and stamps it onto the settlement
// ledger row's settle_tx_id column at insert time, so the row has a
// real on-chain reference even when the proxy (not this driver)
// submits the finalize. Empty when the atomic settle group wasn't
// composed (escrow disabled, no payerAddr, compose error).
type requestContext struct {
	body     []byte
	replyTo  age.Recipient
	txID     string
	ticketID string
	// admissionTag is the raw 32-byte HMAC the proxy attached to the
	// envelope proving possession of K_response. verifyAdmissionTag is
	// the single consumer.
	admissionTag []byte
	// openGroup is the payer-completed open group a 9.12+ payer hands over
	// for this node to submit (escrow.EncodeOpenGroup form); empty when the
	// payer submitted it. verifyPaymentGroup is the single consumer.
	openGroup string
	admitted  *ConsumedTicket // nil when ticket-gated admission is off
	// solanaOpen follows the payer's open on the Solana rail from the
	// node's send; nil on Algorand.
	solanaOpen *openTrack
	// haltWatch stops the open watchdog startOpenWatchdog started; nil when
	// none runs. Reach it through haltOpenWatch.
	haltWatch func()
	// sealer is the request's single ResponseSealer, built lazily by
	// newSealer. It owns the SSE frame counter, so every path that seals
	// anything for this response must go through it.
	sealer    *wire.ResponseSealer
	payerAddr string
	timer     *cryptoTimer // per-request encrypt/decrypt accumulator; may be nil
	// usageFrameInjected reports whether the node added
	// stream_options.include_usage=true to a streaming chat-completions body.
	// When true, the terminal usage-only SSE chunk from upstream must be
	// captured for accounting and dropped before reaching the client, so the
	// client-visible stream matches what it would have seen from OpenAI.
	usageFrameInjected bool

	// hayaiNames maps the function name the LLM will call back with to
	// its hayai BuiltinToolType, populated by the tool rewriter when
	// the request's tools[] contained one or more zs_* entries.
	// Non-empty → the tool loop wraps the provider call.
	hayaiNames map[string]prototools.BuiltinToolType

	// runningCitationCount is the number of CitationEffects already
	// returned by hayai tools earlier in this turn. The next tool call
	// is told to start numbering at runningCitationCount+1 so the model
	// sees a contiguous "[1]..[K], [K+1]..[K+M]" sequence across calls
	// and can cite reliably without colliding numbers. Advanced by
	// executeBuiltinCalls after every iteration.
	runningCitationCount int

	// imageBudgetRemaining / imageEditBudgetRemaining track how many
	// images the zs_image_generation / zs_image_edit tools may still
	// produce over the remainder of this request. Seeded from
	// rc.admitted (the proxy-declared per-request budget) after Consume and
	// decremented by executeBuiltinCalls as images are produced. The tool
	// refuses gracefully once a counter hits zero.
	imageBudgetRemaining     int
	imageEditBudgetRemaining int

	// imageMicroUSDC / imageRateImages accumulate the directly-billed microUSDC
	// cost and count of images produced by image tools across the whole tool
	// loop (Σ imageRate × Factor(clamped); see executeBuiltinCalls). The receipt
	// builders add imageMicroUSDC to the token charge and tag imageRateImages as
	// the aux Images metric. Zero when no image tool produced an image.
	imageMicroUSDC  uint64
	imageRateImages int

	// toolPricing is the resolved per-call tool-pricing for this request's model
	// (Config.ResolveToolPricing). It drives the vendor server-side tool
	// sanitize/cap on the way in and the per-call fee surcharge on the receipt.
	toolPricing config.ResolvedToolPricing
	// vendorToolCounts accumulates SUCCESSFUL vendor server-side tool calls
	// (web_search, x_search, ...) by canonical name across the request — summed
	// across every upstream call the node's tool loop makes. zsToolCounts
	// accumulates the node's own zs_ built-in executions by zs_ type. buildReceipt
	// prices both into the per-call tool-fee surcharge on ExtraMicroUSDC. Nil
	// until the first count is recorded. See SPEC.md "Per-call tool pricing".
	vendorToolCounts map[string]int
	zsToolCounts     map[string]int

	// editSourceImage is the most recent image in the request's input[]
	// (a `data:` URL), refreshed before each Responses tool-loop iteration.
	// zs_image_edit falls back to it when the model omits the `image`
	// arg (it can't reproduce a prior image's base64), so "edit the image
	// we just made" works both within one request and across turns.
	editSourceImage string

	// atomicSettleTxID is the operator-side gtxn[0] txid of the
	// pre-signed atomic settle group, computed at receipt-end (we
	// composed the txn so we know the canonical bytes). markServed
	// reads it and stamps it onto the settlement ledger row's
	// settle_tx_id column. Empty when the atomic settle group wasn't
	// composed (escrow disabled, no payerAddr, compose error).
	atomicSettleTxID string
	// atomicAckTxID is the payer-ack gtxn[1] txid of the same group. The
	// proxy must submit gtxn[1] with these exact canonical bytes (it's
	// committed into the group hash gtxn[0] is signed against), so its txid
	// is deterministic from the template we compose. gtxn[1] is the txn that
	// fires the disbursement inners on the happy path, so the settlement
	// driver reads the exact on-chain payer refund from it. Same empty
	// conditions as atomicSettleTxID.
	atomicAckTxID string

	// requestStart is set when the envelope decrypts, before Consume and
	// the payment check, so the receipt's ttft_ms counts admission too (on
	// Solana under strict, the open's landing). That is what the payer
	// waits for, on either rail, and the on-chain latency figure routing
	// ranks nodes by is meant to be the wait a payer sees. Always populate
	// via newRequestContext; constructing the struct directly leaves this
	// zero, which buildReceipt detects and treats as "no signal".
	requestStart time.Time
	// firstTokenAt is stamped once, on the first streamed frame that
	// carries real model output (reasoning / content / tool_call delta for
	// chat, the corresponding reasoning / output_text / function-call delta
	// for responses) — see markFirstToken / isFirstOutputFrame. It is the end
	// of the TTFT window (requestStart→firstTokenAt); the decode window starts
	// at firstUpstreamFrameAt below. Left zero on non-stream paths and streams
	// that never produced a token, in which case buildReceipt records
	// ttft = total, decode = 0.
	firstTokenAt time.Time
	// firstUpstreamFrameAt is stamped once, on the first frame of ANY kind the
	// provider sends — including the role-only `{"delta":{"role":"assistant",
	// "content":""}}` prelude that firstTokenAt deliberately skips. It is the
	// start of the DECODE window, which firstTokenAt cannot be: the receipt
	// bills every token the provider reports, reasoning included, but a model
	// whose thinking is never streamed emits its first *output* frame only
	// after that thinking is done. Splitting on firstTokenAt therefore divides
	// the full token count by the visible-answer window alone and reports a
	// decode rate that the hardware never achieved — 10-40x on a heavy
	// reasoning model, folded straight into tokensPerSecEwma, which both
	// routers rank targets by.
	//
	// Keeping the two stamps separate is the point: ttftMs must stay the
	// PERCEIVED latency (the prelude shows the caller nothing), while decodeMs
	// must cover every token it divides.
	firstUpstreamFrameAt time.Time
	// sawReasoningFrame records that a reasoning delta actually arrived on the
	// wire. It distinguishes the two providers that report identical usage: one
	// that streamed its thinking (the window above already covers it) from one
	// that reported reasoning_tokens having streamed nothing until the answer
	// (no frame marks where generation began, so buildReceipt falls back to the
	// whole service window). See the reasoning fallback in buildReceipt.
	sawReasoningFrame bool
	// outputFramesSeen counts streamed frames that carried model output
	// (content / reasoning / tool-call deltas — see isOutputFrameCheap). It
	// is a COARSE output-token estimate used only on the fallback billing
	// path (fallbackUsage): when a stream ends without an authoritative usage
	// chunk — a client disconnect or a mid-stream provider drop — but the node
	// already produced output, the operator is billed for the work done rather
	// than refunded in full. Counted cheaply (substring, no per-frame
	// unmarshal) because chargeFor clamps the resulting charge to
	// [MinPrice, BaseMax] anyway, so an off-by-a-few-frames estimate can never
	// over- or under-charge beyond the reserved ceiling/floor.
	outputFramesSeen uint64
	// usageEstimated records that this request's billed usage came from
	// fallbackUsage (the outputFramesSeen frame count) rather than an
	// authoritative usage chunk. Set by resolveStreamUsage.
	//
	// It exists because that estimate must NOT reach the on-chain throughput
	// metric. ActualOutputCount is a frame count on this path, so
	// receipt.TokensPerSec() (ActualOutputCount*1000/DecodeMs) is a number with
	// no physical meaning — a disconnect after 35 frames over 7.9s reports
	// "4 tok/s" — and the contract folds it into BOTH NodeRecord.tokensPerSecEwma
	// and OperatorRecord.tokensPerSecEwma, which payers then use to rank targets
	// by expected decode speed. Left unguarded, every client disconnect makes
	// this node look permanently slower to the whole network.
	//
	// buildReceipt reads it and emits DecodeMs = 0, which the contract's existing
	// `decodeMs > 0 && outputCount > 0` guard already excludes from the EWMA. The
	// genuinely-measured TtftMs is kept and still folds into latencyEwmaMs.
	usageEstimated bool
	// toolExecElapsed accumulates the wall-clock spent executing hayai
	// built-in tools between streaming tool-loop iterations (see
	// runStreamWithTools). splitTiming subtracts it from the decode window
	// so the throughput metric reflects the node's own generation rate, not
	// the latency of the external tools it called. Stays zero on the
	// non-tool and non-stream paths.
	toolExecElapsed time.Duration

	// preMutationBound is InputTokenBound(rc.body) captured before any
	// node-side injection — i.e. the same bytes the caller sized input_count
	// from. The inference-time input-budget check (input_budget.go) compares
	// it to the reserved admitted.InputCount. Zero on non-ticket-gated paths.
	preMutationBound uint64
	// forwardedAtCeiling records that checkInitialInputBudget let an
	// over-budget body through because its reserve was at the model's ceiling.
	// The built-in tool gate reads it to withhold zs_* tools
	// (offersBuiltinToolsAtCeiling).
	forwardedAtCeiling bool
	// obsTextBytes / obsTextTokens accumulate, across the tool loop's completed
	// upstream calls, the text bytes this request actually sent and the prompt
	// tokens the upstream actually billed for them. Their ratio is this
	// request's measured bytes-per-token, which the tool-loop spend gate
	// projects the next iteration from (projectNextInput). Recorded by
	// noteInputObservation; zero until the first call returns usage.
	obsTextBytes  uint64
	obsTextTokens uint64
	// hasResponseChain is true when the decrypted body carries a non-empty
	// previous_response_id — a server-side history chain the node can't
	// measure, so the caller must have reserved worst-case (chain rule).
	hasResponseChain bool

	// peakPromptTokens is the LARGEST prompt-token count any single upstream
	// call in this request reported. It exists for the long-context tier
	// (settleTokenRates): the upstream tiers each API call on that call's own
	// prompt, so the aggregate a tool loop bills is the wrong comparand — three
	// 90K rounds aggregate to 270K but every individual call stayed below a 200K
	// threshold. Only the AGGREGATING paths stamp it (the two tool loops, chat +
	// responses, stream + non-stream); a single-call path leaves it 0 and
	// settleTokenRates falls back to the receipt's actual input count, which for
	// one call IS the peak.
	peakPromptTokens uint64

	// readableURLs is the zs_web_read provenance allow-set: the normalized
	// URLs this request's model is permitted to fetch. It is seeded once
	// (readURLsSeeded) from user-authored text in the body and grows as
	// zs_web_search / zs_image_search calls return result URLs, so a genuine
	// search→read chain works while a URL the model invented from a fetched
	// page (the indirect-prompt-injection exfil channel) is refused. Managed
	// entirely by executeBuiltinCalls; see web_read_gate.go.
	readableURLs   map[string]struct{}
	readURLsSeeded bool

	// sentIconHosts records which source hosts have already had their
	// favicon put on this request's wire (SPEC § 5.3.1 `action.icons`), so a
	// host cited by several rounds carries its bytes once. The client caches
	// by host for the life of the stream, and an icon it doesn't have simply
	// renders as its generic fallback — so this is an optimization whose
	// failure mode is cosmetic, not a correctness dependency.
	sentIconHosts map[string]struct{}
}

// newRequestContext is the canonical constructor for requestContext.
// Required fields are passed positionally so a future code path can't
// forget to stamp requestStart and silently land an unset value in the
// per-operator latency aggregates.
func newRequestContext(body []byte, replyTo age.Recipient, txID, ticketID string, admissionTag []byte) *requestContext {
	return &requestContext{
		body:         body,
		replyTo:      replyTo,
		txID:         txID,
		ticketID:     ticketID,
		admissionTag: admissionTag,
		requestStart: time.Now(),
	}
}

// notePromptTokens records one upstream call's prompt-token count, keeping the
// running maximum in peakPromptTokens. Called by the aggregating tool-loop paths
// right where they add an iteration's usage into the cross-iteration total — the
// aggregate is what gets BILLED, but the peak is what decides which pricing tier
// the upstream actually charged (see settleTokenRates). A zero count (an
// iteration whose usage never arrived) is ignored so it can't reset the peak.
func (rc *requestContext) notePromptTokens(n uint64) {
	if n > rc.peakPromptTokens {
		rc.peakPromptTokens = n
	}
}

// streamableRequest checks a JSON body for `"stream": true`.
func streamableRequest(body []byte) bool {
	var peek struct {
		Stream *bool `json:"stream"`
	}
	if err := json.Unmarshal(body, &peek); err != nil {
		return false
	}
	return peek.Stream != nil && *peek.Stream
}

// handleHealth is the READINESS probe (liveness is /livez — see handleLive).
// While draining it reports 503 so an orchestrator pulls this pod out of its
// endpoint set and the fronting LB/CDN stops routing here — which is what
// prevents the gateway 5xx storm a restart otherwise produces for in-flight
// callers. It still answers (rather than dropping the connection) and names the
// state, so an operator watching a rollout can tell "draining on purpose" from
// "crashed".
//
// Note this route lives on the PRIVATE mux, so an operator's readiness probe has
// to target server.private_listen to see it.
func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	draining := s.Draining()
	ready := !draining
	if s.ready != nil {
		ready = s.ready()
	}
	switch {
	case !ready:
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = fmt.Fprintf(w, "{\"status\":\"draining\",\"inflight_inference\":%d}\n", s.InflightInference())
	case draining:
		// The process serves another rail; this one alone is drained.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","rail":"draining"}` + "\n"))
	default:
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
	}
}

// handleLive is the LIVENESS probe, and it answers 200 for the whole drain —
// that is the entire reason it exists separately from /healthz.
//
// Liveness asks "is this process wedged, restart it?", and a draining node is
// the opposite of wedged: it is finishing inference a payer has already paid
// for. Pointing liveness at /healthz (which 503s throughout the drain) makes an
// orchestrator kill exactly the work the drain exists to protect. That is not
// hypothetical on a SELF-initiated drain — an on-chain eviction or unregister
// starts the drain while the pod is not terminating, so the kubelet keeps
// probing and restarts the container mid-drain.
//
// The body still names the drain state so this endpoint is diagnostic on its
// own; only the status code is unconditional. Lives on the PRIVATE mux like
// /healthz and /metrics.
func (s *Server) handleLive(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if s.Draining() {
		_, _ = fmt.Fprintf(w, "{\"status\":\"draining\",\"inflight_inference\":%d}\n", s.InflightInference())
		return
	}
	_, _ = w.Write([]byte(`{"status":"ok"}` + "\n"))
}

// oracleSnapshot is c's last quote without its staleness check, so a
// dashboard can still show a stale one; populated is false when c keeps none.
func oracleSnapshot(c oracle.Client) (price float64, at time.Time, populated bool) {
	cached, ok := c.(interface {
		Snapshot() (float64, time.Time, bool)
	})
	if !ok {
		return 0, time.Time{}, false
	}
	return cached.Snapshot()
}

func (s *Server) handleDetails(w http.ResponseWriter, r *http.Request) {
	cfg := s.cfg.Zs

	// A nonce asks for a signed answer (SPEC §3c "Signed details"). Checked
	// before any work, and refused when malformed rather than answered plain:
	// the caller would only refuse the plain answer. A query that does not parse
	// is refused too, as in handleAttestation: the pair dropped may be the nonce.
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_nonce",
			"the query string could not be parsed")
		return
	}
	nonces, signed := query["nonce"]
	if signed {
		err := errors.New("send exactly one nonce parameter")
		if len(nonces) == 1 {
			_, err = parseNonce(nonces[0])
		}
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_nonce", err.Error())
			return
		}
	}

	// Lean by default (SPEC §3c): the bare list is what the proxy aggregates
	// and polls often. The per-model deep path is opt-in via ?expand= scoped
	// to one ?model= — only then do we assemble the verbose / egress-bearing
	// field groups, so the often-polled list never pays for them.
	models := s.advertisedModels(r.Context())
	if modelFilter := query.Get("model"); modelFilter != "" {
		models = scopeModels(models, modelFilter)
		if expand := parseDetailsExpand(query); expand.any() {
			s.deepEnrichModels(r.Context(), models, expand)
		}
	}

	resp := inject.OperatorDetails{
		OperatorID:   cfg.OperatorID,
		NodeID:       cfg.NodeID,
		OwnerAddr:    cfg.OwnerAddr,
		SigningAddr:  cfg.SigningAddr,
		Models:       models,
		OracleSource: cfg.Oracle.Source,
		Version:      build.DetailsVersion(),
		ProtoVersion: wire.ProtoVersion,
		ConfigHash:   s.configHash,
	}
	// A payer drops a node naming no deployment. The zero id is spelled by
	// omission: a present all-zero value is malformed.
	if !s.deployment.IsZero() {
		resp.Deployment = s.deployment.String()
	}
	resp.FreeCreditIssuers = s.freeCredits.advertised()
	// Advertise the signed ephemeral sealing recipient (mandatory forward
	// secrecy — SPEC.md § 3c / § 4 / § 8). There is no long-lived anchor key;
	// a sealing party seals ONLY to this recipient. The advertisement is minted
	// synchronously at startup and re-signed every rotation. A serving node
	// whose advertisement is ever nil or past expiry (chronic rotation failure)
	// returns 503 rather than serve a dead block — better to be skipped than to
	// advertise an unusable key. Relay-only nodes (no manager) advertise no
	// ephemeral fields and are unaffected.
	if s.ephemeral != nil {
		adv := s.ephemeral.Advertisement()
		if adv == nil || time.Now().After(time.Unix(adv.Expiry, 0).Add(ticket.DefaultEphemeralSkew)) {
			writeOpenAIError(w, http.StatusServiceUnavailable, "service_unavailable", "no_fresh_ephemeral",
				"node has no fresh ephemeral sealing key")
			return
		}
		resp.EphemeralAgePubkey = adv.AgePubkey
		resp.EphemeralExpiry = adv.Expiry
		resp.EphemeralIssuedAt = adv.IssuedAt
		// The legacy ephemeral_sig is not published: payers since 9.14 refuse
		// it, and one older payer that still accepts it could be handed it by
		// a relay that stripped the bound fields. The zero check only guards
		// against a manager built around NewEphemeralManager, which refuses a
		// zero deployment.
		if !adv.Deployment.IsZero() {
			resp.EphemeralDeployment = adv.Deployment.String()
			resp.EphemeralSigV2 = adv.SigV2
		}
	}
	if s.tools != nil && cfg.BuiltinTools.IsEnabled() && s.tools.Len() > 0 {
		// Advertise bare types only (SPEC §3d) — name/description/parameters
		// stay node-internal; the registry is authoritative for them at
		// rewrite time. Keeps the polled discovery payload small.
		resp.BuiltinTools = s.tools.AdvertList()
		resp.MaxToolIterations = cfg.BuiltinTools.MaxIterations
		// Advertise the per-iteration reserve headroom so callers size a
		// tool-carrying reserve as body_bound + max_tool_iterations × this
		// (SPEC §3a). Only meaningful alongside a non-zero MaxToolIterations.
		resp.ToolHeadroomPerIteration = cfg.Reserve.ToolHeadroomPerIteration
	}
	// algoUSDFresh is the oracle reading the per-request floor's µALGO
	// component would use right now — populated only when the oracle is
	// healthy. Stale / not-yet-populated readings still surface
	// AlgoUSDPrice/AlgoUSDAt via the Snapshot fallback below (for
	// dashboards), but the advertised MinChargeMicroUSDC must reflect
	// what the next reserve would actually pin, which is 0 when the
	// oracle is unhealthy.
	var algoUSDFresh, solUSDFresh float64
	if s.solana != nil {
		// A Solana node's price is SOL/USD, which the algo_usd fields must
		// not carry. It rides the sol_usd pair under the same rule: the last
		// quote even when stale, so dashboards can show it.
		if s.solana.rail.SOLUSD != nil {
			if price, at, err := s.solana.rail.SOLUSD.Price(r.Context()); err == nil {
				resp.SOLUSDPrice, resp.SOLUSDAt = price, at
				resp.OracleHealthy = price > 0
				solUSDFresh = price
			} else if price, at, populated := oracleSnapshot(s.solana.rail.SOLUSD); populated {
				resp.SOLUSDPrice, resp.SOLUSDAt = price, at
			}
		}
	} else if s.oracle != nil {
		if price, at, err := s.oracle.Price(r.Context()); err == nil {
			resp.AlgoUSDPrice = price
			resp.AlgoUSDAt = at
			resp.OracleHealthy = true
			algoUSDFresh = price
		} else {
			// Stale or not-yet-populated — surface what we know
			// without failing the endpoint.
			if price, at, populated := oracleSnapshot(s.oracle); populated {
				resp.AlgoUSDPrice = price
				resp.AlgoUSDAt = at
			}
		}
	}

	// Advertise the per-request minimum charge (SPEC.md §3a "Minimum
	// charge"). MinChargeOutputTokens mirrors the config verbatim (the
	// reference token count for the per-model token component — not
	// oracle-dependent). MinChargeAlgoTxns mirrors the config's µALGO
	// component count; MinChargeMicroUSDC is its *current* USD value at
	// the fresh oracle reading (operator-wide, model-independent — the
	// client combines it with the per-model token component). On oracle
	// outage algoUSDFresh is 0 and computeAlgoTxnFloorMicroUSDC short-
	// circuits to 0, matching reserve behavior. Free-rate models bypass
	// the floor entirely; that's left for the client to apply.
	resp.MinChargeOutputTokens = cfg.MinCharge.OutputTokens
	if cfg.MinCharge.AlgoTxns > 0 {
		resp.MinChargeAlgoTxns = cfg.MinCharge.AlgoTxns
		if floor, err := computeAlgoTxnFloorMicroUSDC(true, cfg.MinCharge.AlgoTxns, algoUSDFresh); err == nil {
			resp.MinChargeMicroUSDC = floor
		}
	}
	// Each rail refuses the other's component, so at most one of these is
	// set. Payers bound min_price by min_charge_microusdc whichever it is.
	if s.solana != nil && cfg.MinCharge.Lamports > 0 {
		if floor, err := computeLamportFloorMicroUSDC(true, cfg.MinCharge.Lamports, solUSDFresh); err == nil {
			resp.MinChargeMicroUSDC = floor
		}
	}
	// Surface TEE capability iff this node runs in confidential mode.
	// AttestedAt is the GeneratedAt of the most-recent successfully-
	// minted bundle (zero time when the cold-start refresh hasn't
	// landed yet — the proxy treats that as stale and waits for the
	// next poll). Nil refresher → no field on the wire, byte-for-byte
	// compatible with pre-TEE consumers.
	if s.tee != nil {
		adv := &inject.TEEAdvertisement{
			Mode:        s.tee.Mode(),
			EvidenceURL: AttestationEvidenceURL,
		}
		if b, ok := s.tee.Bundle(); ok {
			adv.AttestedAt = b.GeneratedAt
		}
		resp.TEE = adv
	}
	body, err := json.Marshal(resp)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "marshal_failed", "failed to marshal details")
		return
	}
	if signed {
		// Over the query as received, since that is what the caller sent and
		// checks against, and never a re-encoding of it.
		answer, err := ticket.SignDetails(r.Context(), s.answerSigner, cfg.SigningAddr, s.deployment,
			cfg.OperatorID, cfg.NodeID, r.URL.RawQuery, body)
		if err == nil {
			body, err = json.Marshal(answer)
		}
		if err != nil {
			s.log.Error("could not sign the details answer", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "details_signing_failed",
				"this node could not sign its details")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	if s.provider == nil {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error",
			"text_inference_not_supported",
			"this operator has not configured a text inference backend")
		return
	}
	s.handleStreamable(w, r, streamChat)
}

func (s *Server) handleResponses(w http.ResponseWriter, r *http.Request) {
	if s.provider == nil {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error",
			"text_inference_not_supported",
			"this operator has not configured a text inference backend")
		return
	}
	s.handleStreamable(w, r, streamResponses)
}

// effectiveImageSizeQuality resolves a caller's (size, quality) for the
// dedicated image route through the model's per-model default/cap knobs —
// an omitted value falls back to default_size/default_quality, then the
// result clamps DOWN to max_size/max_quality.
//
// It is the SINGLE definition the reserve ceiling (handleReserve, via
// imageReserveSizing) and the serve-time charge (handleImageGeneration /
// handleImageEdit) share. Sizing the reserve from the raw request while
// billing the resolved values is what made an omitted size reserve at the
// 1024²-standard reference and then bill at default_size — a hard
// image_budget_exceeded on every default-sized request. Both sides must
// call this before imageprice.
//
// Gated on HasSizeCaps so a model configuring none of the knobs is returned
// unchanged (the route is left byte-for-byte as it was before the caps
// feature).
func effectiveImageSizeQuality(img config.ImageConfig, size, quality string) (string, string) {
	if !img.HasSizeCaps() {
		return size, quality
	}
	return imagecommon.EffectiveSizeQuality(size, quality,
		img.DefaultSize, img.MaxSize, img.DefaultQuality, img.MaxQuality)
}

// measuredImageCharge prices a dedicated-route image response from the pixels
// the backend actually DELIVERED rather than the size the node resolved.
//
// A backend is free to render something other than what it was asked for, and
// the discrepancy is invisible without measuring: xAI's edit endpoint silently
// ignored size until the aspect_ratio/resolution translation landed, so a node
// configured for 2k billed 4× for 1024² images. Its tiers also aren't
// area-preserving across aspects (16:9 at "2k" is 2816×1584 = 4.46 MP, above a
// 2048² cap), which is why imagecommon.MeasuredSizes clamps each measurement to
// max_size before pricing.
//
// The result is additionally capped at `reserved` — the figure the reserve was
// sized with, since the dedicated route reserves exactly what it resolves and
// the operator cannot collect past it. Exceeding it is logged (dimensions only;
// no image bytes) because it means the operator absorbed the difference: their
// backend rendered more pixels than the request the reserve was priced from.
//
// It also returns how many images were actually delivered, which becomes the
// receipt's ActualOutputCount — the count has to come from the same place the
// charge does, or a backend that returns fewer images than requested would bill
// for what it sent while reporting what it was asked for.
//
// `resolved` is the size the request was resolved to, which is post-clamp only
// when the model declares size knobs — effectiveImageSizeQuality is a no-op
// without them, so for an unconfigured model it is the caller's raw string. That
// is fine for the fallback: the reserve priced that same raw value, and
// imageprice.Factor parses both forms identically.
//
// Falls back to (`reserved`, `requested`) when the response can't be decoded at
// all, so a served-but-unreadable response is still billed rather than free.
// Note this also covers a 200 carrying zero images, which therefore bills the
// full reserved amount — a provider bug that predates measurement; the
// conservative direction was kept rather than risk billing zero for a response
// shape we simply failed to parse.
func (s *Server) measuredImageCharge(rate uint64, respBytes []byte, resolved, quality, maxSize string, reserved uint64, requested int, route string) (uint64, int) {
	imgs, errMsg := imagecommon.DecodeImages(respBytes)
	if errMsg != "" {
		return reserved, requested
	}
	sizes := imagecommon.MeasuredSizes(imgs, resolved, maxSize)
	charge := imagecommon.SumImageMicroUSDC(rate, sizes, quality)
	if charge > reserved {
		s.log.Warn("image backend rendered more pixels than the request was priced for; billing the reserved amount and absorbing the difference",
			slog.String("route", route),
			slog.String("resolved_size", resolved),
			slog.Any("delivered_sizes", sizes),
			slog.Uint64("measured_micro_usdc", charge),
			slog.Uint64("billed_micro_usdc", reserved))
		charge = reserved
	}
	return charge, len(imgs)
}

// handleImageGeneration serves POST /v1/images/generations. Mirrors the
// envelope-decrypt / admission / payment / response-seal scaffolding of
// handleStreamable, minus the text-specific parts:
//
//   - no tool-loop rewrite (image gen has no tools)
//   - no safety_identifier / store / usage-chunk injection (the image
//     provider parses fields directly rather than passing through to a
//     vendor API that honors those knobs)
//
// stream:true is served by streamImageResponse.
//
// Billing uses imageprice.CostMicroUSDC (size-aware microUSDC per image,
// OutputUsageType=Images), computed AFTER a successful generation.
// Failures take the zero-cost receipt path so
// the proxy can settle amount_charged=0 without waiting for the
// contract's refund_inactive backstop.
func (s *Server) handleImageGeneration(w http.ResponseWriter, r *http.Request) {
	if s.imageProvider == nil {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error",
			"image_generation_not_supported",
			"this operator has not configured an image generation backend")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxInferenceBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "body_too_large",
				"request body exceeds the maximum allowed size")
			return
		}
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body", "failed to read request body")
		return
	}
	_ = r.Body.Close()

	rc, err := s.unwrapRequest(r, rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_envelope", err.Error())
		return
	}
	rc.timer = cryptoTimerFrom(r.Context())

	if rc.ticketID == "" {
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error", "ticket_required",
			"requests require a ticket_id obtained from /v1/zs/reserve")
		return
	}
	// Graceful drain: past the ticket grace window we admit nothing further and
	// only finish what is already running. Checked before Peek so a refused
	// request never touches the ticket's state.
	if s.refuseIfDrained(w) {
		return
	}
	peeked, err := s.tickets.Peek(rc.ticketID)
	if err != nil {
		s.log.Warn("ticket peek failed", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		writeTicketRefusal(w, err)
		return
	}
	if s.refuseEnvelope(w, rc, peeked) {
		return
	}
	admitted, err := s.tickets.Consume(rc.ticketID)
	if err != nil {
		s.writeConsumeRefusal(w, rc, err)
		return
	}
	rc.admitted = admitted
	defer s.tickets.Release(rc.ticketID)

	if err := s.verifyPaymentGroup(r.Context(), rc); err != nil {
		s.writePaymentRefusal(w, rc, err)
		return
	}
	s.recordPaidOpen(rc) // penalty box: on-chain open proven ⇒ credit the paying payer
	ctx := s.startOpenWatchdog(r.Context(), rc)
	defer rc.haltOpenWatch()

	// Parse the body once to extract model + n + size/quality for the
	// microUSDC-rate receipt. The image provider parses it again with its own schema
	// — duplicate decode is fine on this code path (not a streaming
	// hot path; per-request).
	model, n, size, quality, err := parseImageRequestBilling(rc.body)
	if err != nil {
		respBytes := marshalOpenAIError("invalid_request_error", "bad_image_request", err.Error())
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Bind the served model to the paid-for one. BaseMax was sized from the
	// RESERVE's model, so the imageCharge > BaseMax gate below only catches a
	// swap to a pricier model; a same-or-cheaper swap would otherwise run
	// unchecked at the reserved model's rate.
	if model != rc.admitted.Model {
		respBytes := marshalOpenAIError("invalid_request_error", "model_mismatch",
			fmt.Sprintf("request model %q does not match the reserved model %q", model, rc.admitted.Model))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	img, ok := s.cfg.Zs.ImageModelFor(model)
	if !ok {
		respBytes := marshalOpenAIError("invalid_request_error", "unknown_image_model",
			"model is not declared as an image-generation model on this operator")
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Generation route must be served — a model with only image_edit_rate (no
	// image_rate) charges 0 for a generation, so without this gate the payer
	// would get a free image the operator pays the upstream for. Mirrors the
	// image_edit_not_supported gate in handleImageEdit.
	if !img.UsesRate() {
		respBytes := marshalOpenAIError("invalid_request_error", "image_generation_not_supported",
			"model is not configured for image generation on this operator (no image_rate)")
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Hard per-request image-count cap (image.max_n; 0 = no clamp). The receipt
	// bills the requested n (the reserve was sized for it) but the provider
	// clamps generation to max_n, so n > max_n would bill for images the
	// operator never produces — reject up front rather than silently overcharge.
	if img.MaxN > 0 && n > img.MaxN {
		respBytes := marshalOpenAIError("invalid_request_error", "image_budget_exceeded",
			fmt.Sprintf("n=%d exceeds this model's max_n=%d", n, img.MaxN))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Budget enforcement: submitting a larger/costlier request at serve time
	// than was reserved would generate extra GPU cost while AmountCharged is
	// clamped, so we reject up front. The microUSDC-rate route gates on the
	// exact per-image cost vs the ticket's BaseMax (the operator base ceiling
	// AmountCharged clamps to — the reserve sized it identically for a matching
	// request). imageCharge is computed once and reused by the
	// happy-path receipt below.
	// Fill omitted size/quality from the operator's default_size/default_quality,
	// then clamp DOWN to max_size/max_quality — the same resolution the reserve
	// sized this ticket's ceiling with (effectiveImageSizeQuality). Bill AND
	// render at the resolved value so a caller can't pay for a larger image than
	// the operator serves — e.g. an xAI model pinned to the 2k tier. Rewrite the
	// request body so the provider (xAI reshaping / a generic backend) renders
	// exactly what we bill. Gated on HasSizeCaps so a model configuring none of
	// these knobs is left byte-for-byte unchanged. Safe here: admission was
	// already consumed above and the receipt's body_hash is over the response,
	// not this request body.
	if img.HasSizeCaps() {
		size, quality = effectiveImageSizeQuality(img, size, quality)
		rc.body = imagecommon.RewriteImageSizeQuality(rc.body, size, quality)
	}

	imageCharge := imageprice.CostMicroUSDC(img.RateMicroUSDC(), n, size, quality)
	if rc.admitted != nil && imageCharge > rc.admitted.BaseMax {
		respBytes := marshalOpenAIError("invalid_request_error", "image_budget_exceeded",
			fmt.Sprintf("image charge %d microUSDC exceeds reserved ceiling=%d", imageCharge, rc.admitted.BaseMax))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}

	// stream:true → serve as a sealed SSE stream (progress + preview + final
	// image + receipt frame). The provider is still buffered; its in-flight
	// signals ride the context sink and the final bytes become the terminal
	// frame. Backward-compatible: absent/false keeps the buffered path below.
	chargeFor := func(resp []byte) (uint64, int) {
		return s.measuredImageCharge(img.RateMicroUSDC(), resp, size, quality, img.MaxSize, imageCharge, n, "generation")
	}

	if streamableRequest(rc.body) {
		s.streamImageResponse(w, ctx, rc, chargeFor, ticket.UsageTypeImages, "generation",
			func(ctx context.Context) ([]byte, error) { return s.imageProvider.ImageGeneration(ctx, rc.body) })
		return
	}

	respBytes, err := s.imageProvider.ImageGeneration(ctx, rc.body)
	if s.refuseIfOpenUnconfirmed(ctx, w, rc) {
		return
	}
	if err != nil {
		// Provider policy refusal (xAI ZDR gate) — synthesize a clean sealed
		// error from the refusal fields + zero-cost receipt; never forward
		// upstream bytes (the upstream call succeeded, there is no error body).
		// Must precede the UpstreamError check (distinct type). Mirrors
		// runNonStream.
		if refusal, ok := errors.AsType[*llm.ProviderRefusalError](err); ok {
			body := marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
			s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(body))
			s.writeBufferedResponse(w, rc, body, refusal.Status)
			return
		}
		// Triage the error: client-validation failures from the image
		// provider (bad prompt / size / n past operator MaxN) are 400,
		// upstream non-2xx is forwarded with its status, everything
		// else is a 502.
		var status = http.StatusBadGateway
		switch {
		case errors.Is(err, comfyui.ErrInvalidRequest):
			status = http.StatusBadRequest
			respBytes = marshalOpenAIError("invalid_request_error", "bad_image_request", err.Error())
		default:
			if uerr, ok := errors.AsType[*llm.UpstreamError](err); ok {
				status = uerr.Status
				respBytes = uerr.Body
			} else {
				s.log.Error("image generation failed", slog.String("err_category", errCategory(err)))
				respBytes = marshalOpenAIError("server_error", "image_generation_failed", err.Error())
			}
		}
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, status)
		return
	}

	// Happy path: bill the delivered pixels (measuredImageCharge, capped at the
	// reserved figure) and tag the receipt OutputUsageType=Images with the
	// delivered image count as ActualOutputCount.
	if rc.admitted != nil {
		charge, delivered := chargeFor(respBytes)
		in := receiptInputs{BodyHash: wire.BodyHashOfBody(respBytes)}
		in.OutputTokens = uint64(delivered) // image count → ActualOutputCount
		in.AmountMicroUSDC = charge
		in.HasAmount = true
		in.OutputUsageType = ticket.UsageTypeImages
		// InputUsageType left None: no token input on the image route.
		s.maybeAttachReceipt(r.Context(), w, rc, in)
	}
	s.writeBufferedResponse(w, rc, respBytes, http.StatusOK)
}

// handleImageEdit serves POST /v1/images/edits. Mirrors
// handleImageGeneration but the inner (decrypted) body is
// multipart/form-data carrying a binary `image` (required) + optional
// binary `mask` + the same `model`/`prompt`/`n`/`size`/... text form
// fields the generations route reads as JSON. The envelope strips the
// outer Content-Type, so the boundary is sniffed from the first
// `--<boundary>` line of the decrypted body (RFC 2046 guarantees its
// presence as the prefix of the first part divider).
//
// Billing is identical in shape to gen but uses
// ImageConfig.image_edit_rate — operators charge edits at a different
// rate by setting `image_edit_rate` in config. The per-image charge is
// clamped against the ticket's BaseMax
// (the proxy sized it as n × edit factor at reserve time).
func (s *Server) handleImageEdit(w http.ResponseWriter, r *http.Request) {
	if s.imageProvider == nil {
		writeOpenAIError(w, http.StatusNotFound, "invalid_request_error",
			"image_generation_not_supported",
			"this operator has not configured an image generation backend")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, MaxImageEditBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request_too_large",
			fmt.Sprintf("request body exceeds %d bytes", MaxImageEditBodyBytes))
		return
	}
	_ = r.Body.Close()

	rc, err := s.unwrapRequest(r, rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_envelope", err.Error())
		return
	}
	rc.timer = cryptoTimerFrom(r.Context())

	if rc.ticketID == "" {
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error", "ticket_required",
			"requests require a ticket_id obtained from /v1/zs/reserve")
		return
	}
	// Graceful drain: past the ticket grace window we admit nothing further and
	// only finish what is already running. Checked before Peek so a refused
	// request never touches the ticket's state.
	if s.refuseIfDrained(w) {
		return
	}
	peeked, err := s.tickets.Peek(rc.ticketID)
	if err != nil {
		s.log.Warn("ticket peek failed", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		writeTicketRefusal(w, err)
		return
	}
	if s.refuseEnvelope(w, rc, peeked) {
		return
	}
	admitted, err := s.tickets.Consume(rc.ticketID)
	if err != nil {
		s.writeConsumeRefusal(w, rc, err)
		return
	}
	rc.admitted = admitted
	defer s.tickets.Release(rc.ticketID)

	if err := s.verifyPaymentGroup(r.Context(), rc); err != nil {
		s.writePaymentRefusal(w, rc, err)
		return
	}
	s.recordPaidOpen(rc) // penalty box: on-chain open proven ⇒ credit the paying payer
	ctx := s.startOpenWatchdog(r.Context(), rc)
	defer rc.haltOpenWatch()

	editReq, editStream, err := parseImageEditMultipart(rc.body)
	if err != nil {
		respBytes := marshalOpenAIError("invalid_request_error", "bad_image_edit_request", err.Error())
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Bind the served model to the paid-for one — see the twin in
	// handleImageGeneration. Compared verbatim: the model arrives as a
	// multipart text field here, but the caller parsed the SAME multipart to
	// size its reserve, so the two strings agree byte-for-byte.
	if editReq.Model != rc.admitted.Model {
		respBytes := marshalOpenAIError("invalid_request_error", "model_mismatch",
			fmt.Sprintf("request model %q does not match the reserved model %q", editReq.Model, rc.admitted.Model))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	img, ok := s.cfg.Zs.ImageModelFor(editReq.Model)
	if !ok {
		respBytes := marshalOpenAIError("invalid_request_error", "unknown_image_model",
			"model is not declared as an image-generation model on this operator")
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	if !img.UsesEditRate() {
		respBytes := marshalOpenAIError("invalid_request_error", "image_edit_not_supported",
			"model is not configured for image edits on this operator (no image_edit_rate)")
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	n := 1
	if editReq.N != nil {
		n = *editReq.N
	}
	// Hard per-request image-count cap (image.max_n; 0 = no clamp) — see the
	// matching gate in handleImageGeneration.
	if img.MaxN > 0 && n > img.MaxN {
		respBytes := marshalOpenAIError("invalid_request_error", "image_budget_exceeded",
			fmt.Sprintf("n=%d exceeds this model's max_n=%d", n, img.MaxN))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}
	// Same default/clamp as the generation route (see handleImageGeneration) —
	// and the same resolution the reserve sized this ticket's ceiling with.
	// The provider builds its request from editReq, so clamping the struct
	// fields is enough — no body rewrite needed. (That last part was a latent
	// trap: the xAI dialect rebuilds its edit body from scratch and dropped
	// Size entirely, so "clamping the struct fields" reached the wire only
	// after buildXAIEditJSON learned to translate it. Billing measures the
	// delivered image regardless — see measuredImageCharge.)
	editReq.Size, editReq.Quality = effectiveImageSizeQuality(img, editReq.Size, editReq.Quality)

	imageCharge := imageprice.CostMicroUSDC(img.EditRateMicroUSDC(), n, editReq.Size, editReq.Quality)
	if rc.admitted != nil && imageCharge > rc.admitted.BaseMax {
		respBytes := marshalOpenAIError("invalid_request_error", "image_budget_exceeded",
			fmt.Sprintf("image edit charge %d microUSDC exceeds reserved ceiling=%d", imageCharge, rc.admitted.BaseMax))
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadRequest)
		return
	}

	chargeFor := func(resp []byte) (uint64, int) {
		return s.measuredImageCharge(img.EditRateMicroUSDC(), resp,
			editReq.Size, editReq.Quality, img.MaxSize, imageCharge, n, "edit")
	}

	// stream:true (multipart form field) → sealed SSE stream, same as gen.
	if editStream {
		s.streamImageResponse(w, ctx, rc, chargeFor, ticket.UsageTypeImages, "edit",
			func(ctx context.Context) ([]byte, error) { return s.imageProvider.ImageEdit(ctx, editReq) })
		return
	}

	respBytes, err := s.imageProvider.ImageEdit(ctx, editReq)
	if s.refuseIfOpenUnconfirmed(ctx, w, rc) {
		return
	}
	if err != nil {
		// Provider policy refusal (xAI ZDR gate) — clean sealed 403 +
		// zero-cost receipt; precede the UpstreamError check (distinct type).
		if refusal, ok := errors.AsType[*llm.ProviderRefusalError](err); ok {
			body := marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
			s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(body))
			s.writeBufferedResponse(w, rc, body, refusal.Status)
			return
		}
		var status = http.StatusBadGateway
		switch {
		case errors.Is(err, comfyui.ErrInvalidRequest):
			status = http.StatusBadRequest
			respBytes = marshalOpenAIError("invalid_request_error", "bad_image_edit_request", err.Error())
		default:
			if uerr, ok := errors.AsType[*llm.UpstreamError](err); ok {
				status = uerr.Status
				respBytes = uerr.Body
			} else {
				s.log.Error("image edit failed", slog.String("err_category", errCategory(err)))
				respBytes = marshalOpenAIError("server_error", "image_edit_failed", err.Error())
			}
		}
		s.maybeAttachReceipt(r.Context(), w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, status)
		return
	}

	if rc.admitted != nil {
		charge, delivered := chargeFor(respBytes)
		in := receiptInputs{BodyHash: wire.BodyHashOfBody(respBytes)}
		in.OutputTokens = uint64(delivered) // image count → ActualOutputCount
		in.AmountMicroUSDC = charge
		in.HasAmount = true
		in.OutputUsageType = ticket.UsageTypeImages
		s.maybeAttachReceipt(r.Context(), w, rc, in)
	}
	s.writeBufferedResponse(w, rc, respBytes, http.StatusOK)
}

// streamImageResponse serves an image response as a sealed SSE stream when the
// caller passes stream:true. It mirrors runStream's seal/collect/receipt seams
// but bills the flat image charge: it attaches an in-flight progress/preview
// sink to the provider context (the same one the built-in image tool uses),
// then after the provider returns emits a terminal response.zs_image.completed
// frame carrying the final image JSON, the sealed zs-receipt frame, and [DONE].
// The provider itself is still buffered; only its in-flight signals stream.
//
// A post-headers provider error is surfaced in-band as a sealed error frame +
// a zero-cost receipt (the 200 status is already committed), matching the
// buffered path's zero-cost-receipt-on-error behaviour.
// chargeFor prices the finished response and reports how many images it
// carried. It is a function rather than a pre-computed pair because both are
// derived from the pixels the backend actually delivered
// (measuredImageCharge), which is only knowable once the response bytes exist.
func (s *Server) streamImageResponse(w http.ResponseWriter, ctx context.Context, rc *requestContext, chargeFor func([]byte) (uint64, int), usageType ticket.UsageType, phase string, gen func(context.Context) ([]byte, error)) {
	sealer, err := s.newSealer(rc)
	if err != nil {
		s.log.Error("image stream sealer init failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "seal_failed",
			"could not initialize response encryption")
		return
	}
	sse, err := newSSEWriter(w, sealer, rc.timer)
	if err != nil {
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "stream_unsupported", err.Error())
		return
	}
	sse.writeHeaders()
	// Image generation can run tens of seconds to minutes between progress
	// signals — keep the stream from going silent long enough to trip an
	// intermediary idle timeout.
	defer sse.startHeartbeat(ctx, s.cfg.Server.SSEKeepAliveInterval)()

	var receiptFrames [][]byte
	collect := func(frame []byte) {
		if rc.admitted == nil {
			return
		}
		buf := make([]byte, len(frame))
		copy(buf, frame)
		receiptFrames = append(receiptFrames, buf)
	}
	// Both stamps move together here: an image route has no prelude and no
	// reasoning, so the first progress frame is both the first output and the
	// first thing the backend said. Stamping only one would leave the receipt's
	// decodeMs at zero on a route where it is genuinely measured — inert on
	// chain either way (an Images settle folds neither EWMA), but the receipt
	// field is operator-visible.
	markFirst := func() {
		now := time.Now()
		if rc.firstTokenAt.IsZero() {
			rc.firstTokenAt = now
		}
		if rc.firstUpstreamFrameAt.IsZero() {
			rc.firstUpstreamFrameAt = now
		}
	}
	// One synthetic item_id ties this request's progress/partial/completed
	// frames together (there's no tool-call to borrow one from here).
	itemID := prototools.NewStatusItemID()

	prog := &llm.ImageProgress{
		OnProgress: func(node string, value, max int) {
			markFirst()
			if err := writeImageProgressFrame(sse, collect, itemID, value, max, node); err != nil {
				s.log.Warn("write image progress frame failed", slog.Any("err", err))
			}
		},
		OnPreview: func(mime string, data []byte) {
			markFirst()
			if err := writeImagePartialFrame(sse, collect, itemID, data, mime); err != nil {
				s.log.Warn("write image partial frame failed", slog.Any("err", err))
			}
		},
	}

	respBytes, gerr := gen(llm.WithImageProgress(ctx, prog))
	// Checked whatever gen returned, as on the buffered path, and with the
	// watchdog halted so the answer is final: the final image and receipt
	// must not follow a cancel. Previews already sent can't be recalled.
	if openUnconfirmed(ctx, rc) && s.handleOpenUnconfirmedIfTriggered(ctx, sse, rc) {
		return
	}
	if gerr != nil {
		// 200 already committed — surface the error in-band as a sealed frame
		// (same OpenAI error shape the buffered path returns), then a
		// zero-cost receipt + [DONE].
		var body []byte
		refusal, isRefusal := errors.AsType[*llm.ProviderRefusalError](gerr)
		switch {
		case isRefusal:
			// xAI ZDR gate. The 200 is already committed, so a refusal can't be
			// a 403 here — it rides in-band as a sealed error frame + zero-cost
			// receipt, exactly like the text streaming ZDR gate. Precedes the
			// UpstreamError check (distinct type).
			body = marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
		case errors.Is(gerr, comfyui.ErrInvalidRequest):
			body = marshalOpenAIError("invalid_request_error", "bad_image_request", gerr.Error())
		default:
			if uerr, ok := errors.AsType[*llm.UpstreamError](gerr); ok {
				body = uerr.Body
			} else {
				s.log.Error("image "+phase+" stream failed", slog.String("err_category", errCategory(gerr)))
				body = marshalOpenAIError("server_error", "image_generation_failed", gerr.Error())
			}
		}
		markFirst()
		collect(body)
		if err := sse.writeFrame(body); err != nil {
			s.log.Warn("write image error frame failed", slog.Any("err", err))
		}
		if rc.admitted != nil {
			s.emitStreamImageReceipt(ctx, sse, rc, receiptFrames, zeroCostInputs(nil))
		}
		_ = sse.writeDone()
		return
	}

	// Terminal frame carrying the final image payload (same JSON the buffered
	// route returns, nested under `response`).
	completed, err := prototools.MarshalImageCompleted(itemID, respBytes)
	if err != nil {
		s.log.Error("marshal image completed frame failed", slog.Any("err", err))
		completed = respBytes // degrade to raw payload; client still sees data[]
	}
	markFirst()
	collect(completed)
	if err := sse.writeFrame(completed); err != nil {
		s.log.Warn("write image completed frame failed", slog.Any("err", err))
	}

	if rc.admitted != nil {
		charge, delivered := chargeFor(respBytes)
		s.emitStreamImageReceipt(ctx, sse, rc, receiptFrames, receiptInputs{
			OutputTokens:    uint64(delivered), // image count → ActualOutputCount
			AmountMicroUSDC: charge,
			HasAmount:       true,
			OutputUsageType: usageType,
		})
	}
	_ = sse.writeDone()
}

// emitStreamImageReceipt is the image-route sibling of emitStreamReceipt: it
// binds the body_hash over the streamed frames, builds+signs the receipt from
// the caller-supplied image billing inputs (flat charge, not token rates),
// emits the sealed settle-group frame then the sealed zs-receipt frame, and
// records the durable ledger entry. The zs-receipt frame MUST precede [DONE].
func (s *Server) emitStreamImageReceipt(ctx context.Context, sse *sseWriter, rc *requestContext, frames [][]byte, in receiptInputs) {
	persistCtx, cancel := persistContext(ctx)
	defer cancel()
	in.BodyHash = wire.BodyHashFromFrames(frames)
	receipt, err := s.buildReceipt(persistCtx, rc, in)
	if err != nil {
		s.log.Warn("build image stream receipt failed", slog.Any("err", err))
		return
	}
	payload, err := json.Marshal(receipt)
	if err != nil {
		s.log.Warn("marshal image stream receipt failed", slog.Any("err", err))
		return
	}
	if ctx.Err() == nil {
		s.emitStreamSettleGroup(persistCtx, sse, rc, receipt)
	}
	// Before the receipt frame, as in emitStreamReceipt: the payer acks the
	// moment it reads the receipt, and the ack is checked against this row.
	s.markServed(persistCtx, rc, receipt)
	if err := sse.writeReceiptFrame(payload); err != nil {
		s.log.Warn("write image receipt frame failed", slog.Any("err", err))
	}
}

// parseImageEditMultipart sniffs the boundary from the first line of
// the decrypted body and parses the multipart payload into an
// ImageEditRequest. The envelope strips the outer multipart
// Content-Type, so the first dash-boundary line ("--<boundary>") is
// the only available anchor. Refuses 0 bytes, missing image part,
// missing model.
//
// `image` part is required (binary PNG/JPEG/WEBP); `mask` part is
// optional (same shape). Text form fields read: model, prompt, n,
// size, quality, seed, negative_prompt, output_format. Unknown fields
// are ignored (forward-compatibility — OpenAI's edits API has added
// knobs over time).
func parseImageEditMultipart(body []byte) (llm.ImageEditRequest, bool, error) {
	if len(body) == 0 {
		return llm.ImageEditRequest{}, false, fmt.Errorf("empty request body")
	}
	// First line: must be `--<boundary>` (CRLF or LF terminated). The
	// caller decrypts the envelope, so body[0] is the start of the
	// multipart payload. RFC 2046 §5.1.1 puts the boundary as
	// `--<boundary>` at every part start, including the first.
	end := bytes.IndexByte(body, '\n')
	if end < 0 {
		return llm.ImageEditRequest{}, false, fmt.Errorf("body has no boundary line")
	}
	first := body[:end]
	first = bytes.TrimRight(first, "\r")
	if !bytes.HasPrefix(first, []byte("--")) {
		return llm.ImageEditRequest{}, false, fmt.Errorf("body does not start with multipart boundary")
	}
	boundary := string(bytes.TrimPrefix(first, []byte("--")))
	if boundary == "" {
		return llm.ImageEditRequest{}, false, fmt.Errorf("empty multipart boundary")
	}

	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	out := llm.ImageEditRequest{}
	var stream bool
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return llm.ImageEditRequest{}, false, fmt.Errorf("read multipart: %w", err)
		}
		name := part.FormName()
		switch name {
		case "image":
			data, err := io.ReadAll(part)
			if err != nil {
				return llm.ImageEditRequest{}, false, fmt.Errorf("read image part: %w", err)
			}
			out.Image = data
			out.ImageFilename = part.FileName()
		case "mask":
			data, err := io.ReadAll(part)
			if err != nil {
				return llm.ImageEditRequest{}, false, fmt.Errorf("read mask part: %w", err)
			}
			out.Mask = data
			out.MaskFilename = part.FileName()
		case "model", "prompt", "size", "quality", "negative_prompt", "output_format", "n", "seed", "stream":
			data, err := io.ReadAll(part)
			if err != nil {
				return llm.ImageEditRequest{}, false, fmt.Errorf("read %s field: %w", name, err)
			}
			v := string(data)
			switch name {
			case "stream":
				// Transport-only hint (OpenAI-compatible): serve the response
				// as a sealed SSE stream. Not forwarded to the provider.
				stream = v == "true" || v == "1"
			case "model":
				out.Model = v
			case "prompt":
				out.Prompt = v
			case "size":
				out.Size = v
			case "quality":
				out.Quality = v
			case "negative_prompt":
				out.NegPrompt = v
			case "output_format":
				out.OutputFormat = v
			case "n":
				if v != "" {
					parsed, err := strconv.Atoi(v)
					if err != nil {
						return llm.ImageEditRequest{}, false, fmt.Errorf("n: %w", err)
					}
					out.N = &parsed
				}
			case "seed":
				if v != "" {
					parsed, err := strconv.ParseInt(v, 10, 64)
					if err != nil {
						return llm.ImageEditRequest{}, false, fmt.Errorf("seed: %w", err)
					}
					out.Seed = &parsed
				}
			}
		default:
			// Forward-compat: ignore unknown form fields rather than
			// reject. OpenAI's edits route has accreted knobs over time
			// (style, response_format, user, ...) and we don't want a
			// future field to surface here as a hard failure when the
			// provider doesn't care about it.
			_, _ = io.Copy(io.Discard, part)
		}
		_ = part.Close()
	}
	if len(out.Image) == 0 {
		return llm.ImageEditRequest{}, false, fmt.Errorf("image part is required")
	}
	if out.Model == "" {
		return llm.ImageEditRequest{}, false, fmt.Errorf("model field is required")
	}
	if out.N != nil && *out.N < 1 {
		return llm.ImageEditRequest{}, false, fmt.Errorf("n must be >= 1, got %d", *out.N)
	}
	return out, stream, nil
}

// parseImageRequestBilling reads only the fields needed to compute
// billing — `model` (required) and `n` (defaults to 1). The image
// provider re-parses the body for the full request schema; we
// re-parse here so the receipt can be built without coupling the
// handler to a specific provider's request struct.
func parseImageRequestBilling(body []byte) (model string, n int, size, quality string, err error) {
	var raw struct {
		Model   string `json:"model"`
		N       *int   `json:"n,omitempty"`
		Size    string `json:"size,omitempty"`
		Quality string `json:"quality,omitempty"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return "", 0, "", "", fmt.Errorf("parse image request: %w", err)
	}
	if raw.Model == "" {
		return "", 0, "", "", fmt.Errorf("image request: model is required")
	}
	n = 1
	if raw.N != nil {
		n = *raw.N
	}
	if n < 1 {
		return "", 0, "", "", fmt.Errorf("image request: n must be >= 1, got %d", n)
	}
	return raw.Model, n, raw.Size, raw.Quality, nil
}

// advertisedModels returns the operator's offered model catalog —
// exactly the set the node will accept reserves for. This is the single
// source of truth shared by /v1/zs/details and /v1/models, so the
// advertised catalog can never drift from what reserves will admit.
//
// Eligibility (mirrors resolveReservePricing):
//
//   - Every id declared under cfg.Models — the operator's explicit "I
//     serve this" declaration. Whether the upstream's /v1/models lists
//     the id is informational: third-party OpenAI-compatible providers
//     frequently ship incomplete or stale discovery lists, so an
//     unlisted-but-declared model is treated as authoritative.
//   - When cfg.DefaultPricing is set, every id the upstream discovers —
//     they pick up the default rate.
//   - Minus whatever the provenance gate drops (passesProvenanceGate).
//
// Backend unreachable → empty set (matches handleReserve's 503).
// Metadata (context_window, max_output_tokens, modalities) hydrates from
// the upstream's discovery snapshot when present, and is overridden by
// non-zero/non-nil fields in cfg.Models[id].Context (the defense-in-
// depth ceiling). Rates are emitted verbatim, including 0 — a free
// model advertises a real $0 rate, not an absent one.
func (s *Server) advertisedModels(ctx context.Context) []inject.OperatorDetailsModel {
	cfg := s.cfg.Zs
	discovered, textAvailable := s.upstreamDiscovered(ctx)
	_, imageAvailable := s.imageUpstreamDiscovered(ctx)
	models := make([]inject.OperatorDetailsModel, 0)

	// Eligibility composes two independent backends:
	//   - text models  (no .Image block) gate on the text provider's
	//     HealthMonitor — textAvailable.
	//   - image models (.Image set) gate on the image provider's
	//     HealthMonitor — imageAvailable. When the image backend is
	//     reachable every operator-declared image model is advertised
	//     (the image provider's DiscoveredModels reflects exactly the
	//     operator-declared set — workflow templates determine model
	//     identity, not the upstream).
	seen := make(map[string]struct{})
	for id, m := range cfg.Models {
		if m.Image != nil {
			if imageAvailable {
				seen[id] = struct{}{}
			}
			continue
		}
		if textAvailable {
			seen[id] = struct{}{}
		}
	}
	if textAvailable && cfg.DefaultPricing != nil {
		for id := range discovered {
			seen[id] = struct{}{}
		}
	}

	// Provenance gate: resolveReservePricing applies the same predicate, so
	// a dropped model is refused at reserve as well as hidden here.
	for id := range seen {
		if !s.passesProvenanceGate(&cfg, discovered, id) {
			delete(seen, id)
			// A dropped DISCOVERED id (no config entry) is invisible to the
			// startup warnProvenanceGate, which sees only cfg.Models — so
			// surface it here, once per id. Configured ids are already named
			// at startup, so skip them to avoid a duplicate WARN.
			if _, configured := cfg.Models[id]; !configured {
				s.warnGateDroppedDiscovered(id)
			}
		}
	}

	for id := range seen {
		if !s.upstreamServes(discovered, id) {
			delete(seen, id)
		}
	}

	for id := range seen {
		e := inject.OperatorDetailsModel{ID: id, Retention: s.resolveRetention(id)}
		if d, ok := discovered[id]; ok {
			e.ContextWindow = d.ContextWindow
			e.MaxOutputTokens = d.MaxOutputTokens
			e.InputModalities = d.InputModalities
			e.OutputModalities = d.OutputModalities
			if d.Reasoning != nil {
				e.Reasoning = &inject.ModelReasoning{
					Supported:      d.Reasoning.Supported,
					AllowedEfforts: d.Reasoning.AllowedEfforts,
					DefaultEffort:  d.Reasoning.DefaultEffort,
				}
			}
			if d.ToolUse != nil {
				e.ToolUse = d.ToolUse
			}
		}
		if p, ok := cfg.ResolveModelPricing(id); ok {
			e.InputRateUSDPer1M = p.InputRate
			e.OutputRateUSDPer1M = p.OutputRate
			// Advertise the cache-read rate ONLY when it is a genuine
			// discount — strictly below the input rate (0 = free cached
			// reads, the maximum discount). An unset cache_read_rate
			// resolves to InputRate (no discount), which is left nil so the
			// field is elided and the client shows no cache-read line. A
			// fresh local per iteration keeps the pointer un-aliased.
			if p.CacheReadRate < p.InputRate {
				rate := p.CacheReadRate
				e.CacheReadRateUSDPer1M = &rate
			}
			// long_context (surcharge) tier: advertise the threshold + high rates
			// when the operator configured one (threshold_tokens > 0). The threshold
			// is the presence sentinel; the high input/output rates ride as *float64
			// (present even at 0) so a consumer keys tier presence off the threshold,
			// not off a rate. The high cache-read rate follows the SAME strict-<
			// only-when-discounted rule as the base cache-read above — emitted only
			// when it is a genuine discount below the HIGH input rate. Fresh locals
			// per iteration keep the pointers un-aliased.
			if p.LongContextThresholdTokens > 0 {
				e.LongContextThresholdTokens = p.LongContextThresholdTokens
				hiIn := p.LongContextInputRate
				hiOut := p.LongContextOutputRate
				e.LongContextInputRateUSDPer1M = &hiIn
				e.LongContextOutputRateUSDPer1M = &hiOut
				if p.LongContextCacheReadRate < p.LongContextInputRate {
					hiCache := p.LongContextCacheReadRate
					e.LongContextCacheReadRateUSDPer1M = &hiCache
				}
			}
		}
		if c, ok := cfg.ModelContextFor(id); ok {
			if c.ContextWindow > 0 {
				e.ContextWindow = c.ContextWindow
			}
			if c.MaxOutputTokens > 0 {
				e.MaxOutputTokens = c.MaxOutputTokens
			}
			if c.InputModalities != nil {
				e.InputModalities = c.InputModalities
			}
			if c.OutputModalities != nil {
				e.OutputModalities = c.OutputModalities
			}
			// Config wins over discovery: a declared reasoning/tool_use
			// replaces the discovered value wholesale (same as the
			// modality overrides above). Tags are the exception — config
			// tags are merged (union) with the HF-discovered cardData.tags
			// below, after e.Source is set, rather than replaced.
			if c.Reasoning != nil {
				e.Reasoning = &inject.ModelReasoning{
					Supported:      c.Reasoning.Supported,
					AllowedEfforts: c.Reasoning.AllowedEfforts,
					DefaultEffort:  c.Reasoning.DefaultEffort,
				}
			}
			if c.ToolUse != nil {
				e.ToolUse = c.ToolUse
			}
			if c.Tags != nil {
				e.Tags = c.Tags
			}
		}
		// Image models override modalities + advertise the per-surface microUSDC
		// rate regardless of any operator-declared context block. The Image block
		// is the authoritative source for image-gen metadata. InputModalities
		// upgrades to ["text","image"] when the operator has wired an edit
		// workflow (image_edit_rate set) — this is how clients learn the model
		// can serve /v1/images/edits alongside /v1/images/generations.
		if img, ok := cfg.ImageModelFor(id); ok {
			e.InputModalities = []string{"text"}
			if img.UsesEditRate() {
				e.InputModalities = []string{"text", "image"}
			}
			e.OutputModalities = []string{"image"}
			// Per-surface microUSDC rate + the price-independent eligibility
			// bools. ServesImageGen / ServesImageEdit are true whenever the route
			// is served, so a deliberately-free rate route (rate == 0, dropped by
			// omitempty) stays discoverable; the proxy sizes the reserve from the
			// rate.
			e.ImageRateMicroUSDC = img.RateMicroUSDC()
			e.ImageEditRateMicroUSDC = img.EditRateMicroUSDC()
			// Display-only companions to the per-1024²-standard rates above: the
			// price a caller who sends no size/quality actually pays (the rate
			// resolved through default_size/default_quality) and the ceiling
			// max_size/max_quality imposes. Both drop via omitempty when the
			// operator declares no such knobs — the rate is then the whole story.
			// Sizing still comes from the *Rate* base, so these change nothing
			// about reserves or price ordering.
			e.ImageDefaultMicroUSDC = img.DefaultCostMicroUSDC()
			e.ImageEditDefaultMicroUSDC = img.EditDefaultCostMicroUSDC()
			e.ImageCapMicroUSDC = img.CapMicroUSDC()
			e.ImageEditCapMicroUSDC = img.EditCapMicroUSDC()
			e.ServesImageGen = img.UsesRate()
			e.ServesImageEdit = img.UsesEditRate()
		}
		// Chat models that offer the hayai image tools advertise the
		// per-tool microUSDC cap on the SEPARATE ImageToolRateMicroUSDC /
		// ImageEditToolRateMicroUSDC discovery fields — the proxy sizes the
		// reserve from the client's tool_budgets using these. They must NOT
		// reuse the dedicated-route ImageRateMicroUSDC: that is the proxy's
		// "serves /v1/images/*" signal, and a chat model setting it would get
		// bare image-gen requests routed to it (which the node rejects, since
		// it's not an image-route model). This also leaves OutputModalities as
		// text — the image tool is an in-loop side effect, not the model's
		// declared output.
		if it, ok := cfg.ImageToolsFor(id); ok {
			// Per-tool cap = imageRate × Factor(max_size, max_quality);
			// proxy/client size the reserve as max_n × cap. The *Base* fields
			// carry the REPRESENTATIVE price — what an image the model doesn't
			// size actually costs, i.e. imageRate scaled to default_size /
			// default_quality (BaseMicroUSDC resolves them through the same
			// clamp the dispatch applies). A client shows that as the headline
			// and a base→cap range when the ceiling sits above the default.
			// With no default_* configured it is the per-1024²-standard rate,
			// and base == cap for the default 1024²/medium ceiling.
			if it.Generation.IsEnabled() {
				e.ImageToolRateMicroUSDC = it.Generation.CapMicroUSDC()
				e.ImageToolBaseMicroUSDC = it.Generation.BaseMicroUSDC()
			}
			if it.Edit.IsEnabled() {
				e.ImageEditToolRateMicroUSDC = it.Edit.CapMicroUSDC()
				e.ImageEditToolBaseMicroUSDC = it.Edit.BaseMicroUSDC()
			}
		}
		// Per-call tool pricing (SPEC.md "Per-call tool pricing"): advertise the
		// operator's per-call fees so the proxy/client can size a tool-carrying
		// reserve's max_price. The named rate map covers both vendor server-side
		// tools and priced zs_ built-ins; the vendor catch-all / cap / tokens-per-
		// call size the vendor headroom. Vendor sizing fields are advertised only
		// when vendor handling is active (an operator that opted out advertises
		// only its named zs_ rates). ResolveToolPricing returns a fresh map per
		// call, so assigning it here doesn't alias across models.
		{
			tp := s.cfg.ResolveToolPricing(id)
			if len(tp.RatesMicroUSDCPerCall) > 0 {
				e.ToolCallRatesMicroUSDC = tp.RatesMicroUSDCPerCall
			}
			if tp.VendorActive {
				if tp.HasVendorCatchAll {
					e.VendorToolCatchAllMicroUSDC = tp.VendorCatchAll
				}
				if tp.CallCap > 0 {
					e.VendorToolCallCap = uint64(tp.CallCap)
				}
				if tp.TokensPerCall > 0 {
					e.VendorToolTokensPerCall = uint64(tp.TokensPerCall)
				}
			}
		}
		// Lean coordinates (model_identity.md): runner-reported quant/params
		// with config winning. The richer HF-discovered family/variant ride the
		// ?expand=coordinates deep path, never this often-polled list, so the
		// bare catalog never pays HF egress.
		cc, hasCC := cfg.CoordinatesFor(id)
		e.Coordinates = leanCoordinates(cc, hasCC, discovered[id])
		// Source pointer (model_identity.md "Provenance gate"): the canonical
		// cross-operator identity key. Free, tiny, declared by the operator,
		// derived at load, or reported by the runner (no egress to compute), so
		// it rides the hot list — and it keys the deep-path HF coordinate
		// enrichment (hfRepoRef). Present for a frontier-whitelisted id only
		// when its weights are also public (config.applyFrontierHFSources — the
		// GLM/Kimi case, so a hosted spelling groups with a peer serving the
		// repo); absent for the closed-weights whitelist, and for
		// default_pricing ids on a runner that reports no source, which the
		// client buckets on the raw wire id instead.
		e.Source = s.resolveModelSource(&cfg, discovered, id)
		// Canonical cross-operator identity for the case Source cannot cover: a
		// CLOSED-weights frontier model (grok/gpt/claude/gemini) has no public HF
		// repo, so no Source, yet two operators may still spell its wire id
		// differently ("grok-4.5" vs "x-ai/grok-4.5"). The frontier whitelist is
		// its identity — surface that canonical so the client collapses the spellings
		// to one row. Emitted ONLY when Source is empty: for a sourced model the
		// canonical IS the Source repo (the
		// client already groups on Source), so it is not duplicated. Image-route
		// models are explicitly excluded even if their workflow happens to reuse a
		// frontier text id: the image route is gate-exempt and has no single model
		// identity. Non-frontier sourceless ids likewise leave the field empty.
		if _, imageRoute := cfg.ImageModelFor(id); e.Source == "" && !imageRoute {
			if canon, ok := provenance.Frontier(id); ok {
				e.CanonicalID = canon
			}
		}
		// Compact weights-integrity signal (model_digest.md): the cached
		// weights_digest + weights_unverifiable from the startup snapshot. These
		// ride the hot list because cross-operator mismatch detection needs
		// EVERY operator's digest at once — it cannot be a per-node lazy fetch;
		// the verbose unverifiable-reason rides the ?expand=digest deep path.
		// Snapshot read only (no I/O on this often-polled path); absent until
		// the background compute's first publish (the pre-feature state), and
		// for upstream-discovered ids with no config entry (read as "unknown").
		if wr, ok := s.weightsDigest(id); ok {
			e.WeightsDigest = wr.Digest
			e.WeightsUnverifiable = wr.unverifiable()
		}
		// Auto-expose the HF author's cardData.tags, merged (union) with any
		// operator-config tags — operators don't hand-maintain tags, config is
		// additive. Cache-only read: the served set is warmed in the background
		// (WarmHuggingFaceTags) so this never pays HF egress on the often-polled
		// lean path. mergeModelTags returns a FRESH slice, so e.Tags no longer
		// aliases the shared config backing array (see the deepEnrichModels
		// aliasing hazard). hfRepoRef needs e.Source/e.ID, so this runs last.
		e.Tags = mergeModelTags(e.Tags, s.cachedHFTags(&e))
		models = append(models, e)
	}
	return models
}

// resolveModelSource returns the canonical source pointer for a model —
// "hf:org/model[@revision]" — or "" when nothing knows one.
//
// Operator config wins, and the runner only fills the gap. Config covers three
// cases already settled at load: an explicit zs.models[id].source, the
// "hf:<id>" inferred for an id that is already org/model-shaped
// (config.inferModelSources), and the real repo attached to a
// frontier-whitelisted id whose weights are public (applyFrontierHFSources).
//
// The one exception is the INFERRED case, which loses to a runner that reports
// its own source (config.SourceIsInferred). That inference is syntactic — it
// reads a slash in the wire id as an HF org/repo boundary — and a runtime whose
// ids carry a slash of their own breaks the assumption: Kronk's
// "<file stem>/<profile>" extension ids would infer "hf:<file stem>/<profile>",
// a well-formed ref naming a repo that does not exist. That is worse than no
// source at all, because it passes the gate (fails OPEN) and then buckets the
// model away from every peer serving the same weights. A runner-derived ref is
// read off the operator's own on-disk layout, so it is the better answer. A
// source the operator WROTE still wins outright — the two disagreeing is the
// operator saying the layout is not the identity.
//
// The discovery fallback exists for runtimes that serve bare file stems and
// know which artifact they came from — Kronk reconstructs the HF ref from its
// models-directory layout. Without it those ids carry no checkable identity,
// so the gate below would drop every model unless the operator hand-wrote a
// source for each one, and a default_pricing id could never carry one at all.
//
// This is the single resolution point for BOTH the gate and the advertised
// value, deliberately: if the gate admitted a model on a source the details
// payload then omitted, peers would bucket it on its raw wire id and lose the
// cross-operator grouping the gate just verified.
//
// Trust is unchanged by the fallback. A source is operator-ATTESTED, never
// proven (see internal/provenance's trust ceiling) — a runner-derived ref is
// attested by the operator's own on-disk layout, the same tier as the operator
// typing it into YAML. The providers that report nothing leave it "".
func (s *Server) resolveModelSource(cfg *config.HayaiConfig, discovered map[string]llm.DiscoveredModel, id string) string {
	src, declared := cfg.SourceFor(id)
	if declared && !cfg.SourceIsInferred(id) {
		return src
	}
	if runner := discovered[id].Source; runner != "" {
		return runner
	}
	return src
}

// passesProvenanceGate reports whether id may be offered under the hard
// identity gate: a model with neither a well-formed source nor a
// frontier-whitelist match resolves to no canonical cross-operator name, so it
// is neither advertised (advertisedModels) nor reservable
// (resolveReservePricing). Both call sites go through this one predicate
// because the advertised catalog is the payer's only view of what a reserve
// will admit — a model hidden from it but still reservable is a gated model
// that anyone who knows the wire id can buy anyway.
//
// discovered supplies the runner-reported source that resolveModelSource falls
// back to; nil is fine and means "config sources only". Deterministic and no
// network — the discovery snapshot is read by the caller.
//
// Image-route models are EXEMPT: a ComfyUI workflow has no single HF repo
// (it's a checkpoint + LoRAs + VAE + custom nodes, often from Civitai) and
// isn't a frontier text LLM, so neither identity path can apply. Their
// identity is the declared image backend/workflow; a source stays optional
// (declare an hf: one only to enable cross-operator grouping / HF
// coordinates). This mirrors the digest track's image_model=unverifiable
// posture (config.WeightsReasonImageModel). Keyed on m.Image != nil — the same
// structural test advertisedModels' eligibility loop uses; default_pricing ids
// are never in cfg.Models, so they stay gated.
//
// A config built without Load (test fixtures) leaves the gate off; see
// config.ProvenanceConfig.RequireProvenance.
func (s *Server) passesProvenanceGate(cfg *config.HayaiConfig, discovered map[string]llm.DiscoveredModel, id string) bool {
	if !cfg.Provenance.RequireProvenance() {
		return true
	}
	if m, ok := cfg.Models[id]; ok && m.Image != nil {
		return true
	}
	_, ok := provenance.Gate(id, s.resolveModelSource(cfg, discovered, id))
	return ok
}

// upstreamServes is false for a text model the upstream's discovery leaves
// out, when that discovery is the node's own appraisal rather than the
// upstream's word (config.Config.TextDiscoveryIsAuthoritative). Elsewhere a
// declared model is offered whatever the upstream lists, since many upstreams
// list incompletely; here a model missing from discovery has no appraised
// enclave, and every request for it would be refused.
func (s *Server) upstreamServes(discovered map[string]llm.DiscoveredModel, id string) bool {
	if !s.cfg.TextDiscoveryIsAuthoritative() {
		return true
	}
	if m, ok := s.cfg.Zs.Models[id]; ok && m.Image != nil {
		return true
	}
	_, ok := discovered[id]
	return ok
}

// warnGateDroppedDiscovered emits a one-shot WARN (deduped per id for the
// process lifetime via s.provenanceWarned) when the hard provenance gate drops
// an upstream-DISCOVERED model — one surfaced only through default_pricing, so
// it has no zs.models entry to declare a source and is not
// frontier-whitelisted. Without this the drop is invisible: the startup
// warnProvenanceGate names only *configured* ids, and the discovered set is
// known only at runtime. Called from the per-request advertisedModels hot path,
// so it stays cheap — a sync.Map probe, and the WARN itself fires at most once
// per id.
func (s *Server) warnGateDroppedDiscovered(id string) {
	if _, loaded := s.provenanceWarned.LoadOrStore(id, struct{}{}); loaded {
		return
	}
	s.log.Warn("the model identity gate dropped an upstream-discovered model with no checkable identity (not frontier-whitelisted; default_pricing ids carry no source) — it will NOT be advertised or reservable. Declare a zs.models entry with source: \"hf:org/model\" for it.",
		slog.String("model", id))
}

// leanCoordinates assembles the hot-list ModelCoordinates from runner-
// discovered quant/params (LM Studio) overlaid by operator config (config
// wins, discovery fills gaps — same precedence as Reasoning/ToolUse). Returns
// nil when neither side declared anything, so the field stays absent. The
// richer HF-discovered family/variant are filled only on the
// ?expand=coordinates deep path (enrichCoordinatesDeep), never here — keeping
// the often-polled bare list free of network egress.
func leanCoordinates(cc config.CoordinatesConfig, hasCfg bool, d llm.DiscoveredModel) *inject.ModelCoordinates {
	c := inject.ModelCoordinates{Quantization: d.Quantization, Parameters: d.Parameters}
	if hasCfg {
		if cc.Family != "" {
			c.Family = cc.Family
		}
		if cc.Parameters != 0 {
			c.Parameters = cc.Parameters
		}
		if cc.ActiveParameters != 0 {
			c.ActiveParameters = cc.ActiveParameters
		}
		if cc.Quantization != "" {
			c.Quantization = cc.Quantization
		}
		if cc.Variant != "" {
			c.Variant = cc.Variant
		}
	}
	if c == (inject.ModelCoordinates{}) {
		return nil
	}
	return &c
}

// modelsOwnedBy is the `owned_by` on every /v1/models entry — this node
// speaks for exactly one operator's catalog.
const modelsOwnedBy = "operator"

// handleListModels answers GET /v1/models.
//
// The entry shape is inject.OpenAIModel, the same builder the proxy serves, so
// the two surfaces decode with one client struct. It is OpenAI's four official
// fields (which carry no context window, pricing, or capability signal) plus
// the OpenRouter-shaped fields any client reading past `id` actually parses.
//
// Every value comes from the SAME advertisedModels entry /v1/zs/details is
// built from, so the two endpoints cannot disagree about a term both carry.
// They do not carry the same SET of terms: `pricing` describes the token side
// only, so the long-context tier and the per-image / per-tool-call rates appear
// on /v1/zs/details alone, and a model whose cost those fields dominate
// publishes no `pricing` here at all (prototools' pricedOffThisShape).
//
// Unlike the proxy's cross-operator aggregate these are this operator's exact
// figures — but they are still the advertising surface: the authoritative
// per-request price is the microUSDC this node signs into the reserve ticket.
func (s *Server) handleListModels(w http.ResponseWriter, r *http.Request) {
	// /v1/models is synthesized from the operator's advertised catalog,
	// not the upstream's /v1/models. Two reasons: (1) the upstream's
	// list may include models the operator doesn't want to expose, and
	// (2) the upstream's list may omit models the operator does serve
	// (some third-party OpenAI-compatible providers ship incomplete
	// catalogs). zs.models is the operator's authoritative
	// declaration, and the catalog returned here matches exactly what
	// reserves will admit. GET endpoints are always plaintext per §5.1.
	advertised := s.advertisedModels(r.Context())
	out := inject.NewOpenAIModelList(len(advertised))
	for _, m := range advertised {
		out.Data = append(out.Data, inject.OpenAIModelFromDetails(m, modelsOwnedBy, s.createdAt))
	}
	body, err := json.Marshal(out)
	if err != nil {
		s.log.Error("marshal models list", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "marshal_failed", "failed to marshal models list")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *Server) handleGetModel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_model_id", "model id is required")
		return
	}
	for _, m := range s.advertisedModels(r.Context()) {
		if m.ID != id {
			continue
		}
		body, err := json.Marshal(inject.OpenAIModelFromDetails(m, modelsOwnedBy, s.createdAt))
		if err != nil {
			s.log.Error("marshal model entry", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "marshal_failed", "failed to marshal model entry")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
		return
	}
	writeOpenAIError(w, http.StatusNotFound, "invalid_request_error", "model_not_found",
		"this operator does not serve model "+id)
}

// handleStreamable is the shared path for POST /v1/chat/completions and POST
// /v1/responses. It unwraps the envelope (when present), peeks the plaintext
// body for stream=true, calls the appropriate provider method, and writes
// the response in the matching shape (plaintext or sealed).
func (s *Server) handleStreamable(w http.ResponseWriter, r *http.Request, kind streamKind) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxInferenceBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "body_too_large",
				"request body exceeds the maximum allowed size")
			return
		}
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body", "failed to read request body")
		return
	}
	_ = r.Body.Close()

	rc, err := s.unwrapRequest(r, rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_envelope", err.Error())
		return
	}
	rc.timer = cryptoTimerFrom(r.Context())

	// Ticket-gated admission (§3a). Every envelope must carry a live,
	// unconsumed ticket_id. Consume marks the ticket used so a replay with
	// the same sealed request fails closed.
	if rc.ticketID == "" {
		writeOpenAIError(w, http.StatusPaymentRequired, "invalid_request_error", "ticket_required",
			"requests require a ticket_id obtained from /v1/zs/reserve")
		return
	}
	// Verify the envelope's admission tag and reply-to BEFORE consuming the
	// ticket: a forged tag must not burn the slot, or a mempool-race attacker who
	// observed ticket_id in a public open() could cheaply lock out the
	// legit proxy. Peek returns K_response without marking the entry
	// consumed; Consume runs only once both checks pass.
	// Graceful drain: past the ticket grace window we admit nothing further and
	// only finish what is already running. Checked before Peek so a refused
	// request never touches the ticket's state.
	if s.refuseIfDrained(w) {
		return
	}
	peeked, err := s.tickets.Peek(rc.ticketID)
	if err != nil {
		s.log.Warn("ticket peek failed", slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		writeTicketRefusal(w, err)
		return
	}
	if s.refuseEnvelope(w, rc, peeked) {
		return
	}
	admitted, err := s.tickets.Consume(rc.ticketID)
	if err != nil {
		s.writeConsumeRefusal(w, rc, err)
		return
	}
	rc.admitted = admitted
	// Release on every exit path — success, error, or panic (caught in
	// middleware) — so the slot never leaks. Registered IMMEDIATELY after a
	// successful Consume, before any other call: a consumed-but-never-released
	// slot counts as in-flight inference forever (InFlightConsumed), which would
	// hang every future graceful drain for the full drain_timeout. The two image
	// handlers already register it here for the same reason.
	defer s.tickets.Release(rc.ticketID)
	// Seed the per-request image-tool budgets from the admitted
	// ticket so the Responses tool loop can debit them as the
	// zs_image_generation / zs_image_edit tools produce images.
	// uint64 → int: budgets are tiny (proxy clamps max_n), so the
	// conversion can't realistically overflow; clamp defensively anyway.
	rc.imageBudgetRemaining = clampBudgetToInt(admitted.ImageToolBudget)
	rc.imageEditBudgetRemaining = clampBudgetToInt(admitted.ImageEditBudget)
	// Resolve the per-call tool-pricing for this model once, up front: it drives
	// both the vendor server-side tool sanitize/cap below and the fee surcharge
	// at receipt time.
	rc.toolPricing = s.cfg.ResolveToolPricing(modelOf(rc))

	// On-chain payment verification. Resolves the envelope's app-call
	// txid via algod.PendingTransactionInformation, runs
	// proto/escrow.VerifyOpenAppCall, and populates rc.payerAddr from
	// the app call's payerAddr ABI arg — NOT its Sender, which is the
	// operator's own signing key and says nothing about who paid — and
	// that in turn activates the
	// safety_identifier injection below. The payment sibling is not
	// re-verified; the contract's TEAL has already gated it as part of
	// mempool admission. When EscrowAppID == 0 the call short-circuits
	// to a no-op (ticket-only admission).
	if err := s.verifyPaymentGroup(r.Context(), rc); err != nil {
		s.writePaymentRefusal(w, rc, err)
		return
	}
	s.recordPaidOpen(rc) // penalty box: on-chain open proven ⇒ credit the paying payer

	// Bind the served model to the paid-for one. Everything below prices and
	// gates off the TICKET's model (rates, input ceiling, tool pricing, the
	// modality/reasoning gates) while the body reaches the upstream verbatim,
	// so without this a caller could reserve a cheap model and run an expensive
	// one. Measured on the pre-mutation body — no mutator writes "model", but
	// keeping it above them holds that true by construction.
	//
	// Post-Consume on purpose: the caller holds K_response, so this is a
	// misdeclaring payer rather than an attacker, and their escrow is already
	// open. Rejecting with a zero-cost receipt settles it at zero; refusing
	// pre-Consume would strand the escrow until refund_inactive.
	if err := verifyRequestModel(rc.body, rc.admitted.Model); err != nil {
		s.log.Warn("request model does not match the reserved model",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		s.rejectAdmitted(w, r.Context(), rc, kind, "model_mismatch", err.Error())
		return
	}

	// Realistic-reserve enforcement (SPEC §3a). Measure the decrypted body
	// (the exact bytes the caller sized input_count from, BEFORE any node-side
	// injection) against the reserved input_count. Rejects — before any
	// upstream work — a plain request that under-declared input_count, or a
	// previous_response_id chain that didn't reserve worst-case. In monitor
	// mode (zs.reserve.enforce_input_budget=false) it only meters. The tool
	// loop's per-iteration growth is checked separately inside the loops.
	// Measure with the bound version the CALLER sized input_count with, not
	// with this build's newest. v2 is tighter than v1 on prose, tool schemas and
	// images but deliberately larger on base64/hex/emoji/embedded JSON, so
	// measuring a v1 caller's body with v2 would reject a correctly-sized
	// request purely because the node upgraded. Absent/0 ⇒ v1.
	rc.preMutationBound = tokenize.InputTokenBoundVersion(rc.body, rc.admitted.InputBoundVersion)
	rc.hasResponseChain = tokenize.BodyHasPreviousResponseID(rc.body)
	if reject, code, message := s.checkInitialInputBudget(r.Context(), rc); reject {
		s.rejectAdmitted(w, r.Context(), rc, kind, code, message)
		return
	}

	// Inject OpenAI safety_identifier if the operator opted in
	// (zs.inject_safety_identifier, default off), we have a verified
	// payer, and the client hasn't already supplied one. The identifier is
	// keyed by an operator-scoped secret (s.safetyIDKey); an empty key means
	// the feature is off or key derivation failed, so we inject nothing rather
	// than fall back to a fleet-global hash.
	// inject.InjectSafetyIdentifier preserves client-supplied values.
	// Failure to inject should not fail the request — log and forward the
	// body unchanged.
	if s.cfg.Zs.InjectSafetyIdentifier && rc.payerAddr != "" && len(s.safetyIDKey) > 0 {
		id := inject.SafetyIdentifierFor(s.safetyIDKey, rc.payerAddr)
		augmented, err := inject.InjectSafetyIdentifier(rc.body, id)
		if err != nil {
			s.log.Warn("safety_identifier injection failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			rc.body = augmented
		}
	}

	// Default `store` to false when the client omitted it; preserve
	// any explicit caller value (true or false). Caller-controlled
	// per SPEC.md "Upstream retention". Belt-and-suspenders for the
	// proxy's call site so a direct-to-node client gets the same
	// default behavior.
	//
	// EXCEPT under tee.dataflow=attested_passthrough, where the
	// override is unconditional: the operator owns the upstream
	// account, so a caller-set `store: true` is the one channel that
	// hands them the prompts back with every attestation claim still
	// true. config.Config.ForcesStoreFalse has the full reasoning and
	// the cost this buys (`previous_response_id` is unavailable
	// there).
	storeFn := inject.DefaultStoreFalse
	if s.cfg.ForcesStoreFalse() {
		storeFn = inject.ForceStoreFalse
	}
	if augmented, err := storeFn(rc.body); err != nil {
		s.log.Warn("store default injection failed; forwarding body unchanged", slog.Any("err", err))
	} else {
		rc.body = augmented
	}

	// Strip zs_*_call marker items from inbound input[]. The node
	// emits these markers in its responses so the client trace records
	// that a server-side tool ran; if the client replays its
	// conversation history on the next turn, those opaque markers must
	// NOT reach the upstream provider — providers reject unknown
	// item types or surface them in follow-up output. Idempotent and
	// no-op when the body has no markers. Responses API only —
	// /v1/chat/completions has no `input[]` field for markers to live in.
	if kind == streamResponses {
		rc.body = prototools.StripBuiltinCallMarkers(rc.body)

		// Repair replayed reasoning items for upstreams that bind their
		// encrypted-reasoning blob to the surrounding item. Codex replays
		// the item it was given without `status` and with a null
		// `content`, which xAI refuses outright ("Could not decode the
		// compaction blob") — killing the second turn of every
		// tool-calling conversation. Idempotent, and a no-op on bodies
		// with no blob-carrying reasoning item, so it costs a parse on
		// the turns it isn't needed. Must stay after payment
		// verification, like every mutator above: the admission tag and
		// body_hash are computed on the un-mutated body.
		if s.cfg.LLM.OpenAI.RequiresReasoningItemNormalization() {
			rc.body = inject.NormalizeReasoningItems(rc.body)
		}
	}

	wantsStream := streamableRequest(rc.body)

	// For streaming chat-completions, force stream_options.include_usage=true
	// so upstream returns an authoritative usage chunk. The Responses API
	// already surfaces usage in its terminal response.completed SSE event and
	// does not use stream_options. Unconditional: a completed stream that
	// reported no usage would settle for zero (the estimated-usage fallback in
	// emitStreamReceipt catches the residual case), and the startup usage probe
	// already refuses to boot against a backend that rejects the field — so
	// there is no operator knob here. Fail-open on helper error: losing
	// visibility into real token counts is better than failing the request.
	if wantsStream && kind == streamChat {
		augmented, injected, err := inject.InjectStreamOptionsIncludeUsage(rc.body)
		if err != nil {
			s.log.Warn("stream_options.include_usage injection failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			rc.body = augmented
			rc.usageFrameInjected = injected
		}
	}

	// Built-in tools rewrite: replace {"type":"zs_*"} entries in
	// tools[] with an OpenAI function tool so the LLM can call them.
	// The rewriter shape depends on the endpoint — Chat Completions
	// nests function fields under a `function` key, Responses hoists
	// them to the top level. When no hayai tools appear in tools[], the
	// rewriter is a byte-for-byte no-op and the existing single-shot
	// code path runs unchanged.
	registryLen := 0
	if s.tools != nil {
		registryLen = s.tools.Len()
	}
	enabled := s.cfg.Zs.BuiltinTools.IsEnabled()
	gateOpen := s.tools != nil && enabled && registryLen > 0
	if gateOpen {
		// A model the operator/runner marked tool_use:false can't fire any
		// built-in tool (they're all dispatched to the upstream as function-
		// call tools), so strip every zs_* entry rather than offer it: the
		// bare opt-in shape would otherwise reach the upstream as an unknown
		// tool type, and an incapable model handed tool defs only wastes input
		// tokens / risks a strict-upstream 422. tool_use is tri-state — only an
		// explicit false suppresses (unknown/true keep offering, since tool
		// calling is the norm). Mirrors client/'s modelSupportsTools gate as
		// node-side defense-in-depth for callers (ui/tui via the proxy, or a
		// non-compliant client) that opt in against such a model; the
		// dropUnofferableImageTools + rewrite below then no-op on the strip.
		// A request forwarded at the context ceiling is stripped too, so it
		// cannot open a tool round its reserve does not cover.
		if !s.modelSupportsTools(r.Context(), modelOf(rc)) || !s.offersBuiltinToolsAtCeiling(rc) {
			rc.body = stripBuiltinTools(rc.body)
		}
		// Don't offer the model an image tool this request can't fulfill —
		// zero per-request budget, or a chat model not bound to the tool.
		// Otherwise the model calls it, the tool loop refuses the call
		// (budget-exhausted / "does not offer tool"), and a ReAct-prone model
		// can spin that refusal into garbage client-visible output. Mirrors
		// client/'s offerGenTool gate as node-side defense-in-depth.
		offerGen, offerEdit := s.imageToolOffers(rc)
		rc.body = dropUnofferableImageTools(rc.body, offerGen, offerEdit)

		defs := s.tools.Defs()
		var names map[string]prototools.BuiltinToolType
		var err error
		switch kind {
		case streamChat:
			rc.body, names, err = prototools.RewriteBuiltinToolsChat(rc.body, defs)
		case streamResponses:
			rc.body, names, err = prototools.RewriteBuiltinToolsResponses(rc.body, defs)
		}
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "unknown_builtin_tool", err.Error())
			return
		}
		rc.hayaiNames = names
	}
	rewriteNames := make([]string, 0, len(rc.hayaiNames))
	for n := range rc.hayaiNames {
		rewriteNames = append(rewriteNames, n)
	}
	// Debug, and deliberately WITHOUT a body-derived field. This used to carry
	// body_mentions_zs = bytes.Contains(rc.body, `"zs_`), which is a one-bit oracle
	// on prompt content emitted at Info on every request — against the node's
	// non-retention invariant in spirit, even though it is only a boolean. It was
	// also misleading in practice: any caller whose prompt happens to quote a zs_*
	// identifier (a user pasting this repo's own source) set it, so it read as a
	// tool-opt-in anomaly when nothing was wrong. rewritten_names is the real
	// signal and is caller configuration, not content.
	s.log.Debug("builtin tools rewrite",
		slog.String("kind", kindLabel(kind)),
		slog.Bool("gate_open", gateOpen),
		slog.Bool("enabled", enabled),
		slog.Int("registry_len", registryLen),
		slog.Any("rewritten_names", rewriteNames),
	)

	// Vendor server-side tool pricing (SPEC.md "Per-call tool pricing"): strip
	// any BILLABLE vendor server-side tool (web_search, x_search,
	// code_interpreter, ...) the operator hasn't priced — default-deny so the
	// operator is never billed for a tool it didn't reserve for — and inject the
	// vendor's per-request cap knob (max_tool_calls / max_turns) on the ones it
	// did, so the vendor can't run more calls than the reserve covered. Node zs_
	// tools (now rewritten to function tools), client function tools, and hosted
	// types no vendor bills per call (MCP connectors, freeform custom,
	// local_shell, apply_patch, computer_use) are left untouched and never
	// metered. Runs independently of the zs_ registry gate, and after the rewrite
	// so a rewritten zs_ tool is a plain function tool the classifier ignores.
	// This mutates the post-verification body, like the injections above — the
	// AAD / body_hash were computed on the un-mutated body, so it's safely past
	// them.
	if rc.toolPricing.VendorActive {
		sanitized, stripped, err := inject.SanitizeToolPricing(rc.body, rc.toolPricing.VendorRate, inject.SanitizeOpts{
			Dialect:              rc.toolPricing.Dialect,
			IsChat:               kind == streamChat,
			AllowChatServerTools: rc.toolPricing.AllowChatServerTools,
			CallCap:              rc.toolPricing.CallCap,
		})
		if err != nil {
			s.log.Warn("vendor tool sanitize failed; forwarding body unchanged", slog.Any("err", err))
		} else {
			rc.body = sanitized
			s.warnStrippedVendorTools(modelOf(rc), stripped)
		}
	}

	// While inference runs, the watchdog cancels ctx with errOpenUnconfirmed
	// if the payer's open() drops from the pool, so neither path finishes
	// and signs a receipt the operator can never settle.
	//
	// The payer rides the same context to the provider: an attested upstream
	// scopes its per-payer state by it (tinfoil/v3's cache namespace), and
	// every round of the tool loop shares that scope.
	ctx := s.startOpenWatchdog(llm.WithPayerScope(r.Context(), rc.payerAddr), rc)
	defer rc.haltOpenWatch()
	if wantsStream {
		s.runStream(w, ctx, rc, kind)
		return
	}
	s.runNonStream(w, ctx, rc, kind)
}

// unwrapRequest decrypts the inbound hayai envelope and returns the plaintext
// body plus the reply-to recipient and txID for sealing the response.
// Non-envelope POSTs (Content-Type != application/vnd.zs+json) are rejected
// unconditionally — there is no plaintext path on prompt-carrying endpoints.
func (s *Server) unwrapRequest(r *http.Request, rawBody []byte) (*requestContext, error) {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, wire.EncryptedContentType) {
		return nil, &unsupportedMediaTypeError{got: ct}
	}

	if s.ephemeral == nil {
		return nil, errUnavailable("node ephemeral sealing key not available")
	}
	t0 := time.Now()
	// Mandatory forward secrecy: decrypt only with the in-memory ephemeral
	// identity set (current, then previous-in-overlap). There is no long-lived
	// anchor fallback — the node holds no persistent age key. The manager holds
	// its lock across the age-open so a concurrent rotation can't zero a key
	// mid-decrypt (see ephemeralManager.DecryptRequest).
	dec, err := s.ephemeral.DecryptRequest(rawBody)
	cryptoTimerFrom(r.Context()).recordDecrypt(time.Since(t0))
	if err != nil {
		return nil, err
	}
	rc := newRequestContext(dec.Body, dec.ReplyToRecipient, dec.AlgorandTxID, dec.TicketID, dec.AdmissionTag)
	rc.openGroup = dec.OpenGroup
	return rc, nil
}

type unsupportedMediaTypeError struct{ got string }

func (e *unsupportedMediaTypeError) Error() string {
	return "requests must use Content-Type: " + wire.EncryptedContentType + " (got " + e.got + ")"
}

type errUnavailable string

func (e errUnavailable) Error() string { return string(e) }

// runNonStream calls the provider and writes a buffered response — plaintext
// JSON or a sealed ResponseEnvelope depending on the inbound form. When
// hayaiNames is non-empty (built-in tool in tools[]), the chat→tool→chat
// loop runs transparently before returning; the client sees only the final
// iteration's body with usage rewritten to the aggregate.
// providerCallClamped runs the non-streaming provider call for a plain (non-
// tool-loop) request, wrapping it in the same per-prompt image-cap backstop the
// tool loops use. It proactively clamps to the operator-declared
// context.max_input_images (if any), and on a vision upstream's "At most N
// image(s)…" 400 (vLLM limit_mm_per_prompt) it learns N, clamps to it, and
// retries once. kind selects the endpoint (Chat messages[] vs Responses input[])
// and the clamp shape. Backstop parity with runToolLoopChatNonStream /
// runToolLoopResponsesNonStream for the no-builtin-tools path.
func (s *Server) providerCallClamped(ctx context.Context, rc *requestContext, kind streamKind) ([]byte, error) {
	call := func(b []byte) ([]byte, error) {
		if kind == streamResponses {
			return s.provider.Response(ctx, b)
		}
		return s.provider.ChatCompletion(ctx, b)
	}
	body := rc.body
	maxInImg := s.maxInputImagesFor(modelOf(rc))
	if maxInImg > 0 {
		if clamped, _, cerr := clampInputImages(kind, body, maxInImg); cerr == nil {
			body = clamped
		}
	}
	resp, err := call(body)
	if err != nil {
		if limit, lok := imageLimitFromErr(err); lok {
			if clamped, dropped, cerr := clampInputImages(kind, body, limit); cerr == nil && dropped > 0 {
				s.log.LogAttrs(ctx, slog.LevelInfo, "auto-clamped input images after upstream limit; retrying",
					slog.Int("limit", limit), slog.Int("dropped", dropped),
					slog.String("model", modelOf(rc)), slog.String("ticket_id", rc.ticketID))
				return call(clamped)
			}
		}
	}
	return resp, err
}

func (s *Server) runNonStream(w http.ResponseWriter, ctx context.Context, rc *requestContext, kind streamKind) {
	var (
		respBytes  []byte
		err        error
		aggIn      uint64
		aggOut     uint64
		aggregated bool
	)
	switch {
	case len(rc.hayaiNames) > 0 && kind == streamChat:
		respBytes, aggIn, aggOut, err = s.runToolLoopChatNonStream(ctx, rc)
		aggregated = true
	case len(rc.hayaiNames) > 0 && kind == streamResponses:
		respBytes, aggIn, aggOut, err = s.runToolLoopResponsesNonStream(ctx, rc)
		aggregated = true
	case kind == streamChat:
		respBytes, err = s.providerCallClamped(ctx, rc, kind)
	case kind == streamResponses:
		respBytes, err = s.providerCallClamped(ctx, rc, kind)
	}
	if s.refuseIfOpenUnconfirmed(ctx, w, rc) {
		return
	}
	if err != nil {
		// Node-side policy refusal (e.g. the xAI zero-data-retention gate):
		// the upstream call succeeded but we decline to serve the result.
		// Synthesize a clean sealed error from the refusal's own fields
		// (never forward the refused body) with a zero-cost receipt so the
		// proxy drives escrow.settle(0). Must precede the UpstreamError check
		// (distinct type).
		if refusal, ok := errors.AsType[*llm.ProviderRefusalError](err); ok {
			s.log.Warn("refusing upstream response (policy)",
				slog.String("code", refusal.Code), slog.Int("status", refusal.Status))
			body := marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
			s.maybeAttachReceipt(ctx, w, rc, zeroCostInputs(body))
			s.writeBufferedResponse(w, rc, body, refusal.Status)
			return
		}
		// The tool loop's budget-forced final round returned unparsed
		// tool-call markup instead of an answer. Give it its own code rather
		// than the generic provider_error below: the cause is the serving
		// runtime's missing tool-call parser, and an operator reading
		// provider_overloaded would chase the wrong thing. Zero-cost, matching
		// the streaming twin's haltLoop terminal.
		if errors.Is(err, ErrToolLoopLeakSuppressed) {
			body := marshalOpenAIError("server_error", "tool_call_markup_leak",
				"the model returned unparsed tool-call markup instead of a final answer after the reserved input budget was reached; nothing was charged")
			s.maybeAttachReceipt(ctx, w, rc, zeroCostInputs(body))
			s.writeBufferedResponse(w, rc, body, http.StatusBadGateway)
			return
		}
		// Upstream returned a structured non-2xx (e.g. a prompt too long
		// for the runtime's window). Log + bump a metric so operators can
		// see the rejection rate, and pass through the upstream's HTTP
		// status instead of pinning 502. The proxy preserves the status verbatim
		// (proto/go/zs/dispatch.go::buildNonStreamResponder) so the TUI's openai-go
		// client surfaces the error normally.
		if uerr, ok := errors.AsType[*llm.UpstreamError](err); ok {
			s.logUpstreamRejection(rc, uerr, kindLabel(kind))
			if llm.IsRetryableStatus(uerr.Status) {
				// Transient overload (429/502/503/504) the provider's bounded
				// retry couldn't ride out. The upstream's own body carries a
				// vendor code the client can't map (z.ai's "1305", etc.), so
				// synthesize a clean provider_overloaded body instead of
				// forwarding verbatim. The receipt's body_hash is computed over
				// these synthesized bytes (not the upstream body), keeping the
				// proxy's end-to-end hash check consistent — see node/AGENTS.md.
				body := marshalOpenAIError("server_error", clientOverloadedCode, uerr.Message)
				s.maybeAttachReceipt(ctx, w, rc, zeroCostInputs(body))
				s.writeBufferedResponse(w, rc, body, uerr.Status)
				return
			}
			// Any other structured error: forward the upstream body
			// byte-identical so the client sees the real OpenAI error shape.
			// Two exceptions are synthesized instead, with body_hash over the
			// synthesized bytes as above. A too-long prompt gets the one code
			// the client recovers on, whatever shape the runtime used. And the
			// non-streaming tool loops return no bytes on a provider error, so
			// forwarding would seal an empty body. Either way, a rejection after
			// completed tool rounds bills those rounds (nonStreamFailureInputs).
			if isContextLengthRejection(uerr) || len(respBytes) == 0 {
				body := synthesizedUpstreamError(uerr)
				s.maybeAttachReceipt(ctx, w, rc, nonStreamFailureInputs(err, body))
				s.writeBufferedResponse(w, rc, body, uerr.Status)
				return
			}
			s.maybeAttachReceipt(ctx, w, rc, nonStreamFailureInputs(err, respBytes))
			s.writeBufferedResponse(w, rc, respBytes, uerr.Status)
			return
		}
		s.log.Error("provider non-stream failed", slog.String("err_category", errCategory(err)))
		// Surface as an OpenAI-shaped error. Wrap it in the envelope if
		// the caller sent one, so the proxy can still unseal the error.
		respBytes = marshalOpenAIError("server_error", "provider_error", err.Error())
		// Inference failed post-admission → zero-cost receipt so the
		// proxy can drive escrow.settle(amount_charged=0) without
		// waiting for refund_inactive. body_hash must reflect the
		// actual sealed body the proxy will receive — otherwise the
		// proxy classifies the receipt as a body_hash violation and
		// fires Protest, freezing the ticket.
		s.maybeAttachReceipt(ctx, w, rc, zeroCostInputs(respBytes))
		s.writeBufferedResponse(w, rc, respBytes, http.StatusBadGateway)
		return
	}
	// Happy path: compute the receipt from upstream usage + body bytes.
	// Headers must be set before writeBufferedResponse calls WriteHeader,
	// so attach here.
	if rc.admitted != nil {
		// Capture the full usage object (incl. prompt_tokens_details.cached_tokens)
		// so the observe-phase log surfaces the cached count; billing still reads
		// only PromptTokens/CompletionTokens. The aggregated (chat tool-loop) path
		// has no per-iteration cached breakdown, so cached logs as 0 there.
		var usage chatUsage
		if aggregated {
			// The tool loop rewrote the body's usage to the cross-iteration
			// aggregate (incl. cached) via Set{Chat,Responses}Usage; recover the
			// cached split from the body since the aggIn/aggOut return values
			// don't carry it.
			usage = chatUsage{PromptTokens: aggIn, CompletionTokens: aggOut, TotalTokens: aggIn + aggOut}
			if c := cachedFromAggregateBody(respBytes, kind); c > 0 {
				usage.PromptTokensDetails = &promptTokensDetails{CachedTokens: c}
			}
		} else {
			// Pick the extractor by endpoint shape: a /v1/responses body spells
			// its counts input_tokens / output_tokens, which chatUsage has no
			// tags for, so the chat extractor would return a zeroed usage and
			// settle real work at zero. Same split as cachedFromAggregateBody.
			//
			// This covers translated backends too, not just native ones: the
			// responses→chat translator emits the Responses usage spelling on
			// the way back out (see responsestochat.ChatToResponse), so the body
			// reaching here is Responses-shaped either way.
			if kind == streamResponses {
				usage, _ = extractResponsesNonStreamChatUsage(respBytes)
			} else {
				usage, _ = extractUsageFromNonStream(respBytes)
			}
			// Meter vendor server-side tool calls from this single upstream
			// response (usage counts + output[] items). The aggregated tool-loop
			// path meters per-iteration inside the loop instead, so only the
			// single-shot branch meters here — no double count.
			s.meterVendorToolCalls(rc, respBytes)
		}
		s.logUsage(rc, usage, "non_stream usage")
		in := receiptInputs{
			InputTokens:       usage.PromptTokens,
			CachedInputTokens: min(usage.CachedTokens(), usage.PromptTokens),
			OutputTokens:      usage.CompletionTokens,
			ReasoningTokens:   usage.ReasoningTokens(),
			BodyHash:          wire.BodyHashOfBody(respBytes),
		}
		s.applyToolBilling(&in, rc)
		s.maybeAttachReceipt(ctx, w, rc, in)
	}
	s.writeBufferedResponse(w, rc, respBytes, http.StatusOK)
}

// cachedFromAggregateBody reads the cached-read count the non-stream tool loop
// wrote into the aggregate usage object via Set{Chat,Responses}Usage. The body
// is chat- or responses-shaped per kind, so read the matching usage shape.
func cachedFromAggregateBody(body []byte, kind streamKind) uint64 {
	if kind == streamResponses {
		if u, ok := extractResponsesNonStreamUsage(body); ok {
			return u.CachedTokens()
		}
		return 0
	}
	if u, ok := extractUsageFromNonStream(body); ok {
		return u.CachedTokens()
	}
	return 0
}

// applyToolBilling layers a request's additive per-call charges onto a token
// receipt: the rate-basis image-tool microUSDC (produced images tagged as the
// aux Images metric) AND the per-call tool fees (vendor server-side tools + node
// zs_ built-ins, SPEC.md "Per-call tool pricing"), both riding ExtraMicroUSDC on
// top of the chat-token charge. It is called ONLY on the success receipt paths —
// never on the zeroCostInputs failure paths — so a failed inference bills $0
// even when tools already accrued fees before the failure (the tool fees are NOT
// added inside buildReceipt, which every failure path also reaches). No-op when
// nothing additive fired.
func (s *Server) applyToolBilling(in *receiptInputs, rc *requestContext) {
	toolFee := s.toolFeeMicroUSDC(rc)
	if rc.imageMicroUSDC == 0 && rc.imageRateImages == 0 && toolFee == 0 {
		return
	}
	extra := rc.imageMicroUSDC
	if toolFee > ^uint64(0)-extra {
		extra = ^uint64(0) // clamped to BaseMax downstream in buildReceipt
	} else {
		extra += toolFee
	}
	in.ExtraMicroUSDC = extra
	// Only tag the aux Images metric when images actually rode this receipt; a
	// tool-fee-only receipt has no image modality.
	if rc.imageRateImages > 0 {
		in.AuxOutputUsageType = ticket.UsageTypeImages
		in.AuxOutputCount = uint64(rc.imageRateImages)
	}
}

// receiptInputs groups the values runNonStream / runStream / the image
// handlers pass into maybeAttachReceipt (and through to buildReceipt). Keeps
// the signature tidy and makes zero-cost vs real cases symmetric.
type receiptInputs struct {
	InputTokens uint64
	// CachedInputTokens is the cached-read subset of InputTokens (the prompt
	// tokens an upstream served from a prefix/prompt cache — usage.CachedTokens()).
	// buildReceipt bills it at the ticket's discounted CacheReadRate and clamps
	// it to InputTokens. 0 when the upstream reports no cached count.
	CachedInputTokens uint64
	OutputTokens      uint64
	// ReasoningTokens is the thinking subset already folded into OutputTokens
	// (usage.ReasoningTokens()). It is NOT billed separately — normalizeOutput
	// Tokens has already made OutputTokens the one authoritative count. It is
	// carried only so buildReceipt can tell a provider that streamed its
	// thinking from one that billed for thinking it never sent, which decides
	// whether the measured decode window covers the tokens it divides.
	ReasoningTokens uint64
	BodyHash        [32]byte
	// AmountMicroUSDC (when HasAmount) replaces the token-rate chargeFor with a
	// pre-computed microUSDC charge (still clamped down to BaseMax). Set by the
	// dedicated-route image billing (imageprice.CostMicroUSDC) so the image
	// charge is expressed directly in microUSDC rather than as a token count.
	AmountMicroUSDC uint64
	HasAmount       bool
	// ExtraMicroUSDC is an additive image charge layered ON TOP of the
	// token-rate chargeFor result (NOT a full override like HasAmount). Set by
	// the /v1/responses tool loop for rate-basis image tools: the chat tokens
	// bill via output_rate, the produced images via this microUSDC. Clamped with
	// the total to BaseMax.
	ExtraMicroUSDC uint64
	// Usage-type tags for the v2 receipt. Zero value (UsageTypeNone) is
	// treated as the token default by buildReceipt — except InputUsageType
	// when HasAmount (image gen has no token input, so None is intended).
	InputUsageType     ticket.UsageType
	OutputUsageType    ticket.UsageType
	AuxOutputUsageType ticket.UsageType
	AuxOutputCount     uint64
}

// zeroCostInputs builds a receiptInputs with zero token counts (so
// chargeFor short-circuits to AmountCharged=0) and a body_hash over
// the actual response bytes. The hash must reflect what the proxy
// will see post-decrypt — passing an empty/nil body would make the
// proxy compute a different hash from the receipt's, classify the
// mismatch as a body_hash violation, and fire Protest.
func zeroCostInputs(body []byte) receiptInputs {
	return receiptInputs{BodyHash: wire.BodyHashOfBody(body)}
}

// maybeAttachReceipt builds + signs + attaches a receipt when
// rc.admitted is non-nil. Failure to build or sign is logged but
// never fails the response — the proxy gets a response without a
// receipt, which surfaces as a missing-receipt 402 on the proxy side
// rather than a corrupted request here.
func (s *Server) maybeAttachReceipt(ctx context.Context, w http.ResponseWriter, rc *requestContext, in receiptInputs) {
	if rc.admitted == nil {
		return
	}
	// The durable post-generation work — receipt sign, settle-group compose,
	// ledger write — must survive a client disconnect that lands between the
	// upstream response arriving and the response bytes leaving this process,
	// otherwise the operator forfeits a payout for work already done.
	// persistContext detaches (bounded) only when ctx is already cancelled; the
	// happy path keeps the request's own context. It wraps buildReceipt too so
	// a remote signer can't be aborted mid-sign by the disconnect.
	persistCtx, cancel := persistContext(ctx)
	defer cancel()
	receipt, err := s.buildReceipt(persistCtx, rc, in)
	if err != nil {
		s.log.Warn("build receipt failed; response proceeds without a receipt",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		return
	}
	s.attachReceiptHeader(w.Header(), rc, receipt)
	// Best-effort atomic-settle group (X-Zs-Settle-Group). The proxy uses
	// it for atomic settle with payer ALGO net = 0; falls back to the
	// standalone-ack path when the header is absent. Skip it on a client
	// disconnect — the proxy is gone, so the algod round-trip is pure waste
	// (mirrors emitStreamReceipt).
	if ctx.Err() == nil {
		s.attachSettleGroupHeader(persistCtx, w.Header(), rc, receipt)
	}
	// Durable ledger write *before* the response bytes leave this
	// process. A crash between here and the driver's next tick
	// leaves the entry in `served` — the driver recovers on
	// restart. A crash before this line skips settlement entirely;
	// the contract's refund_inactive backstop still protects the
	// payer but the operator forfeits that payout.
	s.markServed(persistCtx, rc, receipt)
}

// newSealer returns the request's ResponseSealer, building it on first call.
// When the ticket-gated admission path (§3a) is engaged, the sealer uses the
// pre-committed K from the ticket — that's the key the proxy will verify
// against the ticket's commit_k. Otherwise the sealer generates a fresh key.
//
// One sealer per request, memoized: the streaming paths own an SSE frame
// counter on it, and the non-stream path seals its receipt / settle-group
// headers through the same sealer before writeBufferedResponse seals the body.
func (s *Server) newSealer(rc *requestContext) (*wire.ResponseSealer, error) {
	if rc.sealer != nil {
		return rc.sealer, nil
	}
	var (
		sealer *wire.ResponseSealer
		err    error
	)
	if rc.admitted != nil {
		sealer, err = wire.NewResponseSealerWithKey(rc.replyTo, rc.txID, rc.ticketID, rc.admitted.Key)
	} else {
		sealer, err = wire.NewResponseSealer(rc.replyTo, rc.txID, rc.ticketID)
	}
	if err != nil {
		return nil, err
	}
	rc.sealer = sealer
	return sealer, nil
}

// writeBufferedResponse seals body into a hayai ResponseEnvelope and writes
// it back with X-Zs-Response-Key. All requests are encrypted.
func (s *Server) writeBufferedResponse(w http.ResponseWriter, rc *requestContext, body []byte, status int) {
	sealer, err := s.newSealer(rc)
	if err != nil {
		// Falling back to plaintext would leak — serve 502 plaintext error.
		s.log.Error("new response sealer failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "seal_failed", "failed to initialize response sealer")
		return
	}
	t0 := time.Now()
	envelopeJSON, err := sealer.SealBody(body)
	rc.timer.recordEncrypt(time.Since(t0))
	if err != nil {
		s.log.Error("seal body failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "seal_failed", "failed to seal response body")
		return
	}
	// The headers go out with the body, never ahead of it: both payer SDKs
	// read a buffered body under their stream idle bound's between-bytes
	// budget (60 s by default), so flushing headers before a long generation
	// would get the answer cut after it was paid for.
	w.Header().Set("Content-Type", wire.EncryptedContentType)
	w.Header().Set(wire.ResponseKeyHeader, sealer.WrappedKeyHeader())
	w.WriteHeader(status)
	_, _ = w.Write(envelopeJSON)
}

// runStream calls the provider's streaming method and pipes each upstream
// frame to the client, sealed with the per-response hayai sealer. When the
// request contains hayai built-in tools, the tool-aware variant runs the
// chat→tool→chat loop invisibly and live-flips to passthrough on the first
// content frame of the final iteration.
func (s *Server) runStream(w http.ResponseWriter, ctx context.Context, rc *requestContext, kind streamKind) {
	if len(rc.hayaiNames) > 0 {
		s.runStreamWithTools(w, ctx, rc, kind)
		return
	}
	sealer, err := s.newSealer(rc)
	if err != nil {
		s.log.Error("new response sealer failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusBadGateway, "server_error", "seal_failed", "failed to initialize response sealer")
		return
	}

	sse, err := newSSEWriter(w, sealer, rc.timer)
	if err != nil {
		s.log.Error("sse writer init failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "sse_init", err.Error())
		return
	}
	sse.writeHeaders()
	// Keep the stream from going byte-silent during a long prefill (headers are
	// already flushed above) so an intermediary idle timeout can't reset it.
	defer sse.startHeartbeat(ctx, s.cfg.Server.SSEKeepAliveInterval)()

	// Receipt accumulators. When this request was admitted via
	// a ticket, the handler collects plaintext frame payloads (for
	// body_hash) and the authoritative usage chunk (for amount_charged)
	// as frames flow past, then emits a sealed zs-receipt frame just
	// before the stream terminates. `sawDone` tracks whether the
	// provider itself emitted a `[DONE]` sentinel (chat-completions
	// convention); `receiptEmitted` guards against double-emission when
	// both a `response.completed` and a `[DONE]` would otherwise each
	// trigger the receipt path.
	var (
		receiptFrames [][]byte
		receiptUsage  chatUsage
		sawDone       bool
		// sawResponsesTerminator flips when the upstream emits any of
		// response.completed / response.failed / response.incomplete —
		// the three terminal events for /v1/responses. If postStream
		// returns nil without one of these, the upstream truncated
		// mid-stream (LMStudio runtime context overflow during
		// generation is the canonical case): the TUI's openai-go SDK
		// just sees the connection close, renders nothing, and the
		// user has no idea the request failed. We emit a synthetic
		// typed error event in that case.
		sawResponsesTerminator bool
		receiptEmitted         bool
		// upstreamTruncated flips when the stream ended with NO terminal event
		// (no [DONE] / response.completed) — an operator-side failure (the
		// runtime's real context window is smaller than advertised). Declared
		// here so emitReceiptOnce can tell a clean completion from a truncation
		// and refund the latter in full rather than billing the partial output.
		upstreamTruncated bool
		// started flips on the first emit() call — i.e. once the provider has
		// begun writing frames to the SSE. It gates the pre-frame image-clamp
		// retry below: an "At most N image(s)…" 400 arrives before any frame, so
		// started stays false and re-running the stream is side-effect-free.
		started bool
	)
	collectReceiptFrame := func(frame []byte) {
		if rc.admitted == nil {
			return
		}
		// Copy — the caller may reuse the backing array between frames.
		buf := make([]byte, len(frame))
		copy(buf, frame)
		receiptFrames = append(receiptFrames, buf)
	}
	emitReceiptOnce := func() {
		if receiptEmitted || rc.admitted == nil {
			return
		}
		// A CLEANLY-completed stream that served bytes but never carried a usage
		// chunk (a strict/older backend, or a provider whose usage shape we
		// don't parse) must NOT settle for zero — that is billing valid work for
		// free. resolveStreamUsage substitutes the produced-output estimate
		// (fallbackUsage, clamped to the reserved ceiling) in that case; a
		// genuinely output-free completion still bills zero. Two exclusions keep
		// this from billing a FAILURE: an upstream truncation (no terminal event
		// — an operator-side context-window failure) refunds in full, so the
		// estimate is applied only when !upstreamTruncated; and a client
		// disconnect never reaches here (it surfaces as context.Canceled and
		// bills via the provErr branch below).
		if !upstreamTruncated {
			receiptUsage = s.resolveStreamUsage(rc, receiptUsage, "stream_completed_without_usage", false)
		}
		s.emitStreamReceipt(ctx, sse, rc, receiptFrames, receiptUsage)
		receiptEmitted = true
	}

	emit := func(frame []byte) error {
		// The provider has begun streaming — a pre-frame 400 (image-cap
		// rejection) can no longer occur, so disarm the clamp retry.
		started = true
		// Stamp TTFT on the first real-output frame (no-op after the first,
		// and on terminal / usage / [DONE] frames that aren't output), and the
		// decode-window start on the first frame of any kind. This closure IS
		// the provider callback on the plain path — there is no hold/replay
		// here — so it is the same upstream seam the tool loop stamps at (see
		// markUpstreamFrame). Keep the two together if either path grows one.
		rc.markFirstToken(frame, kind)
		rc.markUpstreamFrame(frame, kind)
		// Count output frames for the no-usage fallback estimate. Cheap
		// substring check; only matters if this stream later ends without an
		// authoritative usage chunk (see fallbackUsage). Synthetic error
		// frames are collected directly in the error branches, not through
		// emit(), so they never inflate this count.
		if rc.admitted != nil && isOutputFrameCheap(frame, kind) {
			rc.outputFramesSeen++
		}
		// [DONE] sentinel must pass through in plaintext (§5.3). The
		// receipt frame (when we have one to send) goes out right
		// before [DONE] so a client that stops reading at [DONE] has
		// already observed the receipt.
		if isDoneFrame(frame) {
			sawDone = true
			emitReceiptOnce()
			return sse.writeDone()
		}
		// Chat-completions streams carry their authoritative usage in a
		// terminal chunk — either a standalone chunk with empty `choices`
		// (OpenAI) or the final content chunk with a populated `usage` +
		// `finish_reason` (GLM/z.ai). Always capture it when admitted —
		// billing a real amount matters more than stream-shape purity, and
		// leaving it uncaptured when the client set `include_usage`
		// themselves would silently produce a zero-cost receipt on a paid
		// request. Drop the frame only when the *node* injected the flag AND
		// it's the standalone usage-only chunk; if the client asked for it,
		// or it's a combined content+usage chunk, forward it unchanged so the
		// client-visible stream stays intact. Pre-filter on a cheap substring
		// so normal content frames skip the JSON unmarshal.
		if kind == streamChat && bytes.Contains(frame, usageFieldNeedle) {
			if usage, choicesEmpty, ok := extractUsageChunk(frame); ok {
				s.logStreamUsage(rc, usage, kind)
				receiptUsage = usage
				// Vendor server-side tool calls ride the same terminal usage chunk
				// on structured-usage dialects (xAI). Meter before a possible
				// early return so the frame's tool counts aren't lost.
				s.meterVendorToolCalls(rc, frame)
				if choicesEmpty && rc.usageFrameInjected {
					return nil
				}
			}
		}
		// OpenAI's /v1/responses API surfaces usage natively inside the
		// terminal `response.completed` event — no stream_options
		// injection is needed and no `[DONE]` is emitted (the client
		// treats `response.completed` as end-of-stream). Capture usage
		// for accounting but forward the frame unchanged; the client
		// expects to see it. Same cheap substring pre-filter keeps the
		// unmarshal off the hot path.
		if kind == streamResponses && bytes.Contains(frame, responseCompletedNeedle) {
			sawResponsesTerminator = true
			if usage, ok := extractResponsesUsage(frame); ok {
				s.logStreamUsage(rc, usage, kind)
				receiptUsage = usage
			}
			// Vendor server-side tool calls: the terminal response.completed event
			// carries structured usage (xAI server_side_tool_usage_details) for the
			// whole request, so metering it once bills them. (OpenAI-style
			// output-item counting is captured on the non-stream path.)
			s.meterVendorToolCalls(rc, frame)
		}
		// response.failed and response.incomplete are the other two
		// terminal events for /v1/responses. They're upstream-signaled
		// failures (context_length_exceeded, content_filter, etc.) and
		// the TUI already renders them via printStreamResponse's
		// "error" case — but they ARE upstream rejections, so log +
		// bump the metric so operators see the rate without having to
		// scrape client-side telemetry. Also extract usage: a request
		// that hit max_output_tokens (response.incomplete) or got
		// part-way through before failing did real compute that the
		// operator should be billed for. Refunding it would be
		// generous to the wrong party.
		if kind == streamResponses && (bytes.Contains(frame, responseFailedNeedle) || bytes.Contains(frame, responseIncompleteNeedle)) {
			sawResponsesTerminator = true
			s.logUpstreamStreamFailure(rc, frame)
			if usage, ok := extractResponsesUsage(frame); ok {
				s.logStreamUsage(rc, usage, kind)
				receiptUsage = usage
			}
			// Vendor server-side tool calls the model made before hitting the token
			// cap (response.incomplete) or failing part-way (response.failed) were
			// still executed and billed to the operator by the upstream — meter them
			// so the fee is billed on the same compute-was-done rationale as the
			// token usage captured just above. The terminal frame carries the
			// request's structured usage (xAI) or output[] under `response`.
			s.meterVendorToolCalls(rc, frame)
		}
		collectReceiptFrame(frame)
		return sse.writeFrame(frame)
	}

	// Proactively clamp the client body to the model's declared per-prompt image
	// cap (context.max_input_images; 0 = uncapped) before streaming, mirroring
	// the non-stream path — a request already over the cap would 400 before any
	// frame. rc.body stays the un-mutated admission body; the provider gets the
	// clamped copy.
	body := rc.body
	if maxInImg := s.maxInputImagesFor(modelOf(rc)); maxInImg > 0 {
		if clamped, _, cerr := clampInputImages(kind, body, maxInImg); cerr == nil {
			body = clamped
		}
	}
	streamCall := func(b []byte) error {
		if kind == streamResponses {
			return s.provider.ResponseStream(ctx, b, emit)
		}
		return s.provider.ChatCompletionStream(ctx, b, emit)
	}
	provErr := streamCall(body)
	if provErr != nil && !started {
		// Zero-config image-cap backstop: a vision upstream's "At most N image(s)…"
		// 400 is a pre-response rejection that arrives before emit runs (started is
		// false), so nothing was written to the SSE and re-running is side-effect-
		// free. Learn N, clamp, and redo the stream once. This is a SINGLE retry,
		// like providerCallClamped on the non-stream path — a plain stream is
		// single-shot, so (unlike the tool-loop backstop) it does not loop or carry
		// maxInImg forward; the dropped>0 guard is just belt-and-suspenders.
		if limit, lok := imageLimitFromErr(provErr); lok {
			if clamped, dropped, cerr := clampInputImages(kind, body, limit); cerr == nil && dropped > 0 {
				s.log.LogAttrs(ctx, slog.LevelInfo, "auto-clamped input images after upstream limit; retrying",
					slog.Int("limit", limit), slog.Int("dropped", dropped),
					slog.String("model", modelOf(rc)), slog.String("ticket_id", rc.ticketID))
				body = clamped
				provErr = streamCall(body)
			}
		}
	}
	if provErr != nil {
		// Watchdog-cancellation case: payer's open() left this algod's
		// pool unconfirmed. There is no ticket box to settle a receipt
		// against; should the open confirm elsewhere after all,
		// refund_inactive returns the payer's funds. Emit a sealed
		// payment_verification_failed instead of the generic
		// provider_error path.
		if s.handleOpenUnconfirmedIfTriggered(ctx, sse, rc) {
			return
		}
		// Node-side policy refusal (xAI ZDR gate): fires pre-emit, so no
		// content frame exists yet. Seal a clean error frame from the
		// refusal's fields + a zero-cost receipt before [DONE]. Must precede
		// the UpstreamError check (distinct type).
		if refusal, ok := errors.AsType[*llm.ProviderRefusalError](provErr); ok {
			s.log.Warn("refusing upstream stream (policy)",
				slog.String("code", refusal.Code), slog.Int("status", refusal.Status))
			var errFrame []byte
			switch kind {
			case streamResponses:
				errFrame = marshalResponsesErrorEvent(refusal.Code, refusal.Message)
			default:
				errFrame = marshalOpenAIError(refusal.Type, refusal.Code, refusal.Message)
			}
			collectReceiptFrame(errFrame)
			_ = sse.writeFrame(errFrame)
			if rc.admitted != nil && !receiptEmitted {
				s.emitStreamReceipt(ctx, sse, rc, receiptFrames, chatUsage{})
				receiptEmitted = true
			}
			_ = sse.writeDone()
			return
		}
		// Upstream LLM rejected the stream (most commonly a
		// context_length_exceeded the operator's advertised window
		// didn't catch). Reshape into the wire-correct error event
		// for the endpoint — the openai-go SDK on the TUI side won't
		// classify a bare `{"error":{...}}` body as a Responses
		// stream event, so without this the user sees nothing.
		if uerr, ok := errors.AsType[*llm.UpstreamError](provErr); ok {
			s.logUpstreamRejection(rc, uerr, kindLabel(kind))
			var errFrame []byte
			switch kind {
			case streamResponses:
				errFrame = marshalResponsesErrorEvent(clientErrorCode(uerr), uerr.Message)
			default:
				typ, code := clientErrorTypeCode(uerr)
				errFrame = marshalOpenAIError(typ, code, uerr.Message)
			}
			// Collect before write so the receipt's body_hash covers
			// every plaintext the proxy will see — including any real
			// content frames upstream may have streamed before erroring
			// (already in receiptFrames via emit()) and this synthetic
			// error frame. Passing nil here used to produce a receipt
			// with body_hash=SHA256("") that the proxy classified as a
			// body_hash violation, firing Protest on every post-admit
			// provider failure. Mirrors the upstreamTruncated branch
			// below and the tool-loop's provider-error branch.
			collectReceiptFrame(errFrame)
			_ = sse.writeFrame(errFrame)
			if rc.admitted != nil && !receiptEmitted {
				// A structured upstream rejection is an operator-side failure
				// (provider 4xx/5xx, content_length_exceeded, …): zero-cost,
				// refund in full. Distinct from a client disconnect, which the
				// generic provErr branch below bills for the work done.
				s.emitStreamReceipt(ctx, sse, rc, receiptFrames, chatUsage{})
				receiptEmitted = true
			}
			_ = sse.writeDone()
			return
		}
		s.logProviderStreamFailure(ctx, provErr, streamPathPlain)
		// Emit a mid-stream OpenAI error frame and terminate. Sealed if
		// we're in encrypted mode (§10). Post-admit failure → zero-cost
		// receipt so the proxy drives escrow.settle(0) rather than
		// waiting for refund_inactive.
		// Shape MUST match the endpoint: a chat-style `{"error":{...}}`
		// chunk reaches the openai-go Responses SDK as an unclassified
		// frame and the TUI renders nothing — the user sees the stream
		// silently end. marshalResponsesErrorEvent emits the
		// {"type":"error", ...} discriminator the Responses event
		// union dispatches on.
		var errFrame []byte
		switch kind {
		case streamResponses:
			errFrame = marshalResponsesErrorEvent("provider_error", provErr.Error())
		default:
			errFrame = marshalOpenAIError("server_error", "provider_error", provErr.Error())
		}
		// Same body_hash invariant as the UpstreamError branch above:
		// the error frame is sealed and put on the wire, so it MUST
		// participate in the receipt's body_hash — otherwise the proxy
		// recomputes a different hash from its accumulated frames and
		// fires Protest.
		collectReceiptFrame(errFrame)
		_ = sse.writeFrame(errFrame)
		if rc.admitted != nil && !receiptEmitted {
			// On a client disconnect (cancelled ctx / context.Canceled) after
			// the node already streamed real output, bill the work done so the
			// operator collects via settleLapsed. Anything else here carries no
			// upstream status — a transport failure, a dead pump — so
			// billStreamFailure reads it as operator-side and keeps the
			// zero-cost refund; passing chatUsage{} means even its billing
			// branches have nothing to charge, so this path cannot bill a
			// frame-count estimate for a provider failure. emitStreamReceipt
			// persists the ledger write on a detached context so the disconnect
			// can't abort it.
			usage := s.billStreamFailure(ctx, rc, provErr, chatUsage{})
			s.emitStreamReceipt(ctx, sse, rc, receiptFrames, usage)
			receiptEmitted = true
		}
		_ = sse.writeDone()
		return
	}

	// Upstream stream ended with no terminal event. This is the
	// "context overflow during generation" case: LM Studio (and other
	// local runtimes) often just close the connection when the
	// generation slot fills, with no error_event / [DONE] / response.
	// completed / response.failed. The TUI sees the SSE stream end
	// silently and renders nothing — the user has no idea the request
	// failed. Emit a synthetic typed error event so the TUI's existing
	// error rendering kicks in, and bump the metric so operators see
	// the rate. Do this BEFORE emitReceiptOnce so the synthetic error
	// participates in the body_hash like any other emitted frame.
	switch kind {
	case streamChat:
		upstreamTruncated = !sawDone
	case streamResponses:
		upstreamTruncated = !sawResponsesTerminator
	}
	if upstreamTruncated {
		s.logUpstreamTruncation(rc, kind)
		var errFrame []byte
		switch kind {
		case streamResponses:
			errFrame = marshalResponsesErrorEvent("upstream_truncated",
				"upstream LLM stream ended without a terminal event — most often the runtime's actual context window is smaller than this operator advertises")
		default:
			errFrame = marshalOpenAIError("server_error", "upstream_truncated",
				"upstream LLM stream ended without a terminal event — most often the runtime's actual context window is smaller than this operator advertises")
		}
		collectReceiptFrame(errFrame)
		_ = sse.writeFrame(errFrame)
	}
	// Happy path terminator. For /v1/chat/completions the provider
	// normally emits `[DONE]` itself and the receipt has already been
	// sealed + flushed from inside emit. For /v1/responses the stream
	// ends on `response.completed` with no sentinel — the receipt hasn't
	// been sent yet, so seal it now. Emitting `[DONE]` for chat clients
	// that didn't get one upstream keeps SDKs that block on the
	// sentinel from hanging; Responses clients don't expect one and an
	// injected sentinel would change the observable stream shape.
	emitReceiptOnce()
	if !sawDone && kind == streamChat {
		_ = sse.writeDone()
	}
}

// emitStreamReceipt builds, signs, and writes the final zs-receipt
// SSE frame for a ticket-admitted streaming response. Called from
// inside emit() just before the [DONE] sentinel, or from an error
// path with the truthful frame slice and zero usage to drive a
// refund-in-full settle (zero tokens → AmountCharged=0 via
// chargeFor). The frames argument MUST contain every plaintext frame
// the node has already written to the wire so far in this stream;
// the receipt's body_hash is computed over them and compared by the
// proxy against its independently-accumulated content. A mismatch
// (e.g. passing nil while frames were emitted) is classified as a
// body_hash violation and fires Protest, freezing the ticket.
// Failures are logged but never fail the response — the proxy sees a
// missing receipt instead of a corrupted stream.
func (s *Server) emitStreamReceipt(ctx context.Context, sse *sseWriter, rc *requestContext, frames [][]byte, usage chatUsage) {
	// The durable post-generation work — receipt sign, settle-group compose,
	// ledger MarkServed — must complete even when ctx has already been
	// cancelled by a client disconnect, or the ticket never enters the ledger,
	// the operator never posts a first-half claim, and the contract refunds the
	// payer via refundInactive instead of paying the operator via settleLapsed.
	// persistContext detaches (bounded) only when ctx is already done, so the
	// happy path is unchanged. The receipt-frame write below still no-ops on
	// the dead client socket — that's fine, the ledger row is the durable record.
	persistCtx, cancel := persistContext(ctx)
	defer cancel()
	bodyHash := wire.BodyHashFromFrames(frames)
	in := receiptInputs{
		InputTokens:       usage.PromptTokens,
		CachedInputTokens: min(usage.CachedTokens(), usage.PromptTokens),
		OutputTokens:      usage.CompletionTokens,
		ReasoningTokens:   usage.ReasoningTokens(),
		BodyHash:          bodyHash,
	}
	s.applyToolBilling(&in, rc)
	receipt, err := s.buildReceipt(persistCtx, rc, in)
	if err != nil {
		s.log.Warn("build stream receipt failed; stream terminates without a receipt",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		return
	}
	payload, err := json.Marshal(receipt)
	if err != nil {
		s.log.Warn("marshal stream receipt failed",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
		return
	}
	// Best-effort atomic-settle group, mirrored from the
	// non-streaming X-Zs-Settle-Group path. For streams it goes
	// out as a sealed `zs-settle-group` SSE frame *before* the
	// receipt frame so the proxy has the bytes cached when it
	// processes the receipt and calls AckSettle. Falls back to the
	// standalone path if any step here fails.
	//
	// Skip it entirely on a client disconnect: the proxy that would consume
	// the group is exactly what went away, so the algod round-trip (and the
	// dead-socket SSE frame) are pure waste — and doing it under
	// receiptPersistTimeout would hold the handler + the per-operator inflight
	// ticket slot long enough for a disconnect flood to starve the per-model
	// cap. markServed below is the durable record settleLapsed relies on.
	if ctx.Err() == nil {
		s.emitStreamSettleGroup(persistCtx, sse, rc, receipt)
	}
	// Durable ledger write happens regardless of whether the
	// receipt frame reaches the proxy — the contract accepts the
	// operator's Settle even if the payer never calls AckSettle
	// (settleLapsed takes over at the deadline). Same rationale as
	// maybeAttachReceipt. Uses persistCtx so a client disconnect
	// (cancelled ctx) can't abort the write — that's exactly the case
	// where settleLapsed must take over.
	//
	// It goes BEFORE the receipt frame: a 9.12 payer posts its settle ack
	// as soon as it has verified the receipt, and handleSettleAck checks
	// the ack against this row. Written after, a fast ack can find no row,
	// and a refused ack is final.
	s.markServed(persistCtx, rc, receipt)
	if err := sse.writeReceiptFrame(payload); err != nil {
		s.log.Warn("write stream receipt frame failed",
			slog.String("ticket_id", rc.ticketID),
			slog.Any("err", err))
	}
}

// emitStreamSettleGroup composes the atomic settle group at request-end
// and writes it to the SSE stream as a `zs-settle-group` frame.
// Soft-failure: any error logs at warn and the stream proceeds without
// the frame; the proxy falls back to its standalone-ack path. On the Solana
// rail the frame carries the ticket's open_seq, as attachSettleGroupHeader's
// header does.
func (s *Server) emitStreamSettleGroup(ctx context.Context, sse *sseWriter, rc *requestContext, r *ticket.UsageReceipt) {
	if s.solana != nil {
		if slot, ok := s.solanaSettleSlot(ctx, rc); ok {
			if err := sse.writeSettleGroupFrame(slot); err != nil {
				s.log.Warn("settle slot stream: write frame failed", slog.Any("err", err))
			}
		}
		return
	}
	if s.escrow == nil || rc.admitted == nil || rc.payerAddr == "" {
		return
	}
	ticketIDRaw, err := decodeTicketIDBase64(rc.ticketID)
	if err != nil {
		s.log.Warn("settle-group stream: decode ticket id failed", slog.Any("err", err))
		return
	}
	digest := ticket.ReceiptSigDigest(r)
	group, err := s.escrow.ComposeSettleGroup(ctx, escrow.SettleArgs{
		TicketIDRaw:        ticketIDRaw,
		AmountCharged:      r.AmountCharged,
		MaxPrice:           rc.admitted.MaxPrice,
		ReceiptDigest:      digest,
		TtftMs:             r.TtftMs,
		DecodeMs:           r.DecodeMs,
		InputCount:         r.ActualInputCount,
		OutputCount:        r.ActualOutputCount,
		OutputUsageType:    uint64(r.OutputUsageType),
		AuxOutputUsageType: uint64(r.AuxOutputUsageType),
		AuxOutputCount:     r.AuxOutputCount,
		PayerAddr:          rc.payerAddr,
		GrantID:            rc.admitted.Grant.id,
		OperatorOwnerAddr:  s.cfg.Zs.OwnerAddr,
		OperatorID:         s.cfg.Zs.OperatorID,
		NodeID:             s.cfg.Zs.NodeID,
		GapOpUps:           s.settleDay.GapOpUps(time.Now()),
	}, algo.SignWithAccountForATC(s.keystore, s.cfg.Zs.SigningAddr), s.cfg.Zs.SigningAddr)
	if err != nil {
		s.log.Warn("settle-group stream: compose failed",
			slog.String("ticket_id", rc.ticketID), slog.Any("err", err))
		return
	}
	enc, err := escrow.EncodeSettleGroup(group)
	if err != nil {
		s.log.Warn("settle-group stream: encode failed", slog.Any("err", err))
		return
	}
	// Stash gtxn[0] txid for markServed (mirrors attachSettleGroupHeader
	// on the non-streaming path). markServed runs after the receipt
	// frame is written.
	rc.atomicSettleTxID = crypto.GetTxID(group[0].Txn)
	rc.atomicAckTxID = crypto.GetTxID(group[1].Txn)
	if err := sse.writeSettleGroupFrame(enc); err != nil {
		s.log.Warn("settle-group stream: write frame failed", slog.Any("err", err))
	}
}

func isDoneFrame(frame []byte) bool {
	trimmed := strings.TrimSpace(string(frame))
	return trimmed == "[DONE]"
}

// handleOpenUnconfirmedIfTriggered checks whether the parent context
// was cancelled by the in-flight open()-watchdog and, if so, writes a
// sealed payment_verification_failed/open_unconfirmed error frame +
// [DONE] to the SSE stream. Returns true when it handled the case so
// the caller skips its normal provider-error path (and crucially does
// NOT emit a receipt — the open() left this algod's pool unconfirmed,
// so there's no ticket box for either side to settle against; should
// it confirm elsewhere after all, refund_inactive returns the payer's
// funds).
func (s *Server) handleOpenUnconfirmedIfTriggered(ctx context.Context, sse *sseWriter, rc *requestContext) bool {
	if !errors.Is(context.Cause(ctx), errOpenUnconfirmed) {
		return false
	}
	s.log.Warn("open watchdog cancelled inference; emitting payment_verification_failed",
		slog.String("ticket_id", rc.ticketID),
		slog.String("open_txid", rc.txID))
	frame := marshalOpenAIError("invalid_request_error", "payment_verification_failed",
		"open_unconfirmed: payer's open() did not confirm on-chain")
	_ = sse.writeFrame(frame)
	_ = sse.writeDone()
	return true
}

// logUpstreamRejection emits the operator-visible warn line + bumps
// the upstream-rejection counter when the upstream LLM returned a
// non-2xx response. The most common is a prompt too long for the window:
// expected for the prompts forwarded at the reserve ceiling (SPEC §3a), but
// a sustained rate on short chats means the advertised window is wider than
// what the runtime actually serves. No request or response body content
// reaches the log; only ticket id, model, kind, status, code, and type.
// The upstream's error.message is deliberately NOT logged — some
// OpenAI-compatible backends echo request fragments into it, so it is
// treated as potential prompt/response content (non-retention invariant).
//
// A too-long rejection is labelled context_length_exceeded whatever the
// runtime sent (often no code at all), so operators can filter the expected
// ones out of an alert on one label value.
func (s *Server) logUpstreamRejection(rc *requestContext, uerr *llm.UpstreamError, kind string) {
	model := ""
	if rc.admitted != nil {
		model = rc.admitted.Model
	}
	code := uerr.Code
	if isContextLengthRejection(uerr) {
		code = clientContextLengthCode
	}
	s.log.Warn("upstream LLM rejection",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", model),
		slog.String("kind", kind),
		slog.Int("status", uerr.Status),
		slog.String("code", code),
		slog.String("upstream_code", uerr.Code),
		slog.String("type", uerr.Type))
	s.pm.RecordUpstreamRejection(model, code)
}

// logUpstreamStreamFailure handles the case where the upstream emits a
// proper /v1/responses terminal-failure event (response.failed or
// response.incomplete). The TUI already renders these via the openai-go
// SDK's typed event handling — we just want operator-side visibility.
// Parses the frame for the type+code+message; falls back to "unknown"
// when the shape doesn't decode (we never want to block the stream on
// a parse hiccup).
func (s *Server) logUpstreamStreamFailure(rc *requestContext, frame []byte) {
	var ev struct {
		Type     string `json:"type"`
		Response struct {
			Status            string `json:"status"`
			IncompleteDetails struct {
				Reason string `json:"reason"`
			} `json:"incomplete_details"`
			Error struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		} `json:"response"`
	}
	_ = json.Unmarshal(frame, &ev)
	model := ""
	if rc.admitted != nil {
		model = rc.admitted.Model
	}
	code := ev.Response.Error.Code
	if code == "" {
		code = ev.Response.IncompleteDetails.Reason
	}
	if code == "" {
		// Differentiate failed vs. incomplete in the metric label even
		// when the upstream omitted code/reason; otherwise both would
		// alias to "unknown" and operators couldn't tell them apart.
		code = ev.Type
	}
	// error.message is omitted deliberately — it can echo request/response
	// content on some backends; event_type + code + incomplete_reason are
	// the categorical signals operators need (non-retention invariant).
	s.log.Warn("upstream LLM stream failure",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", model),
		slog.String("event_type", ev.Type),
		slog.String("code", code),
		slog.String("incomplete_reason", ev.Response.IncompleteDetails.Reason))
	s.pm.RecordUpstreamRejection(model, code)
}

// logUpstreamTruncation handles the LM-Studio-style silent stream
// close — the upstream emitted SSE frames, then dropped the connection
// without [DONE] (chat) or any of the response.completed /
// response.failed / response.incomplete terminators (responses). The
// most common cause is the runtime's actual context window being
// smaller than what the operator advertises: the model generates
// until the slot fills, then the server closes the socket. Without
// this signal the TUI just sees the stream end and renders nothing.
func (s *Server) logUpstreamTruncation(rc *requestContext, kind streamKind) {
	model := ""
	if rc.admitted != nil {
		model = rc.admitted.Model
	}
	s.log.Warn("upstream LLM stream truncated (no terminal event)",
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", model),
		slog.String("kind", kindLabel(kind)))
	s.pm.RecordUpstreamRejection(model, "upstream_truncated")
}

// usageFieldNeedle is the cheap substring pre-filter used before invoking a
// full JSON unmarshal on each streaming frame. Content-only chunks don't
// contain the literal `"usage"` field, so this short-circuits the hot path.
var usageFieldNeedle = []byte(`"usage"`)

// responseCompletedNeedle short-circuits extractResponsesUsage for every
// frame that isn't the terminal /v1/responses event. The pair of quotes is
// what makes this unambiguous against a user-supplied string that happens to
// contain the words "response completed".
var responseCompletedNeedle = []byte(`"type":"response.completed"`)

// responseFailedNeedle / responseIncompleteNeedle classify the other two
// terminal events for /v1/responses. Both are upstream-signaled failures
// (context_length_exceeded mid-generation, content_filter, etc.) and bump
// the upstream-rejection metric. As with responseCompletedNeedle, the
// quoted form makes a substring match unambiguous against any prompt or
// content text that happens to mention these strings.
var responseFailedNeedle = []byte(`"type":"response.failed"`)
var responseIncompleteNeedle = []byte(`"type":"response.incomplete"`)

// responsesFirstOutputNeedles are the /v1/responses delta event types that
// mark the model's first generated token — TTFT is "time to first response
// from the LLM", so reasoning and tool-call argument deltas count just like
// visible text. A reasoning model emits its reasoning delta first; a
// tool-first turn emits function_call_arguments.delta first. Structural
// lifecycle events (response.created / .in_progress / output_item.added /
// content_part.added) carry no token and are deliberately absent. Quoted
// form avoids matching prompt/content text.
var responsesFirstOutputNeedles = [][]byte{
	[]byte(`"type":"response.output_text.delta"`),
	[]byte(`"type":"response.reasoning_text.delta"`),
	[]byte(`"type":"response.reasoning_summary_text.delta"`),
	[]byte(`"type":"response.function_call_arguments.delta"`),
}

// responsesReasoningNeedles are the subset of responsesFirstOutputNeedles that
// carry reasoning specifically. Kept as their own list rather than derived from
// the one above: the two answer different questions, and a future output event
// that is not reasoning must not silently join this set.
var responsesReasoningNeedles = [][]byte{
	[]byte(`"type":"response.reasoning_text.delta"`),
	[]byte(`"type":"response.reasoning_summary_text.delta"`),
}

// chatReasoningNeedle is the pre-filter for the chat reasoning check. Both
// spellings a provider may use — `reasoning` and `reasoning_content` — contain
// it, so it cannot produce a false negative.
var chatReasoningNeedle = []byte(`reasoning`)

// chatDeltaNeedle is the cheap pre-filter for the chat first-output check —
// only frames carrying a delta object can be a reasoning / content / tool_call
// token.
var chatDeltaNeedle = []byte(`"delta"`)

// chatNullLiteral is the JSON null a provider may send for an absent
// reasoning field; it must not count as reasoning output.
var chatNullLiteral = []byte("null")

// isFirstOutputFrame reports whether a streamed frame carries the model's
// first generated token, used to stamp TTFT (requestContext.firstTokenAt).
// "First output" means the first response from the LLM of ANY kind —
// reasoning, content, or a tool call — so a reasoning model's leading thought
// and a tool-first turn both start the clock, not just visible text.
// Streaming-shape aware:
//   - chat: a choices[].delta with non-empty content, reasoning
//     (reasoning_content / reasoning), or a tool_calls entry — the role-only
//     `{"delta":{"role":"assistant","content":""}}` prelude is excluded by the
//     non-empty checks.
//   - responses: any of responsesFirstOutputNeedles — text, reasoning, or
//     function-call argument deltas; structural lifecycle events are not.
//
// A cheap substring pre-filter gates the chat JSON peek; callers only invoke
// this until firstTokenAt is set, so the unmarshal runs at most once.
func isFirstOutputFrame(frame []byte, kind streamKind) bool {
	switch kind {
	case streamResponses:
		for _, n := range responsesFirstOutputNeedles {
			if bytes.Contains(frame, n) {
				return true
			}
		}
		return false
	case streamChat:
		output, _ := chatDeltaSignals(frame)
		return output
	}
	return false
}

// chatDeltaSignals peeks a chat stream frame once and reports whether it
// carries model output at all, and whether that output includes reasoning.
//
// One peek serves both callers because they ask about the same frame from
// opposite ends — isFirstOutputFrame wants "did generation start",
// isReasoningFrame wants "was the thinking streamed" — and two independent
// unmarshals would be two independent chances to disagree about the provider
// shapes.
//
// The `"delta"` pre-filter here only skips terminal and usage frames; it does
// NOT keep the unmarshal off the content hot path, since every content frame
// carries a delta. isFirstOutputFrame is called until TTFT is stamped (once or
// twice), but isReasoningFrame is called until a reasoning frame is SEEN,
// which on a non-reasoning model is never — so the narrower pre-filter lives
// there, not here.
func chatDeltaSignals(frame []byte) (output, reasoning bool) {
	if !bytes.Contains(frame, chatDeltaNeedle) {
		return false, false
	}
	var peek struct {
		Choices []struct {
			Delta struct {
				Content string `json:"content"`
				// reasoning_content (vLLM / SGLang / DeepSeek) is a string;
				// reasoning (OpenRouter and others) may be a string or an
				// object, so decode it raw and test for non-empty/non-null.
				ReasoningContent string            `json:"reasoning_content"`
				Reasoning        json.RawMessage   `json:"reasoning"`
				ToolCalls        []json.RawMessage `json:"tool_calls"`
			} `json:"delta"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil {
		return false, false
	}
	for _, c := range peek.Choices {
		d := c.Delta
		if d.ReasoningContent != "" || hasReasoningPayload(d.Reasoning) {
			return true, true
		}
		if d.Content != "" || len(d.ToolCalls) > 0 {
			output = true
		}
	}
	return output, false
}

// isReasoningFrame reports whether a streamed frame carries reasoning output.
// Used only to decide whether the provider streamed its thinking at all (see
// requestContext.sawReasoningFrame); the answer is never billed off.
//
// The chat branch pre-filters on `reasoning` before unmarshalling, and that is
// load-bearing rather than tidiness: its caller keeps asking until a reasoning
// frame arrives, so on a model that never sends one there is no first hit and
// the check runs on every frame of the stream for its whole length — the
// node's hottest loop. One substring covers both provider spellings
// (`reasoning`, `reasoning_content`), so a miss is impossible and a false
// positive merely falls through to the exact check.
func isReasoningFrame(frame []byte, kind streamKind) bool {
	switch kind {
	case streamResponses:
		for _, n := range responsesReasoningNeedles {
			if bytes.Contains(frame, n) {
				return true
			}
		}
		return false
	case streamChat:
		if !bytes.Contains(frame, chatReasoningNeedle) {
			return false
		}
		_, reasoning := chatDeltaSignals(frame)
		return reasoning
	}
	return false
}

// hasReasoningPayload reports whether a chat delta's raw `reasoning` field
// carries real reasoning output. It tolerates either provider shape — a JSON
// string ("..." ) or an object — while rejecting the empties a provider sends
// on non-reasoning frames: absent, null, or an empty string.
func hasReasoningPayload(raw json.RawMessage) bool {
	if len(raw) == 0 || bytes.Equal(raw, chatNullLiteral) || bytes.Equal(raw, []byte(`""`)) {
		return false
	}
	return true
}

// markFirstToken stamps rc.firstTokenAt the first time a streamed frame
// carries real model output of any kind — reasoning, content, or a tool call
// (see isFirstOutputFrame) — so buildReceipt can split TTFT (prefill + queue,
// up to the first response from the LLM) from decode (generation).
// Idempotent: once stamped, the IsZero guard makes every later frame a no-op.
func (rc *requestContext) markFirstToken(frame []byte, kind streamKind) {
	if !rc.firstTokenAt.IsZero() {
		return
	}
	if isFirstOutputFrame(frame, kind) {
		rc.firstTokenAt = time.Now()
	}
}

// streamedAToken reports whether this request was a stream that produced a
// first token — i.e. whether splitTiming took its two-window branch rather
// than the non-stream / no-first-token one that packs ttft = total, decode = 0.
//
// It mirrors splitTiming's own condition deliberately. The tempting shorthand
// at the call site is `decodeMs > 0`, which is a DIFFERENT question: a decode
// window can round to zero on a real stream, and reading that as "not a
// stream" quietly drops the receipts whose windows are most wrong.
func (rc *requestContext) streamedAToken() bool {
	return !rc.requestStart.IsZero() && rc.firstTokenAt.After(rc.requestStart)
}

// decodeWindowAnchored reports whether the upstream said something BEFORE it
// produced its first output token — i.e. whether the decode window already
// starts somewhere the visible answer does not.
//
// It is the discriminator for the hidden-thinking fallback in buildReceipt.
// Both the anchored and unanchored providers report reasoning tokens they
// never streamed, so reasoning counts alone cannot separate them; what does is
// whether a frame arrived early enough to mark the start of generation. When
// one did, the measured window is already right and must not be widened.
//
// Strictly-before, with no tolerance: a prelude that lands a millisecond ahead
// of the first token carries no information about where thinking began, but it
// also means the provider was not silent, so the honest reading is the same
// one every non-reasoning request gets. A tolerance here would be a threshold
// nothing could calibrate.
func (rc *requestContext) decodeWindowAnchored() bool {
	if rc.firstUpstreamFrameAt.IsZero() || rc.firstTokenAt.IsZero() {
		return false
	}
	return rc.firstUpstreamFrameAt.Before(rc.firstTokenAt)
}

// markUpstreamFrame records the two timing signals that come off the raw
// provider stream: when the upstream began GENERATING (the decode-window
// start) and whether it ever streamed reasoning.
//
// Call it at the upstream seam — the callback handed to
// Provider.ChatCompletionStream / ResponseStream — not at the client-emit
// seam, which is why it is separate from the emit-side bookkeeping. A
// budget-forced round collects the provider's frames and replays them through
// emitFn only after the stream has closed (runStreamIteration's `hold`), so a
// stamp taken on emit would date the replay rather than the generation.
//
// "Began generating" is not "opened the stream", and the difference is the
// whole correctness of the Responses path. A chat prelude
// (`{"delta":{"role":"assistant"}}`) is sent once the model is producing, so
// it is a fair window start. The Responses lifecycle acks are not: the
// upstream emits response.created the moment it ACCEPTS the request — before
// prefill, and before a background request has even left the queue. Anchoring
// there would fold every Responses request's prefill into its decode window
// (worst on the long-prompt/short-answer shape, where it can halve the
// reported rate) and would make firstUpstreamFrameAt unconditionally earlier
// than the first token, so decodeWindowAnchored would always be true and the
// hidden-reasoning fallback could never fire — on the endpoint that serves the
// o-series / gpt-5 models the fallback exists for. So the three acks are
// skipped and the window opens at the first item/content/delta event.
//
// The timestamp half is guarded by IsZero and the reasoning half by
// sawReasoningFrame; isReasoningFrame carries its own substring pre-filter for
// the case that never trips.
func (rc *requestContext) markUpstreamFrame(frame []byte, kind streamKind) {
	if isUpstreamLifecycleAck(frame, kind) {
		return
	}
	if rc.firstUpstreamFrameAt.IsZero() {
		rc.firstUpstreamFrameAt = time.Now()
	}
	if !rc.sawReasoningFrame && isReasoningFrame(frame, kind) {
		rc.sawReasoningFrame = true
	}
}

// isUpstreamLifecycleAck reports whether a Responses frame is one of the
// envelope events that acknowledge the REQUEST rather than report generation.
//
// Deliberately its own list rather than a reuse of isToolsEchoFrame, which
// happens to enumerate the same three today: that one answers "may this frame
// reach the client", this one answers "has the model started work". They agree
// by coincidence, and a future event could belong to one and not the other.
func isUpstreamLifecycleAck(frame []byte, kind streamKind) bool {
	if kind != streamResponses {
		return false
	}
	switch peekEventType(frame) {
	case "response.created", "response.in_progress", "response.queued":
		return true
	}
	return false
}

// isOutputFrameCheap is the substring-only classifier used to COUNT streamed
// output frames (rc.outputFramesSeen) as a coarse output-token estimate for
// the no-authoritative-usage fallback (fallbackUsage). It is deliberately
// looser and cheaper than isFirstOutputFrame, which unmarshals to stamp TTFT
// exactly once: counting runs on every frame of the hot path, and a per-frame
// JSON unmarshal isn't worth it for an estimate chargeFor clamps to
// [MinPrice, BaseMax]. Worst case it over-counts a role-only prelude or an
// empty keepalive delta by a handful of frames — bounded by BaseMax. Terminal
// frames (usage-only chunk, [DONE], response.completed) carry no delta needle
// and so are excluded.
func isOutputFrameCheap(frame []byte, kind streamKind) bool {
	switch kind {
	case streamResponses:
		for _, n := range responsesFirstOutputNeedles {
			if bytes.Contains(frame, n) {
				return true
			}
		}
		return false
	case streamChat:
		return bytes.Contains(frame, chatDeltaNeedle)
	}
	return false
}

// fallbackUsage returns the usage to bill when a stream ends WITHOUT an
// authoritative usage chunk but the node produced output — a client
// disconnect mid-generation, a mid-stream provider drop, or an upstream that
// closed without a usage frame. It bills the proxy's committed prefill
// (rc.admitted.InputCount — the input leg provably completed, since output
// frames were seen) plus the coarse streamed-output-frame count. Returns
// (zero, false) when no output was produced, so a genuine pre-output failure
// still takes the (0,0) refund-in-full path. chargeFor clamps the result to
// [MinPrice, BaseMax], so the operator can never claim above the reserved
// ceiling the payer already funded — the same trust bound settleLapsed relies
// on when payer silence is treated as acceptance.
func (rc *requestContext) fallbackUsage() (chatUsage, bool) {
	if rc.admitted == nil || rc.outputFramesSeen == 0 {
		return chatUsage{}, false
	}
	return chatUsage{
		PromptTokens:     rc.admitted.InputCount,
		CompletionTokens: rc.outputFramesSeen,
	}, true
}

// resolveStreamUsage is the single place that decides what a stream bills when
// the authoritative `captured` usage is empty: the produced-output estimate
// (fallbackUsage) if any output frames were seen, else `captured` unchanged
// (the (0,0) refund-in-full path for a genuine pre-output failure). It is the
// billing-integrity backstop — a completed stream that produced real output
// must never settle for zero just because the backend didn't (or couldn't)
// report a usage chunk. `reason` names the caller for the log line. chargeFor
// clamps the estimate to [MinPrice, BaseMax], so it can never exceed the
// reserved ceiling the payer already funded.
func (s *Server) resolveStreamUsage(rc *requestContext, captured chatUsage, reason string, truncated bool) chatUsage {
	if captured.PromptTokens != 0 || captured.CompletionTokens != 0 {
		return captured
	}
	est, ok := rc.fallbackUsage()
	if !ok {
		return captured
	}
	// Only a TRUNCATED stream's estimate is unfit to be a throughput measurement
	// (see requestContext.usageEstimated). A stream that reached its terminal
	// frame and merely lacked a parseable usage chunk has a decode window that was
	// genuinely measured end to end, and outputFramesSeen counts roughly one
	// delta-bearing frame per token — so suppressing its tokens/sec would throw
	// away a real sample AND, because a zero EWMA reads as "infinitely fast"
	// downstream, quietly promote this node over honest peers.
	if truncated {
		rc.usageEstimated = true
	}
	s.log.Info("stream produced output without an authoritative usage chunk; billing estimated usage",
		slog.String("reason", reason),
		slog.String("ticket_id", rc.ticketID),
		slog.String("model", modelOf(rc)),
		slog.Uint64("est_input_tokens", est.PromptTokens),
		slog.Uint64("est_output_tokens", est.CompletionTokens),
		// Name the unit: est_output_tokens is a streamed-frame COUNT billed as
		// tokens, not a token measurement. Without this the pair reads as an
		// observation and invites "why was the upstream so slow?".
		slog.String("est_basis", "output_frames"))
	return est
}

// billStreamFailure resolves the usage to bill when a stream ends in an error,
// shared by runStream and runStreamWithTools so the policy lives in one place.
// Three outcomes, split on who caused the failure:
//
//   - CLIENT DISCONNECT — the request ctx is cancelled, or the provider returned
//     context.Canceled because the proxy cancelled upstream when its own client
//     went away. Bill the work done: the operator produced output the caller
//     walked away from.
//   - OPERATOR-SIDE FAILURE — a transient upstream status, or no status at all.
//     Zero, refund in full. Their infra could not take the work, and that is not
//     the caller's fault. A backend at its admission capacity lands here, which
//     is why over-declaring zs.max_active_tickets costs a payer a request but
//     never money.
//   - ANY OTHER UPSTREAM REJECTION — a non-transient 4xx: context_length_exceeded,
//     a malformed tool schema, an unsupported parameter. Bill the work done. The
//     request itself is what failed, the operator really did burn the iterations
//     that got there, and this is the ONLY branch a caller can steer. Zero-costing
//     it would hand free inference to a prompt engineered so its accumulated tool
//     results blow the context at iteration 3, after two rounds of real work.
//
// `captured` is the authoritative usage measured so far — the tool loop's
// cross-iteration aggregate, or chatUsage{} on the plain path, which captures
// nothing before a failure. The rejection branch returns it as-is rather than
// through resolveStreamUsage, so a provider rejection NEVER bills a frame-count
// estimate, only work the model itself reported. That is the property that keeps
// runStream at zero-cost for every provider error (it always passes chatUsage{})
// while the tool loop bills exactly the iterations it measured.
func (s *Server) billStreamFailure(ctx context.Context, rc *requestContext, provErr error, captured chatUsage) chatUsage {
	if ctx.Err() != nil || errors.Is(provErr, context.Canceled) {
		return s.resolveStreamUsage(rc, captured, "client_disconnect", true)
	}
	if providerFailureIsOperatorSide(provErr) {
		return chatUsage{}
	}
	return captured
}

// partialUsageError carries the usage a non-streaming tool loop had measured
// when a later round failed. It wraps the provider error, so errors.As still
// finds the *llm.UpstreamError underneath.
// synthesizedUpstreamError builds the client body for an upstream rejection the
// node does not forward verbatim. An error with no type still gets one, so the
// caller can tell its own mistake from the operator's.
func synthesizedUpstreamError(uerr *llm.UpstreamError) []byte {
	typ, _ := clientErrorTypeCode(uerr)
	if typ == "" {
		typ = "invalid_request_error"
		if uerr.Status >= 500 {
			typ = "server_error"
		}
	}
	return marshalOpenAIError(typ, clientErrorCode(uerr), uerr.Message)
}

type partialUsageError struct {
	err               error
	in, out, cachedIn uint64
}

func (e *partialUsageError) Error() string { return e.err.Error() }
func (e *partialUsageError) Unwrap() error { return e.err }

// withPartialUsage attaches the rounds already measured to a tool-loop provider
// error. A first-round failure has measured nothing and is returned as is.
func withPartialUsage(err error, in, out, cachedIn uint64) error {
	if in == 0 && out == 0 {
		return err
	}
	return &partialUsageError{err: err, in: in, out: out, cachedIn: cachedIn}
}

// nonStreamFailureInputs is billStreamFailure's rejection policy for the
// buffered path: a request the upstream rejected after completed tool rounds
// bills those rounds' reported usage; an operator-side failure, or a failure
// with nothing measured, is zero-cost. Without it the non-streaming loops
// settled at zero where the streaming loop billed, and a prompt built to
// overflow the window on round two got round one free.
func nonStreamFailureInputs(err error, body []byte) receiptInputs {
	in := zeroCostInputs(body)
	p, ok := errors.AsType[*partialUsageError](err)
	if !ok || providerFailureIsOperatorSide(err) {
		return in
	}
	in.InputTokens, in.OutputTokens = p.in, p.out
	in.CachedInputTokens = min(p.cachedIn, p.in)
	return in
}

// providerFailureIsOperatorSide reports whether a stream failure was the
// operator's infrastructure rather than the request — the input to
// billStreamFailure's zero-cost branch.
//
// An error carrying no upstream status is operator-side by construction: a
// transport failure, a dead pump, or a local *llm.ProviderRefusalError (the xAI
// ZDR gate). The backend never returned a verdict on the request, so there is
// nothing to hold the caller responsible for.
//
// Otherwise it delegates to llm.IsRetryableStatus, so the billing split and the
// retry split cannot drift. The one status where "retryable" and "whose fault"
// disagree is 500, which IsRetryableStatus excludes as a likely deterministic
// provider bug — making a 500 BILLABLE here. That is deliberate and it is the
// closest call in this file: a deterministic 500 is caller-steerable, which is
// the griefing case this split exists to close, but a crashing backend is not
// the caller's fault either. If operators turn out to be billing for their own
// crashes, widening this to `uerr.Status >= 500` is the whole fix.
func providerFailureIsOperatorSide(err error) bool {
	uerr, ok := errors.AsType[*llm.UpstreamError](err)
	if !ok {
		return true
	}
	return llm.IsRetryableStatus(uerr.Status)
}

// chatUsage mirrors the `usage` object OpenAI emits on the terminal streaming
// chunk when `stream_options.include_usage=true`. Only the fields the node
// records are decoded; unknown fields are ignored — we just want a count for
// accounting. The nested `prompt_tokens_details.cached_tokens` is plumbed
// through for cached-token-pricing: buildReceipt bills that cached subset at
// the ticket's discounted CacheReadRate (the remainder at InputRate — see
// chargeFor) and signs the count onto the receipt as cached_input_count.
type chatUsage struct {
	PromptTokens        uint64               `json:"prompt_tokens"`
	CompletionTokens    uint64               `json:"completion_tokens"`
	TotalTokens         uint64               `json:"total_tokens"`
	PromptTokensDetails *promptTokensDetails `json:"prompt_tokens_details,omitempty"`
	// PromptCacheHitTokens is DeepSeek's cache-read count: it reports the cached
	// subset at the top level (prompt_tokens = prompt_cache_hit_tokens +
	// prompt_cache_miss_tokens) instead of under prompt_tokens_details. Folded
	// into the canonical cached count by CachedTokens().
	PromptCacheHitTokens uint64 `json:"prompt_cache_hit_tokens,omitempty"`
	// CompletionTokensDetails carries the reasoning count. It is decoded so the
	// extractors can settle whether CompletionTokens already includes it — see
	// normalizeOutputTokens — and so logUsage can surface the split. It is
	// retained AFTER normalization for that logging, which is safe only because
	// prototools.GeneratedOutputTokens is idempotent.
	CompletionTokensDetails *completionTokensDetails `json:"completion_tokens_details,omitempty"`
}

type promptTokensDetails struct {
	CachedTokens uint64 `json:"cached_tokens"`
}

type completionTokensDetails struct {
	ReasoningTokens uint64 `json:"reasoning_tokens"`
}

// CachedTokens is the nil-safe accessor for the cached-read count, normalized
// across provider shapes: OpenAI/vLLM/SGLang/z.ai/Gemini use
// prompt_tokens_details.cached_tokens; DeepSeek uses the top-level
// prompt_cache_hit_tokens. Returns 0 when neither is present.
func (u chatUsage) CachedTokens() uint64 {
	if u.PromptTokensDetails != nil {
		return u.PromptTokensDetails.CachedTokens
	}
	return u.PromptCacheHitTokens
}

// ReasoningTokens is the nil-safe accessor for the reasoning-token count.
func (u chatUsage) ReasoningTokens() uint64 {
	if u.CompletionTokensDetails != nil {
		return u.CompletionTokensDetails.ReasoningTokens
	}
	return 0
}

// normalizeOutputTokens folds reasoning tokens into CompletionTokens when the
// upstream reports them as a count SEPARATE from completion_tokens, so that
// every downstream consumer — chargeFor, the signed receipt's
// actual_output_count, logUsage — reads one authoritative output number off
// the CompletionTokens field.
//
// It is applied at the provider-usage parse boundaries rather than at each
// point of use, because the field is read in a dozen places and any missed one
// silently under-bills. That is extractUsageChunk and extractUsageFromNonStream
// on the chat shapes, and responsesUsageToChat for both Responses shapes
// (streaming terminal event and non-stream body alike). See
// prototools.GeneratedOutputTokens for the rule and why provider identity can't
// drive it.
func (u chatUsage) normalizeOutputTokens() chatUsage {
	u.CompletionTokens = prototools.GeneratedOutputTokens(
		u.PromptTokens, u.CompletionTokens, u.ReasoningTokens(), u.TotalTokens)
	return u
}

// extractUsageChunk recognises the terminal chat-completions SSE chunk that
// carries the authoritative `usage` object (emitted when
// stream_options.include_usage=true). OpenAI puts it on a standalone chunk
// with an empty `choices` array; GLM/z.ai and some other OpenAI-compatible
// providers instead bundle it onto the final content chunk — non-empty
// `choices` plus a populated `finish_reason`. Both are terminal, so the
// classifier accepts either shape: empty choices, OR a choice carrying a
// finish_reason. A mid-stream content chunk that happens to include a partial
// `usage` object (no finish_reason) is rejected so the node never bills off an
// interim count.
//
// choicesEmpty reports whether the chunk had no choices, so the caller can
// drop the standalone usage-only chunk from the client-visible stream while
// letting a combined content+usage chunk through unchanged (the client needs
// its content + finish_reason).
func extractUsageChunk(frame []byte) (usage chatUsage, choicesEmpty bool, ok bool) {
	var peek struct {
		Choices []struct {
			FinishReason *string `json:"finish_reason"`
		} `json:"choices"`
		Usage *chatUsage `json:"usage"`
	}
	if err := json.Unmarshal(frame, &peek); err != nil {
		return chatUsage{}, false, false
	}
	if peek.Usage == nil {
		return chatUsage{}, false, false
	}
	if len(peek.Choices) == 0 {
		return peek.Usage.normalizeOutputTokens(), true, true
	}
	for _, ch := range peek.Choices {
		if ch.FinishReason != nil && *ch.FinishReason != "" {
			return peek.Usage.normalizeOutputTokens(), false, true
		}
	}
	return chatUsage{}, false, false
}

// logUsage records the authoritative token counts captured from an upstream
// response — streaming or non-streaming. The `provider` + `cached_input_tokens`
// dimensions are the observe-phase signal for cached-token pricing: they let
// operators confirm, per upstream, whether and how often prompt tokens are
// served from cache. When a ticket admitted this request the line carries ticket_id +
// model so drift between the proxy's estimate and the receipt's actual counts
// is visible too. Privacy-safe: token counts, provider/model/ticket ids only —
// never prompt or response content (node/AGENTS.md non-retention invariant).
func (s *Server) logUsage(rc *requestContext, usage chatUsage, msg string) {
	attrs := []any{
		slog.String("provider", s.cfg.LLM.Provider),
		slog.Uint64("input_tokens_actual", usage.PromptTokens),
		// Post-normalization: on an upstream that reports reasoning outside
		// completion_tokens this is larger than the raw field, and equals what
		// the receipt bills. reasoning_tokens is logged beside it so the split
		// is auditable against the upstream's own numbers.
		slog.Uint64("output_tokens_actual", usage.CompletionTokens),
		slog.Uint64("reasoning_tokens", usage.ReasoningTokens()),
		slog.Uint64("total_tokens_actual", usage.TotalTokens),
		slog.Uint64("cached_input_tokens", usage.CachedTokens()),
	}
	if rc.ticketID != "" {
		attrs = append(attrs, slog.String("ticket_id", rc.ticketID))
	}
	if rc.admitted != nil {
		attrs = append(attrs, slog.String("model", rc.admitted.Model))
	}
	s.log.Info(msg, attrs...)
}

// logStreamUsage logs token counts captured from an upstream SSE terminal
// event — either the injected `stream_options` usage chunk for
// /v1/chat/completions or the natively-emitted `response.completed` event for
// /v1/responses.
func (s *Server) logStreamUsage(rc *requestContext, usage chatUsage, kind streamKind) {
	msg := "chat_completions stream usage"
	if kind == streamResponses {
		msg = "responses stream usage"
	}
	s.logUsage(rc, usage, msg)
}
