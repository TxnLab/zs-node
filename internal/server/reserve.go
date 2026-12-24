/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/imageprice"
	"github.com/TxnLab/zerosignal/go/pricing"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/tokenize"
	"github.com/TxnLab/zerosignal/go/transient"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/ratelimit"

	algotypes "github.com/algorand/go-algorand-sdk/v2/types"
)

// The token-rate (1e6) and basis-point (1e4) divisors that used to live here now
// live in proto/go/pricing (RateDenominatorTokens / BpsDenominator), the shared,
// golden-vectored pricer this file delegates to.

// algorandMinTxnFeeMicroAlgos is the protocol-pinned minimum
// transaction fee on Algorand. Hardcoded so reserve doesn't have to
// fetch suggested params on every request; if Algorand consensus ever
// changes this, the node needs a release anyway. The escrow client
// reads it from SuggestedParams at compose time for the actual
// open()/settle() outer fees; we use it here only to convert the
// operator's configured "n minTxnFee units" floor budget into a
// microUSDC amount via the ALGO/USD oracle.
const algorandMinTxnFeeMicroAlgos = 1_000

// maxReserveBodyBytes caps the sealed reserve request body. The endpoint is
// unauthenticated (no ticket exists at reserve time), so it is reachable before
// any admission check; a sealed ReserveRequest is only a couple of KB, so 8 KiB
// is a generous ceiling that stops a flood of oversized bodies from being
// buffered whole before the age-open fails.
const maxReserveBodyBytes = 8 << 10

// capacityRetryAfter is the Retry-After hint emitted when a model is at its
// max_active_tickets cap. It is deliberately a small fixed value, NOT the
// ticket TTL: a full pool is almost always in-flight inference, and each slot
// frees on Release the moment its request completes — typically a few seconds
// for chat, far short of the TTL. The TTL only bounds the *abandoned-reserve*
// case (entries reclaimed by sweepExpiredLocked at reserve_time + ttl), which
// is the rare path. Under-promising is harmless: a client that polls back too
// early just gets another 429.
const capacityRetryAfter = 2 * time.Second

// handleReserve implements POST /v1/zs/reserve (SPEC.md § 3a).
//
// The request describes the *shape* of the work only: model, a conservative
// upper bound on input tokens (the proxy computes a model-agnostic safe
// bound — see SPEC.md § 3a "Input-token bound"), a ceiling on output
// tokens, and whether the request will stream. Reserve never sees the
// prompt content. As of protocol 3.0 the request body arrives age-sealed to
// this node's long-lived identity (SealedReserveContentType) — sealing the
// inner ticket.ReserveRequest closes the relay's view of the caller's
// payer_addr now that single-hop relaying is live. The seal is
// confidentiality-only: there is no ticket or K_response at reserve time, so
// no admission tag / AAD is bound or verified here.
//
// On capacity: return 429 with Retry-After (seconds). On success: compute
// the ticket, sign it with the node's Ed25519 key, and record a server-side
// entry keyed by ticket_id that holds the pre-committed response key K.
//
// Reserve is cheap: no algod lookup, one age-decrypt of a small envelope,
// constant-time admission. This keeps the spam surface thin — a flood of
// reserves costs the operator only an age-decrypt + JSON parse + Ed25519
// sign + a hash of allocations. The age-decrypt depends on the loaded node
// identity (already required for inference, so no new infra — just newly
// load-bearing for this endpoint).
func (s *Server) handleReserve(w http.ResponseWriter, r *http.Request) {
	// Sealed-only at the 3.0 cutover: a 3.0 node is only ever addressed by
	// 3.0 peers (the version filter drops everything older from candidate
	// sets), so the reserve body must arrive as a confidentiality-only
	// SealedReserveEnvelope. This 415 is the belt-and-suspenders backstop
	// behind that filter; there is no plaintext branch.
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, wire.SealedReserveContentType) {
		writeOpenAIError(w, http.StatusUnsupportedMediaType, "invalid_request_error", "bad_content_type",
			"expected Content-Type: "+wire.SealedReserveContentType)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxReserveBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "reserve_body_too_large",
				"reserve request body exceeds the maximum allowed size")
			return
		}
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "read_body",
			"failed to read request body")
		return
	}
	_ = r.Body.Close()

	// Mandatory forward secrecy: open the confidentiality-only reserve seal
	// with the in-memory ephemeral identity set only (current, then
	// previous-in-overlap) — there is no long-lived anchor fallback. Inference
	// requires the same manager (unwrapRequest 503s without it). No admission
	// work happens here — there is no ticket / K_response yet, by design.
	if s.ephemeral == nil {
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "node_ephemeral_unavailable",
			"node ephemeral sealing key not available")
		return
	}
	// The manager holds its lock across the age-open so a concurrent rotation
	// can't zero a key mid-decrypt (see ephemeralManager.OpenReserveRequest).
	var plaintext []byte
	plaintext, err = s.ephemeral.OpenReserveRequest(rawBody)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_reserve_envelope",
			"failed to open sealed reserve request: "+err.Error())
		return
	}

	var req ticket.ReserveRequest
	if err := json.Unmarshal(plaintext, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "bad_body",
			"failed to parse reserve request: "+err.Error())
		return
	}

	// Image-gen reserves have input_tokens=0 by construction (the body is
	// the image request, not chat-prompt tokens); MaxPrice is sized from
	// imageprice (see imageReserveSizing), so max_output_tokens may
	// be 0 there too.
	allowZeroInput := s.cfg.Zs.IsImageModel(req.Model)
	if err := validateReserveRequest(&req, allowZeroInput); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_reserve", err.Error())
		return
	}

	// Ahead of the signature check: a payer configured for another network
	// would otherwise see invalid_payer_sig, which reads as a clock or key
	// problem rather than the wrong deployment. A reserve naming none is
	// refused too (SPEC § 3a "Deployment binding"): it would get an unbound
	// ticket, which a relay that stripped the binding could pass off as
	// valid on another deployment.
	if req.Deployment.IsZero() {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "deployment_mismatch",
			"reserve names no escrow deployment")
		return
	}
	if req.Deployment != s.deployment {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "deployment_mismatch",
			"reserve names a different escrow deployment than this node's")
		return
	}

	// PayerAddr is required when escrow is enabled — the operator
	// signs the open() AppCall against this address. Without it, the
	// proxy can't submit the open group later.
	escrowed := s.escrow != nil || s.solana != nil
	var payerPub ed25519.PublicKey
	if escrowed {
		if req.PayerAddr == "" {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "missing_payer_addr",
				"payer_addr is required when escrow is enabled")
			return
		}
		if payerPub, err = s.payerKey(req.PayerAddr); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_payer_addr",
				"failed to parse payer_addr: "+err.Error())
			return
		}
	}

	// A grant pays in the payer's place, and payer_addr is then an agent's key
	// on it (SPEC.md § 3a "Spending grants").
	from, err := s.parseGrant(req.GrantID)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_grant_id",
			"grant_id is not a grant's name on this node's chain")
		return
	}
	if !from.none() && s.grants == nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "grants_unsupported",
			"this node's escrow has no spending grants; another operator's may")
		return
	}

	// Reserve-request payer signature (SPEC.md §3a "Reserve-request
	// signature"). Authenticating payer_addr is what lets the per-account
	// limiter below — and the funds gate / abuse tracking that follow — key on
	// a proven identity instead of a spoofable claim. Verify-if-present by
	// default: a present signature is always checked; a missing one is rejected
	// only when zs.require_payer_sig is enabled, so the proto→node deploy can
	// precede the proxy/client signers. This sits ahead of the stateful ticket
	// store and the cached algod hop, so a forgery costs only an Ed25519
	// verify. The target (s.cfg.Zs.OperatorID/NodeID) is bound into the digest
	// — the same identity stamped into the issued ticket — so a signature
	// aimed at a sibling node fails here.
	sigVerified := false
	if escrowed {
		switch {
		case req.PayerSig != "":
			if err := req.VerifyFor(payerPub, s.cfg.Zs.OperatorID, s.cfg.Zs.NodeID, time.Now(), ticket.DefaultReserveSkew, s.deployment); err != nil {
				// node_time lets a skewed-clock client (consumer devices stamp
				// payer_issued_at) resync and re-sign once. The message stays
				// generic — forgery vs staleness isn't distinguished on the wire
				// beyond this hint.
				writeOpenAIError(w, http.StatusUnauthorized, "invalid_request_error", "invalid_payer_sig",
					fmt.Sprintf("payer signature verification failed (node_time=%d)", time.Now().Unix()))
				return
			}
			sigVerified = true
		// Every Solana payer signs its reserves, and so does every payer that
		// can name a grant, so neither has a transition window to allow for.
		// Grants and their keys are public: unsigned, anyone could use up an
		// agent's limits here.
		case s.cfg.Zs.RequirePayerSig || s.solana != nil || !from.none():
			writeOpenAIError(w, http.StatusUnauthorized, "invalid_request_error", "invalid_payer_sig",
				fmt.Sprintf("payer_sig is required (node_time=%d)", time.Now().Unix()))
			return
		}
	}

	// On Solana the payer chooses the ticket id, so that the node can't
	// reopen one id at an open_seq it named (SPEC.md § 3a "The open and the
	// ack on Solana"). On Algorand the node draws it below.
	var tidRaw [16]byte
	if s.solana != nil {
		if tidRaw, err = parseSolanaTicketID(req.TicketID); err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_reserve", err.Error())
			return
		}
	}

	// Penalty box: a proven payer that earned a ban (persistent
	// reserve-and-abandon, or repeated slot-cap trips) is refused up front —
	// after the signature verify (only a proven payer is banned; a forged sig
	// can't get here) and before any stateful work or the algod hop. 429 +
	// Retry-After via a distinct code. Gated on sigVerified so an unauthenticated
	// address can never be used to probe a victim's ban status.
	if s.penaltyBox != nil && sigVerified {
		if banned, retryAfter := s.penaltyBox.Banned(req.PayerAddr); banned {
			s.cm.RecordAbuseBanned()
			w.Header().Set("Retry-After", strconv.FormatFloat(retryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeBanned,
				"too many abandoned reserves from this payer; temporarily blocked, retry after Retry-After")
			return
		}
	}

	// Seen-recipient replay guard — only for a verified signature (a signed
	// body is the replayable credential; an unsigned transition-period reserve
	// is trivially forgeable, so replaying it buys nothing). Claim the nonce
	// now, right after the successful verify; the claim is committed once the
	// slot is reserved, or by a refusal that strikes the payer, and released on
	// any other bail-out. A serial or concurrent duplicate is refused 409.
	replayCommitted := false
	// strike commits the nonce first: left free, a relay could replay the one
	// refused body for its whole signature window and strike the payer each time.
	strike := func(record func(string)) {
		s.replayGuard.commit(req.ProxyRecipient)
		replayCommitted = true
		record(req.PayerAddr)
	}
	if sigVerified {
		if !s.replayGuard.tryClaim(req.ProxyRecipient) {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "reserve_replayed",
				"this reserve was already seen; re-reserve with a fresh proxy_recipient")
			return
		}
		defer func() {
			if !replayCommitted {
				s.replayGuard.release(req.ProxyRecipient)
			}
		}()
	}

	// Per-account rate limit. Charged against the Algorand PayerAddr
	// the request supplied (after the on-chain decode above) so a
	// single funded account can't blast reserve from many IPs and
	// starve the ticket store. Skipped when PayerAddr is empty —
	// regardless of whether escrow is enabled, the address is treated
	// as a rate-limit key whenever the client supplies one, since the
	// limiter only needs an opaque identifier. Pass-through when the
	// limiter is nil.
	if req.PayerAddr != "" {
		dec := ratelimit.Allow(r.Context(), s.limiter, "reserve_per_account", req.PayerAddr, 1)
		if !dec.Allowed {
			s.rlm.RecordDenied("reserve_per_account")
			writeRateLimited(w, dec.RetryAfter, dec.Limit)
			return
		}
	}

	// Parse the proxy's age recipient up-front so we fail fast on a
	// malformed public key before allocating a ticket slot. The
	// WrappedResponseKey we return later is age.Encrypt(K_response,
	// this recipient) — same primitive as the X-Zs-Response-Key
	// header, just delivered at reserve time so the proxy has K in
	// hand to compute the admission tag on its next request.
	proxyRecipient, err := age.ParseX25519Recipient(req.ProxyRecipient)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_proxy_recipient",
			"failed to parse proxy_recipient: "+err.Error())
		return
	}

	// Refuse reserves while draining. This is the point of the drain: issuing a
	// ticket here opens the payer's escrow against a node that is about to exit,
	// and they can only get that USDC back by waiting out refundInactive — for
	// work we never performed. A distinct code (not provider_unavailable) so the
	// cause is diagnosable in a rollout. node_draining is a RECOGNIZED code, so
	// the shared transient classifier deliberately does NOT treat it as an
	// infrastructure error to retry-in-place; the caller relocates to another
	// operator via its ordinary reserve failover (the proxy's next-candidate
	// loop / the client's dispatch failover). Retry-After is a rough restart
	// estimate, deliberately not the drain timeout: the caller should go to
	// another operator now, not wait for this one.
	if s.Draining() {
		w.Header().Set("Retry-After", "15")
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "node_draining",
			"this node is shutting down and is not accepting new reservations")
		return
	}

	// Refuse reserves while the upstream model backend is unreachable —
	// issuing a ticket now would just lead to a pay-then-fail on the
	// chat call. The health monitor flips Available() false after
	// llm.health_check.failure_threshold consecutive probe failures (and
	// is false until the first successful probe at boot). 503 so the
	// proxy / client treats it as a transient operator-side condition
	// and can retry or pick another operator.
	//
	// Per-backend gating: image-model reserves consult the image
	// HealthMonitor; text-model reserves consult the text HealthMonitor.
	// Each backend is monitored independently so a text-backend outage
	// does not lock out image generation (and vice versa).
	isImage := s.cfg.Zs.IsImageModel(req.Model)
	var unhealthy bool
	if isImage {
		unhealthy = s.imageProviderHealth != nil && !s.imageProviderHealth.Available()
	} else {
		unhealthy = s.providerHealth != nil && !s.providerHealth.Available()
	}
	if unhealthy {
		// Retry-After ≈ one probe cycle — a rough lower bound on when
		// the next health probe could flip the backend back to
		// available. "server_error" type matches the node's other 503s
		// (see handleAttestation); the proxy keys on the status + the
		// provider_unavailable code, not the OpenAI error type.
		if hc := s.cfg.LLM.HealthCheck.Interval; hc > 0 {
			w.Header().Set("Retry-After", strconv.FormatFloat(hc.Seconds(), 'f', 0, 64))
		}
		writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "provider_unavailable",
			"this operator's model backend is currently unreachable")
		return
	}

	pricing, ok := s.resolveReservePricing(r.Context(), req.Model)
	if !ok {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "unsupported_model",
			"this operator does not serve model "+strconv.Quote(req.Model))
		return
	}

	// Realistic reserve sizing (SPEC.md §3a). The caller (client / proxy)
	// sizes input_count from the actual body plus a tool-loop headroom term,
	// so a small question against a big-context model no longer locks a
	// full-window-worth of escrow. The node CAPS that value at
	// contextWindow − max_output_tokens (the absolute worst case the upstream
	// could bill for one turn) and never raises it. A floor here would sign
	// a count above the payer's own, and a payer refuses any count past its
	// input_count_bound (its count + 10%), so an operator floor set above a
	// payer's would make every short request unreservable. A caller can't
	// under-reserve to steal service: the inference-time input-budget check
	// (input_budget.go) re-measures the decrypted body against this reserved
	// input_count and rejects / cuts off an over-budget request before the
	// operator does unpaid work (at this cap, it forwards within a bounded
	// factor and lets the upstream judge fit; see checkInitialInputBudget). Two cases the caller must still reserve
	// worst-case for — server-side response chains (previous_response_id,
	// whose accumulated history the node can't see) and deep tool loops — are
	// covered by the caller's headroom term and enforced at inference.
	//
	// Resolution order is in resolveReserveCeiling: explicit
	// zs.model_context_windows wins (defense-in-depth lever for tightening
	// below the catalog, or for explicit opt-out via ContextWindow == 0);
	// otherwise discovery fills in. Models that neither source mentions fall
	// through unchanged — the caller's input_count passes through verbatim and
	// the operator accepts the subsidy risk that comes with trusting it.
	if ctxCfg, ok := s.resolveReserveCeiling(r.Context(), req.Model); ok {
		// MaxOutputTokens carries only real chat-output tokens: the
		// tool-path image budget rides MaxPrice separately (microUSDC, via
		// imageToolRateReserveMicroUSDC), not MaxOutputTokens, so it needs
		// no adjustment before the context-ceiling check.
		chatMaxOutput := req.MaxOutputCount
		if ctxCfg.MaxOutputTokens > 0 && chatMaxOutput > ctxCfg.MaxOutputTokens {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error",
				"context_length_exceeded",
				"max_output_tokens exceeds this operator's cap for the model")
			return
		}
		if ctxCfg.ContextWindow > 0 && chatMaxOutput >= ctxCfg.ContextWindow {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error",
				"context_length_exceeded",
				"max_output_tokens must be smaller than the model's context window")
			return
		}
		// carriesTools=false: the caller already folded any tool-loop
		// headroom into input_count, so this is a pure cap of the received
		// value. A ContextWindow of 0 means "no cap declared" — the caller's
		// value survives, preserving the operator-subsidy opt-out.
		req.InputCount = tokenize.ReserveInputCount(
			req.InputCount, false, 0, 0,
			chatMaxOutput, ctxCfg.ContextWindow, 0)
	}

	// long_context (surcharge) tier selection. The tier is decided by the
	// now-final (context-clamped) input_count: at/above the operator's configured
	// threshold, collapse `pricing` to the high rate set; below it, keep the base
	// rates. Done ONCE here — after the clamp fixes input_count, before the rates
	// are converted to microUSDC — so every downstream site (the escrow ceiling
	// and both ticket-pinning sites) reads the tier-correct flat rates
	// automatically. The payer-side verifier derives the identical tier from the
	// same signed input_count (pricing.IsLongContext), so both agree
	// deterministically. A no-op when no tier is configured.
	//
	// basePricing keeps the un-tiered rates, for the ONE downstream site that
	// deliberately does NOT follow the tier: the per-request minimum charge (see
	// computeMinPrice below).
	basePricing := pricing
	pricing = pricing.EffectiveForInput(req.InputCount)

	// Inference rates are USDC. Convert the operator's USD/1M config
	// directly to microUSDC/1M (USDC has 6 decimals, 1 USDC ≈ $1) and
	// pin them into the ticket. The ALGO/USD oracle is not in the
	// ticket-rate path — it's read here for two informational/optional
	// uses: the response's AlgoUSDPrice (so clients can express ALGO
	// network fees in USD) and the µALGO component of the per-request
	// minimum charge (computeMinPrice below). Oracle failure is
	// non-fatal: we still issue the ticket, but treat the reading as
	// absent (algoUSD = 0) so a stale quote can't leak into either
	// surface. oracle.Cached.Price returns the last-known value
	// alongside ErrStale, so we must check the error rather than trust
	// the float — only a nil error means "fresh enough to use".
	rates, err := computeEffectiveRates(pricing)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
		return
	}
	var algoUSD float64
	var fetchedAt time.Time
	if s.oracle != nil {
		if price, at, oerr := s.oracle.Price(r.Context()); oerr == nil {
			algoUSD, fetchedAt = price, at
		} else {
			// Keep the last-fetch timestamp for the reserve log line;
			// algoUSD stays 0 so the µALGO floor and AlgoUSDPrice both
			// drop to 0 for this cycle (SPEC.md §3a "Minimum charge",
			// "Oracle outage").
			fetchedAt = at
		}
	}
	// Read once, so the lamport floor and the sol_usd_price the payer prices
	// its fees at are the same reading.
	var solUSD float64
	if s.solana != nil {
		solUSD = s.solana.solUSD(r.Context())
	}
	maxPrice, err := computeMaxPrice(req.InputCount, req.MaxOutputCount, rates)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
		return
	}
	// Dedicated image route on the parameter-deterministic microUSDC model:
	// override the token-derived ceiling with the exact per-image cost
	// (imageprice.CostMicroUSDC), the same figure the billing path will charge.
	// Priced off the RESOLVED size/quality (imageReserveSizing applies the
	// operator's default/cap knobs), not the raw request — the serve path bills
	// the resolved values, so pricing the raw ones here would under-lock any
	// request that omits a size on a model with default_size set.
	// The token rates pinned on the ticket are vestigial for these tickets.
	imageRateReserve := false
	var imageRate uint64
	if rate, size, quality, ok := s.imageReserveSizing(&req); ok {
		maxPrice = imageprice.CostMicroUSDC(rate, int(req.ImageN), size, quality)
		imageRateReserve = true
		imageRate = rate
	}
	// Image TOOLS (/v1/responses) add a microUSDC image budget ON TOP of the
	// chat-token MaxPrice (max_n × the per-tool cap), since chat tokens and
	// produced images coexist on one receipt. The proxy/client deliberately do
	// NOT fold this into MaxOutputTokens — the node sizes it here from the
	// request's image_tool_budget + the operator's cap. (A model with no image
	// tool configured contributes 0, since CapMicroUSDC is 0.) Mutually
	// exclusive with the dedicated-route override above.
	budget, err := s.imageToolRateReserveMicroUSDC(&req)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", "image-tool budget overflows max_price")
		return
	}
	if budget > 0 {
		if budget > math.MaxUint64-maxPrice {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", "image-tool budget overflows max_price")
			return
		}
		maxPrice += budget
	}

	// Per-call tool-fee reserve (SPEC.md "Per-call tool pricing"): make max_price
	// large enough that the receipt's per-call tool fees (which ride
	// ExtraMicroUSDC and clamp to BaseMax) are actually covered. Two additive
	// worst-case terms, folded into the base ceiling like the image budget:
	//   - node zs_ search/read tools: MaxIterations × the priciest priced zs_ rate
	//     (the loop can't call more than MaxIterations times);
	//   - vendor server-side tools: call_cap × the priciest priced vendor rate,
	//     plus the input-token inflation each call re-prefills
	//     (call_cap × tokens_per_call, priced at the input rate).
	// Each term is 0 unless the model actually prices that class of tool, so a
	// no-tool-pricing model is byte-identical to before.
	toolReserve, terr := s.toolFeeReserveMicroUSDC(req.Model, rates)
	if terr != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", terr.Error())
		return
	}
	if toolReserve > 0 {
		if toolReserve > math.MaxUint64-maxPrice {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", "tool-fee reserve overflows max_price")
			return
		}
		maxPrice += toolReserve
	}

	// Per-request minimum-charge floor (SPEC.md §3a "Minimum charge").
	// min_price = max(token component, µALGO component). The token
	// component (zs.min_charge.output_tokens, default 1000) makes a
	// tiny successful response bill as if it produced that many output
	// tokens — the configurable successor to the old hard-coded 1K
	// output floor. The µALGO component (zs.min_charge.algo_txns,
	// default 0 = off) recovers the operator's per-request on-chain fee
	// burden via the oracle; free models and oracle outages disable it.
	// When min_price exceeds the rate-derived max_price (tiny paid
	// requests), bump max_price so the contract escrows enough USDC to
	// settle at the floor — the invariant min_price <= max_price holds
	// on the wire and at settlement.
	//
	// "Paid" means this ticket can bill real microUSDC, which is what earns the
	// operator's µALGO recovery — and each route names its own basis for it.
	// Reading it off the token rates alone under-reports two of them:
	//
	//   - A dedicated image-route ticket is tokenless: its output is images and
	//     its pinned token rates are zero, so it bills via image_rate. It also
	//     skips the token component outright (minOutputTokens = 0), which would
	//     otherwise floor an image at a rate that bills nothing — or, if the
	//     operator explicitly declared token rates on the image model, at a token
	//     figure the ticket can never produce.
	//   - A CHAT ticket that reserved an image-tool budget bills Σ image_rate for
	//     the images it produces (receipt ExtraMicroUSDC), on top of its chat
	//     tokens. A free chat model (token rates 0) offering paid image tools is
	//     therefore still a paid ticket.
	//
	// The two are mutually exclusive: a model id is either a dedicated image
	// model (`image:`) or a chat model (which may carry `image_tools:`).
	paid := rates.InputMicroUSDCPer1M > 0 || rates.OutputMicroUSDCPer1M > 0
	minOutputTokens := s.cfg.Zs.MinCharge.OutputTokens
	switch {
	case imageRateReserve:
		paid = imageRate > 0
		minOutputTokens = 0
	case budget > 0:
		paid = true
	case toolReserve > 0:
		// A token-free chat model that only prices per-call tools (vendor or zs_)
		// still bills real microUSDC via the receipt's tool-fee line, so it earns
		// the µALGO min-charge recovery — same rationale as the image-tool budget.
		paid = true
	}
	// The minimum charge is sized off the BASE rates even for a long-context
	// ticket. min_price is a per-request floor that recovers fixed costs (the
	// settle txn's µALGO, a token-denominated minimum), not a per-token price, so
	// there is nothing for the surcharge to apply to — and a long-context request
	// bills orders of magnitude above any floor, so the tier can never bind here
	// anyway. Keeping it base-sized means a request the settle path steps back
	// down to base rates (see settleTokenRates) isn't left floored at a
	// tier-inflated minimum. It also stays under the payer's min_charge_bound,
	// which is computed against the ticket's own (tier) output rate.
	baseRates, err := computeEffectiveRates(basePricing)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
		return
	}
	minPrice, err := computeMinPrice(baseRates, minOutputTokens, s.cfg.Zs.MinCharge.AlgoTxns, algoUSD, paid)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
		return
	}
	if s.solana != nil {
		// algo_txns is refused on Solana, so this is the rail's whole fee
		// component.
		lamportFloor, err := computeLamportFloorMicroUSDC(paid, s.cfg.Zs.MinCharge.Lamports, solUSD)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
			return
		}
		minPrice = max(minPrice, lamportFloor)
	}
	if minPrice > maxPrice {
		maxPrice = minPrice
	}

	// Additive protocol-fee model: the operator's rates are NET, so maxPrice
	// above is the operator's base ceiling (baseMax). The payer pays the
	// protocol fee on top, so the escrow must be grossed up to cover
	// base + fee — the on-chain settlement then pays operator=base,
	// treasury=netFee, and refunds the remainder to the payer. (The HAY fee
	// discount is retired, so netFee == grossFee and there is no discount
	// portion in the refund.) baseMax is carried through to the receipt
	// so chargeFor clamps the actual charge to the base ceiling, never letting it
	// eat the fee headroom. feeBps is read from the escrow contract at startup
	// (RefreshConfig); 0 — or no escrow client (ticket-only test mode) — means no
	// gross-up. A mid-flight admin fee *increase* is the one case the cached
	// value can lag (rare, admin-gated, capped at 2000 bps); the contract's
	// settle-time assertion catches it and the ticket simply settles lower or
	// lapses. See proto/SPEC.md §3a "Protocol fee". On Solana feeBps is the
	// program Config's fee_bps, read once at boot.
	baseMax := maxPrice
	if feeBps, ok := s.protocolFeeBps(); ok {
		maxPrice, err = grossUpForFee(baseMax, feeBps)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "price_overflow", err.Error())
			return
		}
	}

	// A free Solana turn opens nothing (open refuses max_price 0), so the
	// node's own budget rations it, in tokens. Only a model that prices
	// nothing is free: a priced model a request prices at zero (a zero
	// min_charge and no output asked, say) is refused, since serving it would
	// give away what the operator prices; so is an image model, which has no
	// tokens to count. Ahead of the funds gates, whose reads a spent budget
	// makes pointless.
	zeroPrice := s.solana != nil && maxPrice == 0
	if m, ok := s.cfg.Zs.Models[req.Model]; zeroPrice && (paid || (ok && m.Image != nil)) {
		writeOpenAIError(w, http.StatusBadRequest, "invalid_request_error", "invalid_reserve",
			"this reserve prices at zero, which the Solana escrow does not take")
		return
	}
	free := zeroPrice
	// A credit buys a free turn a share of the budget that turns without
	// one can't spend. One on a priced reserve, or on Algorand, is ignored:
	// it is spent only on the free turn it was attached for.
	var credit heldCredit
	if free && len(req.FreeCredit) > 0 {
		if credit, err = s.freeCredits.check(req.FreeCredit); err != nil {
			s.cm.RecordFreeCredit(creditOutcome(err))
			status, code, msg := creditRefusal(err)
			writeOpenAIError(w, status, "invalid_request_error", code, msg)
			return
		}
		s.cm.RecordFreeCredit("accepted")
	}
	if free {
		if wait, spent, shareOnly := s.freeBudget.exhausted(credit.key != ""); spent {
			s.cm.RecordFreeBudget("exhausted")
			resetsIn := max(math.Ceil(wait.Seconds()), 1)
			w.Header().Set("Retry-After", strconv.FormatFloat(resetsIn, 'f', 0, 64))
			what := "this operator's free tier for the day is spent"
			if shareOnly {
				what = "this operator's free tier for requests without a free credit is spent for the day"
			}
			// 429, not free_quota_exhausted's 403: the budget is this node's,
			// so another node may serve the turn.
			writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeFreeBudgetExhausted,
				fmt.Sprintf("%s; it resets at 00:00 UTC, in %s. "+
					"Another operator may still serve free requests, or switch to a paid model.",
					what, humanizeWait(time.Duration(resetsIn)*time.Second)))
			return
		}
	}

	// An agent has no money of its own to check, so its grant is checked in
	// place of the two gates below. That a grant's owner listed its key is
	// what makes it no free identity, as the opt-in does a payer.
	if !from.none() && s.refuseGrant(w, r, &req, from, maxPrice, free, strike) {
		return
	}
	// Funds binding: gate the ticket slot on the payer holding a prepaid-pool
	// opt-in (SPEC.md §3a). This is the scarce on-chain resource that
	// turns the authenticated payer_addr into sybil resistance — a signature
	// alone is free to mint. Placed after the cheap in-memory checks (pricing /
	// health / ceiling) so a chain read is never spent on a request that would
	// 400/503 anyway, and before the stateful slot table. Cache-hot in steady
	// state; a cold miss is single-flighted and budgeted, failing closed on
	// budget exhaustion rather than amplifying a key-rotating flood into an
	// algod storm. Sybil-robust only once require_payer_sig is also on — an
	// unauthenticated payer_addr is spoofable, so the gate would key on a claim.
	if s.escrow != nil && s.cfg.Zs.RequirePayerOptIn && s.fundsGate != nil && from.none() {
		optedIn, err := s.fundsGate.OptedIn(r.Context(), req.PayerAddr)
		switch {
		case errors.Is(err, ErrColdMissBudget):
			s.cm.RecordFundsGate("cold_miss_budget")
			w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "payer_optin_unavailable",
				"payer opt-in verification is temporarily unavailable; retry shortly")
			return
		case err != nil:
			// Transient opt-in probe failure (algod). Fail closed too — admitting
			// an unverified payer here would reopen the hole the gate closes — but
			// as a 503 so the caller retries rather than treating it as a hard
			// refusal.
			s.cm.RecordFundsGate("chain_error")
			s.log.Warn("reserve: payer opt-in check failed", slog.Any("err", err))
			w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "payer_optin_unavailable",
				"payer opt-in verification is temporarily unavailable; retry shortly")
			return
		case !optedIn:
			// Opt-in ≠ funded: this is 403 payer_not_opted_in, not
			// payer_not_funded — a drained-but-opted-in pool passes here and
			// fails later at open(). The client should prompt a deposit.
			s.cm.RecordFundsGate("not_opted_in")
			// Penalty box: a low-weight strike — a real user mid-first-deposit
			// hits this occasionally (it decays), but repeated not-opted-in
			// probing is a cheap sybil signal.
			if s.penaltyBox != nil && sigVerified {
				strike(s.penaltyBox.RecordNotOptedIn)
			}
			writeOpenAIError(w, http.StatusForbidden, "invalid_request_error", "payer_not_opted_in",
				"payer has no prepaid-pool opt-in in the escrow app; deposit before reserving")
			return
		}
	}
	// A Solana payer's USDC account must be able to take the ending's
	// refund (tokenAccountChecker). Not behind require_payer_opt_in: what it
	// guards is the node's rent, not sybil resistance. A grant takes its own
	// refunds, and one whose account can't reads as holding no USDC, which
	// refuses the reserve above.
	if s.solana != nil && from.none() {
		usable, err := s.solana.accounts.OptedIn(r.Context(), req.PayerAddr)
		switch {
		case err != nil:
			// Fail closed as a retryable 503, as the opt-in gate does.
			if errors.Is(err, ErrColdMissBudget) {
				s.cm.RecordFundsGate("cold_miss_budget")
			} else {
				s.cm.RecordFundsGate("chain_error")
				s.log.Warn("reserve: payer token account check failed", slog.Any("err", err))
			}
			w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "payer_optin_unavailable",
				"payer token account verification is temporarily unavailable; retry shortly")
			return
		case !usable:
			s.cm.RecordFundsGate("usdc_account_unusable")
			// The not-opted-in strike, for the same reason: a real payer
			// creating its account hits this once, a prober repeatedly.
			if s.penaltyBox != nil && sigVerified {
				strike(s.penaltyBox.RecordNotOptedIn)
			}
			writeOpenAIError(w, http.StatusForbidden, "invalid_request_error", "payer_usdc_account_unusable",
				"payer's USDC token account is missing, frozen, or not of the escrow's mint; create or thaw it before reserving")
			return
		}
	}
	// The blockhash is read before a slot is held, so a slow RPC holds
	// none.
	var blockhash rpc.Blockhash
	if s.solana != nil && !free {
		if blockhash, err = s.solana.blockhash.get(r.Context()); err != nil {
			s.log.Error("reserve: read blockhash failed", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "compose_open",
				"failed to compose open offer")
			return
		}
	}

	// Free-ticket quota. A maxPrice == 0 reserve buys inference the payer
	// escrows nothing for, so the contract rations those per payer per 24h
	// window. It enforces that at open() — which is AFTER we've signed the open
	// group and handed it over — so check it here and refuse cleanly instead of
	// letting the caller burn a txn on a revert and strand the reserve slot
	// until the open watchdog reaps it. Cache-hot in steady state; a cold miss
	// is budgeted, and the projection is decremented locally on each free ticket
	// this node issues (see freeQuotaGate). Placed with the other chain-read
	// gates and before the stateful slot table, same as the funds gate.
	if s.escrow != nil && maxPrice == 0 && s.freeQuota != nil {
		quota, err := s.freeQuota.Allowance(r.Context(), req.PayerAddr)
		switch {
		case errors.Is(err, ErrColdMissBudget):
			s.cm.RecordFreeQuota("cold_miss_budget")
			w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "free_quota_unavailable",
				"free-ticket quota verification is temporarily unavailable; retry shortly")
			return
		case err != nil:
			// Fail closed, as a 503 so the caller retries. Admitting an
			// unverified free reserve here just moves the refusal to a revert the
			// caller pays for.
			s.cm.RecordFreeQuota("chain_error")
			s.log.Warn("reserve: free-ticket quota check failed", slog.Any("err", err))
			w.Header().Set("Retry-After", strconv.FormatFloat(coldMissRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusServiceUnavailable, "server_error", "free_quota_unavailable",
				"free-ticket quota verification is temporarily unavailable; retry shortly")
			return
		case quota.Remaining == 0:
			s.cm.RecordFreeQuota("exhausted")
			// 403, NOT 429, even though this is a rate limit — it's payer-scoped
			// and network-wide, so it matches payer_not_opted_in, not
			// no_capacity / payer_slot_cap. A 429 tells a caller "this operator is
			// busy, back off or try another", and both of those are futile here:
			// the cap is enforced by the contract against the payer, so every
			// other node refuses the same payer identically, and the wait is up to
			// a full day rather than the seconds a busy pool implies. Clients act
			// on that distinction (the reference client silently retries and fails
			// over on 429), so the status is what keeps a quota refusal from
			// looking like congestion.
			//
			// Retry-After is still set — it's the honest reset time and costs
			// nothing — but the message carries it too, since Retry-After is
			// conventionally read only on 429/503.
			resetsIn := math.Ceil(time.Until(quota.WindowEndsAt).Seconds())
			if resetsIn < 1 {
				resetsIn = 1
			}
			w.Header().Set("Retry-After", strconv.FormatFloat(resetsIn, 'f', 0, 64))
			// The copy is user-facing: a client with no catalog entry for this
			// code renders the server message verbatim. Name the cap from the
			// contract's own answer rather than a node-side constant, and the
			// wait in human units — this window runs up to a full day, so raw
			// seconds would read as noise.
			writeOpenAIError(w, http.StatusForbidden, "invalid_request_error", "free_quota_exhausted",
				fmt.Sprintf("daily free-request limit reached (%d per 24 hours); it resets in %s. "+
					"This limit is protocol-wide, so other operators will refuse too — switch to a paid "+
					"model to continue.", quota.CapPerDay, humanizeWait(time.Duration(resetsIn)*time.Second)))
			return
		}
	}

	// Generate K and ticket_id. These are the two pieces of secret material
	// introduced by the reserve endpoint; both must be unpredictable so an
	// attacker cannot pre-guess a ticket_id to consume or a K to forge the
	// commit_k.
	var key [wire.ResponseKeySize]byte
	if _, err := rand.Read(key[:]); err != nil {
		s.log.Error("reserve: rand for response key failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "rand", "failed to generate response key")
		return
	}
	if s.solana == nil {
		if _, err := rand.Read(tidRaw[:]); err != nil {
			s.log.Error("reserve: rand for ticket id failed", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "rand", "failed to generate ticket id")
			return
		}
	}
	ticketID := base64.StdEncoding.EncodeToString(tidRaw[:])

	expiresAt, err := s.tickets.Reserve(ticketID, ReserveParams{
		Key:            key,
		MaxPrice:       maxPrice,
		BaseMax:        baseMax,
		MinPrice:       minPrice,
		InputRate:      rates.InputMicroUSDCPer1M,
		OutputRate:     rates.OutputMicroUSDCPer1M,
		CacheReadRate:  rates.CacheReadMicroUSDCPer1M,
		InputCount:     req.InputCount,
		MaxOutputCount: req.MaxOutputCount,
		// Image-tool budgets ride the plaintext reserve request only
		// (not the signed ticket). The budget rides MaxPrice (microUSDC)
		// additively — max_n × per-image cap was folded into MaxPrice at
		// reserve time, NOT into MaxOutputTokens; we just record the raw
		// counts so the Responses tool loop can enforce per-tool
		// consumption in-process.
		ImageToolBudget: req.ImageToolBudget,
		ImageEditBudget: req.ImageEditToolBudget,
		// Capture the long-context threshold and the BASE rates as they stand
		// right now, so the settle path can step this ticket back down without
		// re-resolving pricing (which at settle would depend on live upstream
		// discovery and on the operator not having repriced since). baseRates
		// was already computed above for computeMinPrice; basePricing is the
		// pre-EffectiveForInput copy. A model with no tier records
		// ThresholdTokens 0 and the rates are never read.
		BaseTier: BaseTierRates{
			ThresholdTokens: basePricing.LongContextThresholdTokens,
			InputRate:       baseRates.InputMicroUSDCPer1M,
			OutputRate:      baseRates.OutputMicroUSDCPer1M,
			CacheReadRate:   baseRates.CacheReadMicroUSDCPer1M,
		},
		// Record the bound version the caller sized input_count with so the
		// inference-time budget check re-measures the body with the SAME
		// function. Validated above — an unsupported version is rejected rather
		// than silently downgraded, since downgrading to v1 would reject a
		// correctly-sized v2 caller on the very bodies v2 exists to tighten.
		InputBoundVersion: req.InputBoundVersion,
		Model:             req.Model,
		// Pin the reply-to for this ticket, taking the already-parsed
		// recipient's String() rather than req.ProxyRecipient so the stored
		// value is by construction the form the parser accepted. SPEC §1792
		// already requires the caller to reuse this identity as the sealed
		// request's reply_to_public_key; verifyReplyTo enforces it.
		ProxyRecipient: proxyRecipient.String(),
		// Per-payer slot cap: the authenticated payer bounds its own concurrent
		// slots for the model, so one opted-in payer can't hold the whole pool.
		// Empty in non-escrow admission — the store then leaves the cap inert.
		PayerAddr: req.PayerAddr,
		// Gate the abuse penalty box on a proven identity — only a
		// signature-verified reserve may contribute an abandon strike, so an
		// unsigned transition-period reserve can't frame a spoofed payer_addr.
		SigVerified: sigVerified,
		// The node's own id: a zero or foreign one was refused above.
		Deployment: req.Deployment,
		Grant:      from,
		Free:       free,
		FreeCredit: credit,
	})
	if err != nil {
		if errors.Is(err, ErrFreeInFlightCap) {
			// The node is busy with free work, and a slot frees as each
			// free turn finishes, so this is no_capacity with its short wait.
			s.cm.RecordFreeBudget("in_flight_cap")
			w.Header().Set("Retry-After", strconv.FormatFloat(capacityRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeNoCapacity,
				"operator is at capacity for free requests; retry shortly")
			return
		}
		if errors.Is(err, ErrTicketIDTaken) {
			writeOpenAIError(w, http.StatusConflict, "invalid_request_error", "ticket_id_taken",
				"this node already holds a ticket with that ticket_id; re-reserve with a fresh one")
			return
		}
		if errors.Is(err, ErrNoCapacity) {
			// Capacity denial — the model was at its max_active_tickets
			// ceiling. Surface it on /metrics so operators can alert on
			// callers being turned away (the gauge collector shows the
			// utilization that led here; this counter is the actionable edge).
			s.cm.RecordCapacityDenied(req.Model)
			// Retry-After hint: a small fixed value (see capacityRetryAfter).
			// A full pool is almost always active inference; slots free on
			// Release as each request completes, so the realistic wait is a
			// few seconds, not the ticket TTL.
			w.Header().Set("Retry-After", strconv.FormatFloat(capacityRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodeNoCapacity,
				"operator is at capacity; retry shortly")
			return
		}
		if errors.Is(err, ErrPayerSlotCap) {
			// This payer is already holding its per-model concurrent-slot cap
			// — distinct from model-wide no_capacity. Same 429 + short
			// Retry-After (slots free as this payer's own inflight requests
			// complete), but a distinct code so the payer/operator can tell
			// "you're holding too many at once" from "the model is busy".
			s.cm.RecordPayerSlotCapDenied(req.Model)
			// Penalty box: a medium-weight strike — a sustained attempt to exceed
			// a fair share. Decays, so a legitimate bursty payer isn't banned.
			if s.penaltyBox != nil && sigVerified {
				strike(s.penaltyBox.RecordSlotCapTrip)
			}
			w.Header().Set("Retry-After", strconv.FormatFloat(capacityRetryAfter.Seconds(), 'f', 0, 64))
			writeOpenAIError(w, http.StatusTooManyRequests, "invalid_request_error", transient.BusyCodePayerSlotCap,
				"too many concurrent reserves for this payer; retry shortly")
			return
		}
		s.log.Error("reserve: ticket store error", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "ticket_store", err.Error())
		return
	}

	// Slot reserved — record the replay nonce (verified-signature reserves
	// only). From here a replay of the identical sealed body is refused 409;
	// the deferred release above no longer fires. A later failure (signing /
	// compose) leaves the slot to TTL-expire and the nonce recorded, which is
	// correct: the client does not retry the same body on a 5xx.
	if sigVerified {
		s.replayGuard.commit(req.ProxyRecipient)
		replayCommitted = true
	}

	commit := ticket.CommitResponseKey(key)
	// MaxOutputCount on the ticket MUST match req.MaxOutputCount
	// verbatim — the proxy's validateTicketShape compares the two and
	// rejects a ticket whose value differs. max_price is the operator's
	// base ceiling (exact rate-based, no output round-up; bumped to cover
	// min_price when that floor is larger) THEN grossed up by the protocol
	// fee so the escrow covers base + fee under the additive model; min_price
	// carries the actual per-request base floor (token + µALGO components — see
	// computeMinPrice).
	tkt := ticket.Ticket{
		TicketID:       ticketID,
		OperatorID:     s.cfg.Zs.OperatorID,
		NodeID:         s.cfg.Zs.NodeID,
		InputCount:     req.InputCount,
		MaxOutputCount: req.MaxOutputCount,
		InputRate:      rates.InputMicroUSDCPer1M,
		OutputRate:     rates.OutputMicroUSDCPer1M,
		CacheReadRate:  rates.CacheReadMicroUSDCPer1M,
		MaxPrice:       maxPrice,
		MinPrice:       minPrice,
		ExpiresAt:      expiresAt.Unix(),
		Model:          req.Model,
		Stream:         req.Stream,
		CommitK:        base64.StdEncoding.EncodeToString(commit[:]),
		// Never zero: the reserve was refused above unless it named this
		// node's deployment.
		Deployment: req.Deployment,
	}
	// Tag the signed ticket so the route is self-describing on the wire (v2),
	// keeping both directions consistent with the receipt the same request
	// produces. An image-rate ticket has no token input (InputUsageType None)
	// and prices the whole output as images; everything else is token-shaped
	// input and output (the only other UsageType the node issues today).
	if imageRateReserve {
		tkt.InputUsageType = ticket.UsageTypeNone
		tkt.OutputUsageType = ticket.UsageTypeImages
	} else {
		tkt.InputUsageType = ticket.UsageTypeTokens
		tkt.OutputUsageType = ticket.UsageTypeTokens
	}
	if err := tkt.Sign(r.Context(), s.signer(), s.cfg.Zs.SigningAddr); err != nil {
		// Can't proceed without a signed ticket; free the slot so we don't
		// leak capacity on a transient signing failure.
		s.tickets.Release(ticketID)
		s.log.Error("reserve: ticket signing failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "sign", "failed to sign ticket")
		return
	}

	// Info-level: one line per admitted ticket with the caller's declared
	// sizing and the microUSDC ceiling we just signed them up to. This is
	// the counterpart to the proxy's "zs request paid" — it lets the
	// operator watch what's being reserved (and therefore paid on as a
	// maximum) in real time, before inference runs. The eventual receipt
	// will bill a clamped amount based on the actual usage.
	feeAttrs := []any{
		slog.Uint64("algo_txn_cost_microalgos", s.cfg.Zs.MinCharge.AlgoTxns*algorandMinTxnFeeMicroAlgos),
		slog.Float64("algo_usd", algoUSD),
		slog.Time("algo_usd_at", fetchedAt),
	}
	if s.solana != nil {
		feeAttrs = []any{
			slog.Uint64("min_charge_lamports", s.cfg.Zs.MinCharge.Lamports),
			slog.Float64("sol_usd", solUSD),
		}
	}
	s.log.Info("zs ticket reserved", append([]any{
		slog.String("ticket_id", ticketID),
		slog.String("model", req.Model),
		slog.Uint64("input_count", req.InputCount),
		slog.Uint64("max_output_count", req.MaxOutputCount),
		slog.Float64("input_rate_usd_per_1m", pricing.InputRate),
		slog.Float64("output_rate_usd_per_1m", pricing.OutputRate),
		slog.Uint64("input_rate_microusdc_per_1m", rates.InputMicroUSDCPer1M),
		slog.Uint64("output_rate_microusdc_per_1m", rates.OutputMicroUSDCPer1M),
		slog.Uint64("max_price_microusdc", maxPrice),
		slog.Uint64("min_price_microusdc", minPrice),
		slog.Uint64("min_charge_output_tokens", s.cfg.Zs.MinCharge.OutputTokens),
	}, append(feeAttrs,
		slog.Bool("stream", req.Stream),
		slog.Time("expires_at", expiresAt))...)...)

	// Wrap K_response to the proxy's age recipient. Same age primitive
	// ResponseSealer uses for X-Zs-Response-Key; the early delivery
	// is what lets the proxy compute the admission tag on its sealed
	// request (which it couldn't if K only arrived with the response).
	wrappedKey, err := wrapResponseKeyForProxy(proxyRecipient, key)
	if err != nil {
		s.tickets.Release(ticketID)
		s.log.Error("reserve: wrap response key failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "wrap_response_key",
			"failed to wrap response key for proxy")
		return
	}

	// Pre-sign the open() AppCall (gtxn[1]) of the open group so the
	// proxy can complete + submit without holding the operator's
	// signing key. See SPEC.md "Operator authentication".
	// Skipped when escrow_app_id == 0 (ticket-only admission, no
	// on-chain escrow).
	var presignedOpenTxn string
	if s.escrow != nil && req.PayerAddr != "" {
		group, err := s.escrow.ComposeOpenGroup(r.Context(), escrow.OpenArgs{
			TicketIDRaw:            tidRaw[:],
			OperatorID:             s.cfg.Zs.OperatorID,
			NodeID:                 s.cfg.Zs.NodeID,
			PayerAddr:              req.PayerAddr,
			GrantID:                from.id,
			MaxPrice:               maxPrice,
			ExpiresAt:              uint64(expiresAt.Unix()),
			SettlementGraceSeconds: 0,
		}, algo.SignWithAccountForATC(s.keystore, s.cfg.Zs.SigningAddr), s.cfg.Zs.SigningAddr)
		if err != nil {
			s.tickets.Release(ticketID)
			s.log.Error("reserve: compose open group failed", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "compose_open",
				"failed to pre-sign open group")
			return
		}
		presignedOpenTxn, err = escrow.EncodeOpenGroup(group)
		if err != nil {
			s.tickets.Release(ticketID)
			s.log.Error("reserve: encode open group failed", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "encode_open",
				"failed to encode pre-signed open group")
			return
		}
	}
	if s.solana != nil && !free {
		// payerKey parsed it above.
		payer := solana.PublicKey(payerPub)
		var offer solanaOffer
		presignedOpenTxn, offer, err = s.solana.offer(r.Context(), blockhash, s.cfg.Zs.OperatorID, s.cfg.Zs.NodeID, tidRaw, payer, from.account, maxPrice, expiresAt.Unix())
		if err == nil {
			err = s.tickets.SetOpenOffer(ticketID, offer)
		}
		if err != nil {
			s.tickets.Release(ticketID)
			s.log.Error("reserve: compose open offer failed", slog.Any("err", err))
			writeOpenAIError(w, http.StatusInternalServerError, "server_error", "compose_open",
				"failed to compose open offer")
			return
		}
	}

	// Seal the whole response to the caller's proxy_recipient. presigned_open_txn
	// names the payer address outright (gtxn[0] sender + open()'s payerAddr ABI
	// arg), so a plaintext response would hand a forwarding relay the payer it
	// could bind to the client IP it already holds — the link the sealed request
	// was supposed to close. See SPEC.md § 3f.
	resp := ticket.ReserveResponse{
		Ticket:             tkt,
		WrappedResponseKey: wrappedKey,
		PreSignedOpenTxn:   presignedOpenTxn,
	}
	if s.solana == nil {
		resp.AlgoUSDPrice = algoUSD
	} else {
		// A Solana node's reading is SOL/USD, which AlgoUSDPrice must not carry.
		resp.SOLUSDPrice = solUSD
	}
	plaintextResp, err := json.Marshal(resp)
	if err != nil {
		s.tickets.Release(ticketID)
		s.log.Error("reserve: marshal response failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "marshal_reserve_response",
			"failed to marshal reserve response")
		return
	}
	sealedResp, err := wire.SealReserveResponse(plaintextResp, proxyRecipient)
	if err != nil {
		s.tickets.Release(ticketID)
		s.log.Error("reserve: seal response failed", slog.Any("err", err))
		writeOpenAIError(w, http.StatusInternalServerError, "server_error", "seal_reserve_response",
			"failed to seal reserve response")
		return
	}
	// Past the last early return: this reserve is being handed out, so charge it
	// against the payer's cached free-ticket projection. Same guard as the gate
	// above. Done here rather than at Reserve() so a failure between the two
	// doesn't lock a payer out of a slot they never received. A reserve the
	// caller then abandons still counts until the entry's short TTL refreshes —
	// erring toward refusing early, never toward over-issuing.
	if s.escrow != nil && maxPrice == 0 && s.freeQuota != nil {
		s.freeQuota.Consumed(req.PayerAddr)
	}
	if !from.none() && !free {
		s.grants.Opened(from, req.PayerAddr, maxPrice)
	}

	w.Header().Set("Content-Type", wire.SealedReserveResponseContentType)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(sealedResp)
}

// payerKey is the Ed25519 key a payer address spells on the node's rail.
// The signature verify reads it, so a Solana payer's base58 key and an
// Algorand payer's base32 address need no second decode.
func (s *Server) payerKey(addr string) (ed25519.PublicKey, error) {
	if s.solana != nil {
		k, err := solana.ParsePublicKey(addr)
		if err != nil {
			return nil, err
		}
		return k[:], nil
	}
	a, err := algotypes.DecodeAddress(addr)
	if err != nil {
		return nil, err
	}
	return a[:], nil
}

// protocolFeeBps is the fee max_price is grossed up by: the Algorand app's
// pfee or the Solana Config's fee_bps. False with neither escrow, the
// ticket-only test mode, where nothing is grossed up.
func (s *Server) protocolFeeBps() (uint64, bool) {
	switch {
	case s.solana != nil:
		return uint64(s.solana.rail.Config.FeeBps), true
	case s.escrow != nil:
		return s.escrow.ProtocolFeeBps, true
	}
	return 0, false
}

// signer signs tickets as the node's signing address, with the key of its
// rail.
func (s *Server) signer() ticket.BytesSigner {
	if s.solana != nil {
		return s.solana.rail.Keys
	}
	return s.keystore
}

// wrapResponseKeyForProxy age-encrypts K_response to the proxy's
// declared recipient and returns the base64 wire form. Mirrors the
// pattern proto.ResponseSealer uses for X-Zs-Response-Key; we
// keep this helper local because the reserve path is the only
// non-response caller of the same primitive.
func wrapResponseKeyForProxy(recipient age.Recipient, key [wire.ResponseKeySize]byte) (string, error) {
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, recipient)
	if err != nil {
		return "", err
	}
	if _, err := w.Write(key[:]); err != nil {
		return "", err
	}
	if err := w.Close(); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(buf.Bytes()), nil
}

// imageToolRateReserveMicroUSDC returns the microUSDC image budget for the
// RATE-basis image tools on this chat model: ImageToolBudget × the gen tool's
// per-image cap + ImageEditToolBudget × the edit tool's cap (cap = imageRate ×
// Factor(max_size, max_quality), the worst-case per-image figure). The reserve
// adds this to the chat-token MaxPrice; the billing path charges the actual
// Σ Factor(clamped) ≤ this cap, so AmountCharged ≤ MaxPrice always holds.
// A tool with no rate has a 0 cap (CapMicroUSDC) and contributes 0.
//
// budget × cap is overflow-checked (checkedMul): req.ImageToolBudget is
// caller-supplied (the proxy/client clamp it to 64, but a direct/adversarial
// caller need not), so a crafted huge budget must error here rather than wrap
// and silently under-size MaxPrice. (The chat-token path is protected the same
// way downstream via ceilMulDiv.)
func (s *Server) imageToolRateReserveMicroUSDC(req *ticket.ReserveRequest) (uint64, error) {
	var total uint64
	if req.ImageToolBudget > 0 {
		if tc, ok := s.cfg.Zs.ImageToolConfigFor(req.Model, false); ok {
			gen, err := checkedMul(req.ImageToolBudget, tc.CapMicroUSDC())
			if err != nil {
				return 0, err
			}
			total = gen
		}
	}
	if req.ImageEditToolBudget > 0 {
		if tc, ok := s.cfg.Zs.ImageToolConfigFor(req.Model, true); ok {
			editBudget, err := checkedMul(req.ImageEditToolBudget, tc.CapMicroUSDC())
			if err != nil {
				return 0, err
			}
			if editBudget > math.MaxUint64-total {
				return 0, errors.New("image-tool budget overflow")
			}
			total += editBudget
		}
	}
	return total, nil
}

// toolFeeReserveMicroUSDC returns the additive max_price headroom needed to
// cover this model's per-call tool fees (SPEC.md "Per-call tool pricing") so the
// receipt's ExtraMicroUSDC tool fees stay within BaseMax. Two worst-case terms:
// node zs_ tools (max_tool_iterations × the priciest priced zs_ rate) and vendor
// server-side tools (call_cap × the priciest priced vendor rate, plus the
// input-token inflation call_cap × tokens_per_call priced at the input rate).
// Each is 0 unless the model prices that class of tool, so an unpriced model
// returns 0 (byte-identical reserve). Note the zs_ term is sized per ITERATION,
// not per call: a single iteration can emit parallel zs_ calls, so heavy parallel
// tool use can bill past this headroom — the receipt's BaseMax clamp keeps the
// payer safe (amount_charged ≤ max_price holds), the operator just absorbs the
// overage.
func (s *Server) toolFeeReserveMicroUSDC(model string, rates effectiveRates) (uint64, error) {
	tp := s.cfg.ResolveToolPricing(model)
	// The zs_ fee reserve is sized by max_tool_iterations, but ONLY when the
	// builtin-tool loop is actually enabled — the exact condition under which the
	// node advertises max_tool_iterations on /v1/zs/details (handleDetails) and
	// under which zs_ tools can run and accrue fees. Pass 0 when disabled so the
	// reserve, the advertisement, and the payer-side verifier's reproduction all
	// agree (no zs_ term). Delegate to the shared golden-vectored primitive so
	// node and proxy/client never drift.
	var iters int
	if s.tools != nil && s.cfg.Zs.BuiltinTools.IsEnabled() && s.tools.Len() > 0 {
		iters = s.cfg.Zs.BuiltinTools.MaxIterations
	}
	if iters < 0 {
		iters = 0
	}
	// Vendor headroom is folded in ONLY when vendor handling is active — the exact
	// condition under which the receipt bills vendor fees (VendorRate) and the node
	// advertises the vendor sizing fields (VendorToolCallCap / CatchAll /
	// TokensPerCall in advertisedModels). With vendor.enabled:false the operator
	// passes vendor tools through UNBILLED, so reserving (and signing) headroom the
	// receipt will never charge would both over-lock the payer AND desync the
	// payer-side verifier — which reproduces 0 from the gated-out advertisement —
	// into a C1 false-reject. Gate here so reserve == advertise == bill.
	var callCap, maxVendorRate, tokensPerCall uint64
	if tp.VendorActive {
		callCap = uint64(tp.CallCap)
		maxVendorRate = tp.MaxVendorRateMicroUSDC()
		tokensPerCall = uint64(tp.TokensPerCall)
	}
	return pricing.ToolFeeReserveMicroUSDC(
		uint64(iters),
		tp.MaxZsRateMicroUSDC(),
		callCap,
		maxVendorRate,
		tokensPerCall,
		rates.InputMicroUSDCPer1M,
	)
}

// imageReserveSizing returns everything needed to size a dedicated-route image
// reserve (gen or edit): the per-1024²-standard microUSDC rate, plus the
// size/quality the serve path will actually bill — the request's values
// resolved through the model's default_size/max_size/default_quality/
// max_quality knobs (effectiveImageSizeQuality). Resolving here is what keeps
// the ceiling and the charge equal: pricing the reserve from the RAW request
// while billing the resolved values under-locks every request that omits a
// size on a model with default_size set (it reserves at the 1024²-standard
// reference and bills at the default), which the serve gate then rejects with
// image_budget_exceeded.
//
// ok=true only when the request is a microUSDC-rate image reserve: ImageN > 0
// and the model advertises the relevant image_rate / image_edit_rate.
// Non-image models return ok=false. A deliberately-free rate route returns
// (0, …, true).
func (s *Server) imageReserveSizing(req *ticket.ReserveRequest) (rate uint64, size, quality string, ok bool) {
	if req.ImageN == 0 {
		return 0, "", "", false
	}
	img, found := s.cfg.Zs.ImageModelFor(req.Model)
	if !found {
		return 0, "", "", false
	}
	if req.ImageEdit {
		if !img.UsesEditRate() {
			return 0, "", "", false
		}
		rate = img.EditRateMicroUSDC()
	} else {
		if !img.UsesRate() {
			return 0, "", "", false
		}
		rate = img.RateMicroUSDC()
	}
	size, quality = effectiveImageSizeQuality(img, req.ImageSize, req.ImageQuality)
	return rate, size, quality, true
}

// maxReserveImageN is an absolute backstop on a dedicated-route image
// reserve's image_n — far above any real request or per-model max_n, low
// enough that uint64 imageprice math (and the int(ImageN) sizing conversion)
// can't overflow into a too-small MaxPrice.
const maxReserveImageN = 100_000

// validateReserveRequest enforces the invariants required for pricing math
// and the ticket's cryptographic commitments.
func validateReserveRequest(req *ticket.ReserveRequest, allowZeroInputTokens bool) error {
	if req.Model == "" {
		return errors.New("model is required")
	}
	if !allowZeroInputTokens && req.InputCount == 0 {
		return errors.New("input_count must be > 0")
	}
	// A dedicated-route image reserve priced by the microUSDC model (ImageN > 0)
	// carries no token budget — MaxPrice is sized from imageprice, not
	// max_output_tokens — so 0 is allowed there.
	if req.MaxOutputCount == 0 && req.ImageN == 0 {
		return errors.New("max_output_count must be > 0")
	}
	// Absolute backstop on ImageN. The per-model image.max_n is the real cap
	// (enforced at serve time); this only fences off a degenerate value that
	// would overflow the uint64 imageprice math (or the int(ImageN) sizing
	// conversion) into a too-small MaxPrice. No real request approaches it.
	if req.ImageN > maxReserveImageN {
		return fmt.Errorf("image_n exceeds the maximum of %d", maxReserveImageN)
	}
	if req.ProxyRecipient == "" {
		return errors.New("proxy_recipient is required (age public key for wrapped_response_key delivery)")
	}
	// Reject an input_bound_version this build doesn't implement rather than
	// silently falling back to v1. A caller that sized with a bound we can't
	// reproduce would be measured against the wrong function at inference time
	// — and since a future version is likely to be TIGHTER, downgrading to v1
	// would reject the request mid-flight, after payment, instead of here.
	if !tokenize.SupportedBoundVersion(req.InputBoundVersion) {
		return fmt.Errorf("unsupported input_bound_version %d", req.InputBoundVersion)
	}
	return nil
}

// effectiveRates are the microUSDC-per-1M-tokens rates derived from a
// USD-per-1M config rate. Pinned into the ticket by handleReserve;
// consumed unchanged by settlement.
type effectiveRates struct {
	InputMicroUSDCPer1M     uint64
	OutputMicroUSDCPer1M    uint64
	CacheReadMicroUSDCPer1M uint64
}

// usdRateToMicroUSDCPer1M converts a USD-per-1M-tokens rate to
// microUSDC-per-1M-tokens (ceiling rounding; USDC is dollar-pegged with 6
// decimals, so a straight 1e6 scale — no oracle in the ticket-pricing path).
// Delegates to the shared, golden-vectored pricer so the node prices with the
// exact code the proxy and client verify against.
func usdRateToMicroUSDCPer1M(usdPer1M float64) (uint64, error) {
	return pricing.USDRateToMicroUSDCPer1M(usdPer1M)
}

// resolveReservePricing decides whether the operator will accept a
// reserve for `model` and returns the effective USD/1M rate when so.
//
// Eligibility rules:
//
//   - Models declared under cfg.Hayai.Models are eligible whenever the
//     backend is reachable — the operator's explicit declaration is
//     the authoritative "I serve this" signal, independent of whether
//     the upstream's /v1/models lists the id. (Many upstream providers'
//     /v1/models endpoints are incomplete or unrelated to what they
//     actually serve; the operator declared the model because they
//     know they can serve it.) handleReserve already 503s up front
//     when the health monitor reports the backend unavailable, so by
//     the time this function runs the backend is reachable; the inner
//     monitor check below is a defense-in-depth no-op on that path.
//     Entry pricing wins when non-placeholder; otherwise (placeholder
//     or omitted pricing) zs.default_pricing fills in — except on a
//     dedicated image-route model, which serves on zero token rates and
//     never inherits (it is priced by image_rate, not by tokens).
//   - Models surfaced by the upstream's discovery (the monitor's live
//     set, or a direct probe with no monitor) are eligible iff
//     zs.default_pricing is set, with rates taken from the default.
//     An unreachable backend / discovery error / no-model-list provider
//     means only explicitly-declared models are servable on this cycle —
//     the same conservative stance the rest of the server takes when
//     discovery is unavailable.
//   - Either way, a model the provenance gate drops is rejected too
//     (passesProvenanceGate — the predicate advertisedModels applies).
//   - All other models are rejected with unsupported_model.
func (s *Server) resolveReservePricing(ctx context.Context, model string) (config.ResolvedPricing, bool) {
	cfg := &s.cfg.Zs
	if _, listed := cfg.Models[model]; listed {
		if s.cfg.TextDiscoveryIsAuthoritative() {
			discovered, _ := s.upstreamDiscovered(ctx)
			if !s.upstreamServes(discovered, model) {
				return config.ResolvedPricing{}, false
			}
		}
		// The discovery read is the health monitor's snapshot in production,
		// not an upstream call; it is needed because a runner-reported source
		// can both rescue a sourceless id and outrank an inferred one
		// (resolveModelSource). Skipped when the gate is off only so gate-off
		// fixtures without a monitor don't hit their provider per reserve.
		if cfg.Provenance.RequireProvenance() {
			discovered, _ := s.upstreamDiscovered(ctx)
			if !s.passesProvenanceGate(cfg, discovered, model) {
				return config.ResolvedPricing{}, false
			}
		}
		return cfg.ResolveModelPricing(model)
	}
	if cfg.DefaultPricing == nil {
		return config.ResolvedPricing{}, false
	}
	discovered, available := s.upstreamDiscovered(ctx)
	if !available || discovered == nil {
		return config.ResolvedPricing{}, false
	}
	if _, ok := discovered[model]; !ok {
		return config.ResolvedPricing{}, false
	}
	if !s.passesProvenanceGate(cfg, discovered, model) {
		return config.ResolvedPricing{}, false
	}
	// Eligible via discovery + a configured default — ResolveModelPricing
	// returns the default's resolved rates for a model not in Models.
	return cfg.ResolveModelPricing(model)
}

// resolveReserveCeiling returns the effective context-window /
// max-output-tokens caps for `model`. The boolean is true when either
// source has an entry for the model, even when the entry's sizing
// fields are zero — the handler's `> 0` gates do the right thing
// either way.
//
// Resolution order:
//
//   - Explicit zs.models[].context always wins. It's the
//     defense-in-depth lever operators use to tighten below the
//     catalog, or to explicitly opt out of input-ceiling enforcement
//     by setting ContextWindow == 0 (the entry can still pin a
//     MaxOutputTokens cap in that mode).
//   - Otherwise, fall back to the upstream's discovered metadata (the
//     health monitor's live set, or a direct probe with no monitor) so
//     a local model's per-session `context_window` (declared once on
//     the llm.local.models entry) feeds the reserve-time ceiling without
//     requiring a duplicate zs.models[].context entry.
//
// An unreachable backend / discovery error is treated as "no ceiling" —
// same conservative stance as resolveReservePricing — so a transient
// runtime metadata failure doesn't black out reserves at the cost of
// one request's ceiling enforcement.
func (s *Server) resolveReserveCeiling(ctx context.Context, model string) (config.ModelContextConfig, bool) {
	if ctxCfg, ok := s.cfg.Zs.ModelContextFor(model); ok {
		return ctxCfg, true
	}
	discovered, available := s.upstreamDiscovered(ctx)
	if !available || discovered == nil {
		return config.ModelContextConfig{}, false
	}
	d, ok := discovered[model]
	if !ok {
		return config.ModelContextConfig{}, false
	}
	return config.ModelContextConfig{
		ContextWindow:    d.ContextWindow,
		MaxOutputTokens:  d.MaxOutputTokens,
		InputModalities:  d.InputModalities,
		OutputModalities: d.OutputModalities,
	}, true
}

// computeEffectiveRates converts the operator's USD/1M rates into
// pinned microUSDC/1M rates.
func computeEffectiveRates(p config.ResolvedPricing) (effectiveRates, error) {
	in, err := usdRateToMicroUSDCPer1M(p.InputRate)
	if err != nil {
		return effectiveRates{}, fmt.Errorf("input_rate: %w", err)
	}
	out, err := usdRateToMicroUSDCPer1M(p.OutputRate)
	if err != nil {
		return effectiveRates{}, fmt.Errorf("output_rate: %w", err)
	}
	// CacheReadRate is already resolved to a concrete USD rate at config time
	// (unset collapsed to InputRate — see ModelPricing.resolved), so this is a
	// straight conversion, never a "0 means inherit" branch.
	cacheRead, err := usdRateToMicroUSDCPer1M(p.CacheReadRate)
	if err != nil {
		return effectiveRates{}, fmt.Errorf("cache_read_rate: %w", err)
	}
	return effectiveRates{
		InputMicroUSDCPer1M:     in,
		OutputMicroUSDCPer1M:    out,
		CacheReadMicroUSDCPer1M: cacheRead,
	}, nil
}

// computeMaxPrice returns the microUSDC ceiling the operator escrows for this
// ticket's rate-based portion (both legs billed exactly per-token, ceil-divided
// by 1M). The per-request minimum-charge floor (computeMinPrice) and the
// protocol-fee gross-up (grossUpForFee) are layered on top by the caller.
//
// The cache-read rate is deliberately absent: a cached read is billed at
// CacheReadRate <= InputRate, so the settled charge (chargeFor) is always <= the
// flat-input ceiling this returns. Delegates to the shared, golden-vectored
// pricer (proto/go/pricing.RateBasedMaxPrice), which the proxy and client verify
// against.
func computeMaxPrice(inputTokens, maxOutputTokens uint64, r effectiveRates) (uint64, error) {
	return pricing.RateBasedMaxPrice(inputTokens, maxOutputTokens, r.InputMicroUSDCPer1M, r.OutputMicroUSDCPer1M)
}

// grossUpForFee returns the operator's base ceiling grossed up by the additive
// protocol fee: baseMax + ceil(baseMax * feeBps / 10000). Under the additive
// model the operator's rates are net, so the escrowed max_price must cover the
// base PLUS the protocol fee the payer pays on top. A feeBps of 0 returns baseMax
// unchanged. Delegates to the shared, golden-vectored pricer
// (proto/go/pricing.GrossUpForFee).
func grossUpForFee(baseMax, feeBps uint64) (uint64, error) {
	return pricing.GrossUpForFee(baseMax, feeBps)
}

// computeMinPrice returns the microUSDC per-request minimum charge
// pinned into the ticket's MinPrice. It is the larger of two components
// (whichever yields the bigger microUSDC amount), and the caller bumps
// MaxPrice to cover it when rate-only math would underbudget the floor
// (the contract escrows MaxPrice, so the bump is what makes the floor
// collectible). Settlement clamps amount_charged UP to this value on
// non-zero usage; the (0,0) inference-failure short-circuit still bills
// 0 regardless.
//
//   - Token component: a successful response bills as if it produced at
//     least minOutputTokens output tokens at the ticket's output rate —
//     `ceil(minOutputTokens * outputRate / 1_000_000)`. This is the
//     (now-configurable, zs.min_charge.output_tokens) successor to
//     the formerly hard-coded 1000-token output floor. Self-gating: a
//     model whose output rate is 0 (or minOutputTokens == 0) contributes
//     0 here.
//   - µALGO component: recover the operator's per-request Algorand
//     network-fee burden — see computeAlgoTxnFloorMicroUSDC. 0 unless
//     the model is paid, the operator enabled it (algoTxns > 0), and the
//     oracle has a fresh reading.
//
// `paid` is supplied by the caller rather than inferred from rates, because the
// rates are token rates and two routes bill real microUSDC without them: a
// dedicated image-route ticket (priced by image_rate, token rates always zero)
// and a chat ticket that reserved an image-tool budget (a free chat model can
// still produce billable images). See the call site in handleReserve for the
// per-route basis.
//
// Delegates to the shared, golden-vectored pricer (proto/go/pricing.ReserveMinPrice).
func computeMinPrice(rates effectiveRates, minOutputTokens, algoTxns uint64, algoUSD float64, paid bool) (uint64, error) {
	return pricing.ReserveMinPrice(minOutputTokens, rates.OutputMicroUSDCPer1M, algoTxns, algoUSD, paid)
}

// computeAlgoTxnFloorMicroUSDC converts the operator's configured per-
// request µALGO-recovery budget into microUSDC at the current ALGO/USD
// oracle reading:
//
//	algoTxnCostMicroAlgos = algoTxns * algorandMinTxnFeeMicroAlgos   // 1000 µALGO per minTxnFee
//	floorMicroUSDC        = ceil(algoTxnCostMicroAlgos * algoUSD)
//
// (Both ALGO and USDC use 6 decimals — `microALGO → ALGO → USD →
// microUSDC` collapses the two 1e6 scales out and leaves the bare
// multiply.)
//
// Returns 0 (no floor) when the model isn't paid, the operator hasn't
// enabled the component (algoTxns == 0), or the oracle is unavailable
// (algoUSD <= 0 — stale / never-populated / fetch error → best-effort
// disable for that cycle). Shared by computeMinPrice (reserve) and the
// /v1/zs/details advertisement. Delegates to the shared, golden-vectored pricer
// (proto/go/pricing.AlgoTxnFloorMicroUSDC).
func computeAlgoTxnFloorMicroUSDC(paid bool, algoTxns uint64, algoUSD float64) (uint64, error) {
	return pricing.AlgoTxnFloorMicroUSDC(paid, algoTxns, algoUSD)
}

// humanizeWait renders a wait as coarse, user-readable units for an error
// message a client shows verbatim ("20h 24m", "45m", "30s"). Rounds UP to the
// stated unit so the copy never invites a retry that's still too early.
func humanizeWait(d time.Duration) string {
	if d < time.Minute {
		return fmt.Sprintf("%ds", int64(math.Ceil(d.Seconds())))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm", int64(math.Ceil(d.Minutes())))
	}
	h := int64(d / time.Hour)
	m := int64(math.Ceil((d - time.Duration(h)*time.Hour).Minutes()))
	if m == 60 {
		h, m = h+1, 0
	}
	if m == 0 {
		return fmt.Sprintf("%dh", h)
	}
	return fmt.Sprintf("%dh %dm", h, m)
}

// checkedMul returns a*b or an error on uint64 overflow. Retained here (the
// pricing math it once shared moved to proto/go/pricing) for the image-tool
// budget overflow guards in handleReserve.
func checkedMul(a, b uint64) (uint64, error) {
	if a == 0 || b == 0 {
		return 0, nil
	}
	if a > math.MaxUint64/b {
		return 0, errors.New("overflow")
	}
	return a * b, nil
}
