/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"errors"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// ticketEntry is the node-side state for an outstanding reservation. The
// response key K is generated at reserve time, committed to in the Ticket
// (commit_k = sha256(K)), and used verbatim by the ResponseSealer once the
// paying request arrives — see SPEC.md § 3a for the atomic-commit rationale.
//
// Two expiry timestamps, NOT one. They're conceptually different:
//
//   - admittedUntil bounds the open-call window — how long the client has
//     to submit a sealed request after Reserve. Always `reserve_time +
//     cfg.Hayai.TicketTTL`. Peek / Consume use this to refuse stale
//     admission attempts. sweepExpiredLocked uses it to free per-model
//     concurrency slots opportunistically.
//
//   - ticketExpiresAt is the value baked into the signed Ticket.ExpiresAt
//     and surfaced via ConsumedTicket.ExpiresAt down the settlement path.
//     The contract reads it to gate refund_inactive — the "all
//     settlement done by this time" deadline. Set to `reserve_time +
//     cfg.Hayai.ExpiresAfterFor(model)`, which is the per-model
//     expires_after when set, else cfg.Hayai.DefaultExpiresAfter (5m).
//
// The two timestamps are deliberately decoupled: the admission window
// stays tight (TicketTTL, 5s) while the settlement deadline defaults
// to DefaultExpiresAfter (5m), so a slow / complex / reasoning model
// settles without per-model tuning. Image / video models raise
// expires_after further to push out refund_inactive without loosening
// the admission window. The defensive clamp in Reserve still guarantees
// ticketExpiresAt is never earlier than admittedUntil.
type ticketEntry struct {
	key               [wire.ResponseKeySize]byte // K_response — sealed with this exact value
	maxPrice          uint64                     // microUSDC — the escrowed amount (operator base ceiling grossed up by the protocol fee under the additive model)
	baseMax           uint64                     // microUSDC — operator base ceiling (pre-fee gross-up); chargeFor clamps the actual charge to this so it never eats the fee headroom
	minPrice          uint64                     // microUSDC — settlement clamps amount_charged up to this on non-zero usage; 0 only when both min-charge components are 0 (free model; or zs.min_charge.output_tokens==0/output_rate==0 AND zs.min_charge.algo_txns==0/oracle-outage-at-reserve). With stock config (output_tokens=1000) a paid model carries a non-zero floor.
	inputRate         uint64                     // microUSDC per 1,000,000 input tokens (for receipt amount_charged)
	outputRate        uint64                     // microUSDC per 1,000,000 output tokens (for receipt amount_charged)
	cacheReadRate     uint64                     // microUSDC per 1,000,000 cached-read input tokens; <= inputRate (unset resolved to inputRate at reserve). Drives the discounted input leg in chargeFor.
	inputCount        uint64                     // ticket.input_count — the proxy's committed prefill count; billed as the input leg when a stream ends without an authoritative usage chunk (client disconnect / mid-stream drop) but produced output. See requestContext.fallbackUsage.
	inputBoundVersion uint8                      // tokenize bound version the caller sized inputCount with; the input-budget check re-measures with the SAME one. 0 ⇒ v1.
	maxOutputCount    uint64                     // ticket.max_output_count — chat-output ceiling; 0 on dedicated image reserves (image charge is imageprice.CostMicroUSDC clamped to BaseMax, not gated on output tokens)
	imageToolBudget   uint64                     // max images the zs_image_generation tool may produce this request (proxy-declared); enforced in the Responses tool loop
	imageEditBudget   uint64                     // same for zs_image_edit
	baseTier          BaseTierRates              // long-context threshold + BASE rates resolved at reserve; settleTokenRates steps down to these
	model             string                     // reserved model; admission rejects a sealed body whose "model" differs (verifyRequestModel)
	proxyRecipient    string                     // canonical age recipient declared at reserve; admission rejects a sealed request whose reply_to_public_key differs — or whose ticket carries none at all (verifyReplyTo). The reserve handler always sets it.
	payerAddr         string                     // authenticated payer; keys the per-payer slot counter so Release/sweep decrement the right (model, payer). Empty in non-escrow admission — then the per-payer cap is inert.
	sigVerified       bool                       // reserve payer signature verified ⇒ payerAddr is proven; gates the abandon strike so an unsigned (spoofable) reserve can't frame a payer
	deployment        ticket.DeploymentID        // the signed ticket's deployment binding; the receipt must carry the same one
	admittedUntil     time.Time                  // open-call admission deadline (now + ticket_ttl)
	ticketExpiresAt   time.Time                  // signed Ticket.ExpiresAt (now + expires_after_for(model))
	consumed          bool                       // single-use: a paying request flips this; replays fail
	grant             payingGrant                // the spending grant that pays, zero for the payer's own money
	openOffer         solanaOffer                // Solana: the open offer the node signed at reserve; zero on Algorand
	free              bool                       // Solana: a free turn, which opens nothing and, once consumed, holds one of freeCap's places
	credit            heldCredit                 // Solana: the verified credit a free turn's reserve carried, spent at Consume; zero for none
}

// ticketStore is an in-memory, bounded, single-use ticket cache. It is the
// admission substrate for the reserve → pay → request flow:
//
//   - Reserve() issues a new ticket and reserves one of the per-model
//     slots (capacity is looked up per request via capFor(model)).
//   - Consume() is called when a paying request arrives; it returns the
//     stored K and flips the entry to consumed. A second Consume for the
//     same ticket_id fails closed.
//   - Expired tickets free their slot opportunistically (on every Reserve
//     and Active call). No background goroutine — the store is
//     self-cleaning on access.
//
// Each model maintains its own independent pool: per-model in-flight
// counts are tracked in `slots` and compared against the capFor lookup
// at admission. There is no shared cross-model ceiling, but a node serving
// two rails shares each model's pool between them (SlotPool). capFor returns
// the per-model cap (or the global default for models without an
// explicit setting) — see config.HayaiConfig.MaxActiveTicketsFor.
//
// Every public method is safe for concurrent use.
type ticketStore struct {
	capFor          func(model string) int           // per-model concurrency cap lookup
	payerCapFor     func(model string) int           // per-(model, payer) concurrency cap lookup; <=0 disables the per-payer cap
	ttl             time.Duration                    // open-call admission window
	expiresAfterFor func(model string) time.Duration // per-model signed-expiry duration
	now             func() time.Time                 // injected for tests; wall clock otherwise

	// onAbandon (penalty box) fires when a reserved slot expires UNCONSUMED
	// — the reserve-and-abandon grief signal. Called ONLY for a signature-
	// VERIFIED payer (entry.sigVerified) with a non-empty address, so an
	// unsigned transition-period reserve can never strike a spoofed payer_addr
	// (the framing invariant — see abuse.PenaltyBox). Nil-safe. It runs UNDER
	// s.mu, so it MUST NOT re-enter the ticket store — the consumer is
	// abuse.PenaltyBox, which only locks its own mutex (lock order:
	// ticketStore.mu → penaltyBox.mu).
	//
	// The healthy "opened on chain (paid)" signal is deliberately NOT wired
	// through the store: Consume runs BEFORE verifyPaymentGroup, so crediting an
	// open at Consume would let a consumed-but-unpaid request pump the abandon
	// ratio and dodge a ban. The handlers report the open via
	// PenaltyBox.RecordOpen only after payment verification (see recordPaidOpen).
	onAbandon func(payer string)

	mu      sync.Mutex
	entries map[string]*ticketEntry
	// used holds the ids of consumed tickets whose entries are gone, each until
	// the time it maps to, and usedOrder lists them oldest first. Without it a
	// relay that sent one sealed request twice would get a signed "no such
	// ticket" for the second, and the payer would read it as this node's refusal
	// of a request it served. An id held here can't be reserved, so none is ever
	// listed twice, and forgetting the oldest first forgets them all in turn.
	used      map[string]time.Time
	usedOrder []string
	// slots counts each model's held slots, shared with the other rail's store
	// on a node serving two (see SlotPool).
	slots *SlotPool
	// payerCounts bounds how many concurrent slots a single AUTHENTICATED payer
	// holds for a model — the per-model cap alone lets one opted-in payer hold a
	// model's whole pool. Keyed by payerSlotKey(model, payer). An entry is
	// pruned at zero, like counts.
	payerCounts map[string]int
	// freeCap bounds the free Solana turns running at once, across models:
	// the day's free budget is spent at the receipt, so these are what can
	// overrun it. It counts consumed turns only. Counting reserves too would
	// let a payer hold the whole cap with reserves it never submits, at the
	// cost of a signature each; unconsumed reserves fall to the per-model
	// and per-payer caps instead. Reserve checks it as an early refusal and
	// Consume again, exactly: a burst of reserves all pass while nothing
	// runs, and would otherwise all run. <=0 leaves free turns uncapped.
	//
	// Turns carrying no free credit may hold only uncreditedCap of those
	// places, so payers minting keys can't fill them all.
	freeCap                int
	uncreditedCap          int
	freeInFlight           int
	freeUncreditedInFlight int
	// spendCredit is freeCredits.spend. It is a hook, not the checker
	// itself, so the store holds no reference to the issuer keys or the
	// clock, and a test can count the spends.
	spendCredit func(heldCredit) bool
}

// SetFreeCap sets how many free turns may run at once, and how many of those
// may carry no credit. Called once at server construction, before the store
// serves traffic.
func (s *ticketStore) SetFreeCap(n, uncredited int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.freeCap, s.uncreditedCap = n, uncredited
}

// SetSlotPool moves the store onto a pool it shares with another rail's
// store. Called once at server construction, before the store serves traffic.
func (s *ticketStore) SetSlotPool(p *SlotPool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.slots = p
	p.join(s)
}

// SetCreditSpender wires what spends a free ticket's credit at Consume. A
// ticket carrying a credit with none wired is refused, as a spent one is.
// Called once at server construction.
func (s *ticketStore) SetCreditSpender(f func(heldCredit) bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spendCredit = f
}

// SetAbandonHook wires the penalty-box abandon callback. Passing nil
// disables the signal. Called once at server construction, before the store
// serves traffic. The paired open signal is reported by the handlers after
// payment verification, not through the store — see the onAbandon docstring.
func (s *ticketStore) SetAbandonHook(onAbandon func(payer string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onAbandon = onAbandon
}

// payerSlotKey composes the (model, payer) key for payerCounts. The NUL
// separator can't collide: a model id never contains NUL and an Algorand
// address is base32.
func payerSlotKey(model, payer string) string { return model + "\x00" + payer }

// newTicketStore returns a store with per-model capacity (resolved
// via capFor at each Reserve), an open-call admission window (ttl),
// and a per-model signed-expiry lookup (expiresAfterFor).
//
// ttl is the local-only deadline for Peek/Consume — the client has
// this long to submit a sealed request after reserve.
// expiresAfterFor returns the duration that drives the signed
// Ticket.ExpiresAt, which the contract uses to gate refund_inactive;
// it may differ from ttl for models with long worst-case
// reserve→serve→settle paths (image / video generation).
//
// Passing nil for expiresAfterFor defaults to ttl for every model —
// preserves pre-split behavior and keeps tests that don't care about
// the split tidy. Passing nil for now uses time.Now.
func newTicketStore(capFor func(model string) int, ttl time.Duration, expiresAfterFor func(model string) time.Duration, now func() time.Time) *ticketStore {
	return newTicketStoreWithPayerCap(capFor, nil, ttl, expiresAfterFor, now)
}

// newTicketStoreWithPayerCap is newTicketStore plus the per-(model, payer) cap
// lookup. A nil payerCapFor disables the per-payer cap entirely — the
// store then behaves exactly as before. Passing nil keeps the many existing
// callers/tests that don't exercise the cap unchanged.
func newTicketStoreWithPayerCap(capFor, payerCapFor func(model string) int, ttl time.Duration, expiresAfterFor func(model string) time.Duration, now func() time.Time) *ticketStore {
	if now == nil {
		now = time.Now
	}
	if expiresAfterFor == nil {
		expiresAfterFor = func(string) time.Duration { return ttl }
	}
	if payerCapFor == nil {
		payerCapFor = func(string) int { return 0 } // 0 ⇒ per-payer cap disabled
	}
	s := &ticketStore{
		capFor:          capFor,
		payerCapFor:     payerCapFor,
		ttl:             ttl,
		expiresAfterFor: expiresAfterFor,
		now:             now,
		entries:         make(map[string]*ticketEntry),
		used:            make(map[string]time.Time),
		slots:           NewSlotPool(),
		payerCounts:     make(map[string]int),
	}
	s.slots.join(s)
	return s
}

// ErrNoCapacity is returned by Reserve when the requested model is at
// its per-model concurrency cap. Admission handlers translate this
// into HTTP 429 with Retry-After.
var ErrNoCapacity = errors.New("ticket store at capacity")

// ErrPayerSlotCap is returned by Reserve when the authenticated payer already
// holds this model's per-payer concurrent-slot cap — distinct from
// ErrNoCapacity (the whole model pool is full). Admission handlers translate it
// into HTTP 429 with Retry-After too, but with a distinct code so the payer /
// operator can tell "you're holding too many at once" from "the model is busy".
var ErrPayerSlotCap = errors.New("payer at per-model concurrent-slot cap")

// ErrFreeInFlightCap is returned by Reserve, and by Consume, for a free turn
// when the node is already running its cap of free turns, or for a turn
// without a credit, its uncredited share of them. The handlers answer it as
// ErrNoCapacity: the node is busy with free work, and a slot frees as soon
// as one finishes.
var ErrFreeInFlightCap = errors.New("free turns at their in-flight cap")

// ErrTicketIDTaken is returned by Reserve for an id the store already holds, or
// remembers as used. Only a Solana payer chooses the id, and an honest one draws
// a fresh one each time. Overwriting an entry would hand its response key to a
// second reserve. Reissuing a used id would let a relay, which can read it off
// the chain, reserve it and turn a repeat of the request that used it into a
// refusal other than "used".
var ErrTicketIDTaken = errors.New("ticket id already issued")

// ErrTicketNotFound is returned by Peek and Consume when the ticket_id is
// unknown: never issued, expired and swept, or used and since forgotten
// (usedTicketMemory).
var ErrTicketNotFound = errors.New("ticket not found")

// ErrTicketExpired is returned by Consume when the ticket existed but its
// expires_at is in the past.
var ErrTicketExpired = errors.New("ticket expired")

// ErrTicketAlreadyConsumed is returned by Peek and Consume on replay — the
// single-use guarantee.
var ErrTicketAlreadyConsumed = errors.New("ticket already consumed")

// usedTicketMemory is how long the store tells a used ticket from an unknown
// one once its entry is gone. It covers the payer's own wait for an answer, five
// minutes in both SDKs, after which nothing a relay brings is read.
const usedTicketMemory = 10 * time.Minute

// BaseTierRates is the operator's long-context threshold plus its BASE
// (below-threshold) token rates, captured at RESERVE and carried through to
// settle on the ticket entry.
//
// It exists so settleTokenRates is a pure function of the ticket and the
// measured prompt. The alternative — re-resolving the model's pricing at settle
// — reads live config AND live upstream discovery several seconds to minutes
// after the reserve that priced the ticket, which fails in three ways that are
// all silent because the step-down is a unilateral rebate no payer-side check
// can see (the receipt check is amount_charged <= max_price, never a recompute):
//
//   - resolveReservePricing returns !ok whenever upstreamDiscovered reports the
//     backend unavailable, which is the whole of a graceful drain — and
//     prompt-carrying endpoints deliberately keep serving through drain_grace,
//     so requests admitted just before SIGTERM settle inside exactly that
//     window. Only bites models served via default_pricing + discovery; a model
//     listed in zs.models short-circuits ahead of the discovery read.
//   - an operator reprice between reserve and settle silently changes the
//     comparand, and a base rate raised above the signed high rate suppresses
//     the step-down entirely.
//   - the "no tier resolvable" early return is indistinguishable from "this
//     model has no tier".
//
// Everything here was already computed and validated at reserve, so capturing
// it costs nothing. ThresholdTokens == 0 means the model had no tier, and the
// three rates are then never read.
type BaseTierRates struct {
	ThresholdTokens uint64 // pricing.LongContextThresholdTokens; 0 ⇒ no tier
	InputRate       uint64 // microUSDC per 1,000,000 base-tier input tokens
	OutputRate      uint64 // microUSDC per 1,000,000 base-tier output tokens
	CacheReadRate   uint64 // microUSDC per 1,000,000 base-tier cached-read input tokens
}

// ReserveParams bundles the per-ticket values Reserve records. Grouped
// so adding a new field (e.g. settlement metadata) doesn't break every
// caller.
//
// Model MUST be non-empty: it keys the per-model in-flight counter
// (s.slots) and is the lookup key for the per-model concurrency cap.
// The reserve handler enforces this upstream via resolveReservePricing
// (an unknown / empty model is rejected with unsupported_model before
// Reserve is called), so callers don't need to re-validate.
type ReserveParams struct {
	Key             [wire.ResponseKeySize]byte // K_response
	MaxPrice        uint64                     // ticket.max_price microUSDC (escrowed; base ceiling grossed up by the protocol fee)
	BaseMax         uint64                     // operator base ceiling (pre-fee gross-up) microUSDC; drives the receipt charge clamp
	MinPrice        uint64                     // ticket.min_price microUSDC (per-request settlement floor; 0 when disabled)
	InputRate       uint64                     // microUSDC per 1,000,000 input tokens
	OutputRate      uint64                     // microUSDC per 1,000,000 output tokens
	CacheReadRate   uint64                     // microUSDC per 1,000,000 cached-read input tokens; <= InputRate (unset resolved to InputRate)
	InputCount      uint64                     // ticket.input_count — the proxy's committed prefill count; billed as the input leg on the no-authoritative-usage fallback (see requestContext.fallbackUsage)
	MaxOutputCount  uint64                     // ticket.max_output_count — the reserved chat-output ceiling; 0 on dedicated image reserves (image billing is imageprice.CostMicroUSDC clamped to BaseMax, independent of this)
	ImageToolBudget uint64                     // proxy-declared per-request image budget for zs_image_generation (images, not calls); 0 ⇒ tool unusable this request
	ImageEditBudget uint64                     // same for zs_image_edit
	// BaseTier carries the long-context threshold and the operator's BASE
	// (below-threshold) rates as they stood at RESERVE, so the settle path can
	// step a high-tier ticket back down without re-reading config. See
	// BaseTierRates.
	BaseTier BaseTierRates
	// InputBoundVersion is the tokenize bound version the caller used to
	// compute InputCount. The inference-time input-budget check MUST re-measure
	// with this same version — v2 is tighter than v1 on prose/tools/images but
	// deliberately LARGER on base64, hex, emoji and embedded JSON, so measuring
	// a v1 caller's body with v2 would reject a correctly-sized request. 0 means
	// v1 (the pre-9.2 default).
	InputBoundVersion uint8
	Model             string
	// ProxyRecipient is the age recipient the caller declared as
	// proxy_recipient on the reserve, stored as the PARSED recipient's
	// String() rather than the raw wire text. age.ParseX25519Recipient accepts
	// only the canonical lowercase form today (it rejects an uppercase "AGE1"
	// prefix outright, and bech32 rejects mixed case), so the two are equal in
	// practice — storing the parsed form just makes the stored value be
	// whatever the parser accepted by construction, instead of resting on that
	// equivalence. Admission compares the sealed request's reply_to_public_key
	// against this (verifyReplyTo), and refuses a ticket that carries none —
	// so any Reserve caller whose tickets serve sealed requests MUST set it.
	ProxyRecipient string
	// PayerAddr is the authenticated payer. When non-empty and the store
	// has a positive per-payer cap for the model, Reserve bounds this payer's
	// concurrent slots for the model. Empty (non-escrow admission) leaves the
	// per-payer cap inert. Only sybil-robust once the signature is enforced
	// (require_payer_sig) — an unauthenticated payer_addr is rotatable/spoofable.
	PayerAddr string
	// SigVerified marks that the reserve-request payer signature verified, so
	// PayerAddr is a PROVEN identity. Only a verified reserve may feed the
	// abuse penalty box (the framing invariant): the abandon signal is gated on
	// it. Always true under zs.require_payer_sig; false only for an unsigned reserve.
	// reserve during the transition window.
	SigVerified bool
	// Deployment is the binding the issued ticket was signed with. The payer
	// accepts a receipt only bound to the same deployment as its ticket, so
	// buildReceipt reads it back from here.
	Deployment ticket.DeploymentID
	// Grant is the spending grant the reserve named, whose agent PayerAddr
	// then is. The open must be from it and the ledger row names it.
	Grant payingGrant
	// Free marks a free Solana turn: it opens nothing, so admission takes no
	// open and the receipt leaves no settlement row, and once consumed it
	// counts against the store's free cap.
	Free bool
	// FreeCredit is the verified credit a free reserve carried, which
	// Consume spends; zero for none.
	FreeCredit heldCredit
}

// Reserve allocates a slot for the request's model and stores the given
// ticket state. Returns ErrNoCapacity when that model's per-model pool
// is full after sweeping expired entries.
//
// The returned time is the SIGNED ticket expiry (now + expiresAfterFor
// (Model)). Reserve internally also stamps the open-call admission
// deadline (now + ttl) onto the entry; the two diverge whenever the
// operator declares a per-model expires_after longer than ticket_ttl
// (typical for image / video generation). The signed expiry is what
// the contract reads to gate refund_inactive; the admission deadline
// is what Peek / Consume / sweepExpiredLocked check locally.
func (s *ticketStore) Reserve(ticketID string, p ReserveParams) (ticketExpiresAt time.Time, err error) {
	ticketExpiresAt, err = s.reserve(ticketID, p)
	// The pool is full, but another rail's store may hold slots for reserves
	// that have expired and that it has not swept since: free them, and ask
	// once more if that freed any.
	if errors.Is(err, ErrNoCapacity) && s.slots.sweepPeers(s) > 0 {
		ticketExpiresAt, err = s.reserve(ticketID, p)
	}
	return ticketExpiresAt, err
}

func (s *ticketStore) reserve(ticketID string, p ReserveParams) (ticketExpiresAt time.Time, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepExpiredLocked()
	if _, held := s.entries[ticketID]; held || s.wasUsedLocked(ticketID) {
		return time.Time{}, ErrTicketIDTaken
	}
	limit := s.capFor(p.Model)
	if s.slots.count(p.Model) >= limit {
		return time.Time{}, ErrNoCapacity
	}
	// Per-payer cap: an authenticated payer may hold only so many
	// concurrent slots for a model, so a single opted-in payer can't hold the
	// whole per-model pool. Inert when the payer is unknown (non-escrow) or the
	// cap is unset. Checked after the model-wide cap and before any mutation.
	if p.PayerAddr != "" {
		if limit := s.payerCapFor(p.Model); limit > 0 && s.payerCounts[payerSlotKey(p.Model, p.PayerAddr)] >= limit {
			return time.Time{}, ErrPayerSlotCap
		}
	}
	if p.Free && s.freeCapFullLocked(p.FreeCredit.key != "") {
		return time.Time{}, ErrFreeInFlightCap
	}
	// Taken last, as nothing after it refuses. The count above may be stale
	// by now: another rail's store can take the last slot meanwhile.
	if !s.slots.take(p.Model, limit) {
		return time.Time{}, ErrNoCapacity
	}

	now := s.now()
	admittedUntil := now.Add(s.ttl)
	ticketExpiresAt = now.Add(s.expiresAfterFor(p.Model))
	// Defensive: if a misconfigured operator slips an expires_after
	// smaller than ttl past validation (e.g. constructed cfg in tests),
	// clamp the signed expiry up to at least admittedUntil so the
	// signed expiry can never be in the past relative to the
	// admission window.
	if ticketExpiresAt.Before(admittedUntil) {
		ticketExpiresAt = admittedUntil
	}
	s.entries[ticketID] = &ticketEntry{
		key:               p.Key,
		maxPrice:          p.MaxPrice,
		baseMax:           p.BaseMax,
		minPrice:          p.MinPrice,
		inputRate:         p.InputRate,
		outputRate:        p.OutputRate,
		cacheReadRate:     p.CacheReadRate,
		inputCount:        p.InputCount,
		inputBoundVersion: p.InputBoundVersion,
		maxOutputCount:    p.MaxOutputCount,
		imageToolBudget:   p.ImageToolBudget,
		imageEditBudget:   p.ImageEditBudget,
		baseTier:          p.BaseTier,
		model:             p.Model,
		proxyRecipient:    p.ProxyRecipient,
		payerAddr:         p.PayerAddr,
		sigVerified:       p.SigVerified,
		deployment:        p.Deployment,
		admittedUntil:     admittedUntil,
		ticketExpiresAt:   ticketExpiresAt,
		grant:             p.Grant,
		free:              p.Free,
		credit:            p.FreeCredit,
	}
	if p.PayerAddr != "" {
		s.payerCounts[payerSlotKey(p.Model, p.PayerAddr)]++
	}
	return ticketExpiresAt, nil
}

// PeekedTicket is the pre-admission view of a ticket: everything the
// envelope checks need before the store commits to Consume. Deliberately
// narrow — anything a handler needs only AFTER admission belongs on
// ConsumedTicket instead.
type PeekedTicket struct {
	Key [wire.ResponseKeySize]byte // K_response — verifies the admission tag
	// ProxyRecipient is the canonical recipient declared at reserve. Empty
	// only for a ticket built straight through Reserve without one, which
	// verifyReplyTo refuses outright. See ReserveParams.ProxyRecipient.
	ProxyRecipient string
	// Deployment is the issued ticket's binding. Zero only for a ticket built
	// straight through Reserve without one, which verifyTicketDeployment
	// refuses. See ReserveParams.Deployment.
	Deployment ticket.DeploymentID
}

// Peek returns the pre-admission ticket state without marking it consumed.
// The admission flow calls this to verify the envelope's admission
// tag and reply-to BEFORE committing to Consume — a forged tag must not burn
// the ticket, or a mempool-race attacker could permanently lock out the
// legit proxy with cheap no-op requests. Peek surfaces the same
// not-found / already-consumed errors as Consume so the admission
// error shape stays uniform.
//
// Both envelope checks are served from ONE lock acquisition: splitting them
// across two store calls would let a concurrent sweep or Consume land between
// them and let the two checks disagree about which entry they inspected.
func (s *ticketStore) Peek(ticketID string) (PeekedTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[ticketID]
	if !ok {
		return PeekedTicket{}, s.goneLocked(ticketID)
	}
	if entry.consumed {
		return PeekedTicket{}, ErrTicketAlreadyConsumed
	}
	return PeekedTicket{Key: entry.key, ProxyRecipient: entry.proxyRecipient, Deployment: entry.deployment}, nil
}

// Consume marks the ticket consumed and returns its state. Subsequent calls
// for the same ticket_id fail with ErrTicketAlreadyConsumed — never silently
// re-consumed, so a replay of a sealed request can be distinguished from a
// first use even after the slot has been freed. The caller decides whether
// to free the slot immediately (Release) or hold it for the lifetime of the
// inflight inference.
func (s *ticketStore) Consume(ticketID string) (*ConsumedTicket, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[ticketID]
	if !ok {
		return nil, s.goneLocked(ticketID)
	}
	if entry.consumed {
		return nil, ErrTicketAlreadyConsumed
	}
	// Expiry check is on admittedUntil — the open-call admission
	// window. The longer ticketExpiresAt is the contract-side
	// settlement deadline and is irrelevant to whether we admit
	// this submission. A request that arrives after the admission
	// window has closed is rejected even when the signed expiry is
	// still hours in the future.
	if s.now().After(entry.admittedUntil) {
		return nil, ErrTicketExpired
	}
	if entry.free && s.freeCapFullLocked(entry.credit.key != "") {
		// The reserve's check saw the turns running then; others reserved
		// beside it may have started since. The ticket goes, as a refused
		// payment's does, before its credit is spent: nothing was paid, so
		// a fresh reserve costs nothing.
		s.burnLocked(ticketID, entry)
		return nil, ErrFreeInFlightCap
	}
	if entry.credit.key != "" && (s.spendCredit == nil || !s.spendCredit(entry.credit)) {
		// Another turn spent the credit since this reserve checked it. The
		// ticket goes with it: it was granted on that credit, and a fresh
		// reserve can carry another.
		s.burnLocked(ticketID, entry)
		return nil, ErrFreeCreditSpent
	}
	entry.consumed = true
	if entry.free {
		s.freeInFlight++
		if entry.credit.key == "" {
			s.freeUncreditedInFlight++
		}
	}
	// NB: the "paid" (open) abuse signal is NOT reported here. Consume runs
	// before verifyPaymentGroup, so a consumed-but-unpaid ticket doesn't prove
	// payment — the handler reports the open via recordPaidOpen only after
	// on-chain verification. See the onAbandon docstring.
	return &ConsumedTicket{
		Key:               entry.key,
		MaxPrice:          entry.maxPrice,
		BaseMax:           entry.baseMax,
		MinPrice:          entry.minPrice,
		InputRate:         entry.inputRate,
		OutputRate:        entry.outputRate,
		CacheReadRate:     entry.cacheReadRate,
		InputCount:        entry.inputCount,
		InputBoundVersion: entry.inputBoundVersion,
		MaxOutputCount:    entry.maxOutputCount,
		ImageToolBudget:   entry.imageToolBudget,
		ImageEditBudget:   entry.imageEditBudget,
		BaseTier:          entry.baseTier,
		Model:             entry.model,
		PayerAddr:         entry.payerAddr,
		SigVerified:       entry.sigVerified,
		Deployment:        entry.deployment,
		ExpiresAt:         entry.ticketExpiresAt,
		Grant:             entry.grant,
		OpenOffer:         entry.openOffer,
		Free:              entry.free,
		Credited:          entry.credit.key != "",
	}, nil
}

// ConsumedTicket is the information handlers need after a successful Consume.
type ConsumedTicket struct {
	Key        [wire.ResponseKeySize]byte
	MaxPrice   uint64 // microUSDC escrowed (operator base ceiling grossed up by the protocol fee under the additive model). Used for the settlement-ledger entry.
	BaseMax    uint64 // microUSDC operator base ceiling (pre-fee gross-up). chargeFor clamps amount_charged DOWN to this so the base charge never eats the fee headroom.
	MinPrice   uint64 // microUSDC; settlement clamps amount_charged up to this on non-zero usage. 0 only when both min-charge components are 0 (free model; or zs.min_charge.output_tokens==0/output_rate==0 AND zs.min_charge.algo_txns==0/oracle-outage-at-reserve). See SPEC.md §3a "Minimum charge".
	InputRate  uint64 // microUSDC per 1,000,000 input tokens; drives amount_charged in the receipt
	OutputRate uint64 // microUSDC per 1,000,000 output tokens; drives amount_charged in the receipt
	// CacheReadRate is the microUSDC-per-1,000,000 rate for the cached-read
	// subset of the input (<= InputRate; unset was resolved to InputRate at
	// reserve). buildReceipt bills CachedInputCount at this rate and the rest at
	// InputRate — see chargeFor.
	CacheReadRate uint64
	// InputCount is the proxy's committed prefill count from the ticket
	// (ticket.input_count). The authoritative usage chunk normally drives
	// the input leg of amount_charged, but when a stream ends WITHOUT one —
	// a client disconnect or mid-stream provider drop, after the node already
	// produced output — this is billed as the input leg instead of refunding
	// in full. The prefill provably completed (firstTokenAt was stamped), and
	// chargeFor still clamps the total to [MinPrice, BaseMax]. See
	// requestContext.fallbackUsage.
	InputCount uint64
	// InputBoundVersion is the tokenize bound version the caller sized
	// InputCount with — see ReserveParams.InputBoundVersion. The input-budget
	// check re-measures the decrypted body with exactly this version.
	InputBoundVersion uint8
	// MaxOutputCount carries the ticket's reserved chat-output ceiling.
	// Chat handlers don't need it (upstream usage drives billing); the
	// dedicated image routes don't read it at all — image billing is
	// imageprice.CostMicroUSDC clamped to the ticket's BaseMax, so an
	// image reserve carries MaxOutputCount=0.
	MaxOutputCount uint64
	// ImageToolBudget / ImageEditBudget are the per-request image budgets
	// the proxy declared on the reserve — how many images each
	// hayai image tool may produce over the whole /v1/responses tool loop.
	// The tool loop seeds its in-process counters from these. They are
	// not part of the signed ticket; the AmountCharged ≤ MaxPrice clamp
	// still bounds the downside.
	ImageToolBudget uint64
	ImageEditBudget uint64
	// BaseTier is the long-context threshold and the BASE (below-threshold)
	// rates as resolved at RESERVE. settleTokenRates reads it to step a
	// high-tier ticket back down when the measured prompt never reached the
	// threshold, without re-reading config at settle. ThresholdTokens == 0 ⇒
	// the model had no tier and the rates are never read. See BaseTierRates.
	BaseTier BaseTierRates
	Model    string
	// PayerAddr is the payer this ticket was reserved for, and SigVerified
	// marks whether the reserve-request signature proved it. verifyPaymentGroup
	// compares the on-chain open()'s payerAddr arg against PayerAddr, but only
	// when SigVerified — an unsigned reserve carries a spoofable payer_addr, so
	// comparing against it would let anyone pin a ticket to a payer they don't
	// control. See ReserveParams.PayerAddr / SigVerified.
	PayerAddr   string
	SigVerified bool
	// Deployment is the issued ticket's binding; see ReserveParams.Deployment.
	Deployment ticket.DeploymentID
	// ExpiresAt is the signed Ticket.ExpiresAt (now + expires_after
	// for the model, defaulting to ticket_ttl). The settlement ledger
	// stores this and the driver's lapse-deadline math layers on top
	// of it. NOT the open-call admission window — that's local to the
	// ticketStore and was already enforced by Consume.
	ExpiresAt time.Time
	// Grant is the spending grant that pays; see ReserveParams.Grant.
	Grant payingGrant
	// OpenOffer is the Solana open offer the node signed for this ticket,
	// which the payer's handed-over open must match byte for byte.
	OpenOffer solanaOffer
	// Free is a free Solana turn; see ReserveParams.Free.
	Free bool
	// Credited is a free turn whose credit Consume spent, which may draw on
	// the whole free budget rather than the uncredited share.
	Credited bool
}

// SetOpenOffer records the open offer the node signed for a ticket it has
// reserved. The offer is composed after Reserve, which fixes the ticket's
// expiry it carries, and before the reserve answers, so no request can
// consume the ticket in between.
func (s *ticketStore) SetOpenOffer(ticketID string, offer solanaOffer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[ticketID]
	if !ok {
		return ErrTicketNotFound
	}
	entry.openOffer = offer
	return nil
}

// InFlightConsumed counts tickets that have been CONSUMED and not yet released
// — i.e. requests the node admitted and is still serving. This is the graceful
// drain's completion signal (see Server.DrainInflight).
//
// Deliberately not derived from s.slots: that is incremented at RESERVE time,
// so it also counts slots held by tickets which were issued and may never be
// submitted at all. Draining on it would make shutdown wait out the full
// admission window for work that does not exist. Every serving path brackets its
// work with Consume (which sets consumed) and a deferred Release (which removes
// the entry), so consumed-and-present is exactly "inference is running".
func (s *ticketStore) InFlightConsumed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, e := range s.entries {
		if e.consumed {
			n++
		}
	}
	return n
}

// Release frees the slot held by ticketID. Handlers call this after the
// inflight inference finishes (whether it succeeded or failed). Missing or
// already-released ticket IDs are silently ignored — Release is idempotent.
func (s *ticketStore) Release(ticketID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if e, ok := s.entries[ticketID]; ok {
		s.decCountLocked(e.model)
		s.decPayerCountLocked(e.model, e.payerAddr)
		s.decFreeLocked(e)
		delete(s.entries, ticketID)
		// A reserve that failed after taking its slot releases a ticket nobody
		// used.
		if e.consumed {
			s.rememberUsedLocked(ticketID)
		}
	}
}

// goneLocked is the error for an id with no entry. Caller holds s.mu.
func (s *ticketStore) goneLocked(ticketID string) error {
	if s.wasUsedLocked(ticketID) {
		return ErrTicketAlreadyConsumed
	}
	return ErrTicketNotFound
}

// wasUsedLocked reports whether the store remembers ticketID as used. Caller
// holds s.mu.
func (s *ticketStore) wasUsedLocked(ticketID string) bool {
	until, ok := s.used[ticketID]
	return ok && s.now().Before(until)
}

// rememberUsedLocked records that ticketID was used, and forgets the ids whose
// time is up. Caller holds s.mu.
func (s *ticketStore) rememberUsedLocked(ticketID string) {
	now := s.now()
	for len(s.usedOrder) > 0 && !now.Before(s.used[s.usedOrder[0]]) {
		delete(s.used, s.usedOrder[0])
		s.usedOrder = s.usedOrder[1:]
	}
	s.used[ticketID] = now.Add(usedTicketMemory)
	s.usedOrder = append(s.usedOrder, ticketID)
}

// Active returns the current count of non-expired entries. Primarily for
// metrics and tests.
func (s *ticketStore) Active() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepExpiredLocked()
	return len(s.entries)
}

// ModelCapacity is a point-in-time admission snapshot for one model, used
// by the capacity metrics collector. Capacity is the configured concurrency
// ceiling (capFor); InFlight is how many of those slots are currently held
// by admitted (reserved or in-flight) tickets.
type ModelCapacity struct {
	Model    string
	Capacity int
	InFlight int
}

// CapacitySnapshot returns the per-model capacity / in-flight figures the
// capacity metrics publish. It reports every id in `models` (so an idle
// model still publishes a flat capacity line and a zero in-flight line) plus
// any model currently holding slots that isn't in that list — e.g. a
// default-priced upstream id with no explicit zs.models entry. Abandoned
// reserves are swept first so the in-flight figure matches what the next
// Reserve would observe. Safe for concurrent use.
//
// Side effect: this takes the store's write lock and runs sweepExpiredLocked,
// so the (low-frequency) /metrics scrape that drives it opportunistically
// reclaims expired reserves — the same idempotent cleanup Reserve does, just
// triggered on the scrape cadence rather than only on admission.
func (s *ticketStore) CapacitySnapshot(models []string) []ModelCapacity {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepExpiredLocked()

	counts := s.slots.snapshot()
	seen := make(map[string]struct{}, len(models))
	out := make([]ModelCapacity, 0, len(models)+len(counts))
	for _, m := range models {
		seen[m] = struct{}{}
		out = append(out, ModelCapacity{Model: m, Capacity: s.capFor(m), InFlight: counts[m]})
	}
	for m, n := range counts {
		if _, ok := seen[m]; ok {
			continue
		}
		out = append(out, ModelCapacity{Model: m, Capacity: s.capFor(m), InFlight: n})
	}
	return out
}

// sweepExpired is sweepExpiredLocked for a caller not holding s.mu: the slot
// pool, freeing another rail's way. It returns how many reserves it freed.
func (s *ticketStore) sweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweepExpiredLocked()
}

// sweepExpiredLocked removes ABANDONED reserves — entries past their
// admission window that were never consumed. Consumed entries are
// in-flight: their per-model slot is bounded by the handler's
// `defer Release` lifetime, not by the admission window, so sweeping
// them here would let a second reserve land while the first request
// is still using GPU / provider capacity. That matters for image /
// video models, where `expires_after >> ticket_ttl` and a single
// generation can take minutes after a 30-second admission window has
// closed. Caller must hold s.mu. It returns how many reserves it freed.
func (s *ticketStore) sweepExpiredLocked() int {
	now := s.now()
	freed := 0
	for id, e := range s.entries {
		if !e.consumed && now.After(e.admittedUntil) {
			// Penalty box: an unconsumed reserve that expired is a
			// reserve-and-abandon — the grief signal. Report it (before freeing
			// the slot) ONLY for a
			// signature-verified payer: an unsigned transition-period reserve
			// carries a spoofable payer_addr, and striking that would frame the
			// claimed victim (the framing invariant). The penalty box's ratio
			// rule (not raw counts) then decides whether it's actually abuse.
			if s.onAbandon != nil && e.sigVerified && e.payerAddr != "" {
				s.onAbandon(e.payerAddr)
			}
			s.decCountLocked(e.model)
			s.decPayerCountLocked(e.model, e.payerAddr)
			s.decFreeLocked(e)
			delete(s.entries, id)
			freed++
		}
	}
	return freed
}

// freeCapFullLocked reports whether a free turn, carrying a credit or not,
// would pass freeCap or, without one, uncreditedCap. Caller holds s.mu.
func (s *ticketStore) freeCapFullLocked(credited bool) bool {
	return s.freeCap > 0 && (s.freeInFlight >= s.freeCap || (!credited && s.freeUncreditedInFlight >= s.uncreditedCap))
}

// burnLocked deletes an unconsumed entry Consume refused, giving back its
// model and payer places; it held no free place. The id counts as used, since
// Consume has answered for it. Caller holds s.mu.
func (s *ticketStore) burnLocked(ticketID string, e *ticketEntry) {
	s.decCountLocked(e.model)
	s.decPayerCountLocked(e.model, e.payerAddr)
	delete(s.entries, ticketID)
	s.rememberUsedLocked(ticketID)
}

// decFreeLocked frees a running free turn's place under freeCap, at the same
// points as decCountLocked, with the same zero-count panic guard. Only a
// consumed entry was counted, so the sweep, which removes unconsumed ones,
// never decrements. Caller holds s.mu.
func (s *ticketStore) decFreeLocked(e *ticketEntry) {
	if !e.free || !e.consumed {
		return
	}
	if s.freeInFlight == 0 {
		panic("ticketStore: decFreeLocked called with no free turn in flight")
	}
	s.freeInFlight--
	if e.credit.key == "" {
		if s.freeUncreditedInFlight == 0 {
			panic("ticketStore: decFreeLocked called with no uncredited free turn in flight")
		}
		s.freeUncreditedInFlight--
	}
}

// decCountLocked frees the model slot an entry held. Caller must hold s.mu.
//
// Invariant: every call must correspond to a prior Reserve admit for
// the same model. The store enforces this by only calling decCount
// from Release / sweepExpiredLocked / burnLocked AFTER verifying the entry
// exists in s.entries. SlotPool.give panics on a zero count. On a shared pool
// a double free here can hide behind the other rail's slots, so the
// single-store tests are what catch one.
func (s *ticketStore) decCountLocked(model string) {
	s.slots.give(model)
}

// decPayerCountLocked decrements the per-(model, payer) slot counter, pruning
// the key at zero. Decremented at exactly the same slot-freeing points as
// decCountLocked (Release, sweepExpiredLocked) — NOT Consume, which frees no
// slot — so it can never double-decrement or drift negative. A no-op when
// payer is empty (the entry carried no authenticated payer, so nothing was
// counted). Same zero-count panic guard as decCountLocked. Caller holds s.mu.
func (s *ticketStore) decPayerCountLocked(model, payer string) {
	if payer == "" {
		return
	}
	k := payerSlotKey(model, payer)
	n := s.payerCounts[k]
	if n == 0 {
		panic("ticketStore: decPayerCountLocked called with zero count — double-decrement or missing Reserve for payer/model " + k)
	}
	if n == 1 {
		delete(s.payerCounts, k)
		return
	}
	s.payerCounts[k] = n - 1
}
