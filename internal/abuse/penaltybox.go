/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package abuse implements the node-local, payer-keyed penalty box. It bans a
// payer that persistently grabs reserve slots and never pays for them — the
// one grief signal an attacker
// cannot route around, since reserving is free but open() escrows USDC.
//
// Hard invariants baked into this design:
//
//   - **Only a proven payer is ever struck.** A failed signature does not prove
//     control of the claimed address, so striking it *is* the framing attack.
//     The caller must only report strikes for a payer whose reserve signature
//     verified. This package cannot enforce that (it just sees an address); the
//     callers do — the reserve handler gates the slot-cap / not-opted-in
//     strikes on sigVerified, and the ticket store gates the abandon strike on
//     the reserve entry's sigVerified flag. Likewise the "paid" open signal is
//     reported only after on-chain payment verification (see RecordOpen), never
//     at ticket Consume, so an unpaid request can't inflate the ratio.
//   - **Observed, not proven — node-local only.** An abandon is something this
//     node saw; no third party can verify it. This counter must never feed an
//     on-chain slashScore/eviction (the node is an interested party).
//   - **Abandons are NOT struck on raw counts.** Honest clients abandon by
//     design (the rate-proportionality price gate, user cancel, insufficient
//     funds at open). A ratio rule — abandons ≥ floor AND
//     abandons/(abandons+opens) > threshold, over a decaying window — is what
//     separates a slot-holder (many abandons, ~no opens) from a normal payer.
//   - **No permanent bans.** Bans escalate from a small base and cap at 24h;
//     offenses decay to zero after a clean interval.
package abuse

import (
	"sync"
	"time"
)

// Config tunes the penalty box. Zero-value fields fall back to Defaults() in
// New, so a caller can override just the fields it cares about.
type Config struct {
	MaxKeys int // bounded-map cap; oldest UNBANNED entry evicted on overflow

	DecayWindow time.Duration // strikes/abandons/opens decay linearly to zero over this idle window

	StrikeBudget     float64 // accumulated strike weight that trips a ban
	SlotCapWeight    float64 // weight of one per-payer slot-cap trip (medium)
	NotOptedInWeight float64 // weight of one payer_not_opted_in refusal (low)
	AbandonWeight    float64 // weight added per ratio-tripping abandon (high)

	AbandonFloor float64 // minimum abandons before the ratio rule can trip
	AbandonRatio float64 // abandons/(abandons+opens) above which abandons count as abuse

	BanBase           time.Duration // first ban duration; doubles per offense
	MaxBan            time.Duration // hard ceiling — no ban is ever longer
	MaxOffenses       int           // escalation saturates here
	OffenseDecayAfter time.Duration // a payer clean for this long (and unbanned) resets its offense count
}

// Defaults returns conservative settings tuned to never ban a payer that also
// pays: a pure slot-holder needs tens of abandons with near-zero opens inside a
// 5-minute window to earn even a 1-minute ban.
func Defaults() Config {
	return Config{
		MaxKeys:           50_000,
		DecayWindow:       5 * time.Minute,
		StrikeBudget:      20,
		SlotCapWeight:     2,
		NotOptedInWeight:  1,
		AbandonWeight:     5,
		AbandonFloor:      20,
		AbandonRatio:      0.9,
		BanBase:           1 * time.Minute,
		MaxBan:            24 * time.Hour,
		MaxOffenses:       12,
		OffenseDecayAfter: 1 * time.Hour,
	}
}

type record struct {
	key      string // owned copy of the map key, so eviction can delete the entry
	banUntil time.Time
	offenses int
	strikes  float64
	abandons float64
	opens    float64
	lastSeen time.Time

	// Intrusive recency-list links (MRU at head, LRU at tail), maintained on
	// every access so evictOneLocked pops the least-recently-seen EVICTABLE
	// entry without scanning the whole map. Every live record is always linked;
	// prev==nil marks the head, next==nil the tail.
	prev, next *record
}

// PenaltyBox is a bounded, decaying, payer-keyed strike/ban store. All methods
// are safe for concurrent use.
type PenaltyBox struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	entries map[string]*record
	// Recency list over entries: head is most-recently-seen, tail is
	// least-recently-seen. getOrCreateLocked / Banned splice the touched record
	// to the head; evictOneLocked walks from the tail. This keeps eviction off
	// the O(MaxKeys) full-map scan it would otherwise be on the admission hot
	// path (some of it under ticketStore.mu via the abandon hook).
	head, tail *record
}

// New returns a penalty box. A nil now uses time.Now. Zero-value Config fields
// inherit Defaults().
func New(cfg Config, now func() time.Time) *PenaltyBox {
	if now == nil {
		now = time.Now
	}
	d := Defaults()
	if cfg.MaxKeys <= 0 {
		cfg.MaxKeys = d.MaxKeys
	}
	if cfg.DecayWindow <= 0 {
		cfg.DecayWindow = d.DecayWindow
	}
	if cfg.StrikeBudget <= 0 {
		cfg.StrikeBudget = d.StrikeBudget
	}
	if cfg.SlotCapWeight <= 0 {
		cfg.SlotCapWeight = d.SlotCapWeight
	}
	if cfg.NotOptedInWeight <= 0 {
		cfg.NotOptedInWeight = d.NotOptedInWeight
	}
	if cfg.AbandonWeight <= 0 {
		cfg.AbandonWeight = d.AbandonWeight
	}
	if cfg.AbandonFloor <= 0 {
		cfg.AbandonFloor = d.AbandonFloor
	}
	if cfg.AbandonRatio <= 0 {
		cfg.AbandonRatio = d.AbandonRatio
	}
	if cfg.BanBase <= 0 {
		cfg.BanBase = d.BanBase
	}
	if cfg.MaxBan <= 0 {
		cfg.MaxBan = d.MaxBan
	}
	if cfg.MaxOffenses <= 0 {
		cfg.MaxOffenses = d.MaxOffenses
	}
	if cfg.OffenseDecayAfter <= 0 {
		cfg.OffenseDecayAfter = d.OffenseDecayAfter
	}
	return &PenaltyBox{cfg: cfg, now: now, entries: make(map[string]*record)}
}

// Banned reports whether payer is currently banned and, if so, how long
// remains. Empty payer is never banned (non-escrow admission). Cheap: no entry
// is created for an unknown payer.
func (b *PenaltyBox) Banned(payer string) (banned bool, retryAfter time.Duration) {
	if payer == "" {
		return false, 0
	}
	now := b.now()
	b.mu.Lock()
	defer b.mu.Unlock()
	rec, ok := b.entries[payer]
	if !ok {
		return false, 0
	}
	b.decayLocked(rec, now)
	b.lruTouch(rec) // an access, banned or not — keep it off the eviction tail
	if now.Before(rec.banUntil) {
		return true, rec.banUntil.Sub(now)
	}
	return false, 0
}

// RecordOpen notes that payer paid — an on-chain open() escrowed USDC,
// confirmed by the node's payment verification (the caller MUST report this
// only AFTER verifyPaymentGroup succeeds, never at ticket Consume, which
// precedes payment proof). It raises the ratio denominator so a payer that
// mostly pays is never struck for the occasional abandon.
func (b *PenaltyBox) RecordOpen(payer string) {
	if payer == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec := b.getOrCreateLocked(payer)
	if rec == nil {
		return
	}
	rec.opens++
}

// RecordAbandon notes that payer let a reserved slot expire unconsumed — the
// definitional grief signal. It is charged as a strike ONLY when the ratio rule
// says this looks like a slot-holder, never on raw counts.
func (b *PenaltyBox) RecordAbandon(payer string) {
	if payer == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec := b.getOrCreateLocked(payer)
	if rec == nil {
		return
	}
	rec.abandons++
	if rec.abandons >= b.cfg.AbandonFloor &&
		rec.abandons/(rec.abandons+rec.opens) > b.cfg.AbandonRatio {
		b.strikeLocked(rec, b.cfg.AbandonWeight)
	}
}

// RecordSlotCapTrip charges a medium strike for a per-payer slot-cap trip
// — a sustained attempt to hold more than a fair share.
func (b *PenaltyBox) RecordSlotCapTrip(payer string) {
	b.recordStrike(payer, b.cfg.SlotCapWeight)
}

// RecordNotOptedIn charges a low strike for a payer_not_opted_in refusal. A
// real user mid-first-deposit hits this occasionally, so the weight is small
// and it decays.
func (b *PenaltyBox) RecordNotOptedIn(payer string) {
	b.recordStrike(payer, b.cfg.NotOptedInWeight)
}

// RecordUnfundedOpen charges the not-opted-in strike for an open the cluster
// refused because the payer could not fund it: a real payer whose balance
// moved after its reserve hits this once, a prober that reserves what it
// can't pay for repeatedly.
func (b *PenaltyBox) RecordUnfundedOpen(payer string) {
	b.recordStrike(payer, b.cfg.NotOptedInWeight)
}

func (b *PenaltyBox) recordStrike(payer string, weight float64) {
	if payer == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	rec := b.getOrCreateLocked(payer)
	if rec == nil {
		return
	}
	b.strikeLocked(rec, weight)
}

// strikeLocked adds weight and issues/escalates a ban when the budget is
// crossed. Caller holds b.mu and has already decayed rec.
func (b *PenaltyBox) strikeLocked(rec *record, weight float64) {
	rec.strikes += weight
	if rec.strikes < b.cfg.StrikeBudget {
		return
	}
	// Budget crossed → ban. Escalate the offense count and reset the strike
	// accumulator so the next window starts clean.
	if rec.offenses < b.cfg.MaxOffenses {
		rec.offenses++
	}
	// ban = BanBase * 2^(offenses-1), clamped to MaxBan. Doubling in a loop that
	// stops the instant it reaches MaxBan can't overflow int64 into a bogus
	// (negative or wrapped-small) duration the way `BanBase << (offenses-1)`
	// could for a large offense count / operator-tuned config; offenses is tiny,
	// so the loop is cheap.
	ban := b.cfg.BanBase
	for i := 1; i < rec.offenses && ban < b.cfg.MaxBan; i++ {
		ban <<= 1
	}
	if ban <= 0 || ban > b.cfg.MaxBan { // final clamp (and a belt-and-suspenders overflow guard)
		ban = b.cfg.MaxBan
	}
	rec.banUntil = b.now().Add(ban)
	rec.strikes = 0
}

// getOrCreateLocked returns payer's record, creating it if absent and applying
// decay. Returns nil when the map is full of active bans and this payer isn't
// tracked yet (fail-open on tracking a brand-new payer under extreme pressure —
// far better than evicting someone's live ban). Caller holds b.mu.
func (b *PenaltyBox) getOrCreateLocked(payer string) *record {
	now := b.now()
	if rec, ok := b.entries[payer]; ok {
		b.decayLocked(rec, now)
		b.lruTouch(rec) // most-recently-seen ⇒ farthest from the eviction tail
		return rec
	}
	if len(b.entries) >= b.cfg.MaxKeys && !b.evictOneLocked(now) {
		return nil
	}
	rec := &record{key: payer, lastSeen: now}
	b.entries[payer] = rec
	b.lruPushFront(rec)
	return rec
}

// decayLocked linearly decays the accumulators toward zero over DecayWindow of
// elapsed idle time and resets a stale offense count. Caller holds b.mu.
func (b *PenaltyBox) decayLocked(rec *record, now time.Time) {
	elapsed := now.Sub(rec.lastSeen)
	if elapsed > 0 {
		factor := 1 - elapsed.Seconds()/b.cfg.DecayWindow.Seconds()
		if factor < 0 {
			factor = 0
		}
		rec.strikes *= factor
		rec.abandons *= factor
		rec.opens *= factor
		// A payer clean (idle) past OffenseDecayAfter, and not currently banned,
		// resets its escalation so a long-lived honest payer never ratchets up.
		if elapsed > b.cfg.OffenseDecayAfter && !now.Before(rec.banUntil) {
			rec.offenses = 0
		}
	}
	rec.lastSeen = now
}

// evictScanBudget hard-bounds the tail walk in evictOneLocked so a pathological
// run of active bans clustered at the LRU end can never turn one insertion into
// an O(MaxKeys) scan on the admission path. Freshly-struck records sit at the
// MRU head (they were just touched), so in practice the very first tail node is
// an evictable one and the walk is O(1); the budget only bites under a
// deliberate ban flood, where declining to track one more brand-new payer is
// the safe (fail-open) outcome.
const evictScanBudget = 64

// evictOneLocked frees room for a new key by removing the least-recently-seen
// EVICTABLE (not currently banned) entry, so a quiet attacker's active ban is
// never silently freed under memory pressure (the eviction-vs-ban hazard). It
// walks from the LRU tail toward the head, skipping active bans (which are
// pinned until their TTL), and evicts the first unbanned entry it finds.
// Returns false when it finds none within evictScanBudget nodes — the caller
// then declines to add the new one (fail-open on tracking a brand-new payer
// under extreme pressure, far better than evicting someone's live ban). Caller
// holds b.mu.
func (b *PenaltyBox) evictOneLocked(now time.Time) bool {
	rec := b.tail
	for n := 0; rec != nil && n < evictScanBudget; n++ {
		if now.Before(rec.banUntil) {
			rec = rec.prev // pinned active ban — walk past it, never evict it
			continue
		}
		b.lruUnlink(rec)
		delete(b.entries, rec.key)
		return true
	}
	return false
}

// lruPushFront links rec at the MRU (head) end. rec must not already be linked.
// Caller holds b.mu.
func (b *PenaltyBox) lruPushFront(rec *record) {
	rec.prev = nil
	rec.next = b.head
	if b.head != nil {
		b.head.prev = rec
	}
	b.head = rec
	if b.tail == nil {
		b.tail = rec
	}
}

// lruUnlink removes rec from the recency list. rec must currently be linked.
// Caller holds b.mu.
func (b *PenaltyBox) lruUnlink(rec *record) {
	if rec.prev != nil {
		rec.prev.next = rec.next
	} else {
		b.head = rec.next
	}
	if rec.next != nil {
		rec.next.prev = rec.prev
	} else {
		b.tail = rec.prev
	}
	rec.prev, rec.next = nil, nil
}

// lruTouch moves an already-linked rec to the MRU (head) end. Caller holds b.mu.
func (b *PenaltyBox) lruTouch(rec *record) {
	if b.head == rec {
		return
	}
	b.lruUnlink(rec)
	b.lruPushFront(rec)
}

// Len is the current tracked-payer count. For metrics/tests.
func (b *PenaltyBox) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.entries)
}
