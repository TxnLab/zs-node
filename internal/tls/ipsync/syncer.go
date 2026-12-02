/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package ipsync runs a periodic background loop that detects the
// node's public IPv4 and/or IPv6 address and rewrites the A and/or
// AAAA record on the operator's NFD whenever they change. The record
// name is the apex ("@") by default, or a subdomain label (e.g.
// "node1") when the operator sets zs.nfd_record_name — see RecordName
// in internal/nfd. Same detection mechanism as `nfd-dns set-apex auto
// --ip-version` (the one-shot CLI), same write path
// (nfd.Service.UpdateFields).
// Lives under internal/tls because the option is only useful when
// the node is terminating TLS in-process — clients only reach the
// node by NFD-derived FQDN in that case.
//
// Each address family is independently Off, Auto, or Required (see
// FamilyMode). The default for an omitted ipv4/ipv6 config field is
// Auto: probe both families every tick and publish whichever the
// host actually has a public address on. A family with no public
// address is the normal case under Auto and is logged at debug;
// under Required (the operator asserted the address exists) a
// sustained detect failure warns once on the healthy→failing
// transition.
//
// The loop owns a single in-memory cache of the last-detected IP
// *per family* (v4 and v6 reconcile independently), so steady-state
// ticks (the common case: IPs unchanged) cost one HTTP probe per
// active family and zero on-chain transactions. When both families
// drift in the same tick the writes are folded into a single
// UpdateFields call so dual-stack reconcile costs the same on-chain
// budget as single-family reconcile.
package ipsync

import (
	"context"
	"errors"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zs-node/internal/nfd"
)

// defaultTTL backstops an Options.TTL the caller left unset. It mirrors
// config's defaultIPSyncTTL, which in turn mirrors the default tick
// interval: a record published by this loop must not outlive the cadence
// at which the loop can notice the address moved, or resolvers keep
// handing clients an address we already replaced.
const defaultTTL = time.Minute

// nfdClient is the subset of *nfd.Service this package depends on.
// Tests substitute a fake; production wires *nfd.Service.
type nfdClient interface {
	Resolve(ctx context.Context, nameOrAppID string, view nfd.View) (*nfd.NFD, error)
	UpdateFields(ctx context.Context, name string, fields nfd.UpdateFields) (string, error)
}

// escrowClient is the subset of *escrow.Client (plus a thin
// box-read adapter) this package depends on for URL reconcile.
// Tests substitute a fake; production wires an adapter around the
// real *escrow.Client constructed in main.go.
type escrowClient interface {
	// ReadNodeBaseURL returns the current on-chain NodeRecord.baseUrl for the
	// given (operator id, node id), or an error if the box can't be read.
	ReadNodeBaseURL(ctx context.Context, operatorID, nodeID uint64) (string, error)
	// ComposeUpdateNodeURL submits an updateNodeUrl(operatorId, nodeId,
	// baseUrl) call signed by the node's signing key.
	ComposeUpdateNodeURL(ctx context.Context, args escrow.UpdateNodeURLArgs, signer transaction.TransactionSigner, signerAddr string) (escrow.CallResult, error)
}

// DetectFunc detects the node's public IP for one address family.
// Production wires publicip.DetectV4 / DetectV6; tests substitute
// deterministic fakes.
type DetectFunc func(ctx context.Context) (string, error)

// FamilyMode controls how the loop treats one address family.
//
//   - FamilyOff      — never probe, never publish records for this family.
//   - FamilyAuto     — probe every tick; publish the A/AAAA record if the host
//     has a public address on this family. A family with no public address is
//     the normal case under Auto and is logged at debug, not warn. This is
//     the default for an omitted ipv4/ipv6 config field.
//   - FamilyRequired — the operator asserted the host has a public address on
//     this family; a sustained detect failure is a misconfiguration and is
//     logged at warn (once, on the healthy→failing transition).
type FamilyMode int

const (
	FamilyOff FamilyMode = iota
	FamilyAuto
	FamilyRequired
)

// String renders the mode for startup / debug logging.
func (m FamilyMode) String() string {
	switch m {
	case FamilyOff:
		return "off"
	case FamilyAuto:
		return "auto"
	case FamilyRequired:
		return "required"
	default:
		return "unknown"
	}
}

// Options bundles a Syncer's collaborators. NFD, AppID, Interval, and at
// least one of V4 / V6 set to an active mode (Auto or Required) are required;
// each active family requires its matching Detect* function. Logger and TTL
// fall back to sensible values when unset.
//
// URL toggles the URL reconcile path that keeps NodeRecord.baseUrl
// in step with OperatorURL. When URL is true, Escrow, OperatorID,
// OperatorURL, Signer, and SignerAddr are all required. OperatorURL is
// pre-computed at startup (none of its inputs change at runtime) so the
// tick loop doesn't have to re-resolve NFD or re-parse the listen addr
// each tick.
type Options struct {
	NFD      nfdClient
	AppID    uint64
	V4       FamilyMode
	V6       FamilyMode
	Interval time.Duration
	TTL      time.Duration
	// RecordName is the DNSRecord.Name to write the A/AAAA under in the
	// NFD's u.dns: "@" (apex, the default) or a subdomain label like
	// "node1". main.go passes nfd.RecordName(cfg.Hayai.NFDRecordName);
	// New defaults an empty value to "@".
	RecordName string
	DetectV4   DetectFunc
	DetectV6   DetectFunc
	Logger     *slog.Logger

	URL         bool
	Escrow      escrowClient
	OperatorID  uint64
	NodeID      uint64
	OperatorURL string
	Signer      transaction.TransactionSigner
	SignerAddr  string
}

// Syncer is a Refresher-shaped lifecycle wrapper around a single
// goroutine that ticks on Interval. New returns a stopped Syncer; call
// Start to put it to work and Stop to wait for the goroutine to exit.
//
// Per-tick state (last-detected IP, last-detect-failed) is owned by
// the run goroutine via a tickState passed to tick — it's not on the
// Syncer struct, so there is no shared mutable state to race on. The
// mutex below guards only Start/Stop bookkeeping.
type Syncer struct {
	nfd        nfdClient
	appID      uint64
	v4         FamilyMode
	v6         FamilyMode
	interval   time.Duration
	ttl        time.Duration
	recordName string
	detectV4   DetectFunc
	detectV6   DetectFunc
	log        *slog.Logger

	url         bool
	escrow      escrowClient
	operatorID  uint64
	nodeID      uint64
	operatorURL string
	signer      transaction.TransactionSigner
	signerAddr  string

	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// tickState is the per-loop cache passed by pointer into tick. It
// never escapes the run goroutine in production. Tests construct
// their own and pass it directly into tick to assert state across
// successive calls.
type tickState struct {
	v4  familyState
	v6  familyState
	url urlState
}

// familyState carries the per-family cache: last successfully
// observed IP and whether the last detect attempt failed (used to
// dedupe the first-failure log — warn under Required, debug under
// Auto — from the per-tick "still failing" debug line on a sustained
// outage).
type familyState struct {
	lastIP           string
	lastDetectFailed bool
}

// urlState carries the URL-reconcile cache: the last URL successfully
// observed (matched) or written on chain, and whether the last box read
// failed (used to dedupe the warn-then-debug log on sustained outages,
// mirroring familyState.lastDetectFailed).
type urlState struct {
	lastURL        string
	lastReadFailed bool
}

// New returns a stopped Syncer. Returns an error if any required
// option is missing — main.go propagates that to the operator before
// the listeners bind.
func New(opts Options) (*Syncer, error) {
	if opts.NFD == nil {
		return nil, errors.New("ipsync: NFD client is required")
	}
	if opts.AppID == 0 {
		return nil, errors.New("ipsync: AppID is required (operator NFD app id, 0 means unresolved)")
	}
	if opts.Interval <= 0 {
		return nil, errors.New("ipsync: Interval must be positive")
	}
	if opts.V4 == FamilyOff && opts.V6 == FamilyOff {
		return nil, errors.New("ipsync: at least one of V4 / V6 must be active (auto or required)")
	}
	if opts.V4 != FamilyOff && opts.DetectV4 == nil {
		return nil, errors.New("ipsync: DetectV4 is required when V4 is active")
	}
	if opts.V6 != FamilyOff && opts.DetectV6 == nil {
		return nil, errors.New("ipsync: DetectV6 is required when V6 is active")
	}
	if opts.URL {
		if opts.Escrow == nil {
			return nil, errors.New("ipsync: Escrow client is required when URL is true")
		}
		if opts.OperatorID == 0 {
			return nil, errors.New("ipsync: OperatorID is required when URL is true")
		}
		if opts.NodeID == 0 {
			return nil, errors.New("ipsync: NodeID is required when URL is true")
		}
		if opts.OperatorURL == "" {
			return nil, errors.New("ipsync: OperatorURL is required when URL is true")
		}
		if opts.Signer == nil {
			return nil, errors.New("ipsync: Signer is required when URL is true")
		}
		if opts.SignerAddr == "" {
			return nil, errors.New("ipsync: SignerAddr is required when URL is true")
		}
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = defaultTTL
	}
	// Empty record name means apex; default it here (mirrors the
	// ttl/log fallbacks) so the loop never has to special-case "".
	recordName := opts.RecordName
	if recordName == "" {
		recordName = "@"
	}
	log := opts.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Syncer{
		nfd:         opts.NFD,
		appID:       opts.AppID,
		v4:          opts.V4,
		v6:          opts.V6,
		interval:    opts.Interval,
		ttl:         ttl,
		recordName:  recordName,
		detectV4:    opts.DetectV4,
		detectV6:    opts.DetectV6,
		log:         log,
		url:         opts.URL,
		escrow:      opts.Escrow,
		operatorID:  opts.OperatorID,
		nodeID:      opts.NodeID,
		operatorURL: opts.OperatorURL,
		signer:      opts.Signer,
		signerAddr:  opts.SignerAddr,
	}, nil
}

// Start spawns the background goroutine. Calling Start twice is a
// no-op so main.go can wire lifecycle without tracking state.
func (s *Syncer) Start(ctx context.Context) {
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	s.cancel = cancel
	s.done = make(chan struct{})
	s.running = true
	s.mu.Unlock()

	go s.run(runCtx)
}

// Stop cancels the goroutine and waits for it to exit. Safe to call
// multiple times; the second call is a no-op.
func (s *Syncer) Stop() {
	s.mu.Lock()
	if !s.running {
		s.mu.Unlock()
		return
	}
	cancel := s.cancel
	done := s.done
	s.running = false
	s.mu.Unlock()

	cancel()
	<-done
}

// run loops: immediate first tick, then on Interval. The first tick
// doubles as warm-up so a freshly-started node syncs without waiting
// out a full interval. tickState is stack-allocated and never leaves
// this goroutine.
func (s *Syncer) run(ctx context.Context) {
	defer close(s.done)

	var st tickState
	s.tick(ctx, &st)

	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.tick(ctx, &st)
		}
	}
}

// tickBudget caps a single detect → reconcile cycle. Without it a
// stuck network read (HTTPS handshake hang on ipify, an algod node
// that accepts the connection but never responds, …) would block run
// indefinitely, and Stop would wait on it forever. 30s is loose enough
// that ipify + Resolve + UpdateFields all comfortably fit on a healthy
// network, tight enough that shutdown is bounded. A package-level var
// (not const) so the timeout test can drop it without paying a 30s
// wall-clock cost.
var tickBudget = 30 * time.Second

// tick runs one detect → reconcile cycle. DNS reconcile (per-family
// detect + A/AAAA write) runs first, then the URL reconcile
// (operator-record baseUrl write) when enabled. Each is independent: a
// failure on one side does not block the other, and either side's early
// return only short-circuits its own subsection. The shared tickBudget
// caps the whole cycle so a stuck network read can't outlive Stop.
func (s *Syncer) tick(ctx context.Context, st *tickState) {
	ctx, cancel := context.WithTimeout(ctx, tickBudget)
	defer cancel()

	s.reconcileDNS(ctx, st)
	if s.url {
		s.reconcileURL(ctx, &st.url)
	}
}

// reconcileDNS runs the per-family detect → A/AAAA reconcile. Each
// active family detects independently; a failure on one family is
// handled by runDetect (warn or debug depending on the family mode) and
// does not block the other from reconciling. When both families end up
// needing a write the updates fold into a single UpdateFields call so
// dual-stack reconcile is one on-chain tx. Returns early on its own
// failures (resolve, parse, encode, submit) without affecting the URL
// reconcile that follows in the same tick.
func (s *Syncer) reconcileDNS(ctx context.Context, st *tickState) {
	var v4IP, v6IP string
	if s.v4 != FamilyOff {
		v4IP = s.runDetect(ctx, "v4", s.v4 == FamilyRequired, s.detectV4, &st.v4)
	}
	if s.v6 != FamilyOff {
		v6IP = s.runDetect(ctx, "v6", s.v6 == FamilyRequired, s.detectV6, &st.v6)
	}

	// Fast path: every active family either failed detect or hit
	// its cache. Nothing to write, no on-chain round-trip needed.
	needV4 := v4IP != "" && v4IP != st.v4.lastIP
	needV6 := v6IP != "" && v6IP != st.v6.lastIP
	if !needV4 && !needV6 {
		return
	}

	rec, err := s.nfd.Resolve(ctx, strconv.FormatUint(s.appID, 10), nfd.ViewFull)
	if err != nil {
		s.log.Warn("ip-sync resolve failed", slog.Uint64("nfd_app_id", s.appID), slog.Any("err", err))
		return
	}
	var raw string
	if rec.Properties != nil {
		raw = rec.Properties.UserDefined["dns"]
	}
	current, err := nfd.ParseDNSRecords(raw)
	if err != nil {
		s.log.Warn("ip-sync parse u.dns failed", slog.String("nfd", rec.Name), slog.Any("err", err))
		return
	}

	ttlSeconds := int(s.ttl.Seconds())

	// Direct record inspection per family: if the existing record (at
	// s.recordName — "@" apex or a subdomain label) already matches
	// (single rrData, exact IP, exact TTL), seed the per-family cache
	// and skip the on-chain write for that family. The previous
	// round-trip-encode-then-compare approach was order-sensitive —
	// RemoveDNSEntry+AddDNSValue moves the entry to the tail, so a
	// no-op tick at startup would still trigger a chain write whenever
	// the record wasn't already last in u.dns.
	if needV4 && recordMatches(current, s.recordName, nfd.RRTypeA, v4IP, ttlSeconds) {
		st.v4.lastIP = v4IP
		s.log.Debug("ip-sync A already current", slog.String("record", s.recordName), slog.String("ip", v4IP))
		needV4 = false
	}
	if needV6 && recordMatches(current, s.recordName, nfd.RRTypeAAAA, v6IP, ttlSeconds) {
		st.v6.lastIP = v6IP
		s.log.Debug("ip-sync AAAA already current", slog.String("record", s.recordName), slog.String("ip", v6IP))
		needV6 = false
	}
	if !needV4 && !needV6 {
		return
	}

	// Replace, not append: the periodic loop owns the A/AAAA entries
	// at s.recordName. Stale values would otherwise accumulate across
	// IP changes. Co-resident records (other names, SRV, …) are left
	// untouched.
	updated := current
	if needV4 {
		updated = nfd.RemoveDNSEntry(updated, s.recordName, nfd.RRTypeA)
		updated = nfd.AddDNSValue(updated, s.recordName, nfd.RRTypeA, v4IP, ttlSeconds)
	}
	if needV6 {
		updated = nfd.RemoveDNSEntry(updated, s.recordName, nfd.RRTypeAAAA)
		updated = nfd.AddDNSValue(updated, s.recordName, nfd.RRTypeAAAA, v6IP, ttlSeconds)
	}

	encAfter, err := nfd.EncodeDNSRecords(updated)
	if err != nil {
		s.log.Warn("ip-sync encode updated u.dns failed", slog.Any("err", err))
		return
	}

	txID, err := s.nfd.UpdateFields(ctx, rec.Name, nfd.UpdateFields{
		UserDefined: map[string]string{"dns": encAfter},
	})
	if err != nil {
		s.log.Warn("ip-sync update u.dns failed", slog.String("nfd", rec.Name), slog.Any("err", err))
		return
	}

	attrs := []slog.Attr{
		slog.String("nfd", rec.Name),
		slog.String("record", s.recordName),
		slog.String("txid", txID),
	}
	var changed []string
	if needV4 {
		st.v4.lastIP = v4IP
		attrs = append(attrs, slog.String("v4", v4IP))
		changed = append(changed, "A")
	}
	if needV6 {
		st.v6.lastIP = v6IP
		attrs = append(attrs, slog.String("v6", v6IP))
		changed = append(changed, "AAAA")
	}
	s.log.LogAttrs(ctx, slog.LevelInfo, "ip-sync updated "+strings.Join(changed, "+"), attrs...)
}

// reconcileURL keeps NodeRecord.baseUrl on chain in step with the
// node's canonical NFD-derived URL. The URL lives on the node box, keyed
// by (operator_id, node_id), so each node reconciles its own and two
// nodes of one operator never contend. Cache fast-path skips the box read
// when the URL hasn't changed since the last successful observation;
// otherwise the box is read and the URL rewritten via
// updateNodeUrl. Read failures dedupe-log (warn → debug) mirroring
// runDetect; write failures warn and leave the cache unchanged so the
// next tick retries. No body content ever lands in slog (per the
// node-side privacy invariant in node/AGENTS.md) — only ids, the URL,
// and the resulting txid.
func (s *Syncer) reconcileURL(ctx context.Context, st *urlState) {
	// First tick: lastURL == "" ≠ operatorURL, so we fall through and
	// read the box. That read either confirms the on-chain value
	// matches (seeds lastURL, never writes) or triggers one update.
	// Either way, subsequent ticks fast-path here until something
	// invalidates lastURL — and since operatorURL is computed once at
	// startup, that's never under normal operation, so steady-state
	// ticks cost zero round-trips. A blind cache seed (skip the read
	// and trust operatorURL) would diverge silently from chain if a
	// stale on-chain baseUrl outlived a restart.
	if st.lastURL == s.operatorURL {
		return
	}

	current, err := s.escrow.ReadNodeBaseURL(ctx, s.operatorID, s.nodeID)
	if err != nil {
		if st.lastReadFailed {
			s.log.Debug("url-sync read still failing",
				slog.Uint64("operator_id", s.operatorID), slog.Any("err", err))
		} else {
			s.log.Warn("url-sync read failed; base_url unchanged until next tick",
				slog.Uint64("operator_id", s.operatorID), slog.Any("err", err))
		}
		st.lastReadFailed = true
		return
	}
	if st.lastReadFailed {
		// Unconditional Info on recovery — unlike runDetect's recovery
		// log which only fires under FamilyRequired. URL reconcile has
		// no auto-vs-required tri-state (the box read is always
		// expected to succeed under healthy preconditions), so a
		// recovery is always operator-relevant.
		s.log.Info("url-sync read recovered", slog.Uint64("operator_id", s.operatorID))
	}
	st.lastReadFailed = false

	if current == s.operatorURL {
		// Seed cache to avoid re-reading on subsequent ticks. Mirrors
		// the recordMatches short-circuit in reconcileDNS.
		st.lastURL = s.operatorURL
		s.log.Debug("url-sync base_url already current",
			slog.Uint64("operator_id", s.operatorID), slog.String("base_url", s.operatorURL))
		return
	}

	res, err := s.escrow.ComposeUpdateNodeURL(ctx, escrow.UpdateNodeURLArgs{
		OperatorID: s.operatorID,
		NodeID:     s.nodeID,
		BaseURL:    s.operatorURL,
	}, s.signer, s.signerAddr)
	if err != nil {
		s.log.Warn("url-sync update node base_url failed",
			slog.Uint64("operator_id", s.operatorID),
			slog.Uint64("node_id", s.nodeID), slog.Any("err", err))
		return
	}
	st.lastURL = s.operatorURL
	s.log.LogAttrs(ctx, slog.LevelInfo, "url-sync updated node base_url",
		slog.Uint64("operator_id", s.operatorID),
		slog.Uint64("node_id", s.nodeID),
		slog.String("base_url", s.operatorURL),
		slog.String("txid", res.TxID),
	)
}

// runDetect calls the family's detect function with deduped failure logging
// tagged by family. require=true (FamilyRequired) means the operator asserted
// the host has a public address on this family, so a sustained failure is a
// misconfiguration: warn once on the healthy→failing transition, then debug.
// require=false (FamilyAuto) means "publish whatever's there" — a family with
// no public address is the normal state, logged only at debug. Returns the
// detected IP, or "" on failure so the caller treats the family as a no-op
// for this tick.
func (s *Syncer) runDetect(ctx context.Context, family string, require bool, detect DetectFunc, fs *familyState) string {
	ip, err := detect(ctx)
	if err != nil {
		switch {
		case fs.lastDetectFailed:
			s.log.Debug("ip-sync detect still failing",
				slog.String("family", family), slog.Any("err", err))
		case require:
			s.log.Warn("ip-sync detect failed; record unchanged until next tick",
				slog.String("family", family), slog.Any("err", err))
		default:
			s.log.Debug("ip-sync no public address detected for family",
				slog.String("family", family), slog.Any("err", err))
		}
		fs.lastDetectFailed = true
		return ""
	}
	if fs.lastDetectFailed && require {
		s.log.Info("ip-sync detect recovered",
			slog.String("family", family), slog.String("ip", ip))
	}
	fs.lastDetectFailed = false
	return ip
}

// recordMatches reports whether u.dns already contains a single-value
// record of the given name (apex "@" or a subdomain label) and type
// with the exact IP and TTL we'd write.
func recordMatches(recs []nfd.DNSRecord, name, rrType, ip string, ttl int) bool {
	for _, r := range recs {
		if r.Name == name && strings.EqualFold(r.Type, rrType) &&
			r.TTL == ttl && len(r.RRData) == 1 &&
			strings.TrimSpace(r.RRData[0]) == ip {
			return true
		}
	}
	return false
}
