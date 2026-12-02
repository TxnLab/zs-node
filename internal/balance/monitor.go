/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package balance polls the hot signing address's on-chain ALGO balance on a
// fixed cadence and caches the reading so the node's /metrics surface can
// publish it at scrape time without a per-scrape algod round trip. The signing
// address pays the network fee on every transaction the node submits —
// settlement claims (full nodes) and ACME DNS-01 / ip_sync u.dns + baseUrl
// updates (any node with TLS ACME or ip_sync) — so a draining balance silently
// breaks those paths at admission. Surfacing it as gauges (plus de-duped logs
// on the low-balance and routing-floor transitions) lets an operator refill
// before the signing address runs dry. On the Solana rail it reads lamports
// (NewSolanaMonitor), and the signing key pays every open, settle and payout.
//
// Thresholds compare the SPENDABLE balance (amount − Algorand min-balance, or
// on Solana amount − SolanaSignerReserveLamports), not the total, because that
// is what proxies and clients read when deciding whether to route here
// (selection.MinSignerSpendableMicroAlgos / MinSignerSpendableLamports).
// Warning on the total would let the node go dark to routers ~0.1 ALGO before
// its own WARN fired.
package balance

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
)

// Unit is the coin a Monitor reads, as its logs name it.
type Unit struct {
	// Coin is the coin's ticker.
	Coin string
	// Scale is base units per coin.
	Scale uint64
	// Base names the base unit in log keys.
	Base string
	// Key names the coin in log keys and the node's gauge.
	Key string
	// Pays is what the signing key's fees fund, for the low-balance WARN.
	Pays string
}

var (
	ALGO = Unit{Coin: "ALGO", Scale: MicroAlgosPerAlgo, Base: "micro_algos", Key: "algos", Pays: "on-chain settlement / ACME / ip_sync txns"}
	SOL  = Unit{Coin: "SOL", Scale: LamportsPerSOL, Base: "lamports", Key: "sol", Pays: "opens, settlements and payouts"}
)

// Reader reads the signing account's total balance and the part of it a fee
// can spend, in the unit's base units.
type Reader func(ctx context.Context) (total, spendable uint64, err error)

// MicroAlgosPerAlgo is the fixed-point scale of an ALGO (6 decimals). Exported
// so the daemon's log line and the /metrics gauges can convert this monitor's
// microAlgo readings into ALGO.
const MicroAlgosPerAlgo = 1_000_000

// defaultPollTimeout bounds a single algod AccountInformation call when the
// caller passes a non-positive timeout.
const defaultPollTimeout = 10 * time.Second

// logAction is what poll decided (under the lock) should be logged afterwards
// (outside the lock, so a slow log sink can't stall a concurrent scrape reading
// m.mu). Mirrors llm.HealthMonitor's probe-log de-dup.
type logAction int

const (
	logNone       logAction = iota
	logPollFailed           // warn: a poll failed (first failure after a success)
	logLow                  // warn: spendable crossed below warnBelow
	logRecovered            // info: spendable climbed back above warnBelow
	logBelowFloor           // error: spendable crossed below the routing floor
	logAboveFloor           // info: spendable climbed back above the routing floor
)

// Monitor periodically reads the signing address's balance through its Reader
// and caches the latest good reading. Lifecycle mirrors llm.HealthMonitor:
//
//	WarmUp — one synchronous poll at boot so the first /metrics scrape reflects
//	         reality instead of a zero placeholder.
//	Start  — spawns a goroutine that re-polls every interval.
//	Stop   — cancels the goroutine and waits for it to exit.
//
// The read API (Snapshot, Spendable) is safe for concurrent use — the metrics
// GaugeFuncs read it on each scrape. A poll failure leaves the last good reading in place;
// the last-success timestamp goes stale so alerting can tell a fresh low
// balance from a stalled poller.
type Monitor struct {
	read         Reader
	unit         Unit
	addr         string
	interval     time.Duration
	timeout      time.Duration
	warnBelow    uint64 // spendable base units; 0 disables the low-balance WARN log
	routingFloor uint64 // spendable base units; 0 disables the below-floor ERROR log
	log          *slog.Logger

	mu               sync.Mutex
	running          bool
	cancel           context.CancelFunc
	done             chan struct{}
	total            uint64
	spendable        uint64 // total − the account's reserve, floored at 0
	lastSuccess      time.Time
	lastErr          error
	haveReading      bool
	loggedLow        bool // de-dup the low/recovered transition lines
	loggedBelowFloor bool // de-dup the below-floor/recovered transition lines
	loggedErr        bool // de-dup the poll-failure line over a sustained outage
}

// NewMonitor returns a stopped monitor. timeout <= 0 falls back to
// defaultPollTimeout; warnBelowMicroAlgos is compared against the SPENDABLE
// balance, and 0 disables the low-balance WARN log (the gauges are still
// published). Call WarmUp (optional) then Start.
func NewMonitor(client algod.Client, addr string, interval, timeout time.Duration, warnBelowMicroAlgos uint64, log *slog.Logger) *Monitor {
	read := func(ctx context.Context) (uint64, uint64, error) {
		acct, err := client.SDKClient().AccountInformation(addr).Do(ctx)
		if err != nil {
			return 0, 0, err
		}
		return acct.Amount, max(acct.Amount, acct.MinBalance) - acct.MinBalance, nil
	}
	return newMonitor(read, ALGO, addr, interval, timeout, warnBelowMicroAlgos, log)
}

func newMonitor(read Reader, unit Unit, addr string, interval, timeout time.Duration, warnBelow uint64, log *slog.Logger) *Monitor {
	if log == nil {
		log = slog.Default()
	}
	if timeout <= 0 {
		timeout = defaultPollTimeout
	}
	return &Monitor{
		read:      read,
		unit:      unit,
		addr:      addr,
		interval:  interval,
		timeout:   timeout,
		warnBelow: warnBelow,
		log:       log,
	}
}

// Unit is the coin the monitor reads.
func (m *Monitor) Unit() Unit { return m.unit }

// WithRoutingFloor enables the below-routing-floor ERROR transition: logged
// once when spendable drops under floor (base units), with an INFO when it
// climbs back. The daemon passes the rail's selection.MinSignerSpendable* for
// a node that serves inference; a relay-only node — with or without ACME /
// ip_sync — is never an inference target, so it leaves this at 0. Call before
// WarmUp / Start.
func (m *Monitor) WithRoutingFloor(floor uint64) *Monitor {
	m.routingFloor = floor
	return m
}

// WarmUp runs one synchronous poll and returns its error so the caller
// (main.go) can warn-log; on failure the gauges read zero until a background
// poll succeeds.
func (m *Monitor) WarmUp(ctx context.Context) error {
	m.poll(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastErr
}

// Start spawns the background poll loop. Calling Start twice is a no-op so
// callers can wire lifecycle without tracking state.
func (m *Monitor) Start(ctx context.Context) {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.running = true
	m.mu.Unlock()

	go m.run(runCtx)
}

// Stop cancels the poll loop and waits for the goroutine to exit. Safe to call
// multiple times; the second call is a no-op.
func (m *Monitor) Stop() {
	m.mu.Lock()
	if !m.running {
		m.mu.Unlock()
		return
	}
	cancel := m.cancel
	done := m.done
	m.running = false
	m.mu.Unlock()

	cancel()
	<-done
}

func (m *Monitor) run(ctx context.Context) {
	defer close(m.done)

	ticker := time.NewTicker(m.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.poll(ctx)
		}
	}
}

// poll reads the signing address's account info under m.timeout and folds the
// balance into the cached state. Transition log lines (poll failed, low,
// recovered, below/above the routing floor) are de-duplicated so a sustained
// condition doesn't flood the log; the emit happens after the lock is released.
// The low-balance pair and the routing-floor pair are independent — one poll
// can cross both thresholds at once — so each gets its own slot.
func (m *Monitor) poll(ctx context.Context) {
	pollCtx, cancel := context.WithTimeout(ctx, m.timeout)
	amount, spendable, err := m.read(pollCtx)
	cancel()

	var lowAction, floorAction logAction

	m.mu.Lock()
	m.lastErr = err
	if err != nil {
		if !m.loggedErr {
			m.loggedErr = true
			lowAction = logPollFailed
		}
	} else {
		m.loggedErr = false
		m.total = amount
		m.spendable = spendable
		m.lastSuccess = time.Now()
		m.haveReading = true
		if m.warnBelow > 0 {
			switch {
			case spendable < m.warnBelow && !m.loggedLow:
				m.loggedLow = true
				lowAction = logLow
			case spendable >= m.warnBelow && m.loggedLow:
				m.loggedLow = false
				lowAction = logRecovered
			}
		}
		if m.routingFloor > 0 {
			switch {
			case spendable < m.routingFloor && !m.loggedBelowFloor:
				m.loggedBelowFloor = true
				floorAction = logBelowFloor
			case spendable >= m.routingFloor && m.loggedBelowFloor:
				m.loggedBelowFloor = false
				floorAction = logAboveFloor
			}
		}
	}
	m.mu.Unlock()

	u := m.unit
	for _, action := range [...]logAction{lowAction, floorAction} {
		switch action {
		case logPollFailed:
			m.log.Warn("signing-address balance poll failed; the zs_signing_balance_* gauges are stale until a poll succeeds",
				slog.String("addr", m.addr),
				slog.Any("err", err))
		// The low/recovered wording is unchanged from when these compared the
		// total: operator docs quote it and log-based alerts match on it.
		case logLow:
			m.log.Warn(fmt.Sprintf("signing-address %s balance is low; refill to keep %s funded", u.Coin, u.Pays),
				slog.String("addr", m.addr),
				slog.Uint64("spendable_"+u.Base, spendable),
				slog.Uint64(u.Base, amount),
				slog.Uint64("warn_below_"+u.Base, m.warnBelow))
		case logRecovered:
			m.log.Info(fmt.Sprintf("signing-address %s balance recovered above the low-balance threshold", u.Coin),
				slog.String("addr", m.addr),
				slog.Uint64("spendable_"+u.Base, spendable),
				slog.Uint64(u.Base, amount))
		case logBelowFloor:
			// Inference requests only: the node stays a valid relay hop, since a
			// relay pays no fee for what it forwards.
			m.log.Error(fmt.Sprintf("signing-address spendable %s is below the routing floor; proxies and clients will not send inference requests to this node until its signing account is topped up", u.Coin),
				slog.String("addr", m.addr),
				slog.Uint64("spendable_"+u.Base, spendable),
				slog.Uint64("routing_floor_"+u.Base, m.routingFloor))
		case logAboveFloor:
			m.log.Info(fmt.Sprintf("signing-address spendable %s is back above the routing floor; proxies and clients resume sending inference requests here on their next catalog refresh", u.Coin),
				slog.String("addr", m.addr),
				slog.Uint64("spendable_"+u.Base, spendable))
		}
	}
}

// Snapshot returns the metrics-facing view: the last good balance in the
// unit's base units, the time of the last successful poll (zero before the
// first), and whether any successful poll has completed. A poll failure does
// not clear the cached balance — ok stays true and lastSuccess simply stops
// advancing.
func (m *Monitor) Snapshot() (total uint64, lastSuccess time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.total, m.lastSuccess, m.haveReading
}

// Spendable returns the last good spendable balance (total − the account's
// reserve, floored at 0) in base units — the figure routers compare against
// their floor — and whether any successful poll has completed. Same retention
// rule as Snapshot.
func (m *Monitor) Spendable() (spendable uint64, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.spendable, m.haveReading
}
