/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package oracle supplies the reserve endpoint with a live ALGO/USD
// price used to convert operator-facing USD-per-1K-tokens rates into
// microAlgos at ticket issuance. A Cached holds the last successfully
// fetched price + timestamp and enforces a MaxStaleness ceiling; a
// Refresher goroutine (see refresher.go) keeps the cache warm against
// an HTTP fetcher (see coingecko.go).
//
// The oracle is only consulted at reserve time. Once a ticket is
// signed, its microAlgo rates are pinned — settlement never touches
// the oracle, so in-flight tickets are immune to oracle outages.
package oracle

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Client is the read-only surface the reserve endpoint depends on.
// Production wires *Cached; tests wire fakes.
type Client interface {
	Price(ctx context.Context) (priceUSD float64, fetchedAt time.Time, err error)
}

var (
	// ErrNotYetPopulated means the refresher has not completed a
	// successful first fetch. Reserve treats this as best-effort: the
	// ticket still issues with algo_usd_price = 0 in the response and
	// min_price = 0 on the ticket (the optional per-request minimum-
	// charge floor is disabled for that cycle). Distinct from ErrStale
	// so operators can see "oracle hasn't come up" separately from
	// "oracle was up and drifted stale" in logs and in /v1/zs/details.
	ErrNotYetPopulated = errors.New("oracle: not yet populated")

	// ErrStale means the cache was populated but the last successful
	// fetch is older than MaxStaleness. Reserve treats this as
	// non-fatal — same handling as ErrNotYetPopulated: ticket issues
	// with algo_usd_price = 0 and min_price = 0; in-flight pricing is
	// unaffected because rates were pinned at reserve.
	ErrStale = errors.New("oracle: cached price past max_staleness")

	// ErrBadPrice means a fetch returned a value <= MinAlgoUSD. The
	// Cached rejects it instead of storing it, so operators never get
	// admitted under a runaway μA rate driven by a near-zero quote.
	ErrBadPrice = errors.New("oracle: price below min_algo_usd")
)

// Cached is a goroutine-safe price cache with a staleness ceiling and
// a minimum-price floor. Refresher.Update feeds fresh prices in; the
// reserve handler reads via Price.
type Cached struct {
	maxStaleness time.Duration
	minPrice     float64

	mu        sync.RWMutex
	priceUSD  float64
	fetchedAt time.Time
	populated bool
}

// NewCached returns an empty cache. Calls to Price before the first
// Update return ErrNotYetPopulated.
func NewCached(maxStaleness time.Duration, minPrice float64) *Cached {
	return &Cached{
		maxStaleness: maxStaleness,
		minPrice:     minPrice,
	}
}

// Price returns the cached ALGO/USD price, the fetch timestamp, and
// nil if the value is within maxStaleness. Otherwise the second value
// is the most-recent fetchedAt (for logging) and err is ErrStale or
// ErrNotYetPopulated.
func (c *Cached) Price(_ context.Context) (float64, time.Time, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.populated {
		return 0, time.Time{}, ErrNotYetPopulated
	}
	if time.Since(c.fetchedAt) > c.maxStaleness {
		return c.priceUSD, c.fetchedAt, ErrStale
	}
	return c.priceUSD, c.fetchedAt, nil
}

// Update replaces the cached price if the new value meets the
// minPrice floor. Called by Refresher after each successful fetch.
// Returns ErrBadPrice on a too-low value — the existing cached value
// (if any) is preserved so a single corrupt quote doesn't poison the
// cache.
func (c *Cached) Update(priceUSD float64, at time.Time) error {
	if priceUSD < c.minPrice {
		return ErrBadPrice
	}
	c.mu.Lock()
	c.priceUSD = priceUSD
	c.fetchedAt = at
	c.populated = true
	c.mu.Unlock()
	return nil
}

// Snapshot returns the cached value, timestamp, and populated flag
// without a staleness check. Used by /v1/zs/details to surface
// oracle state even when it's currently stale.
func (c *Cached) Snapshot() (priceUSD float64, fetchedAt time.Time, populated bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.priceUSD, c.fetchedAt, c.populated
}
