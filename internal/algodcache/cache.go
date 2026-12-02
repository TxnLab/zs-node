/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package algodcache decorates an algod.Client so that SuggestedParams —
// the single network round-trip left on the reserve hot path — is served
// from a short-TTL in-memory snapshot instead of a per-request RPC.
//
// Why this is safe: suggested params change once per block (~2.8 s), but the
// composed open
// group carries algod's standard ~1000-round (≈47 min) validity window and
// only LastValid binds — a FirstValid in the past is legal. Reusing a
// snapshot for a few seconds shortens the tail by ~4 rounds out of ~1000 and
// never invalidates the head. The node also hands the open group back
// pre-signed for the payer to sign + submit later, a round-trip that already
// dwarfs the TTL. At the 3.2 reserves/s that saturates a model's slots, a
// 10 s TTL collapses ~32 reserves onto one RPC.
//
// Scope choice (stated deliberately): this wraps the algod.Client backing the
// node's *escrow* client, so it also serves the settlement composers
// (settle / refund / claim) that fetch SuggestedParams — broader than the
// reserve path alone, but safe by the same validity-window argument and a
// pure win there too. The mempool watcher keeps the raw client (it polls
// PendingTransactions, which is never cached). See buildEscrowWiring.
package algodcache

import (
	"context"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/algorand/go-algorand-sdk/v2/types"
)

// DefaultTTL is the suggested-params snapshot lifetime. ~10 s ≈ 4 rounds of
// the ~1000-round validity window; see the package doc for why that is safe.
const DefaultTTL = 10 * time.Second

// fetchTimeout bounds a single upstream SuggestedParams fetch. Because the
// slow path holds mu across the fetch (that is what single-flights it), an
// unbounded fetch against a hung-but-connected algod would pin mu — and every
// concurrent caller blocked on it — for as long as the first caller's request
// context stays alive, which is unbounded (server WriteTimeout is 0). Capping
// the fetch turns that global stall into a bounded one: mu is released within
// fetchTimeout regardless of the caller's (possibly deadline-less) context, so
// callers see a transient error, not a deadlock. A healthy SuggestedParams is
// sub-second; 5 s is generous headroom.
const fetchTimeout = 5 * time.Second

// Client wraps an algod.Client and caches SuggestedParams for a fixed TTL,
// collapsing concurrent cold misses onto a single upstream RPC. Every other
// method (SendRawTransactionGroup, PendingTransactions, SDKClient, …) is
// promoted from the embedded interface and passes straight through.
//
// The zero value is not usable — construct with New.
type Client struct {
	algod.Client // embedded: all non-SuggestedParams methods pass through

	ttl time.Duration
	now func() time.Time // injectable clock for deterministic tests

	mu        sync.Mutex
	cached    types.SuggestedParams
	cachedAt  time.Time
	populated bool
}

// New returns a caching decorator over inner with the given TTL. A ttl <= 0
// falls back to DefaultTTL so a mis-wired caller never accidentally disables
// caching (which would reopen the forced-RPC exposure this exists to close).
func New(inner algod.Client, ttl time.Duration) *Client {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Client{Client: inner, ttl: ttl, now: time.Now}
}

// SuggestedParams returns a cached snapshot when one is live (age < ttl),
// otherwise fetches once from the wrapped client and caches the result.
//
// Single-flight is by construction: the slow path holds mu across the
// upstream RPC, so N goroutines that all miss together block on the lock and
// every one after the first re-checks the freshly-populated snapshot instead
// of issuing its own RPC. The RPC is a sub-ms/ms network call taken at most
// once per ttl, so serializing the rare miss is cheaper than the RPC storm it
// prevents.
func (c *Client) SuggestedParams(ctx context.Context) (types.SuggestedParams, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.populated && c.now().Sub(c.cachedAt) < c.ttl {
		return cloneParams(c.cached), nil
	}

	// Bound the fetch so a hung algod can't pin mu (and every waiting caller)
	// past fetchTimeout. WithTimeout respects an earlier caller deadline if one
	// exists, and imposes a ceiling when the caller's context has none.
	fetchCtx, cancel := context.WithTimeout(ctx, fetchTimeout)
	sp, err := c.Client.SuggestedParams(fetchCtx)
	cancel()
	if err != nil {
		// Don't cache a failure: return the same error the uncached client
		// would have, and leave any prior snapshot untouched so a later
		// success repopulates cleanly. (We never serve a stale snapshot — the
		// pre-cache behavior bubbled this error straight to ComposeOpenGroup.)
		return types.SuggestedParams{}, err
	}
	c.cached = sp
	c.cachedAt = c.now()
	c.populated = true
	return cloneParams(sp), nil
}

// cloneParams returns a copy safe to hand to a caller that mutates the fee
// fields (ComposeOpenGroup sets FlatFee/Fee). Scalar fields copy by value with
// the struct assignment; GenesisHash is a []byte, so its backing array is
// cloned to prevent one caller from aliasing another's (and the cache's) hash.
func cloneParams(sp types.SuggestedParams) types.SuggestedParams {
	out := sp
	if sp.GenesisHash != nil {
		out.GenesisHash = append([]byte(nil), sp.GenesisHash...)
	}
	return out
}

// compile-time assertion that the decorator still satisfies the interface.
var _ algod.Client = (*Client)(nil)
