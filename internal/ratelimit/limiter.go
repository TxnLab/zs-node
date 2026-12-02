/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package ratelimit provides keyed token-bucket rate limiting for the
// node's HTTP entry points. The Limiter interface is shaped to match
// gubernator's per-request ({name, key, hits, duration, limit, algorithm})
// vocabulary so a future distributed backend (gubernator-io/gubernator)
// can be plugged in without touching call sites.
//
// A nil Limiter is a valid value: the middleware and inline callers
// treat it as pass-through. This keeps existing tests working without
// having to thread a limiter through, and lets operators run the node
// without rate limiting by simply omitting the config block.
package ratelimit

import (
	"context"
	"time"
)

// Limiter is the keyed bucket-check abstraction. The bucket string
// selects a configured policy (rps + burst); the key is the per-bucket
// dimension being limited (a client IP, an Algorand PayerAddr, etc.);
// hits is the cost of the request — pass 1 for one request.
//
// The local implementation never errors. The error return is reserved
// for a future RPC-backed implementation (e.g. gubernator) where the
// backend itself can fail. A backend implementation MUST fail open on
// transient errors (allow the request, log) so a brief backend outage
// doesn't take the node down.
type Limiter interface {
	Allow(ctx context.Context, bucket, key string, hits int) (Decision, error)
}

// Decision is the per-call result.
//
//   - Allowed: whether the request was admitted.
//   - RetryAfter: when Allowed is false, the minimum wait until the
//     bucket has capacity (rounded to a whole second on the wire via
//     the Retry-After response header).
//   - Limit: the bucket's configured burst, always populated. Surface
//     in X-RateLimit-Limit if your transport supports it.
//   - Remaining: post-charge token count. Best-effort; the local
//     in-process backend leaves this at zero because rate.Limiter
//     can't expose it atomically with the charge. A future
//     distributed backend (gubernator) populates it accurately.
//   - ResetAt: wall-clock time at which the bucket would be next
//     non-empty for a single-hit caller. Populated on denial.
type Decision struct {
	Allowed    bool
	RetryAfter time.Duration
	Limit      int64
	Remaining  int64
	ResetAt    time.Time
}

// Policy configures a single named bucket. A bucket holds Burst tokens
// and refills at RPS tokens per second. Token-bucket semantics: a
// caller that has been idle accrues credit up to Burst, then is rate-
// limited to RPS over sustained traffic.
type Policy struct {
	RPS   float64
	Burst int
}

// Allow is a small helper that calls l.Allow when l is non-nil and
// returns a permissive Decision otherwise. Callers that prefer a
// nil-tolerant call site can use this instead of guarding the call
// themselves.
func Allow(ctx context.Context, l Limiter, bucket, key string, hits int) Decision {
	if l == nil {
		return Decision{Allowed: true}
	}
	dec, _ := l.Allow(ctx, bucket, key, hits)
	return dec
}
