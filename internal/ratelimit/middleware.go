/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package ratelimit

import (
	"net/http"
)

// KeyFunc returns the per-request key the middleware will charge
// against (typically the real client IP). An empty string is treated
// as "_unknown" rather than passed through — fail-closed behavior
// keeps a buggy key extractor from silently disabling the limiter.
type KeyFunc func(r *http.Request) string

// unknownKeySentinel is the bucket key used when a KeyFunc returns
// "" — every such request shares one bucket so an attacker can't
// bypass limits by tricking the extractor.
const unknownKeySentinel = "_unknown"

// DenyHandler is invoked when a request is rate-limited. Implementations
// should write the 429 response (status, headers, body). The Decision
// carries RetryAfter / Limit so the handler can render a Retry-After
// header and a structured body. The middleware does not write anything
// itself, so the handler controls the entire on-deny shape.
type DenyHandler func(w http.ResponseWriter, r *http.Request, dec Decision)

// PerKey wraps next with a check against (bucket, keyFn(r)). When
// limiter is nil the wrapper is a pass-through — keeps existing tests
// that construct a Server without a limiter working unchanged.
//
// The middleware never reads the request body, so it can run before
// any decryption / parsing on prompt-carrying endpoints. Denials short-
// circuit before the wrapped handler, so a flooded client never reaches
// the ticket store, the LLM provider, or the algod mempool watcher.
func PerKey(bucket string, limiter Limiter, keyFn KeyFunc, deny DenyHandler) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if limiter == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			key := keyFn(r)
			if key == "" {
				key = unknownKeySentinel
			}
			dec, _ := limiter.Allow(r.Context(), bucket, key, 1)
			if !dec.Allowed {
				deny(w, r, dec)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
