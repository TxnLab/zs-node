/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/solana/rpc"
)

// The node learns that its transactions landed, the payer's open and its own
// settle, from one signatureSubscribe socket rather than by polling each
// one's status. A push arrives as the transaction lands, where a 1 s poll
// learns it up to a second late and spends a request each time: on devnet
// the poll cost strict admission about 450 ms a request, and was seven of the
// node's sixteen RPC calls a turn.
//
// The socket is best effort. rpc.PubSub sends no pings and never redials, so
// a provider that drops an idle socket ends it; pubsubWatch redials, and
// while it is down every watch polls as it always did. A socket can also stay
// open and stop notifying, and once a watch is armed rpc.Confirm reads no
// status until the blockhash expires, so confirm polls beside every watch
// from pubsubBackstop on: a lost notification costs that delay, not the
// minute a blockhash lives, and the 5 s windows the settle slot and a
// no-verdict send wait in still see the landing. A socket the poll keeps
// beating is closed, so the next dial may reach a provider node that
// notifies.
const (
	// pubsubDialTimeout bounds one dial and handshake.
	pubsubDialTimeout = 10 * time.Second
	// pubsubRedialMin and pubsubRedialMax bound the wait between failed
	// dials, which doubles from the one to the other: an RPC that takes no
	// websockets is asked about once a minute, not in a loop.
	pubsubRedialMin = time.Second
	pubsubRedialMax = time.Minute
	// pubsubStable is how long a socket must have lived for its drop to be
	// an idle provider's, redialed at once, rather than a refusal that
	// backs off as a failed dial does.
	pubsubStable = 30 * time.Second
	// pubsubBackstop is when confirm starts polling beside a watch. Devnet
	// lands an open at confirmed in about 0.8 s, 1.3 s at p99, so a socket
	// that notifies decides nearly every watch before the poll reads once.
	pubsubBackstop = 2 * time.Second
	// pubsubMaxMisses is how many watches in a row the poll may decide
	// before the socket is closed and redialed.
	pubsubMaxMisses = 3
)

// pubsubWatch keeps one socket to the RPC's websocket open for every watch
// to share. A nil *pubsubWatch is a node that polls.
type pubsubWatch struct {
	endpoint string
	log      *slog.Logger
	// The bounds above, as fields so a test can shorten them.
	backstop                     time.Duration
	redialMin, redialMax, stable time.Duration

	// notified counts the watches a notification decided.
	notified atomic.Int64

	mu     sync.Mutex
	cur    *rpc.PubSub // nil while there is no socket
	misses int         // watches in a row on cur the poll decided
}

func newPubsubWatch(endpoint string, log *slog.Logger) *pubsubWatch {
	return &pubsubWatch{
		endpoint:  endpoint,
		log:       log,
		backstop:  pubsubBackstop,
		redialMin: pubsubRedialMin,
		redialMax: pubsubRedialMax,
		stable:    pubsubStable,
	}
}

// current is the open socket, or nil when there is none.
func (w *pubsubWatch) current() *rpc.PubSub {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.cur == nil {
		return nil
	}
	select {
	case <-w.cur.Done():
		return nil
	default:
		return w.cur
	}
}

// decided records which side decided a watch on ps: its notification, or
// the poll beside it. A socket the poll beats pubsubMaxMisses times in a row
// is closed, which run redials.
func (w *pubsubWatch) decided(ps *rpc.PubSub, byNotification bool) {
	if byNotification {
		w.notified.Add(1)
	}
	w.mu.Lock()
	if ps != w.cur {
		w.mu.Unlock()
		return
	}
	if byNotification {
		w.misses = 0
		w.mu.Unlock()
		return
	}
	w.misses++
	stale := w.misses >= pubsubMaxMisses
	if stale {
		w.misses = 0
	}
	w.mu.Unlock()
	if stale {
		w.log.Warn("Solana RPC websocket stopped notifying; reconnecting", slog.Int("missed", pubsubMaxMisses))
		_ = ps.Close()
	}
}

func (w *pubsubWatch) set(ps *rpc.PubSub) {
	w.mu.Lock()
	w.cur, w.misses = ps, 0
	w.mu.Unlock()
}

// run keeps a socket open until ctx ends, then closes it.
func (w *pubsubWatch) run(ctx context.Context) {
	backoff := w.redialMin
	// down is set while dials fail, so an RPC without websockets is reported
	// once rather than on every attempt; first reports the first connect.
	down, first := false, true
	for {
		dctx, cancel := context.WithTimeout(ctx, pubsubDialTimeout)
		// rpc's errors never spell the endpoint, which may carry an API key.
		ps, err := rpc.DialPubSub(dctx, w.endpoint, rpc.PubSubOptions{})
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if !down {
				w.log.Warn("Solana RPC websocket unavailable; polling for transaction status until it answers", slog.Any("err", err))
				down = true
			}
			if !sleepCtx(ctx, backoff) {
				return
			}
			backoff = min(2*backoff, w.redialMax)
			continue
		}
		if down || first {
			w.log.Info("Solana RPC websocket connected; watching transactions over it")
		}
		first = false
		w.set(ps)
		opened := time.Now()
		select {
		case <-ctx.Done():
			w.set(nil)
			_ = ps.Close()
			return
		case <-ps.Done():
		}
		w.set(nil)
		if time.Since(opened) >= w.stable {
			// An idle provider's drop: routine, redialed at once.
			w.log.Debug("Solana RPC websocket closed; redialing", slog.Any("err", ps.Err()))
			down = false
			backoff = w.redialMin
			continue
		}
		// Closed straight after it opened, as a provider refusing the plan or
		// the key does: backed off and reported as a failed dial is.
		if !down {
			w.log.Warn("Solana RPC websocket closed soon after it opened; polling for transaction status until it stays up", slog.Any("err", ps.Err()))
			down = true
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		backoff = min(2*backoff, w.redialMax)
	}
}

// sleepCtx waits d, reporting false when ctx ends first.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
