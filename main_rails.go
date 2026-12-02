/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/nfd"
	"github.com/TxnLab/zs-node/internal/server"
)

// railRun is one rail of a running node: its config, the Server that serves
// its payers, and what runDaemon needs of its boot afterwards. A node serves
// one rail, or two when rails.solana is set.
type railRun struct {
	cfg *config.Config
	log *slog.Logger
	s   *server.Server
	// sol is the Solana wiring, nil on the Algorand rail; ks is the Algorand
	// keystore, nil on the Solana one.
	sol *solanaWiring
	ks  *keystore.KeyStore
	// nfd is the Algorand rail's NFD service, which the node's ACME
	// certificate is proven through.
	nfd           *nfd.Service
	settles       bool
	solSettlement *solanaSettlement
	// evicted is closed when the rail's operator is confirmed gone from
	// chain.
	evicted chan struct{}
	// teardown stops what the rail's boot started, once driverCtx is
	// cancelled.
	teardown func()
}

// railLog is the logger a rail's boot and Server log through: the node's own
// on a node serving one rail, and with the rail named on a node serving two,
// whose two operators would otherwise log alike.
func railLog(log *slog.Logger, node *config.Config, rail string) *slog.Logger {
	if node.SolanaRail() == nil {
		return log
	}
	return log.With(slog.String("rail", rail))
}

// railHandler serves the second rail under its base path, with the prefix
// stripped so its Server sees the paths it registered, and every other path
// from the first rail. Each chain registers the node at its own base URL, and
// payers and relays append the protocol's paths to it, so each rail's payers
// reach only their rail.
func railHandler(first http.Handler, basePath string, second http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle(basePath+"/", http.StripPrefix(basePath, second))
	mux.Handle("/", first)
	return mux
}

// watchEvictions returns a channel closed once every rail's operator is gone
// from chain, the node's shutdown trigger. On a node serving two rails, a
// rail whose operator is gone first is drained alone: it stops advertising
// and taking reserves, while the other rail keeps serving.
func watchEvictions(ctx context.Context, rails []*railRun, grace time.Duration) <-chan struct{} {
	if len(rails) == 1 {
		return rails[0].evicted
	}
	all := make(chan struct{})
	gone := make(chan struct{}, len(rails))
	for _, r := range rails {
		go func() {
			select {
			case <-r.evicted:
				r.log.Error("this rail's operator was removed from chain (evicted or unregistered) — draining the rail; the node's other rail keeps serving",
					slog.Uint64("operator_id", r.cfg.Zs.OperatorID))
				r.s.StartDrain(grace)
				gone <- struct{}{}
			case <-ctx.Done():
			}
		}()
	}
	go func() {
		for range rails {
			select {
			case <-gone:
			case <-ctx.Done():
				return
			}
		}
		close(all)
	}()
	return all
}

// anyRailServing is the node's readiness on a node serving two rails: ready
// while some rail is not draining. One rail's eviction drains only that rail,
// and the process must stay in rotation for the other; a shutdown drains every
// rail, which turns readiness off. A rail still booting has no Server yet and
// is not counted.
func anyRailServing(rails []*railRun) bool {
	for _, r := range rails {
		if r.s != nil && !r.s.Draining() {
			return true
		}
	}
	return false
}

// drainRails waits for every rail's admitted inference at once, each under
// timeout, and returns how many requests were still running.
func drainRails(ctx context.Context, rails []*railRun, timeout time.Duration) int {
	drains := make([]func(context.Context, time.Duration) int, len(rails))
	for i, r := range rails {
		drains[i] = r.s.DrainInflight
	}
	return drainAll(ctx, drains, timeout)
}

// drainAll runs every drain at once and sums what each left running.
func drainAll(ctx context.Context, drains []func(context.Context, time.Duration) int, timeout time.Duration) int {
	left := make([]int, len(drains))
	var wg sync.WaitGroup
	for i, drain := range drains {
		wg.Add(1)
		go func() {
			defer wg.Done()
			left[i] = drain(ctx, timeout)
		}()
	}
	wg.Wait()
	n := 0
	for _, l := range left {
		n += l
	}
	return n
}
