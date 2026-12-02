/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package oracle

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"
)

// Fetcher is the contract Refresher depends on. CoinGeckoFetcher
// implements it; tests substitute fakes.
type Fetcher interface {
	Fetch(ctx context.Context) (float64, error)
}

// Refresher drives a Cached from a Fetcher on a fixed tick. Lifecycle:
//
//	WarmUp  — synchronous single fetch used at boot so the first
//	          reserve sees a populated cache instead of 402.
//	Start   — spawns a goroutine that ticks at refreshInterval. Each
//	          tick: fetch, Update the cache on success; log on error
//	          (de-duplicated first-failure / recovered lines to keep
//	          output quiet under sustained outages).
//	Stop    — cancels the goroutine's context and waits for exit.
//
// The goroutine's context is derived from the context passed to Start
// AND from an internal done channel, so Stop() works regardless of
// whether the outer context is also cancelled.
type Refresher struct {
	cache           *Cached
	fetcher         Fetcher
	refreshInterval time.Duration
	log             *slog.Logger

	mu          sync.Mutex
	running     bool
	cancel      context.CancelFunc
	done        chan struct{}
	lastErrored bool
}

// NewRefresher returns a stopped refresher. Call WarmUp (optional) and
// Start to put it to work.
func NewRefresher(cache *Cached, fetcher Fetcher, refreshInterval time.Duration, log *slog.Logger) *Refresher {
	if log == nil {
		log = slog.Default()
	}
	return &Refresher{
		cache:           cache,
		fetcher:         fetcher,
		refreshInterval: refreshInterval,
		log:             log,
	}
}

// WarmUp does a synchronous single fetch+update. Returns the fetch or
// update error so main.go can log warn-vs-error appropriately; a
// failure here leaves the cache empty and reserves 402 until a
// background tick succeeds.
func (r *Refresher) WarmUp(ctx context.Context, timeout time.Duration) error {
	fetchCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	price, err := r.fetcher.Fetch(fetchCtx)
	if err != nil {
		return err
	}
	if err := r.cache.Update(price, time.Now()); err != nil {
		return err
	}
	r.log.Info("oracle warm-up succeeded", slog.Float64("usd", price))
	return nil
}

// Start spawns the background refresher. Calling Start twice is a
// no-op — the second call is ignored so `main.go` can safely wire
// lifecycle without tracking state itself.
func (r *Refresher) Start(ctx context.Context) {
	r.mu.Lock()
	if r.running {
		r.mu.Unlock()
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.done = make(chan struct{})
	r.running = true
	r.mu.Unlock()

	go r.run(runCtx)
}

// Stop cancels the refresher and waits for the goroutine to exit. Safe
// to call multiple times; the second call is a no-op.
func (r *Refresher) Stop() {
	r.mu.Lock()
	if !r.running {
		r.mu.Unlock()
		return
	}
	cancel := r.cancel
	done := r.done
	r.running = false
	r.mu.Unlock()

	cancel()
	<-done
}

func (r *Refresher) run(ctx context.Context) {
	defer close(r.done)

	ticker := time.NewTicker(r.refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.tick(ctx)
		}
	}
}

// tick runs one fetch/update cycle. Errors are logged once on
// transition (healthy→failing and failing→healthy) to avoid flooding
// the log under a sustained outage; individual failures beyond the
// first are logged at debug.
func (r *Refresher) tick(ctx context.Context) {
	price, err := r.fetcher.Fetch(ctx)
	if err != nil {
		if !r.lastErrored {
			r.log.Warn("oracle fetch failed; cache still serves last value until max_staleness", slog.Any("err", err))
			r.lastErrored = true
		} else {
			r.log.Debug("oracle fetch still failing", slog.Any("err", err))
		}
		return
	}
	if err := r.cache.Update(price, time.Now()); err != nil {
		if errors.Is(err, ErrBadPrice) {
			r.log.Warn("oracle returned a below-minimum price; cache preserved",
				slog.Float64("usd", price))
			return
		}
		r.log.Warn("oracle update failed", slog.Any("err", err))
		return
	}
	if r.lastErrored {
		r.log.Info("oracle fetch recovered", slog.Float64("usd", price))
		r.lastErrored = false
	}
}
