/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import "sync"

// SlotPool counts the tickets holding each model's slots. Every ticket store
// counts against one; a node serving two rails hands both rails' stores the
// same pool (Options.Slots), so zs.max_active_tickets bounds what the backend
// runs across the rails together rather than once per rail, which would let
// the two rails together admit twice what the backend can serve.
//
// Lock order: a store's mu, then the pool's. The pool never calls into a store
// while holding its own lock, and a store never holds another store's lock, so
// two stores sharing a pool cannot deadlock.
type SlotPool struct {
	mu     sync.Mutex
	counts map[string]int // model id → slots held, pruned at zero
	stores []*ticketStore
}

// NewSlotPool returns an empty pool.
func NewSlotPool() *SlotPool {
	return &SlotPool{counts: make(map[string]int)}
}

func (p *SlotPool) join(s *ticketStore) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.stores = append(p.stores, s)
}

// count is the slots held for model.
func (p *SlotPool) count(model string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.counts[model]
}

// take holds a slot for model when fewer than limit are held.
func (p *SlotPool) take(model string, limit int) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.counts[model] >= limit {
		return false
	}
	p.counts[model]++
	return true
}

// give frees one of model's slots. Every call must match a take: a zero count
// means a double free, which panics so it surfaces in tests instead of
// silently corrupting the accounting.
func (p *SlotPool) give(model string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := p.counts[model]
	if n == 0 {
		panic("ticketStore: slot freed with zero count — double-decrement or missing Reserve for model " + model)
	}
	if n == 1 {
		delete(p.counts, model)
		return
	}
	p.counts[model] = n - 1
}

// snapshot copies the held counts.
func (p *SlotPool) snapshot() map[string]int {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make(map[string]int, len(p.counts))
	for m, n := range p.counts {
		out[m] = n
	}
	return out
}

// sweepPeers frees the slots the other stores' abandoned reserves hold, and
// returns how many reserves it freed. A store sweeps its own abandoned
// reserves on access, so another rail's would otherwise hold slots in this
// one's way until that rail next took a reserve. Called with no store lock
// held: each peer takes its own.
func (p *SlotPool) sweepPeers(self *ticketStore) int {
	p.mu.Lock()
	peers := make([]*ticketStore, 0, len(p.stores))
	for _, s := range p.stores {
		if s != self {
			peers = append(peers, s)
		}
	}
	p.mu.Unlock()
	freed := 0
	for _, s := range peers {
		freed += s.sweepExpired()
	}
	return freed
}
