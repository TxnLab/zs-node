/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// Refresher owns a Provider and serves the most recently minted
// bundle to readers. Refresh runs on the configured cadence in a
// background goroutine; readers block only briefly on the mutex,
// never on the underlying provider.
//
// Staleness: a bundle is "stale" when GeneratedAt is older than
// 2× the refresh interval. /v1/zs/attestation serves stale
// bundles as 503 stale_attestation so a proxy doesn't route
// TEE-required traffic to a node whose evidence loop has wedged.
//
// On startup callers should use WarmUp for one synchronous refresh
// (so the first /v1/zs/details poll finds populated evidence)
// and LoadCached to populate from disk before the first refresh.
// Persisting to disk lets a brief node bounce avoid the ~10–30s
// "cold-start untrusted" window proxies see while the verifier
// catches up.
type Refresher struct {
	provider  Provider
	interval  time.Duration
	log       *slog.Logger
	cachePath string

	mu        sync.RWMutex
	bundle    inject.TEEEvidenceBundle
	hasBundle bool
	lastErr   error

	startOnce sync.Once
	stopOnce  sync.Once
	started   bool
	stop      chan struct{}
	done      chan struct{}
	// trigger carries out-of-band "re-mint now" pokes, sent by the
	// ephemeral key manager the moment it rotates and by the weights
	// pass when it publishes digests. Buffered depth 1 with a
	// non-blocking send: a poke that arrives while one is already
	// pending collapses into it.
	trigger chan struct{}

	// catalogPoll and catalogFloor apply only to a provider that
	// implements CatalogWatcher. See run.
	catalogPoll  time.Duration
	catalogFloor time.Duration

	// nonceSlots holds one token per challenged mint in progress.
	nonceSlots chan struct{}
}

// CatalogWatcher is implemented by providers whose bundle commits to the
// node's advertised model catalog and its upstream_attestation block
// (dstack-tdx).
type CatalogWatcher interface {
	// CatalogChanged reports whether the catalog or the upstream block the
	// provider would attest now differs from the one in bundle.
	CatalogChanged(bundle inject.TEEEvidenceBundle) bool
}

// RecordSeeker is implemented by providers whose bundle carries the signed
// record of the release they run (dstack-tdx).
type RecordSeeker interface {
	// RecordFound reports whether the provider now has the record bundle was
	// minted without, fetching it if an attempt is due. It is asked on every
	// poll and spaces its own attempts.
	RecordFound(ctx context.Context, bundle inject.TEEEvidenceBundle) bool
}

const (
	// defaultCatalogPoll is how often the refresher compares the live
	// catalog with the signed one.
	defaultCatalogPoll = 15 * time.Second
	// defaultCatalogFloor is the minimum age of the current bundle before
	// a catalog change re-mints it. It caps re-mints at one a minute when
	// an upstream's health flaps and its models drop in and out of the
	// advertised catalog.
	defaultCatalogFloor = time.Minute
)

// Snapshot is a single-acquire view of the refresher's state. Returned
// by Snapshot() so callers (the /v1/zs/attestation handler) avoid
// taking the read lock multiple times for what is conceptually one
// observation.
type Snapshot struct {
	Bundle    inject.TEEEvidenceBundle
	HasBundle bool
	Stale     bool
	LastErr   error
}

// NewRefresher constructs a Refresher around provider. interval is
// the refresh cadence; non-positive values are clamped to 1h.
// cachePath, if non-empty, is the file the most-recent bundle is
// persisted to (atomic rename). log defaults to slog.Default().
func NewRefresher(provider Provider, interval time.Duration, cachePath string, log *slog.Logger) *Refresher {
	if log == nil {
		log = slog.Default()
	}
	if interval <= 0 {
		interval = time.Hour
	}
	return &Refresher{
		provider:  provider,
		interval:  interval,
		log:       log,
		cachePath: cachePath,
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		trigger:   make(chan struct{}, 1),

		catalogPoll:  defaultCatalogPoll,
		catalogFloor: defaultCatalogFloor,
		nonceSlots:   make(chan struct{}, MaxNonceMints),
	}
}

// Trigger asks the background loop to re-mint evidence now instead of
// waiting out the refresh interval. Non-blocking and safe from any
// goroutine; a poke sent before Start (or after Stop) is simply
// coalesced or dropped.
//
// Callers: the ephemeral key manager on rotation, since evidence binds
// the current sealing key (see ReportData) and a proxy refuses evidence
// for an erased key; and the weights pass when it publishes digests,
// since the aux binding commits to them.
func (r *Refresher) Trigger() {
	select {
	case r.trigger <- struct{}{}:
	default:
	}
}

// NonceMinter is implemented by providers that can answer a caller's
// freshness challenge. StubProvider does not: its evidence is synthetic, so
// a challenge would prove nothing.
//
// A node whose provider does not implement it refuses a challenged request
// (501 nonce_unsupported). Every failure returns an error, never the cached
// bundle (SPEC §3e); a caller that skipped the nonce-echo check would
// otherwise take an unchallenged bundle for an answer.
type NonceMinter interface {
	RefreshWithNonce(ctx context.Context, nonce *[32]byte) (inject.TEEEvidenceBundle, error)
}

var (
	// ErrNonceUnsupported is returned when a caller challenges a provider
	// that cannot mint on demand.
	ErrNonceUnsupported = errors.New("tee: this provider cannot answer a freshness challenge")
	// ErrNonceBusy is returned when MaxNonceMints challenged mints are
	// already running.
	ErrNonceBusy = errors.New("tee: too many challenged mints in progress")
)

// MaxNonceMints caps concurrent challenged mints. The rate limit counts
// request starts; with the guest agent slow (up to dstackCallTimeout per
// call) many started requests could otherwise be in flight at once against
// the one agent the refresher also uses.
const MaxNonceMints = 2

// MintWithNonce answers one caller's challenge and does not store the
// result. Storing it would serve every unchallenged caller a bundle carrying
// a value a third party chose, persist it to the cache file, and reset the
// staleness clock on each challenge. Each call is one guest-agent round
// trip, limited by zs.rate_limits.attestation_nonce.
func (r *Refresher) MintWithNonce(ctx context.Context, nonce *[32]byte) (inject.TEEEvidenceBundle, error) {
	m, ok := r.provider.(NonceMinter)
	if !ok {
		return inject.TEEEvidenceBundle{}, ErrNonceUnsupported
	}
	select {
	case r.nonceSlots <- struct{}{}:
		defer func() { <-r.nonceSlots }()
	default:
		return inject.TEEEvidenceBundle{}, ErrNonceBusy
	}
	return m.RefreshWithNonce(ctx, nonce)
}

// NonceMintable reports whether MintWithNonce could start now: nil, or
// ErrNonceUnsupported / ErrNonceBusy. Advisory, since a slot can fill
// between this and the mint; MintWithNonce checks again. The handler asks
// first so a request that would be refused does not spend a rate-limit
// token.
func (r *Refresher) NonceMintable() error {
	if _, ok := r.provider.(NonceMinter); !ok {
		return ErrNonceUnsupported
	}
	if len(r.nonceSlots) >= cap(r.nonceSlots) {
		return ErrNonceBusy
	}
	return nil
}

// WarmUp performs one synchronous refresh and persists the result.
// Safe to call before Start. A warm-up failure does NOT prevent the
// node from starting — the background loop keeps trying.
func (r *Refresher) WarmUp(ctx context.Context) error {
	return r.refresh(ctx)
}

// LoadCached attempts to populate the in-memory bundle from the
// cache file. A missing file is not an error. Stale evidence is
// loaded as-is; Bundle / Stale callers decide what to do with it.
func (r *Refresher) LoadCached() error {
	if r.cachePath == "" {
		return nil
	}
	data, err := os.ReadFile(r.cachePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read attestation cache %s: %w", r.cachePath, err)
	}
	var b inject.TEEEvidenceBundle
	if err := json.Unmarshal(data, &b); err != nil {
		return fmt.Errorf("decode attestation cache %s: %w", r.cachePath, err)
	}
	// Discard evidence bound to a key this process does not hold. The
	// sealing key is memory-only and dies with the process (SPEC § 8),
	// so after a restart the cached bundle binds an erased recipient
	// and every relying proxy would fail the key-binding check against
	// it. Serving it would be strictly worse than serving nothing:
	// identical routing outcome (excluded either way), but it looks to
	// an operator like the evidence loop is healthy.
	//
	// This drains the warm-start value the cache was built for — a
	// bounce now always pays the cold-start window. Kept because a
	// future provider whose key survives a restart (a sealed/persisted
	// CVM key) would get that value back for free, and because the
	// file remains useful for diagnostics.
	if current := r.provider.BoundKey(); current == "" || b.NodePubkey != current {
		r.log.Debug("tee attestation cache discarded: bound key is not current",
			slog.String("path", r.cachePath))
		return nil
	}
	r.mu.Lock()
	r.bundle = b
	r.hasBundle = true
	r.mu.Unlock()
	return nil
}

// Start begins the background refresh loop. Idempotent: a second
// call is a no-op. Stop with Stop().
func (r *Refresher) Start(ctx context.Context) {
	r.startOnce.Do(func() {
		r.mu.Lock()
		r.started = true
		r.mu.Unlock()
		go r.run(ctx)
	})
}

// Stop the background loop. Idempotent and safe to call concurrently
// or without a prior Start (returns immediately in that case).
//
// Close the stop channel BEFORE checking started: if a caller races
// Start and Stop, Stop may read started=false a moment before Start
// flips it. Closing first guarantees that whenever the goroutine
// eventually launches, its first `<-r.stop` receive fires and it exits
// cleanly — instead of running until ctx.Done() with no in-band signal.
//
// stopOnce guards close(r.stop) so racing callers (e.g., signal-driven
// shutdown firing alongside a deferred cleanup) cannot double-close
// the channel.
func (r *Refresher) Stop() {
	r.stopOnce.Do(func() { close(r.stop) })
	r.mu.RLock()
	started := r.started
	r.mu.RUnlock()
	if !started {
		// run() never launched (or hasn't launched yet) — there is no
		// r.done close to wait for. The signal we just sent on r.stop
		// will be picked up by any future run() invocation.
		return
	}
	select {
	case <-r.done:
	case <-time.After(5 * time.Second):
		r.log.Warn("tee refresher stop timed out waiting for run loop")
	}
}

// failureRetryBase is the cadence used after a refresh failure when it
// is shorter than the configured interval. A transient NRAS hiccup with
// a 1h interval would otherwise leave the node advertising stale (or
// missing) evidence for the full hour; retrying every 30s gets it back
// into the proxy's verified set quickly. Capped at r.interval so an
// operator who deliberately set a sub-30s cadence isn't surprised by
// longer retry sleeps.
const failureRetryBase = 30 * time.Second

// run mints on three signals: a Trigger, the scheduled interval
// (nextSleep), and, for a CatalogWatcher provider, a change in the
// advertised catalog or the upstream block.
//
// The catalog signal covers changes nothing pokes: an upstream's health
// monitor removing or restoring its models, a drain, discovery adding a
// model under default_pricing, or an upstream appraisal that lapsed or
// admitted other enclaves. Without it the signed list would lag
// /v1/zs/details until the next rotation, up to 20 minutes, and a health
// blip during a rotation would sign an empty catalog for that long. So
// while waiting, the loop wakes every catalogPoll and re-mints if the
// catalog differs from the signed one and the bundle is at least
// catalogFloor old.
//
// The same poll re-mints once a RecordSeeker finds the release record the
// bundle lacks. Payers whose lists don't name the release refuse the node until
// then, and the next rotation can be 20 minutes away.
func (r *Refresher) run(ctx context.Context) {
	defer close(r.done)
	_, watches := r.provider.(CatalogWatcher)
	due := time.Now().Add(r.nextSleep())
	for {
		wait := time.Until(due)
		polling := watches && wait > r.catalogPoll
		if polling {
			wait = r.catalogPoll
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-r.stop:
			timer.Stop()
			return
		case <-r.trigger:
			timer.Stop()
		case <-timer.C:
			// A poll wake-up that is not yet due mints only for a
			// catalog change, a missed rotation Trigger or a release
			// record that has turned up.
			if polling && time.Now().Before(due) && !r.rebindNeeded() && !r.catalogRemintDue() && !r.recordRemintDue(ctx) {
				continue
			}
		}
		refreshCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := r.refresh(refreshCtx)
		cancel()
		if err != nil {
			r.log.Warn("tee attestation refresh failed", slog.Any("err", err))
		}
		due = time.Now().Add(r.nextSleep())
	}
}

// catalogRemintDue reports whether the provider's live catalog differs
// from the cached bundle's and the bundle is at least catalogFloor old.
//
// False while the last mint failed: the floor is measured from the last
// successful bundle, so after a failure every poll would otherwise mint,
// every 15 seconds instead of failureRetryBase. The failure cadence owns
// retries, and the retry mints the live catalog anyway.
func (r *Refresher) catalogRemintDue() bool {
	w, ok := r.provider.(CatalogWatcher)
	if !ok {
		return false
	}
	r.mu.RLock()
	b, has, failed := r.bundle, r.hasBundle, r.lastErr != nil
	r.mu.RUnlock()
	if !has || failed || time.Since(b.GeneratedAt) < r.catalogFloor {
		return false
	}
	return w.CatalogChanged(b)
}

// recordRemintDue reports whether the provider has found the release record
// the cached bundle lacks. False while the last mint failed, for the reason
// catalogRemintDue gives.
func (r *Refresher) recordRemintDue(ctx context.Context) bool {
	s, ok := r.provider.(RecordSeeker)
	if !ok {
		return false
	}
	r.mu.RLock()
	b, has, failed := r.bundle, r.hasBundle, r.lastErr != nil
	r.mu.RUnlock()
	return has && !failed && s.RecordFound(ctx, b)
}

// rebindNeeded reports whether the cached bundle binds a key other
// than the one the provider would bind right now. True after an
// ephemeral rotation that has not been re-minted yet — including
// after a process restart, since the sealing key is memory-only and
// dies with the process by design (SPEC § 8), so a bundle restored
// from the on-disk cache can never match the new key.
//
// A provider reporting "" (no key available) is NOT a rebind signal:
// there is nothing to bind to yet, and Refresh would fail with
// ErrNoBoundKey. Let the existing failure cadence handle it.
func (r *Refresher) rebindNeeded() bool {
	current := r.provider.BoundKey()
	if current == "" {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hasBundle && r.bundle.NodePubkey != current
}

// rebindFloor bounds how fast the loop may spin when the bound key
// keeps moving out from under a mint. Rotation is on the order of
// tens of minutes and minting is sub-second, so this never engages in
// practice; it exists so a pathological provider can't busy-loop.
const rebindFloor = time.Second

// nextSleep picks the next inter-refresh sleep. Steady-state is
// r.interval; after a failure (including a failed WarmUp before run
// started) we drop to failureRetryBase, capped at r.interval. A
// pending rebind preempts both — evidence bound to a rotated-away key
// is useless to every relying proxy, so there is nothing to gain by
// waiting.
func (r *Refresher) nextSleep() time.Duration {
	if r.rebindNeeded() {
		return rebindFloor
	}
	r.mu.RLock()
	failed := r.lastErr != nil
	r.mu.RUnlock()
	if !failed {
		return r.interval
	}
	if failureRetryBase < r.interval {
		return failureRetryBase
	}
	return r.interval
}

func (r *Refresher) refresh(ctx context.Context) error {
	bundle, err := r.provider.Refresh(ctx)
	if err != nil {
		r.mu.Lock()
		r.lastErr = err
		r.mu.Unlock()
		return err
	}
	r.mu.Lock()
	r.bundle = bundle
	r.hasBundle = true
	r.lastErr = nil
	r.mu.Unlock()
	if r.cachePath != "" {
		if err := persistBundle(r.cachePath, bundle); err != nil {
			r.log.Warn("tee attestation cache persist failed",
				slog.Any("err", err),
				slog.String("path", r.cachePath))
		}
	}
	return nil
}

// Bundle returns the most recently minted evidence bundle and a
// boolean indicating whether a bundle is available at all (false on
// cold start before any successful refresh / cache load).
func (r *Refresher) Bundle() (inject.TEEEvidenceBundle, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.bundle, r.hasBundle
}

// Stale returns true when there's no bundle at all OR the cached
// bundle's GeneratedAt is older than 2× the refresh interval.
// /v1/zs/attestation rejects stale evidence with 503.
func (r *Refresher) Stale() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.staleLocked()
}

// Snapshot returns Bundle / staleness / last error in one read-lock
// acquisition. Preferred over Bundle()+Stale()+LastError() in code
// paths (like the /v1/zs/attestation handler) that need more than
// one of those at a time.
func (r *Refresher) Snapshot() Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return Snapshot{
		Bundle:    r.bundle,
		HasBundle: r.hasBundle,
		Stale:     r.staleLocked(),
		LastErr:   r.lastErr,
	}
}

// staleLocked is the lock-held staleness predicate. Caller must hold
// r.mu (read or write).
func (r *Refresher) staleLocked() bool {
	if !r.hasBundle {
		return true
	}
	return time.Since(r.bundle.GeneratedAt) > 2*r.interval
}

// Mode returns the configured TEE mode (the underlying provider's
// Mode()). Cheap; suitable for hot-path checks.
func (r *Refresher) Mode() string {
	return r.provider.Mode()
}

// Interval returns the effective refresh cadence (already clamped to
// 1h when a non-positive value was passed at construction). Operators
// log this at boot — the raw config value can be 0 in stub mode where
// validation skips the > 0 check, while the actual cadence is 1h.
func (r *Refresher) Interval() time.Duration {
	return r.interval
}

// LastError returns the most recent refresh error, or nil if the
// last refresh succeeded. Useful for diagnostics — the operator
// guide's troubleshooting matrix surfaces this via logs.
func (r *Refresher) LastError() error {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastErr
}

// OverrideGeneratedAtForTest rewrites the cached bundle's
// GeneratedAt under the lock. Tests use it to drive the staleness
// path without depending on real wall-clock waits. No-op when no
// bundle has been minted yet.
func (r *Refresher) OverrideGeneratedAtForTest(t time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.hasBundle {
		r.bundle.GeneratedAt = t
	}
}

// persistBundle writes the bundle to path atomically (write to
// path.tmp, fsync, rename). The fsync before rename is what makes the
// rename truly atomic on power loss — without it the rename can land
// on disk before the data does, leaving a renamed file with zero or
// partial contents. The parent directory is created with 0o700 to
// limit host-side visibility (the file should already live on a
// CVM-encrypted volume per node/docs/tee.md).
func persistBundle(path string, b inject.TEEEvidenceBundle) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("mkdir %s: %w", filepath.Dir(path), err)
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal: %w", err)
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("open %s: %w", tmp, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("fsync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("rename %s -> %s: %w", tmp, path, err)
	}
	return nil
}
