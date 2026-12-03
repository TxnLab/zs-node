/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"
)

// ErrNoLease is what every "we cannot back this request with evidence"
// answer resolves to. The per-request path refuses on it.
var ErrNoLease = errors.New("upstreamattest: no live upstream attestation")

const (
	// leaseExpiryMargin is how far ahead of the keyset's not_after a
	// refresh is forced. Without it the ordinary case is a window,
	// however brief, in which the node is serving under a lease that
	// has already lapsed.
	leaseExpiryMargin = 10 * time.Minute

	// leaseRetryBase is the cadence after a failed refresh. Short,
	// because a refresh failure either means the node is about to stop
	// serving (a refusal) or that it is riding out an outage on a
	// finite not_after — both want the next attempt sooner than the
	// steady-state interval.
	leaseRetryBase = 30 * time.Second

	// leaseFloor bounds how fast the loop may spin. Reachable only when
	// not_after is already inside leaseExpiryMargin, which is a gateway
	// issuing very short keysets rather than anything this node can fix.
	leaseFloor = 5 * time.Second

	// leaseStaleMultiplier turns the refresh interval into the second
	// ceiling on a lease kept through availability failures — see
	// Lease.maxStaleness.
	//
	// 8 is a judgement, and the two directions it trades are not
	// symmetric. Too small and a few minutes of flaky network takes an
	// otherwise-healthy node off the network, which is what keeping the
	// lease exists to prevent. Too large and it collapses back into
	// not_after, which is ~26 days on the measured gateway. Eight
	// consecutive failures at the default cadence is two hours: long
	// enough that no ordinary blip reaches it, short enough that a
	// persistent one is not answered by three more weeks of serving.
	leaseStaleMultiplier = 8
)

// Lease holds the current appraisal and keeps it fresh.
//
// TWO FAILURE CLASSES, AND THE SPLIT IS THE DESIGN. An availability
// failure reached no verdict, so it is not evidence about the upstream and
// the existing lease stands — bounded, not indefinitely, by the keyset's
// own not_after, which is the gateway's statement of how long it claims
// these keys. Any other failure IS evidence and revokes the lease at once.
//
// Getting that backwards costs one of two ways: revoke on an outage and a
// minute of bad network stops the node serving; keep on a refusal and the
// node goes on advertising an attested upstream after the appraisal that
// justified it started failing.
// Appraiser produces one fresh verdict. *Gate is the production
// implementation; the interface exists so the lease's failure-class
// branching can be driven without a gateway to fail against.
type Appraiser interface {
	Run(ctx context.Context, now time.Time) (*Verdict, error)
}

type Lease struct {
	gate     Appraiser
	interval time.Duration
	now      func() time.Time
	log      *slog.Logger

	mu sync.RWMutex
	v  *Verdict
	// revoked is sticky: set by a refusal, cleared only by a successful
	// refresh. An availability failure leaves it alone.
	revoked error
	lastErr error
	// verifiedAt is when a refresh last SUCCEEDED, and it bounds the
	// keep-on-outage path. See maxStaleness.
	verifiedAt time.Time

	startOnce sync.Once
	stopOnce  sync.Once
	started   bool
	stop      chan struct{}
	done      chan struct{}
}

// NewLease wraps an already-verified initial verdict. The caller runs
// Gate.Run once at boot — fatally — and hands the result here; there is
// deliberately no constructor that starts without one, so a node cannot
// reach a serving state having never appraised its upstream.
func NewLease(g Appraiser, initial *Verdict, interval time.Duration, log *slog.Logger) *Lease {
	if log == nil {
		log = slog.Default()
	}
	if interval <= 0 {
		interval = 15 * time.Minute
	}
	return &Lease{
		gate:       g,
		interval:   interval,
		now:        time.Now,
		verifiedAt: time.Now(),
		log:        log,
		v:          initial,
		stop:       make(chan struct{}),
		done:       make(chan struct{}),
	}
}

// Verdict returns the live appraisal, or names why there is none.
//
// It re-checks not_after on every call rather than trusting the refresher
// to have run. The loop can be wedged, descheduled, or stopped, and in
// every one of those the honest answer is that the lease lapsed — reading
// a cached pointer would let a stalled goroutine keep the tier advertised.
func (l *Lease) Verdict() (*Verdict, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.revoked != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoLease, l.revoked)
	}
	if l.v == nil {
		return nil, fmt.Errorf("%w: never appraised", ErrNoLease)
	}
	if !l.now().Before(l.v.NotAfter) {
		return nil, fmt.Errorf("%w: the attested keyset expired at %s and no refresh has "+
			"replaced it", ErrNoLease, l.v.NotAfter.Format(time.RFC3339))
	}
	// THE SECOND CEILING, on the keep-on-outage path.
	//
	// An availability failure keeps the lease, which is right — the gateway
	// being unreachable is not evidence against it, and revoking on it would
	// let a third party's outage take every attested node off the network at
	// once. But without this, not_after became the ONLY bound, and that is a
	// number config.go's own comment calls "far too coarse to be the only
	// bound": the measured keyset runs ~26 days. A gateway that stalls every
	// appraisal, or a network that drops them, would have the node serving and
	// advertising for weeks on an appraisal that had not re-run once.
	//
	// So a kept lease also expires on STALENESS. The window is generous
	// relative to the refresh cadence, because the whole point of keeping is to
	// ride out an outage — it has to survive many consecutive failures and
	// still stop well short of the keyset's own lifetime.
	if stale := l.maxStaleness(); l.now().Sub(l.verifiedAt) > stale {
		return nil, fmt.Errorf("%w: the last successful appraisal was %s ago (limit %s); "+
			"the keyset does not expire until %s, but an appraisal that has not re-run is "+
			"not evidence about the upstream now",
			ErrNoLease, l.now().Sub(l.verifiedAt).Round(time.Second), stale,
			l.v.NotAfter.Format(time.RFC3339))
	}
	return l.v, nil
}

// maxStaleness is how long a lease may stand on availability failures alone.
//
// Derived from the refresh interval rather than fixed, so an operator who
// shortens the cadence tightens this too — a 1m refresh_interval is a statement
// about how fresh the appraisal should be, and a fixed hour would ignore it.
// The multiplier is what makes the keep-on-outage path meaningful: at the 15m
// default this is 2h, so roughly eight consecutive failed refreshes are ridden
// out before the node stops claiming the tier.
func (l *Lease) maxStaleness() time.Duration {
	return l.interval * leaseStaleMultiplier
}

// Start begins the refresh loop. Idempotent.
func (l *Lease) Start(ctx context.Context) {
	l.startOnce.Do(func() {
		l.mu.Lock()
		l.started = true
		l.mu.Unlock()
		go l.run(ctx)
	})
}

// Stop halts the refresh loop. Idempotent, and safe without a prior Start.
func (l *Lease) Stop() {
	l.stopOnce.Do(func() { close(l.stop) })
	l.mu.RLock()
	started := l.started
	l.mu.RUnlock()
	if !started {
		return
	}
	select {
	case <-l.done:
	case <-time.After(5 * time.Second):
		l.log.Warn("upstream attestation lease stop timed out")
	}
}

func (l *Lease) run(ctx context.Context) {
	defer close(l.done)
	for {
		timer := time.NewTimer(l.nextSleep())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-l.stop:
			timer.Stop()
			return
		case <-timer.C:
		}
		refreshCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		err := l.Refresh(refreshCtx)
		cancel()
		if err != nil {
			l.log.Warn("upstream attestation refresh failed", slog.Any("err", err))
		}
	}
}

// Refresh runs the whole gate again and installs the result.
//
// Exported so the boot path and tests drive the same code the loop does.
func (l *Lease) Refresh(ctx context.Context) error {
	next, err := l.gate.Run(ctx, l.now())
	if err != nil {
		l.recordFailure(err)
		return err
	}

	l.mu.Lock()
	prev := l.v
	// REPLACED WHOLESALE, never merged. A redeploy rotates the keyset,
	// the receipt signing keys, the TLS pin and — the one that matters —
	// the carve-outs. Copying fields forward is how a node keeps
	// publishing the previous deployment's concessions over the new
	// deployment's evidence.
	l.v, l.revoked, l.lastErr = next, nil, nil
	l.verifiedAt = l.now()
	l.mu.Unlock()

	if prev != nil && prev.deployment() != next.deployment() {
		// A redeploy is not a failure — this one passed the same policy
		// the first did — but it IS the event the appraisal exists to
		// notice, and nothing else in the node would report it.
		l.log.Warn("upstream redeployed; re-appraised under the same policy",
			slog.String("was_compose_hash", prev.ComposeHash),
			slog.String("now_compose_hash", next.ComposeHash),
			slog.String("was_os_image_hash", prev.OSImageHash),
			slog.String("now_os_image_hash", next.OSImageHash),
			slog.String("was_app_id", prev.AppID),
			slog.String("now_app_id", next.AppID),
			slog.String("was_release", prev.RepoCommit),
			slog.String("now_release", next.RepoCommit),
			slog.String("was_release_digest", prev.ImageDigest),
			slog.String("now_release_digest", next.ImageDigest))
	}
	// Boot logs the first set; a refresh reports only a change, such as
	// Tinfoil moving a model the config names by repository into its
	// registry mid-run, which would otherwise go unseen until a restart.
	if prev != nil && !slices.Equal(prev.LegacyModelRepos, next.LegacyModelRepos) {
		for _, m := range next.LegacyModelRepos {
			l.log.Warn("tinfoil model admitted on its old repository label; list its config-registry project "+
				"in tee.upstream_attestation.require_model_repos instead, as a later release will refuse the label",
				slog.String("model", m))
		}
	}
	return nil
}

// recordFailure classifies and files a failed refresh.
func (l *Lease) recordFailure(err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lastErr = err
	if unreachable(err) {
		// No verdict was reached, so there is nothing to revoke. The
		// existing lease runs out at not_after on its own — see
		// Verdict.
		return
	}
	l.revoked = err
}

// unreachable reports whether a failure is about the network rather than
// about the upstream's evidence.
//
// DELIBERATELY AN ALLOW-LIST. The default for anything unrecognized is to
// revoke, because revoking is the conservative direction: it stops the
// node making a claim it cannot currently support, while the other default
// would let a failure mode nobody has classified yet keep the tier
// advertised.
func unreachable(err error) bool {
	return errors.Is(err, ErrUpstreamUnreachable) ||
		errors.Is(err, ErrChainUnavailable) ||
		errors.Is(err, ErrSNPCollateralUnavailable) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled)
}

// Revoke invalidates the lease until a refresh replaces it.
//
// The per-request path calls this when a receipt contradicts the lease. That
// is evidence the appraisal is stale in a way no scheduled refresh has noticed
// yet, and it is the only action available once a streamed response has
// already been delivered — it refuses the NEXT request rather than the one
// that found the problem.
func (l *Lease) Revoke(reason error) {
	if reason == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.revoked = reason
}

// LastError is the most recent refresh failure, or nil. Diagnostics only —
// Verdict is what decides whether a request may be served.
func (l *Lease) LastError() error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.lastErr
}

// nextSleep is the steady-state interval, shortened by a pending expiry or
// a prior failure.
func (l *Lease) nextSleep() time.Duration {
	l.mu.RLock()
	v, failed := l.v, l.lastErr != nil
	l.mu.RUnlock()

	sleep := l.interval
	if failed && leaseRetryBase < sleep {
		sleep = leaseRetryBase
	}
	if v != nil {
		// not_after is the ceiling on everything this lease supports, so
		// the configured interval must never be allowed to schedule the
		// next attempt past it.
		if untilRenew := v.NotAfter.Add(-leaseExpiryMargin).Sub(l.now()); untilRenew < sleep {
			sleep = untilRenew
		}
	}
	if sleep < leaseFloor {
		sleep = leaseFloor
	}
	return sleep
}

// deployment is the identity a redeploy changes. repo_commit is
// deliberately NOT part of it: an ACI gateway builds from source at boot, so
// a commit can move with no measured consequence, and a rebuild that DOES
// change what runs moves the compose hash anyway. ImageDigest is empty on
// every ACI gateway measured and is a Tinfoil release's digest, so it is
// what notices a Tinfoil redeploy.
func (v *Verdict) deployment() string {
	return v.AppID + "|" + v.ComposeHash + "|" + v.OSImageHash + "|" + v.ImageDigest
}
