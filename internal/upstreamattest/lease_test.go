/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// stubAppraiser answers with a scripted sequence, so the lease's
// failure-class branching can be driven without a gateway to fail against.
type stubAppraiser struct {
	calls int
	steps []func() (*Verdict, error)
}

func (s *stubAppraiser) Run(context.Context, time.Time) (*Verdict, error) {
	i := s.calls
	s.calls++
	if i >= len(s.steps) {
		i = len(s.steps) - 1
	}
	return s.steps[i]()
}

func quietLog() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func leaseVerdict(notAfter time.Time, carveOuts ...string) *Verdict {
	return &Verdict{
		KeysetDigest: "sha256:aa",
		NotAfter:     notAfter,
		CarveOuts:    carveOuts,
		AppID:        "app-1",
		ComposeHash:  "compose-1",
		OSImageHash:  "os-1",
	}
}

// TestLease_AnOutageKeepsTheLeaseAndARefusalRevokesIt is the whole design of
// this file in one table.
//
// Both directions cost something real. Revoke on an outage and a minute of
// bad network stops the node serving; keep on a refusal and the node goes on
// advertising an attested upstream after the appraisal that justified it
// began failing.
func TestLease_AnOutageKeepsTheLeaseAndARefusalRevokesIt(t *testing.T) {
	for _, tc := range []struct {
		name      string
		err       error
		wantKeeps bool
	}{
		{"gateway unreachable", ErrUpstreamUnreachable, true},
		{"Intel PCS unreachable", ErrChainUnavailable, true},
		{"our own deadline expired", context.DeadlineExceeded, true},
		{"shutdown cancelled the refresh", context.Canceled, true},

		{"the TLS pin no longer matches", ErrSPKIMismatch, false},
		{
			// The fail-closed default. An error nobody has classified
			// must not be the one that keeps the tier advertised.
			"an unclassified failure", errors.New("something new"), false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			notAfter := time.Unix(1790000000, 0).UTC()
			l := NewLease(
				&stubAppraiser{steps: []func() (*Verdict, error){
					func() (*Verdict, error) { return nil, tc.err },
				}},
				leaseVerdict(notAfter), time.Minute, quietLog())
			l.now = func() time.Time { return notAfter.Add(-time.Hour) }

			if err := l.Refresh(context.Background()); err == nil {
				t.Fatal("the refresh reported success")
			}
			_, err := l.Verdict()
			if tc.wantKeeps && err != nil {
				t.Fatalf("an availability failure revoked the lease: %v", err)
			}
			if !tc.wantKeeps {
				if err == nil {
					t.Fatal("a refusal left the lease live")
				}
				if !errors.Is(err, ErrNoLease) {
					t.Errorf("err = %v, want it to wrap ErrNoLease", err)
				}
			}
		})
	}
}

// TestLease_AKeptLeaseStillExpires. Riding out an outage is bounded by the
// gateway's own not_after, not by our patience — nothing else caps how long a
// node would serve on an appraisal it can no longer refresh.
func TestLease_AKeptLeaseStillExpires(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	l := NewLease(
		&stubAppraiser{steps: []func() (*Verdict, error){
			func() (*Verdict, error) { return nil, ErrUpstreamUnreachable },
		}},
		leaseVerdict(notAfter), time.Minute, quietLog())

	l.now = func() time.Time { return notAfter.Add(-time.Hour) }
	// Pinned rather than left at the constructor's real time.Now: this test is
	// about the not_after ceiling, and leaving verifiedAt on the wall clock
	// makes it depend on how close the fixture date happens to be to today —
	// the staleness ceiling would fire instead and the assertion below would
	// pass for the wrong reason.
	l.verifiedAt = l.now()
	_ = l.Refresh(context.Background())
	if _, err := l.Verdict(); err != nil {
		t.Fatalf("inside the window the lease should stand: %v", err)
	}

	l.now = func() time.Time { return notAfter }
	l.verifiedAt = notAfter
	_, err := l.Verdict()
	if err == nil {
		t.Fatal("the lease outlived the keyset it rests on")
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("err = %v, want it to name the expiry", err)
	}
}

// TestLease_AKeptLeaseAlsoExpiresOnSTALENESS.
//
// not_after cannot be the only bound on the keep-on-outage path. The measured
// gateway keyset runs ~26 days, so a gateway that stalls every appraisal — or a
// network that drops them — would otherwise have the node serving and
// advertising for weeks on an appraisal that never re-ran. That is the state
// config.go's own comment calls "far too coarse to be the only bound", and the
// classification is right to keep the lease: an outage is not evidence against
// the upstream. The second ceiling is what makes keeping it finite.
//
// The two halves are asserted together on purpose. A ceiling that fires too
// early is the failure the keep-path exists to prevent, so "rides out many
// consecutive failures" has to hold in the same test as "does not ride out
// forever".
func TestLease_AKeptLeaseAlsoExpiresOnSTALENESS(t *testing.T) {
	// A keyset with weeks left, which is the real shape and the reason this
	// ceiling is needed at all.
	notAfter := time.Unix(1790000000, 0).UTC().Add(26 * 24 * time.Hour)
	const interval = time.Minute

	// One step, repeated: Run clamps to the last entry, so this is "always
	// unreachable".
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, ErrUpstreamUnreachable },
	}}, leaseVerdict(notAfter), interval, quietLog())

	base := time.Unix(1790000000, 0).UTC()
	now := base
	l.now = func() time.Time { return now }
	l.verifiedAt = base

	// THE CEILING'S VALUE, PINNED AS A LITERAL.
	//
	// Everything below derives its bounds from leaseStaleMultiplier, so want and
	// got move together and ANY value passes — 1 collapses the keep-on-outage
	// path entirely (one failed refresh past the interval drops the lease, the
	// exact outcome the godoc says keeping exists to prevent) and 16 doubles how
	// long a node serves on an appraisal that has not re-run. The multiplier is
	// a judgement, so one assertion has to name the number.
	if got, want := l.maxStaleness(), 8*interval; got != want {
		t.Fatalf("maxStaleness() = %s, want %s (8 × the refresh interval). If this number "+
			"was changed deliberately, change it here too and say why in "+
			"leaseStaleMultiplier's comment — everything below this line derives its "+
			"bounds from the constant and cannot see the change.", got, want)
	}

	// Many consecutive availability failures, well past the interval, must NOT
	// drop the lease — otherwise a flaky minute costs a healthy node its tier.
	//
	// The bound is a LITERAL 7, not leaseStaleMultiplier-1: derived from the
	// constant, a multiplier of 1 makes this loop run zero times and assert
	// nothing at all.
	for i := 0; i < 7; i++ {
		now = base.Add(time.Duration(i+1) * interval)
		_ = l.Refresh(context.Background())
		if _, err := l.Verdict(); err != nil {
			t.Fatalf("the lease dropped after %d consecutive unreachable refreshes (%s in), "+
				"which is the outage the keep-path exists to ride out: %v", i+1, now.Sub(base), err)
		}
	}

	// Past the ceiling it must drop, even though not_after is weeks away.
	now = base.Add(l.maxStaleness() + time.Second)
	_ = l.Refresh(context.Background())
	_, err := l.Verdict()
	if err == nil {
		t.Fatalf("the lease still stands %s after the last successful appraisal, with "+
			"not_after %s away — not_after is the only bound again",
			now.Sub(base), notAfter.Sub(now).Round(time.Hour))
	}
	if !errors.Is(err, ErrNoLease) {
		t.Errorf("err does not wrap ErrNoLease: %v", err)
	}
	// The message must name staleness, not expiry: an operator reading "the
	// keyset expired" about a keyset with three weeks left would look in
	// entirely the wrong place.
	if !strings.Contains(err.Error(), "successful appraisal") {
		t.Errorf("err = %v, want it to name the stale appraisal rather than the keyset", err)
	}

	// And a SUCCESSFUL refresh must clear it, or the ceiling is a one-way door
	// and any node that ever hit it stays dead until restart.
	l.gate = &stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return leaseVerdict(notAfter), nil },
	}}
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatalf("a good refresh failed: %v", err)
	}
	if _, err := l.Verdict(); err != nil {
		t.Errorf("a successful appraisal did not clear the staleness: %v", err)
	}
}

// TestLease_ExpiryIsCheckedOnRead, not only by the refresher.
//
// The loop can be stopped, wedged or descheduled. Reading a cached pointer
// would let any of those keep the tier advertised past not_after — a stalled
// goroutine deciding what the node may claim.
func TestLease_ExpiryIsCheckedOnRead(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { t.Fatal("no refresh should have run"); return nil, nil },
	}}, leaseVerdict(notAfter), time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(time.Second) }

	if _, err := l.Verdict(); err == nil {
		t.Fatal("an expired lease was served without any refresh having run")
	}
}

// TestLease_ARedeployReplacesTheVerdictWholesale.
//
// The sharp case is CarveOuts. A redeploy rotates the keyset, the signing
// keys, the pin AND the concessions the policy had to make — so a refresh
// that copied fields forward would publish the old deployment's exceptions
// over the new deployment's evidence, and the honesty field would be a
// record of something that is no longer running.
func TestLease_ARedeployReplacesTheVerdictWholesale(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	fresh := leaseVerdict(notAfter.Add(time.Hour))
	fresh.AppID, fresh.ComposeHash, fresh.OSImageHash = "app-2", "compose-2", "os-2"
	fresh.KeysetDigest = "sha256:bb"

	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return fresh, nil },
	}}, leaseVerdict(notAfter, "root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"), time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	if err := l.Refresh(context.Background()); err != nil {
		t.Fatalf("refresh: %v", err)
	}
	got, err := l.Verdict()
	if err != nil {
		t.Fatal(err)
	}
	if len(got.CarveOuts) != 0 {
		t.Errorf("carve-outs = %v — the previous deployment's concessions survived a redeploy", got.CarveOuts)
	}
	if got.KeysetDigest != "sha256:bb" || got.ComposeHash != "compose-2" {
		t.Errorf("verdict = %+v, want the freshly appraised one", got)
	}
}

// A refresh that changes the legacy admissions warns, so a model Tinfoil
// moves into its registry mid-run is reported without a restart; an
// unchanged set stays quiet, since boot already logged it.
func TestLease_ARefreshReportsAChangedLegacySet(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	const entry = "m: tinfoilsh/confidential-m (verified as tinfoil-inference/m)"
	legacy := leaseVerdict(notAfter)
	legacy.LegacyModelRepos = []string{entry}
	var buf strings.Builder
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { v := *legacy; return &v, nil },
	}}, leaseVerdict(notAfter), time.Minute, slog.New(slog.NewTextHandler(&buf, nil)))
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), entry) {
		t.Errorf("a newly legacy model was not reported:\n%s", buf.String())
	}
	buf.Reset()
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Errorf("an unchanged legacy set logged again:\n%s", buf.String())
	}
}

// TestLease_ASuccessfulRefreshClearsARevocation. The revocation is sticky
// against later availability failures, not permanent: a gateway that fixes
// itself must be able to come back without a node restart.
func TestLease_ASuccessfulRefreshClearsARevocation(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	good := leaseVerdict(notAfter.Add(time.Hour))

	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, errors.New("policy refused") },
		func() (*Verdict, error) { return good, nil },
	}}, leaseVerdict(notAfter), time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	_ = l.Refresh(context.Background())
	if _, err := l.Verdict(); err == nil {
		t.Fatal("a refusal did not revoke")
	}
	if err := l.Refresh(context.Background()); err != nil {
		t.Fatalf("second refresh: %v", err)
	}
	if _, err := l.Verdict(); err != nil {
		t.Fatalf("a successful refresh did not clear the revocation: %v", err)
	}
}

// TestLease_ARevocationSurvivesALaterOutage.
//
// The obvious implementation clears the revocation whenever a refresh
// "didn't really fail". But an unreachable gateway is not the gateway
// withdrawing the refusal — it is no new information at all, and treating it
// as exoneration would let a revoked node come back by going offline.
func TestLease_ARevocationSurvivesALaterOutage(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, errors.New("policy refused") },
		func() (*Verdict, error) { return nil, ErrUpstreamUnreachable },
	}}, leaseVerdict(notAfter), time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	_ = l.Refresh(context.Background())
	_ = l.Refresh(context.Background())
	if _, err := l.Verdict(); err == nil {
		t.Fatal("an outage cleared a revocation")
	}
}

// TestLease_NextSleepNeverSchedulesPastTheExpiry. A configured
// refresh_interval longer than the gateway's keyset lifetime would otherwise
// guarantee a lapse every cycle.
func TestLease_NextSleepNeverSchedulesPastTheExpiry(t *testing.T) {
	notAfter := time.Unix(1790000000, 0).UTC()
	now := notAfter.Add(-20 * time.Minute)

	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, nil },
	}}, leaseVerdict(notAfter), 24*time.Hour, quietLog())
	l.now = func() time.Time { return now }

	got := l.nextSleep()
	if want := 10 * time.Minute; got != want {
		t.Errorf("sleep = %s, want %s (not_after minus the margin)", got, want)
	}

	// Past the margin already: clamped to the floor rather than negative,
	// which would spin.
	l.now = func() time.Time { return notAfter.Add(-time.Minute) }
	if got := l.nextSleep(); got != leaseFloor {
		t.Errorf("sleep = %s, want the floor %s", got, leaseFloor)
	}
}
