/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"

	dstackdeploy "github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord/releaserecordtest"
)

// offline keeps a provider off the network: no PCCS and no GitHub.
func (p *DstackProvider) offline() {
	p.usePCCS("")
	p.releaseRecords = nil
}

// captureMeasuring returns the captured quote and event log changed to measure
// doc. The quote's signature no longer covers them, which a mint doesn't check
// (see logWithoutComposeHash).
func captureMeasuring(t *testing.T, doc string) (quoteHex, eventLog string) {
	t.Helper()
	quoteHex, raw := loadCapture(t)
	quote, err := hex.DecodeString(quoteHex)
	if err != nil {
		t.Fatal(err)
	}
	events, err := attest.ParseEventLog(raw)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for i := range events {
		if events[i].Event == attest.EventComposeHash {
			events[i].EventPayload, found = composeHashOf(doc), true
		}
	}
	if !found {
		t.Fatal("the capture has no compose-hash event to change")
	}
	replayed, _, err := attest.ReplayRTMR3(events)
	if err != nil {
		t.Fatal(err)
	}
	r3, ok := attest.QuoteRTMR(quote, 3)
	if !ok {
		t.Fatal("the captured quote is too short to hold RTMR3")
	}
	copy(r3, replayed)
	log, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(quote), string(log)
}

// recordedProvider is a node running the fixture's image, whose record gh
// serves.
func recordedProvider(t *testing.T, gh *releaserecordtest.GitHub) (*DstackProvider, releaserecordtest.Fixture) {
	t.Helper()
	f := releaserecordtest.Load(t)
	compose, err := dstackdeploy.WithImage(f.Image)
	if err != nil {
		t.Fatal(err)
	}
	doc := appComposeAround(t, compose)
	quoteHex, eventLog := captureMeasuring(t, doc)
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, info: infoWithAppCompose(t, doc)}, capturedKey, nil)
	p.releaseRecords = newReleaseRecords(gh.Start(t, f.Policy))
	return p, f
}

func mintedRecord(t *testing.T, p *DstackProvider) string {
	t.Helper()
	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if b.AppCompose == "" {
		t.Fatal("the mint dropped the compose document, so it never looked for a record")
	}
	return b.ReleaseRecord
}

func TestDstackProvider_PublishesTheReleaseRecord(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, f := recordedProvider(t, &gh)
	gh.Serve(f.Record)
	var got string
	if out := captureWarnings(t, func() { got = mintedRecord(t, p) }); out != "" {
		t.Errorf("a healthy mint logged:\n%s", out)
	}
	if got != f.Record {
		t.Fatalf("published %d bytes, want the record's %d", len(got), len(f.Record))
	}

	// Kept for good: a later outage costs nothing.
	gh.Status.Store(http.StatusInternalServerError)
	p.releaseRecords.now = func() time.Time { return time.Now().Add(1000 * time.Hour) }
	if got := mintedRecord(t, p); got != f.Record {
		t.Error("a later mint dropped the record")
	}
	if n := gh.Requests.Load(); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

// A payer whose list names the release needs no record, so nothing about one
// may stop a mint.
func TestDstackProvider_MintsWithoutARecord(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*releaserecordtest.GitHub, releaserecordtest.Fixture)
		logs  []string
	}{
		{"not approved yet", func(*releaserecordtest.GitHub, releaserecordtest.Fixture) {},
			[]string{"once a maintainer approves it"}},
		{"GitHub is down", func(gh *releaserecordtest.GitHub, _ releaserecordtest.Fixture) {
			gh.Status.Store(http.StatusBadGateway)
		}, []string{"allow outbound HTTPS to api.github.com"}},
		{"GitHub is limiting us", func(gh *releaserecordtest.GitHub, _ releaserecordtest.Fixture) {
			gh.Status.Store(http.StatusForbidden)
		}, []string{"shares GitHub's limit"}},
		{"a record payers refuse", func(gh *releaserecordtest.GitHub, f releaserecordtest.Fixture) {
			gh.Serve(f.Unapproved)
		}, []string{"signer_mismatch", "report this to the zs-node maintainers"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			p, f := recordedProvider(t, &gh)
			tc.setup(&gh, f)
			out := captureWarnings(t, func() {
				if got := mintedRecord(t, p); got != "" {
					t.Errorf("published %q", got)
				}
			})
			for _, want := range append(tc.logs, "without this release's signed record") {
				if !strings.Contains(out, want) {
					t.Errorf("the log lacks %q:\n%s", want, out)
				}
			}
		})
	}
}

func TestDstackProvider_PicksUpARecordApprovedLater(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, f := recordedProvider(t, &gh)
	now := time.Unix(1_800_000_000, 0)
	p.releaseRecords.now = func() time.Time { return now }

	captureWarnings(t, func() { mintedRecord(t, p) })
	gh.Serve(f.Record)

	// Too soon to ask again, and silent about it.
	now = now.Add(10*time.Minute - time.Second)
	if out := captureWarnings(t, func() {
		if got := mintedRecord(t, p); got != "" {
			t.Error("asked again before the wait was over")
		}
	}); out != "" {
		t.Errorf("a mint that did not ask logged:\n%s", out)
	}
	if n := gh.Requests.Load(); n != 1 {
		t.Fatalf("%d requests during the wait, want 1", n)
	}

	now = now.Add(time.Second)
	if got := mintedRecord(t, p); got != f.Record {
		t.Error("the record was not picked up once the wait was over")
	}
}

// One failed request at boot must not cost a node its attested traffic until
// the next key rotation: the refresher asks again by itself and re-mints.
func TestRefresher_RemintsWhenTheReleaseRecordTurnsUp(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, f := recordedProvider(t, &gh)
	var now atomic.Int64
	now.Store(time.Now().Unix())
	p.releaseRecords.now = func() time.Time { return time.Unix(now.Load(), 0) }
	gh.Status.Store(http.StatusBadGateway)

	captureWarnings(t, func() {
		r := NewRefresher(p, time.Hour, "", quietLogger())
		r.catalogPoll = 5 * time.Millisecond
		if err := r.WarmUp(context.Background()); err != nil {
			t.Fatal(err)
		}
		r.Start(t.Context())
		defer r.Stop()

		gh.Status.Store(0)
		gh.Serve(f.Record)
		time.Sleep(100 * time.Millisecond) // ~20 polls
		if n := gh.Requests.Load(); n != 1 {
			t.Fatalf("%d requests before the wait was over, want 1", n)
		}
		now.Add(60)
		waitFor(t, "a bundle carrying the record", func() bool {
			b, _ := r.Bundle()
			return b.ReleaseRecord == f.Record
		})
		// Nothing is left to find, so the poll mints no more.
		minted, _ := r.Bundle()
		time.Sleep(100 * time.Millisecond)
		if b, _ := r.Bundle(); !b.GeneratedAt.Equal(minted.GeneratedAt) {
			t.Error("re-minted a bundle that already had its record")
		}
	})
}

// foundRecordProvider always has a record its bundles lack.
type foundRecordProvider struct{ *catalogProvider }

func (foundRecordProvider) RecordFound(context.Context, inject.TEEEvidenceBundle) bool { return true }

// The last good bundle still lacks the record while mints fail, so every poll
// would mint again instead of waiting out the failure cadence.
func TestRefresher_RecordPollBacksOffAfterAFailure(t *testing.T) {
	p := foundRecordProvider{&catalogProvider{}}
	r := NewRefresher(p, time.Hour, "", quietLogger())
	r.catalogPoll = 5 * time.Millisecond
	if err := r.WarmUp(context.Background()); err != nil {
		t.Fatal(err)
	}
	p.failing.Store(true)
	r.Start(t.Context())
	defer r.Stop()
	waitFor(t, "a failed mint", func() bool { return r.Snapshot().LastErr != nil })
	after := p.mints.Load()
	time.Sleep(100 * time.Millisecond) // ~20 polls
	if got := p.mints.Load() - after; got != 0 {
		t.Errorf("%d mints in 20 polls after a failure", got)
	}
}

func TestReleaseRecords_Retries(t *testing.T) {
	f := releaserecordtest.Load(t)
	for _, tc := range []struct {
		name    string
		status  int
		records []string
		waits   []time.Duration
	}{
		{"no answer", http.StatusBadGateway, nil, []time.Duration{1, 2, 4, 8, 10, 10}},
		{"not approved yet", 0, nil, []time.Duration{10, 10}},
		{"rate limited", http.StatusTooManyRequests, nil, []time.Duration{10, 10}},
		{"a record payers refuse", 0, []string{f.Unapproved}, []time.Duration{10, 10}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			gh.Status.Store(int64(tc.status))
			gh.Serve(tc.records...)
			r := newReleaseRecords(gh.Start(t, f.Policy))
			now := time.Unix(1_800_000_000, 0)
			r.now = func() time.Time { return now }
			ask := func() int64 {
				_, _ = r.For(context.Background(), f.Image)
				return gh.Requests.Load()
			}
			ask()
			for i, wait := range tc.waits {
				now = now.Add(wait*time.Minute - time.Second)
				if n := ask(); n != int64(i+1) {
					t.Fatalf("attempt %d came before %d minutes", i+2, wait)
				}
				now = now.Add(time.Second)
				if n := ask(); n != int64(i+2) {
					t.Fatalf("attempt %d did not come after %d minutes", i+2, wait)
				}
			}
		})
	}
}

// The retries outnumber the mints, so a standing problem would fill the log.
func TestDstackProvider_WarnsOnceAnHour(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, f := recordedProvider(t, &gh)
	now := time.Unix(1_800_000_000, 0)
	p.releaseRecords.now = func() time.Time { return now }
	warnings := func(after time.Duration) int {
		now = now.Add(after)
		return strings.Count(captureWarnings(t, func() { mintedRecord(t, p) }), "signed record")
	}
	if n := warnings(0); n != 1 {
		t.Errorf("%d warnings for the first failure", n)
	}
	if n := warnings(59 * time.Minute); n != 0 {
		t.Errorf("%d warnings for the same failure within the hour", n)
	}
	gh.Serve(f.Unapproved)
	if n := warnings(30 * time.Minute); n != 1 {
		t.Errorf("%d warnings for another failure", n)
	}
	if n := warnings(time.Hour); n != 1 {
		t.Errorf("%d warnings for the same failure an hour later", n)
	}
}

type failingTransport struct{ attempts int }

func (f *failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	f.attempts++
	return nil, fmt.Errorf("read tcp 10.0.0.2:%d->10.0.0.1:443: connection reset", 50000+f.attempts)
}

// A network error names a new local port each time, so it can't be what tells
// one problem from the next.
func TestDstackProvider_WarnsOnceForErrorsThatDifferOnlyInWording(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, _ := recordedProvider(t, &gh)
	transport := &failingTransport{}
	p.releaseRecords.source.HTTP = &http.Client{Transport: transport}
	now := time.Unix(1_800_000_000, 0)
	p.releaseRecords.now = func() time.Time { return now }
	out := captureWarnings(t, func() {
		mintedRecord(t, p)
		now = now.Add(2 * time.Minute)
		mintedRecord(t, p)
	})
	if n := strings.Count(out, "signed record"); n != 1 || transport.attempts != 2 {
		t.Errorf("%d warnings for %d attempts, want 1 for 2:\n%s", n, transport.attempts, out)
	}
}

// Opening one of the two hosts must not read as having fixed it, and fixing it
// must show in the log.
func TestDstackProvider_LogsProgressTowardsARecord(t *testing.T) {
	var gh releaserecordtest.GitHub
	p, f := recordedProvider(t, &gh)
	now := time.Unix(1_800_000_000, 0)
	p.releaseRecords.now = func() time.Time { return now }
	gh.Serve(f.Record)
	gh.Status.Store(http.StatusBadGateway)
	gh.StorageStatus.Store(http.StatusBadGateway)
	mintLog := func() string {
		out := captureWarnings(t, func() { mintedRecord(t, p) })
		now = now.Add(2 * time.Minute)
		return out
	}
	if out := mintLog(); !strings.Contains(out, "GitHub answered 502") {
		t.Errorf("the API's failure was not logged:\n%s", out)
	}
	gh.Status.Store(0)
	if out := mintLog(); !strings.Contains(out, "record storage") {
		t.Errorf("the storage's failure was not logged:\n%s", out)
	}
	gh.StorageStatus.Store(0)
	if out := mintLog(); !strings.Contains(out, "level=INFO") || !strings.Contains(out, "found this release's signed record") {
		t.Errorf("finding the record was not logged:\n%s", out)
	}
}

// An answer ends the run of failures, so the next one starts again from a
// minute.
func TestReleaseRecords_AnAnswerResetsTheBackoff(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	r := newReleaseRecords(gh.Start(t, f.Policy))
	now := time.Unix(1_800_000_000, 0)
	r.now = func() time.Time { return now }
	for _, step := range []struct {
		status int64
		wait   time.Duration
	}{
		{http.StatusBadGateway, time.Minute},
		{http.StatusBadGateway, 2 * time.Minute},
		{0, 10 * time.Minute}, // not found
		{http.StatusBadGateway, time.Minute},
	} {
		gh.Status.Store(step.status)
		if _, err := r.For(context.Background(), f.Image); err == nil {
			t.Fatal("no attempt was made")
		}
		if got := r.retryAt.Sub(now); got != step.wait {
			t.Errorf("after status %d: wait %v, want %v", step.status, got, step.wait)
		}
		now = r.retryAt
	}
}

func TestDstackProvider_LogsNothingForACallerThatLeft(t *testing.T) {
	var gh releaserecordtest.GitHub
	gh.Hang.Store(true)
	p, f := recordedProvider(t, &gh)
	compose, err := dstackdeploy.WithImage(f.Image)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	if out := captureWarnings(t, func() { p.releaseRecordFor(ctx, appComposeAround(t, compose)) }); out != "" {
		t.Errorf("logged:\n%s", out)
	}
	if n := gh.Requests.Load(); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

// A mint out of time still publishes its evidence, so the operator must still
// hear that the record is missing.
func TestDstackProvider_WarnsWhenTheMintRunsOutOfTime(t *testing.T) {
	var gh releaserecordtest.GitHub
	gh.Hang.Store(true)
	p, f := recordedProvider(t, &gh)
	compose, err := dstackdeploy.WithImage(f.Image)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	out := captureWarnings(t, func() { p.releaseRecordFor(ctx, appComposeAround(t, compose)) })
	if !strings.Contains(out, "without this release's signed record") {
		t.Errorf("logged %q", out)
	}
}

func TestDstackProvider_LooksForNoRecordOfAnotherImage(t *testing.T) {
	f := releaserecordtest.Load(t)
	for name, image := range map[string]string{
		"another repository": "ghcr.io/someone/zs-node@sha256:" + strings.Repeat("ab", 32),
		"a tag":              "ghcr.io/txnlab/zs-node:v1.2.3",
		"the placeholder":    dstackdeploy.ImagePlaceholder,
	} {
		t.Run(name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			gh.Serve(f.Record)
			p := &DstackProvider{releaseRecords: newReleaseRecords(gh.Start(t, f.Policy))}
			doc := appComposeAround(t, "services:\n  zs-node:\n    image: "+image+"\n    environment:\n      NODE_CONFIG_YAML: |\n        x: 1\n")
			if got := p.releaseRecordFor(context.Background(), doc); got != "" {
				t.Errorf("found %q", got)
			}
			if n := gh.Requests.Load(); n != 0 {
				t.Errorf("%d requests", n)
			}
		})
	}
}

func TestReleaseRecords_GivingUp(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Hang.Store(true)
	r := newReleaseRecords(gh.Start(t, f.Policy))

	// The caller left, which says nothing about GitHub.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := r.For(ctx, f.Image); err == nil {
		t.Fatal("a hung request answered")
	}
	gh.Hang.Store(false)
	gh.Serve(f.Record)
	if got, err := r.For(context.Background(), f.Image); got != f.Record || err != nil {
		t.Errorf("the next caller got %d bytes, %v; want the record", len(got), err)
	}
}

func TestReleaseRecords_BoundsAHungRequest(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Hang.Store(true)
	r := newReleaseRecords(gh.Start(t, f.Policy))
	start := time.Now()
	if _, err := r.For(context.Background(), f.Image); err == nil {
		t.Fatal("a hung request answered")
	}
	// A mint has 30s, and the collateral fetch after this takes up to 10.
	if took := time.Since(start); took > 7*time.Second {
		t.Errorf("took %v, want about 5s", took)
	}
	if _, err := r.For(context.Background(), f.Image); err != nil {
		t.Errorf("asked again at once: %v", err)
	}
	if n := gh.Requests.Load(); n != 1 {
		t.Errorf("%d requests, want 1", n)
	}
}

// The production provider must have the fetcher installed: every test above
// installs its own.
func TestNewDstackProvider_FetchesOurReleaseRecords(t *testing.T) {
	p := NewDstackProvider(func() string { return capturedKey }, 1, testAux(), time.Minute, nil, "", nil)
	if p.releaseRecords == nil || p.releaseRecords.source.BaseURL != "https://api.github.com" {
		t.Error("the production provider looks for no release record")
	}
}
