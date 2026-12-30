/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"

	dstackdeploy "github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord"
)

const (
	// releaseRecordTimeout bounds the fetch. It runs inside a mint, which has
	// 30s for everything including the 10s collateral budget.
	releaseRecordTimeout = 5 * time.Second

	// An attempt GitHub answered is not repeated for releaseRecordRetryMax:
	// the answer rarely changes sooner, and GitHub allows an address without a
	// token 60 requests an hour. One it did not answer is repeated after
	// releaseRecordRetryMin, doubling up to the same limit, because until the
	// node has its record most payers don't count it as attested.
	releaseRecordRetryMin = time.Minute
	releaseRecordRetryMax = 10 * time.Minute

	// releaseRecordWarnEvery repeats a standing problem in the log.
	releaseRecordWarnEvery = time.Hour
)

// releaseRecords holds the signed record of the image this node runs. Once
// found it is kept for the life of the process: a digest's record does not
// change, and running another image takes a new process.
type releaseRecords struct {
	source releaserecord.Source
	now    func() time.Time

	mu      sync.Mutex
	image   string
	record  string
	retryAt time.Time
	backoff time.Duration // the last wait after no answer

	warned   string
	warnedAt time.Time
}

func newReleaseRecords(source releaserecord.Source) *releaseRecords {
	return &releaseRecords{source: source, now: time.Now}
}

// For returns the record for image, or "" with the reason. Both are empty while
// a failed attempt is too recent to repeat.
func (r *releaseRecords) For(ctx context.Context, image string) (string, error) {
	r.mu.Lock()
	if r.image != image {
		r.image, r.record, r.retryAt, r.backoff = image, "", time.Time{}, 0
	}
	record, wait := r.record, r.now().Before(r.retryAt)
	r.mu.Unlock()
	if record != "" || wait {
		return record, nil
	}

	fetchCtx, cancel := context.WithTimeout(ctx, releaseRecordTimeout)
	defer cancel()
	record, err := r.source.Fetch(fetchCtx, image)

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.image != image {
		return record, err
	}
	switch {
	case err == nil:
		r.record = record
		if r.warned != "" {
			slog.Info("found this release's signed record; publishing it with the evidence", "image", image)
		}
	case ctx.Err() != nil:
		// The caller giving up says nothing about GitHub, so it delays nobody.
	case answered(err):
		r.backoff = 0
		r.retryAt = r.now().Add(releaseRecordRetryMax)
	default:
		r.backoff = min(max(2*r.backoff, releaseRecordRetryMin), releaseRecordRetryMax)
		r.retryAt = r.now().Add(r.backoff)
	}
	return record, err
}

// answered reports whether a failed attempt got as far as an answer about this
// image, or was told to ask less often.
func answered(err error) bool {
	_, refused := errors.AsType[*attest.ReleaseRecordError](err)
	return refused || errors.Is(err, releaserecord.ErrNotFound) || errors.Is(err, releaserecord.ErrRateLimited)
}

// shouldWarn reports whether problem is news: it differs from the last one
// logged, or that was releaseRecordWarnEvery ago. The retries would otherwise
// repeat it every few minutes for as long as it lasts.
func (r *releaseRecords) shouldWarn(problem string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.now()
	if problem == r.warned && now.Sub(r.warnedAt) < releaseRecordWarnEvery {
		return false
	}
	r.warned, r.warnedAt = problem, now
	return true
}

// RecordFound implements RecordSeeker.
func (p *DstackProvider) RecordFound(ctx context.Context, b inject.TEEEvidenceBundle) bool {
	return b.ReleaseRecord == "" && p.releaseRecordFor(ctx, b.AppCompose) != ""
}

// releaseRecordFor returns the signed record of the image appCompose names, or
// "" when there is none to serve. appCompose has already matched the quote.
//
// NEVER FATAL, as with collateralFor: a payer whose own list names this release
// needs no record, so its absence must not take the node off the network. It is
// logged because nothing else would tell the operator why the others don't
// route here.
func (p *DstackProvider) releaseRecordFor(ctx context.Context, appCompose string) string {
	if p.releaseRecords == nil || appCompose == "" {
		return ""
	}
	var ac attest.AppCompose
	if err := json.Unmarshal([]byte(appCompose), &ac); err != nil {
		return ""
	}
	// Anything but a published release is reported at boot, by
	// warnIfNotReleaseCompose, and has no record to look for.
	_, image, err := attest.ExtractComposeSkeleton(ac.DockerCompose)
	if err != nil || !dstackdeploy.IsReleaseImageRef(image) || dstackdeploy.IsPlaceholderRef(image) {
		return ""
	}

	record, err := p.releaseRecords.For(ctx, image)
	if err == nil || errors.Is(ctx.Err(), context.Canceled) {
		return record
	}
	// One remedy per cause: shouldWarn tells causes apart by it. The error
	// itself won't do, since a network one names the local port.
	remedy := "allow outbound HTTPS to api.github.com, and to tmaproduction.blob.core.windows.net, " +
		"where GitHub stores records; the node tries again by itself"
	if _, refused := errors.AsType[*attest.ReleaseRecordError](err); refused {
		remedy = "report this to the zs-node maintainers"
	} else if errors.Is(err, releaserecord.ErrNotFound) {
		remedy = "none if this release was just published: its record appears once a " +
			"maintainer approves it, and the node picks it up by itself. A prerelease, or " +
			"a build that is not a release, never has one"
	} else if errors.Is(err, releaserecord.ErrRateLimited) {
		remedy = "none; the node tries again by itself. Every node behind one address shares " +
			"GitHub's limit"
	} else if errors.Is(err, releaserecord.ErrStorage) {
		remedy = "api.github.com answered; now allow outbound HTTPS to " +
			"tmaproduction.blob.core.windows.net, where GitHub stores records. The node tries " +
			"again by itself"
	}
	if p.releaseRecords.shouldWarn(remedy) {
		slog.Warn("publishing evidence without this release's signed record",
			"image", image, "err", err, "remedy", remedy,
			"consequence", "payers whose software does not already list this release do not "+
				"count this node as TEE-attested; requests that do not require TEE still route")
	}
	return ""
}
