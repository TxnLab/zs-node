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
	"net/http"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"
)

// receiptFetchBudget bounds the receipt round trip so a slow receipt endpoint
// costs latency rather than the response.
const receiptFetchBudget = 5 * time.Second

// Attestor is the per-request half of the tier, satisfying llm.UpstreamAttestor.
//
// It deliberately does NOT hold a fallback. Every path here either verifies or
// refuses; there is no "could not check, carry on" branch, because that branch
// is what a tier sold as checkable cannot have.
type Attestor struct {
	client *Client
	lease  *Lease
	log    *slog.Logger
}

// NewAttestor wires the receipt check to a live lease.
func NewAttestor(c *Client, l *Lease, log *slog.Logger) *Attestor {
	if log == nil {
		log = slog.Default()
	}
	return &Attestor{client: c, lease: l, log: log}
}

// VerifyResponse checks a non-streamed response against its receipt.
//
// Every failure here refuses the response. It runs before any bytes reach the
// payer, so the cost of refusing is a zero-cost settle rather than a delivered
// answer nobody can account for.
func (a *Attestor) VerifyResponse(ctx context.Context, hdr http.Header, model string, responseBody []byte) error {
	v, r, err := a.fetch(ctx, hdr)
	if err != nil {
		return err
	}
	return VerifyReceipt(r, v, model, responseBody)
}

// StreamServed checks a completed stream after the fact.
//
// NO ERROR RETURN, BY DESIGN. §7.1 finalizes a receipt only once the response
// completes, so on a stream there is nothing to check until every frame is
// delivered — at which point failing the request would bill the payer for an
// answer they already have while undoing none of the disclosure. The two
// actions that remain are to revoke the lease, which refuses the next request,
// and to say so loudly.
//
// WHAT STILL PREVENTS THE BAD OUTCOME is the §5.3 constraint pinned on the
// request: the gateway fails closed on it BEFORE forwarding, so an unverified
// upstream never sees the prompt. This confirms that afterwards. The guarantee
// sentence for a streamed request is therefore "pinned before, verified
// after" — not "refused before a byte", and the tier's copy must not imply
// otherwise.
func (a *Attestor) StreamServed(ctx context.Context, hdr http.Header, model string) {
	v, r, err := a.fetch(ctx, hdr)
	if err == nil {
		err = VerifyReceiptUnbound(r, v, model)
	}
	if err == nil {
		return
	}
	if unreachable(err) || errors.Is(err, ErrNoLease) {
		// Neither is evidence about this response: the first reached no
		// verdict, and the second means the lease was already revoked,
		// so re-revoking would overwrite the original reason with a
		// consequence of it.
		a.log.Warn("upstream receipt could not be checked for a streamed response",
			slog.Any("err", err))
		return
	}
	a.log.Error("upstream receipt contradicted the appraisal; revoking the lease",
		slog.Any("err", err))
	a.lease.Revoke(err)
}

// RequireLive reports whether the appraisal still holds. It is the pre-egress
// gate, and the only check that runs before a prompt leaves this process.
//
// It exists because the two post-hoc halves are asymmetric in the worst
// direction. A revoked lease makes VerifyResponse refuse, so a non-streaming
// request fails closed — but StreamServed has nothing left to refuse by the
// time a receipt exists, so on the streaming path a revocation had no
// consequence at all beyond a WARN per request. The node went on serving
// indefinitely while publishing an appraisal it had withdrawn.
//
// It consults Lease.Verdict rather than a cached bool, so an expired keyset is
// caught here too: Verdict re-checks NotAfter on every call rather than
// trusting the refresher's cadence.
func (a *Attestor) RequireLive() error {
	_, err := a.lease.Verdict()
	return err
}

// PinRequest sets ACI/1 §5.3's provider.aci_verified, which makes the gateway
// refuse before it forwards to an unverified session, and is what guarantees
// the response names the receipt VerifyResponse checks.
func (a *Attestor) PinRequest(_ string, body []byte) ([]byte, error) {
	return inject.PinACIVerified(body)
}

// fetch resolves the live verdict and the receipt this response names.
func (a *Attestor) fetch(ctx context.Context, hdr http.Header) (*Verdict, *Receipt, error) {
	v, err := a.lease.Verdict()
	if err != nil {
		return nil, nil, err
	}

	// THE CHEAP REDEPLOY SIGNAL, and it arrives on traffic the node is
	// already sending. §5.2 puts the serving keyset digest on every
	// response, so a value other than the leased one means this response
	// came from a deployment we have not appraised — ahead of any
	// scheduled refresh. The receipt check below would refuse it too, on
	// the same grounds; catching it here gives the accurate reason and
	// skips fetching a receipt that cannot verify.
	//
	// The header is an unauthenticated hint, which is why it is only ever
	// read to REFUSE. A matching value proves nothing and is not treated
	// as if it did.
	if got := strings.TrimSpace(hdr.Get(KeysetDigestHeader)); got != "" && !strings.EqualFold(got, v.KeysetDigest) {
		return nil, nil, fmt.Errorf("%w: response served under keyset %s, we appraised %s — "+
			"the gateway redeployed mid-lease", ErrReceiptUnverified, got, v.KeysetDigest)
	}

	id := strings.TrimSpace(hdr.Get(ReceiptHeader))
	if id == "" {
		// Guaranteed present by §5.2 for a request carrying the §5.3
		// constraint, which every request from this node does — so an
		// absent header means the constraint did not arrive, and the
		// response may have been served best-effort.
		return nil, nil, fmt.Errorf("%w: response carries no %s, so the serving constraint "+
			"was not honoured", ErrReceiptUnverified, ReceiptHeader)
	}

	ctx, cancel := context.WithTimeout(ctx, receiptFetchBudget)
	defer cancel()
	r, err := a.client.FetchReceipt(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	return v, r, nil
}
