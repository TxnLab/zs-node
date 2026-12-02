/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"
)

// DefaultPCCSURL is Phala's CORS-enabled mirror of Intel's Provisioning
// Certification Service. It is the default on both sides deliberately:
// a browser payer cannot reach Intel's PCS at all (no CORS headers), so
// a node fetching from somewhere else would carry documents its own
// clients could not have obtained independently, and the mismatch would
// only ever show up as a failed verification.
const DefaultPCCSURL = "https://pccs.phala.network"

const (
	// collateralTTL is how long one fetch is reused. Intel re-issues
	// these documents continuously — measured against Phala's mirror on
	// 2026-08-30, two different FMSPCs and the global QE identity all
	// carried an issueDate of that same day with a rolling 30-day
	// nextUpdate — so the window is a staleness CEILING, not a
	// publication cadence. An hour matches the proxy's collateralTTL
	// and the browser's COLLATERAL_TTL_MS.
	collateralTTL = time.Hour

	// collateralBudget bounds the WHOLE four-request phase, and it has
	// to exist separately from the per-request timeout for two reasons
	// that only show up against a sick PCCS.
	//
	// Both callers give Refresh 30s total (refresh.go, and main.go's
	// SYNCHRONOUS boot warm-up). Four sequential 8s requests is 32s, so
	// without an overall cap: a blackholing PCCS burned the entire
	// remaining budget on every mint — delaying node startup, and
	// widening the post-rotation window in which payers see the node as
	// stale — and a marginal-but-alive PCCS (≥8s per request) could
	// never finish all four, making the feature silently unreachable in
	// exactly the degraded conditions it exists for.
	collateralBudget = 10 * time.Second

	// collateralTimeout bounds ONE PCCS request, under the budget
	// above. A slow PCCS must cost the bundle its collateral, never the
	// mint itself.
	collateralTimeout = 4 * time.Second

	// collateralRetryAfter is how long a FAILED fetch is remembered, so
	// a dead PCCS is skipped rather than re-probed on every mint. The
	// penalty is otherwise paid in full, forever, at the front of every
	// refresh interval.
	collateralRetryAfter = 10 * time.Minute

	// collateralMaxBody bounds each response. It matches the proxy's
	// maxCollateralBytes rather than being sized to the documents,
	// which are a few KB with the largest issuer chain well under
	// 100 KB — the cap is a memory backstop against a wedged mirror,
	// not a shape assertion.
	collateralMaxBody = 4 << 20
)

// errNoCollateral is what every failure in this file resolves to at the
// call site: the bundle is minted without collateral, which is the
// pre-feature state and exactly what a verifier already handles.
var errNoCollateral = errors.New("tee: no Intel collateral available")

// collateralFetcher assembles the Intel-signed collateral set for a
// quote's platform, so a verifier can judge the quote without reaching
// a PCCS itself.
//
// IT IS A CONVENIENCE FOR THE VERIFIER, NOT A SHORTCUT AROUND ONE.
// Nothing it produces is believed on this node's say-so: every document
// is Intel-signed and re-validated against the verifier's own embedded
// Intel root, so a node that edits any of it produces a verification
// failure. What a node COULD do is choose an older, still-validly-signed
// vintage that predates its own TCB downgrade — which is why consumers
// treat the carried set as a fallback for an unreachable PCCS rather
// than a preferred source, and why publishing a set already past its
// nextUpdate is refused here (see check). The full account is on
// inject.TEEEvidenceBundle.Collateral.
type collateralFetcher struct {
	baseURL string
	http    *http.Client
	now     func() time.Time

	mu  sync.Mutex
	at  time.Time
	key string
	val *inject.TEECollateral
}

// newCollateralFetcher returns a fetcher against pccsURL, or the Phala
// mirror when it is empty.
func newCollateralFetcher(pccsURL string) *collateralFetcher {
	if strings.TrimSpace(pccsURL) == "" {
		pccsURL = DefaultPCCSURL
	}
	return &collateralFetcher{
		// Normalized the way dcap-qvl's PcsEndpoints normalizes, so an
		// operator who pasted a full certification-path URL out of
		// Intel's docs gets the same four endpoints as one who pasted
		// the root.
		baseURL: normalizePCCSBase(pccsURL),
		http: &http.Client{
			// Timeout stays 0 per the project convention; deadlines
			// come from the per-request context in get.
			//
			// Redirects are NOT followed. The default would chase up to
			// ten hops, so a misconfigured or compromised mirror could
			// steer the fetch elsewhere while every error message still
			// named the endpoint we meant to contact — a log that
			// misdescribes what happened is worse here than a failure,
			// because the whole feature degrades silently.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		now: time.Now,
	}
}

// For returns the collateral set for the platform that signed quote.
//
// The cache is keyed by (fmspc, ca) — the platform the documents are
// actually about — rather than by node or by quote, so a re-mint twenty
// minutes later is free and a node that MOVED to different hardware
// gets a fresh set rather than a stale one describing where it used to
// run.
func (f *collateralFetcher) For(ctx context.Context, quote []byte) (*inject.TEECollateral, error) {
	fmspc, ca, err := attest.PCKPlatformID(quote)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errNoCollateral, err)
	}

	key := fmspc + "|" + ca
	if c, suppressed := f.cached(key); c != nil {
		return c, nil
	} else if suppressed {
		return nil, fmt.Errorf("%w: a recent fetch failed; not re-probing yet", errNoCollateral)
	}

	// ONE budget for the whole phase, not four independent ones. See
	// collateralBudget: four per-request timeouts can outlast the
	// caller's own deadline, which put the cost on node startup.
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, collateralBudget)
	defer cancel()

	c, err := f.fetch(ctx, fmspc, ca)
	if err != nil {
		// Only a failure the PCCS is answerable for may suppress the
		// next attempt. A cancellation of the CALLER's context — a
		// shutdown mid-refresh, or a caller deadline — says nothing
		// about the mirror's health, and remembering it would take the
		// next collateralRetryAfter of mints down over an outage that
		// never happened. The budget expiring is NOT this case: that is
		// a PCCS too slow to use, which is what the negative cache is
		// for, and it leaves the parent's own Err nil.
		if parent.Err() == nil {
			f.storeFailure(key)
		}
		return nil, err
	}
	f.store(key, c)
	return c, nil
}

// cached returns a usable set, or reports that a recent failure should
// suppress another attempt.
func (f *collateralFetcher) cached(key string) (c *inject.TEECollateral, suppressed bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.key != key {
		return nil, false
	}
	age := f.now().Sub(f.at)
	if f.val == nil {
		return nil, age < collateralRetryAfter
	}
	if age >= collateralTTL {
		return nil, false
	}
	// COPIED. The pointer would otherwise be shared by every bundle
	// minted inside the TTL, and Refresher hands bundles out by value —
	// which makes callers look like they hold independent copies while
	// Collateral aliases one struct across goroutines. Read-only today,
	// so this is a trap being closed rather than a bug being fixed.
	cp := *f.val
	return &cp, false
}

// storeFailure remembers that this platform's fetch failed, so a dead
// PCCS costs one attempt per collateralRetryAfter rather than one per
// mint.
func (f *collateralFetcher) storeFailure(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.key, f.val, f.at = key, nil, f.now()
}

// store caches a COPY, so the set handed to the first caller is no more
// shared than the ones handed to later callers. Copying only on read
// left exactly one aliased pair — the miss path's return value and the
// cache entry — which is the pair a test written from the read side
// would not think to look at.
func (f *collateralFetcher) store(key string, c *inject.TEECollateral) {
	cp := *c
	c = &cp
	f.mu.Lock()
	defer f.mu.Unlock()
	f.key, f.val, f.at = key, c, f.now()
}

// fetch performs the four PCCS reads and assembles the set.
func (f *collateralFetcher) fetch(ctx context.Context, fmspc, ca string) (*inject.TEECollateral, error) {
	// PCK CRL. `encoding=der` makes the body raw DER, which the wire
	// carries hex-encoded.
	pckCRL, pckHdr, err := f.get(ctx,
		f.url("sgx", "pckcrl?ca="+url.QueryEscape(ca)+"&encoding=der"),
		"Sgx-Pck-Crl-Issuer-Chain")
	if err != nil {
		return nil, err
	}

	// TCB info for THIS platform's FMSPC. Intel serves the issuer chain
	// under two spellings depending on vintage; try both before failing,
	// since the chain is not optional.
	tcbRaw, tcbHdr, err := f.get(ctx,
		f.url("tdx", "tcb?fmspc="+url.QueryEscape(fmspc)),
		"Tcb-Info-Issuer-Chain", "Sgx-Tcb-Info-Issuer-Chain")
	if err != nil {
		return nil, err
	}

	// `update=standard` asks for the current QE identity rather than an
	// early-adopter one, matching what dcap-qvl requests — a verifier
	// handed the other document would judge the quote against an
	// identity Intel does not consider current.
	qeRaw, qeHdr, err := f.get(ctx,
		f.url("tdx", "qe/identity?update=standard"),
		"Sgx-Enclave-Identity-Issuer-Chain")
	if err != nil {
		return nil, err
	}

	rootCRL, _, err := f.get(ctx, f.url("sgx", "rootcacrl"))
	if err != nil {
		return nil, err
	}

	// The signature is over the INNER object's bytes exactly as served,
	// so both are carried as raw JSON and never re-marshalled. This is
	// the one place a Go implementation diverges dangerously from the
	// JS reference, which round-trips through JSON.parse/stringify and
	// survives only because that preserves key order: encoding/json
	// SORTS map keys, so a re-marshal here would reorder the document
	// and break a signature that is otherwise perfectly valid.
	tcbInfo, tcbSig, err := splitSigned(tcbRaw, "tcbInfo")
	if err != nil {
		return nil, fmt.Errorf("%w: TCB info: %v", errNoCollateral, err)
	}
	qeIdentity, qeSig, err := splitSigned(qeRaw, "enclaveIdentity")
	if err != nil {
		return nil, fmt.Errorf("%w: QE identity: %v", errNoCollateral, err)
	}

	c := &inject.TEECollateral{
		PCKCRLIssuerChain:     pckHdr,
		RootCACRL:             normalizeDERHex(rootCRL),
		PCKCRL:                hex.EncodeToString(pckCRL),
		TCBInfoIssuerChain:    tcbHdr,
		TCBInfo:               string(tcbInfo),
		TCBInfoSignature:      tcbSig,
		QEIdentityIssuerChain: qeHdr,
		QEIdentity:            string(qeIdentity),
		QEIdentitySignature:   qeSig,
	}
	// The "a partial set is an absent set" MUST, asked of the shared
	// helper rather than re-derived here — the rule is stated in
	// SPEC.md §3e and on the wire type, and a producer with its own
	// private notion of complete is how the three copies drift.
	// Unreachable today (every member is assigned above and `get`
	// refuses an absent issuer chain), which is the point: it is a
	// boundary assertion, so a future member added to the struct and
	// not filled here fails loudly instead of shipping a hole.
	if !c.Complete() {
		return nil, fmt.Errorf("%w: assembled set is incomplete", errNoCollateral)
	}
	if err := f.check(c, fmspc); err != nil {
		return nil, err
	}
	return c, nil
}

// check refuses to publish a set that is already unusable.
//
// Every condition here produces a well-formed bundle that fails at
// every verifier for a reason none of them can attribute back to the
// mirror that caused it, which is the failure shape this whole package
// is built to avoid. Publishing such a set is strictly worse than
// publishing nothing: a verifier reads absent collateral as "fetch it
// yourself" and a present-but-bad set as evidence it cannot use.
//
// It covers ALL FOUR documents, not just the TCB info. The two CRLs are
// the easy ones to leave out — they are opaque DER here and nothing
// downstream in this file looks at them — and they are exactly where a
// mirror's mistake is invisible: `encoding=der` is a REQUEST, and a
// mirror that ignores it answers with PEM, which hex-encodes into a
// perfectly well-formed "CRL" that no verifier can parse.
func (f *collateralFetcher) check(c *inject.TEECollateral, fmspc string) error {
	var info struct {
		FMSPC      string `json:"fmspc"`
		NextUpdate string `json:"nextUpdate"`
	}
	if err := json.Unmarshal([]byte(c.TCBInfo), &info); err != nil {
		return fmt.Errorf("%w: TCB info is not an object: %v", errNoCollateral, err)
	}
	if !strings.EqualFold(strings.TrimSpace(info.FMSPC), fmspc) {
		return fmt.Errorf("%w: PCCS returned TCB info for fmspc %q, but this quote's platform is %q",
			errNoCollateral, info.FMSPC, fmspc)
	}
	if err := notExpired("TCB info", info.NextUpdate, f.now()); err != nil {
		return err
	}

	// The QE identity's window matters for the same reason the TCB
	// info's does, and it was the asymmetry worth closing: an expired
	// one is the same unattributable verifier-side failure.
	var qe struct {
		NextUpdate string `json:"nextUpdate"`
	}
	if err := json.Unmarshal([]byte(c.QEIdentity), &qe); err != nil {
		return fmt.Errorf("%w: QE identity is not an object: %v", errNoCollateral, err)
	}
	if err := notExpired("QE identity", qe.NextUpdate, f.now()); err != nil {
		return err
	}

	for _, crl := range []struct{ name, hexDER string }{
		{"PCK CRL", c.PCKCRL},
		{"root CA CRL", c.RootCACRL},
	} {
		der, err := hex.DecodeString(crl.hexDER)
		if err != nil {
			return fmt.Errorf("%w: %s is not hex: %v", errNoCollateral, crl.name, err)
		}
		parsed, err := x509.ParseRevocationList(der)
		if err != nil {
			return fmt.Errorf("%w: %s is not a DER revocation list (a mirror that ignored "+
				"encoding=der answers PEM): %v", errNoCollateral, crl.name, err)
		}
		// Held to the same window as the two JSON documents above. Both QVL
		// implementations reject an expired CRL, so publishing one produces a
		// set that fails at every verifier — and the tag it fails under
		// (`vendor_chain_invalid`) blames the NODE for what is a stale
		// mirror. Refusing here reports the availability problem it actually
		// is. A zero NextUpdate means the CRL declared no window: the QVL
		// treats that field as mandatory, so it is unusable either way.
		if parsed.NextUpdate.IsZero() {
			return fmt.Errorf("%w: %s declares no nextUpdate", errNoCollateral, crl.name)
		}
		if !f.now().UTC().Before(parsed.NextUpdate) {
			return fmt.Errorf("%w: %s expired at %s", errNoCollateral, crl.name,
				parsed.NextUpdate.UTC().Format(time.RFC3339))
		}
	}
	return nil
}

// notExpired rejects a signed document whose validity window has closed.
func notExpired(name, nextUpdate string, now time.Time) error {
	next, err := time.Parse(time.RFC3339, nextUpdate)
	if err != nil {
		return fmt.Errorf("%w: %s has no readable nextUpdate: %v", errNoCollateral, name, err)
	}
	if !now.UTC().Before(next) {
		return fmt.Errorf("%w: %s expired at %s", errNoCollateral, name, nextUpdate)
	}
	return nil
}

// url builds one PCCS endpoint. tee is "sgx" or "tdx": the revocation
// endpoints live under sgx even for a TDX quote, which is Intel's
// layout and not a mistake to "fix".
func (f *collateralFetcher) url(tee, path string) string {
	return f.baseURL + "/" + tee + "/certification/v4/" + path
}

// get issues one PCCS read, returning the body and the first of
// wantHeaders that is present, URL-decoded.
//
// A named header that is absent is an error rather than an empty
// string: every issuer chain is required, and a set assembled with one
// missing is a check the verifier cannot run — the same "a partial set
// is an absent set" rule the wire type documents.
func (f *collateralFetcher) get(ctx context.Context, endpoint string, wantHeaders ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(ctx, collateralTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errNoCollateral, err)
	}
	resp, err := f.http.Do(req)
	if err != nil {
		return nil, "", fmt.Errorf("%w: GET %s: %v", errNoCollateral, endpoint, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("%w: GET %s returned %d", errNoCollateral, endpoint, resp.StatusCode)
	}
	// Read ONE byte past the cap so the cap is detectable. A plain
	// LimitReader returns a truncated body with a nil error, and for
	// the two CRL paths a truncated body hex-encodes into a
	// valid-looking document — the same silent-well-formed-garbage
	// failure `check` exists to prevent, arriving by a different route.
	body, err := io.ReadAll(io.LimitReader(resp.Body, collateralMaxBody+1))
	if err != nil {
		return nil, "", fmt.Errorf("%w: reading %s: %v", errNoCollateral, endpoint, err)
	}
	if len(body) > collateralMaxBody {
		return nil, "", fmt.Errorf("%w: %s returned more than %d bytes",
			errNoCollateral, endpoint, collateralMaxBody)
	}

	var header string
	for _, name := range wantHeaders {
		if raw := resp.Header.Get(name); raw != "" {
			// PEM is percent-encoded in these headers — its newlines
			// cannot ride an HTTP header raw. Decoding is not optional:
			// a chain left encoded parses to zero certificates.
			//
			// PathUnescape, NOT QueryUnescape. The query form decodes
			// "+" to a space, and "+" is a base64 alphabet character.
			// Intel encodes it as %2B and spaces as %20 (measured
			// against Phala's mirror), so the two forms agree today —
			// but a mirror that emitted a literal "+" would have its
			// certificates silently corrupted by the query form, and
			// nothing here or downstream could attribute the failure.
			decoded, derr := url.PathUnescape(raw)
			if derr != nil {
				return nil, "", fmt.Errorf("%w: %s on %s is not URL-encoded: %v",
					errNoCollateral, name, endpoint, derr)
			}
			header = decoded
			break
		}
	}
	if len(wantHeaders) > 0 && header == "" {
		return nil, "", fmt.Errorf("%w: %s carried none of the issuer-chain headers %v",
			errNoCollateral, endpoint, wantHeaders)
	}
	return body, header, nil
}

// splitSigned pulls the signed inner document and its signature out of
// a PCCS envelope, keeping the document's bytes VERBATIM.
func splitSigned(raw []byte, field string) (doc json.RawMessage, sig string, err error) {
	var env map[string]json.RawMessage
	if uerr := json.Unmarshal(raw, &env); uerr != nil {
		return nil, "", fmt.Errorf("not a JSON object: %w", uerr)
	}
	doc, ok := env[field]
	if !ok || len(doc) == 0 {
		return nil, "", fmt.Errorf("no %q member", field)
	}
	rawSig, ok := env["signature"]
	if !ok {
		return nil, "", errors.New("no signature member")
	}
	if uerr := json.Unmarshal(rawSig, &sig); uerr != nil {
		return nil, "", fmt.Errorf("signature is not a string: %w", uerr)
	}
	if sig == "" {
		return nil, "", errors.New("empty signature")
	}
	return doc, sig, nil
}

// normalizeDERHex returns body as lowercase hex, accepting either the
// hex text a PCCS mirror serves for /rootcacrl or the raw DER Intel's
// own PCS returns. The two are distinguished by whether the bytes parse
// as hex, which raw DER effectively never does — a DER CRL opens with
// 0x30, and 0x30 is '0', but the body would have to be hex-alphabet
// throughout to be mistaken for one.
func normalizeDERHex(body []byte) string {
	s := strings.TrimSpace(string(body))
	if len(s) > 0 && len(s)%2 == 0 {
		if _, err := hex.DecodeString(s); err == nil {
			return strings.ToLower(s)
		}
	}
	return hex.EncodeToString(body)
}

// normalizePCCSBase trims a trailing slash and a trailing
// certification-path segment, so both the root and a full endpoint
// prefix resolve to the same four URLs.
func normalizePCCSBase(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	for _, suffix := range []string{"/sgx/certification/v4", "/tdx/certification/v4"} {
		if base, ok := strings.CutSuffix(u, suffix); ok {
			return base
		}
	}
	return u
}
