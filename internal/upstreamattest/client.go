/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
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
)

const (
	// fetchTimeout bounds one document fetch. The attestation report is
	// ~51 KB and answers in well under a second; this is a hang bound,
	// not a latency budget.
	fetchTimeout = 10 * time.Second

	// maxBody is the ceiling on any ACI document this package reads.
	// Their attestation is ~51 KB and a session blob ~267 KB; a body
	// past this is a different kind of answer and is refused as itself
	// rather than truncated into a JSON parse error.
	maxBody = 1 << 20
)

// ErrSPKIMismatch is returned when a live TLS leaf does not present the SPKI
// the attested keyset pinned for its domain.
//
// It is a HARD failure on every connection, deliberately, and it is what
// makes a missed lease refresh fail closed: the alternative — degrading to
// unpinned — would mean an expired verdict silently downgrades to no verdict
// while the node keeps advertising the tier.
var ErrSPKIMismatch = errors.New("upstreamattest: TLS SPKI does not match the attested keyset")

// ErrUpstreamUnreachable marks a failure that is about the network rather
// than about the gateway's evidence: a transport error, or a 5xx.
//
// THE LEASE BRANCHES ON IT, so the classification is load-bearing rather
// than cosmetic. An availability failure reached no verdict, so the
// existing lease stands until the keyset's own not_after; anything else is
// new evidence and revokes it immediately. A 4xx is deliberately NOT in
// this class — a gateway answering 404 on /aci/attestation has stopped
// speaking the protocol we admitted it under, which is a finding, not an
// outage.
var ErrUpstreamUnreachable = errors.New("upstreamattest: gateway unreachable")

// Client fetches ACI/1 documents from one gateway.
//
// It holds TWO http.Clients on purpose:
//
//   - `unpinned` is used for the very first attestation fetch, because the
//     pin does not exist yet — it is IN the document being fetched. That
//     bootstrap is safe because nothing is trusted from it until the quote
//     verifies and report_data is recomputed; the transport is not what
//     establishes the claim.
//   - `pinned` is installed once a keyset is verified, and every subsequent
//     fetch AND every inference request rides it.
//
// Collapsing them into one would mean either pinning before there is anything
// to pin against (impossible), or never pinning at all (which discards the
// channel binding — the step that connects "an enclave produced this quote"
// to "this TLS session ends in that enclave").
type Client struct {
	baseURL string
	host    string
	// hostRoot is scheme://host[:port]: where documents that hang off the
	// host rather than the API root live (tinfoil/v3's .well-known paths).
	hostRoot string

	// apiKey rides the RECEIPT fetch alone. ACI/1 §7.6 binds a receipt
	// to the credential that made the request: without the key the
	// gateway answers `unauthorized`, and with the wrong one it answers
	// `not_found`, exactly as if the receipt did not exist.
	//
	// The consequence is a real limit on the tier and has to travel with
	// it: the attestation report and the catalog are public and a payer
	// can re-run that half of this appraisal themselves, but OUR
	// receipts are not fetchable by them. The per-request half is
	// checkable by us and reportable to them, not independently
	// checkable by them.
	apiKey string

	unpinned *http.Client

	// roots is the chain-validation pool the pinned transport uses.
	// Nil means the system pool, which is production. It is settable so
	// the pin itself can be exercised against a test CA — without it a
	// test never reaches VerifyPeerCertificate, because chain validation
	// aborts the handshake first, and the one step binding the quote to
	// the connection would have no test at all.
	roots *x509.CertPool

	mu     sync.RWMutex
	pinned *http.Client
	spki   string
}

// NewClient builds a client for a gateway's OpenAI API root.
//
// apiKey is the same credential the LLM provider posts inference with, and it
// is used on the receipt fetch ONLY (§7.6). May be empty when the gateway
// serves unauthenticated, in which case its receipts are public too.
func NewClient(baseURL, apiKey string) (*Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: base_url %q: %w", baseURL, err)
	}
	if u.Scheme != "https" {
		// Not a style rule: the whole binding is "the TLS key in the
		// quote is the key that terminated this connection". Over
		// plaintext there is no key to bind, so every appraisal below
		// would be theatre.
		return nil, fmt.Errorf("upstreamattest: base_url %q must be https — "+
			"the channel binding has nothing to bind over plaintext", baseURL)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstreamattest: base_url %q has no host", baseURL)
	}
	return &Client{
		baseURL:  strings.TrimRight(u.String(), "/"),
		host:     u.Hostname(),
		hostRoot: u.Scheme + "://" + u.Host,
		apiKey:   apiKey,
		unpinned: &http.Client{Timeout: fetchTimeout},
	}, nil
}

// HostRoot is the upstream's scheme://host[:port], with no API path.
func (c *Client) HostRoot() string { return c.hostRoot }

// Host is the domain whose SPKI the keyset must pin.
func (c *Client) Host() string { return c.host }

// PinSPKI installs the verified channel binding. Every later fetch, and the
// inference transport handed to the provider, refuses a leaf that does not
// present it.
func (c *Client) PinSPKI(spkiHex string) {
	pinned := &http.Client{
		Timeout:   fetchTimeout,
		Transport: pinnedTransport(spkiHex, c.roots),
	}
	c.mu.Lock()
	c.spki, c.pinned = spkiHex, pinned
	c.mu.Unlock()
}

// PinnedSPKI returns the currently pinned SPKI hash, or "" if none.
//
// It exists so Gate.Run can restore the previous pin when a later step fails:
// the catalog gate has to read /v1/models THROUGH the new pin (or the model list
// is whatever answers that hostname), so the pin must be installed before the
// last check runs, and a failed run must not leave it behind.
func (c *Client) PinnedSPKI() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.spki
}

// PinnedTransport returns a RoundTripper enforcing the current pin, for the
// LLM provider's own http.Client.
//
// Returns nil before a pin exists. A caller MUST treat nil as "do not send
// traffic yet" rather than falling back to the default transport — the
// fallback is the whole attack.
//
// IT IS LIVE, NOT A SNAPSHOT, and that is the difference between a rotation
// being handled and being an outage the lease calls healthy. It used to return
// c.pinned.Transport by value; main.go copies that into the provider's
// http.Client exactly once at boot, so a later PinSPKI rebound the verifier's
// own fetches and left the provider holding the old transport. The direction is
// closed rather than open — a rotated gateway key fails the handshake — but the
// outcome is a total inference outage that every other signal reports as fine:
// refreshes pass against the new keyset, Evidence() keeps publishing,
// handleReserve keeps issuing tickets, and each request fails with a TLS error
// the provider classifies as transient and normalizes to provider_overloaded.
func (c *Client) PinnedTransport() http.RoundTripper {
	c.mu.RLock()
	pinned := c.pinned
	c.mu.RUnlock()
	if pinned == nil {
		return nil
	}
	return &livePinnedTransport{c: c}
}

// livePinnedTransport resolves the client's CURRENT pin on every round trip, so
// a re-pin during a refresh reaches the inference path rather than only the
// verifier's own fetches.
type livePinnedTransport struct{ c *Client }

func (t *livePinnedTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	t.c.mu.RLock()
	pinned := t.c.pinned
	t.c.mu.RUnlock()
	if pinned == nil || pinned.Transport == nil {
		// Reachable only if a pin were ever cleared. Refusing is the same
		// rule as the nil return above: no pin means no traffic, never a
		// fall back to the default transport.
		return nil, fmt.Errorf("%w: no channel pin is installed, so this request has no "+
			"verified enclave to reach", ErrSPKIMismatch)
	}
	return pinned.Transport.RoundTrip(r)
}

// pinnedTransport builds a transport whose TLS handshake refuses any leaf
// whose SPKI hash is not want.
//
// VerifyPeerCertificate runs IN ADDITION to normal chain validation —
// InsecureSkipVerify stays false — so this narrows trust to one key rather
// than replacing the web PKI with it. A pin that turned off chain validation
// would trade a CA compromise for a pin-staleness outage and call it an
// upgrade.
func pinnedTransport(want string, roots *x509.CertPool) http.RoundTripper {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    roots,
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return ErrSPKIMismatch
			}
			leaf, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("%w: leaf did not parse: %v", ErrSPKIMismatch, err)
			}
			got := SPKIDigest(leaf)
			if got != want {
				return fmt.Errorf("%w: leaf presents %s, keyset pins %s", ErrSPKIMismatch, got, want)
			}
			return nil
		},
	}
	return t
}

// SPKIDigest is sha256 over the certificate's SubjectPublicKeyInfo, hex.
//
// The SPKI and not the whole certificate, because the pin must survive a
// routine certificate renewal that keeps the key — otherwise every ACME
// renewal at the gateway would look like an attack, and the pin would be
// switched off within a month.
func SPKIDigest(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// LiveSPKI dials the gateway and reports the SPKI its leaf presents.
//
// Used once, to check the live channel against the attested keyset before the
// pin is installed. It dials rather than reusing a pooled connection so the
// answer is about a handshake this call observed.
func (c *Client) LiveSPKI(ctx context.Context) (string, error) {
	// c.roots is honoured here, same as on the pinned transport. It is nil in
	// production (the system pool), and a probe that ignored it could not be
	// exercised against a test CA at all — which is how the pin-ordering
	// property in Gate.Run went untested.
	d := &tls.Dialer{Config: &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: c.host,
		RootCAs:    c.roots,
	}}
	addr := c.host
	if u, err := url.Parse(c.baseURL); err == nil && u.Port() != "" {
		addr = u.Host
	} else {
		addr += ":443"
	}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		// A CERTIFICATE FAILURE IS NOT AN OUTAGE, and the lease branches on
		// exactly that distinction. tls.Dialer folds "could not reach the host"
		// and "the host presented a certificate that does not validate" into one
		// error; the first reached no verdict and must keep the lease, while the
		// second is evidence about the peer and must revoke. Classifying both as
		// unreachable made the sharper finding survivable.
		var certErr *tls.CertificateVerificationError
		if errors.As(err, &certErr) {
			return "", fmt.Errorf("upstreamattest: %s presented a certificate that does not "+
				"validate: %w", addr, err)
		}
		return "", fmt.Errorf("%w: dial %s: %v", ErrUpstreamUnreachable, addr, err)
	}
	defer conn.Close() //nolint:errcheck // read-only probe
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return "", errors.New("upstreamattest: handshake presented no certificate")
	}
	return SPKIDigest(state.PeerCertificates[0]), nil
}

// FetchAttestation retrieves the gateway's report, bound to nonce.
//
// The nonce is OURS and freshly generated per appraisal. A report fetched
// without one, or with one the caller did not choose, proves the enclave
// existed at some point rather than that it is answering now — and a replayed
// recording is exactly what an operator who has since repointed the
// deployment would serve.
func (c *Client) FetchAttestation(ctx context.Context, nonceHex string) (*AttestationReport, error) {
	q := url.Values{"nonce": []string{nonceHex}}
	var rep AttestationReport
	if err := c.getJSON(ctx, PathAttestation+"?"+q.Encode(), false, &rep); err != nil {
		return nil, err
	}
	if rep.APIVersion != APIVersion {
		return nil, fmt.Errorf("upstreamattest: gateway speaks api_version %q, this build implements %q",
			rep.APIVersion, APIVersion)
	}
	return &rep, nil
}

// FetchReceipt retrieves one per-request receipt.
//
// AUTHENTICATED, unlike every other fetch here: §7.6 binds a receipt to the
// credential that made the request. Sent without the key the gateway answers
// `unauthorized`; sent with the wrong one it answers `not_found`, which is
// deliberately indistinguishable from an expired id — so a silent auth
// mistake presents as "the receipt has already aged out" on every request.
func (c *Client) FetchReceipt(ctx context.Context, id string) (*Receipt, error) {
	var r Receipt
	if err := c.getJSON(ctx, PathReceipts+url.PathEscape(id), true, &r); err != nil {
		return nil, err
	}
	if r.APIVersion != APIVersion {
		return nil, fmt.Errorf("upstreamattest: receipt api_version %q, want %q", r.APIVersion, APIVersion)
	}
	return &r, nil
}

// FetchModels retrieves the gateway's catalog, for the provider gate.
func (c *Client) FetchModels(ctx context.Context) (*ModelList, error) {
	var m ModelList
	if err := c.getJSON(ctx, PathModels, false, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// getJSON reads one ACI document. authenticated is per-endpoint and NOT a
// convenience default: see the field comment on Client.apiKey.
func (c *Client) getJSON(ctx context.Context, path string, authenticated bool, out any) error {
	return c.getJSONURL(ctx, c.baseURL+path, path, authenticated, out)
}

// getJSONURL is getJSON for a full URL on the same host; path names the
// document in errors.
func (c *Client) getJSONURL(ctx context.Context, fullURL, path string, authenticated bool, out any) error {
	c.mu.RLock()
	hc := c.pinned
	c.mu.RUnlock()
	if hc == nil {
		hc = c.unpinned
	}
	return c.getJSONWith(ctx, hc, fullURL, path, authenticated, out)
}

// getJSONUnpinned reads a document over the unpinned client even when a pin
// exists. Only for a document that authenticates itself and names the key the
// next pin will hold: see FetchTinfoilAttestation.
func (c *Client) getJSONUnpinned(ctx context.Context, fullURL, path string, out any) error {
	return c.getJSONWith(ctx, c.unpinned, fullURL, path, false, out)
}

func (c *Client) getJSONWith(ctx context.Context, hc *http.Client, fullURL, path string, authenticated bool, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return fmt.Errorf("upstreamattest: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// THE ATTESTATION REPORT AND THE CATALOG GO OUT WITHOUT A
	// CREDENTIAL, ON PURPOSE. Both are public (§4, §5), and that is
	// load-bearing: a payer must be able to re-run the appraisal half of
	// this themselves. Sending a key would let a gateway serve us one
	// document and them another with nothing able to notice, and it
	// would quietly make the tier's central claim unverifiable from
	// outside.
	//
	// The receipt is the exception the spec forces (§7.6) — see
	// FetchReceipt.
	if authenticated && c.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.apiKey)
	}

	resp, err := hc.Do(req)
	if err != nil {
		// A PIN FAILURE IS NOT AN OUTAGE, and it arrives here looking
		// exactly like one: VerifyPeerCertificate's refusal surfaces as
		// a transport error from Do. Blanket-classifying transport
		// errors as unreachable would file the sharpest finding this
		// package can make — the attested key is not the key that
		// answered — as a network blip the lease rides out.
		if errors.Is(err, ErrSPKIMismatch) {
			return fmt.Errorf("upstreamattest: GET %s: %w", path, err)
		}
		return fmt.Errorf("%w: GET %s: %v", ErrUpstreamUnreachable, path, err)
	}
	defer resp.Body.Close() //nolint:errcheck // response body, read fully below

	// One byte PAST the cap, so an oversized body fails as itself.
	// Reading exactly maxBody truncates instead, and the truncation
	// surfaces as "unexpected end of JSON input" — a different diagnosis
	// entirely.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return fmt.Errorf("upstreamattest: read %s: %w", path, err)
	}
	if len(body) > maxBody {
		return fmt.Errorf("upstreamattest: %s body exceeds %d bytes", path, maxBody)
	}
	if resp.StatusCode != http.StatusOK {
		// 5xx is the gateway having a bad minute; 4xx is the gateway
		// answering, and answering that the document we admitted it
		// under is not there. Except 408 and 429, which say only that
		// it would not answer now: a gateway relaying a document per
		// replica rate-limits a refresh's burst, and a rate limit is no
		// evidence against what it relays.
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
			return fmt.Errorf("%w: GET %s: status %d", ErrUpstreamUnreachable, path, resp.StatusCode)
		}
		return fmt.Errorf("upstreamattest: GET %s: status %d", path, resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("upstreamattest: decode %s: %w", path, err)
	}
	return nil
}
