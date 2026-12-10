/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// Verdict is one completed appraisal of an upstream enclave.
//
// Every field a caller publishes comes from here, so that the thing verified
// and the thing advertised cannot drift. In particular CarveOuts is produced
// by the same call that produced the pass — a caller cannot report one
// without the other.
type Verdict struct {
	// KeysetDigest is what the quote's report_data committed to,
	// "sha256:<hex>". RECOMPUTED, never read off the document.
	KeysetDigest string

	// SPKI is the pinned channel binding, hex.
	SPKI string

	// ReceiptSigningKeys are the keys receipts may be signed under,
	// keyed by key_id, hex-encoded ed25519 public keys.
	ReceiptSigningKeys map[string]string

	// NotAfter is the keyset's own expiry — the ceiling on any lease
	// built from this verdict.
	NotAfter time.Time

	// Measurements are the named runtime events recovered from the
	// RTMR3 REPLAY, never from a self-reported field.
	Measurements map[string]string

	// CarveOuts are the policy rules this appraisal downgraded rather
	// than enforced, in the "<rule>:<detail>" form SPEC § 3e pins —
	// attest.Exemption.WireTag, never its String, which is operator prose
	// a verifier cannot match.
	//
	// A pass with a non-empty CarveOuts is a weaker statement than a
	// pass without one, and the type gives a caller no way to see the
	// first without the second.
	CarveOuts []string

	// HPKEKey is the key a Tinfoil replica's prompts are sealed to (EHBP),
	// read from the crypto_material its report_data commits to. Set only by
	// AppraiseTinfoilReplica.
	HPKEKey *ehbp.PublicKey

	// Enclaves are the model enclaves a tinfoil-gateway/v1 appraisal
	// admitted, sorted by model then host. Set only by TinfoilGatewayGate,
	// whose KeysetDigest is derived from them.
	Enclaves []GatewayEnclave

	// RepoCommit and ImageDigest are recorded for redeploy detection.
	// ImageDigest is empty on every Phala deployment measured.
	RepoCommit  string
	ImageDigest string

	// AppID, ComposeHash and OSImageHash identify the deployment. A
	// change in any of them is a REDEPLOY, which must re-appraise
	// rather than re-verify — see Lease.
	AppID       string
	ComposeHash string
	OSImageHash string

	VerifiedAt time.Time
}

// Policy is everything an appraisal is judged against.
type Policy struct {
	// TrustedOSImages is the allowlist of dstack guest images. EMPTY
	// REFUSES EVERYTHING, which is the correct fail-closed direction: a
	// verifier with no reference does not verify, it does not wave
	// things through.
	TrustedOSImages []string

	// TrustedBootChains are the boot measurements each trusted image must
	// show. Nil means attest.TrustedDstackBootChains(); the check always
	// runs, so an image with no measured row is refused.
	TrustedBootChains []attest.BootChain

	// Compose is the content policy for the upstream's measured
	// compose. Build it from config so the concession rides our own
	// measured document — see config.TEEUpstreamAttestationConfig.
	// Its KeyProviderIDs also judge the replay's key-provider event,
	// and an empty list refuses every upstream.
	Compose attest.ComposePolicy

	// RequireUpstreamProviders restricts which of the gateway's own
	// upstreams may serve our declared models.
	RequireUpstreamProviders []string

	// VerifyChain verifies the quote to Intel's root. Separate from
	// this package because it needs a PCCS and a vendor library; nil
	// DISABLES the check, and a caller passing nil is asserting the
	// chain was established elsewhere.
	//
	// IT TAKES A CONTEXT, and the reason is not symmetry. It is the only
	// step in an appraisal that makes outbound requests to a third party
	// (Intel's PCS), so without one no caller's deadline or cancellation
	// reaches it: the boot budget could not bound it, the refresher's
	// per-cycle timeout could not bound it, and SIGTERM could not abort
	// it — leaving a shutdown blocked on an Intel fetch.
	VerifyChain func(ctx context.Context, quote []byte) error
}

// Nonce returns 32 random bytes, hex.
func Nonce() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("upstreamattest: nonce: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

// Appraise runs the full boot-time check over one attestation report.
//
// ORDER IS THE SAFETY PROPERTY, as it is in attest.VerifyAppCompose. Each
// step below is only meaningful because the ones above it passed:
//
//  1. keyset digest — recomputed from the raw bytes
//  2. report_data — the hardware's blind signature over (digest, OUR nonce)
//  3. quote is TDX, from the quote's own bytes
//  4. Intel chain, if the caller supplied a verifier, then refuse a debug TD
//  5. event-log replay to the quote's RTMR3
//  6. os-image-hash, read OFF THE REPLAY, against the allowlist, then the
//     boot chain (MRTD, RTMR0-2) against that image's measured row, then
//     the replay's storage-encrypted and key-provider records
//  7. compose-hash gate, then the content policy
//
// Step 2 is the one carrying the guarantee. Without it, 3–7 prove only that
// SOME software in SOME enclave produced a well-formed document — they say
// nothing about whether the keys we are about to pin belong to it.
func Appraise(ctx context.Context, rep *AttestationReport, nonceHex string, pol Policy, now time.Time) (*Verdict, error) {
	// 1. The keyset digest, over the bytes as received.
	canon, err := attest.JCSCanonicalize(rep.Attestation.WorkloadKeyset)
	if err != nil {
		// Wraps ErrJCSUnsupported when the document is outside the
		// supported subset. That is "cannot verify", NOT "does not
		// match" — the two lead to opposite conclusions about the peer,
		// so the error is passed through rather than flattened.
		return nil, fmt.Errorf("upstreamattest: canonicalize keyset: %w", err)
	}
	sum := sha256.Sum256(canon)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if digest != rep.WorkloadKeysetDigest {
		return nil, fmt.Errorf("upstreamattest: keyset digest %s, gateway claims %s",
			digest, rep.WorkloadKeysetDigest)
	}

	quote, err := hex.DecodeString(strings.TrimPrefix(rep.Attestation.Evidence.Quote, "0x"))
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: quote is not hex: %w", err)
	}

	// 2. report_data commits to (keyset digest, our nonce, purpose).
	//
	// attest.SplitReportData is not used: it parses our §3e layout (key
	// binding, then aux binding). On RedPill's ?version=2 quotes the upper
	// half is their nonce, so since 9.9 SplitReportData succeeds and
	// returns it as AuxBinding with no error. Read the raw field with
	// attest.QuoteReportData.
	rd, ok := attest.QuoteReportData(quote)
	if !ok {
		return nil, errors.New("upstreamattest: quote too short to carry report_data")
	}
	wantRD, err := statementDigest(digest, nonceHex)
	if err != nil {
		return nil, err
	}
	if !equalConst(rd[:32], wantRD) {
		return nil, fmt.Errorf("upstreamattest: report_data does not commit to this keyset "+
			"and our nonce (quote has %x, want %x)", rd[:32], wantRD)
	}

	// 3. Platform from the quote's bytes, never from a self-reported
	//    field — otherwise tee_type becomes a vendor-chain selector the
	//    gateway controls.
	if tt, ok := attest.QuoteTEEType(quote); !ok || tt != attest.TEETypeTDX {
		return nil, fmt.Errorf("upstreamattest: quote is not TDX (tee_type %#x)", tt)
	}

	// 4. Intel chain.
	if pol.VerifyChain != nil {
		if err := pol.VerifyChain(ctx, quote); err != nil {
			return nil, fmt.Errorf("upstreamattest: vendor chain: %w", err)
		}
	}

	// 4b. A debug TD lets its host write the memory that extends RTMR3.
	if err := attest.VerifyNotDebug(quote); err != nil {
		return nil, fmt.Errorf("upstreamattest: %w", err)
	}

	// 5. Replay. Everything below reads measurements from THIS map.
	measurements, err := attest.VerifyEventLog(rep.Attestation.Evidence.EventLog, quote)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: event log does not replay to the quote: %w", err)
	}

	// 6. OS image, off the replay.
	osImage := measurements[attest.EventOSImageHash]
	if osImage == "" {
		return nil, errors.New("upstreamattest: the replay recovered no os-image-hash")
	}
	if !containsFold(pol.TrustedOSImages, osImage) {
		return nil, fmt.Errorf("upstreamattest: os-image-hash %s is not a trusted dstack "+
			"guest image", osImage)
	}
	// 6a. The boot registers, which say whether the kernel that wrote the
	//     os-image-hash above was that image's own.
	chains := pol.TrustedBootChains
	if chains == nil {
		chains = attest.TrustedDstackBootChains()
	}
	if err := attest.VerifyBootChain(quote, osImage, chains); err != nil {
		return nil, fmt.Errorf("upstreamattest: %w", err)
	}
	// 6b. The data disk, which a gateway on dstack 0.6 records. The host
	//     chooses it on the kernel command line, which only 6a's RTMR2
	//     holds on images that record nothing.
	if err := attest.VerifyStorageEncrypted(measurements); err != nil {
		return nil, fmt.Errorf("upstreamattest: %w", err)
	}
	// 6c. The KMS the guest took its keys from. The compose policy's
	//     KeyProviderIDs check below sees only a document that names one;
	//     the replay's key-provider event is the record of the KMS that
	//     actually served the keys. An empty list refuses, as an empty
	//     TrustedOSImages does: attest.VerifyKeyProvider would fall back to
	//     Phala's list, but an upstream policy names its own KMS, so an
	//     empty one is a policy built wrong.
	if len(pol.Compose.KeyProviderIDs) == 0 {
		return nil, fmt.Errorf("upstreamattest: %w (the policy names no KMS)", attest.ErrKeyProviderUntrusted)
	}
	if err := attest.VerifyKeyProvider(measurements, pol.Compose.KeyProviderIDs); err != nil {
		return nil, fmt.Errorf("upstreamattest: %w", err)
	}

	// 7. Compose: hash gate first, then content. VerifyUpstreamAppCompose
	//    rather than VerifyAppCompose, because this document is not ours
	//    and the policy may carry a root-shell exemption — which comes
	//    back as `exemptions` the caller has to receive.
	var carveOuts []string
	appCompose := rep.Attestation.Evidence.AppCompose
	if appCompose == "" {
		return nil, errors.New("upstreamattest: no app_compose preimage to appraise")
	}
	_, exemptions, err := attest.VerifyUpstreamAppCompose(appCompose, measurements, pol.Compose)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: app_compose: %w", err)
	}
	for _, e := range exemptions {
		// WireTag, not String: this list is published and SPEC § 3e says a
		// verifier reads it. The operator-facing prose is logged separately
		// at the boot gate.
		carveOuts = append(carveOuts, e.WireTag())
	}

	ks, err := rep.Attestation.Keyset()
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: decode keyset: %w", err)
	}
	if ks.NotAfter <= 0 {
		return nil, errors.New("upstreamattest: keyset carries no not_after, so no lease can be bounded by it")
	}
	notAfter := time.Unix(ks.NotAfter, 0).UTC()
	if !notAfter.After(now) {
		return nil, fmt.Errorf("upstreamattest: keyset expired at %s — the gateway no longer "+
			"claims these keys, even though the quote still verifies", notAfter)
	}

	// The TLS pin is deliberately NOT resolved here. Appraise says "this
	// enclave runs code we appraised"; binding it to a live connection
	// needs the network and is BindChannel's job. Folding the two would
	// let a caller believe an offline appraisal had established a
	// channel it never touched.

	signing := make(map[string]string, len(ks.ReceiptSigningKeys))
	for _, e := range ks.ReceiptSigningKeys {
		if !strings.EqualFold(e.Algo, "ed25519") {
			// Refused rather than skipped: a key we cannot check is
			// a key receipts could be signed under that we would
			// then treat as unsigned.
			return nil, fmt.Errorf("upstreamattest: receipt signing key %q uses algo %q, "+
				"which this build cannot verify", e.KeyID, e.Algo)
		}
		signing[e.KeyID] = e.PublicKey
	}
	if len(signing) == 0 {
		return nil, errors.New("upstreamattest: keyset declares no receipt signing key, " +
			"so no per-request evidence could ever be checked")
	}

	return &Verdict{
		KeysetDigest:       digest,
		ReceiptSigningKeys: signing,
		NotAfter:           notAfter,
		Measurements:       measurements,
		CarveOuts:          carveOuts,
		RepoCommit:         rep.Attestation.SourceProvenance.RepoCommit,
		ImageDigest:        rep.Attestation.SourceProvenance.ImageDigest,
		AppID:              measurements[attest.EventAppID],
		ComposeHash:        measurements[attest.EventComposeHash],
		OSImageHash:        osImage,
		VerifiedAt:         now.UTC(),
	}, nil
}

// BindChannel checks the live TLS key against the attested keyset and records
// the pin on the verdict.
//
// Separate from Appraise because it needs the network, and because the
// distinction is real: Appraise says "this enclave is running code we
// appraised", BindChannel says "the connection I am about to send a prompt
// over ends in that enclave". Neither implies the other.
func (v *Verdict) BindChannel(ks WorkloadKeyset, domain, liveSPKI string) error {
	pinned, ok := ks.TLSKeyFor(domain)
	if !ok {
		return fmt.Errorf("upstreamattest: the attested keyset binds no TLS key for %q "+
			"(it names %s) — so nothing connects this enclave to that connection",
			domain, strings.Join(domainsOf(ks), ", "))
	}
	if !strings.EqualFold(pinned.SPKISHA256, liveSPKI) {
		return fmt.Errorf("%w: %s presents %s, the attested keyset pins %s",
			ErrSPKIMismatch, domain, liveSPKI, pinned.SPKISHA256)
	}
	v.SPKI = strings.ToLower(pinned.SPKISHA256)
	return nil
}

// CheckModelProviders refuses any declared model the gateway may route to an
// upstream outside the allowed set.
//
// A model MISSING from the catalog is refused too. The alternative reading —
// "not listed, so not routed there" — is exactly backwards: an unlisted model
// is one whose routing we cannot see, and a gate that passes on absent
// evidence is not a gate.
func CheckModelProviders(list *ModelList, declared []string, allowed []string) error {
	if len(allowed) == 0 {
		return errors.New("upstreamattest: no allowed upstream providers configured")
	}
	byID := make(map[string]ModelEntry, len(list.Data))
	for _, m := range list.Data {
		byID[m.ID] = m
	}
	for _, id := range declared {
		m, ok := byID[id]
		if !ok {
			return fmt.Errorf("upstreamattest: model %q is not in the gateway's catalog, "+
				"so which upstream would serve it cannot be established", id)
		}
		if len(m.Providers) == 0 {
			return fmt.Errorf("upstreamattest: model %q names no upstream provider", id)
		}
		for _, p := range m.Providers {
			if !containsFold(allowed, p) {
				return fmt.Errorf("upstreamattest: model %q may be routed to upstream %q, "+
					"which is not in require_upstream_providers (%s) — verifying the "+
					"gateway's enclave does not establish who runs the weights",
					id, p, strings.Join(allowed, ", "))
			}
		}
	}
	return nil
}

// statementDigest is sha256(JCS({keyset_digest, nonce, purpose})).
func statementDigest(keysetDigest, nonceHex string) ([]byte, error) {
	raw, err := json.Marshal(map[string]string{
		"keyset_digest": keysetDigest,
		"nonce":         nonceHex,
		"purpose":       ReportDataPurpose,
	})
	if err != nil {
		return nil, err
	}
	canon, err := attest.JCSCanonicalize(raw)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: canonicalize statement: %w", err)
	}
	sum := sha256.Sum256(canon)
	return sum[:], nil
}

func domainsOf(ks WorkloadKeyset) []string {
	out := make([]string, 0, len(ks.TLSPublicKeys))
	for _, k := range ks.TLSPublicKeys {
		out = append(out, k.Domain)
	}
	return out
}

func containsFold(hay []string, want string) bool {
	return slices.ContainsFunc(hay, func(s string) bool {
		return strings.EqualFold(strings.TrimSpace(s), strings.TrimSpace(want))
	})
}

// equalConst compares in constant time. Not because a timing leak on a public
// digest matters, but because every other comparison of attested bytes in
// this tree does, and an exception invites the next one to be somewhere it
// does matter.
func equalConst(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}
