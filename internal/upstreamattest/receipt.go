/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"
)

// ACI/1 response headers (§5.2). They are unauthenticated hints — only the
// attested keyset and the signed receipt bind anything — so they are used to
// decide what to FETCH, never as evidence.
const (
	// ReceiptHeader names the receipt for this response. Present on
	// inference responses and on §7.5 refusals; guaranteed present
	// because the node pins the §5.3 constraint, which bars the early
	// commit that would otherwise omit it on a stream.
	ReceiptHeader = "X-Receipt-Id"

	// KeysetDigestHeader carries the serving keyset digest on every
	// response, including errors. A value other than the leased one is
	// the cheapest possible redeploy signal — it arrives on traffic the
	// node is already sending, ahead of any scheduled refresh.
	KeysetDigestHeader = "X-ACI-Keyset-Digest"
)

// ACI/1 refusal codes the gateway returns when a §5.3 constraint could not be
// met (§10). Both carry a receipt id, so the refusal itself is auditable.
const (
	CodeUpstreamVerificationFailed = "upstream_verification_failed"
	CodeSessionNotAccepted         = "session_not_accepted"
)

// ErrReceiptUnverified is the sentinel for every receipt failure.
//
// ONE sentinel for the whole family on purpose. A caller's only correct
// reaction to any of them is the same — stop trusting this upstream — and
// giving them separate types invites a switch that handles some and falls
// through on others.
var ErrReceiptUnverified = errors.New("upstreamattest: receipt did not verify")

// VerifyReceipt checks a per-request receipt against a verdict's keyset and
// binds it to the exact response bytes the node received.
//
// WHY THIS EXISTS AT ALL, given the boot gate already appraised the gateway:
// the gateway's routing table is mutable at runtime (PUT /v1/admin/upstreams,
// behind a token in its own measured allowed_envs). A one-time attestation is
// stale the moment an admin repoints, so the boot appraisal establishes WHO
// the gateway is and only the receipt establishes WHERE a given prompt went.
// Per-request verification is mandatory here, not defence in depth.
//
// responseBody is the response exactly as it came off the wire. Checking it
// against `response.returned` (ACI/1 §7.4) is what makes this receipt about
// THIS response — without it, a gateway hands back any well-formed receipt it
// has and every other check here passes.
func VerifyReceipt(r *Receipt, v *Verdict, wantModel string, responseBody []byte) error {
	if err := verifyReceiptCore(r, v, wantModel); err != nil {
		return err
	}

	ev, ok := r.event(EventResponseReturned)
	if !ok {
		return fmt.Errorf("%w: no %s event, so the receipt is not bound to any response",
			ErrReceiptUnverified, EventResponseReturned)
	}
	want := "sha256:" + hex.EncodeToString(sha256Sum(responseBody))
	if !strings.EqualFold(ev.BodyHash, want) {
		return fmt.Errorf("%w: %s records %s, the response we received hashes to %s — "+
			"this receipt describes a different response",
			ErrReceiptUnverified, EventResponseReturned, ev.BodyHash, want)
	}
	return nil
}

// VerifyReceiptUnbound is VerifyReceipt without the response binding, for a
// caller that does not hold the response bytes.
//
// IT IS A WEAKER CHECK AND THE NAME SAYS SO. §7.4 defines the hash for a
// stream as the raw in-order bytes including framing, so binding a streamed
// response means retaining the whole upstream stream — which the node's SSE
// pump does not do. What survives here is everything else: the signature, the
// keyset, `required`, the session and the model. What is lost is the one
// statement that ties the receipt to the response the payer actually got, so
// a gateway could answer with a verified receipt belonging to some other
// request of ours.
//
// A separate function rather than a nil argument, so every weakened call site
// is visible in the source instead of being reachable by forgetting.
func VerifyReceiptUnbound(r *Receipt, v *Verdict, wantModel string) error {
	return verifyReceiptCore(r, v, wantModel)
}

func verifyReceiptCore(r *Receipt, v *Verdict, wantModel string) error {
	if r.WorkloadKeysetDigest != v.KeysetDigest {
		return fmt.Errorf("%w: signed under keyset %s, we appraised %s — the gateway "+
			"redeployed or this receipt is another deployment's",
			ErrReceiptUnverified, r.WorkloadKeysetDigest, v.KeysetDigest)
	}

	pubHex, ok := v.ReceiptSigningKeys[r.KeyID]
	if !ok {
		return fmt.Errorf("%w: key_id %q is not in the appraised keyset", ErrReceiptUnverified, r.KeyID)
	}
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: keyset key %q is not a %d-byte ed25519 key",
			ErrReceiptUnverified, r.KeyID, ed25519.PublicKeySize)
	}
	sig, err := hex.DecodeString(strings.TrimPrefix(r.Signature, "0x"))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: signature is not %d hex bytes", ErrReceiptUnverified, ed25519.SignatureSize)
	}

	signed, err := receiptSigningBytes(r)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrReceiptUnverified, err)
	}
	if !ed25519.Verify(pub, signed, sig) {
		return fmt.Errorf("%w: ed25519 verification failed under key %q", ErrReceiptUnverified, r.KeyID)
	}

	// A SIGNATURE-VALID RECEIPT IS NOT A SUCCESSFUL VERIFICATION. The
	// gateway signs its own record of what happened, including records
	// of failure — so checking the signature and stopping accepts a
	// correctly-signed "I could not verify the upstream".
	ev, ok := r.UpstreamVerified()
	if !ok {
		return fmt.Errorf("%w: no %s event, so the receipt records no upstream check at all",
			ErrReceiptUnverified, EventUpstreamVerified)
	}
	if ev.Result != ResultVerified {
		return fmt.Errorf("%w: upstream verification result %q", ErrReceiptUnverified, ev.Result)
	}
	if !ev.Required {
		// `required:false` means the gateway would have served the
		// request even had verification failed. The result says it
		// happened to pass this time; the flag says nothing was
		// gating. Under a tier sold as "checkable", a check that was
		// not enforced is not a check.
		return fmt.Errorf("%w: upstream verification was not REQUIRED for this request, "+
			"so a failure would have been served anyway", ErrReceiptUnverified)
	}
	if ev.SessionID == "" {
		return fmt.Errorf("%w: verified event names no session, so which enclave served "+
			"the prompt is unrecorded", ErrReceiptUnverified)
	}

	// THE STRICT COMPARISON GOES ON THE RECEIPT'S `model`, NOT ON THE
	// EVENT'S `model_id`, and the reason is that they are different
	// fields. §7.3 defines `model` as the id the CLIENT asked for, so it
	// is our own string echoed back and an exact match is free of false
	// positives. §7.5 defines `model_id` as the UPSTREAM model served,
	// which an aggregator is free to re-namespace — comparing our id to
	// it would refuse honest routing, and no capture exists that would
	// tell us which remaps are legitimate.
	//
	// What is left unchecked, stated plainly: a measured-code gateway
	// substituting a cheaper upstream model while echoing ours. That is
	// the class the whole tier already assumes away, and the session
	// document behind session_id is where it would be caught.
	if wantModel != "" && !strings.EqualFold(r.Model, wantModel) {
		return fmt.Errorf("%w: the receipt records a request for %q, we asked for %q",
			ErrReceiptUnverified, r.Model, wantModel)
	}
	if ev.ModelID == "" {
		return fmt.Errorf("%w: verified event names no model", ErrReceiptUnverified)
	}
	return nil
}

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

// receiptSigningBytes is JCS(receipt with the `signature` member REMOVED).
//
// REMOVED, not emptied. `{"signature":""}` and a document with no
// `signature` member canonicalize differently, so emptying it produces a
// well-formed digest over the wrong preimage — every signature then fails
// and the gateway looks like it is lying.
//
// It re-decodes the raw document rather than re-marshalling the Receipt
// struct, for the reason Attestation.WorkloadKeyset is raw: any field this
// build does not model would be dropped by a round trip, and the gateway
// signed the fields it sent.
func receiptSigningBytes(r *Receipt) ([]byte, error) {
	if len(r.raw) == 0 {
		return nil, errors.New("receipt was not decoded from raw bytes, so its signing " +
			"preimage cannot be reconstructed")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.raw, &m); err != nil {
		return nil, fmt.Errorf("re-decode receipt: %w", err)
	}
	if _, ok := m["signature"]; !ok {
		return nil, errors.New("receipt carries no signature member to remove")
	}
	delete(m, "signature")
	stripped, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	canon, err := attest.JCSCanonicalize(stripped)
	if err != nil {
		return nil, fmt.Errorf("canonicalize receipt: %w", err)
	}
	return canon, nil
}
