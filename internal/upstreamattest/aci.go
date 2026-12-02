/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package upstreamattest verifies the enclave a node forwards plaintext TO,
// under tee.dataflow=attested_passthrough.
//
// It implements ACI/1 (Attested Confidential Inference), specified in
// Dstack-TEE/private-ai-gateway `spec/aci.md` and served by Phala. Named for
// the protocol rather than the vendor: Phala runs one deployment under four
// hostnames, and the arithmetic is the same for anyone else who speaks it.
// Section references in this package (§5.3, §7.4, …) are to that spec.
//
// WHAT THIS PACKAGE ESTABLISHES, and it is narrower than "the upstream is
// safe": that the party terminating TLS at a named base_url is running code
// whose measurement we appraised, and that the gateway routed each request to
// an upstream IT verified. It does NOT establish which weights were loaded
// (ACI/1 carries a model_weights_provenance claim and Phala reports it
// `unknown` on every session, measured 2026-09-24), nor that the CC GPU
// attested is bound to the CPU TEE that answered — their own claim text says
// so verbatim. Both gaps belong in whatever copy this feeds.
//
// THE PIECE THAT IS EASY TO MISS: the gateway's routing table is mutable at
// runtime behind an admin token in its own measured allowed_envs. A one-time
// attestation is therefore stale the moment an admin repoints, which is why a
// boot-time appraisal is necessary and NOT sufficient — see receipt.go.
package upstreamattest

import (
	"encoding/json"
)

// APIVersion is the only api_version this package accepts. ACI/1 documents
// carry it on every response; a different value means a protocol we have not
// appraised, and must fail rather than be parsed optimistically.
const APIVersion = "aci/1"

// ReportDataPurpose is the domain separator inside the attestation statement
// the quote's report_data commits to. It is part of the binding, not
// decoration: without it a digest over {keyset_digest, nonce} could be
// replayed from any other protocol that happened to hash the same two fields.
const ReportDataPurpose = "aci.report_data.v1"

// Paths, relative to the gateway's OpenAI API root (the same base_url the
// node posts completions to — version segment included).
const (
	PathAttestation = "/aci/attestation"
	PathReceipts    = "/aci/receipts/"
	PathSessions    = "/aci/sessions/"
	PathModels      = "/models"
)

// AttestationReport is GET {base}/aci/attestation?nonce=<hex>.
//
// Measured shape, 2026-09-24 against inference.phala.com (~51 KB).
type AttestationReport struct {
	APIVersion string `json:"api_version"`

	// WorkloadKeysetDigest is what report_data commits to, rendered
	// "sha256:<hex>". A verifier recomputes it rather than reading it —
	// the field is here so a mismatch can be reported against what the
	// gateway CLAIMED, which is a more useful error than a bare
	// disagreement.
	WorkloadKeysetDigest string `json:"workload_keyset_digest"`

	Attestation Attestation `json:"attestation"`

	ServiceCapabilities struct {
		SupportedE2EEVersions []string `json:"supported_e2ee_versions"`
		Serving               string   `json:"serving"`
	} `json:"service_capabilities"`
}

// Attestation is the report's evidence half.
type Attestation struct {
	TEEType string `json:"tee_type"`

	// WorkloadKeyset is held as RAW JSON and hashed as received.
	//
	// THIS MUST NOT BE DECODED AND RE-ENCODED. The digest is over
	// JCS(these exact bytes); round-tripping through a struct drops
	// any field this build does not model, and a keyset carrying a key
	// role we have not heard of would then hash to a value the gateway
	// never committed to — reported as a mismatch, which reads as a
	// lying gateway. Same discipline as Intel's tcb_info and as
	// app_compose.
	WorkloadKeyset json.RawMessage `json:"workload_keyset"`

	ReportData       string           `json:"report_data"`
	SourceProvenance SourceProvenance `json:"source_provenance"`
	Evidence         Evidence         `json:"evidence"`
}

// WorkloadKeyset is the DECODED view, used only for the fields a verifier
// acts on. The bytes that get hashed are Attestation.WorkloadKeyset.
type WorkloadKeyset struct {
	// NotAfter bounds the whole chain: quote → keyset digest → keyset →
	// TLS pin and receipt-signing key. Past it the gateway no longer
	// claims these keys, so a verifier must refuse even when the quote
	// and the Intel chain still verify.
	NotAfter int64 `json:"not_after"`

	ReceiptSigningKeys []KeyEntry `json:"receipt_signing_keys"`
	E2EEPublicKeys     []KeyEntry `json:"e2ee_public_keys"`
	TLSPublicKeys      []TLSKey   `json:"tls_public_keys"`
}

// KeyEntry is one named key in the keyset.
type KeyEntry struct {
	KeyID     string `json:"key_id"`
	Algo      string `json:"algo"`
	PublicKey string `json:"public_key"` // hex
}

// TLSKey binds a serving domain to the SPKI hash of the certificate that
// domain must present. This is the channel binding — it is what connects
// "some enclave produced this quote" to "the TLS session I am about to send a
// prompt over terminates in that enclave".
type TLSKey struct {
	Domain     string `json:"domain"`
	SPKISHA256 string `json:"spki_sha256"` // hex
}

// SourceProvenance names the code the deployment was built from.
//
// ImageDigest is EMPTY on Phala's gateway (measured): their launcher builds
// from source at boot. That caps what `repo_commit` establishes — the
// measurement covers a recipe rather than a binary, and nobody outside can get
// from the commit to the measurement without reproducing the build bit for
// bit. Recorded, not enforced; enforcing it would refuse the only ACI
// deployment that exists.
type SourceProvenance struct {
	RepoURL         string `json:"repo_url"`
	RepoCommit      string `json:"repo_commit"`
	ImageDigest     string `json:"image_digest"`
	ImageProvenance string `json:"image_provenance"`
}

// Evidence is the hardware half: the quote and the documents that must replay
// to it.
type Evidence struct {
	Quote           string `json:"quote"`             // hex TDX v4
	QuoteReportData string `json:"quote_report_data"` // hex, informational
	EventLog        string `json:"event_log"`         // raw JSON array
	VMConfig        string `json:"vm_config"`         // raw JSON object
	AppCompose      string `json:"app_compose"`       // raw JSON, the compose-hash PREIMAGE

	KeyCustody struct {
		Provider string `json:"provider"`
	} `json:"key_custody"`

	// DownstreamTLSBinding appeared after the 2026-09-02 assessment and
	// is NOT used as the channel binding — TLSPublicKeys is, because
	// that is what the keyset digest (and therefore report_data, and
	// therefore the hardware signature) actually covers. This field is
	// outside the keyset and so commits to nothing.
	DownstreamTLSBinding TLSKey `json:"downstream_tls_binding"`
}

// Keyset decodes the keyset for field access. The raw bytes remain the thing
// that gets hashed.
func (a Attestation) Keyset() (WorkloadKeyset, error) {
	var ks WorkloadKeyset
	err := json.Unmarshal(a.WorkloadKeyset, &ks)
	return ks, err
}

// ReceiptSigningKey returns the hex public key for keyID.
func (k WorkloadKeyset) ReceiptSigningKey(keyID string) (KeyEntry, bool) {
	for _, e := range k.ReceiptSigningKeys {
		if e.KeyID == keyID {
			return e, true
		}
	}
	return KeyEntry{}, false
}

// TLSKeyFor returns the pinned SPKI hash for an exact domain match.
//
// EXACT, never a wildcard or a suffix. A keyset entry scoped to a domain we
// did not ask about binds a different service, and accepting a wildcard would
// let one entry authorize every host the gateway operator controls.
func (k WorkloadKeyset) TLSKeyFor(domain string) (TLSKey, bool) {
	for _, e := range k.TLSPublicKeys {
		if e.Domain == domain {
			return e, true
		}
	}
	return TLSKey{}, false
}

// ---------------------------------------------------------------------------
// Receipts
// ---------------------------------------------------------------------------

// Receipt is GET {base}/aci/receipts/{id}, the per-request artifact naming
// which upstream served a prompt.
//
// THIS IS THE ARTIFACT THE TIER RESTS ON, and it is the non-durable one:
// receipts are held in memory with a TTL and there is no transparency log, so
// verification has to happen in the dispatch path rather than in a later
// audit.
type Receipt struct {
	APIVersion           string `json:"api_version"`
	ReceiptID            string `json:"receipt_id"`
	ChatID               string `json:"chat_id"`
	Endpoint             string `json:"endpoint"`
	Method               string `json:"method"`
	Model                string `json:"model"`
	ServedAt             int64  `json:"served_at"`
	KeyID                string `json:"key_id"`
	WorkloadKeysetDigest string `json:"workload_keyset_digest"`

	EventLog []ReceiptEvent `json:"event_log"`

	// Signature is ed25519 over JCS(this document with `signature`
	// REMOVED) — not with it emptied. See VerifyReceipt.
	Signature string `json:"signature"`

	// raw is the document exactly as received.
	//
	// Kept because the signature covers the bytes the gateway sent, and
	// this struct models only the fields we act on. Reconstructing the
	// preimage by re-marshalling the struct would silently drop any
	// member a later ACI revision adds — and every signature would then
	// fail, which reads as a lying gateway rather than as a stale
	// client.
	raw []byte
}

// UnmarshalJSON decodes a receipt while retaining its original bytes.
func (r *Receipt) UnmarshalJSON(b []byte) error {
	// Alias so the decode below does not re-enter this method.
	type alias Receipt
	var a alias
	if err := json.Unmarshal(b, &a); err != nil {
		return err
	}
	*r = Receipt(a)
	r.raw = append([]byte(nil), b...)
	return nil
}

// Raw is the receipt exactly as received, for callers reconstructing the
// signing preimage.
func (r *Receipt) Raw() []byte { return r.raw }

// ReceiptEvent is one entry of a receipt's event log.
type ReceiptEvent struct {
	Type string `json:"type"`

	// BodyHash is present on the request/response events.
	BodyHash string `json:"body_hash,omitempty"`

	// Present on the "upstream.verified" event only.
	Result    string `json:"result,omitempty"`
	Required  bool   `json:"required,omitempty"`
	ModelID   string `json:"model_id,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

// Receipt event types this package acts on (ACI/1 §7.4).
const (
	EventUpstreamVerified = "upstream.verified"
	EventResponseReturned = "response.returned"
	ResultVerified        = "verified"
)

// UpstreamVerified returns the upstream.verified event.
func (r Receipt) UpstreamVerified() (ReceiptEvent, bool) {
	return r.event(EventUpstreamVerified)
}

// event returns the FIRST occurrence of a type.
//
// First, not last. The gateway emits one of each; a second would be an
// attempt to have a later, friendlier verdict win a lookup, and keeping the
// first means an appended event cannot displace the recorded one. Same rule
// as attest.RuntimeMeasurements, for the same reason. §7.4 permits unknown
// event types and additional verification attempts, so a duplicate is
// reachable without the document being malformed.
func (r Receipt) event(typ string) (ReceiptEvent, bool) {
	for _, e := range r.EventLog {
		if e.Type == typ {
			return e, true
		}
	}
	return ReceiptEvent{}, false
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

// ModelList is GET {base}/models. Only the fields the provider gate reads.
type ModelList struct {
	Data []ModelEntry `json:"data"`
}

// ModelEntry carries the field this package exists to check.
type ModelEntry struct {
	ID string `json:"id"`

	// Providers names the gateway's own upstreams that may serve this
	// model. THE GATEWAY IS A ROUTER — measured 2026-09-24, of 269 live
	// sessions on inference.phala.com, 126 went to Chutes, ~125 to
	// Phala's own GPU CVMs, 16 to NEAR AI and 1 to Tinfoil. Verifying
	// the gateway's enclave says which code read the prompt first, not
	// which vendor ran the model.
	Providers []string `json:"providers"`
}
