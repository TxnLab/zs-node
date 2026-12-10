/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Rekor v2 (rekor-tiles), the log the registry's statements are entered in.
// What differs from v1, and why each check is here:
//   - The entry is hashedrekord 0.0.2: the log holds the signed digest, the
//     signature and the verifier, not the payload. So the entry must name the
//     digest of THIS envelope's signed bytes, its signature and its key.
//   - There is no signed entry timestamp and no integrated time. A v2 entry
//     says only "this was logged"; when, if anything, comes from an RFC 3161
//     timestamp (tsa.go).
//   - The checkpoint is a signed note under an Ed25519 key. Witness
//     cosignatures ride along and are not needed: the log's own signature is
//     what commits to the root.

// rekorV2Body is a hashedrekord 0.0.2 entry, the bytes the log hashed.
type rekorV2Body struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		HashedRekordV002 struct {
			Data struct {
				Algorithm string `json:"algorithm"`
				Digest    []byte `json:"digest"`
			} `json:"data"`
			Signature struct {
				Content  []byte `json:"content"`
				Verifier struct {
					KeyDetails      string `json:"keyDetails"`
					X509Certificate *struct {
						RawBytes []byte `json:"rawBytes"`
					} `json:"x509Certificate"`
					PublicKey *struct {
						RawBytes []byte `json:"rawBytes"`
					} `json:"publicKey"`
				} `json:"verifier"`
			} `json:"signature"`
		} `json:"hashedRekordV002"`
	} `json:"spec"`
}

// rekorV2Verifier is the key the entry must name: a certificate's DER or a
// bare key's PKIX DER, never both.
type rekorV2Verifier struct {
	certDER []byte
	keyDER  []byte
}

// verifyRekorV2Entries requires one of the bundle's entries to be from the
// pinned v2 log and to log digest (sha256 of the DSSE pre-authentication
// encoding), sig and v. An entry from another log is skipped, as in v1; one
// from the pinned log that does not verify refuses.
func verifyRekorV2Entries(trust *registryTrust, entries []sigstoreTlogEntry, digest, sig []byte, v rekorV2Verifier) error {
	if len(entries) == 0 || len(entries) > 8 {
		return fmt.Errorf("registry: bundle carries %d log entries", len(entries))
	}
	for i := range entries {
		e := &entries[i]
		if !bytes.Equal(e.LogID.KeyID, trust.rekorKeyID) {
			continue
		}
		return verifyRekorV2Entry(trust, e, digest, sig, v)
	}
	return errors.New("registry: no entry from the pinned Rekor v2 log")
}

func verifyRekorV2Entry(trust *registryTrust, e *sigstoreTlogEntry, digest, sig []byte, v rekorV2Verifier) error {
	if e.KindVersion.Kind != "hashedrekord" || e.KindVersion.Version != "0.0.2" {
		return fmt.Errorf("registry: log entry is %s/%s, want hashedrekord/0.0.2", e.KindVersion.Kind, e.KindVersion.Version)
	}
	// A v2 log signs no entry timestamp. One present is a v1 entry
	// mislabelled, or a bundle built to be read as one.
	if len(e.InclusionPromise.SignedEntryTimestamp) != 0 || (e.IntegratedTime != "" && e.IntegratedTime != "0") {
		return errors.New("registry: Rekor v2 entry carries a v1 inclusion promise")
	}

	var body rekorV2Body
	if err := json.Unmarshal(e.CanonicalizedBody, &body); err != nil {
		return fmt.Errorf("registry: decode log entry: %w", err)
	}
	if body.Kind != "hashedrekord" || body.APIVersion != "0.0.2" {
		return fmt.Errorf("registry: log entry body is %s/%s", body.Kind, body.APIVersion)
	}
	hr := body.Spec.HashedRekordV002
	if hr.Data.Algorithm != "SHA2_256" || !bytes.Equal(hr.Data.Digest, digest) {
		return errors.New("registry: log entry is for another statement")
	}
	if !bytes.Equal(hr.Signature.Content, sig) {
		return errors.New("registry: log entry is for another signature")
	}
	ver := hr.Signature.Verifier
	if ver.KeyDetails != "PKIX_ECDSA_P256_SHA_256" {
		return fmt.Errorf("registry: log entry key is %q", ver.KeyDetails)
	}
	switch {
	case v.certDER != nil:
		if ver.X509Certificate == nil || ver.PublicKey != nil || !bytes.Equal(ver.X509Certificate.RawBytes, v.certDER) {
			return errors.New("registry: log entry is for another certificate")
		}
	case v.keyDER != nil:
		if ver.PublicKey == nil || ver.X509Certificate != nil || !bytes.Equal(ver.PublicKey.RawBytes, v.keyDER) {
			return errors.New("registry: log entry is for another key")
		}
	default:
		return errors.New("registry: no verifier to hold the log entry to")
	}

	// In v2 the proof's index is the entry's own.
	index, err := strconv.ParseInt(e.InclusionProof.LogIndex, 10, 64)
	if err != nil {
		return fmt.Errorf("registry: proof index %q: %w", e.InclusionProof.LogIndex, err)
	}
	if e.LogIndex != e.InclusionProof.LogIndex {
		return errors.New("registry: entry and proof name different indexes")
	}
	size, err := strconv.ParseInt(e.InclusionProof.TreeSize, 10, 64)
	if err != nil {
		return fmt.Errorf("registry: tree size %q: %w", e.InclusionProof.TreeSize, err)
	}
	if err := verifyMerkleInclusion(index, size, rfc6962LeafHash(e.CanonicalizedBody), e.InclusionProof.Hashes, e.InclusionProof.RootHash); err != nil {
		return err
	}
	cpSize, cpRoot, err := verifyRekorV2Checkpoint(trust, e.InclusionProof.Checkpoint.Envelope)
	if err != nil {
		return err
	}
	if cpSize != size || !bytes.Equal(cpRoot, e.InclusionProof.RootHash) {
		return errors.New("registry: checkpoint does not commit to the proof's root")
	}
	return nil
}

// verifyRekorV2Checkpoint checks a signed note from the pinned v2 log: the
// origin is the log's name, and a signature line under that name carries the
// key hash prefix and an Ed25519 signature over the note text.
func verifyRekorV2Checkpoint(trust *registryTrust, envelope string) (int64, []byte, error) {
	text, sigs, ok := strings.Cut(envelope, "\n\n")
	if !ok {
		return 0, nil, errors.New("registry: checkpoint has no signature block")
	}
	signed := []byte(text + "\n")
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return 0, nil, errors.New("registry: checkpoint has fewer than three lines")
	}
	if lines[0] != rekorV2Origin {
		return 0, nil, fmt.Errorf("registry: checkpoint origin %q is not %q", lines[0], rekorV2Origin)
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		return 0, nil, fmt.Errorf("registry: checkpoint size %q: %w", lines[1], err)
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != 32 {
		return 0, nil, errors.New("registry: checkpoint root is not a sha256")
	}
	for line := range strings.SplitSeq(sigs, "\n") {
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			continue
		}
		name, b64, ok := strings.Cut(rest, " ")
		if !ok || name != rekorV2Origin {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) != 4+ed25519.SignatureSize || !bytes.Equal(raw[:4], trust.rekorKeyID[:4]) {
			continue
		}
		if ed25519.Verify(trust.rekorKey, signed, raw[4:]) {
			return size, root, nil
		}
	}
	return 0, nil, errors.New("registry: checkpoint is not signed by the pinned Rekor v2 key")
}
