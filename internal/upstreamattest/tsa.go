/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"time"

	"github.com/digitorus/pkcs7"
	"github.com/digitorus/timestamp"
)

// RFC 3161 timestamps from Sigstore's timestamp authority. A registry
// statement carries two: one over its DSSE signature, which dates the
// signing and so is the time its ten-minute certificate is checked at, and
// one inside the statement over the statement itself, which is the approval
// time freshness is judged by.
//
// digitorus/timestamp parses the response and checks the CMS signature under
// the certificate the token embeds. It checks no chain, so the signer is held
// here to the pinned TSA certificate and its root.

// sigstoreTSAPolicy is the TSA policy Sigstore's authority issues under.
var sigstoreTSAPolicy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 2}

// maxTimestampSize bounds a token before it reaches the ASN.1 parser.
const maxTimestampSize = 64 << 10

// verifyRFC3161 checks a DER TimeStampResp over input and returns the time it
// states.
func verifyRFC3161(trust *registryTrust, resp, input []byte) (time.Time, error) {
	if len(resp) == 0 || len(resp) > maxTimestampSize {
		return time.Time{}, errors.New("registry: timestamp response size out of bounds")
	}
	ts, err := timestamp.ParseResponse(resp)
	if err != nil {
		return time.Time{}, fmt.Errorf("registry: timestamp: %w", err)
	}
	imprint := sha256.Sum256(input)
	if ts.HashAlgorithm != crypto.SHA256 || !bytes.Equal(ts.HashedMessage, imprint[:]) {
		return time.Time{}, errors.New("registry: timestamp is over other bytes")
	}
	if !ts.Policy.Equal(sigstoreTSAPolicy) {
		return time.Time{}, fmt.Errorf("registry: timestamp policy %s, want %s", ts.Policy, sigstoreTSAPolicy)
	}

	// The CMS signature again, now with the chain: digitorus verified it
	// only under whatever certificate the token embeds. A token with none
	// is checked under the pinned one.
	p7, err := pkcs7.Parse(ts.RawToken)
	if err != nil {
		return time.Time{}, fmt.Errorf("registry: timestamp token: %w", err)
	}
	if len(p7.Certificates) == 0 {
		p7.Certificates = []*x509.Certificate{trust.tsaLeaf}
	}
	signer := p7.GetOnlySigner()
	if signer == nil || !signer.Equal(trust.tsaLeaf) {
		return time.Time{}, errors.New("registry: timestamp is not signed by the pinned Sigstore TSA")
	}
	if err := p7.VerifyWithOpts(x509.VerifyOptions{
		Roots:       trust.tsaRoots,
		CurrentTime: ts.Time,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping},
	}); err != nil {
		return time.Time{}, fmt.Errorf("registry: timestamp signature: %w", err)
	}
	if ts.Time.Before(trust.tsaValidFrom) {
		return time.Time{}, errors.New("registry: timestamp predates the TSA's trusted period")
	}
	return ts.Time, nil
}
