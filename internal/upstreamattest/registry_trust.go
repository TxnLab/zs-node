/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// The trust material Tinfoil's config-registry collateral is checked against,
// beside the Fulcio and Rekor v1 material in sigstore.go.
//
// THE REGISTRY ROOT IS A KEY, NOT A CERTIFICATE. A registry document carries
// its issuer certificate, a self-signed wrapper Tinfoil re-mints around the
// root key, so the wrapper's dates and names carry no trust; only the key is
// pinned. It is the key tinfoil-go v0.18.1 pins in
// verify/internal/endorsement/signing_keys.go, and the same key signs the
// artifact-freshness approvals directly.
//
// Pinned for the reason sigstore.go gives: a rotation fails every appraisal
// CLOSED, as a refusal, and TestRegistryPinnedTrust names the fingerprints so
// one is a reviewable diff. Values from tinfoil-go v0.18.1's trusted_root.json
// and signing_keys.go, 2026-12-10.
const (
	tinfoilRegistryRootKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcadRPBdmNf1LPWYcY9AZ2Crrqxsy
nqzLE7k3kahjPxIM42bgZbze0GnT/EmGqe1w6So5AhmXci8By8Azt8gAhw==
-----END PUBLIC KEY-----`

	// rekorV2KeyPEM is the public-good Rekor v2 shard log2025-1. Its
	// checkpoints are signed notes, and the bundle's logId is the note key
	// hash, so both are derived from this key and the origin below.
	rekorV2KeyPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAt8rlp1knGwjfbcXAYPYAkn0XiLz1x8O4t0YkEhie244=
-----END PUBLIC KEY-----`

	// rekorV2Origin is the shard's checkpoint origin and note signer name.
	// Pinned whole, unlike v1's tree-id suffix: a v2 shard is a new log
	// with a new key, so a new origin needs a new key here anyway.
	rekorV2Origin = "log2025-1.rekor.sigstore.dev"

	// The Sigstore timestamp authority's signing certificate and its root.
	sigstoreTSALeafPEM = `-----BEGIN CERTIFICATE-----
MIICEDCCAZagAwIBAgIUOhNULwyQYe68wUMvy4qOiyojiwwwCgYIKoZIzj0EAwMw
OTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Et
c2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNaMC4xFTAT
BgNVBAoTDHNpZ3N0b3JlLmRldjEVMBMGA1UEAxMMc2lnc3RvcmUtdHNhMHYwEAYH
KoZIzj0CAQYFK4EEACIDYgAE4ra2Z8hKNig2T9kFjCAToGG30jky+WQv3BzL+mKv
h1SKNR/UwuwsfNCg4sryoYAd8E6isovVA3M4aoNdm9QDi50Z8nTEyvqgfDPtTIwX
ItfiW/AFf1V7uwkbkAoj0xxco2owaDAOBgNVHQ8BAf8EBAMCB4AwHQYDVR0OBBYE
FIn9eUOHz9BlRsMCRscsc1t9tOsDMB8GA1UdIwQYMBaAFJjsAe9/u1H/1JUeb4qI
mFMHic6/MBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMAoGCCqGSM49BAMDA2gAMGUC
MDtpsV/6KaO0qyF/UMsX2aSUXKQFdoGTptQGc0ftq1csulHPGG6dsmyMNd3JB+G3
EQIxAOajvBcjpJmKb4Nv+2Taoj8Uc5+b6ih6FXCCKraSqupe07zqswMcXJTe1cEx
vHvvlw==
-----END CERTIFICATE-----`

	sigstoreTSARootPEM = `-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUV7f0GLDOoEzIh8LXSW80OJiUp14wCgYIKoZIzj0EAwMw
OTEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MSAwHgYDVQQDExdzaWdzdG9yZS10c2Et
c2VsZnNpZ25lZDAeFw0yNTA0MDgwNjU5NDNaFw0zNTA0MDYwNjU5NDNaMDkxFTAT
BgNVBAoTDHNpZ3N0b3JlLmRldjEgMB4GA1UEAxMXc2lnc3RvcmUtdHNhLXNlbGZz
aWduZWQwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAQUQNtfRT/ou3YATa6wB/kKTe70
cfJwyRIBovMnt8RcJph/COE82uyS6FmppLLL1VBPGcPfpQPYJNXzWwi8icwhKQ6W
/Qe2h3oebBb2FHpwNJDqo+TMaC/tdfkv/ElJB72jRTBDMA4GA1UdDwEB/wQEAwIB
BjASBgNVHRMBAf8ECDAGAQH/AgEAMB0GA1UdDgQWBBSY7AHvf7tR/9SVHm+KiJhT
B4nOvzAKBggqhkjOPQQDAwNpADBmAjEAwGEGrfGZR1cen1R8/DTVMI943LssZmJR
tDp/i7SfGHmGRP6gRbuj9vOK3b67Z0QQAjEAuT2H673LQEaHTcyQSZrkp4mX7Wwk
mF+sVbkYY5mXN+RMH13KUEHHOqASaemYWK/E
-----END CERTIFICATE-----`
)

// sigstoreTSAValidFrom is when trusted_root.json starts trusting this TSA. A
// timestamp from before it was signed by a key the trust root did not yet
// vouch for.
var sigstoreTSAValidFrom = time.Date(2025, 7, 4, 0, 0, 0, 0, time.UTC)

// registryTrust is what registry collateral is checked against.
type registryTrust struct {
	// root is the config-registry root key; rootHint is its tinfoil-go key
	// hint, base64(sha256(PKIX)), which a bundle names it by.
	root     *ecdsa.PublicKey
	rootDER  []byte
	rootHint string

	rekorKey   ed25519.PublicKey
	rekorKeyID []byte // the note key hash; a bundle's logId.keyId

	tsaLeaf  *x509.Certificate
	tsaRoots *x509.CertPool
	// tsaValidFrom is sigstoreTSAValidFrom; a field so a test can move it
	// past a real token, which is the only way to reach that refusal.
	tsaValidFrom time.Time

	// approvalSkew is how far a config's approval may follow its signature
	// (registryCertClockSkew), a field for the same reason: no real
	// document has its approval after its signature.
	approvalSkew time.Duration

	// sigstore is the Fulcio and Rekor v1 material the runtime, platform
	// and container statements are signed under.
	sigstore *sigstoreTrust
}

var publicRegistryTrust = mustRegistryTrust()

func mustRegistryTrust() *registryTrust {
	t, err := newRegistryTrust(tinfoilRegistryRootKeyPEM, rekorV2KeyPEM, rekorV2Origin, sigstoreTSALeafPEM, sigstoreTSARootPEM, publicGoodSigstore)
	if err != nil {
		panic(err)
	}
	return t
}

func newRegistryTrust(rootPEM, rekorPEM, rekorOrigin, tsaLeafPEM, tsaRootPEM string, sig *sigstoreTrust) (*registryTrust, error) {
	blk, _ := pem.Decode([]byte(rootPEM))
	if blk == nil {
		return nil, errors.New("registry root: no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("registry root: %w", err)
	}
	root, ok := pub.(*ecdsa.PublicKey)
	if !ok || root.Curve != elliptic.P256() {
		return nil, fmt.Errorf("registry root is %T, want ECDSA P-256", pub)
	}
	hint, err := registryKeyHint(root)
	if err != nil {
		return nil, err
	}

	rblk, _ := pem.Decode([]byte(rekorPEM))
	if rblk == nil {
		return nil, errors.New("rekor v2 key: no PEM block")
	}
	rpub, err := x509.ParsePKIXPublicKey(rblk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rekor v2 key: %w", err)
	}
	rk, ok := rpub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("rekor v2 key is %T, want Ed25519", rpub)
	}

	leaf, err := parsePEMCert(tsaLeafPEM)
	if err != nil {
		return nil, fmt.Errorf("tsa leaf: %w", err)
	}
	tsaRoot, err := parsePEMCert(tsaRootPEM)
	if err != nil {
		return nil, fmt.Errorf("tsa root: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(tsaRoot)

	return &registryTrust{
		root:         root,
		rootDER:      blk.Bytes,
		rootHint:     hint,
		rekorKey:     rk,
		rekorKeyID:   noteKeyHash(rekorOrigin, rk),
		tsaLeaf:      leaf,
		tsaRoots:     roots,
		tsaValidFrom: sigstoreTSAValidFrom,
		approvalSkew: registryCertClockSkew,
		sigstore:     sig,
	}, nil
}

// registryKeyHint is how tinfoil-go names a P-256 key: base64(sha256(PKIX)).
func registryKeyHint(k *ecdsa.PublicKey) (string, error) {
	if k == nil || k.Curve != elliptic.P256() {
		return "", errors.New("registry: key is not ECDSA P-256")
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(der)
	return base64.StdEncoding.EncodeToString(sum[:]), nil
}

// noteKeyHash is a signed note's key hash for an Ed25519 key,
// sha256(name ‖ "\n" ‖ 0x01 ‖ key): its first four bytes prefix every
// signature line, and Rekor v2 uses the whole hash as the log id.
func noteKeyHash(name string, k ed25519.PublicKey) []byte {
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{'\n', 0x01})
	h.Write(k)
	return h.Sum(nil)
}
