/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// A minimal verifier for the one Sigstore shape Tinfoil publishes: a v0.3
// bundle holding a DSSE envelope over an in-toto statement, signed by a Fulcio
// certificate issued to a GitHub Actions workflow, and logged in Rekor v1.
//
// WHY NOT sigstore-go. Its module graph raises this binary's AWS, GCP and Azure
// SDKs, gRPC and otel by minimum-version selection, one of them to an
// unreleased pseudo-version, and those SDKs back keystore's cloud-secret
// loading in the attested image. What it would verify here is four things,
// each below.
//
// WHY THE TRUST MATERIAL IS PINNED rather than fetched over TUF: the TUF
// client is the dependency being avoided, and a root fetched at boot from a
// URL is one more party whose answer decides the verdict. The values are the
// public-good instance's current ones (trusted_root.json, 2026-11-29). Sigstore
// rotating either one fails every appraisal CLOSED, as a refusal, which is the
// direction that costs availability and never trust. sigstorePinnedTrust's
// test names the fingerprints so a rotation is a one-line, reviewable diff.

// sigstoreBundleMediaType is the only bundle version accepted. v0.1 and v0.2
// carry the same material under other shapes, and Tinfoil publishes v0.3.
const sigstoreBundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// The DSSE payload type and in-toto statement type the statements use.
const (
	dssePayloadTypeInToto = "application/vnd.in-toto+json"
	inTotoStatementV1     = "https://in-toto.io/Statement/v1"
)

// githubActionsIssuer is the OIDC issuer Fulcio records for a GitHub Actions
// workflow identity.
const githubActionsIssuer = "https://token.actions.githubusercontent.com"

// Fulcio's certificate extensions for the OIDC issuer. .1.8 is the current,
// DER-encoded form; .1.1 is the deprecated raw-string form Fulcio still writes.
// Either one naming another issuer refuses.
var (
	oidFulcioIssuerV1 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
	oidFulcioIssuerV2 = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}

	oidFulcioRunnerEnvironment = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 11}
	oidFulcioSourceRepoURI     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 12}
	oidFulcioSourceRepoDigest  = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 13}
	oidFulcioSourceRepoRef     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 14}
	oidFulcioSourceRepoID      = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 15}
	oidFulcioSourceRepoOwnerID = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 17}
)

// rekorOriginPrefix is the checkpoint origin's fixed part. The suffix is the
// active shard's tree id, which changes when Rekor shards, so pinning it would
// turn a routine shard into an outage. The signing key is what is pinned.
const rekorOriginPrefix = "rekor.sigstore.dev - "

// The public-good Fulcio chain that issues today's certificates (valid from
// 2022-04-13), and the Rekor v1 log key (keyId c0d23d6a…). From
// trusted_root.json on 2026-11-29.
const (
	fulcioIntermediatePEM = `-----BEGIN CERTIFICATE-----
MIICGjCCAaGgAwIBAgIUALnViVfnU0brJasmRkHrn/UnfaQwCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MjA0MTMyMDA2MTVaFw0zMTEwMDUxMzU2NThaMDcxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjEeMBwGA1UEAxMVc2lnc3RvcmUtaW50ZXJtZWRpYXRlMHYwEAYHKoZIzj0C
AQYFK4EEACIDYgAE8RVS/ysH+NOvuDZyPIZtilgUF9NlarYpAd9HP1vBBH1U5CV7
7LSS7s0ZiH4nE7Hv7ptS6LvvR/STk798LVgMzLlJ4HeIfF3tHSaexLcYpSASr1kS
0N/RgBJz/9jWCiXno3sweTAOBgNVHQ8BAf8EBAMCAQYwEwYDVR0lBAwwCgYIKwYB
BQUHAwMwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU39Ppz1YkEZb5qNjp
KFWixi4YZD8wHwYDVR0jBBgwFoAUWMAeX5FFpWapesyQoZMi0CrFxfowCgYIKoZI
zj0EAwMDZwAwZAIwPCsQK4DYiZYDPIaDi5HFKnfxXx6ASSVmERfsynYBiX2X6SJR
nZU84/9DZdnFvvxmAjBOt6QpBlc4J/0DxvkTCqpclvziL6BCCPnjdlIB3Pu3BxsP
mygUY7Ii2zbdCdliiow=
-----END CERTIFICATE-----`

	fulcioRootPEM = `-----BEGIN CERTIFICATE-----
MIIB9zCCAXygAwIBAgIUALZNAPFdxHPwjeDloDwyYChAO/4wCgYIKoZIzj0EAwMw
KjEVMBMGA1UEChMMc2lnc3RvcmUuZGV2MREwDwYDVQQDEwhzaWdzdG9yZTAeFw0y
MTEwMDcxMzU2NTlaFw0zMTEwMDUxMzU2NThaMCoxFTATBgNVBAoTDHNpZ3N0b3Jl
LmRldjERMA8GA1UEAxMIc2lnc3RvcmUwdjAQBgcqhkjOPQIBBgUrgQQAIgNiAAT7
XeFT4rb3PQGwS4IajtLk3/OlnpgangaBclYpsYBr5i+4ynB07ceb3LP0OIOZdxex
X69c5iVuyJRQ+Hz05yi+UF3uBWAlHpiS5sh0+H2GHE7SXrk1EC5m1Tr19L9gg92j
YzBhMA4GA1UdDwEB/wQEAwIBBjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBRY
wB5fkUWlZql6zJChkyLQKsXF+jAfBgNVHSMEGDAWgBRYwB5fkUWlZql6zJChkyLQ
KsXF+jAKBggqhkjOPQQDAwNpADBmAjEAj1nHeXZp+13NWBNa+EDsDP8G1WWg1tCM
WP/WHPqpaVo0jhsweNFZgSs0eE7wYI4qAjEA2WB9ot98sIkoF3vZYdd3/VtWB5b9
TNMea7Ix/stJ5TfcLLeABLE4BNJOsQ4vnBHJ
-----END CERTIFICATE-----`

	rekorPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2G2Y+2tabdTV5BcGiBIx0a9fAFwr
kBbmLSGtks4L3qX6yYY0zufBnhC8Ur/iy55GhWP/9A/bY2LhC30M9+RYtw==
-----END PUBLIC KEY-----`
)

// sigstoreTrust is the material a statement is checked against.
type sigstoreTrust struct {
	roots         *x509.CertPool
	intermediates *x509.CertPool
	rekorKey      *ecdsa.PublicKey
	// rekorKeyID is sha256 of the key's PKIX encoding: the bundle's
	// logId.keyId, and (its first four bytes) the checkpoint's key hint.
	rekorKeyID []byte
}

// publicGoodSigstore is parsed once at package init, so a corrupt constant
// fails every test in the package rather than the first appraisal in
// production.
var publicGoodSigstore = mustSigstoreTrust(fulcioRootPEM, fulcioIntermediatePEM, rekorPublicKeyPEM)

func mustSigstoreTrust(rootPEM, intermediatePEM, rekorPEM string) *sigstoreTrust {
	t, err := newSigstoreTrust(rootPEM, intermediatePEM, rekorPEM)
	if err != nil {
		panic(err)
	}
	return t
}

func newSigstoreTrust(rootPEM, intermediatePEM, rekorPEM string) (*sigstoreTrust, error) {
	root, err := parsePEMCert(rootPEM)
	if err != nil {
		return nil, fmt.Errorf("fulcio root: %w", err)
	}
	inter, err := parsePEMCert(intermediatePEM)
	if err != nil {
		return nil, fmt.Errorf("fulcio intermediate: %w", err)
	}
	blk, _ := pem.Decode([]byte(rekorPEM))
	if blk == nil {
		return nil, errors.New("rekor key: no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rekor key: %w", err)
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("rekor key is %T, want ECDSA", pub)
	}
	id := sha256.Sum256(blk.Bytes)
	t := &sigstoreTrust{
		roots:         x509.NewCertPool(),
		intermediates: x509.NewCertPool(),
		rekorKey:      ec,
		rekorKeyID:    id[:],
	}
	t.roots.AddCert(root)
	t.intermediates.AddCert(inter)
	return t, nil
}

func parsePEMCert(s string) (*x509.Certificate, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil {
		return nil, errors.New("no PEM block")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// sigstoreBundle is the subset of a v0.3 bundle this verifier reads. Integers
// arrive as strings because the bundle is protobuf JSON, which encodes int64
// that way.
type sigstoreBundle struct {
	MediaType            string `json:"mediaType"`
	VerificationMaterial struct {
		Certificate struct {
			RawBytes []byte `json:"rawBytes"`
		} `json:"certificate"`
		// PublicKey and TimestampVerificationData appear only on the
		// registry's bundles (registry.go): a bare-key signature names
		// its key by hint, and a certified one carries a TSA timestamp
		// in place of v1's signed entry time.
		PublicKey struct {
			Hint string `json:"hint"`
		} `json:"publicKey"`
		TlogEntries               []sigstoreTlogEntry `json:"tlogEntries"`
		TimestampVerificationData struct {
			RFC3161Timestamps []struct {
				SignedTimestamp []byte `json:"signedTimestamp"`
			} `json:"rfc3161Timestamps"`
		} `json:"timestampVerificationData"`
	} `json:"verificationMaterial"`
	DSSEEnvelope struct {
		Payload     []byte `json:"payload"`
		PayloadType string `json:"payloadType"`
		Signatures  []struct {
			Sig   []byte `json:"sig"`
			KeyID string `json:"keyid"`
		} `json:"signatures"`
	} `json:"dsseEnvelope"`
}

type sigstoreTlogEntry struct {
	LogIndex string `json:"logIndex"`
	LogID    struct {
		KeyID []byte `json:"keyId"`
	} `json:"logId"`
	KindVersion struct {
		Kind    string `json:"kind"`
		Version string `json:"version"`
	} `json:"kindVersion"`
	IntegratedTime   string `json:"integratedTime"`
	InclusionPromise struct {
		SignedEntryTimestamp []byte `json:"signedEntryTimestamp"`
	} `json:"inclusionPromise"`
	InclusionProof struct {
		LogIndex   string   `json:"logIndex"`
		RootHash   []byte   `json:"rootHash"`
		TreeSize   string   `json:"treeSize"`
		Hashes     [][]byte `json:"hashes"`
		Checkpoint struct {
			Envelope string `json:"envelope"`
		} `json:"checkpoint"`
	} `json:"inclusionProof"`
	CanonicalizedBody []byte `json:"canonicalizedBody"`
}

// rekorDSSEBody is a Rekor dsse v0.0.1 entry: what the log actually holds.
type rekorDSSEBody struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		PayloadHash struct {
			Algorithm string `json:"algorithm"`
			Value     string `json:"value"`
		} `json:"payloadHash"`
		Signatures []struct {
			Signature []byte `json:"signature"`
			Verifier  []byte `json:"verifier"`
		} `json:"signatures"`
	} `json:"spec"`
}

// inTotoStatement is the signed payload. Predicate stays raw: each caller
// knows the predicate type it asked for.
type inTotoStatement struct {
	Type    string `json:"_type"`
	Subject []struct {
		Name   string            `json:"name"`
		Digest map[string]string `json:"digest"`
	} `json:"subject"`
	PredicateType string          `json:"predicateType"`
	Predicate     json.RawMessage `json:"predicate"`
}

// sigstoreSigner is who must have signed: a workflow in Repo, run at Tag.
type sigstoreSigner struct {
	Repo string
	Tag  string

	// The rest are optional pins, each checked when set.
	//
	// Workflow names the one workflow file that may sign. RepoID and
	// OwnerID are GitHub's numeric ids for the repository and its owner,
	// which survive a rename and do not carry over to a repository
	// re-created under a deleted one's name. Commit is the source commit
	// the run built.
	Workflow string
	RepoID   string
	OwnerID  string
	Commit   string
}

// workflowSAN matches the identity Fulcio issues to a GitHub Actions run:
// https://github.com/<repo>/.github/workflows/<file>@<ref>. Pinning the ref to
// the tag the document names is what makes "signed by this repository" mean
// "signed by this release": the same repository's workflow on any branch would
// otherwise pass.
func (s sigstoreSigner) workflowSAN() *regexp.Regexp {
	file := `[^@/]+\.ya?ml`
	if s.Workflow != "" {
		file = regexp.QuoteMeta(s.Workflow)
	}
	return regexp.MustCompile("^" + regexp.QuoteMeta("https://github.com/"+s.Repo+"/.github/workflows/") +
		file + "@" + regexp.QuoteMeta("refs/tags/"+s.Tag) + "$")
}

// verifySigstoreStatement checks a bundle and returns the in-toto statement it
// signs. digestHex is the release digest the statement's single subject must
// carry.
//
// Four things are verified, and each is necessary:
//  1. The certificate chains to Fulcio at the moment Rekor logged the entry,
//     and was issued to the named workflow at the named tag by GitHub's OIDC
//     issuer. Fulcio certificates live ten minutes, so the check runs at the
//     log's signed time, not now.
//  2. The DSSE signature over the statement verifies under that certificate.
//  3. Rekor's signed entry timestamp covers this entry, which is what makes
//     its integrated time a signed fact rather than a bundle field.
//  4. The entry is in the log: its Merkle inclusion proof reaches a root that
//     a Rekor-signed checkpoint commits to. Without this the statement could
//     be one nobody else can see.
//
// The logged entry must name the same signature, certificate and payload
// hash as the envelope. Otherwise an entry logged for one statement would
// vouch for another.
func verifySigstoreStatement(trust *sigstoreTrust, bundleJSON []byte, signer sigstoreSigner, digestHex string) (*inTotoStatement, error) {
	st, err := verifySigstoreBundle(trust, bundleJSON, signer)
	if err != nil {
		return nil, err
	}
	if err := checkStatementSubject(st, digestHex); err != nil {
		return nil, err
	}
	return st, nil
}

// verifySigstoreBundle is verifySigstoreStatement without the subject check,
// for a statement that names several artifacts and is held to one of them by
// name (checkNamedSubject).
func verifySigstoreBundle(trust *sigstoreTrust, bundleJSON []byte, signer sigstoreSigner) (*inTotoStatement, error) {
	var b sigstoreBundle
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return nil, fmt.Errorf("sigstore: decode bundle: %w", err)
	}
	if b.MediaType != sigstoreBundleMediaType {
		return nil, fmt.Errorf("sigstore: bundle media type %q, want %q", b.MediaType, sigstoreBundleMediaType)
	}
	env := b.DSSEEnvelope
	if env.PayloadType != dssePayloadTypeInToto {
		return nil, fmt.Errorf("sigstore: payload type %q, want %q", env.PayloadType, dssePayloadTypeInToto)
	}
	if len(env.Signatures) != 1 {
		return nil, fmt.Errorf("sigstore: envelope carries %d signatures, want 1", len(env.Signatures))
	}
	sig := env.Signatures[0].Sig

	leaf, err := x509.ParseCertificate(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		return nil, fmt.Errorf("sigstore: certificate: %w", err)
	}
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("sigstore: certificate key is %T, want ECDSA", leaf.PublicKey)
	}

	// 2. The envelope signature, over DSSE's pre-authentication encoding.
	pae := dssePAE(env.PayloadType, env.Payload)
	paeSum := sha256.Sum256(pae)
	if !ecdsa.VerifyASN1(pub, paeSum[:], sig) {
		return nil, errors.New("sigstore: DSSE signature does not verify under the certificate")
	}

	// 3 and 4, against the pinned log only. An entry from a log we do not
	// pin is skipped rather than refused, as sigstore-go does, but one must
	// verify.
	var signedAt time.Time
	verified := false
	for i := range b.VerificationMaterial.TlogEntries {
		e := &b.VerificationMaterial.TlogEntries[i]
		if !bytes.Equal(e.LogID.KeyID, trust.rekorKeyID) {
			continue
		}
		t, err := verifyRekorEntry(trust, e, leaf, sig, env.Payload)
		if err != nil {
			return nil, err
		}
		signedAt, verified = t, true
		break
	}
	if !verified {
		return nil, errors.New("sigstore: no entry from the pinned Rekor log")
	}

	// 1. The certificate, at the logged time.
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         trust.roots,
		Intermediates: trust.intermediates,
		CurrentTime:   signedAt,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return nil, fmt.Errorf("sigstore: certificate does not chain to Fulcio at %s: %w", signedAt.UTC().Format(time.RFC3339), err)
	}
	if err := checkWorkflowIdentity(leaf, signer); err != nil {
		return nil, err
	}

	var st inTotoStatement
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return nil, fmt.Errorf("sigstore: decode statement: %w", err)
	}
	if st.Type != inTotoStatementV1 {
		return nil, fmt.Errorf("sigstore: statement type %q, want %q", st.Type, inTotoStatementV1)
	}
	return &st, nil
}

// checkNamedSubject requires exactly one subject called name, and that it
// carry digestHex. A second subject under the same name is refused rather
// than resolved, since either could be the one meant.
func checkNamedSubject(st *inTotoStatement, name, digestHex string) error {
	found := 0
	for _, s := range st.Subject {
		if s.Name != name {
			continue
		}
		found++
		if digestHex == "" || !strings.EqualFold(s.Digest["sha256"], digestHex) {
			return fmt.Errorf("sigstore: statement's %q is not digest %q", name, digestHex)
		}
	}
	if found != 1 {
		return fmt.Errorf("sigstore: statement names %q %d times, want once", name, found)
	}
	return nil
}

// checkStatementSubject requires exactly one subject, named by the sha256 the
// caller holds. An empty digestHex is refused rather than compared, because a
// subject with no sha256 entry reads as "" too.
func checkStatementSubject(st *inTotoStatement, digestHex string) error {
	if digestHex == "" || len(st.Subject) != 1 || !strings.EqualFold(st.Subject[0].Digest["sha256"], digestHex) {
		return fmt.Errorf("sigstore: statement subject does not name digest %q", digestHex)
	}
	return nil
}

// checkWorkflowIdentity holds the certificate to the signer: exactly one SAN,
// a URI naming the repository's workflow at the tag, issued by GitHub Actions.
func checkWorkflowIdentity(leaf *x509.Certificate, signer sigstoreSigner) error {
	if signer.Repo == "" || signer.Tag == "" {
		return errors.New("sigstore: no expected signer")
	}
	if len(leaf.URIs) != 1 || len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses) != 0 {
		return errors.New("sigstore: certificate does not carry exactly one URI identity")
	}
	san := leaf.URIs[0].String()
	if !signer.workflowSAN().MatchString(san) {
		return fmt.Errorf("sigstore: signed by %q, not a workflow of %s at refs/tags/%s", san, signer.Repo, signer.Tag)
	}
	issuer := ""
	for _, ext := range leaf.Extensions {
		var v string
		switch {
		case ext.Id.Equal(oidFulcioIssuerV2):
			if rest, err := asn1.Unmarshal(ext.Value, &v); err != nil || len(rest) != 0 {
				return errors.New("sigstore: malformed OIDC issuer extension")
			}
		case ext.Id.Equal(oidFulcioIssuerV1):
			v = string(ext.Value)
		default:
			continue
		}
		if v != githubActionsIssuer {
			return fmt.Errorf("sigstore: certificate issued for OIDC issuer %q, want %q", v, githubActionsIssuer)
		}
		issuer = v
	}
	if issuer == "" {
		return errors.New("sigstore: certificate names no OIDC issuer")
	}

	// THE SAN NAMES THE WORKFLOW FILE, NOT THE REPOSITORY THAT RAN IT. For a
	// reusable workflow Fulcio's SAN is the CALLED workflow's ref, so any
	// public repository calling a workflow_call workflow of ours at a release
	// tag would get a certificate whose SAN passes the check above, over
	// inputs it controls. The source repository and ref extensions name the
	// repository whose run requested the certificate.
	for _, want := range []struct {
		oid   asn1.ObjectIdentifier
		name  string
		value string
	}{
		{oidFulcioSourceRepoURI, "source repository", "https://github.com/" + signer.Repo},
		{oidFulcioSourceRepoRef, "source repository ref", "refs/tags/" + signer.Tag},
		{oidFulcioSourceRepoDigest, "source commit", signer.Commit},
		{oidFulcioSourceRepoID, "source repository id", signer.RepoID},
		{oidFulcioSourceRepoOwnerID, "source repository owner id", signer.OwnerID},
		// The runner comes from the OIDC token, so a workflow moved onto a
		// self-hosted runner, whose host its operator controls and can
		// inject into the build on, cannot claim GitHub's.
		{oidFulcioRunnerEnvironment, "runner environment", "github-hosted"},
	} {
		if want.value == "" {
			continue // an optional pin the caller did not set
		}
		got, err := fulcioStringExtension(leaf, want.oid)
		if err != nil {
			return fmt.Errorf("sigstore: %s: %w", want.name, err)
		}
		if got != want.value {
			return fmt.Errorf("sigstore: certificate's %s is %q, want %q", want.name, got, want.value)
		}
	}
	return nil
}

// fulcioStringExtension reads one DER UTF8String extension, which must appear
// exactly once.
//
// Decoded as a RawValue because encoding/asn1 fills a Go string from ANY
// ASN.1 string type, whatever the params say ("utf8" only steers encoding).
func fulcioStringExtension(leaf *x509.Certificate, oid asn1.ObjectIdentifier) (string, error) {
	var out string
	seen := false
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		if seen {
			return "", errors.New("extension appears twice")
		}
		seen = true
		var raw asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &raw)
		if err != nil || len(rest) != 0 || raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagUTF8String ||
			raw.IsCompound || !utf8.Valid(raw.Bytes) {
			return "", errors.New("not a UTF8String")
		}
		out = string(raw.Bytes)
	}
	if !seen {
		return "", errors.New("certificate does not carry it")
	}
	return out, nil
}

// verifyRekorEntry checks one log entry and returns its signed integrated time.
func verifyRekorEntry(trust *sigstoreTrust, e *sigstoreTlogEntry, leaf *x509.Certificate, sig, payload []byte) (time.Time, error) {
	if e.KindVersion.Kind != "dsse" || e.KindVersion.Version != "0.0.1" {
		return time.Time{}, fmt.Errorf("sigstore: log entry is %s/%s, want dsse/0.0.1", e.KindVersion.Kind, e.KindVersion.Version)
	}
	logIndex, err := strconv.ParseInt(e.LogIndex, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("sigstore: log index %q: %w", e.LogIndex, err)
	}
	integrated, err := strconv.ParseInt(e.IntegratedTime, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("sigstore: integrated time %q: %w", e.IntegratedTime, err)
	}

	// The entry body must describe this envelope.
	var body rekorDSSEBody
	if err := json.Unmarshal(e.CanonicalizedBody, &body); err != nil {
		return time.Time{}, fmt.Errorf("sigstore: decode log entry: %w", err)
	}
	if body.Kind != "dsse" || body.APIVersion != "0.0.1" {
		return time.Time{}, fmt.Errorf("sigstore: log entry body is %s/%s", body.Kind, body.APIVersion)
	}
	payloadSum := sha256.Sum256(payload)
	if body.Spec.PayloadHash.Algorithm != "sha256" || !strings.EqualFold(body.Spec.PayloadHash.Value, hex.EncodeToString(payloadSum[:])) {
		return time.Time{}, errors.New("sigstore: log entry is for another payload")
	}
	if len(body.Spec.Signatures) != 1 || !bytes.Equal(body.Spec.Signatures[0].Signature, sig) {
		return time.Time{}, errors.New("sigstore: log entry is for another signature")
	}
	vblk, _ := pem.Decode(body.Spec.Signatures[0].Verifier)
	if vblk == nil || !bytes.Equal(vblk.Bytes, leaf.Raw) {
		return time.Time{}, errors.New("sigstore: log entry is for another certificate")
	}

	// 3. The signed entry timestamp: Rekor's signature over the entry and
	// the time it was integrated.
	set := rekorSETPayload(e.CanonicalizedBody, integrated, trust.rekorKeyID, logIndex)
	setSum := sha256.Sum256(set)
	if !ecdsa.VerifyASN1(trust.rekorKey, setSum[:], e.InclusionPromise.SignedEntryTimestamp) {
		return time.Time{}, errors.New("sigstore: signed entry timestamp does not verify under the Rekor key")
	}

	// 4. Inclusion. The proof's index is the shard's, not the global
	// logIndex above.
	proofIndex, err := strconv.ParseInt(e.InclusionProof.LogIndex, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("sigstore: proof index %q: %w", e.InclusionProof.LogIndex, err)
	}
	treeSize, err := strconv.ParseInt(e.InclusionProof.TreeSize, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("sigstore: tree size %q: %w", e.InclusionProof.TreeSize, err)
	}
	if err := verifyMerkleInclusion(proofIndex, treeSize, rfc6962LeafHash(e.CanonicalizedBody), e.InclusionProof.Hashes, e.InclusionProof.RootHash); err != nil {
		return time.Time{}, err
	}
	cpSize, cpRoot, err := verifyRekorCheckpoint(trust, e.InclusionProof.Checkpoint.Envelope)
	if err != nil {
		return time.Time{}, err
	}
	if cpSize != treeSize || !bytes.Equal(cpRoot, e.InclusionProof.RootHash) {
		return time.Time{}, errors.New("sigstore: checkpoint does not commit to the proof's root")
	}

	at := time.Unix(integrated, 0)
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		return time.Time{}, errors.New("sigstore: entry logged outside the certificate's validity")
	}
	return at, nil
}

// dssePAE is DSSE's pre-authentication encoding, the bytes actually signed.
func dssePAE(payloadType string, payload []byte) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	b.Write(payload)
	return b.Bytes()
}

// rekorSETPayload is the canonical JSON Rekor signs for an inclusion promise.
// Built by hand because the canonical form is fixed and tiny: keys in byte
// order, no whitespace, and values that need no escaping (standard base64,
// hex, integers).
func rekorSETPayload(body []byte, integratedTime int64, logID []byte, logIndex int64) []byte {
	return fmt.Appendf(nil, `{"body":"%s","integratedTime":%d,"logID":"%s","logIndex":%d}`,
		base64.StdEncoding.EncodeToString(body), integratedTime, hex.EncodeToString(logID), logIndex)
}

// rfc6962LeafHash and rfc6962NodeHash are the Merkle tree hashes of RFC 6962
// §2.1, which Rekor uses.
func rfc6962LeafHash(data []byte) []byte {
	h := sha256.New()
	h.Write([]byte{0})
	h.Write(data)
	return h.Sum(nil)
}

func rfc6962NodeHash(left, right []byte) []byte {
	h := sha256.New()
	h.Write([]byte{1})
	h.Write(left)
	h.Write(right)
	return h.Sum(nil)
}

// verifyMerkleInclusion is RFC 9162 §2.1.3.2: walk the audit path from the
// leaf and require it to land on root with nothing left over.
func verifyMerkleInclusion(index, size int64, leaf []byte, path [][]byte, root []byte) error {
	if index < 0 || size <= 0 || index >= size {
		return fmt.Errorf("sigstore: proof index %d outside a tree of size %d", index, size)
	}
	fn, sn := index, size-1
	r := leaf
	for _, p := range path {
		if len(p) != sha256.Size {
			return errors.New("sigstore: proof hash of the wrong length")
		}
		if sn == 0 {
			return errors.New("sigstore: inclusion proof is longer than the tree")
		}
		if fn&1 == 1 || fn == sn {
			r = rfc6962NodeHash(p, r)
			if fn&1 == 0 {
				for fn&1 == 0 && fn != 0 {
					fn >>= 1
					sn >>= 1
				}
			}
		} else {
			r = rfc6962NodeHash(r, p)
		}
		fn >>= 1
		sn >>= 1
	}
	if sn != 0 || !bytes.Equal(r, root) {
		return errors.New("sigstore: inclusion proof does not reach the root")
	}
	return nil
}

// verifyRekorCheckpoint checks a signed note from the pinned log and returns
// the tree size and root it commits to.
//
// The note is "<origin>\n<size>\n<base64 root>\n[extensions...]\n\n" followed
// by signature lines "— <name> <base64(4-byte key hint ‖ signature)>". The
// signature covers the text up to and including the newline before the blank
// line.
func verifyRekorCheckpoint(trust *sigstoreTrust, envelope string) (int64, []byte, error) {
	text, sigs, ok := strings.Cut(envelope, "\n\n")
	if !ok {
		return 0, nil, errors.New("sigstore: checkpoint has no signature block")
	}
	signed := []byte(text + "\n")
	lines := strings.Split(text, "\n")
	if len(lines) < 3 {
		return 0, nil, errors.New("sigstore: checkpoint has fewer than three lines")
	}
	if tree, ok := strings.CutPrefix(lines[0], rekorOriginPrefix); !ok || tree == "" || strings.Trim(tree, "0123456789") != "" {
		return 0, nil, fmt.Errorf("sigstore: checkpoint origin %q is not the Rekor log", lines[0])
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil {
		return 0, nil, fmt.Errorf("sigstore: checkpoint size %q: %w", lines[1], err)
	}
	root, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(root) != sha256.Size {
		return 0, nil, errors.New("sigstore: checkpoint root is not a sha256")
	}

	sum := sha256.Sum256(signed)
	for line := range strings.SplitSeq(sigs, "\n") {
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			continue
		}
		name, b64, ok := strings.Cut(rest, " ")
		if !ok || name != "rekor.sigstore.dev" {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) < 5 || !bytes.Equal(raw[:4], trust.rekorKeyID[:4]) {
			continue
		}
		if ecdsa.VerifyASN1(trust.rekorKey, sum[:], raw[4:]) {
			return size, root, nil
		}
	}
	return 0, nil, errors.New("sigstore: checkpoint is not signed by the pinned Rekor key")
}
