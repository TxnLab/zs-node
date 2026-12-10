/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	jsonv1 "encoding/json"
	"encoding/json/jsontext"
	json "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Tinfoil's config registry: how a model replica's config is endorsed.
//
// A replica measures its config's sha256 into TDX MRCONFIGID (SEV-SNP
// HOST_DATA). That makes the config the replica's identity, and the registry
// is what says a config is Tinfoil's: an in-toto statement naming
// "/tinfoil-inference/<project>/<revision>" and the config's digest, signed
// by a ten-minute certificate under the registry root key, entered in Rekor
// v2, and dated twice by Sigstore's timestamp authority.
//
// The rules follow tinfoil-go v0.18.1 (verify/internal/endorsement/config.go,
// endorsement/config/*.go), and the differential test in tinfoildiff/ holds
// the two to the same verdicts on real documents. Where they differ, ours is
// the stricter: only the public scope, only projects the operator listed,
// provenance on every container, images and weights pinned, the release
// repositories' owner id pinned, and SEV-SNP refused for now. One of its rules
// is met another way: the TCB evaluation floor (checkRegistryTDX). Neither
// refuses a rollback within the approval week; that takes state across
// appraisals, which is the lease's to keep.

const (
	registryConfigPredicateV2 = "https://tinfoil.sh/predicate/config-endorsement/v2"
	registryFreshnessPred     = "https://tinfoil.sh/predicate/artifact-freshness/v1"
	registryPublicScope       = "https://registry.tinfoil.sh/scopes/public"

	// registryCertValidity bounds the signing certificate's life, and
	// registryCertClockSkew how far the approval may follow the signature.
	registryCertValidity  = 10 * time.Minute
	registryCertClockSkew = time.Minute

	// registryMaxAge is how old an approval may be, and registryFutureSkew
	// how far ahead of our clock a timestamp may be.
	registryMaxAge     = 7 * 24 * time.Hour
	registryFutureSkew = 5 * time.Minute

	registryMaxConfigSize    = 1 << 20
	registryMaxStatementSize = 128 << 10
	registryMaxCertSize      = 16 << 10

	registryConfigDomain    = "tinfoil-config-freshness/v2\x00"
	registryFreshnessDomain = "tinfoil-artifact-freshness/v1\x00"

	// tinfoilRuntimeRepo releases the runtime image and the platform
	// policy every registry replica boots under.
	tinfoilRuntimeRepo = tinfoilPlatformRepo
)

var (
	registrySlug      = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	registryRevision  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	registryDigestHex = regexp.MustCompile(`^[0-9a-f]{64}$`)
	// registryRuntimeTag is a full semantic version with an optional build
	// suffix ("v0.15.5+gpu"), and no pre-release: that is the runtime pin's
	// form, and anything else is not a release cvmimage cut.
	registryRuntimeTag = regexp.MustCompile(`^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
)

type registrySubject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// registryRuntimeRef is the runtime a config pins: a cvmimage release and the
// sha256 of its manifest.
type registryRuntimeRef struct {
	Repo   string `json:"repo"`
	Tag    string `json:"tag"`
	Digest string `json:"digest"`
}

// canonicalTag is the release tag without its build suffix: the git tag the
// runtime was released under.
func (r registryRuntimeRef) canonicalTag() string {
	t, _, _ := strings.Cut(r.Tag, "+")
	return t
}

func (r registryRuntimeRef) validate() error {
	if r.Repo != tinfoilRuntimeRepo || !registryRuntimeTag.MatchString(r.Tag) || !registryDigestHex.MatchString(r.Digest) {
		return fmt.Errorf("registry: runtime %s@%s (%s) is not a cvmimage release pin", r.Repo, r.Tag, r.Digest)
	}
	return nil
}

type registryFreshness struct {
	RFC3161Timestamp []byte `json:"rfc3161Timestamp"`
}

// registryConfigStatement is a config-endorsement/v2 statement. It is decoded
// with unknown members refused: a field this code does not read could be one
// a newer verifier relies on.
type registryConfigStatement struct {
	Type          string            `json:"_type"`
	Subject       []registrySubject `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     struct {
		Scope     string              `json:"scope"`
		Runtime   *registryRuntimeRef `json:"runtime"`
		Freshness *registryFreshness  `json:"freshness"`
	} `json:"predicate"`
}

// registryConfigCollateral is the "tinfoil-config" collateral entry.
type registryConfigCollateral struct {
	EndorsementRef       string            `json:"endorsement_ref"`
	ConfigBase64         []byte            `json:"config_base64"`
	SigstoreBundle       jsonv1.RawMessage `json:"sigstore_bundle"`
	IssuerCertificateDER []byte            `json:"issuer_certificate_der"`
}

// registryConfig is what a verified config endorsement establishes.
type registryConfig struct {
	Project  string // "tinfoil-inference/<name>"
	Revision string
	Config   []byte
	Digest   [sha256.Size]byte
	Runtime  registryRuntimeRef

	// SignedAt dates the signature (the outer timestamp); ApprovedAt is the
	// registry's approval (the inner one), which freshness is judged by.
	SignedAt   time.Time
	ApprovedAt time.Time
}

// verifyRegistryConfig checks a "tinfoil-config" collateral entry.
func verifyRegistryConfig(trust *registryTrust, raw jsonv1.RawMessage, now time.Time) (*registryConfig, error) {
	var c registryConfigCollateral
	if err := jsonv1.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("registry: config collateral: %w", err)
	}
	if len(c.ConfigBase64) == 0 || len(c.ConfigBase64) > registryMaxConfigSize {
		return nil, errors.New("registry: config size out of bounds")
	}
	var b sigstoreBundle
	if err := jsonv1.Unmarshal(c.SigstoreBundle, &b); err != nil {
		return nil, fmt.Errorf("registry: config bundle: %w", err)
	}
	env, sig, err := registryEnvelope(&b)
	if err != nil {
		return nil, err
	}
	vm := &b.VerificationMaterial
	if len(vm.Certificate.RawBytes) == 0 || len(vm.Certificate.RawBytes) > registryMaxCertSize {
		return nil, errors.New("registry: config bundle carries no signing certificate")
	}
	if vm.PublicKey.Hint != "" {
		return nil, errors.New("registry: config bundle names both a certificate and a key")
	}
	if len(vm.TimestampVerificationData.RFC3161Timestamps) != 1 {
		return nil, fmt.Errorf("registry: config bundle carries %d signature timestamps, want 1", len(vm.TimestampVerificationData.RFC3161Timestamps))
	}

	st, err := parseRegistryConfigStatement(env.Payload)
	if err != nil {
		return nil, err
	}
	project, revision, err := parseRegistryName(st.Subject[0].Name)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256(c.ConfigBase64)
	if hex.EncodeToString(digest[:]) != st.Subject[0].Digest["sha256"] {
		return nil, errors.New("registry: config bytes are not the endorsed digest")
	}
	pae := dssePAE(env.PayloadType, env.Payload)
	paeSum := sha256.Sum256(pae)
	if c.EndorsementRef != "sha256:"+hex.EncodeToString(paeSum[:]) {
		return nil, errors.New("registry: endorsement_ref does not name this statement")
	}

	// The outer timestamp covers the signature bytes, so it proves the
	// signature existed then: the moment the certificate must be valid at.
	signedAt, err := verifyRFC3161(trust, vm.TimestampVerificationData.RFC3161Timestamps[0].SignedTimestamp, sig)
	if err != nil {
		return nil, fmt.Errorf("registry: signature timestamp: %w", err)
	}
	if signedAt.After(now.Add(registryFutureSkew)) {
		return nil, errors.New("registry: signature timestamp is in the future")
	}
	leaf, err := verifyRegistryCertificate(trust, vm.Certificate.RawBytes, c.IssuerCertificateDER, signedAt)
	if err != nil {
		return nil, err
	}
	if leaf.URIs[0].String() != st.Predicate.Scope {
		return nil, errors.New("registry: certificate's scope is not the statement's")
	}
	if !ecdsa.VerifyASN1(leaf.PublicKey.(*ecdsa.PublicKey), paeSum[:], sig) {
		return nil, errors.New("registry: config statement signature does not verify under its certificate")
	}
	if err := verifyRekorV2Entries(trust, vm.TlogEntries, paeSum[:], sig, rekorV2Verifier{certDER: leaf.Raw}); err != nil {
		return nil, err
	}

	approvedAt, err := verifyInnerTimestamp(trust, env.Payload, registryConfigDomain, st.Predicate.Freshness.RFC3161Timestamp, now)
	if err != nil {
		return nil, fmt.Errorf("registry: config approval: %w", err)
	}
	if approvedAt.After(signedAt.Add(trust.approvalSkew)) {
		return nil, errors.New("registry: config approval follows its signature")
	}

	// The config names its runtime too, and the two must agree: the
	// replica boots the config's, and the statement's is what the runtime
	// collateral is held to.
	rt, err := runtimeFromConfig(c.ConfigBase64)
	if err != nil {
		return nil, err
	}
	if rt != *st.Predicate.Runtime {
		return nil, errors.New("registry: config's runtime is not the endorsed runtime")
	}
	return &registryConfig{
		Project:    project,
		Revision:   revision,
		Config:     c.ConfigBase64,
		Digest:     digest,
		Runtime:    rt,
		SignedAt:   signedAt,
		ApprovedAt: approvedAt,
	}, nil
}

// registryEnvelope checks the bundle shape both registry statement kinds
// share and returns the envelope and its one signature.
func registryEnvelope(b *sigstoreBundle) (*struct {
	Payload     []byte
	PayloadType string
}, []byte, error) {
	if b.MediaType != sigstoreBundleMediaType {
		return nil, nil, fmt.Errorf("registry: bundle media type %q", b.MediaType)
	}
	env := b.DSSEEnvelope
	if env.PayloadType != dssePayloadTypeInToto {
		return nil, nil, fmt.Errorf("registry: payload type %q", env.PayloadType)
	}
	if len(env.Signatures) != 1 || len(env.Signatures[0].Sig) == 0 {
		return nil, nil, fmt.Errorf("registry: envelope carries %d signatures, want 1", len(env.Signatures))
	}
	if len(env.Payload) == 0 || len(env.Payload) > registryMaxStatementSize {
		return nil, nil, errors.New("registry: statement size out of bounds")
	}
	return &struct {
		Payload     []byte
		PayloadType string
	}{env.Payload, env.PayloadType}, env.Signatures[0].Sig, nil
}

func parseRegistryConfigStatement(payload []byte) (*registryConfigStatement, error) {
	var st registryConfigStatement
	if err := json.Unmarshal(payload, &st, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("registry: config statement: %w", err)
	}
	if st.Type != inTotoStatementV1 || st.PredicateType != registryConfigPredicateV2 {
		return nil, fmt.Errorf("registry: config statement is %s / %s", st.Type, st.PredicateType)
	}
	if st.Predicate.Scope != registryPublicScope {
		return nil, fmt.Errorf("registry: config is endorsed in scope %q, not the public registry", st.Predicate.Scope)
	}
	if st.Predicate.Runtime == nil {
		return nil, errors.New("registry: config statement names no runtime")
	}
	if err := st.Predicate.Runtime.validate(); err != nil {
		return nil, err
	}
	if st.Predicate.Freshness == nil || len(st.Predicate.Freshness.RFC3161Timestamp) == 0 {
		return nil, errors.New("registry: config statement carries no approval timestamp")
	}
	if len(st.Subject) != 1 || len(st.Subject[0].Digest) != 1 || !registryDigestHex.MatchString(st.Subject[0].Digest["sha256"]) {
		return nil, errors.New("registry: config statement must name one config by one lowercase sha256")
	}
	return &st, nil
}

// parseRegistryName splits "/<owner>/<project>/<revision>" into the project
// identity "<owner>/<project>" and the revision.
func parseRegistryName(name string) (project, revision string, err error) {
	parts := strings.Split(name, "/")
	if len(parts) != 4 || parts[0] != "" {
		return "", "", fmt.Errorf("registry: config name %q is not /<owner>/<project>/<revision>", name)
	}
	for _, p := range parts[1:3] {
		if len(p) > 63 || !registrySlug.MatchString(p) {
			return "", "", fmt.Errorf("registry: config name %q has an invalid component %q", name, p)
		}
	}
	if len(parts[3]) > 128 || !registryRevision.MatchString(parts[3]) {
		return "", "", fmt.Errorf("registry: config name %q has an invalid revision", name)
	}
	return parts[1] + "/" + parts[2], parts[3], nil
}

// runtimeFromConfig reads the runtime pin from the config's cvm-version,
// "<version>@sha256:<manifest digest>".
func runtimeFromConfig(cfg []byte) (registryRuntimeRef, error) {
	var f struct {
		Version string `json:"cvm-version"`
	}
	// json/v2, as checkRegistryConfigPins: exact names, no duplicates.
	if err := json.Unmarshal(cfg, &f); err != nil {
		return registryRuntimeRef{}, fmt.Errorf("registry: config: %w", err)
	}
	v, d, ok := strings.Cut(f.Version, "@sha256:")
	if !ok {
		return registryRuntimeRef{}, errors.New("registry: config's cvm-version pins no manifest digest")
	}
	r := registryRuntimeRef{Repo: tinfoilRuntimeRepo, Tag: "v" + strings.TrimPrefix(v, "v"), Digest: d}
	return r, r.validate()
}

// verifyInnerTimestamp checks the timestamp a registry statement carries over
// itself: domain ‖ JCS(the statement without predicate.freshness). It returns
// the approval time, which must be within the last week.
func verifyInnerTimestamp(trust *registryTrust, payload []byte, domain string, resp []byte, now time.Time) (time.Time, error) {
	var m map[string]any
	if err := json.Unmarshal(payload, &m); err != nil {
		return time.Time{}, err
	}
	pred, ok := m["predicate"].(map[string]any)
	if !ok {
		return time.Time{}, errors.New("statement has no predicate object")
	}
	delete(pred, "freshness")
	core, err := json.Marshal(m)
	if err != nil {
		return time.Time{}, err
	}
	canon := jsontext.Value(core)
	if err := canon.Canonicalize(); err != nil {
		return time.Time{}, err
	}
	at, err := verifyRFC3161(trust, resp, append([]byte(domain), canon...))
	if err != nil {
		return time.Time{}, err
	}
	if at.Before(now.Add(-registryMaxAge)) {
		return time.Time{}, fmt.Errorf("approved %s, more than %s ago", at.UTC().Format(time.RFC3339), registryMaxAge)
	}
	if at.After(now.Add(registryFutureSkew)) {
		return time.Time{}, errors.New("approval timestamp is in the future")
	}
	return at, nil
}

var oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}

// verifyRegistryCertificate holds the signing certificate to the registry's
// profile and chains it to the pinned root key at the signature's time.
//
// The issuer certificate rides in the document and is trusted for one thing
// only, carrying the pinned key: it must be self-signed by it. Its names and
// dates are Tinfoil's to re-mint, except that the leaf must sit inside them.
func verifyRegistryCertificate(trust *registryTrust, leafDER, issuerDER []byte, at time.Time) (*x509.Certificate, error) {
	if len(issuerDER) == 0 || len(issuerDER) > registryMaxCertSize {
		return nil, errors.New("registry: document carries no issuer certificate")
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return nil, fmt.Errorf("registry: signing certificate: %w", err)
	}
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return nil, fmt.Errorf("registry: issuer certificate: %w", err)
	}
	ik, ok := issuer.PublicKey.(*ecdsa.PublicKey)
	if !ok || !ik.Equal(trust.root) {
		return nil, errors.New("registry: issuer certificate does not carry the pinned registry root key")
	}
	if err := issuer.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("registry: issuer certificate is not self-signed by the root key: %w", err)
	}

	lk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("registry: signing key is %T, want ECDSA", leaf.PublicKey)
	}
	if lk.Equal(trust.root) {
		return nil, errors.New("registry: the root key cannot sign a config directly")
	}
	if leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature ||
		!slices.Equal(leaf.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}) || len(leaf.UnknownExtKeyUsage) != 0 ||
		leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 || leaf.NotAfter.Sub(leaf.NotBefore) > registryCertValidity ||
		leaf.NotBefore.Before(issuer.NotBefore) || leaf.NotAfter.After(issuer.NotAfter) || len(leaf.Subject.Names) != 0 ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames)+len(leaf.IPAddresses)+len(leaf.EmailAddresses) != 0 {
		return nil, errors.New("registry: signing certificate does not have the registry's profile")
	}
	// Exactly one critical SAN extension holding exactly one URI. Go's
	// parser would accept a non-critical one, and other name forms it does
	// not surface.
	sans := 0
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		sans++
		var names []asn1.RawValue
		rest, err := asn1.Unmarshal(ext.Value, &names)
		if !ext.Critical || err != nil || len(rest) != 0 || len(names) != 1 || names[0].Class != asn1.ClassContextSpecific ||
			names[0].Tag != 6 || names[0].IsCompound || string(names[0].Bytes) != leaf.URIs[0].String() {
			return nil, errors.New("registry: signing certificate must carry exactly one critical URI SAN")
		}
	}
	if sans != 1 {
		return nil, errors.New("registry: signing certificate must carry exactly one SAN extension")
	}
	pool := x509.NewCertPool()
	pool.AddCert(issuer)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: at,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
	}); err != nil {
		return nil, fmt.Errorf("registry: signing certificate at %s: %w", at.UTC().Format(time.RFC3339), err)
	}
	return leaf, nil
}

// registryArtifact is what an artifact-freshness statement approves: a
// cvmimage runtime manifest or platform policy.
type registryArtifact struct {
	Kind   string // "runtime" or "platform"
	Repo   string
	Tag    string
	Name   string
	Digest string
}

type registryFreshnessStatement struct {
	Type          string            `json:"_type"`
	Subject       []registrySubject `json:"subject"`
	PredicateType string            `json:"predicateType"`
	Predicate     struct {
		Kind      string             `json:"kind"`
		Repo      string             `json:"repo"`
		Tag       string             `json:"tag"`
		Freshness *registryFreshness `json:"freshness"`
	} `json:"predicate"`
}

// verifyArtifactFreshness checks that the registry root key approved want
// within the last week, and returns when.
//
// A GitHub release stays signed forever; this approval is what lets Tinfoil
// withdraw one. It is signed by the root key itself, with no certificate, and
// dated only by its inner timestamp.
func verifyArtifactFreshness(trust *registryTrust, raw jsonv1.RawMessage, want registryArtifact, now time.Time) (time.Time, error) {
	var c struct {
		SigstoreBundle jsonv1.RawMessage `json:"sigstore_bundle"`
	}
	if err := jsonv1.Unmarshal(raw, &c); err != nil {
		return time.Time{}, fmt.Errorf("registry: %s freshness: %w", want.Kind, err)
	}
	var b sigstoreBundle
	if err := jsonv1.Unmarshal(c.SigstoreBundle, &b); err != nil {
		return time.Time{}, fmt.Errorf("registry: %s freshness bundle: %w", want.Kind, err)
	}
	env, sig, err := registryEnvelope(&b)
	if err != nil {
		return time.Time{}, err
	}
	vm := &b.VerificationMaterial
	if len(vm.Certificate.RawBytes) != 0 || vm.PublicKey.Hint != trust.rootHint {
		return time.Time{}, fmt.Errorf("registry: %s freshness is not signed by the registry root key", want.Kind)
	}
	if kid := b.DSSEEnvelope.Signatures[0].KeyID; kid != "" && kid != trust.rootHint {
		return time.Time{}, fmt.Errorf("registry: %s freshness names another key", want.Kind)
	}
	if len(vm.TimestampVerificationData.RFC3161Timestamps) != 0 {
		return time.Time{}, fmt.Errorf("registry: %s freshness carries an observer timestamp", want.Kind)
	}
	paeSum := sha256.Sum256(dssePAE(env.PayloadType, env.Payload))
	if !ecdsa.VerifyASN1(trust.root, paeSum[:], sig) {
		return time.Time{}, fmt.Errorf("registry: %s freshness signature does not verify under the root key", want.Kind)
	}
	if err := verifyRekorV2Entries(trust, vm.TlogEntries, paeSum[:], sig, rekorV2Verifier{keyDER: trust.rootDER}); err != nil {
		return time.Time{}, err
	}

	var st registryFreshnessStatement
	if err := json.Unmarshal(env.Payload, &st, json.RejectUnknownMembers(true)); err != nil {
		return time.Time{}, fmt.Errorf("registry: %s freshness statement: %w", want.Kind, err)
	}
	if st.Type != inTotoStatementV1 || st.PredicateType != registryFreshnessPred || len(st.Subject) != 1 || len(st.Subject[0].Digest) != 1 {
		return time.Time{}, fmt.Errorf("registry: %s freshness statement has the wrong shape", want.Kind)
	}
	got := registryArtifact{Kind: st.Predicate.Kind, Repo: st.Predicate.Repo, Tag: st.Predicate.Tag, Name: st.Subject[0].Name, Digest: st.Subject[0].Digest["sha256"]}
	if got != want {
		return time.Time{}, fmt.Errorf("registry: freshness approves %+v, not %+v", got, want)
	}
	if st.Predicate.Freshness == nil || len(st.Predicate.Freshness.RFC3161Timestamp) == 0 {
		return time.Time{}, fmt.Errorf("registry: %s freshness carries no timestamp", want.Kind)
	}
	at, err := verifyInnerTimestamp(trust, env.Payload, registryFreshnessDomain, st.Predicate.Freshness.RFC3161Timestamp, now)
	if err != nil {
		return time.Time{}, fmt.Errorf("registry: %s freshness: %w", want.Kind, err)
	}
	return at, nil
}
