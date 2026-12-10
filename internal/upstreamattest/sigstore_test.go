/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The pins, as literals. A test that derived them from the constants could not
// notice a constant changing; this one makes a Sigstore rotation a visible,
// reviewable edit of three lines.
func TestSigstorePinnedTrust(t *testing.T) {
	for name, tc := range map[string]struct{ pem, sha256 string }{
		"fulcio root":         {fulcioRootPEM, "3ba7b6cc4e95469d4d334b49cb257ad8537076fa84b0ca87ff4ecfe6a54680c1"},
		"fulcio intermediate": {fulcioIntermediatePEM, "15d795348226b4649f750f5802592c393bee7cc53c3b86982175b7ad087efe47"},
	} {
		c, err := parsePEMCert(tc.pem)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := sha256.Sum256(c.Raw); hex.EncodeToString(got[:]) != tc.sha256 {
			t.Errorf("%s fingerprint = %x, want %s", name, got, tc.sha256)
		}
	}
	if got := hex.EncodeToString(publicGoodSigstore.rekorKeyID); got != "c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d" {
		t.Errorf("rekor key id = %s", got)
	}
}

// fixtureRelease returns one release collateral entry from a captured document.
func fixtureRelease(t *testing.T, path, id string) tinfoilRelease {
	t.Helper()
	doc := loadTinfoilDoc(t, path)
	var r tinfoilRelease
	if ok, err := doc.collateral(id, &r); err != nil || !ok {
		t.Fatalf("%s: collateral %q missing: %v", path, id, err)
	}
	return r
}

func TestVerifySigstoreStatement_LiveBundles(t *testing.T) {
	for _, tc := range []struct {
		path, id, predicate string
	}{
		{tinfoilRouterFixture, "code", tinfoilCodePredicate},
		{tinfoilTDXFixture, "code", tinfoilCodePredicate},
		{tinfoilTDXFixture, "platform", tinfoilPlatformEndorsed},
	} {
		r := fixtureRelease(t, tc.path, tc.id)
		st, err := verifySigstoreStatement(publicGoodSigstore, r.SigstoreBundle, sigstoreSigner{Repo: r.Repo, Tag: r.Tag}, r.Digest)
		if err != nil {
			t.Fatalf("%s %s (%s@%s): %v", tc.path, tc.id, r.Repo, r.Tag, err)
		}
		if st.PredicateType != tc.predicate {
			t.Errorf("%s %s: predicate %q, want %q", tc.path, tc.id, st.PredicateType, tc.predicate)
		}
	}
}

// Every refusal below is one edit to an otherwise verifying bundle, so each
// proves the check it names is live rather than shadowed by an earlier one.
func TestVerifySigstoreStatement_Refuses(t *testing.T) {
	r := fixtureRelease(t, tinfoilRouterFixture, "code")
	signer := sigstoreSigner{Repo: r.Repo, Tag: r.Tag}
	if _, err := verifySigstoreStatement(publicGoodSigstore, r.SigstoreBundle, signer, r.Digest); err != nil {
		t.Fatalf("unaltered bundle must pass first: %v", err)
	}

	edit := func(t *testing.T, f func(b map[string]any)) []byte {
		t.Helper()
		var b map[string]any
		if err := json.Unmarshal(r.SigstoreBundle, &b); err != nil {
			t.Fatal(err)
		}
		f(b)
		out, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	tle := func(b map[string]any) map[string]any {
		return b["verificationMaterial"].(map[string]any)["tlogEntries"].([]any)[0].(map[string]any)
	}
	flipB64 := func(s string) string {
		raw, _ := base64.StdEncoding.DecodeString(s)
		raw[len(raw)/2] ^= 1
		return base64.StdEncoding.EncodeToString(raw)
	}

	for _, tc := range []struct {
		name   string
		bundle []byte
		signer sigstoreSigner
		digest string
		want   string
	}{
		{"another tag of the same repository", r.SigstoreBundle, sigstoreSigner{Repo: r.Repo, Tag: "v0.0.1"}, r.Digest, "not a workflow of"},
		{"another tinfoilsh repository", r.SigstoreBundle, sigstoreSigner{Repo: "tinfoilsh/cvmimage", Tag: r.Tag}, r.Digest, "not a workflow of"},
		{"a digest the statement does not name", r.SigstoreBundle, signer, strings.Repeat("00", 32), "does not name digest"},
		{"an empty digest", r.SigstoreBundle, signer, "", "does not name digest"},
		{"a tag prefix of the real one", r.SigstoreBundle, sigstoreSigner{Repo: r.Repo, Tag: "v0.0.17"}, r.Digest, "not a workflow of"},
		{"the statement edited", edit(t, func(b map[string]any) {
			env := b["dsseEnvelope"].(map[string]any)
			env["payload"] = flipB64(env["payload"].(string))
		}), signer, r.Digest, "DSSE signature does not verify"},
		{"another media type", edit(t, func(b map[string]any) {
			b["mediaType"] = "application/vnd.dev.sigstore.bundle+json;version=0.2"
		}), signer, r.Digest, "media type"},
		{"the signed entry timestamp edited", edit(t, func(b map[string]any) {
			p := tle(b)["inclusionPromise"].(map[string]any)
			p["signedEntryTimestamp"] = flipB64(p["signedEntryTimestamp"].(string))
		}), signer, r.Digest, "signed entry timestamp"},
		{"the integrated time moved", edit(t, func(b map[string]any) {
			tle(b)["integratedTime"] = "1795036196"
		}), signer, r.Digest, "signed entry timestamp"},
		{"an audit path hash edited", edit(t, func(b map[string]any) {
			hs := tle(b)["inclusionProof"].(map[string]any)["hashes"].([]any)
			hs[3] = flipB64(hs[3].(string))
		}), signer, r.Digest, "does not reach the root"},
		{"the proof index moved", edit(t, func(b map[string]any) {
			tle(b)["inclusionProof"].(map[string]any)["logIndex"] = "3856505851"
		}), signer, r.Digest, "does not reach the root"},
		{"the checkpoint edited", edit(t, func(b map[string]any) {
			cp := tle(b)["inclusionProof"].(map[string]any)["checkpoint"].(map[string]any)
			cp["envelope"] = strings.Replace(cp["envelope"].(string), "3856505857", "3856505858", 1)
		}), signer, r.Digest, "checkpoint"},
		{"an entry from a log we do not pin", edit(t, func(b map[string]any) {
			tle(b)["logId"].(map[string]any)["keyId"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
		}), signer, r.Digest, "no entry from the pinned Rekor log"},
		{"a hashedrekord entry", edit(t, func(b map[string]any) {
			tle(b)["kindVersion"].(map[string]any)["kind"] = "hashedrekord"
		}), signer, r.Digest, "want dsse/0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifySigstoreStatement(publicGoodSigstore, tc.bundle, tc.signer, tc.digest)
			if err == nil {
				t.Fatal("verified")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	t.Run("a Fulcio root we do not pin", func(t *testing.T) {
		other := otherSigstoreTrust(t)
		_, err := verifySigstoreStatement(other, r.SigstoreBundle, signer, r.Digest)
		if err == nil || !strings.Contains(err.Error(), "does not chain to Fulcio") {
			t.Fatalf("err = %v", err)
		}
	})
}

// otherSigstoreTrust keeps the real Rekor key and swaps in an unrelated CA, so
// the run reaches the certificate check.
func otherSigstoreTrust(t *testing.T) *sigstoreTrust {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "not sigstore"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	tr := *publicGoodSigstore
	tr.roots = x509.NewCertPool()
	tr.roots.AddCert(c)
	tr.intermediates = x509.NewCertPool()
	return &tr
}

// The log entry has to describe THIS envelope. Reached directly, because a
// changed signature or payload already fails the DSSE check in the full path.
func TestVerifyRekorEntry_RefusesAnEntryForAnotherEnvelope(t *testing.T) {
	r := fixtureRelease(t, tinfoilRouterFixture, "code")
	var b sigstoreBundle
	if err := json.Unmarshal(r.SigstoreBundle, &b); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		t.Fatal(err)
	}
	e := &b.VerificationMaterial.TlogEntries[0]
	sig, payload := b.DSSEEnvelope.Signatures[0].Sig, b.DSSEEnvelope.Payload
	if _, err := verifyRekorEntry(publicGoodSigstore, e, leaf, sig, payload); err != nil {
		t.Fatalf("unaltered entry must pass first: %v", err)
	}

	otherSig := bytes.Clone(sig)
	otherSig[len(otherSig)-1] ^= 1
	if _, err := verifyRekorEntry(publicGoodSigstore, e, leaf, otherSig, payload); err == nil || !strings.Contains(err.Error(), "another signature") {
		t.Errorf("another signature: err = %v", err)
	}
	if _, err := verifyRekorEntry(publicGoodSigstore, e, leaf, sig, append(bytes.Clone(payload), ' ')); err == nil || !strings.Contains(err.Error(), "another payload") {
		t.Errorf("another payload: err = %v", err)
	}
	otherLeaf := *leaf
	otherLeaf.Raw = append(bytes.Clone(leaf.Raw), 0)
	if _, err := verifyRekorEntry(publicGoodSigstore, e, &otherLeaf, sig, payload); err == nil || !strings.Contains(err.Error(), "another certificate") {
		t.Errorf("another certificate: err = %v", err)
	}
}

func TestCheckWorkflowIdentity(t *testing.T) {
	signer := sigstoreSigner{Repo: "tinfoilsh/confidential-model-router", Tag: "v0.0.179"}
	good := "https://github.com/tinfoilsh/confidential-model-router/.github/workflows/tinfoil-release-publish.yml@refs/tags/v0.0.179"
	issuerV2, _ := asn1.Marshal(githubActionsIssuer)
	otherV2, _ := asn1.Marshal("https://accounts.google.com")
	utf8 := func(s string) []byte {
		b, _ := asn1.MarshalWithParams(s, "utf8")
		return b
	}
	runner := func(env string) pkix.Extension {
		return pkix.Extension{Id: oidFulcioRunnerEnvironment, Value: utf8(env)}
	}
	source := func(repo, ref string) []pkix.Extension {
		return []pkix.Extension{{Id: oidFulcioSourceRepoURI, Value: utf8(repo)}, {Id: oidFulcioSourceRepoRef, Value: utf8(ref)}, runner("github-hosted")}
	}
	ourSource := source("https://github.com/tinfoilsh/confidential-model-router", "refs/tags/v0.0.179")

	for _, tc := range []struct {
		name   string
		uris   []string
		exts   []pkix.Extension
		source []pkix.Extension // nil means ourSource
		extra  func(*x509.Certificate)
		ok     bool
	}{
		// A second identity of any kind: the certificate then speaks for
		// more than the workflow.
		{name: "an email identity besides the workflow", uris: []string{good},
			exts:  []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			extra: func(c *x509.Certificate) { c.EmailAddresses = []string{"release@tinfoil.sh"} }},
		{name: "a DNS identity besides the workflow", uris: []string{good},
			exts:  []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			extra: func(c *x509.Certificate) { c.DNSNames = []string{"tinfoil.sh"} }},
		{name: "an IP identity besides the workflow", uris: []string{good},
			exts:  []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			extra: func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.IPv4(192, 0, 2, 1)} }},
		// A reusable workflow of ours called from another repository: the
		// SAN is ours, the run is theirs.
		{name: "our workflow run from another repository", uris: []string{good},
			exts:   []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: source("https://github.com/attacker/fork", "refs/tags/v0.0.179")},
		{name: "our repository at a branch", uris: []string{good},
			exts:   []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: source("https://github.com/tinfoilsh/confidential-model-router", "refs/heads/main")},
		{name: "no source repository", uris: []string{good},
			exts:   []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{{Id: oidFulcioSourceRepoRef, Value: utf8("refs/tags/v0.0.179")}}},
		// Fulcio writes these as UTF8String; another string type is not a
		// certificate Fulcio issued.
		{name: "the source repository as an IA5String", uris: []string{good},
			exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{
				{Id: oidFulcioSourceRepoURI, Value: func() []byte {
					b, _ := asn1.MarshalWithParams("https://github.com/tinfoilsh/confidential-model-router", "ia5")
					return b
				}()},
				{Id: oidFulcioSourceRepoRef, Value: utf8("refs/tags/v0.0.179")},
			}},
		// The right string, in a wrapper that is not a universal
		// UTF8String, or with bytes after it.
		{name: "the source repository with an application-class tag", uris: []string{good},
			exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{
				{Id: oidFulcioSourceRepoURI, Value: func() []byte {
					b, _ := asn1.Marshal(asn1.RawValue{Class: asn1.ClassApplication, Tag: asn1.TagUTF8String,
						Bytes: []byte("https://github.com/tinfoilsh/confidential-model-router")})
					return b
				}()},
				{Id: oidFulcioSourceRepoRef, Value: utf8("refs/tags/v0.0.179")},
			}},
		{name: "the source repository with trailing bytes", uris: []string{good},
			exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{
				{Id: oidFulcioSourceRepoURI, Value: append(utf8("https://github.com/tinfoilsh/confidential-model-router"), 0)},
				{Id: oidFulcioSourceRepoRef, Value: utf8("refs/tags/v0.0.179")},
			}},
		{name: "two source repositories", uris: []string{good},
			exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: append(source("https://github.com/tinfoilsh/confidential-model-router", "refs/tags/v0.0.179"),
				pkix.Extension{Id: oidFulcioSourceRepoURI, Value: utf8("https://github.com/attacker/fork")})},
		// Our repository and tag, on a runner whose host is not GitHub's.
		{name: "a self-hosted runner", uris: []string{good},
			exts:   []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{ourSource[0], ourSource[1], runner("self-hosted")}},
		{name: "no runner environment", uris: []string{good},
			exts:   []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}},
			source: []pkix.Extension{ourSource[0], ourSource[1]}},
		{name: "the release workflow at the tag", uris: []string{good}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}}, ok: true},
		{name: "the deprecated issuer form alone", uris: []string{good}, exts: []pkix.Extension{{Id: oidFulcioIssuerV1, Value: []byte(githubActionsIssuer)}}, ok: true},
		{name: "no issuer", uris: []string{good}},
		{name: "another issuer", uris: []string{good}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: otherV2}}},
		{name: "the two issuer forms disagree", uris: []string{good}, exts: []pkix.Extension{
			{Id: oidFulcioIssuerV2, Value: issuerV2}, {Id: oidFulcioIssuerV1, Value: []byte("https://accounts.google.com")}}},
		{name: "a branch, not the tag", uris: []string{strings.Replace(good, "refs/tags/v0.0.179", "refs/heads/main", 1)}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}}},
		{name: "a workflow in a subdirectory", uris: []string{strings.Replace(good, "workflows/", "workflows/x/", 1)}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}}},
		{name: "a lookalike owner", uris: []string{strings.Replace(good, "tinfoilsh/", "tinfoilsh-evil/", 1)}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}}},
		{name: "two identities", uris: []string{good, good}, exts: []pkix.Extension{{Id: oidFulcioIssuerV2, Value: issuerV2}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := tc.source
			if src == nil {
				src = ourSource
			}
			c := &x509.Certificate{Extensions: append(slices.Clone(tc.exts), src...)}
			for _, u := range tc.uris {
				parsed, err := url.Parse(u)
				if err != nil {
					t.Fatal(err)
				}
				c.URIs = append(c.URIs, parsed)
			}
			if tc.extra != nil {
				tc.extra(c)
			}
			err := checkWorkflowIdentity(c, signer)
			if (err == nil) != tc.ok {
				t.Errorf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// A pinned workflow is a file name, not a pattern: its dot matches a dot.
func TestWorkflowSAN_PinnedWorkflowIsLiteral(t *testing.T) {
	s := sigstoreSigner{Repo: "tinfoilsh/cvmimage", Tag: "v0.15.5", Workflow: "release.yml"}
	base := "https://github.com/tinfoilsh/cvmimage/.github/workflows/"
	for san, want := range map[string]bool{
		base + "release.yml@refs/tags/v0.15.5":          true,
		base + "releaseXyml@refs/tags/v0.15.5":          false,
		base + "platform-release.yml@refs/tags/v0.15.5": false,
		base + "release.yaml@refs/tags/v0.15.5":         false,
	} {
		if got := s.workflowSAN().MatchString(san); got != want {
			t.Errorf("%s: match = %v, want %v", san, got, want)
		}
	}
}

// The audit-path walk against a reference tree, at every index of every size up
// to 17, so the branch for an index on the right edge of an incomplete subtree
// is exercised and not just the shapes one live proof happens to take.
func TestVerifyMerkleInclusion(t *testing.T) {
	for size := 1; size <= 17; size++ {
		leaves := make([][]byte, size)
		for i := range leaves {
			leaves[i] = rfc6962LeafHash([]byte{byte(i)})
		}
		root := refMTH(leaves)
		for i := range size {
			path := refPath(i, leaves)
			if err := verifyMerkleInclusion(int64(i), int64(size), leaves[i], path, root); err != nil {
				t.Fatalf("size %d index %d: %v", size, i, err)
			}
			if size > 1 {
				if err := verifyMerkleInclusion(int64((i+1)%size), int64(size), leaves[i], path, root); err == nil {
					t.Fatalf("size %d: leaf %d verified at index %d", size, i, (i+1)%size)
				}
			}
			if err := verifyMerkleInclusion(int64(i), int64(size), rfc6962LeafHash([]byte("other")), path, root); err == nil {
				t.Fatalf("size %d index %d: another leaf verified", size, i)
			}
			if err := verifyMerkleInclusion(int64(i), int64(size), leaves[i], append(path, root), root); err == nil {
				t.Fatalf("size %d index %d: an over-long path verified", size, i)
			}
			// The proof minus its last step lands exactly on the root of
			// the half holding the leaf, with a level still to go. Only
			// "nothing left over" refuses it.
			if len(path) > 0 {
				k := 1
				for k*2 < size {
					k *= 2
				}
				half := leaves[:k]
				if i >= k {
					half = leaves[k:]
				}
				if err := verifyMerkleInclusion(int64(i), int64(size), leaves[i], path[:len(path)-1], refMTH(half)); err == nil {
					t.Fatalf("size %d index %d: a proof short of the root verified against its half's root", size, i)
				}
			}
		}
		if err := verifyMerkleInclusion(int64(size), int64(size), leaves[0], nil, root); err == nil {
			t.Fatalf("size %d: an index past the end verified", size)
		}
	}
}

// refMTH and refPath are RFC 6962 §2.1's recursive definitions, kept literal.
func refMTH(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		return leaves[0]
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	return rfc6962NodeHash(refMTH(leaves[:k]), refMTH(leaves[k:]))
}

func refPath(m int, leaves [][]byte) [][]byte {
	if len(leaves) == 1 {
		return nil
	}
	k := 1
	for k*2 < len(leaves) {
		k *= 2
	}
	if m < k {
		return append(refPath(m, leaves[:k]), refMTH(leaves[k:]))
	}
	return append(refPath(m-k, leaves[k:]), refMTH(leaves[:k]))
}

// The subject check on its own, since a statement whose subject has no sha256
// entry cannot be produced under the real signing key.
func TestCheckStatementSubject(t *testing.T) {
	d := strings.Repeat("ab", 32)
	st := func(t *testing.T, subjects string) *inTotoStatement {
		t.Helper()
		var s inTotoStatement
		if err := json.Unmarshal([]byte(`{"subject":`+subjects+`}`), &s); err != nil {
			t.Fatal(err)
		}
		return &s
	}
	if err := checkStatementSubject(st(t, `[{"digest":{"sha256":"`+strings.ToUpper(d)+`"}}]`), d); err != nil {
		t.Fatalf("the digest held, in either case, was refused: %v", err)
	}
	for _, tc := range []struct{ name, subjects, digest string }{
		{"no sha256 entry, and an empty digest held", `[{"digest":{"sha512":"00"}}]`, ""},
		{"an empty digest held", `[{"digest":{"sha256":"` + d + `"}}]`, ""},
		{"another digest", `[{"digest":{"sha256":"` + strings.Repeat("cd", 32) + `"}}]`, d},
		{"no subject", `[]`, d},
		{"a second subject", `[{"digest":{"sha256":"` + d + `"}},{"digest":{"sha256":"` + strings.Repeat("cd", 32) + `"}}]`, d},
	} {
		if err := checkStatementSubject(st(t, tc.subjects), tc.digest); err == nil {
			t.Errorf("%s: admitted", tc.name)
		}
	}
}

// The proof's root is only meaningful at the proof's tree size, so the
// checkpoint has to commit to both. Reaching that check needs a checkpoint the
// log key signed for another size, so the entry is re-signed under a key the
// test holds.
func TestVerifyRekorEntry_CheckpointMustCommitToTheProof(t *testing.T) {
	r := fixtureRelease(t, tinfoilRouterFixture, "code")
	var b sigstoreBundle
	if err := json.Unmarshal(r.SigstoreBundle, &b); err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(b.VerificationMaterial.Certificate.RawBytes)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	id := sha256.Sum256(der)
	tr := *publicGoodSigstore
	tr.rekorKey, tr.rekorKeyID = &key.PublicKey, id[:]

	sign := func(t *testing.T, msg []byte) []byte {
		t.Helper()
		sum := sha256.Sum256(msg)
		s, err := ecdsa.SignASN1(rand.Reader, key, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	orig := b.VerificationMaterial.TlogEntries[0]
	logIndex, _ := strconv.ParseInt(orig.LogIndex, 10, 64)
	integrated, _ := strconv.ParseInt(orig.IntegratedTime, 10, 64)
	treeSize, _ := strconv.ParseInt(orig.InclusionProof.TreeSize, 10, 64)
	origin, _, _ := strings.Cut(orig.InclusionProof.Checkpoint.Envelope, "\n")
	resign := func(t *testing.T, size int64, root []byte) *sigstoreTlogEntry {
		t.Helper()
		e := orig
		e.InclusionPromise.SignedEntryTimestamp = sign(t, rekorSETPayload(e.CanonicalizedBody, integrated, id[:], logIndex))
		text := fmt.Sprintf("%s\n%d\n%s\n", origin, size, base64.StdEncoding.EncodeToString(root))
		hinted := append(slices.Clone(id[:4]), sign(t, []byte(text))...)
		e.InclusionProof.Checkpoint.Envelope = text + "\n— rekor.sigstore.dev " + base64.StdEncoding.EncodeToString(hinted) + "\n"
		return &e
	}
	sig, payload := b.DSSEEnvelope.Signatures[0].Sig, b.DSSEEnvelope.Payload
	if _, err := verifyRekorEntry(&tr, resign(t, treeSize, orig.InclusionProof.RootHash), leaf, sig, payload); err != nil {
		t.Fatalf("re-signed under the test's key, the entry must pass first: %v", err)
	}
	for name, e := range map[string]*sigstoreTlogEntry{
		"a larger tree":  resign(t, treeSize+1, orig.InclusionProof.RootHash),
		"a smaller tree": resign(t, treeSize-1, orig.InclusionProof.RootHash),
		"another root":   resign(t, treeSize, rfc6962LeafHash([]byte("other"))),
	} {
		if _, err := verifyRekorEntry(&tr, e, leaf, sig, payload); err == nil || !strings.Contains(err.Error(), "checkpoint does not commit") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestVerifyRekorCheckpoint_RefusesAnotherOrigin(t *testing.T) {
	r := fixtureRelease(t, tinfoilRouterFixture, "code")
	var b sigstoreBundle
	if err := json.Unmarshal(r.SigstoreBundle, &b); err != nil {
		t.Fatal(err)
	}
	cp := b.VerificationMaterial.TlogEntries[0].InclusionProof.Checkpoint.Envelope
	if _, _, err := verifyRekorCheckpoint(publicGoodSigstore, cp); err != nil {
		t.Fatalf("unaltered checkpoint must pass first: %v", err)
	}
	for _, other := range []string{
		strings.Replace(cp, "rekor.sigstore.dev - ", "rekor.example - ", 1),
		strings.Replace(cp, "rekor.sigstore.dev - 1193050959916656506", "rekor.sigstore.dev - x", 1),
		strings.Replace(cp, "\n\n", "\n", 1),
	} {
		if _, _, err := verifyRekorCheckpoint(publicGoodSigstore, other); err == nil {
			t.Errorf("verified %q", other)
		}
	}
}
