/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// fixtureConfig returns the glm-5-3 replica's endorsed config, verified.
func fixtureConfig(t *testing.T) (*TinfoilDocument, *registryConfig) {
	t.Helper()
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	rc, err := verifyRegistryConfig(publicRegistryTrust, collateralRaw(t, doc, "tinfoil-config"), registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	return doc, rc
}

// editConfig decodes the config, applies f, and re-encodes it. The result is
// no longer the endorsed config; it is for the checks that read one.
func editConfig(t *testing.T, cfg []byte, f func(map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(cfg, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCheckRegistryConfigPins(t *testing.T) {
	_, rc := fixtureConfig(t)
	if cs, err := checkRegistryConfigPins(rc.Config); err != nil || len(cs) != 1 || cs[0].Provenance.GitHub == nil {
		t.Fatalf("the endorsed config: %v, %+v", err, cs)
	}
	firstContainer := func(m map[string]any) map[string]any { return m["containers"].([]any)[0].(map[string]any) }
	for _, tc := range []struct {
		name string
		cfg  func() []byte
		want string
	}{
		{"an image by tag", func() []byte {
			return editConfig(t, rc.Config, func(m map[string]any) { firstContainer(m)["image"] = "ghcr.io/tinfoilsh/x:latest" })
		}, "not pinned by digest"},
		{"weights by branch", func() []byte {
			return editConfig(t, rc.Config, func(m map[string]any) {
				m["models"] = []any{map[string]any{"repo": "org/model@main"}}
			})
		}, "not pinned to a commit"},
		{"no containers", func() []byte {
			return editConfig(t, rc.Config, func(m map[string]any) { m["containers"] = []any{} })
		}, "runs no container"},
		{"a provenance requirement of another kind", func() []byte {
			return editConfig(t, rc.Config, func(m map[string]any) {
				firstContainer(m)["provenance"].(map[string]any)["gitlab"] = map[string]any{}
			})
		}, "not a GitHub build requirement"},
		{"an extra member in the GitHub requirement", func() []byte {
			return editConfig(t, rc.Config, func(m map[string]any) {
				firstContainer(m)["provenance"].(map[string]any)["github"].(map[string]any)["optional"] = true
			})
		}, "not a GitHub build requirement"},
		// v1 would keep the second list; a runtime that keeps the first
		// would boot what these checks never saw.
		{"the containers key twice", func() []byte {
			s := string(rc.Config)
			i := strings.Index(s, "{")
			return []byte(s[:i+1] + `"containers":[{"image":"ghcr.io/x:latest"}],` + s[i+1:])
		}, "duplicate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := checkRegistryConfigPins(tc.cfg())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}

	// A name differing only in case is another member, not this one: the
	// checks read the exact "containers", as the runtime does.
	t.Run("a Containers key beside containers", func(t *testing.T) {
		cfg := editConfig(t, rc.Config, func(m map[string]any) {
			m["Containers"] = []any{map[string]any{"image": "ghcr.io/x:latest"}}
		})
		cs, err := checkRegistryConfigPins(cfg)
		if err != nil || len(cs) != 1 || !strings.Contains(cs[0].Image, "@sha256:") {
			t.Fatalf("err = %v, containers %+v", err, cs)
		}
	})
}

func TestVerifyContainerProvenance_RequiresEveryContainersBuild(t *testing.T) {
	doc, rc := fixtureConfig(t)
	cs, err := checkRegistryConfigPins(rc.Config)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyContainerProvenance(publicRegistryTrust, doc, cs); err != nil {
		t.Fatalf("the endorsed config: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*registryContainer)
		want string
	}{
		{"no provenance", func(c *registryContainer) { c.Provenance.GitHub = nil }, "carries no build provenance"},
		{"another commit", func(c *registryContainer) { c.Provenance.GitHub.Commit = strings.Repeat("a", 40) }, "source commit"},
		{"another repository id", func(c *registryContainer) { c.Provenance.GitHub.RepositoryID = "1" }, "source repository id"},
		{"another workflow", func(c *registryContainer) { c.Provenance.GitHub.Workflow = "other.yml" }, "not a workflow"},
		{"another tag", func(c *registryContainer) { c.Provenance.GitHub.Ref = "refs/tags/v0.0.1" }, "not a workflow"},
		{"a branch", func(c *registryContainer) { c.Provenance.GitHub.Ref = "refs/heads/main" }, "cannot hold it to"},
		{"a repository outside tinfoilsh", func(c *registryContainer) { c.Provenance.GitHub.Repository = "evil/inference" }, "cannot hold it to"},
		// An empty pin is a pin the signer check skips, so each must be
		// refused here rather than reach it.
		{"no repository id", func(c *registryContainer) { c.Provenance.GitHub.RepositoryID = "" }, "cannot hold it to"},
		{"no workflow", func(c *registryContainer) { c.Provenance.GitHub.Workflow = "" }, "cannot hold it to"},
		{"no commit", func(c *registryContainer) { c.Provenance.GitHub.Commit = "" }, "cannot hold it to"},
		{"another image name", func(c *registryContainer) {
			_, d, _ := strings.Cut(c.Image, "@")
			c.Image = "ghcr.io/evil/image@" + d
		}, "provenance names image"},
		{"an image the document has no provenance for", func(c *registryContainer) {
			name, _, _ := strings.Cut(c.Image, "@")
			c.Image = name + "@sha256:" + strings.Repeat("0", 64)
		}, "no provenance for image"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := cs[0]
			gh := *c.Provenance.GitHub
			c.Provenance.GitHub = &gh
			tc.edit(&c)
			err := verifyContainerProvenance(publicRegistryTrust, doc, []registryContainer{c})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The release signers pin the workflow file and GitHub's ids, so a release
// from another workflow of the same repository, or a repository re-created
// under the name, is refused.
func TestRegistryReleaseSigners(t *testing.T) {
	doc, rc := fixtureConfig(t)
	var rt struct {
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := json.Unmarshal(collateralRaw(t, doc, "runtime"), &rt); err != nil {
		t.Fatal(err)
	}
	good := sigstoreSigner{Repo: rc.Runtime.Repo, Tag: rc.Runtime.canonicalTag(), Workflow: cvmimageReleaseWorkflow,
		RepoID: cvmimageRepoID, OwnerID: tinfoilGitHubOwnerID}
	if _, err := verifySigstoreBundle(publicGoodSigstore, rt.SigstoreBundle, good); err != nil {
		t.Fatalf("the release signer: %v", err)
	}
	for name, edit := range map[string]func(*sigstoreSigner){
		"the platform workflow":    func(s *sigstoreSigner) { s.Workflow = cvmimagePlatformWorkflow },
		"another repository id":    func(s *sigstoreSigner) { s.RepoID = "1" },
		"another owner id":         func(s *sigstoreSigner) { s.OwnerID = "1" },
		"another source commit":    func(s *sigstoreSigner) { s.Commit = strings.Repeat("a", 40) },
		"a tag with a build label": func(s *sigstoreSigner) { s.Tag = rc.Runtime.Tag },
	} {
		t.Run(name, func(t *testing.T) {
			s := good
			edit(&s)
			if _, err := verifySigstoreBundle(publicGoodSigstore, rt.SigstoreBundle, s); err == nil {
				t.Fatal("admitted")
			}
		})
	}
}

func TestCheckNamedSubject(t *testing.T) {
	st := func(names ...string) *inTotoStatement {
		var s inTotoStatement
		for _, n := range names {
			s.Subject = append(s.Subject, struct {
				Name   string            `json:"name"`
				Digest map[string]string `json:"digest"`
			}{n, map[string]string{"sha256": "ab"}})
		}
		return &s
	}
	if err := checkNamedSubject(st("a", "b"), "b", "AB"); err != nil {
		t.Fatalf("the named subject: %v", err)
	}
	for name, tc := range map[string]struct {
		s            *inTotoStatement
		want, digest string
	}{
		"absent":         {st("a"), "b", "ab"},
		"named twice":    {st("b", "b"), "b", "ab"},
		"another digest": {st("b"), "b", "cd"},
		"no digest":      {st("b"), "b", ""},
		// A subject with no sha256 reads as "", which must not match an
		// empty expectation.
		"no digest on either side": {func() *inTotoStatement { s := st("b"); s.Subject[0].Digest = nil; return s }(), "b", ""},
	} {
		if err := checkNamedSubject(tc.s, tc.want, tc.digest); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

func TestCheckRuntimeManifest(t *testing.T) {
	doc, rc := fixtureConfig(t)
	var rt struct {
		ManifestBase64 []byte `json:"manifest_base64"`
	}
	if err := json.Unmarshal(collateralRaw(t, doc, "runtime"), &rt); err != nil {
		t.Fatal(err)
	}
	if _, err := checkRuntimeManifest(rt.ManifestBase64, rc.Runtime.Tag); err != nil {
		t.Fatalf("the released manifest: %v", err)
	}
	tdx := func(m map[string]any) map[string]any {
		return m["igvm"].(map[string]any)["tdx_launch"].(map[string]any)
	}
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
		tag  string
		want string
	}{
		{"an extended RTMR0", func(m map[string]any) { tdx(m)["rtmr0"] = strings.Repeat("1", 96) }, "", "extended RTMRs"},
		{"an extended RTMR1", func(m map[string]any) { tdx(m)["rtmr1"] = strings.Repeat("1", 96) }, "", "extended RTMRs"},
		{"an extended RTMR2", func(m map[string]any) { tdx(m)["rtmr2"] = strings.Repeat("1", 96) }, "", "extended RTMRs"},
		{"an extended RTMR3", func(m map[string]any) { tdx(m)["rtmr3"] = strings.Repeat("1", 96) }, "", "extended RTMRs"},
		{"an MRTD of the wrong length", func(m map[string]any) { tdx(m)["mrtd"] = "ab" }, "", "48 bytes"},
		{"an uppercase MRTD", func(m map[string]any) { tdx(m)["mrtd"] = strings.ToUpper(tdx(m)["mrtd"].(string)) }, "", "48 bytes"},
		{"another IGVM format", func(m map[string]any) { m["igvm"].(map[string]any)["format_version"] = 2 }, "", "IGVM format"},
		{"another release's manifest", nil, "v0.15.4+gpu", "version"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := rt.ManifestBase64
			if tc.edit != nil {
				raw = editConfig(t, raw, tc.edit)
			}
			tag := tc.tag
			if tag == "" {
				tag = rc.Runtime.Tag
			}
			_, err := checkRuntimeManifest(raw, tag)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestParseRegistryName(t *testing.T) {
	if p, r, err := parseRegistryName("/tinfoil-inference/glm-5-3/v0.0.15"); err != nil || p != "tinfoil-inference/glm-5-3" || r != "v0.0.15" {
		t.Fatalf("= %q %q %v", p, r, err)
	}
	for _, name := range []string{
		"tinfoil-inference/glm-5-3/v0.0.15",            // not rooted
		"/tinfoil-inference/glm-5-3",                   // no revision
		"/tinfoil-inference/glm-5-3/v0.0.15/extra",     // a fourth component
		"/Tinfoil-Inference/glm-5-3/v0.0.15",           // case
		"/tinfoil-inference/glm--5/v0.0.15",            // empty slug segment
		"/tinfoil-inference/-glm/v0.0.15",              // leading hyphen
		"/tinfoil-inference/glm-5-3/.v1",               // revision starts with a dot
		"/tinfoil-inference/glm-5-3/v1/../../x",        // traversal
		"/tinfoil-inference/glm 5/v0.0.15",             // space
		"/" + strings.Repeat("a", 64) + "/glm/v0.0.15", // too long
	} {
		if _, _, err := parseRegistryName(name); err == nil {
			t.Errorf("%q: admitted", name)
		}
	}
}

func TestTDXPolicyFor_Validation(t *testing.T) {
	good := func() *platformPolicies {
		n := 3
		p := &platformPolicies{Machines: map[string]string{"aa": "c"}, Policies: map[string]struct {
			Platform string             `json:"platform"`
			TDX      *tdxPlatformPolicy `json:"tdx"`
			SEVSNP   json.RawMessage    `json:"sev_snp"`
		}{}}
		p.Policies["c"] = struct {
			Platform string             `json:"platform"`
			TDX      *tdxPlatformPolicy `json:"tdx"`
			SEVSNP   json.RawMessage    `json:"sev_snp"`
		}{Platform: "tdx", TDX: &tdxPlatformPolicy{
			QEVendorID: strings.Repeat("0", 32), MinimumTEETCBSVN: strings.Repeat("0", 32), MRSeam: strings.Repeat("0", 96),
			TDAttributes: strings.Repeat("0", 16), XFAM: strings.Repeat("0", 16), MinimumTCBEvaluationDataNumber: &n,
		}}
		return p
	}
	if _, _, err := good().tdxPolicyFor("aa"); err != nil {
		t.Fatalf("the policy: %v", err)
	}
	t.Run("a TCB floor of zero", func(t *testing.T) {
		p := good()
		zero := 0
		p.Policies["c"].TDX.MinimumTCBEvaluationDataNumber = &zero
		if _, _, err := p.tdxPolicyFor("aa"); err != nil {
			t.Fatalf("refused: %v", err)
		}
	})
	for name, edit := range map[string]func(*tdxPlatformPolicy){
		"a short MR_SEAM":            func(p *tdxPlatformPolicy) { p.MRSeam = "00" },
		"uppercase hex":              func(p *tdxPlatformPolicy) { p.XFAM = strings.Repeat("A", 16) },
		"no TCB evaluation floor":    func(p *tdxPlatformPolicy) { p.MinimumTCBEvaluationDataNumber = nil },
		"a negative TCB floor":       func(p *tdxPlatformPolicy) { n := -1; p.MinimumTCBEvaluationDataNumber = &n },
		"platform measurements":      func(p *tdxPlatformPolicy) { p.PlatformMeasurements = json.RawMessage(`{"mrtd":"00"}`) },
		"a QE vendor id of 15 bytes": func(p *tdxPlatformPolicy) { p.QEVendorID = strings.Repeat("0", 30) },
	} {
		t.Run(name, func(t *testing.T) {
			p := good()
			edit(p.Policies["c"].TDX)
			if _, _, err := p.tdxPolicyFor("aa"); err == nil {
				t.Fatal("admitted")
			}
		})
	}
	t.Run("an SNP class for a TDX machine", func(t *testing.T) {
		p := good()
		pol := p.Policies["c"]
		pol.Platform = "sev-snp"
		p.Policies["c"] = pol
		if _, _, err := p.tdxPolicyFor("aa"); err == nil {
			t.Fatal("admitted")
		}
	})
}

func TestSNPPolicyFor_Validation(t *testing.T) {
	// amd-turin-prod-tsme in platform-v0.1.20, as published.
	const endorsed = `{"minimum_build":0,"minimum_api_version":"1.58","minimum_abi_version":"1.51","minimum_guest_svn":0,
		"minimum_tcb":{"fmc_spl":1,"bl_spl":1,"tee_spl":1,"snp_spl":4,"ucode_spl":82},
		"minimum_launch_tcb":{"fmc_spl":1,"bl_spl":1,"tee_spl":1,"snp_spl":4,"ucode_spl":82},
		"guest_policy":{"debug":false,"smt":true,"migrate_ma":false,"single_socket":false},
		"platform_info":{"smt_enabled":false,"tsme_enabled":true,"ecc_enabled":true,"rapl_disabled":false,
			"ciphertext_hiding_dram":false,"alias_check_complete":true,"iommu_write_safe":true},
		"permit_provisional_firmware":false,"vmpl":0,"image_id":"00000000000000000000000000000000",
		"family_id":"00000000000000000000000000000000","minimum_launch_mitigation_vector":0,"minimum_current_mitigation_vector":0}`
	chip := make([]byte, 64)
	chip[0] = 0xbe
	policies := func(platform, snp string) *platformPolicies {
		p := &platformPolicies{Machines: map[string]string{hex.EncodeToString(chip): "c"}, Policies: map[string]struct {
			Platform string             `json:"platform"`
			TDX      *tdxPlatformPolicy `json:"tdx"`
			SEVSNP   json.RawMessage    `json:"sev_snp"`
		}{}}
		p.Policies["c"] = struct {
			Platform string             `json:"platform"`
			TDX      *tdxPlatformPolicy `json:"tdx"`
			SEVSNP   json.RawMessage    `json:"sev_snp"`
		}{Platform: platform, SEVSNP: json.RawMessage(snp)}
		return p
	}
	pol, class, err := policies("sev-snp", endorsed).snpPolicyFor(chip)
	if err != nil || class != "c" {
		t.Fatalf("the policy: %v", err)
	}
	// 0x66 is the live -tsme host's PLATFORM_INFO: TSME, ECC, the alias check
	// and IOMMU write safety.
	if pol.platformInfoBits() != 0x66 || pol.apiMinor != 58 || pol.abiMinor != 51 || pol.MinimumTCB.turin() != (turinTCB{1, 1, 1, 4, 82}) {
		t.Fatalf("decoded %+v", pol)
	}
	for name, tc := range map[string]struct{ platform, from, to string }{
		"a field this code does not know": {"sev-snp", `"vmpl":0`, `"vmpl":0,"tio_enabled":true`},
		"a version with a patch":          {"sev-snp", `"1.58"`, `"1.58.3"`},
		"a version with a leading zero":   {"sev-snp", `"1.51"`, `"1.051"`},
		"no version":                      {"sev-snp", `"1.58"`, `""`},
		"uppercase image id":              {"sev-snp", `"image_id":"00000000000000000000000000000000"`, `"image_id":"0000000000000000000000000000000A"`},
		"a short family id":               {"sev-snp", `"family_id":"00000000000000000000000000000000"`, `"family_id":"00"`},
		"a TDX class":                     {"tdx", "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := policies(tc.platform, strings.Replace(endorsed, tc.from, tc.to, 1)).snpPolicyFor(chip); err == nil {
				t.Fatal("admitted")
			}
		})
	}
	t.Run("an unlisted chip", func(t *testing.T) {
		other := bytes.Clone(chip)
		other[1] = 1
		if _, _, err := policies("sev-snp", endorsed).snpPolicyFor(other); err == nil {
			t.Fatal("admitted")
		}
	})
}

func TestCheckPlatformStatement(t *testing.T) {
	doc, _ := fixtureConfig(t)
	var rel tinfoilRelease
	if ok, err := doc.collateral("platform", &rel); err != nil || !ok {
		t.Fatal(err)
	}
	st, err := verifySigstoreBundle(publicGoodSigstore, rel.SigstoreBundle, sigstoreSigner{
		Repo: rel.Repo, Tag: rel.Tag, Workflow: cvmimagePlatformWorkflow, RepoID: cvmimageRepoID, OwnerID: tinfoilGitHubOwnerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkPlatformStatement(st, rel); err != nil {
		t.Fatalf("the released statement: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*inTotoStatement)
		want string
	}{
		{"a second subject", func(s *inTotoStatement) {
			s.Subject = append(s.Subject, s.Subject[0])
			s.Subject[1].Name = "other.json"
		}, "must name one artifact"},
		{"another predicate", func(s *inTotoStatement) { s.PredicateType = slsaProvenanceV1 }, "platform predicate"},
		{"another subject name", func(s *inTotoStatement) { s.Subject[0].Name = "other.json" }, "want once"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := *st
			s.Subject = slices.Clone(st.Subject)
			tc.edit(&s)
			if _, err := checkPlatformStatement(&s, rel); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// ppidCert builds a certificate whose SGX extension holds the given entries,
// each an (OID, value) pair as Intel's PCK profile encodes them.
func ppidCert(t *testing.T, entries ...asn1.RawValue) *x509.Certificate {
	t.Helper()
	var seq []asn1.RawValue
	for _, v := range entries {
		kv, err := asn1.Marshal(struct {
			Type  asn1.ObjectIdentifier
			Value asn1.RawValue
		}{oidSGXPPID, v})
		if err != nil {
			t.Fatal(err)
		}
		seq = append(seq, asn1.RawValue{FullBytes: kv})
	}
	ext, err := asn1.Marshal(seq)
	if err != nil {
		t.Fatal(err)
	}
	return &x509.Certificate{Extensions: []pkix.Extension{{Id: oidSGXExtension, Value: ext}}}
}

func TestCertPPID(t *testing.T) {
	octets := func(b []byte) asn1.RawValue {
		return asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagOctetString, Bytes: b}
	}
	ppid := bytes.Repeat([]byte{0xab}, 16)
	if got, err := certPPID(ppidCert(t, octets(ppid))); err != nil || got != hex.EncodeToString(ppid) {
		t.Fatalf("= %q, %v", got, err)
	}
	for name, entries := range map[string][]asn1.RawValue{
		"none":             nil,
		"two":              {octets(ppid), octets(bytes.Repeat([]byte{0xcd}, 16))},
		"15 bytes":         {octets(ppid[:15])},
		"a UTF8String tag": {{Class: asn1.ClassUniversal, Tag: asn1.TagUTF8String, Bytes: ppid}},
	} {
		if _, err := certPPID(ppidCert(t, entries...)); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

// The quote's own PPID must name a machine the platform release lists; the
// fixture's does, and that is the class its policy came from.
func TestQuotePPID_NamesAListedMachine(t *testing.T) {
	doc, _ := fixtureConfig(t)
	report, err := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	if err != nil {
		t.Fatal(err)
	}
	ppid, err := quotePPID(report)
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := verifyRegistryPlatform(publicRegistryTrust, collateralRaw(t, doc, "platform"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Machines[ppid] != "tdx-b300-prod" {
		t.Fatalf("PPID %s is class %q", ppid, p.Machines[ppid])
	}
}
