/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The GitHub-released collateral a registry replica carries beside its
// config: the runtime image it boots, the platform policy its hardware is
// held to, and the provenance of each container its config runs. Each is a
// Sigstore statement under Fulcio and Rekor v1 (sigstore.go), signed by one
// named workflow of one repository, pinned by GitHub's numeric ids.

const (
	slsaProvenanceV1          = "https://slsa.dev/provenance/v1"
	platformEndorsementsV2    = "https://tinfoil.sh/predicate/platform-endorsements/v2"
	platformEndorsementsName  = "platform-endorsements.json"
	tinfoilPlatformTagPrefix  = "platform-"
	cvmimageReleaseWorkflow   = "release.yml"
	cvmimagePlatformWorkflow  = "platform-release.yml"
	cvmimageRepoID            = "902195777"
	tinfoilGitHubOwnerID      = "168487856"
	tinfoilRuntimeManifestPre = "tinfoil-inference-"
	tinfoilRuntimeManifestSuf = "-manifest.json"
)

var (
	hex48         = regexp.MustCompile(`^[0-9a-f]{96}$`)
	pinnedImage   = regexp.MustCompile(`^[^@\s]+@sha256:([0-9a-f]{64})$`)
	pinnedWeights = regexp.MustCompile(`@[0-9a-f]{40}$`)
	gitCommit     = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// runtimeManifestName is the name the runtime release's provenance and its
// freshness approval give the manifest.
func runtimeManifestName(tag string) string {
	return tinfoilRuntimeManifestPre + tag + tinfoilRuntimeManifestSuf
}

// runtimeManifest is the subset of a cvmimage runtime manifest the
// measurement is predicted from.
type runtimeManifest struct {
	Version string `json:"version"`
	IGVM    struct {
		FormatVersion int `json:"format_version"`
		SNPLaunch     struct {
			Measurement string `json:"measurement"`
		} `json:"snp_launch"`
		TDXLaunch struct {
			MRTD  string `json:"mrtd"`
			RTMR0 string `json:"rtmr0"`
			RTMR1 string `json:"rtmr1"`
			RTMR2 string `json:"rtmr2"`
			RTMR3 string `json:"rtmr3"`
		} `json:"tdx_launch"`
	} `json:"igvm"`
}

// verifyRegistryRuntime checks the "runtime" collateral against the runtime
// the endorsed config pins, and returns its manifest.
func verifyRegistryRuntime(trust *registryTrust, raw json.RawMessage, want registryRuntimeRef) (*runtimeManifest, error) {
	var c struct {
		Repo           string          `json:"repo"`
		Tag            string          `json:"tag"`
		Digest         string          `json:"digest"`
		ManifestBase64 []byte          `json:"manifest_base64"`
		SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("registry: runtime collateral: %w", err)
	}
	if (registryRuntimeRef{Repo: c.Repo, Tag: c.Tag, Digest: c.Digest}) != want {
		return nil, fmt.Errorf("registry: runtime collateral is %q@%q, the config pins %s@%s", c.Repo, c.Tag, want.Repo, want.Tag)
	}
	sum := sha256.Sum256(c.ManifestBase64)
	if hex.EncodeToString(sum[:]) != want.Digest {
		return nil, errors.New("registry: runtime manifest is not the pinned digest")
	}
	st, err := verifySigstoreBundle(trust.sigstore, c.SigstoreBundle, sigstoreSigner{
		Repo: want.Repo, Tag: want.canonicalTag(), Workflow: cvmimageReleaseWorkflow,
		RepoID: cvmimageRepoID, OwnerID: tinfoilGitHubOwnerID,
	})
	if err != nil {
		return nil, fmt.Errorf("registry: runtime %s: %w", want.Tag, err)
	}
	if st.PredicateType != slsaProvenanceV1 {
		return nil, fmt.Errorf("registry: runtime predicate %q", st.PredicateType)
	}
	if err := checkNamedSubject(st, runtimeManifestName(want.Tag), want.Digest); err != nil {
		return nil, fmt.Errorf("registry: runtime %s: %w", want.Tag, err)
	}

	return checkRuntimeManifest(c.ManifestBase64, want.Tag)
}

// checkRuntimeManifest reads the measurements a runtime manifest predicts.
// Apart from verifyRegistryRuntime so the checks can be tested: there, the
// manifest's digest refuses any edit first.
func checkRuntimeManifest(raw []byte, tag string) (*runtimeManifest, error) {
	var m runtimeManifest
	if err := jsonv2.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("registry: runtime manifest: %w", err)
	}
	if m.Version != tag {
		return nil, fmt.Errorf("registry: runtime manifest is version %q, the release is %q", m.Version, tag)
	}
	if m.IGVM.FormatVersion != 1 {
		return nil, fmt.Errorf("registry: runtime manifest IGVM format %d", m.IGVM.FormatVersion)
	}
	td := m.IGVM.TDXLaunch
	for name, v := range map[string]string{"mrtd": td.MRTD, "rtmr0": td.RTMR0, "rtmr1": td.RTMR1, "rtmr2": td.RTMR2, "rtmr3": td.RTMR3, "snp measurement": m.IGVM.SNPLaunch.Measurement} {
		if !hex48.MatchString(v) {
			return nil, fmt.Errorf("registry: runtime manifest %s is not 48 bytes of lowercase hex", name)
		}
	}
	// A registry runtime boots everything from the IGVM image, which MRTD
	// covers; the config is bound through MRCONFIGID. Nothing it runs
	// extends an RTMR, so a manifest predicting one is not this design.
	zero := strings.Repeat("0", 96)
	if td.RTMR0 != zero || td.RTMR1 != zero || td.RTMR2 != zero || td.RTMR3 != zero {
		return nil, errors.New("registry: runtime manifest predicts extended RTMRs")
	}
	return &m, nil
}

// tdxPlatformPolicy is one TDX machine class in the platform endorsements.
type tdxPlatformPolicy struct {
	QEVendorID                     string `json:"qe_vendor_id"`
	MinimumTEETCBSVN               string `json:"minimum_tee_tcb_svn"`
	MRSeam                         string `json:"mr_seam"`
	TDAttributes                   string `json:"td_attributes"`
	XFAM                           string `json:"xfam"`
	MinimumTCBEvaluationDataNumber *int   `json:"minimum_tcb_evaluation_data_number"`

	// PlatformMeasurements would predict MRTD and RTMR0 from the platform
	// release. A registry config predicts them from its runtime, and a
	// policy carrying both is ambiguous about which binds, so it is refused
	// (as tinfoil-go refuses it).
	PlatformMeasurements json.RawMessage `json:"platform_measurements"`
}

type platformPolicies struct {
	Format   string            `json:"format"`
	Machines map[string]string `json:"machines"`
	Policies map[string]struct {
		Platform string             `json:"platform"`
		TDX      *tdxPlatformPolicy `json:"tdx"`
		SEVSNP   json.RawMessage    `json:"sev_snp"`
	} `json:"policies"`
}

// verifyRegistryPlatform checks the "platform" collateral and returns the
// policies it endorses, with its release for the freshness check.
func verifyRegistryPlatform(trust *registryTrust, raw json.RawMessage) (*platformPolicies, tinfoilRelease, error) {
	var rel tinfoilRelease
	if err := json.Unmarshal(raw, &rel); err != nil {
		return nil, rel, fmt.Errorf("registry: platform collateral: %w", err)
	}
	if rel.Repo != tinfoilRuntimeRepo || !strings.HasPrefix(rel.Tag, tinfoilPlatformTagPrefix) ||
		!registryRuntimeTag.MatchString(strings.TrimPrefix(rel.Tag, tinfoilPlatformTagPrefix)) || !registryDigestHex.MatchString(rel.Digest) {
		return nil, rel, fmt.Errorf("registry: platform collateral %q@%q is not a cvmimage platform release", rel.Repo, rel.Tag)
	}
	st, err := verifySigstoreBundle(trust.sigstore, rel.SigstoreBundle, sigstoreSigner{
		Repo: rel.Repo, Tag: rel.Tag, Workflow: cvmimagePlatformWorkflow,
		RepoID: cvmimageRepoID, OwnerID: tinfoilGitHubOwnerID,
	})
	if err != nil {
		return nil, rel, fmt.Errorf("registry: platform %s: %w", rel.Tag, err)
	}
	p, err := checkPlatformStatement(st, rel)
	return p, rel, err
}

// checkPlatformStatement reads the policies from a verified platform
// statement. Apart from verifyRegistryPlatform so the checks can be tested:
// there, the signature refuses any edit first.
func checkPlatformStatement(st *inTotoStatement, rel tinfoilRelease) (*platformPolicies, error) {
	if st.PredicateType != platformEndorsementsV2 {
		return nil, fmt.Errorf("registry: platform predicate %q", st.PredicateType)
	}
	if len(st.Subject) != 1 {
		return nil, errors.New("registry: platform statement must name one artifact")
	}
	if err := checkNamedSubject(st, platformEndorsementsName, rel.Digest); err != nil {
		return nil, fmt.Errorf("registry: platform %s: %w", rel.Tag, err)
	}
	var p platformPolicies
	if err := json.Unmarshal(st.Predicate, &p); err != nil {
		return nil, fmt.Errorf("registry: platform policies: %w", err)
	}
	if p.Format != platformEndorsementsV2 {
		return nil, fmt.Errorf("registry: platform policies are format %q", p.Format)
	}
	return &p, nil
}

// tdxPolicyFor returns the TDX policy for the machine whose PCK certificate
// carries ppid. A machine the platform does not list is refused: the policy
// is per machine class because the TDX module and firmware differ by class.
func (p *platformPolicies) tdxPolicyFor(ppid string) (*tdxPlatformPolicy, string, error) {
	class, ok := p.Machines[ppid]
	if !ok {
		return nil, "", fmt.Errorf("registry: platform endorsements do not list TDX machine %s", ppid)
	}
	pol, ok := p.Policies[class]
	if !ok || pol.Platform != "tdx" || pol.TDX == nil {
		return nil, "", fmt.Errorf("registry: machine class %q has no TDX policy", class)
	}
	t := pol.TDX
	for name, f := range map[string]struct {
		v string
		n int
	}{
		"qe_vendor_id": {t.QEVendorID, 16}, "minimum_tee_tcb_svn": {t.MinimumTEETCBSVN, 16}, "mr_seam": {t.MRSeam, 48},
		"td_attributes": {t.TDAttributes, 8}, "xfam": {t.XFAM, 8},
	} {
		if b, err := hex.DecodeString(f.v); err != nil || len(b) != f.n || f.v != strings.ToLower(f.v) {
			return nil, "", fmt.Errorf("registry: machine class %q: %s is not %d bytes of lowercase hex", class, name, f.n)
		}
	}
	if t.MinimumTCBEvaluationDataNumber == nil || *t.MinimumTCBEvaluationDataNumber < 0 {
		return nil, "", fmt.Errorf("registry: machine class %q names no TCB evaluation floor", class)
	}
	if len(t.PlatformMeasurements) != 0 {
		return nil, "", fmt.Errorf("registry: machine class %q predicts platform measurements, which a registry runtime predicts", class)
	}
	return t, class, nil
}

// snpPlatformTCB is a TCB floor as a platform policy writes it.
type snpPlatformTCB struct {
	FMC   uint8 `json:"fmc_spl"`
	BL    uint8 `json:"bl_spl"`
	TEE   uint8 `json:"tee_spl"`
	SNP   uint8 `json:"snp_spl"`
	Ucode uint8 `json:"ucode_spl"`
}

func (t snpPlatformTCB) turin() turinTCB {
	return turinTCB{FMC: t.FMC, BL: t.BL, TEE: t.TEE, SNP: t.SNP, Ucode: t.Ucode}
}

// snpPlatformPolicy is one SEV-SNP machine class in the platform
// endorsements. It is decoded strictly: a field this code does not know is a
// requirement it would not enforce.
type snpPlatformPolicy struct {
	MinimumBuild      uint8          `json:"minimum_build"`
	MinimumAPIVersion string         `json:"minimum_api_version"`
	MinimumABIVersion string         `json:"minimum_abi_version"`
	MinimumGuestSVN   uint32         `json:"minimum_guest_svn"`
	MinimumTCB        snpPlatformTCB `json:"minimum_tcb"`
	MinimumLaunchTCB  snpPlatformTCB `json:"minimum_launch_tcb"`
	GuestPolicy       struct {
		Debug        bool `json:"debug"`
		SMT          bool `json:"smt"`
		MigrateMA    bool `json:"migrate_ma"`
		SingleSocket bool `json:"single_socket"`
	} `json:"guest_policy"`
	PlatformInfo struct {
		SMTEnabled           bool `json:"smt_enabled"`
		TSMEEnabled          bool `json:"tsme_enabled"`
		ECCEnabled           bool `json:"ecc_enabled"`
		RAPLDisabled         bool `json:"rapl_disabled"`
		CiphertextHidingDRAM bool `json:"ciphertext_hiding_dram"`
		AliasCheckComplete   bool `json:"alias_check_complete"`
		IOMMUWriteSafe       bool `json:"iommu_write_safe"`
	} `json:"platform_info"`
	PermitProvisionalFirmware      bool   `json:"permit_provisional_firmware"`
	VMPL                           uint32 `json:"vmpl"`
	ImageID                        string `json:"image_id"`
	FamilyID                       string `json:"family_id"`
	MinimumLaunchMitigationVector  uint64 `json:"minimum_launch_mitigation_vector"`
	MinimumCurrentMitigationVector uint64 `json:"minimum_current_mitigation_vector"`

	apiMajor, apiMinor, abiMajor, abiMinor uint8
	imageID, familyID                      []byte
}

// platformInfoBits is PLATFORM_INFO as the policy says it must read, bits 0
// to 6 (SEV-SNP ABI 56860, Table 24). Bit 7 (TIO_EN) and above have no field
// here, so they must be clear.
func (p *snpPlatformPolicy) platformInfoBits() uint64 {
	var v uint64
	for i, set := range []bool{
		p.PlatformInfo.SMTEnabled, p.PlatformInfo.TSMEEnabled, p.PlatformInfo.ECCEnabled, p.PlatformInfo.RAPLDisabled,
		p.PlatformInfo.CiphertextHidingDRAM, p.PlatformInfo.AliasCheckComplete, p.PlatformInfo.IOMMUWriteSafe,
	} {
		if set {
			v |= 1 << i
		}
	}
	return v
}

// snpVersion reads a "major.minor" firmware or ABI version.
func snpVersion(s string) (major, minor uint8, ok bool) {
	var a, b int
	if n, err := fmt.Sscanf(s, "%d.%d", &a, &b); err != nil || n != 2 || fmt.Sprintf("%d.%d", a, b) != s ||
		a < 0 || a > 255 || b < 0 || b > 255 {
		return 0, 0, false
	}
	return uint8(a), uint8(b), true
}

// snpPolicyFor returns the SEV-SNP policy for the machine whose report
// carries chipID, the twin of tdxPolicyFor: the platform release lists each
// machine by its whole 64-byte CHIP_ID, a Turin's being 8 bytes and 56 zeros.
func (p *platformPolicies) snpPolicyFor(chipID []byte) (*snpPlatformPolicy, string, error) {
	id := hex.EncodeToString(chipID)
	class, ok := p.Machines[id]
	if !ok {
		return nil, "", fmt.Errorf("registry: platform endorsements do not list SEV-SNP machine %s", id)
	}
	pol, ok := p.Policies[class]
	if !ok || pol.Platform != "sev-snp" || len(pol.SEVSNP) == 0 {
		return nil, "", fmt.Errorf("registry: machine class %q has no SEV-SNP policy", class)
	}
	var s snpPlatformPolicy
	if err := jsonv2.Unmarshal(pol.SEVSNP, &s, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, "", fmt.Errorf("registry: machine class %q SEV-SNP policy: %w", class, err)
	}
	var okAPI, okABI bool
	s.apiMajor, s.apiMinor, okAPI = snpVersion(s.MinimumAPIVersion)
	s.abiMajor, s.abiMinor, okABI = snpVersion(s.MinimumABIVersion)
	if !okAPI || !okABI {
		return nil, "", fmt.Errorf("registry: machine class %q names no firmware or ABI version floor", class)
	}
	for name, f := range map[string]struct {
		v    string
		into *[]byte
	}{"image_id": {s.ImageID, &s.imageID}, "family_id": {s.FamilyID, &s.familyID}} {
		b, err := hex.DecodeString(f.v)
		if err != nil || len(b) != 16 || f.v != strings.ToLower(f.v) {
			return nil, "", fmt.Errorf("registry: machine class %q: %s is not 16 bytes of lowercase hex", class, name)
		}
		*f.into = b
	}
	return &s, class, nil
}

// registryGitHubBuild is a container's provenance requirement: the build
// that must have produced its image.
type registryGitHubBuild struct {
	Commit       string `json:"commit"`
	Ref          string `json:"ref"`
	Repository   string `json:"repository"`
	RepositoryID string `json:"repository_id"`
	Workflow     string `json:"workflow"`
}

// registryContainer is one container the config runs.
type registryContainer struct {
	Image      string `json:"image"`
	Provenance struct {
		GitHub *registryGitHubBuild `json:"github"`
	} `json:"-"`
}

// checkRegistryConfigPins holds the endorsed config to pinning what it runs:
// every image by digest and every weights repository by commit. Without it
// the measurement says "whatever those names resolved to at boot", which
// nobody can reproduce. It returns the containers for the provenance check.
//
// The config is parsed with json/v2's defaults, which match names exactly and
// refuse a duplicate: v1 folds case and keeps the last duplicate, so a config
// carrying "containers" and "Containers" would have these checks read one
// list while the runtime boots the other. A provenance requirement of any
// shape but the one read here is refused, as tinfoil-go refuses it, so a
// kind of requirement this code does not know is never taken as met.
func checkRegistryConfigPins(cfg []byte) ([]registryContainer, error) {
	var c struct {
		Containers []struct {
			Image      string         `json:"image"`
			Provenance jsontext.Value `json:"provenance"`
		} `json:"containers"`
		Models []struct {
			Repo string `json:"repo"`
		} `json:"models"`
	}
	if err := jsonv2.Unmarshal(cfg, &c); err != nil {
		return nil, fmt.Errorf("registry: config: %w", err)
	}
	if len(c.Containers) == 0 {
		return nil, errors.New("registry: config runs no container")
	}
	containers := make([]registryContainer, len(c.Containers))
	for i, ct := range c.Containers {
		if !pinnedImage.MatchString(ct.Image) {
			return nil, fmt.Errorf("registry: config runs image %q, which is not pinned by digest", ct.Image)
		}
		containers[i].Image = ct.Image
		if len(ct.Provenance) == 0 {
			continue
		}
		if err := jsonv2.Unmarshal(ct.Provenance, &containers[i].Provenance, jsonv2.RejectUnknownMembers(true)); err != nil {
			return nil, fmt.Errorf("registry: config's provenance for %q is not a GitHub build requirement: %w", ct.Image, err)
		}
	}
	for _, m := range c.Models {
		if !pinnedWeights.MatchString(m.Repo) {
			return nil, fmt.Errorf("registry: config loads %q, which is not pinned to a commit", m.Repo)
		}
	}
	return containers, nil
}

// verifyContainerProvenance holds each container's image to a build of the
// commit its config names, by the workflow it names, in the repository it
// names. That is what ties the measured config to source: the config pins an
// image digest, and this says which source produced those bytes.
//
// Every container must carry provenance. All of Tinfoil's do (2026-12-10), so
// one without is a config this check cannot account for.
func verifyContainerProvenance(trust *registryTrust, doc *TinfoilDocument, containers []registryContainer) error {
	for _, ct := range containers {
		gh := ct.Provenance.GitHub
		if gh == nil {
			return fmt.Errorf("registry: container %s carries no build provenance", ct.Image)
		}
		tag, ok := strings.CutPrefix(gh.Ref, "refs/tags/")
		if !ok || tag == "" || !gitCommit.MatchString(gh.Commit) || gh.RepositoryID == "" || gh.Workflow == "" || !strings.HasPrefix(gh.Repository, "tinfoilsh/") {
			return fmt.Errorf("registry: container %q names provenance %q this check cannot hold it to", ct.Image, *gh)
		}
		digest := pinnedImage.FindStringSubmatch(ct.Image)[1]
		var col struct {
			Digest         string          `json:"digest"`
			SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
		}
		if ok, err := doc.collateral("container:sha256:"+digest, &col); err != nil {
			return err
		} else if !ok {
			return fmt.Errorf("registry: document carries no provenance for image %s", ct.Image)
		}
		if col.Digest != digest {
			return fmt.Errorf("registry: provenance for %s names digest %s", ct.Image, col.Digest)
		}
		st, err := verifySigstoreStatement(trust.sigstore, col.SigstoreBundle, sigstoreSigner{
			Repo: gh.Repository, Tag: tag, Workflow: gh.Workflow, Commit: gh.Commit,
			RepoID: gh.RepositoryID, OwnerID: tinfoilGitHubOwnerID,
		}, digest)
		if err != nil {
			return fmt.Errorf("registry: provenance for %s: %w", ct.Image, err)
		}
		if st.PredicateType != slsaProvenanceV1 {
			return fmt.Errorf("registry: provenance for %s is %q", ct.Image, st.PredicateType)
		}
		if name, _, _ := strings.Cut(ct.Image, "@"); st.Subject[0].Name != name {
			return fmt.Errorf("registry: provenance names image %q, the config runs %q", st.Subject[0].Name, name)
		}
	}
	return nil
}
