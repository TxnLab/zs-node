/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	tdxabi "github.com/google/go-tdx-guest/abi"
	tdxvalidate "github.com/google/go-tdx-guest/validate"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// A Tinfoil enclave released through the config registry rather than as a
// GitHub release of its own repository: every model replica since 2026-12.
//
// WHAT BINDS WHAT. The hardware measures two things: the boot image (MRTD)
// and the config's sha256 (MRCONFIGID). The runtime release predicts MRTD,
// and the registry endorses the config. So the chain is quote → MRTD → a
// cvmimage runtime release, and quote → MRCONFIGID → a registry-endorsed
// config, which in turn pins its runtime, its images by digest (each with
// build provenance) and its weights by commit. The platform release says
// which TDX module and firmware each machine class must run.
//
// SEV-SNP replicas are refused here. Every one observed is AMD Turin
// (2026-12-10), which this build's SNP verifier cannot check (tinfoil.go,
// checkTinfoilSNP), and no Genoa replica exists to test the HOST_DATA
// binding against.

// tinfoilRegistryCollateral is the collateral format a registry enclave's
// document declares.
const tinfoilRegistryCollateral = "https://tinfoil.sh/predicate/attestation-collaterals/v3"

// oidSGXPPID is the PPID entry in a PCK certificate's SGX extension: the
// platform's identity, which the platform release keys machine classes by.
var oidSGXPPID = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1, 1}

// TDX quote offsets (Intel TDX DCAP Quote Library, TD Quote Body v4) not
// exposed by attest.
const (
	tdxQuoteHeaderLen = 48
	tdxBodyMRConfigID = 184
)

// ErrTinfoilPlatformUnsupported is a replica on hardware this build cannot
// appraise. It is a refusal like any other, but the gateway gate reports it
// apart: a model whose every replica runs there has nothing wrong with it that
// an operator can fix.
var ErrTinfoilPlatformUnsupported = errors.New("upstreamattest: unsupported platform")

// AppraiseTinfoilReplica checks a registry enclave's document fetched with
// nonceHex: its hardware, its runtime and platform releases, and a registry
// endorsement of its config under project, which must be one of
// pol.ModelRepos.
func AppraiseTinfoilReplica(ctx context.Context, doc *TinfoilDocument, nonceHex, project string, pol TinfoilPolicy, now time.Time) (*Verdict, error) {
	if !slices.Contains(pol.ModelRepos, project) {
		return nil, fmt.Errorf("upstreamattest: tinfoil project %q is not in require_model_repos", project)
	}
	b, err := bindTinfoilDocument(doc, nonceHex)
	if err != nil {
		return nil, err
	}
	if doc.CollateralFormat != tinfoilRegistryCollateral {
		return nil, fmt.Errorf("upstreamattest: tinfoil document's collateral format is %q, want the registry's", doc.CollateralFormat)
	}
	return appraiseRegistry(ctx, doc, b, project, pol, now)
}

// tinfoilBinding is what every V3 document's checks start from: the
// hardware report and the report data it must carry.
type tinfoilBinding struct {
	report []byte
	want   []byte // REPORT_DATA: our nonce and the sections' hashes
	cm     []byte // crypto_material, as served
	cmSum  [sha256.Size]byte
	de     []byte // device_evidence, as served
	// nonceHex is ours, which the REPORT_DATA and every GPU's report carry.
	nonceHex string
}

func appraiseRegistry(ctx context.Context, doc *TinfoilDocument, b *tinfoilBinding, project string, pol TinfoilPolicy, now time.Time) (*Verdict, error) {
	trust := pol.registry
	if trust == nil {
		trust = publicRegistryTrust
	}

	// 1. The config, and who endorsed it under which name.
	cfgRaw, ok := doc.collateralRaw("tinfoil-config")
	if !ok {
		return nil, errors.New("upstreamattest: tinfoil registry document carries no config endorsement")
	}
	rc, err := verifyRegistryConfig(trust, cfgRaw, now)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}
	if rc.Project != project {
		return nil, fmt.Errorf("upstreamattest: tinfoil enclave's config is endorsed for %q, not %q", rc.Project, project)
	}
	containers, err := checkRegistryConfigPins(rc.Config)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}

	// 2. The runtime it pins, and that the registry still approves it.
	rtRaw, ok := doc.collateralRaw("runtime")
	if !ok {
		return nil, errors.New("upstreamattest: tinfoil registry document carries no runtime release")
	}
	manifest, err := verifyRegistryRuntime(trust, rtRaw, rc.Runtime)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}
	rtFreshRaw, ok := doc.collateralRaw("runtime-freshness")
	if !ok {
		return nil, errors.New("upstreamattest: tinfoil registry document carries no runtime approval")
	}
	rtApproved, err := verifyArtifactFreshness(trust, rtFreshRaw, registryArtifact{
		Kind: "runtime", Repo: rc.Runtime.Repo, Tag: rc.Runtime.canonicalTag(),
		Name: runtimeManifestName(rc.Runtime.Tag), Digest: rc.Runtime.Digest,
	}, now)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}

	// 3. The platform policy, likewise approved.
	plRaw, ok := doc.collateralRaw("platform")
	if !ok {
		return nil, errors.New("upstreamattest: tinfoil registry document carries no platform release")
	}
	platform, plRel, err := verifyRegistryPlatform(trust, plRaw)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}
	plFreshRaw, ok := doc.collateralRaw("platform-freshness")
	if !ok {
		return nil, errors.New("upstreamattest: tinfoil registry document carries no platform approval")
	}
	plApproved, err := verifyArtifactFreshness(trust, plFreshRaw, registryArtifact{
		Kind: "platform", Repo: plRel.Repo, Tag: plRel.Tag, Name: platformEndorsementsName, Digest: plRel.Digest,
	}, now)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}

	// 4. Where the images came from.
	if err := verifyContainerProvenance(trust, doc, containers); err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}

	// 5. The hardware, offline.
	measurements := map[string]string{
		"runtime":  rc.Runtime.Tag,
		"platform": plRel.Tag,
	}
	var vendorCheck func() error
	switch doc.CPUEvidence.Format {
	case tinfoilTDXQuote:
		class, err := checkRegistryTDX(b, manifest, platform, rc.Digest)
		if err != nil {
			return nil, err
		}
		measurements["mrtd"] = manifest.IGVM.TDXLaunch.MRTD
		measurements["mrconfigid"] = hex.EncodeToString(rc.Digest[:])
		measurements["machine_class"] = class
		vendorCheck = func() error {
			if pol.VerifyTDX == nil {
				return errors.New("upstreamattest: no TDX chain verifier configured")
			}
			return pol.VerifyTDX(ctx, b.report)
		}
	case tinfoilSNPReport:
		if len(b.report) <= snpCPUIDFamilyOff || b.report[snpCPUIDFamilyOff] != snpFamilyTurin {
			// Genoa and Milan registry enclaves have not been seen, and their
			// TCB layout is go-sev-guest's, not checkTurinFirmware's.
			return nil, fmt.Errorf("%w: tinfoil registry enclave on SEV-SNP but not AMD Turin, which this build does not appraise", ErrTinfoilPlatformUnsupported)
		}
		class, e, err := checkRegistrySNP(doc, b, manifest, platform, rc.Digest)
		if err != nil {
			return nil, err
		}
		measurements["snp_measurement"] = manifest.IGVM.SNPLaunch.Measurement
		measurements["host_data"] = hex.EncodeToString(rc.Digest[:])
		measurements["machine_class"] = class
		vendorCheck = func() error {
			if pol.VerifyTurin == nil {
				return errors.New("upstreamattest: no AMD Turin verifier configured")
			}
			return pol.VerifyTurin(ctx, b.report, e, now)
		}
	default:
		return nil, fmt.Errorf("upstreamattest: tinfoil cpu evidence format %q", doc.CPUEvidence.Format)
	}

	// The GPUs, offline: their reports for our nonce, signed under NVIDIA's
	// device root, in a mode that keeps the prompt encrypted between them,
	// on drivers at or above the floor.
	check := checkNVIDIAGPUs
	if pol.noDriverFloor {
		check = checkNVIDIAGPUsAnyDriver
	}
	gpus, err := check(b.de, b.nonceHex, now)
	if err != nil {
		return nil, err
	}
	gpuSummary(gpus, measurements)

	spki, err := tinfoilTLSKey(b.cm)
	if err != nil {
		return nil, err
	}
	hpkeKey, err := tinfoilHPKEKey(b.cm)
	if err != nil {
		return nil, err
	}

	// 6. The vendors, last: the only network steps (AppraiseTinfoil, step
	// 6). Both run, and a refusal from either outranks an outage at the
	// other, so neither vendor's outage can stand in for the other's verdict.
	cpuErr := vendorCheck()
	gpuErr := errors.New("upstreamattest: no NVIDIA GPU verifier configured")
	if pol.VerifyGPUs != nil {
		gpuErr = pol.VerifyGPUs(ctx, gpus, now)
	}
	for _, err := range []error{cpuErr, gpuErr} {
		if err != nil && !unreachable(err) {
			return nil, err
		}
	}
	if err := errors.Join(cpuErr, gpuErr); err != nil {
		return nil, err
	}

	// The verdict lasts as long as every approval it rests on, and no
	// longer than a router verdict would.
	notAfter := now.Add(tinfoilVerdictLifetime)
	for _, at := range []time.Time{rc.ApprovedAt, rtApproved, plApproved} {
		notAfter = minTime(notAfter, at.Add(registryMaxAge))
	}
	return &Verdict{
		KeysetDigest: "sha256:" + hex.EncodeToString(b.cmSum[:]),
		SPKI:         spki,
		HPKEKey:      hpkeKey,
		NotAfter:     notAfter,
		Measurements: measurements,
		RepoCommit:   rc.Project + "@" + rc.Revision,
		ImageDigest:  hex.EncodeToString(rc.Digest[:]),
		VerifiedAt:   now,
	}, nil
}

// checkRegistryTDX holds a TDX quote to the runtime's MRTD, the config's
// digest in MRCONFIGID, and its machine class's TDX module and attributes. It
// returns the machine class.
func checkRegistryTDX(b *tinfoilBinding, m *runtimeManifest, platform *platformPolicies, cfgDigest [sha256.Size]byte) (string, error) {
	quote := b.report
	if rd, ok := attest.QuoteReportData(quote); !ok || !bytes.Equal(rd, b.want) {
		return "", errors.New("upstreamattest: tinfoil TDX REPORTDATA does not commit to our nonce and the document's sections")
	}
	if err := attest.VerifyNotDebug(quote); err != nil {
		return "", err
	}
	ppid, err := quotePPID(quote)
	if err != nil {
		return "", err
	}
	pol, class, err := platform.tdxPolicyFor(ppid)
	if err != nil {
		return "", fmt.Errorf("upstreamattest: tinfoil %w", err)
	}

	mustHex := func(s string) []byte { v, _ := hex.DecodeString(s); return v }
	configID := make([]byte, 48)
	copy(configID, cfgDigest[:])
	zero48 := make([]byte, 48)
	opts := &tdxvalidate.Options{
		HeaderOptions: tdxvalidate.HeaderOptions{QeVendorID: mustHex(pol.QEVendorID)},
		TdQuoteBodyOptions: tdxvalidate.TdQuoteBodyOptions{
			MinimumTeeTcbSvn: mustHex(pol.MinimumTEETCBSVN),
			MrSeam:           mustHex(pol.MRSeam),
			TdAttributes:     mustHex(pol.TDAttributes),
			Xfam:             mustHex(pol.XFAM),
			MrTd:             mustHex(m.IGVM.TDXLaunch.MRTD),
			MrConfigID:       configID,
			MrOwner:          zero48,
			MrOwnerConfig:    zero48,
			Rtmrs:            [][]byte{zero48, zero48, zero48, zero48},
			ReportData:       b.want,
		},
	}
	// The policy's minimum_tcb_evaluation_data_number is not applied here.
	// It exists to stop a verifier judging the TCB against Intel collateral
	// older than that evaluation; ours fetches Intel's current collateral
	// live and go-tdx-guest requires the platform, QE and TDX module all
	// UpToDate under it (verifyChain), which no older evaluation can loosen.
	if err := validateTDXQuote(quote, opts); err != nil {
		return "", fmt.Errorf("upstreamattest: tinfoil TDX quote is not %s's measurement under machine class %s: %w", m.Version, class, err)
	}
	// Belt and braces on the one field that names the config: validate
	// compares it, and this compares it again from the raw bytes, so a
	// library change that stopped checking it cannot pass silently.
	off := tdxQuoteHeaderLen + tdxBodyMRConfigID
	if len(quote) < off+48 || !bytes.Equal(quote[off:off+48], configID) {
		return "", errors.New("upstreamattest: tinfoil TDX MRCONFIGID is not the endorsed config's digest")
	}
	return class, nil
}

// SEV-SNP guest policy bits (SEV-SNP ABI 56860, Table 9) beyond those named
// in tinfoil.go. Bits 0-15 are the ABI version; bit 17 is reserved, set.
const (
	snpPolicySMTBit          = 16
	snpPolicyReservedBit     = 17
	snpPolicySingleSocketBit = 20
)

// checkRegistrySNP holds a Turin report to the runtime's launch measurement,
// the config's digest in HOST_DATA, and its machine class's policy, all
// offline. It returns the machine class and the endorsement the vendor check
// (TinfoilPolicy.VerifyTurin) runs over.
func checkRegistrySNP(doc *TinfoilDocument, b *tinfoilBinding, m *runtimeManifest, platform *platformPolicies, cfgDigest [sha256.Size]byte) (string, SNPEndorsement, error) {
	var none SNPEndorsement
	r, err := parseTurinReport(b.report)
	if err != nil {
		return "", none, err
	}
	if !bytes.Equal(r.reportData, b.want) {
		return "", none, errors.New("upstreamattest: tinfoil SNP REPORT_DATA does not commit to our nonce and the document's sections")
	}
	if hex.EncodeToString(r.measurement) != m.IGVM.SNPLaunch.Measurement {
		return "", none, fmt.Errorf("upstreamattest: tinfoil SNP MEASUREMENT is not %s's launch measurement", m.Version)
	}
	// HOST_DATA is the config binding on SEV-SNP, as MRCONFIGID is on TDX:
	// the host writes it at launch and the guest cannot change it.
	if !bytes.Equal(r.hostData, cfgDigest[:]) {
		return "", none, errors.New("upstreamattest: tinfoil SNP HOST_DATA is not the endorsed config's digest")
	}
	pol, class, err := platform.snpPolicyFor(r.chipID)
	if err != nil {
		return "", none, fmt.Errorf("upstreamattest: tinfoil %w", err)
	}
	if err := checkTurinGuest(r, pol, class); err != nil {
		return "", none, err
	}
	if err := checkTurinFirmware(r, pol.MinimumTCB.turin(), pol.MinimumLaunchTCB.turin()); err != nil {
		return "", none, err
	}
	e, err := snpEndorsementFrom(doc)
	if err != nil {
		return "", none, err
	}
	return class, e, nil
}

// checkTurinGuest holds the report's guest and platform fields to the
// machine class's policy. Debug and a migration agent are refused whatever
// the policy says, as are a missing alias check and IOMMU write safety: a
// policy is Tinfoil's to write, and these are the node's own floor.
func checkTurinGuest(r *turinReport, pol *snpPlatformPolicy, class string) error {
	fail := func(format string, args ...any) error {
		return fmt.Errorf("upstreamattest: tinfoil SNP report fails machine class %s: "+format, append([]any{class}, args...)...)
	}
	// Every guest policy bit above the ABI version is as the policy says,
	// except that debug and a migration agent are refused whatever it says:
	// either lets code outside the measurement read guest memory. Bit 17 is
	// reserved and reads 1.
	gp := pol.GuestPolicy
	var want uint64
	if gp.SMT {
		want |= 1 << snpPolicySMTBit
	}
	if gp.SingleSocket {
		want |= 1 << snpPolicySingleSocketBit
	}
	if got := r.policy >> 16 &^ (1 << (snpPolicyReservedBit - 16)); got != want>>16 {
		return fail("guest policy %#x is not the policy's (smt %v, single socket %v, no debug, no migration agent, nothing else)",
			r.policy, gp.SMT, gp.SingleSocket)
	}
	abiMinor, abiMajor := uint8(r.policy), uint8(r.policy>>8)
	if abiMajor < pol.abiMajor || (abiMajor == pol.abiMajor && abiMinor < pol.abiMinor) {
		return fail("guest ABI %d.%d is below %s", abiMajor, abiMinor, pol.MinimumABIVersion)
	}
	if r.platformInfo != pol.platformInfoBits() {
		return fail("PLATFORM_INFO %#x is not the policy's %#x", r.platformInfo, pol.platformInfoBits())
	}
	// The node's own floor beside the policy's: the host has finished its
	// memory alias check since reset (BadRAM, AMD-SB-3015), and has the
	// hardware fix for IOMMU writes to guest memory (CVE-2023-20585).
	if r.platformInfo>>snpAliasCheckCompleteBit&1 == 0 || r.platformInfo>>snpIOMMUWriteSafeBit&1 == 0 {
		return fail("PLATFORM_INFO %#x lacks the memory alias check or IOMMU write safety", r.platformInfo)
	}
	// Version and build are separate floors, as go-sev-guest (whose fork
	// Tinfoil's own verifier is) applies them: a build number is not ordered
	// within its version.
	build, minor, major := r.currentVer[0], r.currentVer[1], r.currentVer[2]
	if major < pol.apiMajor || (major == pol.apiMajor && minor < pol.apiMinor) || build < pol.MinimumBuild {
		return fail("firmware %d.%d build %d is below %s build %d", major, minor, build, pol.MinimumAPIVersion, pol.MinimumBuild)
	}
	if r.vmpl != pol.VMPL {
		return fail("VMPL %d, want %d", r.vmpl, pol.VMPL)
	}
	if r.guestSVN < pol.MinimumGuestSVN {
		return fail("guest SVN %d is below %d", r.guestSVN, pol.MinimumGuestSVN)
	}
	if !bytes.Equal(r.imageID, pol.imageID) || !bytes.Equal(r.familyID, pol.familyID) {
		return fail("IMAGE_ID or FAMILY_ID is not the policy's")
	}
	// No ID block and no author key: the measurement is the whole identity,
	// and the report must be signed by the chip's VCEK (signing key 0) with
	// its chip key unmasked.
	if r.keyFlags != 0 || !allZero(r.idKeyDigest) || !allZero(r.authorKeyDigest) {
		return fail("the report names an ID block, an author key, a masked chip key or a non-VCEK signing key")
	}
	if r.launchMit&pol.MinimumLaunchMitigationVector != pol.MinimumLaunchMitigationVector ||
		r.currentMit&pol.MinimumCurrentMitigationVector != pol.MinimumCurrentMitigationVector {
		return fail("mitigation vectors launch %#x, current %#x lack the policy's", r.launchMit, r.currentMit)
	}
	return nil
}

// validateTDXQuote parses and validates a quote that has not yet been
// authenticated. go-tdx-guest panics on some short or inconsistent quotes,
// and the document arrives over an unpinned fetch, so a panic here is a
// refusal rather than a crashed node.
func validateTDXQuote(quote []byte, opts *tdxvalidate.Options) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("malformed quote: %v", r)
		}
	}()
	pq, err := tdxabi.QuoteToProto(quote)
	if err != nil {
		return err
	}
	return tdxvalidate.TdxQuote(pq, opts)
}

// quotePPID reads the PPID from the leaf PCK certificate the quote embeds,
// as lowercase hex. It only picks which policy applies: the chain itself is
// checked by verifyChain, and a forged PPID names a machine class whose
// policy the quote must then still satisfy.
func quotePPID(quote []byte) (string, error) {
	chain, ok := attest.QuotePCKCertChain(quote)
	if !ok {
		return "", errors.New("upstreamattest: tinfoil TDX quote carries no PCK certificate chain")
	}
	blk, _ := pem.Decode(chain)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return "", errors.New("upstreamattest: tinfoil PCK chain is not PEM")
	}
	cert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return "", fmt.Errorf("upstreamattest: tinfoil PCK certificate: %w", err)
	}
	return certPPID(cert)
}

// certPPID reads the one PPID a PCK certificate's SGX extension carries.
func certPPID(cert *x509.Certificate) (string, error) {
	ppid := ""
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSGXExtension) {
			continue
		}
		var seq []asn1.RawValue
		if _, err := asn1.Unmarshal(ext.Value, &seq); err != nil {
			return "", fmt.Errorf("upstreamattest: tinfoil SGX extension: %w", err)
		}
		for _, el := range seq {
			var kv struct {
				Type  asn1.ObjectIdentifier
				Value asn1.RawValue
			}
			if _, err := asn1.Unmarshal(el.FullBytes, &kv); err != nil {
				continue
			}
			if kv.Type.Equal(oidSGXPPID) {
				if ppid != "" || len(kv.Value.Bytes) != 16 || kv.Value.Tag != asn1.TagOctetString {
					return "", errors.New("upstreamattest: tinfoil PCK certificate's PPID is malformed")
				}
				ppid = hex.EncodeToString(kv.Value.Bytes)
			}
		}
	}
	if ppid == "" {
		return "", errors.New("upstreamattest: tinfoil PCK certificate carries no PPID")
	}
	return ppid, nil
}

var oidSGXExtension = asn1.ObjectIdentifier{1, 2, 840, 113741, 1, 13, 1}

// tinfoilTLSKey reads the TLS key fingerprint crypto_material attests.
func tinfoilTLSKey(cm []byte) (string, error) {
	var crypto tinfoilSection
	if err := json.Unmarshal(cm, &crypto); err != nil {
		return "", fmt.Errorf("upstreamattest: tinfoil crypto_material: %w", err)
	}
	var spki string
	for _, it := range crypto.Items {
		if it.ID == "tls" {
			if err := json.Unmarshal(it.Data, &spki); err != nil {
				return "", fmt.Errorf("upstreamattest: tinfoil tls item: %w", err)
			}
		}
	}
	if b, err := hex.DecodeString(spki); err != nil || len(b) != sha256.Size {
		return "", fmt.Errorf("upstreamattest: tinfoil document attests no TLS key fingerprint (%q)", spki)
	}
	return strings.ToLower(spki), nil
}

// tinfoilHPKEKeyKEMs maps crypto_material's HPKE key formats to their KEMs.
var tinfoilHPKEKeyKEMs = map[string]uint16{
	"https://tinfoil.sh/key/x25519-hpke/v1":          ehbp.KEMX25519,
	"https://tinfoil.sh/key/mlkem768-x25519-hpke/v1": ehbp.KEMMLKEM768X25519,
}

// tinfoilHPKEKey reads the HPKE key crypto_material attests, the key the
// gateway seals each prompt to. An "hpke-pq" key (hybrid ML-KEM only) is
// preferred over "hpke" when present, as tinfoil-go's transport prefers it:
// sealing to X25519 beside it would leave recorded prompts open to a future
// break of X25519 alone. A replica with neither is refused, since there is
// nowhere to seal; one repeating either is refused rather than have the node
// pick.
func tinfoilHPKEKey(cm []byte) (*ehbp.PublicKey, error) {
	var crypto struct {
		Items []struct {
			ID     string `json:"id"`
			Format string `json:"format"`
			Data   string `json:"data"`
		} `json:"items"`
	}
	if err := json.Unmarshal(cm, &crypto); err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil crypto_material: %w", err)
	}
	keys := map[string]*ehbp.PublicKey{}
	for _, it := range crypto.Items {
		if it.ID != "hpke" && it.ID != "hpke-pq" {
			continue
		}
		if keys[it.ID] != nil {
			return nil, fmt.Errorf("upstreamattest: tinfoil document attests two %q keys", it.ID)
		}
		kem, ok := tinfoilHPKEKeyKEMs[it.Format]
		if !ok || (it.ID == "hpke-pq" && kem != ehbp.KEMMLKEM768X25519) {
			return nil, fmt.Errorf("upstreamattest: tinfoil %q key format %q", it.ID, it.Format)
		}
		raw, err := hex.DecodeString(it.Data)
		if err != nil {
			return nil, fmt.Errorf("upstreamattest: tinfoil %q key: %w", it.ID, err)
		}
		if keys[it.ID], err = ehbp.NewPublicKey(kem, raw); err != nil {
			return nil, fmt.Errorf("upstreamattest: tinfoil %q key: %w", it.ID, err)
		}
	}
	if k := cmp.Or(keys["hpke-pq"], keys["hpke"]); k != nil {
		return k, nil
	}
	return nil, errors.New("upstreamattest: tinfoil document attests no HPKE key")
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
