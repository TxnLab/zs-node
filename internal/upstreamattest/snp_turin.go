/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"
)

// AMD Turin (EPYC 9005) SEV-SNP, checked here rather than by go-sev-guest.
// v0.15.0, its newest release, refuses the Turin VCEK outright (its FMC
// extension and 8-byte hardware ID) and compares every TCB in the
// Milan/Genoa byte layout; the fixes are open upstream PRs. Tinfoil's fork
// carries them, and is the appraised party's code.
//
// The check is the report's own fields, the VCEK's extensions against them,
// the VCEK → ASK → ARK chain against the pinned ARK and ASK, the report's
// signature, and last AMD's CRL.

// Turin ATTESTATION_REPORT fields (SEV-SNP ABI 56860, Table 23) not already
// named in tinfoil.go.
const (
	snpVersionOff         = 0x00
	snpGuestSVNOff        = 0x04
	snpFamilyIDOff        = 0x10
	snpImageIDOff         = 0x20
	snpVMPLOff            = 0x30
	snpSigAlgoOff         = 0x34
	snpCurrentTCBOff      = 0x38
	snpPlatformInfoOff    = 0x40
	snpKeyFlagsOff        = 0x48
	snpHostDataOff        = 0xC0
	snpIDKeyDigestOff     = 0xE0
	snpAuthorKeyDigestOff = 0x110
	snpReportedTCBOff     = 0x180
	snpCPUIDModelOff      = 0x189
	snpCPUIDSteppingOff   = 0x18A
	snpChipIDOff          = 0x1A0
	snpCommittedTCBOff    = 0x1E0
	snpCurrentBuildOff    = 0x1E8 // build, minor, major
	snpCommittedBuildOff  = 0x1EC // build, minor, major
	snpLaunchTCBOff       = 0x1F0
	snpLaunchMitOff       = 0x1F8
	snpCurrentMitOff      = 0x200
	snpSignatureOff       = 0x2A0
	snpReportLen          = 0x4A0

	// snpSigAlgoECDSAP384 is SIGNATURE_ALGO 1: ECDSA P-384 with SHA-384.
	snpSigAlgoECDSAP384 = 1
	// snpTurinChipIDLen is the bytes of CHIP_ID a Turin part fills, and the
	// length of its VCEK's hardware ID. The rest of CHIP_ID is zero.
	snpTurinChipIDLen = 8
	// snpModelTurin is Turin's CPUID model.
	snpModelTurin = 0x02
)

// turinTCB is a TCB_VERSION in Turin's layout (SEV-SNP ABI 56860 rev 1.57,
// Table 4): FMC, bootloader, TEE and SNP in bytes 0 to 3, microcode in byte 7.
// Milan and Genoa put SNP in byte 6 and nothing in bytes 2 and 3, so reading a
// Turin TCB their way finds an SNP level of 0.
type turinTCB struct{ FMC, BL, TEE, SNP, Ucode uint8 }

func (t turinTCB) String() string {
	return fmt.Sprintf("fmc %d, bootloader %d, tee %d, snp %d, microcode %#x", t.FMC, t.BL, t.TEE, t.SNP, t.Ucode)
}

// atLeast reports whether every component of t meets floor's.
func (t turinTCB) atLeast(floor turinTCB) bool {
	return t.FMC >= floor.FMC && t.BL >= floor.BL && t.TEE >= floor.TEE && t.SNP >= floor.SNP && t.Ucode >= floor.Ucode
}

// maxTCB is the component-wise maximum: a floor both a and b set.
func maxTCB(a, b turinTCB) turinTCB {
	return turinTCB{max(a.FMC, b.FMC), max(a.BL, b.BL), max(a.TEE, b.TEE), max(a.SNP, b.SNP), max(a.Ucode, b.Ucode)}
}

// decodeTurinTCB reads a TCB_VERSION. Bytes 4 to 6 are reserved, and a value
// there is refused: it would be a layout this code does not know.
func decodeTurinTCB(raw []byte) (turinTCB, error) {
	if len(raw) != 8 {
		return turinTCB{}, fmt.Errorf("TCB_VERSION is %d bytes", len(raw))
	}
	if raw[4] != 0 || raw[5] != 0 || raw[6] != 0 {
		return turinTCB{}, fmt.Errorf("TCB_VERSION %x sets reserved bytes", raw)
	}
	return turinTCB{FMC: raw[0], BL: raw[1], TEE: raw[2], SNP: raw[3], Ucode: raw[7]}, nil
}

// snpTurinMinimumTCB is the firmware floor per Turin stepping, the Turin
// twin of snpMinimumTCB. A VCEK certifies whatever TCB the host runs, so this
// floor is the only thing that refuses old firmware.
//
// Turin C1 (model 0x02, stepping 1), at TurinPI 1.0.0.B, the newest PI whose
// fixes a live Tinfoil host ran on 2026-12-10:
//   - SNP 7: AMD-SB-3038.
//   - microcode 0x75: AMD-SB-3055 (patch 0x0B002175, Classic C1).
//   - FMC 1, bootloader 3, TEE 3: no bulletin names a Turin floor for these;
//     they are what the SNP-7 hosts run.
//
// Tinfoil's own floor (its platform release's minimum_tcb) is lower, SNP 4,
// and the effective floor is the higher of the two in each component. Hosts
// at SNP 5 (AMD-SB-3058) are refused until Tinfoil updates them.
//
// RAISE IT as Tinfoil's hosts allow: AMD-SB-3059 names SNP 8 and AMD-SB-3061
// microcode 0x76 (TurinPI 1.0.0.C); no live host ran either on 2026-12-10.
// Check a live capture first, for its TCBs and its report version too:
// parseTurinReport refuses a version above 5, so newer firmware that writes a
// newer report is refused whatever the floor. Turin Dense (model 0x11) has
// no row and is refused.
var snpTurinMinimumTCB = map[snpCPU]turinTCB{
	{family: snpFamilyTurin, model: snpModelTurin, stepping: 1}: {FMC: 1, BL: 3, TEE: 3, SNP: 7, Ucode: 0x75}, // Turin C1
}

// turinReport is the fields of a Turin report the appraisal reads.
type turinReport struct {
	raw                                       []byte
	cpu                                       snpCPU
	policy                                    uint64
	guestSVN, vmpl                            uint32
	current, reported, committed, launch      turinTCB
	platformInfo, launchMit, currentMit       uint64
	currentVer, committedVer                  [3]byte // build, minor, major
	familyID, imageID                         []byte
	hostData, measurement, reportData, chipID []byte
	idKeyDigest, authorKeyDigest              []byte
	keyFlags                                  uint32
}

// parseTurinReport reads a report as Turin's. Versions 3 to 5 carry the
// CPUID fields; a later version adds fields this code does not read, so it is
// refused rather than half-read.
func parseTurinReport(raw []byte) (*turinReport, error) {
	if len(raw) != snpReportLen {
		return nil, fmt.Errorf("upstreamattest: SEV-SNP report is %d bytes, want %d", len(raw), snpReportLen)
	}
	le32 := func(off int) uint32 { return binary.LittleEndian.Uint32(raw[off:]) }
	le64 := func(off int) uint64 { return binary.LittleEndian.Uint64(raw[off:]) }
	if v := le32(snpVersionOff); v < 3 || v > 5 {
		return nil, fmt.Errorf("upstreamattest: SEV-SNP report version %d; this build reads versions 3 to 5", v)
	}
	r := &turinReport{
		raw:             raw,
		cpu:             snpCPU{family: raw[snpCPUIDFamilyOff], model: raw[snpCPUIDModelOff], stepping: raw[snpCPUIDSteppingOff]},
		policy:          le64(snpPolicyOff),
		guestSVN:        le32(snpGuestSVNOff),
		vmpl:            le32(snpVMPLOff),
		platformInfo:    le64(snpPlatformInfoOff),
		launchMit:       le64(snpLaunchMitOff),
		currentMit:      le64(snpCurrentMitOff),
		familyID:        raw[snpFamilyIDOff : snpFamilyIDOff+16],
		imageID:         raw[snpImageIDOff : snpImageIDOff+16],
		reportData:      raw[snpReportDataOff : snpReportDataOff+64],
		measurement:     raw[snpMeasurementOff : snpMeasurementOff+48],
		hostData:        raw[snpHostDataOff : snpHostDataOff+32],
		idKeyDigest:     raw[snpIDKeyDigestOff : snpIDKeyDigestOff+48],
		authorKeyDigest: raw[snpAuthorKeyDigestOff : snpAuthorKeyDigestOff+48],
		chipID:          raw[snpChipIDOff : snpChipIDOff+64],
		keyFlags:        le32(snpKeyFlagsOff),
	}
	copy(r.currentVer[:], raw[snpCurrentBuildOff:snpCurrentBuildOff+3])
	copy(r.committedVer[:], raw[snpCommittedBuildOff:snpCommittedBuildOff+3])
	if le32(snpSigAlgoOff) != snpSigAlgoECDSAP384 {
		return nil, fmt.Errorf("upstreamattest: SEV-SNP report signature algorithm %d", le32(snpSigAlgoOff))
	}
	if r.cpu.family != snpFamilyTurin {
		return nil, fmt.Errorf("upstreamattest: SEV-SNP host is CPU family %#x, not Turin", r.cpu.family)
	}
	for _, f := range []struct {
		name string
		off  int
		into *turinTCB
	}{
		{"CURRENT_TCB", snpCurrentTCBOff, &r.current},
		{"REPORTED_TCB", snpReportedTCBOff, &r.reported},
		{"COMMITTED_TCB", snpCommittedTCBOff, &r.committed},
		{"LAUNCH_TCB", snpLaunchTCBOff, &r.launch},
	} {
		t, err := decodeTurinTCB(raw[f.off : f.off+8])
		if err != nil {
			return nil, fmt.Errorf("upstreamattest: SEV-SNP %s: %w", f.name, err)
		}
		*f.into = t
	}
	return r, nil
}

// checkTurinFirmware holds the report's firmware to the stepping's floor
// raised to policyFloor (and launchFloor for the TCB the guest launched on,
// since firmware can be updated under a running guest). Committed must equal
// current, TCB and version both: a provisional update can be rolled back by
// the host.
func checkTurinFirmware(r *turinReport, policyFloor, policyLaunchFloor turinTCB) error {
	pinned, ok := snpTurinMinimumTCB[r.cpu]
	if !ok {
		return fmt.Errorf("upstreamattest: SEV-SNP host is Turin model %#x stepping %d, for which this build has no firmware floor",
			r.cpu.model, r.cpu.stepping)
	}
	floor, launchFloor := maxTCB(pinned, policyFloor), maxTCB(pinned, policyLaunchFloor)
	for _, t := range []struct {
		name  string
		tcb   turinTCB
		floor turinTCB
	}{
		{"current", r.current, floor},
		{"reported", r.reported, floor},
		{"committed", r.committed, floor},
		{"launch", r.launch, launchFloor},
	} {
		if !t.tcb.atLeast(t.floor) {
			return fmt.Errorf("upstreamattest: SEV-SNP %s firmware (%s) is below the floor (%s)", t.name, t.tcb, t.floor)
		}
	}
	if r.committed != r.current || r.committedVer != r.currentVer {
		return errors.New("upstreamattest: SEV-SNP firmware is provisional (committed differs from current), which the host can roll back")
	}
	return nil
}

// AMD KDS certificate extensions (KDS spec 57230, Table 9).
var (
	oidKDSStructVersion = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 1}
	oidKDSProductName   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 2}
	oidKDSTCB           = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3} // .1 BL … .8 ucode, .9 FMC
	oidKDSHWID          = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

// turinVCEK reads a Turin VCEK's extensions: its product, the TCB it
// certifies and the hardware ID it was issued to. Its structure version is 1
// (Turin's), it names no SPL 4, and SPLs 5 to 7 are zero, so a VCEK in
// another layout is refused rather than read as this one. crypto/x509 has
// already refused a certificate that repeats an extension.
func turinVCEK(cert *x509.Certificate) (tcb turinTCB, hwid []byte, err error) {
	spl := map[int]uint8{}
	var product string
	var structVersion int
	for _, ext := range cert.Extensions {
		id := ext.Id
		switch {
		case id.Equal(oidKDSStructVersion):
			if rest, e := asn1.Unmarshal(ext.Value, &structVersion); e != nil || len(rest) != 0 {
				return tcb, nil, errors.New("upstreamattest: Turin VCEK structure version is malformed")
			}
		case id.Equal(oidKDSProductName):
			if len(ext.Value) == 0 || ext.Value[0] != asn1.TagIA5String {
				return tcb, nil, errors.New("upstreamattest: Turin VCEK product name is not an IA5String")
			}
			if rest, e := asn1.UnmarshalWithParams(ext.Value, &product, "ia5"); e != nil || len(rest) != 0 {
				return tcb, nil, errors.New("upstreamattest: Turin VCEK product name is malformed")
			}
		case id.Equal(oidKDSHWID):
			// AMD writes the hardware ID untagged.
			hwid = ext.Value
		case len(id) == len(oidKDSTCB)+1 && id[:len(oidKDSTCB)].Equal(oidKDSTCB):
			n := id[len(oidKDSTCB)]
			var v int
			if rest, e := asn1.Unmarshal(ext.Value, &v); e != nil || len(rest) != 0 || v < 0 || v > 255 {
				return tcb, nil, fmt.Errorf("upstreamattest: Turin VCEK SPL %d is malformed", n)
			}
			spl[n] = uint8(v)
		}
	}
	if structVersion != 1 || product != "Turin" {
		return tcb, nil, fmt.Errorf("upstreamattest: VCEK is for %q (structure version %d), not a Turin VCEK", product, structVersion)
	}
	if len(hwid) != snpTurinChipIDLen {
		return tcb, nil, fmt.Errorf("upstreamattest: Turin VCEK hardware ID is %d bytes", len(hwid))
	}
	for _, n := range []int{9, 1, 2, 3, 8} {
		if _, ok := spl[n]; !ok {
			return tcb, nil, fmt.Errorf("upstreamattest: Turin VCEK carries no SPL %d", n)
		}
	}
	if _, ok := spl[4]; ok {
		return tcb, nil, errors.New("upstreamattest: Turin VCEK carries SPL 4, which Turin's layout does not have")
	}
	for _, n := range []int{5, 6, 7} {
		if spl[n] != 0 {
			return tcb, nil, fmt.Errorf("upstreamattest: Turin VCEK sets reserved SPL %d", n)
		}
	}
	return turinTCB{FMC: spl[9], BL: spl[1], TEE: spl[2], SNP: spl[3], Ucode: spl[8]}, hwid, nil
}

// ReplicaPlatformRefusal says, from a gateway replica's document alone, why
// the node would refuse its platform: nil for Intel TDX, and for AMD Turin
// when the report's firmware meets this build's floor, in either case on GPUs
// whose evidence passes checkNVIDIAGPUs. Nothing is bound to the hardware and
// nothing reaches a vendor, so nil means only that the platform is not the
// reason; it lets zs-node init leave out a model whose every replica boot
// would refuse.
func ReplicaPlatformRefusal(doc *TinfoilDocument) error {
	if err := replicaCPURefusal(doc); err != nil {
		return err
	}
	de, err := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
	if err != nil {
		return fmt.Errorf("%w: its device evidence is not base64", ErrTinfoilPlatformUnsupported)
	}
	if _, err := checkNVIDIAGPUs(de, doc.Challenge.Nonce, time.Now()); err != nil {
		return fmt.Errorf("%w: %s", ErrTinfoilPlatformUnsupported, strings.TrimPrefix(err.Error(), "upstreamattest: "))
	}
	return nil
}

func replicaCPURefusal(doc *TinfoilDocument) error {
	switch doc.CPUEvidence.Format {
	case tinfoilTDXQuote:
		return nil
	case tinfoilSNPReport:
		report, err := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
		if err != nil {
			return fmt.Errorf("%w: its SEV-SNP report is not base64", ErrTinfoilPlatformUnsupported)
		}
		r, err := parseTurinReport(report)
		if err == nil {
			err = checkTurinFirmware(r, turinTCB{}, turinTCB{})
		}
		if err != nil {
			return fmt.Errorf("%w: %s", ErrTinfoilPlatformUnsupported, strings.TrimPrefix(err.Error(), "upstreamattest: "))
		}
		return nil
	}
	// %q: the format is the gateway's, unvetted.
	return fmt.Errorf("%w: evidence format %q", ErrTinfoilPlatformUnsupported, doc.CPUEvidence.Format)
}

// NewTurinVerifier returns a TinfoilPolicy.VerifyTurin. Its CRL, fetched from
// AMD's KDS, is kept until its nextUpdate, so a refresh asks AMD once rather
// than once per Turin replica.
func NewTurinVerifier() func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
	crls := &turinCRL{getter: &snpGetter{client: chainHTTPClient}}
	return func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
		return verifyTurin(ctx, report, e, now, crls)
	}
}

// NewTurinVerifierWithCRL is NewTurinVerifier with crlDER served in place of
// AMD's KDS, for replaying captured documents at their capture time
// (tinfoildiff), when AMD's current CRL postdates them. Every other check is
// the production one.
func NewTurinVerifierWithCRL(crlDER []byte) func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
	crls := &turinCRL{getter: &snpGetter{serve: func(string) ([]byte, error) { return crlDER, nil }}}
	return func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
		return verifyTurin(ctx, report, e, now, crls)
	}
}

// turinCRL fetches, checks and keeps AMD's Turin CRL.
type turinCRL struct {
	getter *snpGetter
	mu     sync.Mutex
	crl    *x509.RevocationList
}

// current returns a CRL valid at now that the ARK signed. A CRL that cannot
// be fetched, does not parse, or is outside its validity window is
// ErrSNPCollateralUnavailable, which the lease rides out: an AMD-side lapse
// (a late reissue, an error page served as 200) is not evidence against any
// host. One the ARK did not sign is a refusal.
func (c *turinCRL) current(ctx context.Context, ark *x509.Certificate, now time.Time) (*x509.RevocationList, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.crl != nil && crlValidAt(c.crl, now) {
		return c.crl, nil
	}
	der, err := c.getter.get(ctx, turinCRLURL)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSNPCollateralUnavailable, err)
	}
	crl, err := checkTurinCRL(der, ark, now)
	if err != nil {
		return nil, err
	}
	if !crl.NextUpdate.IsZero() {
		c.crl = crl
	}
	return crl, nil
}

func crlValidAt(crl *x509.RevocationList, now time.Time) bool {
	return !now.Before(crl.ThisUpdate) && (crl.NextUpdate.IsZero() || !now.After(crl.NextUpdate))
}

// checkTurinCRL parses der and checks it is the ARK's and current at now.
func checkTurinCRL(der []byte, ark *x509.Certificate, now time.Time) (*x509.RevocationList, error) {
	crl, err := x509.ParseRevocationList(der)
	if err != nil {
		return nil, fmt.Errorf("%w: AMD Turin CRL: %v", ErrSNPCollateralUnavailable, err)
	}
	if err := crl.CheckSignatureFrom(ark); err != nil {
		return nil, fmt.Errorf("upstreamattest: AMD Turin CRL is not signed by the Turin ARK: %w", err)
	}
	if !crlValidAt(crl, now) {
		return nil, fmt.Errorf("%w: AMD Turin CRL is valid %s to %s", ErrSNPCollateralUnavailable, crl.ThisUpdate, crl.NextUpdate)
	}
	return crl, nil
}

// askRevoked refuses an ASK the CRL lists.
func askRevoked(crl *x509.RevocationList, ask *x509.Certificate) error {
	for _, rev := range crl.RevokedCertificateEntries {
		if rev.SerialNumber.Cmp(ask.SerialNumber) == 0 {
			return errors.New("upstreamattest: AMD has revoked its Turin ASK")
		}
	}
	return nil
}

// verifyTurin is AMD's half of a Turin report: the VCEK's chain to the
// pinned roots, the VCEK's TCB and hardware ID against the report's, the
// report's signature, and last the CRL from AMD's KDS, the only network step.
// The firmware floor and the guest's own fields are the caller's
// (checkTurinFirmware, checkRegistrySNP), which need no vendor.
func verifyTurin(ctx context.Context, report []byte, e SNPEndorsement, now time.Time, crls *turinCRL) error {
	ctx, cancel := context.WithTimeout(ctx, snpBudget)
	defer cancel()

	r, err := parseTurinReport(report)
	if err != nil {
		return err
	}
	ark, ask := pinnedTurinRoots()
	// The document's chain must be AMD's own roots, byte for byte: it is not
	// asked to supply a root, only shown to agree with ours.
	if !bytes.Equal(e.ARK, ark.Raw) || !bytes.Equal(e.ASK, ask.Raw) {
		return errors.New("upstreamattest: SEV-SNP document's ASK and ARK are not AMD's Turin roots")
	}
	vcek, err := x509.ParseCertificate(e.VCEK)
	if err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP VCEK: %w", err)
	}
	if err := vcek.CheckSignatureFrom(ask); err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP VCEK is not signed by AMD's Turin ASK: %w", err)
	}
	if now.Before(vcek.NotBefore) || now.After(vcek.NotAfter) {
		return fmt.Errorf("upstreamattest: SEV-SNP VCEK is valid %s to %s", vcek.NotBefore, vcek.NotAfter)
	}
	certified, hwid, err := turinVCEK(vcek)
	if err != nil {
		return err
	}
	// The VCEK is derived from the TCB it certifies, so the report's
	// REPORTED_TCB must be that TCB: a report signed by a VCEK issued at
	// another TCB is not a statement of this one.
	if certified != r.reported {
		return fmt.Errorf("upstreamattest: SEV-SNP VCEK certifies %s, and the report claims %s", certified, r.reported)
	}
	if !bytes.Equal(hwid, r.chipID[:snpTurinChipIDLen]) || !allZero(r.chipID[snpTurinChipIDLen:]) {
		return errors.New("upstreamattest: SEV-SNP VCEK was issued to another chip than the report's CHIP_ID")
	}
	if err := verifySNPSignature(report, vcek); err != nil {
		return err
	}

	// The network, last, so an AMD outage cannot stand in for a refusal the
	// report already earns.
	crl, err := crls.current(ctx, ark, now)
	if err != nil {
		return err
	}
	return askRevoked(crl, ask)
}

// turinCRLURL is where AMD's KDS serves the CRL the Turin ARK signs. The
// document carries one too; that one's vintage is the appraised party's
// choice, as NewSNPVerifier says of Genoa's.
const turinCRLURL = "https://kdsintf.amd.com/vcek/v1/Turin/crl"

// verifySNPSignature checks the report's ECDSA P-384 signature against the
// VCEK. R and S are little-endian, zero-padded to 72 bytes each.
func verifySNPSignature(report []byte, vcek *x509.Certificate) error {
	pub, ok := vcek.PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return errors.New("upstreamattest: SEV-SNP VCEK key is not ECDSA")
	}
	le := func(b []byte) *big.Int {
		be := make([]byte, len(b))
		for i := range b {
			be[len(b)-1-i] = b[i]
		}
		return new(big.Int).SetBytes(be)
	}
	r := le(report[snpSignatureOff : snpSignatureOff+72])
	s := le(report[snpSignatureOff+72 : snpSignatureOff+144])
	digest := sha512.Sum384(report[:snpSignatureOff])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("upstreamattest: SEV-SNP report's signature does not verify to its VCEK")
	}
	return nil
}
