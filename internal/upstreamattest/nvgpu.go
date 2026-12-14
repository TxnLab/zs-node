/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The device evidence a Tinfoil enclave binds into its CPU report: one item
// per GPU, each NVIDIA's SPDM GET_MEASUREMENTS exchange for our nonce and the
// GPU's certificate chain. The enclave collects it per request and verifies
// none of it, and no Tinfoil client does either; this is the check.
const (
	tinfoilDeviceEvidenceV1 = "https://tinfoil.sh/device-evidence/v1"
	tinfoilNVIDIAGPUFormat  = "https://tinfoil.sh/format/nvidia-gpu-evidence/v1"
)

// GPU architectures, as the identity certificate names them and as the
// evidence's self-declared arch spells them.
const (
	nvArchHopper    = "HOPPER"
	nvArchBlackwell = "BLACKWELL"
)

// SPDM 1.1 GET_MEASUREMENTS, as NVIDIA's GPUs answer it. SPDM 1.2 signs a
// prefixed digest of the transcript rather than the transcript itself, so a
// 1.2 exchange is refused rather than checked against the wrong bytes.
const (
	spdmVersion11        = 0x11
	spdmGetMeasurements  = 0xE0
	spdmMeasurements     = 0x60
	spdmRequestLen       = 37 // version, code, param1, param2, nonce[32], slot
	spdmNonceLen         = 32
	spdmSignatureLen     = 96 // ECDSA P-384, raw r ‖ s
	spdmSignatureReqBit  = 0x01
	spdmAllMeasurements  = 0xFF
	spdmDMTFMeasureSpec  = 0x01
	spdmDMTFValueHdrLen  = 3 // value type, value size (u16)
	spdmRecordHdrLen     = 4 // index, measurement spec, size (u16)
	spdmResponseFixedLen = 8 // version, code, param1, param2, blocks, record length (u24)
)

// NVIDIA's opaque-data field types the check reads. The legacy layout is a
// run of (type u16, size u16, value) entries, format version 1 in field 34.
// The headed layout, which driver 595.112.13 sends, starts with a 12-byte
// "NVDAOD" header (magic, profile u16, major, minor, reserved u16), and each
// entry carries a value type: (type u16, value type u16, size u16, value).
// Field 37 (value type 0x87, MIN_SVN) is not read: NVIDIA's verifier compares
// such a field only against a RIM's minSvn record, and readNVRIM refuses a
// RIM that carries one. A release that enforces minSvn must refuse the
// legacy layout, which carries no value types, as NVIDIA's verifier does.
const (
	nvOpaqueDriverVersion = 3
	nvOpaqueVBIOSVersion  = 6
	nvOpaqueNVDEC0Status  = 11
	nvOpaqueMSRSCNT       = 12 // not read; size-checked only
	nvOpaqueChipSKU       = 15
	nvOpaqueProject       = 17
	nvOpaqueProjectSKU    = 18
	nvOpaqueFWID          = 20
	nvOpaqueProtectedPCIe = 21
	nvOpaqueSwitchPDI     = 22 // not read; size-checked only
	nvOpaqueDataVersion   = 34
	nvOpaqueChipInfo      = 35
	nvOpaqueFeatureFlag   = 36
)

// The headed layout this build reads: profile 0, major version 2. The minor
// version and the reserved word are not gated, as NVIDIA's verifier does not
// gate them: a refused header revokes every replica at once with no
// ride-out, and a re-encoded field we read is caught by its value type
// (nvOpaqueValueTypes) instead.
var nvOpaqueMagic = []byte("NVDAOD")

const (
	nvOpaqueHeaderLen     = 12
	nvOpaqueHeadedVersion = 2
	nvOpaqueLegacyVersion = 1
)

// nvOpaqueValueTypes is the value type each field the check reads carried
// from every GPU behind Tinfoil on 2026-12-14 (driver 595.112.13). NVIDIA's
// verifier interprets a field by its value type (MIN_SVN keys on 0x87), so a
// field we read arriving under another type may not mean what we read it as.
var nvOpaqueValueTypes = map[uint16]uint16{
	nvOpaqueDriverVersion: 0x86,
	nvOpaqueVBIOSVersion:  0x86,
	nvOpaqueNVDEC0Status:  0x82,
	nvOpaqueChipSKU:       0x82,
	nvOpaqueProject:       0x82,
	nvOpaqueProjectSKU:    0x82,
	nvOpaqueFWID:          0x01,
	nvOpaqueProtectedPCIe: 0x85,
	nvOpaqueChipInfo:      0x82,
	nvOpaqueFeatureFlag:   0x85,
}

// NVDEC0's status byte. With the decoder fused off its measurement (index 35)
// is not meaningful and NVIDIA's verifier skips it; any other value is refused.
const (
	nvNVDEC0Enabled  = 0xAA
	nvNVDEC0Disabled = 0x55
)

// nvPPCIeDisabled is PROTECTED_PCIE_STATUS on a Hopper GPU not in protected
// PCIe mode, the only Hopper mode admitted (nvCheckMode).
const nvPPCIeDisabled = 0x55

// The FEATURE_FLAG values in the 2026-12-10 gateway capture (303 GPUs).
// NVIDIA's Python verifier reads 0 as single-GPU and 1 as multi-GPU protected
// mode; its C++ verifier names them the other way round. Every Hopper GPU reported 0, each
// alone in its enclave, and every Blackwell GPU 1, alone or in fours and
// eights. nvCheckMode admits exactly those pairings, so neither reading of the
// enum decides anything here.
const (
	nvFeatureHopperSingle  = 0
	nvFeatureBlackwellMode = 1
)

// The leaf's FWID extension: TCG DICE TcbInfo on Blackwell, and on Hopper
// NVIDIA's earlier structure under the parent OID.
var (
	oidNVHopperFWID    = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1}
	oidNVBlackwellFWID = asn1.ObjectIdentifier{2, 23, 133, 5, 4, 1, 1}
	oidSHA384          = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
)

// nvMaxGPUs bounds the items one enclave may list, an HGX board's eight. The
// device evidence is the gateway's to pad before anything is verified, and
// each item costs a chain verification.
const nvMaxGPUs = 8

// nvChainLen is the device chain NVIDIA's GPUs present: the per-boot firmware
// leaf, the chip's BROM certificate, the provisioner ICA, the architecture's
// identity CA, and the device root.
const nvChainLen = 5

// The names that go into a RIM's URL. They come from signed evidence, and are
// still checked, so a GPU cannot steer the fetch to another path.
var (
	nvVersionForm = regexp.MustCompile(`^[0-9]+(\.[0-9]+){1,3}$`)
	nvNameForm    = regexp.MustCompile(`^[A-Za-z0-9]{1,16}$`)
)

// NVIDIAGPU is one GPU whose evidence passed the offline check: signed for our
// nonce by a key that chains to NVIDIA's device root. What it measures is
// checked against NVIDIA's reference values by the verifier
// (TinfoilPolicy.VerifyGPUs).
type NVIDIAGPU struct {
	id      string
	arch    string // nvArchHopper or nvArchBlackwell, from the identity CA
	chip    string // GH100, GB100, GB110: from the BROM certificate
	driver  string
	vbios   string // dotted, as RIMs spell it
	project string
	projSKU string
	chipSKU string
	nvdec0  byte
	// measurements is keyed by the RIM's index, which is the SPDM block's
	// index less one.
	measurements map[int][]byte
	// chain is the device chain as presented and verified, leaf first.
	chain []*x509.Certificate
}

// driverRIMID names the RIM for the GPU's driver. Hopper's predates the CC
// series and carries the architecture's one chip name.
func (g *NVIDIAGPU) driverRIMID() string {
	if g.arch == nvArchHopper {
		return "NV_GPU_DRIVER_GH100_" + g.driver
	}
	return "NV_GPU_CC_DRIVER_" + g.chip + "_" + g.driver
}

// vbiosRIMID names the RIM for the GPU's VBIOS.
func (g *NVIDIAGPU) vbiosRIMID() string {
	return "NV_GPU_VBIOS_" + g.project + "_" + g.projSKU + "_" + g.chipSKU + "_" + strings.ReplaceAll(g.vbios, ".", "")
}

type tinfoilDeviceEvidence struct {
	Format string              `json:"format"`
	Items  []tinfoilDeviceItem `json:"items"`
}

type tinfoilDeviceItem struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Vendor   string          `json:"vendor"`
	Format   string          `json:"format"`
	Evidence json.RawMessage `json:"evidence"`
}

type tinfoilNVIDIAEvidence struct {
	Arch        string `json:"arch"`
	Certificate string `json:"certificate"`
	Evidence    string `json:"evidence"`
	Nonce       string `json:"nonce"`
}

// checkNVIDIAGPUs is the offline half of the GPU check, over device evidence
// whose hash the CPU report already commits to: every item a GPU's SPDM
// report for nonceHex, signed by a key that chains to NVIDIA's device root,
// in a mode where the GPUs keep the prompt encrypted between them. It returns
// the GPUs for the reference-value and revocation checks, which need the
// network.
//
// Stricter than NVIDIA's own verifier in what it requires rather than
// tolerates: the FWID binding the report to the leaf certificate (NVIDIA's
// passes when the report omits it), the presented chain being the verified
// one, the architecture read from the chain rather than the evidence's own
// label, one field per opaque type (NVIDIA's keeps the last), and no GPU
// counted twice. And every driver at or above its branch's floor.
func checkNVIDIAGPUs(de []byte, nonceHex string, now time.Time) ([]*NVIDIAGPU, error) {
	gpus, err := checkNVIDIAGPUsAnyDriver(de, nonceHex, now)
	if err != nil {
		return nil, err
	}
	if err := nvCheckDriverFloors(gpus); err != nil {
		return nil, err
	}
	return gpus, nil
}

// nvCheckDriverFloors holds every GPU to its driver's floor, not only the
// first: nothing requires one enclave's GPUs to run one driver.
func nvCheckDriverFloors(gpus []*NVIDIAGPU) error {
	for _, g := range gpus {
		if err := nvCheckDriverFloor(g.driver); err != nil {
			return fmt.Errorf("upstreamattest: tinfoil GPU %q: %w", g.id, err)
		}
	}
	return nil
}

// checkNVIDIAGPUsAnyDriver is checkNVIDIAGPUs without the driver floor, for
// the tests' fixtures whose driver is below it (TinfoilPolicy.noDriverFloor).
func checkNVIDIAGPUsAnyDriver(de []byte, nonceHex string, now time.Time) ([]*NVIDIAGPU, error) {
	return checkNVIDIAGPUsWith(de, nonceHex, now, checkNVIDIAGPU)
}

// checkNVIDIAGPUsWith takes the per-GPU check as a parameter so a test can
// feed the set rules GPUs no signed fixture combines.
func checkNVIDIAGPUsWith(de []byte, nonceHex string, now time.Time, checkOne func(string, tinfoilNVIDIAEvidence, []byte, time.Time) (*NVIDIAGPU, error)) ([]*NVIDIAGPU, error) {
	var doc tinfoilDeviceEvidence
	if err := decodeStrict(de, &doc); err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil device evidence: %w", err)
	}
	if doc.Format != tinfoilDeviceEvidenceV1 {
		return nil, fmt.Errorf("upstreamattest: tinfoil device evidence format %q", doc.Format)
	}
	if len(doc.Items) == 0 {
		return nil, errors.New("upstreamattest: tinfoil enclave attests no GPU, so nothing says the hardware holding the prompt is in confidential mode")
	}
	if len(doc.Items) > nvMaxGPUs {
		return nil, fmt.Errorf("upstreamattest: tinfoil enclave lists %d devices, more than %d", len(doc.Items), nvMaxGPUs)
	}
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != spdmNonceLen {
		return nil, errors.New("upstreamattest: tinfoil nonce is not 32 bytes of hex")
	}

	var (
		gpus    []*NVIDIAGPU
		ids     = map[string]bool{}
		devices = map[string]string{}
	)
	for _, it := range doc.Items {
		if ids[it.ID] {
			return nil, fmt.Errorf("upstreamattest: tinfoil device evidence lists %q twice", it.ID)
		}
		ids[it.ID] = true
		if it.Kind != "gpu" || it.Vendor != "nvidia" || it.Format != tinfoilNVIDIAGPUFormat {
			// %q: the values are the enclave's, unvetted.
			return nil, fmt.Errorf("upstreamattest: tinfoil device %q is %q/%q in format %q, which this build does not appraise", it.ID, it.Kind, it.Vendor, it.Format)
		}
		var ev tinfoilNVIDIAEvidence
		if err := decodeStrict(it.Evidence, &ev); err != nil {
			return nil, fmt.Errorf("upstreamattest: tinfoil GPU %q: %w", it.ID, err)
		}
		g, err := checkOne(it.ID, ev, nonce, now)
		if err != nil {
			return nil, err
		}
		// The BROM key is the chip's own; one GPU's report must not stand in
		// for two.
		dev := string(g.chain[1].RawSubjectPublicKeyInfo)
		if other, ok := devices[dev]; ok {
			return nil, fmt.Errorf("upstreamattest: tinfoil GPUs %q and %q are the same device", other, g.id)
		}
		devices[dev] = g.id
		gpus = append(gpus, g)
	}
	if err := nvCheckMode(gpus); err != nil {
		return nil, err
	}
	return gpus, nil
}

// nvCheckMode refuses a set of GPUs that could pass prompt data between them
// in the clear. A Hopper GPU outside protected PCIe mode moves data to a peer
// over NVLink unencrypted, so a Hopper enclave must hold exactly one; Blackwell
// encrypts NVLink inside the confidential VM. Multi-GPU Hopper in protected
// PCIe mode would also need its NVSwitches attested, which no Tinfoil enclave
// provides.
func nvCheckMode(gpus []*NVIDIAGPU) error {
	arch := gpus[0].arch
	for _, g := range gpus[1:] {
		if g.arch != arch {
			return fmt.Errorf("upstreamattest: tinfoil enclave mixes %s and %s GPUs", arch, g.arch)
		}
	}
	if arch == nvArchHopper && len(gpus) != 1 {
		return fmt.Errorf("upstreamattest: tinfoil enclave has %d Hopper GPUs; without protected PCIe their NVLink traffic is unencrypted, and with it the NVSwitches are unattested", len(gpus))
	}
	return nil
}

// checkNVIDIAGPU checks one GPU's evidence: the chain, the SPDM exchange and
// its signature, and the opaque fields the reference values are chosen by.
func checkNVIDIAGPU(id string, ev tinfoilNVIDIAEvidence, nonce []byte, now time.Time) (*NVIDIAGPU, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("upstreamattest: tinfoil GPU %q: "+format, append([]any{id}, a...)...)
	}
	if !strings.EqualFold(ev.Nonce, hex.EncodeToString(nonce)) {
		return nil, fail("evidence answers another nonce")
	}
	chain, arch, chip, err := nvVerifyChain(ev.Certificate, now)
	if err != nil {
		return nil, fail("%v", err)
	}
	if ev.Arch != arch {
		return nil, fail("evidence says %q and its identity certificate %q", ev.Arch, arch)
	}

	raw, err := base64.StdEncoding.DecodeString(ev.Evidence)
	if err != nil {
		return nil, fail("evidence: %v", err)
	}
	r, err := parseSPDMReport(raw)
	if err != nil {
		return nil, fail("%v", err)
	}
	if !bytes.Equal(r.requestNonce, nonce) {
		return nil, fail("SPDM request carries another nonce")
	}
	if err := nvVerifySignature(raw, chain[0]); err != nil {
		return nil, fail("%v", err)
	}
	return nvReadFields(id, r, chain, arch, chip)
}

// nvDriverFloors is the oldest driver admitted on each release branch (the
// version's first component), from NVIDIA's security bulletins. NVIDIA fixes
// several branches at once, each at its own version, so one number across
// branches would refuse a patched driver on another branch; a branch with no
// entry is refused until a release names its fix. The driver version is signed
// by the GPU and must also equal the colloquialVersion of the RIM NVIDIA signs
// for it (nvCompare). Without a floor any driver NVIDIA ever published a RIM
// for passes, so this is the only thing refusing a rollback to a vulnerable
// one. Raising an entry refuses every replica below it: check a live capture's
// drivers first.
//
// The values are the Linux data-center ("Tesla") rows of NVIDIA's December
// 2026 bulletin (5950, CVE-2026-65152); R620's workstation fix is a different
// build, 620.73.04.
var nvDriverFloors = map[string]string{
	"580": "580.196.11",
	"595": "595.112.13",
	"620": "620.70.10",
}

// nvCheckDriverFloor refuses a driver below its branch's floor, or on a branch
// with none.
func nvCheckDriverFloor(driver string) error {
	branch, _, _ := strings.Cut(driver, ".")
	floor, ok := nvDriverFloors[branch]
	if !ok {
		return fmt.Errorf("driver %s is on branch %s, which this build has no floor for", driver, branch)
	}
	if !nvVersionAtLeast(driver, floor) {
		return fmt.Errorf("driver %s is below the branch's floor %s", driver, floor)
	}
	return nil
}

// nvVersionAtLeast compares dotted versions numerically, component by
// component, a missing component reading as 0. A component that does not parse
// compares as below, so it refuses.
func nvVersionAtLeast(v, floor string) bool {
	vs, fs := strings.Split(v, "."), strings.Split(floor, ".")
	for i := range max(len(vs), len(fs)) {
		a, b := uint64(0), uint64(0)
		var err error
		if i < len(vs) {
			if a, err = strconv.ParseUint(vs[i], 10, 64); err != nil {
				return false
			}
		}
		if i < len(fs) {
			if b, err = strconv.ParseUint(fs[i], 10, 64); err != nil {
				return false
			}
		}
		if a != b {
			return a > b
		}
	}
	return true
}

// nvReadFields reads the signed report's fields against the verified chain:
// the FWID binding the two, and what the reference values and the mode rules
// are chosen by.
func nvReadFields(id string, r *spdmReport, chain []*x509.Certificate, arch, chip string) (*NVIDIAGPU, error) {
	fail := func(format string, a ...any) error {
		return fmt.Errorf("upstreamattest: tinfoil GPU %q: "+format, append([]any{id}, a...)...)
	}
	f := r.opaque
	// The headed layout's version is its header's, which parseNVOpaque has
	// held to 2.0; NVIDIA's verifier then ignores field 34, which driver
	// 595.112.13 fills with the bytes 00 02, a different encoding from the
	// legacy layout's little-endian 1.
	if r.valueTypes != nil {
		for t, vt := range nvOpaqueValueTypes {
			if got, ok := r.valueTypes[t]; ok && got != vt {
				return nil, fail("opaque field %d has value type %#x, not %#x", t, got, vt)
			}
		}
	} else if v, ok := f[nvOpaqueDataVersion]; !ok || len(v) != 2 || binary.LittleEndian.Uint16(v) != nvOpaqueLegacyVersion {
		return nil, fail("opaque data version is %x, not %d", v, nvOpaqueLegacyVersion)
	}
	fwid, ok := f[nvOpaqueFWID]
	if !ok {
		return nil, fail("report carries no FWID, so nothing binds it to the leaf certificate")
	}
	certFWID, err := nvLeafFWID(chain[0], arch)
	if err != nil {
		return nil, fail("%v", err)
	}
	if !bytes.Equal(fwid, certFWID) {
		return nil, fail("report's FWID is not its leaf certificate's")
	}

	g := &NVIDIAGPU{id: id, arch: arch, chip: chip, measurements: r.measurements, chain: chain}
	if g.driver, err = nvOpaqueString(f, nvOpaqueDriverVersion, nvVersionForm); err != nil {
		return nil, fail("driver version: %v", err)
	}
	vb, ok := f[nvOpaqueVBIOSVersion]
	if !ok || len(vb) != 8 {
		return nil, fail("VBIOS version is %d bytes, not 8", len(vb))
	}
	g.vbios = nvVBIOSString(vb)
	if g.project, err = nvOpaqueString(f, nvOpaqueProject, nvNameForm); err != nil {
		return nil, fail("project: %v", err)
	}
	if g.projSKU, err = nvOpaqueString(f, nvOpaqueProjectSKU, nvNameForm); err != nil {
		return nil, fail("project SKU: %v", err)
	}
	if g.chipSKU, err = nvOpaqueString(f, nvOpaqueChipSKU, nvNameForm); err != nil {
		return nil, fail("chip SKU: %v", err)
	}
	switch s := f[nvOpaqueNVDEC0Status]; {
	case len(s) == 1 && (s[0] == nvNVDEC0Enabled || s[0] == nvNVDEC0Disabled):
		g.nvdec0 = s[0]
	default:
		return nil, fail("NVDEC0 status is %x", s)
	}

	flag, ok := f[nvOpaqueFeatureFlag]
	if !ok || len(flag) != 2 {
		return nil, fail("feature flag is %x", flag)
	}
	mode := binary.LittleEndian.Uint16(flag)
	ppcie, hasPPCIe := f[nvOpaqueProtectedPCIe]
	switch arch {
	case nvArchHopper:
		if mode != nvFeatureHopperSingle || !hasPPCIe || !bytes.Equal(ppcie, []byte{nvPPCIeDisabled}) {
			return nil, fail("Hopper GPU in mode %d with protected PCIe %x; only a single GPU, mode %d, is admitted", mode, ppcie, nvFeatureHopperSingle)
		}
	case nvArchBlackwell:
		if mode != nvFeatureBlackwellMode || hasPPCIe {
			return nil, fail("Blackwell GPU in mode %d; only mode %d is admitted", mode, nvFeatureBlackwellMode)
		}
		info, err := nvOpaqueString(f, nvOpaqueChipInfo, nvNameForm)
		if err != nil {
			return nil, fail("chip info: %v", err)
		}
		if info != chip {
			return nil, fail("report names chip %q and its BROM certificate %q", info, chip)
		}
	}
	return g, nil
}

// nvVerifyChain parses the PEM chain and verifies it is exactly the five
// certificates NVIDIA's GPUs present, ending at the pinned device root, and
// that the path Go verifies is that one. It returns the chain, the
// architecture its identity CA names, and the chip its BROM certificate names.
func nvVerifyChain(certB64 string, now time.Time) ([]*x509.Certificate, string, string, error) {
	pemBytes, err := base64.StdEncoding.DecodeString(certB64)
	if err != nil {
		return nil, "", "", fmt.Errorf("certificate chain: %w", err)
	}
	var chain []*x509.Certificate
	rest := pemBytes
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" || len(b.Headers) != 0 {
			return nil, "", "", fmt.Errorf("certificate chain carries a %q block", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, "", "", fmt.Errorf("certificate chain: %w", err)
		}
		chain = append(chain, c)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, "", "", errors.New("certificate chain has bytes after its last certificate")
	}
	if len(chain) != nvChainLen {
		return nil, "", "", fmt.Errorf("certificate chain has %d certificates, not %d", len(chain), nvChainLen)
	}
	root, _ := pinnedNVIDIARoots()
	if !bytes.Equal(chain[nvChainLen-1].Raw, root.Raw) {
		return nil, "", "", errors.New("certificate chain does not end at NVIDIA's device root")
	}
	roots, inter := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(root)
	for _, c := range chain[1 : nvChainLen-1] {
		inter.AddCert(c)
	}
	paths, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, "", "", fmt.Errorf("certificate chain: %w", err)
	}
	// Verify may build a path that skips a presented certificate; the
	// revocation check covers the presented ones, so it must be that path.
	if !slices.ContainsFunc(paths, func(p []*x509.Certificate) bool {
		return slices.EqualFunc(p, chain, func(a, b *x509.Certificate) bool { return a.Equal(b) })
	}) {
		return nil, "", "", errors.New("certificate chain is not the path it verifies along")
	}

	arch, chip, err := nvChainIdentity(chain)
	if err != nil {
		return nil, "", "", err
	}
	return chain, arch, chip, nil
}

// nvChainIdentity reads the architecture from a verified chain's identity CA
// and the chip from its BROM certificate, which the leaf must name too.
func nvChainIdentity(chain []*x509.Certificate) (arch, chip string, err error) {
	switch chain[3].Subject.CommonName {
	case "NVIDIA GH100 Identity":
		arch = nvArchHopper
	case "NVIDIA GB100 Identity":
		arch = nvArchBlackwell
	default:
		return "", "", fmt.Errorf("identity CA %q is not an architecture this build appraises", chain[3].Subject.CommonName)
	}
	chip, _, _ = strings.Cut(chain[1].Subject.CommonName, " ")
	leafChip, _, _ := strings.Cut(chain[0].Subject.CommonName, " ")
	ok := (arch == nvArchHopper && chip == "GH100") ||
		(arch == nvArchBlackwell && (chip == "GB100" || chip == "GB110"))
	if !ok || leafChip != chip {
		return "", "", fmt.Errorf("BROM certificate %q and leaf %q do not name one %s chip", chain[1].Subject.CommonName, chain[0].Subject.CommonName, arch)
	}
	return arch, chip, nil
}

// spdmReport is a parsed GET_MEASUREMENTS exchange.
type spdmReport struct {
	requestNonce []byte
	measurements map[int][]byte
	opaque       map[uint16][]byte
	// valueTypes is each opaque field's value type, nil in the legacy
	// layout, which carries none.
	valueTypes map[uint16]uint16
}

// parseSPDMReport parses the request and response the GPU signed. Every
// length is bounded by the bytes that follow it, and nothing may trail the
// signature.
func parseSPDMReport(b []byte) (*spdmReport, error) {
	if len(b) < spdmRequestLen+spdmResponseFixedLen {
		return nil, fmt.Errorf("SPDM report is %d bytes", len(b))
	}
	req, resp := b[:spdmRequestLen], b[spdmRequestLen:]
	if req[0] != spdmVersion11 || req[1] != spdmGetMeasurements {
		return nil, fmt.Errorf("SPDM request is version %#x code %#x, not 1.1 GET_MEASUREMENTS", req[0], req[1])
	}
	if req[2]&spdmSignatureReqBit == 0 || req[3] != spdmAllMeasurements {
		return nil, fmt.Errorf("SPDM request asks for measurements %#x with attributes %#x, not every one signed", req[3], req[2])
	}
	if resp[0] != spdmVersion11 || resp[1] != spdmMeasurements {
		return nil, fmt.Errorf("SPDM response is version %#x code %#x, not 1.1 MEASUREMENTS", resp[0], resp[1])
	}
	blocks := int(resp[4])
	if blocks == 0 {
		return nil, errors.New("SPDM response carries no measurement")
	}
	recLen := int(resp[5]) | int(resp[6])<<8 | int(resp[7])<<16
	off := spdmResponseFixedLen
	if recLen > len(resp)-off {
		return nil, errors.New("SPDM measurement record overruns the response")
	}
	rec := resp[off : off+recLen]
	off += recLen

	r := &spdmReport{requestNonce: req[4 : 4+spdmNonceLen], measurements: map[int][]byte{}}
	for i := 0; i < blocks; i++ {
		if len(rec) < spdmRecordHdrLen {
			return nil, errors.New("SPDM measurement record ends inside a block header")
		}
		idx, spec, size := int(rec[0]), rec[1], int(binary.LittleEndian.Uint16(rec[2:4]))
		rec = rec[spdmRecordHdrLen:]
		if size > len(rec) {
			return nil, fmt.Errorf("SPDM measurement %d overruns its record", idx)
		}
		blk := rec[:size]
		rec = rec[size:]
		if spec != spdmDMTFMeasureSpec || size < spdmDMTFValueHdrLen {
			return nil, fmt.Errorf("SPDM measurement %d is in specification %#x", idx, spec)
		}
		if vs := int(binary.LittleEndian.Uint16(blk[1:3])); vs != size-spdmDMTFValueHdrLen {
			return nil, fmt.Errorf("SPDM measurement %d declares %d value bytes in a %d-byte block", idx, vs, size)
		}
		if idx == 0 || idx == 0xFF {
			return nil, fmt.Errorf("SPDM measurement index %d is reserved", idx)
		}
		if _, dup := r.measurements[idx-1]; dup {
			return nil, fmt.Errorf("SPDM response measures index %d twice", idx)
		}
		r.measurements[idx-1] = blk[spdmDMTFValueHdrLen:]
	}
	if len(rec) != 0 {
		return nil, errors.New("SPDM measurement record has bytes after its last block")
	}

	if len(resp)-off < spdmNonceLen+2 {
		return nil, errors.New("SPDM response ends before its opaque data")
	}
	off += spdmNonceLen // the responder's nonce; ours is in the request
	opaqueLen := int(binary.LittleEndian.Uint16(resp[off : off+2]))
	off += 2
	if opaqueLen > len(resp)-off {
		return nil, errors.New("SPDM opaque data overruns the response")
	}
	var err error
	if r.opaque, r.valueTypes, err = parseNVOpaque(resp[off : off+opaqueLen]); err != nil {
		return nil, err
	}
	off += opaqueLen
	if len(resp)-off != spdmSignatureLen {
		return nil, fmt.Errorf("SPDM signature is %d bytes, not %d", len(resp)-off, spdmSignatureLen)
	}
	return r, nil
}

// parseNVOpaque parses either opaque layout, returning the value types (nil
// for the legacy layout) beside the values. A type seen twice is refused: a
// check could read one entry and NVIDIA's verifier another.
func parseNVOpaque(b []byte) (map[uint16][]byte, map[uint16]uint16, error) {
	var valueTypes map[uint16]uint16
	entryHdr := 4 // type, size
	if bytes.HasPrefix(b, nvOpaqueMagic) {
		if len(b) < nvOpaqueHeaderLen {
			return nil, nil, errors.New("SPDM opaque data ends inside its NVDAOD header")
		}
		profile, major, minor := binary.LittleEndian.Uint16(b[6:8]), b[8], b[9]
		if profile != 0 || major != nvOpaqueHeadedVersion {
			return nil, nil, fmt.Errorf("SPDM opaque data is NVDAOD profile %d version %d.%d, which this build does not read", profile, major, minor)
		}
		b = b[nvOpaqueHeaderLen:]
		valueTypes = map[uint16]uint16{}
		entryHdr = 6 // type, value type, size
	}
	out := map[uint16][]byte{}
	for len(b) > 0 {
		if len(b) < entryHdr {
			return nil, nil, errors.New("SPDM opaque data ends inside a field header")
		}
		t, n := binary.LittleEndian.Uint16(b[0:2]), int(binary.LittleEndian.Uint16(b[entryHdr-2:entryHdr]))
		if n > len(b)-entryHdr {
			return nil, nil, fmt.Errorf("SPDM opaque field %d overruns the data", t)
		}
		if _, dup := out[t]; dup {
			return nil, nil, fmt.Errorf("SPDM opaque data carries field %d twice", t)
		}
		if valueTypes != nil {
			valueTypes[t] = binary.LittleEndian.Uint16(b[2:4])
		}
		out[t] = b[entryHdr : entryHdr+n]
		b = b[entryHdr+n:]
	}
	// Two fields this check never reads, sized as NVIDIA's parser requires, so
	// a report it would refuse is not one we admit.
	if len(out[nvOpaqueMSRSCNT])%4 != 0 || len(out[nvOpaqueSwitchPDI])%8 != 0 {
		return nil, nil, errors.New("SPDM opaque MSRSCNT or switch PDI field is not a whole number of entries")
	}
	return out, valueTypes, nil
}

// nvOpaqueString reads a NUL-padded ASCII field and holds it to form.
func nvOpaqueString(f map[uint16][]byte, t uint16, form *regexp.Regexp) (string, error) {
	v, ok := f[t]
	if !ok {
		return "", errors.New("absent")
	}
	s := string(bytes.TrimRight(v, "\x00"))
	if !form.MatchString(s) {
		return "", fmt.Errorf("%q is not a well-formed value", s)
	}
	return s, nil
}

// nvVBIOSString spells the 8-byte VBIOS field as NVIDIA's RIMs do: the bytes
// reversed and hex-encoded, the second half then the two digits before it,
// dot-separated. 00a5009601000000 is 96.00.A5.00.01.
func nvVBIOSString(b []byte) string {
	r := slices.Clone(b)
	slices.Reverse(r)
	h := hex.EncodeToString(r)
	m := len(h) / 2
	s := strings.ToUpper(h[m:] + h[m-2:m])
	parts := make([]string, 0, len(s)/2)
	for i := 0; i < len(s); i += 2 {
		parts = append(parts, s[i:i+2])
	}
	return strings.Join(parts, ".")
}

// nvVerifySignature checks the GPU's ECDSA P-384 signature over the request
// and response, less the signature itself.
func nvVerifySignature(report []byte, leaf *x509.Certificate) error {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return errors.New("leaf key is not ECDSA P-384")
	}
	n := len(report) - spdmSignatureLen
	sig := report[n:]
	digest := sha512.Sum384(report[:n])
	r, s := new(big.Int).SetBytes(sig[:48]), new(big.Int).SetBytes(sig[48:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("SPDM report's signature does not verify to its leaf certificate")
	}
	return nil
}

type nvFWID struct {
	Alg    asn1.ObjectIdentifier
	Digest []byte
}

// nvLeafFWID reads the firmware digest the leaf certificate certifies, from
// the extension its architecture uses.
func nvLeafFWID(leaf *x509.Certificate, arch string) ([]byte, error) {
	want := oidNVBlackwellFWID
	if arch == nvArchHopper {
		want = oidNVHopperFWID
	}
	var val []byte
	for _, e := range leaf.Extensions {
		if e.Id.Equal(want) {
			val = e.Value
		}
	}
	if val == nil {
		return nil, fmt.Errorf("leaf certificate carries no FWID extension %s", want)
	}
	var fw nvFWID
	if arch == nvArchHopper {
		// SEQUENCE { version INTEGER, SubjectPublicKeyInfo, FWID }
		var ext struct {
			Version int
			SPKI    asn1.RawValue
			FWID    nvFWID
		}
		if rest, err := asn1.Unmarshal(val, &ext); err != nil || len(rest) != 0 {
			return nil, errors.New("leaf certificate's FWID extension does not parse")
		}
		if ext.SPKI.Class != asn1.ClassUniversal || ext.SPKI.Tag != asn1.TagSequence {
			return nil, errors.New("leaf certificate's FWID extension does not parse")
		}
		fw = ext.FWID
	} else {
		f, err := diceFirstFWID(val)
		if err != nil {
			return nil, err
		}
		fw = f
	}
	if !fw.Alg.Equal(oidSHA384) || len(fw.Digest) != sha512.Size384 {
		return nil, fmt.Errorf("leaf certificate's FWID is %s over %d bytes, not SHA-384", fw.Alg, len(fw.Digest))
	}
	return fw.Digest, nil
}

// diceFirstFWID reads the first FWID of a TCG DiceTcbInfo, whose fields are
// all optional and context-tagged; fwids is [6].
func diceFirstFWID(val []byte) (nvFWID, error) {
	var none nvFWID
	bad := errors.New("leaf certificate's DiceTcbInfo does not parse")
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(val, &seq); err != nil || len(rest) != 0 ||
		seq.Class != asn1.ClassUniversal || seq.Tag != asn1.TagSequence || !seq.IsCompound {
		return none, bad
	}
	var fwids []byte
	for rest := seq.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil || f.Class != asn1.ClassContextSpecific {
			return none, bad
		}
		if f.Tag == 6 {
			if fwids != nil || !f.IsCompound {
				return none, bad
			}
			fwids = f.Bytes
		}
	}
	if len(fwids) == 0 {
		return none, errors.New("leaf certificate's DiceTcbInfo lists no FWID")
	}
	var fw nvFWID
	if _, err := asn1.Unmarshal(fwids, &fw); err != nil {
		return none, bad
	}
	return fw, nil
}

// decodeStrict decodes JSON refusing fields the type does not name: a field
// the evidence adds is something this build would otherwise not check.
func decodeStrict(b []byte, out any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(out); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}
