/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
)

// tinfoil/v3: a Tinfoil router appraised as this node's upstream.
//
// WHAT IS APPRAISED IS THE ROUTER, not the model enclave behind it. The router
// is the first party to hold the prompt in clear, it is measured code whose
// config is published, and it pins each model to a GitHub repository and
// appraises that repository's enclaves itself before forwarding. About half the
// model replicas do not answer from outside at all, so a node cannot appraise
// them directly; what it checks instead is the router's code, and the router's
// published map of which repository serves each model the node declares.
//
// Every value is RECOMPUTED from the document and compared with what the
// hardware or the transparency log committed to. Nothing here asks Tinfoil's
// own verifier, and the libraries are upstream ones: go-sev-guest for AMD,
// this package's Intel chain check for TDX, and sigstore.go for the statements.

const (
	// TinfoilAttestationPath and TinfoilRouterMapPath hang off the host
	// root, not the OpenAI API root. Neither needs an API key.
	TinfoilAttestationPath = "/.well-known/tinfoil-attestation"
	TinfoilRouterMapPath   = "/.well-known/tinfoil-proxy"

	// TinfoilTDXQuoteFormat is a document's cpu_evidence.format on Intel TDX,
	// the one platform a gateway replica is admitted on.
	TinfoilTDXQuoteFormat = "https://tinfoil.sh/format/tdx-quote/v1"

	// TinfoilRouterRepo is the repository whose release the router's
	// measurement must be. It is a constant rather than config because it
	// is what tinfoil/v3 MEANS here: an operator naming another repository
	// would be admitting a different protocol under this one's name.
	TinfoilRouterRepo = "tinfoilsh/confidential-model-router"

	// tinfoilPlatformRepo releases the TDX firmware and VM shapes that
	// MRTD and RTMR0 measure.
	tinfoilPlatformRepo = "tinfoilsh/cvmimage"

	tinfoilFormatV3         = "https://tinfoil.sh/predicate/attestation/v3"
	tinfoilReportDataV1     = "https://tinfoil.sh/report-data/v1"
	tinfoilSNPReport        = "https://tinfoil.sh/format/sev-snp-report/v1"
	tinfoilTDXQuote         = TinfoilTDXQuoteFormat
	tinfoilCodePredicate    = "https://tinfoil.sh/predicate/snp-tdx-multiplatform/v1"
	tinfoilPlatformEndorsed = "https://tinfoil.sh/predicate/platform-endorsements/v1"

	// tinfoilVerdictLifetime stands in for the expiry a Tinfoil document
	// does not carry (an ACI keyset has not_after). It is the OUTER bound
	// on riding out an outage of the router, AMD or Intel; the Lease's
	// staleness limit (8 × refresh_interval, 2h at the default) is the
	// one that binds unless refresh_interval is 3h or more.
	tinfoilVerdictLifetime = 24 * time.Hour
)

// SEV-SNP ATTESTATION_REPORT offsets (AMD SEV-SNP ABI, Table 22).
const (
	snpPolicyOff          = 0x08
	snpReportDataOff      = 0x50
	snpMeasurementOff     = 0x90
	snpPolicyDebugBit     = 19
	snpPolicyMigrateMABit = 18
	snpCPUIDFamilyOff     = 0x188
	snpFamilyTurin        = 0x1A
	snpMinReportLen       = 0x2A0
)

// TinfoilDocument is a V3 attestation document. The sections are base64 of
// JSON, and stay as served: report_data commits to their exact bytes.
type TinfoilDocument struct {
	Format    string `json:"format"`
	Challenge struct {
		Nonce               string `json:"nonce"`
		ReportData          string `json:"report_data"`
		ReportDataAlgorithm string `json:"report_data_algorithm"`
	} `json:"challenge"`
	CPUEvidence struct {
		Format       string `json:"format"`
		ReportBase64 string `json:"report_base64"`
		Endorsed     struct {
			CryptoMaterialHash string `json:"crypto_material_hash"`
			DeviceEvidenceHash string `json:"device_evidence_hash"`
		} `json:"endorsed"`
	} `json:"cpu_evidence"`
	CryptoMaterial string `json:"crypto_material"`
	DeviceEvidence string `json:"device_evidence"`
	// CollateralFormat is set by an enclave whose collateral is the config
	// registry's (tinfoil_registry.go); a GitHub-released enclave, the
	// router among them, leaves it out.
	CollateralFormat string `json:"collateral_format,omitempty"`
	Collateral       []struct {
		ID   string          `json:"id"`
		Data json.RawMessage `json:"data"`
	} `json:"collateral"`
}

func (d *TinfoilDocument) collateral(id string, out any) (bool, error) {
	raw, ok := d.collateralRaw(id)
	if !ok {
		return false, nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return true, fmt.Errorf("upstreamattest: tinfoil collateral %q: %w", id, err)
	}
	return true, nil
}

// collateralRaw returns the entry with id. Two entries with one id would let
// a check read one and the hardware bind the other, so the first is used and
// bindTinfoilDocument refuses duplicates before any check runs.
func (d *TinfoilDocument) collateralRaw(id string) (json.RawMessage, bool) {
	for _, c := range d.Collateral {
		if c.ID == id {
			return c.Data, true
		}
	}
	return nil, false
}

// tinfoilRelease is a code or platform collateral entry: which release, and
// the Sigstore bundle that says what it measures.
type tinfoilRelease struct {
	Repo           string          `json:"repo"`
	Tag            string          `json:"tag"`
	Digest         string          `json:"digest"`
	SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
}

type tinfoilCodePredicateBody struct {
	SNPMeasurement string `json:"snp_measurement"`
	TDXMeasurement struct {
		RTMR1 string `json:"rtmr1"`
		RTMR2 string `json:"rtmr2"`
	} `json:"tdx_measurement"`
	Cmdline string `json:"cmdline"`
	Config  string `json:"config"`
}

type tinfoilPlatformPredicateBody struct {
	Measurements map[string]struct {
		MRTD  string `json:"mrtd"`
		RTMR0 string `json:"rtmr0"`
	} `json:"measurements"`
}

type tinfoilSection struct {
	Items []struct {
		ID   string          `json:"id"`
		Data json.RawMessage `json:"data"`
	} `json:"items"`
}

// TinfoilRouterMap is the router's published model → enclave identity map.
type TinfoilRouterMap struct {
	Models map[string]TinfoilRouterEntry `json:"models"`
}

// TinfoilRouterEntry is one model's entry in the router's map.
//
// Since 2026-12 every model entry carries a config-registry Project
// ("tinfoil-inference/<name>") and its Revision, with Repo empty (2026-12-10);
// Tag is then the runtime image's version. The enclaves Tinfoil has not moved
// to the registry (doc-upload, pii-filter, websearch) still carry only Repo.
// Tinfoil calls Project the stable field for registry models. Identity is what
// the router verifies the model's enclaves against.
type TinfoilRouterEntry struct {
	Repo     string `json:"repo"`
	Tag      string `json:"tag"`
	Project  string `json:"project"`
	Revision string `json:"revision"`
}

// Identity is the config-registry project where the entry names one, and
// otherwise the GitHub repository.
func (e TinfoilRouterEntry) Identity() string {
	if e.Project != "" {
		return e.Project
	}
	return e.Repo
}

// TinfoilPolicy is what an appraisal holds the router to.
type TinfoilPolicy struct {
	// ModelRepos are the enclave identities (TinfoilRouterEntry.Identity)
	// the router may route this node's declared models to
	// (tee.upstream_attestation.require_model_repos). Empty refuses: it is
	// the field that decides which model enclave reads the prompt.
	ModelRepos []string

	// VerifyTDX checks a TDX quote's Intel chain. NewChainVerifier in
	// production; nil refuses a TDX router rather than skip the check.
	VerifyTDX func(ctx context.Context, quote []byte) error

	// VerifySNP checks AMD's signature over an SEV-SNP report.
	// NewSNPVerifier in production; nil refuses an SNP router.
	VerifySNP func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error

	// VerifyTurin checks AMD's signature over an AMD Turin report, which
	// go-sev-guest cannot read. NewTurinVerifier in production; nil refuses
	// a Turin enclave.
	VerifyTurin func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error

	// VerifyGPUs checks a registry enclave's GPUs against NVIDIA's signed
	// reference values and revocation status. NewNVIDIAVerifier in
	// production; nil refuses every registry enclave, since every one runs
	// the model on GPUs.
	VerifyGPUs func(ctx context.Context, gpus []*NVIDIAGPU, now time.Time) error

	// codeRepo overrides TinfoilRouterRepo, so the replay tests can run
	// the same appraisal over a captured model-enclave document. No
	// production construction site sets it.
	codeRepo string

	// sigstore overrides the pinned public-good trust, for tests only.
	sigstore *sigstoreTrust

	// registry overrides the pinned registry trust, for tests only.
	registry *registryTrust

	// noDriverFloor skips nvDriverFloors, for tests only: most appraisal
	// tests read values off the 2026-12-10 fixtures, whose driver is below
	// the floor. Unexported, so the zero value, the floor, is all a caller
	// outside this package can build.
	noDriverFloor bool
}

// SNPEndorsement is the VCEK and its chain as the document carries them.
// The chain is checked to AMD's roots, which the document does not supply.
type SNPEndorsement struct {
	VCEK []byte
	ASK  []byte
	ARK  []byte
}

// AppraiseTinfoil checks a V3 document fetched with nonceHex and returns the
// verdict the lease holds.
func AppraiseTinfoil(ctx context.Context, doc *TinfoilDocument, nonceHex string, pol TinfoilPolicy, now time.Time) (*Verdict, error) {
	codeRepo := pol.codeRepo
	if codeRepo == "" {
		codeRepo = TinfoilRouterRepo
	}
	trust := pol.sigstore
	if trust == nil {
		trust = publicGoodSigstore
	}

	b, err := bindTinfoilDocument(doc, nonceHex)
	if err != nil {
		return nil, err
	}
	report, want, cm, cmSum := b.report, b.want, b.cm, b.cmSum

	// The router's identity in the registry is not known until Tinfoil
	// moves it there, and guessing one would admit whatever the registry
	// endorses under that name. AppraiseTinfoilReplica takes the identity
	// from its caller; the router's will be config when it exists.
	if doc.CollateralFormat != "" {
		return nil, fmt.Errorf("upstreamattest: tinfoil router publishes %q collateral, which this build cannot hold to a router identity yet", doc.CollateralFormat)
	}

	var code tinfoilRelease
	if ok, err := doc.collateral("code", &code); err != nil {
		return nil, err
	} else if !ok {
		return nil, errors.New("upstreamattest: tinfoil document carries no code collateral, so its measurement names no source")
	}
	if code.Repo != codeRepo {
		return nil, fmt.Errorf("upstreamattest: tinfoil measurement is a release of %q, want %q", code.Repo, codeRepo)
	}
	codeSt, err := verifySigstoreStatement(trust, code.SigstoreBundle, sigstoreSigner{Repo: code.Repo, Tag: code.Tag}, code.Digest)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil code statement %s@%s: %w", code.Repo, code.Tag, err)
	}
	if codeSt.PredicateType != tinfoilCodePredicate {
		return nil, fmt.Errorf("upstreamattest: tinfoil code predicate %q, want %q", codeSt.PredicateType, tinfoilCodePredicate)
	}
	var pred tinfoilCodePredicateBody
	if err := json.Unmarshal(codeSt.Predicate, &pred); err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil code predicate: %w", err)
	}

	// 3. The hardware, offline: our report_data, no debug, and a measurement
	// equal to the one the release statement predicts. The vendor's
	// signature is checked last (step 6).
	measurements := map[string]string{}
	var vendorCheck func() error
	switch doc.CPUEvidence.Format {
	case tinfoilSNPReport:
		e, err := checkTinfoilSNP(doc, report, want)
		if err != nil {
			return nil, err
		}
		m := hex.EncodeToString(report[snpMeasurementOff : snpMeasurementOff+48])
		if !strings.EqualFold(m, pred.SNPMeasurement) {
			return nil, fmt.Errorf("upstreamattest: tinfoil SNP measurement %s is not %s@%s's %s", m, code.Repo, code.Tag, pred.SNPMeasurement)
		}
		measurements["snp_measurement"] = m
		vendorCheck = func() error {
			if pol.VerifySNP == nil {
				return errors.New("upstreamattest: no SEV-SNP verifier configured")
			}
			return pol.VerifySNP(ctx, report, e, now)
		}
	case tinfoilTDXQuote:
		rtmr, err := checkTinfoilTDX(doc, report, want, trust)
		if err != nil {
			return nil, err
		}
		if !strings.EqualFold(rtmr[1], pred.TDXMeasurement.RTMR1) || !strings.EqualFold(rtmr[2], pred.TDXMeasurement.RTMR2) {
			return nil, fmt.Errorf("upstreamattest: tinfoil RTMR1/RTMR2 are not %s@%s's", code.Repo, code.Tag)
		}
		for i, v := range rtmr {
			measurements[fmt.Sprintf("rtmr%d", i)] = v
		}
		vendorCheck = func() error {
			if pol.VerifyTDX == nil {
				return errors.New("upstreamattest: no TDX chain verifier configured")
			}
			return pol.VerifyTDX(ctx, report)
		}
	default:
		return nil, fmt.Errorf("upstreamattest: tinfoil cpu evidence format %q", doc.CPUEvidence.Format)
	}

	// 4. The published config is the one that booted: its hash rides the
	// kernel command line, which the measurement covers. And it pins what
	// it runs, or the measurement says only "whatever that tag pointed at".
	cfg, err := base64.StdEncoding.DecodeString(pred.Config)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil config: %w", err)
	}
	if err := checkTinfoilConfig(pred.Cmdline, cfg); err != nil {
		return nil, err
	}
	if err := checkTinfoilRouterConfig(codeRepo, cfg); err != nil {
		return nil, err
	}

	// 5. The TLS key the channel will be pinned to.
	spki, err := tinfoilTLSKey(cm)
	if err != nil {
		return nil, err
	}

	// 6. The vendor's signature and revocation data, LAST, because it is
	// the only step that reaches the network. An AMD or Intel outage is an
	// availability failure the lease rides out, so running it earlier
	// would let an outage hide any refusal still to come.
	if err := vendorCheck(); err != nil {
		return nil, err
	}

	return &Verdict{
		KeysetDigest: "sha256:" + hex.EncodeToString(cmSum[:]),
		SPKI:         spki,
		NotAfter:     now.Add(tinfoilVerdictLifetime),
		Measurements: measurements,
		RepoCommit:   code.Repo + "@" + code.Tag,
		ImageDigest:  code.Digest,
		VerifiedAt:   now,
	}, nil
}

// bindTinfoilDocument runs the checks every V3 document starts with, and
// returns the report and the REPORT_DATA it must carry.
func bindTinfoilDocument(doc *TinfoilDocument, nonceHex string) (*tinfoilBinding, error) {
	nonce, err := hex.DecodeString(nonceHex)
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("upstreamattest: tinfoil nonce must be 32 bytes of hex")
	}

	// 1. V3, and our nonce. V2 binds no nonce, so a recording of one is
	// indistinguishable from the enclave answering now.
	if doc.Format != tinfoilFormatV3 {
		return nil, fmt.Errorf("upstreamattest: tinfoil document format %q, want %q", doc.Format, tinfoilFormatV3)
	}
	if doc.Challenge.ReportDataAlgorithm != tinfoilReportDataV1 {
		return nil, fmt.Errorf("upstreamattest: tinfoil report_data algorithm %q", doc.Challenge.ReportDataAlgorithm)
	}
	seen := map[string]bool{}
	for _, c := range doc.Collateral {
		if seen[c.ID] {
			return nil, fmt.Errorf("upstreamattest: tinfoil document carries collateral %q twice", c.ID)
		}
		seen[c.ID] = true
	}

	// 2. What the hardware must carry: SHA256(algorithm ‖ nonce ‖
	// sha256(crypto_material) ‖ sha256(device_evidence)) ‖ 0³². Recomputed
	// from the sections as served, so the sections are attested rather
	// than merely present.
	cm, err := base64.StdEncoding.DecodeString(doc.CryptoMaterial)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil crypto_material: %w", err)
	}
	de, err := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil device_evidence: %w", err)
	}
	cmSum, deSum := sha256.Sum256(cm), sha256.Sum256(de)
	h := sha256.New()
	h.Write([]byte(tinfoilReportDataV1))
	h.Write(nonce)
	h.Write(cmSum[:])
	h.Write(deSum[:])
	want := append(h.Sum(nil), make([]byte, 32)...)

	report, err := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: tinfoil cpu report: %w", err)
	}
	return &tinfoilBinding{report: report, want: want, cm: cm, cmSum: cmSum, de: de, nonceHex: nonceHex}, nil
}

// checkTinfoilSNP is the offline half of the SEV-SNP check, and returns the
// endorsement the vendor check runs over.
func checkTinfoilSNP(doc *TinfoilDocument, report, want []byte) (SNPEndorsement, error) {
	var none SNPEndorsement
	if len(report) < snpMinReportLen {
		return none, fmt.Errorf("upstreamattest: tinfoil SNP report is %d bytes", len(report))
	}
	if !bytes.Equal(report[snpReportDataOff:snpReportDataOff+64], want) {
		return none, errors.New("upstreamattest: tinfoil SNP REPORT_DATA does not commit to our nonce and the document's sections")
	}
	var policy uint64
	for i := range 8 {
		policy |= uint64(report[snpPolicyOff+i]) << (8 * i)
	}
	if policy>>snpPolicyDebugBit&1 == 1 {
		return none, errors.New("upstreamattest: tinfoil SNP guest policy permits debug, which lets the host read guest memory")
	}
	// A migration agent can export guest memory, and its code is not in
	// the measurement. verifySNP's policy check refuses it too; this one
	// runs before any network step.
	if policy>>snpPolicyMigrateMABit&1 == 1 {
		return none, errors.New("upstreamattest: tinfoil SNP guest policy permits a migration agent, which can export guest memory")
	}
	// A Turin router is refused by name. go-sev-guest v0.15.0 cannot read
	// Turin, and verifyTurin, which can, serves the gateway's registry
	// replicas: a router's config binding is its own (no HOST_DATA), and no
	// Turin router has been seen to say what it is.
	if report[snpCPUIDFamilyOff] == snpFamilyTurin {
		return none, errors.New("upstreamattest: tinfoil router runs on AMD Turin, which this build's SEV-SNP verifier cannot check yet")
	}
	return snpEndorsementFrom(doc)
}

// snpEndorsementFrom reads the VCEK and its chain from the document's
// cpu-endorsement collateral.
func snpEndorsementFrom(doc *TinfoilDocument) (SNPEndorsement, error) {
	var none SNPEndorsement
	var endorsement struct {
		VCEKDERBase64 string `json:"vcek_der_base64"`
		CertChainPEM  string `json:"cert_chain_pem"`
	}
	if ok, err := doc.collateral("cpu-endorsement", &endorsement); err != nil {
		return none, err
	} else if !ok {
		return none, errors.New("upstreamattest: tinfoil SNP document carries no VCEK")
	}
	vcek, err := base64.StdEncoding.DecodeString(endorsement.VCEKDERBase64)
	if err != nil {
		return none, fmt.Errorf("upstreamattest: tinfoil VCEK: %w", err)
	}
	chain, err := pemBlocks(endorsement.CertChainPEM)
	if err != nil || len(chain) != 2 {
		return none, errors.New("upstreamattest: tinfoil cert_chain_pem must hold the ASK then the ARK")
	}
	return SNPEndorsement{VCEK: vcek, ASK: chain[0], ARK: chain[1]}, nil
}

// checkTinfoilTDX is the offline half of the TDX check, and returns RTMR0..2
// as hex. MRTD and RTMR0 are the platform's (firmware and VM shape) and are
// held to tinfoilsh/cvmimage's signed endorsements; RTMR1 and RTMR2 are the
// release's and are compared by the caller; RTMR3 must be untouched.
func checkTinfoilTDX(doc *TinfoilDocument, quote, want []byte, trust *sigstoreTrust) ([3]string, error) {
	var out [3]string
	rd, ok := attest.QuoteReportData(quote)
	if !ok || !bytes.Equal(rd, want) {
		return out, errors.New("upstreamattest: tinfoil TDX REPORTDATA does not commit to our nonce and the document's sections")
	}
	if err := attest.VerifyNotDebug(quote); err != nil {
		return out, err
	}
	mrtd, ok := attest.QuoteMRTD(quote)
	if !ok {
		return out, errors.New("upstreamattest: tinfoil TDX quote has no MRTD")
	}
	for i := range 3 {
		r, ok := attest.QuoteRTMR(quote, i)
		if !ok {
			return out, fmt.Errorf("upstreamattest: tinfoil TDX quote has no RTMR%d", i)
		}
		out[i] = hex.EncodeToString(r)
	}
	// Nothing in Tinfoil's boot extends RTMR3. A value there was put there
	// by something no statement accounts for.
	if r3, ok := attest.QuoteRTMR(quote, 3); !ok || !allZero(r3) {
		return out, errors.New("upstreamattest: tinfoil TDX RTMR3 is extended, which no release statement accounts for")
	}

	var platform tinfoilRelease
	if ok, err := doc.collateral("platform", &platform); err != nil {
		return out, err
	} else if !ok {
		return out, errors.New("upstreamattest: tinfoil TDX document carries no platform collateral, so nothing endorses MRTD and RTMR0")
	}
	if platform.Repo != tinfoilPlatformRepo {
		return out, fmt.Errorf("upstreamattest: tinfoil platform is a release of %q, want %q", platform.Repo, tinfoilPlatformRepo)
	}
	st, err := verifySigstoreStatement(trust, platform.SigstoreBundle, sigstoreSigner{Repo: platform.Repo, Tag: platform.Tag}, platform.Digest)
	if err != nil {
		return out, fmt.Errorf("upstreamattest: tinfoil platform statement %s@%s: %w", platform.Repo, platform.Tag, err)
	}
	if st.PredicateType != tinfoilPlatformEndorsed {
		return out, fmt.Errorf("upstreamattest: tinfoil platform predicate %q", st.PredicateType)
	}
	var pp tinfoilPlatformPredicateBody
	if err := json.Unmarshal(st.Predicate, &pp); err != nil {
		return out, fmt.Errorf("upstreamattest: tinfoil platform predicate: %w", err)
	}
	m := hex.EncodeToString(mrtd)
	for _, s := range pp.Measurements {
		if strings.EqualFold(s.MRTD, m) && strings.EqualFold(s.RTMR0, out[0]) {
			return out, nil
		}
	}
	return out, fmt.Errorf("upstreamattest: tinfoil MRTD/RTMR0 match no shape %s@%s endorses", platform.Repo, platform.Tag)
}

var (
	tinfoilImageLine  = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*"?([^"#\s]+)`)
	tinfoilPinnedRef  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	tinfoilRepoLine   = regexp.MustCompile(`(?m)^\s*-?\s*repo:\s*"?([^"#\s]+)`)
	tinfoilPinnedRepo = regexp.MustCompile(`@[0-9a-f]{40}$`)
)

// checkTinfoilConfig holds the published config to the measured command line,
// and to pinning what it runs. A config naming a mutable image tag, or a
// weights repository at a branch, would make the measurement say "whatever
// that name resolved to at boot", which nobody can reproduce.
func checkTinfoilConfig(cmdline string, cfg []byte) error {
	var measured string
	for f := range strings.FieldsSeq(cmdline) {
		if v, ok := strings.CutPrefix(f, "tinfoil-config-hash="); ok {
			if measured != "" {
				return errors.New("upstreamattest: tinfoil command line carries two config hashes")
			}
			measured = v
		}
	}
	sum := sha256.Sum256(cfg)
	if measured == "" || !strings.EqualFold(hex.EncodeToString(sum[:]), measured) {
		return fmt.Errorf("upstreamattest: tinfoil published config hashes to %x, the measured command line carries %q", sum, measured)
	}
	images := tinfoilImageLine.FindAllSubmatch(cfg, -1)
	if len(images) == 0 {
		return errors.New("upstreamattest: tinfoil measured config names no container image")
	}
	for _, m := range images {
		if !tinfoilPinnedRef.Match(m[1]) {
			return fmt.Errorf("upstreamattest: tinfoil measured config runs image %s, which is not pinned by digest", m[1])
		}
	}
	for _, m := range tinfoilRepoLine.FindAllSubmatch(cfg, -1) {
		if !tinfoilPinnedRepo.Match(m[1]) {
			return fmt.Errorf("upstreamattest: tinfoil measured config loads %s, which is not pinned to a commit", m[1])
		}
	}
	return nil
}

// checkTinfoilRouterConfig holds the router's config to what only the router
// needs. The model enclaves keep no cross-request cache of their own, and
// their configs carry no such flag.
func checkTinfoilRouterConfig(codeRepo string, cfg []byte) error {
	if codeRepo != TinfoilRouterRepo {
		return nil
	}
	return checkTinfoilCacheSalt(cfg)
}

var tinfoilCacheSaltLine = regexp.MustCompile(`(?m)^\s*(?:-\s*)?CACHE_SALT_ENABLED\s*:\s*(.*?)\s*$`)

// checkTinfoilCacheSalt requires the measured router config to salt its prompt
// cache. Without CACHE_SALT_ENABLED the router discards user_cache_secret and
// salts nothing, so every caller of every tenant shares one prefix cache and
// the per-payer secret PinRequest sets isolates no one. Tinfoil documents the
// flag as an emergency lever that re-opens cross-user sharing, so a signed
// release may well turn it off.
func checkTinfoilCacheSalt(cfg []byte) error {
	m := tinfoilCacheSaltLine.FindAllSubmatch(cfg, -1)
	if len(m) != 1 {
		return fmt.Errorf("upstreamattest: tinfoil router config sets CACHE_SALT_ENABLED %d times, want once", len(m))
	}
	switch string(m[0][1]) {
	case `"true"`, `'true'`, `true`:
		return nil
	}
	return fmt.Errorf("upstreamattest: tinfoil router config has CACHE_SALT_ENABLED %s, so it does not separate callers' prompt caches", m[0][1])
}

// TinfoilRegistryOwner owns every config-registry project the router map
// names.
const TinfoilRegistryOwner = "tinfoil-inference"

// tinfoilPreRegistryRepoPrefix names the GitHub repositories Tinfoil released
// its model enclaves from before the registry. The enclaves outside the
// registry still carry such names, so only one the map no longer names marks
// a config written before the move.
const tinfoilPreRegistryRepoPrefix = "tinfoilsh/confidential-"

// CheckTinfoilModels holds the router's map to the node's catalog: every
// declared model must be one the router routes to an allowed enclave
// identity. It names every model refused, so an operator fixes a config in
// one pass, and the projects that replace a pre-registry name.
func CheckTinfoilModels(m *TinfoilRouterMap, declared, allowed []string) error {
	if len(allowed) == 0 {
		return errors.New("upstreamattest: no allowed model enclaves configured; " +
			"the router's appraisal says which code reads the prompt first, not which model enclave reads it next")
	}
	named := map[string]bool{}
	for _, e := range m.Models {
		if e.Repo != "" {
			named[e.Repo] = true
		}
	}
	stale := slices.ContainsFunc(allowed, func(a string) bool {
		return strings.HasPrefix(a, tinfoilPreRegistryRepoPrefix) && !named[a]
	})
	var refused, replace []string
	for _, id := range declared {
		e, ok := m.Models[id]
		if !ok {
			return fmt.Errorf("upstreamattest: the router does not serve declared model %q", id)
		}
		if slices.Contains(allowed, e.Identity()) {
			continue
		}
		refused = append(refused, fmt.Sprintf("%q to %q", id, e.Identity()))
		if stale && e.Project != "" {
			replace = append(replace, strconv.Quote(e.Identity()))
		}
	}
	if len(refused) == 0 {
		return nil
	}
	verb := "is"
	if len(refused) > 1 {
		verb = "are"
	}
	err := fmt.Errorf("upstreamattest: the router routes %s, which %s not in require_model_repos", strings.Join(refused, ", "), verb)
	if len(replace) > 0 {
		err = fmt.Errorf("%w; Tinfoil verifies its models against config-registry projects, so list %s in place of the old %s* repository names",
			err, strings.Join(replace, ", "), tinfoilPreRegistryRepoPrefix)
	}
	return err
}

// TinfoilGate is one configured tinfoil/v3 upstream, and Run is the whole
// check, for boot and for every lease refresh alike (see Gate).
type TinfoilGate struct {
	Client         *Client
	Policy         TinfoilPolicy
	DeclaredModels []string

	// nonce is the test seam Gate.nonce documents.
	nonce func() (string, error)

	// newest is the highest router release this process has admitted.
	// Every signed release verifies, an old one included, so without it
	// the party under appraisal could move the router back to a release
	// from before a fix and still pass. It covers rollbacks after boot
	// only: the release seen at boot is the floor, whatever it is.
	mu     sync.Mutex
	newest tinfoilReleaseVersion
}

// tinfoilReleaseVersion is a router tag, vMAJOR.MINOR.PATCH.
type tinfoilReleaseVersion struct {
	tag     string
	version [3]int
}

var tinfoilTagForm = regexp.MustCompile(`^v(\d{1,9})\.(\d{1,9})\.(\d{1,9})$`)

// parseTinfoilTag refuses any other form rather than guess an order for it:
// a tag the rollback check cannot order is one it cannot hold to the floor.
func parseTinfoilTag(tag string) (tinfoilReleaseVersion, error) {
	m := tinfoilTagForm.FindStringSubmatch(tag)
	if m == nil {
		return tinfoilReleaseVersion{}, fmt.Errorf("upstreamattest: tinfoil router release tag %q is not vMAJOR.MINOR.PATCH, so it cannot be held to the newest release admitted", tag)
	}
	var v tinfoilReleaseVersion
	v.tag = tag
	for i := range 3 {
		v.version[i], _ = strconv.Atoi(m[i+1])
	}
	return v, nil
}

func (a tinfoilReleaseVersion) less(b tinfoilReleaseVersion) bool {
	return slices.Compare(a.version[:], b.version[:]) < 0
}

// refuseRollback refuses a release older than the newest admitted.
func (g *TinfoilGate) refuseRollback(tag string) (tinfoilReleaseVersion, error) {
	v, err := parseTinfoilTag(tag)
	if err != nil {
		return v, err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.newest.tag != "" && v.less(g.newest) {
		return v, fmt.Errorf("upstreamattest: tinfoil router runs %s, older than %s, which this node already admitted; a rollback is refused until the node restarts", tag, g.newest.tag)
	}
	return v, nil
}

func (g *TinfoilGate) admitRelease(v tinfoilReleaseVersion) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.newest.tag == "" || g.newest.less(v) {
		g.newest = v
	}
}

// Run appraises the router and leaves the client pinned to the key it
// attested. The router map is read AFTER the pin, through it, for the reason
// Gate.Run gives for the catalog.
func (g *TinfoilGate) Run(ctx context.Context, now time.Time) (*Verdict, error) {
	if len(g.DeclaredModels) == 0 {
		return nil, errors.New("upstreamattest: no declared models to gate; " +
			"an upstream verifier over an empty catalog asserts nothing")
	}
	newNonce := g.nonce
	if newNonce == nil {
		newNonce = Nonce
	}
	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}
	doc, err := g.Client.FetchTinfoilAttestation(ctx, nonce)
	if err != nil {
		return nil, err
	}
	if doc.Challenge.Nonce != nonce {
		return nil, errors.New("upstreamattest: tinfoil document answers another nonce")
	}
	v, err := AppraiseTinfoil(ctx, doc, nonce, g.Policy, now)
	if err != nil {
		return nil, err
	}
	_, tag, _ := strings.Cut(v.RepoCommit, "@")
	release, err := g.refuseRollback(tag)
	if err != nil {
		return nil, err
	}
	live, err := g.Client.LiveSPKI(ctx)
	if err != nil {
		return nil, err
	}
	if live != v.SPKI {
		return nil, fmt.Errorf("%w: %s presents %s, the router attested %s", ErrSPKIMismatch, g.Client.Host(), live, v.SPKI)
	}
	if err := g.pinAndGateModels(ctx, v); err != nil {
		return nil, err
	}
	g.admitRelease(release)
	return v, nil
}

// pinAndGateModels mirrors Gate.pinAndGateCatalog: pin first, read the map
// through the pin, and roll the pin back if the map refuses.
func (g *TinfoilGate) pinAndGateModels(ctx context.Context, v *Verdict) error {
	previous := g.Client.PinnedSPKI()
	g.Client.PinSPKI(v.SPKI)
	rollback := func() {
		if previous != "" && previous != v.SPKI {
			g.Client.PinSPKI(previous)
		}
	}
	m, err := g.Client.FetchTinfoilRouterMap(ctx)
	if err != nil {
		rollback()
		return err
	}
	if err := CheckTinfoilModels(m, g.DeclaredModels, g.Policy.ModelRepos); err != nil {
		rollback()
		return err
	}
	return nil
}

// FetchTinfoilAttestation retrieves the router's V3 document, bound to nonce.
//
// ALWAYS UNPINNED, on refresh as at boot. A new router release generates its
// own TLS key, so fetching through the standing pin would fail every refresh
// after a routine Tinfoil deploy, revoke the lease, and never install the new
// pin: the node would stay down until restarted. The document needs no
// channel to be believed (our nonce and the vendor's signature bind it), and
// Run compares the live key against the attested one before it re-pins.
func (c *Client) FetchTinfoilAttestation(ctx context.Context, nonceHex string) (*TinfoilDocument, error) {
	var d TinfoilDocument
	q := url.Values{"nonce": []string{nonceHex}}
	if err := c.getJSONUnpinned(ctx, c.hostRoot+TinfoilAttestationPath+"?"+q.Encode(), TinfoilAttestationPath, &d); err != nil {
		return nil, err
	}
	return &d, nil
}

// FetchTinfoilRouterMap retrieves the router's model → repository map.
func (c *Client) FetchTinfoilRouterMap(ctx context.Context) (*TinfoilRouterMap, error) {
	var m TinfoilRouterMap
	if err := c.getJSONURL(ctx, c.hostRoot+TinfoilRouterMapPath, TinfoilRouterMapPath, false, &m); err != nil {
		return nil, err
	}
	return &m, nil
}

// TinfoilAttestor is tinfoil/v3's per-request half, satisfying
// llm.UpstreamAttestor.
//
// There is no per-response document to check: the router issues no receipt,
// and each request rides a connection pinned to the key the appraisal attested.
// What remains is the lease before the prompt leaves, and the cache namespace
// on the body.
type TinfoilAttestor struct {
	lease *Lease
	// cacheKey keys the per-payer cache secrets. Random per process: the
	// router's cache does not survive its own restarts either, and a
	// restart then starts every payer in a namespace unlinkable to the
	// last one.
	cacheKey []byte
	now      func() time.Time
}

// tinfoilCacheRotation is how long one payer keeps one cache secret. The
// secret reaches Tinfoil, whose salt is meant to be safe in its logs and
// metrics, so a secret that lived as long as the process would tie one
// payer's requests together there for weeks. An unused prefix is evicted
// within minutes anyway, so rotating costs about one cold prefix per payer
// per rotation.
const tinfoilCacheRotation = time.Hour

// NewTinfoilAttestor wires the per-request half to a live lease.
func NewTinfoilAttestor(l *Lease) *TinfoilAttestor {
	key := make([]byte, 32)
	_, _ = rand.Read(key) // never fails: crypto/rand aborts the process instead
	return &TinfoilAttestor{lease: l, cacheKey: key, now: time.Now}
}

// RequireLive is Attestor.RequireLive: the one check before egress.
func (a *TinfoilAttestor) RequireLive() error {
	_, err := a.lease.Verdict()
	return err
}

// VerifyResponse has nothing to verify. The response arrived over the pinned
// channel, which is the whole per-request claim this protocol makes.
func (a *TinfoilAttestor) VerifyResponse(context.Context, http.Header, string, []byte) error {
	return nil
}

// StreamServed has nothing to verify, for the same reason.
func (a *TinfoilAttestor) StreamServed(context.Context, http.Header, string) {}

// tinfoilCacheSecretKey is the body field the router pops and turns into a
// per-principal cache_salt (confidential-model-router's applyCacheSalt).
const tinfoilCacheSecretKey = "user_cache_secret"

// tinfoilCacheDomain separates the cache-secret HMAC from any other use of a
// key, and versions the derivation.
const tinfoilCacheDomain = "zs/tinfoil-cache-secret/v1"

// PinRequest gives each payer its own prompt-cache namespace.
//
// Tinfoil partitions its prefix cache by API identity plus user_cache_secret,
// and every payer of one node shares that node's API key. With no secret they
// would share one namespace, and a payer could learn from cache-hit timing
// whether another payer had sent a given prefix. So the secret is always the
// node's: HMAC(cacheKey, the hour, payer ‖ the payer's own value). Within the
// hour a payer's requests, and every round of its tool loops, reuse one
// cache, which is what Tinfoil's cached-input rate is charged on. Two payers
// never share one, even when they send the same string; a payer that wants
// several namespaces (a host serving many users from one wallet) sends a
// different value for each. The payer's raw value never reaches the router.
//
// With no payer to scope by, each request gets a random secret: isolation
// over reuse.
func (a *TinfoilAttestor) PinRequest(payer string, body []byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil || obj == nil {
		return nil, errors.New("upstreamattest: request body is not a JSON object")
	}
	var secret []byte
	if payer == "" {
		secret = make([]byte, 32)
		_, _ = rand.Read(secret) // never fails, as in NewTinfoilAttestor
	} else {
		var own string
		if raw, ok := obj[tinfoilCacheSecretKey]; ok {
			_ = json.Unmarshal(raw, &own) // a non-string reads as none
		}
		epoch := uint64(a.now().Unix()) / uint64(tinfoilCacheRotation/time.Second)
		secret = tinfoilCacheSecret(a.cacheKey, epoch, payer, own)
	}
	enc, err := json.Marshal(hex.EncodeToString(secret))
	if err != nil {
		return nil, err
	}
	obj[tinfoilCacheSecretKey] = enc
	return json.Marshal(obj)
}

// tinfoilCacheSecret is the payer's namespace for one rotation epoch. The
// payer is length-prefixed so no (payer, value) pair can be re-split into
// another.
func tinfoilCacheSecret(key []byte, epoch uint64, payer, own string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(tinfoilCacheDomain))
	var e [8]byte
	binary.BigEndian.PutUint64(e[:], epoch)
	m.Write(e[:])
	var n [4]byte
	binary.BigEndian.PutUint32(n[:], uint32(len(payer)))
	m.Write(n[:])
	m.Write([]byte(payer))
	m.Write([]byte(own))
	return m.Sum(nil)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}
