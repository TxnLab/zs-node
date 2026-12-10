/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	sevkds "github.com/google/go-sev-guest/kds"
)

// Captured 2026-11-29 from inference.tinfoil.sh (the router, AMD Genoa) and
// gemma4-31b-inf16-0.tinfoil.containers.tinfoil.dev (a model enclave on TDX),
// each with a nonce of the probe's choosing, which the document echoes. The
// router map is /.well-known/tinfoil-proxy from the same hour.
const (
	tinfoilRouterFixture = "testdata/tinfoil_router_snp_2026-11-29.json"
	tinfoilTDXFixture    = "testdata/tinfoil_enclave_tdx_2026-11-29.json"
	tinfoilMapFixture    = "testdata/tinfoil_router_map_2026-11-29.json"
	// tinfoilRegistryMapFixture is the map after the move to the config
	// registry: most entries name a project beside their old repo.
	tinfoilRegistryMapFixture = "testdata/tinfoil_router_map_2026-12-03.json"
	// tinfoilProjectOnlyMapFixture is the map once the model entries' repo
	// went empty, cut to the fields the gate reads.
	tinfoilProjectOnlyMapFixture = "testdata/tinfoil_router_map_2026-12-10.json"

	// The router's live TLS SPKI on 2026-11-29, read off a handshake, not
	// out of the document: the appraisal must arrive at it independently.
	tinfoilRouterSPKI = "901136ba338c1a4f"
)

var tinfoilFixtureNow = time.Date(2026, 11, 29, 18, 0, 0, 0, time.UTC)

func loadTinfoilDoc(t *testing.T, path string) *TinfoilDocument {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var d TinfoilDocument
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

// carriedCRLGetter serves the router document's own cpu-crl for every fetch.
// Production fetches from AMD (NewSNPVerifier); the captured CRL is what lets
// the real signature and revocation check run offline here.
func carriedCRLGetter(t *testing.T, doc *TinfoilDocument) (*snpGetter, *int) {
	t.Helper()
	var crl struct {
		DER string `json:"crl_der_base64"`
	}
	if ok, err := doc.collateral("cpu-crl", &crl); err != nil || !ok {
		t.Fatalf("no cpu-crl: %v", err)
	}
	der, err := base64.StdEncoding.DecodeString(crl.DER)
	if err != nil {
		t.Fatal(err)
	}
	var fetches int
	return &snpGetter{serve: func(url string) ([]byte, error) {
		fetches++
		if !strings.HasPrefix(url, "https://kdsintf.amd.com/") {
			t.Errorf("CRL fetched from %s, not AMD's KDS", url)
		}
		return der, nil
	}}, &fetches
}

func realSNP(t *testing.T, doc *TinfoilDocument) func(context.Context, []byte, SNPEndorsement, time.Time) error {
	g, _ := carriedCRLGetter(t, doc)
	return func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
		return verifySNP(ctx, report, e, now, g)
	}
}

func passSNP(context.Context, []byte, SNPEndorsement, time.Time) error { return nil }
func passTDX(context.Context, []byte) error                            { return nil }

func TestAppraiseTinfoil_RouterOnSNP(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	pol := TinfoilPolicy{ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}, VerifySNP: realSNP(t, doc)}
	v, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(v.SPKI, tinfoilRouterSPKI) {
		t.Errorf("SPKI = %s, want the router's live key %s…", v.SPKI, tinfoilRouterSPKI)
	}
	if v.RepoCommit != "tinfoilsh/confidential-model-router@v0.0.179" {
		t.Errorf("RepoCommit = %q", v.RepoCommit)
	}
	cm, _ := base64.StdEncoding.DecodeString(doc.CryptoMaterial)
	sum := sha256.Sum256(cm)
	if v.KeysetDigest != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Errorf("KeysetDigest = %s, want sha256 of crypto_material", v.KeysetDigest)
	}
	if v.Measurements["snp_measurement"] == "" {
		t.Error("no SNP measurement recorded")
	}
	if got := v.NotAfter.Sub(v.VerifiedAt); got != tinfoilVerdictLifetime {
		t.Errorf("lease lifetime %s, want %s", got, tinfoilVerdictLifetime)
	}
}

func TestAppraiseTinfoil_EnclaveOnTDX(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilTDXFixture)
	var quotes int
	pol := TinfoilPolicy{
		VerifyTDX: func(_ context.Context, q []byte) error { quotes++; return nil },
		codeRepo:  "tinfoilsh/confidential-gemma4-31b",
	}
	v, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if quotes != 1 {
		t.Errorf("the Intel chain check ran %d times, want 1", quotes)
	}
	for _, k := range []string{"rtmr0", "rtmr1", "rtmr2"} {
		if v.Measurements[k] == "" {
			t.Errorf("no %s recorded", k)
		}
	}
}

// rebind recomputes report_data over the document's sections and writes it
// into the report, so a test that edits a section reaches the checks AFTER the
// binding. Only meaningful with a stubbed vendor signature, which the edit has
// broken.
func rebind(t *testing.T, doc *TinfoilDocument) {
	t.Helper()
	nonce, _ := hex.DecodeString(doc.Challenge.Nonce)
	cm, _ := base64.StdEncoding.DecodeString(doc.CryptoMaterial)
	de, _ := base64.StdEncoding.DecodeString(doc.DeviceEvidence)
	cmSum, deSum := sha256.Sum256(cm), sha256.Sum256(de)
	h := sha256.New()
	h.Write([]byte(tinfoilReportDataV1))
	h.Write(nonce)
	h.Write(cmSum[:])
	h.Write(deSum[:])
	rd := append(h.Sum(nil), make([]byte, 32)...)
	editReport(t, doc, func(r []byte) {
		off := snpReportDataOff
		if doc.CPUEvidence.Format == tinfoilTDXQuote {
			off = tdxQuoteHeaderLen + tdxReportDataOff
		}
		copy(r[off:off+64], rd)
	})
}

const (
	tdxQuoteHeaderLen = 48
	tdxReportDataOff  = 520
	tdxMRTDOff        = 136
	tdxRTMR0Off       = 328
	tdxRTMR3Off       = 472
)

func editReport(t *testing.T, doc *TinfoilDocument, f func([]byte)) {
	t.Helper()
	r, err := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	if err != nil {
		t.Fatal(err)
	}
	f(r)
	doc.CPUEvidence.ReportBase64 = base64.StdEncoding.EncodeToString(r)
}

func editSection(t *testing.T, s *string, f func(map[string]any)) {
	t.Helper()
	raw, _ := base64.StdEncoding.DecodeString(*s)
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, _ := json.Marshal(m)
	*s = base64.StdEncoding.EncodeToString(out)
}

func dropCollateral(doc *TinfoilDocument, id string) {
	kept := doc.Collateral[:0]
	for _, c := range doc.Collateral {
		if c.ID != id {
			kept = append(kept, c)
		}
	}
	doc.Collateral = kept
}

// Each case is one edit to a document that otherwise passes with the same
// policy, so every refusal is the check it names and not an earlier one.
func TestAppraiseTinfoil_RouterRefusals(t *testing.T) {
	stub := TinfoilPolicy{VerifySNP: passSNP}
	if _, err := AppraiseTinfoil(t.Context(), loadTinfoilDoc(t, tinfoilRouterFixture), loadTinfoilDoc(t, tinfoilRouterFixture).Challenge.Nonce, stub, tinfoilFixtureNow); err != nil {
		t.Fatalf("unaltered document must pass first: %v", err)
	}
	other := strings.Repeat("ab", 32)

	for _, tc := range []struct {
		name  string
		nonce string // "" means the document's own
		pol   *TinfoilPolicy
		edit  func(t *testing.T, d *TinfoilDocument)
		want  string
	}{
		{name: "a nonce we did not send", nonce: other, want: "does not commit to our nonce"},
		{name: "a short nonce", nonce: "abcd", want: "32 bytes"},
		{name: "a V2 document", edit: func(_ *testing.T, d *TinfoilDocument) { d.Format = "https://tinfoil.sh/predicate/attestation/v2" }, want: "format"},
		{name: "another report_data algorithm", edit: func(_ *testing.T, d *TinfoilDocument) { d.Challenge.ReportDataAlgorithm = "x" }, want: "algorithm"},
		{name: "crypto_material swapped", edit: func(t *testing.T, d *TinfoilDocument) {
			editSection(t, &d.CryptoMaterial, func(m map[string]any) { m["extra"] = true })
		}, want: "does not commit to our nonce"},
		{name: "device_evidence swapped", edit: func(t *testing.T, d *TinfoilDocument) {
			d.DeviceEvidence = base64.StdEncoding.EncodeToString([]byte(`{"items":[]}`))
		}, want: "does not commit to our nonce"},
		{name: "a debug guest", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[snpPolicyOff+snpPolicyDebugBit/8] |= 1 << (snpPolicyDebugBit % 8) })
		}, want: "permits debug"},
		{name: "a guest that permits a migration agent", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[snpPolicyOff+snpPolicyMigrateMABit/8] |= 1 << (snpPolicyMigrateMABit % 8) })
		}, want: "migration agent"},
		{name: "a Turin router", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[snpCPUIDFamilyOff] = snpFamilyTurin })
		}, want: "Turin"},
		{name: "a measurement the release does not predict", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[snpMeasurementOff] ^= 1 })
		}, want: "SNP measurement"},
		{name: "a release of another repository", pol: &TinfoilPolicy{VerifySNP: passSNP, codeRepo: "tinfoilsh/cvmimage"}, want: "want \"tinfoilsh/cvmimage\""},
		{name: "no code collateral", edit: func(_ *testing.T, d *TinfoilDocument) { dropCollateral(d, "code") }, want: "no code collateral"},
		{name: "no VCEK", edit: func(_ *testing.T, d *TinfoilDocument) { dropCollateral(d, "cpu-endorsement") }, want: "no VCEK"},
		{name: "no SNP verifier", pol: &TinfoilPolicy{}, want: "no SEV-SNP verifier"},
		{name: "the AMD signature refused", pol: &TinfoilPolicy{VerifySNP: func(context.Context, []byte, SNPEndorsement, time.Time) error {
			return errors.New("bad signature")
		}}, want: "bad signature"},
		{name: "no attested TLS key", edit: func(t *testing.T, d *TinfoilDocument) {
			editSection(t, &d.CryptoMaterial, func(m map[string]any) {
				items := m["items"].([]any)
				kept := items[:0]
				for _, it := range items {
					if it.(map[string]any)["id"] != "tls" {
						kept = append(kept, it)
					}
				}
				m["items"] = kept
			})
			rebind(t, d)
		}, want: "attests no TLS key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := loadTinfoilDoc(t, tinfoilRouterFixture)
			if tc.edit != nil {
				tc.edit(t, d)
			}
			pol := stub
			if tc.pol != nil {
				pol = *tc.pol
			}
			nonce := tc.nonce
			if nonce == "" {
				nonce = d.Challenge.Nonce
			}
			_, err := AppraiseTinfoil(t.Context(), d, nonce, pol, tinfoilFixtureNow)
			if err == nil {
				t.Fatal("appraised")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	t.Run("Turin is refused before AMD is asked", func(t *testing.T) {
		d := loadTinfoilDoc(t, tinfoilRouterFixture)
		editReport(t, d, func(r []byte) { r[snpCPUIDFamilyOff] = snpFamilyTurin })
		asked := false
		pol := TinfoilPolicy{VerifySNP: func(context.Context, []byte, SNPEndorsement, time.Time) error { asked = true; return nil }}
		_, _ = AppraiseTinfoil(t.Context(), d, d.Challenge.Nonce, pol, tinfoilFixtureNow)
		if asked {
			t.Error("a Turin report reached the SEV-SNP verifier")
		}
	})
}

func TestAppraiseTinfoil_TDXRefusals(t *testing.T) {
	base := TinfoilPolicy{VerifyTDX: passTDX, codeRepo: "tinfoilsh/confidential-gemma4-31b"}
	for _, tc := range []struct {
		name string
		pol  *TinfoilPolicy
		edit func(t *testing.T, d *TinfoilDocument)
		want string
	}{
		{name: "REPORTDATA for another nonce", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[tdxQuoteHeaderLen+tdxReportDataOff] ^= 1 })
		}, want: "does not commit to our nonce"},
		{name: "RTMR3 extended", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[tdxQuoteHeaderLen+tdxRTMR3Off] = 1 })
		}, want: "RTMR3"},
		{name: "an MRTD no platform shape endorses", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[tdxQuoteHeaderLen+tdxMRTDOff] ^= 1 })
		}, want: "match no shape"},
		{name: "an RTMR0 no platform shape endorses", edit: func(t *testing.T, d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[tdxQuoteHeaderLen+tdxRTMR0Off] ^= 1 })
		}, want: "match no shape"},
		{name: "no platform collateral", edit: func(_ *testing.T, d *TinfoilDocument) { dropCollateral(d, "platform") }, want: "no platform collateral"},
		{name: "no Intel chain verifier", pol: &TinfoilPolicy{codeRepo: base.codeRepo}, want: "no TDX chain verifier"},
		{name: "the Intel chain refused", pol: &TinfoilPolicy{codeRepo: base.codeRepo, VerifyTDX: func(context.Context, []byte) error {
			return errors.New("revoked PCK")
		}}, want: "revoked PCK"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := loadTinfoilDoc(t, tinfoilTDXFixture)
			if tc.edit != nil {
				tc.edit(t, d)
			}
			pol := base
			if tc.pol != nil {
				pol = *tc.pol
			}
			_, err := AppraiseTinfoil(t.Context(), d, d.Challenge.Nonce, pol, tinfoilFixtureNow)
			if err == nil {
				t.Fatal("appraised")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// The vendor check is the one step that can fail as an outage, which the lease
// rides out. Run any earlier and an AMD or Intel outage would turn a refusal
// still to come into a verdict the node keeps serving on.
func TestAppraiseTinfoil_AnOutageDoesNotHideARefusal(t *testing.T) {
	t.Run("SEV-SNP", func(t *testing.T) {
		asked := false
		pol := TinfoilPolicy{VerifySNP: func(context.Context, []byte, SNPEndorsement, time.Time) error {
			asked = true
			return ErrSNPCollateralUnavailable
		}}
		d := loadTinfoilDoc(t, tinfoilRouterFixture)
		if _, err := AppraiseTinfoil(t.Context(), d, d.Challenge.Nonce, pol, tinfoilFixtureNow); !unreachable(err) {
			t.Fatalf("with nothing else wrong, an AMD outage must stay an outage: %v", err)
		}
		asked = false
		editReport(t, d, func(r []byte) { r[snpMeasurementOff] ^= 1 })
		_, err := AppraiseTinfoil(t.Context(), d, d.Challenge.Nonce, pol, tinfoilFixtureNow)
		if unreachable(err) || err == nil || !strings.Contains(err.Error(), "SNP measurement") {
			t.Errorf("err = %v, want the measurement refusal", err)
		}
		if asked {
			t.Error("AMD was asked before the offline checks finished")
		}
	})
	t.Run("TDX", func(t *testing.T) {
		asked := false
		pol := TinfoilPolicy{codeRepo: "tinfoilsh/confidential-gemma4-31b", VerifyTDX: func(context.Context, []byte) error {
			asked = true
			return ErrChainUnavailable
		}}
		d := loadTinfoilDoc(t, tinfoilTDXFixture)
		editReport(t, d, func(r []byte) { r[tdxQuoteHeaderLen+tdxRTMR3Off] = 1 })
		_, err := AppraiseTinfoil(t.Context(), d, d.Challenge.Nonce, pol, tinfoilFixtureNow)
		if unreachable(err) || err == nil || !strings.Contains(err.Error(), "RTMR3") {
			t.Errorf("err = %v, want the RTMR3 refusal", err)
		}
		if asked {
			t.Error("Intel was asked before the offline checks finished")
		}
	})
}

// AMD revokes nothing for old firmware, so the floor is the only check that
// refuses it. The values are pinned as literals so a change to them is a
// reviewable edit.
func TestVerifySNP_FirmwareFloor(t *testing.T) {
	genoaB1 := snpCPU{family: 0x19, model: 0x11, stepping: 1}
	if got := snpMinimumTCB[genoaB1]; got != (sevkds.TCBParts{BlSpl: 10, TeeSpl: 0, SnpSpl: 0x1B, UcodeSpl: 0x56}) {
		t.Errorf("Genoa B1 floor = %+v", got)
	}
	if len(snpMinimumTCB) != 1 {
		t.Errorf("floors for %d CPUs, want Genoa B1 alone", len(snpMinimumTCB))
	}
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	report, _ := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	var e SNPEndorsement
	pol := TinfoilPolicy{VerifySNP: func(_ context.Context, _ []byte, got SNPEndorsement, _ time.Time) error { e = got; return nil }}
	if _, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow); err != nil {
		t.Fatal(err)
	}
	saved := snpMinimumTCB
	t.Cleanup(func() { snpMinimumTCB = saved })

	for name, tc := range map[string]struct {
		floor map[snpCPU]sevkds.TCBParts
		edit  func([]byte)
		want  string
	}{
		// The fixture reports microcode 88.
		"microcode one below the floor": {floor: map[snpCPU]sevkds.TCBParts{genoaB1: {BlSpl: 10, SnpSpl: 27, UcodeSpl: 89}}, want: "fails policy"},
		"a CPU with no floor":           {floor: map[snpCPU]sevkds.TCBParts{}, want: "no firmware floor"},
		// The same family and model at another stepping has its own
		// microcode numbering, so it does not inherit B1's floor.
		"Genoa at stepping 2": {floor: saved, edit: func(r []byte) { r[snpCPUIDSteppingOff] = 2 }, want: "no firmware floor"},
		// Current firmware at the floor, launched on firmware below it.
		"a launch TCB below the floor": {floor: saved, edit: func(r []byte) { r[snpLaunchTCBOff+6] = 0x1A }, want: "policy minimum launch TCB"},
		// Launched at or above the floor, now on firmware below it: the
		// reported TCB alone carries the refusal.
		"a reported TCB below the floor": {
			floor: map[snpCPU]sevkds.TCBParts{genoaB1: {BlSpl: 10, SnpSpl: 27, UcodeSpl: 89}},
			edit:  func(r []byte) { r[snpLaunchTCBOff+7] = 0xFF },
			want:  "lower than the policy minimum TCB",
		},
		// Bit 5 is ALIAS_CHECK_COMPLETE in the SNP ABI. The literal, not the
		// production constant, so a wrong constant cannot pass.
		"no memory alias check": {floor: saved, edit: func(r []byte) {
			r[snpPlatformInfoOff] &^= 1 << 5
		}, want: "alias check"},
		// Refused by the policy check, before the signature it breaks.
		"a migration agent": {floor: saved, edit: func(r []byte) {
			r[snpPolicyOff+snpPolicyMigrateMABit/8] |= 1 << (snpPolicyMigrateMABit % 8)
		}, want: "fails policy"},
		// COMMITTED_BUILD one below CURRENT_BUILD: firmware the host can
		// still roll back.
		"provisional firmware": {floor: saved, edit: func(r []byte) { r[snpCommittedBuildOff]-- }, want: "fails policy"},
	} {
		t.Run(name, func(t *testing.T) {
			snpMinimumTCB = tc.floor
			rep := bytes.Clone(report)
			if tc.edit != nil {
				tc.edit(rep)
			}
			g, _ := carriedCRLGetter(t, doc)
			err := verifySNP(t.Context(), rep, e, tinfoilFixtureNow, g)
			if err == nil || !strings.Contains(err.Error(), tc.want) || unreachable(err) {
				t.Errorf("err = %v, want a refusal mentioning %q", err, tc.want)
			}
		})
	}
}

// The real AMD check, offline, over the captured router report: one bit of the
// signed report changed must fail as a SIGNATURE failure, not as an outage.
func TestVerifySNP(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	report, _ := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	var e SNPEndorsement
	pol := TinfoilPolicy{VerifySNP: func(_ context.Context, _ []byte, got SNPEndorsement, _ time.Time) error { e = got; return nil }}
	if _, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow); err != nil {
		t.Fatal(err)
	}

	g, fetches := carriedCRLGetter(t, doc)
	if err := verifySNP(t.Context(), report, e, tinfoilFixtureNow, g); err != nil {
		t.Fatalf("captured report must verify: %v", err)
	}
	_ = fetches // the CRL may already be cached on go-sev-guest's shared roots

	bad := bytes.Clone(report)
	bad[snpReportDataOff] ^= 1
	err := verifySNP(t.Context(), bad, e, tinfoilFixtureNow, g)
	if err == nil {
		t.Fatal("a report with one bit flipped verified")
	}
	if errors.Is(err, ErrSNPCollateralUnavailable) || unreachable(err) {
		t.Errorf("a forged report classified as an outage, which keeps the lease: %v", err)
	}
}

// A CRL that cannot be fetched reached no verdict, so it must classify the way
// an Intel PCS outage does. The appraisal time is moved past the captured
// CRL's nextUpdate so go-sev-guest's process-wide CRL cache cannot answer.
func TestVerifySNP_CRLOutageIsUnavailability(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	report, _ := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	var e SNPEndorsement
	pol := TinfoilPolicy{VerifySNP: func(_ context.Context, _ []byte, got SNPEndorsement, _ time.Time) error { e = got; return nil }}
	if _, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow); err != nil {
		t.Fatal(err)
	}
	var crl struct {
		DER string `json:"crl_der_base64"`
	}
	_, _ = doc.collateral("cpu-crl", &crl)
	der, _ := base64.StdEncoding.DecodeString(crl.DER)
	parsed, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	later := parsed.NextUpdate.Add(time.Hour)

	g := &snpGetter{serve: func(string) ([]byte, error) { return nil, errors.New("connection refused") }}
	err = verifySNP(t.Context(), report, e, later, g)
	if !errors.Is(err, ErrSNPCollateralUnavailable) || !unreachable(err) {
		t.Fatalf("err = %v, want ErrSNPCollateralUnavailable, which the lease rides out", err)
	}

	// A forged report during the same outage is still a refusal: its
	// signature needs nothing from AMD, so the outage cannot stand in for it.
	bad := bytes.Clone(report)
	bad[snpReportDataOff] ^= 1
	err = verifySNP(t.Context(), bad, e, later, g)
	if err == nil || errors.Is(err, ErrSNPCollateralUnavailable) || unreachable(err) {
		t.Errorf("forged report during a CRL outage: err = %v, want a refusal the lease does not ride out", err)
	}
}

// Only a CRL no distribution point served is an outage. A report signed by a
// VCEK AMD did not issue is a refusal, whether or not AMD answers: classed as
// an outage, the lease would ride out the forgery on every refresh. The
// forgery is self-consistent (its key signs the report), so the signature
// pre-check passes and the refusal must come from the chain.
func TestVerifySNP_AVCEKAMDDidNotIssueIsNotAnOutage(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	report, _ := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	var e SNPEndorsement
	pol := TinfoilPolicy{VerifySNP: func(_ context.Context, _ []byte, got SNPEndorsement, _ time.Time) error { e = got; return nil }}
	if _, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow); err != nil {
		t.Fatal(err)
	}
	served, _ := carriedCRLGetter(t, doc)
	if err := verifySNP(t.Context(), report, e, tinfoilFixtureNow, served); err != nil {
		t.Fatalf("the fixture's own chain fails: %v", err)
	}

	// The real VCEK's fields and AMD extensions, over a key of our own.
	real, err := x509.ParseCertificate(e.VCEK)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// Issued, as AMD's are, by an RSA-PSS ASK: here one AMD never made.
	askKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ask := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: real.Issuer, NotBefore: real.NotBefore, NotAfter: real.NotAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, PublicKey: &askKey.PublicKey,
	}
	tmpl := *real
	tmpl.ExtraExtensions = real.Extensions
	tmpl.SignatureAlgorithm = x509.SHA384WithRSAPSS
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, ask, &key.PublicKey, askKey)
	if err != nil {
		t.Fatal(err)
	}
	forged := bytes.Clone(report)
	digest := sha512.Sum384(sevabi.SignedComponent(forged))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := sevabi.SetSignature(r, s, forged); err != nil {
		t.Fatal(err)
	}
	fe := e
	fe.VCEK = der

	for name, g := range map[string]*snpGetter{
		"AMD answers": served,
		"AMD is down": {serve: func(string) ([]byte, error) { return nil, errors.New("connection refused") }},
	} {
		err := verifySNP(t.Context(), forged, fe, tinfoilFixtureNow, g)
		if err == nil || errors.Is(err, ErrSNPCollateralUnavailable) || unreachable(err) {
			t.Errorf("%s: err = %v, want a refusal the lease does not ride out", name, err)
		}
		// go-sev-guest's words for a VCEK its embedded AMD roots did not
		// issue: anything else means the forgery was refused before the
		// chain, and this test no longer reaches what it is about.
		if err != nil && !strings.Contains(err.Error(), "could not be verified by any trusted roots") {
			t.Errorf("%s: refused with %v, not by the chain", name, err)
		}
	}
}

// The collateral body is capped, and a body past the cap is refused rather
// than truncated into something that parses.
func TestSNPGetter_RefusesABodyPastTheCap(t *testing.T) {
	for _, tc := range []struct {
		size int
		ok   bool
	}{{chainMaxBody, true}, {chainMaxBody + 1, false}} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte{'x'}, tc.size))
		}))
		g := &snpGetter{client: srv.Client()}
		b, err := g.GetContext(t.Context(), srv.URL)
		srv.Close()
		switch {
		case tc.ok && (err != nil || len(b) != tc.size):
			t.Errorf("%d bytes: len %d, err %v, want the whole body", tc.size, len(b), err)
		case !tc.ok && (err == nil || !strings.Contains(err.Error(), "exceeds")):
			t.Errorf("%d bytes: len %d, err %v, want the cap's refusal", tc.size, len(b), err)
		}
	}
}

// SNP report offsets the tests edit (SNP firmware ABI, ATTESTATION_REPORT).
const (
	snpPlatformInfoOff   = 0x40
	snpCPUIDSteppingOff  = 0x18A
	snpCommittedBuildOff = 0x1EC
	snpLaunchTCBOff      = 0x1F0
)

// go-sev-guest reaches the CRL through a context-free call, so only the
// getter's own context lets the boot budget or SIGTERM stop the fetch.
func TestVerifySNP_TheCallersContextReachesTheCRLFetch(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	report, _ := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	var e SNPEndorsement
	pol := TinfoilPolicy{VerifySNP: func(_ context.Context, _ []byte, got SNPEndorsement, _ time.Time) error { e = got; return nil }}
	if _, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, pol, tinfoilFixtureNow); err != nil {
		t.Fatal(err)
	}
	var crl struct {
		DER string `json:"crl_der_base64"`
	}
	_, _ = doc.collateral("cpu-crl", &crl)
	der, _ := base64.StdEncoding.DecodeString(crl.DER)
	parsed, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	// Past nextUpdate, so go-sev-guest's cached CRL does not answer.
	later := parsed.NextUpdate.Add(time.Hour)

	testDone := make(chan struct{})
	t.Cleanup(func() { close(testDone) })
	hang := roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		select {
		case <-r.Context().Done():
			return nil, r.Context().Err()
		case <-testDone:
			return nil, errors.New("test over")
		}
	})
	g := &snpGetter{client: &http.Client{Transport: hang}}

	ctx, cancel := context.WithCancel(t.Context())
	time.AfterFunc(50*time.Millisecond, cancel)
	done := make(chan error, 1)
	go func() { done <- verifySNP(ctx, report, e, later, g) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a CRL that never arrived verified")
		}
	case <-time.After(chainFetchTimeout / 2):
		t.Fatal("the CRL fetch outlived the caller's context")
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A Tinfoil release is a new image digest under an unchanged app id and
// compose hash, so the digest is what makes the lease log it. repo_commit is
// left out on purpose (see deployment).
func TestVerdictDeployment(t *testing.T) {
	base := Verdict{RepoCommit: "tinfoilsh/confidential-model-router@v0.0.179", ImageDigest: strings.Repeat("aa", 32)}
	release := base
	release.ImageDigest = strings.Repeat("bb", 32)
	if base.deployment() == release.deployment() {
		t.Error("a new release digest is not a redeploy")
	}
	commit := base
	commit.RepoCommit = "tinfoilsh/confidential-model-router@v0.0.180"
	if base.deployment() != commit.deployment() {
		t.Error("repo_commit alone counted as a redeploy")
	}
}

func TestCheckTinfoilConfig(t *testing.T) {
	cfg := []byte("containers:\n  - name: router\n    image: ghcr.io/tinfoilsh/router@sha256:" + strings.Repeat("a", 64) + "\nmodels:\n  - repo: org/model@" + strings.Repeat("b", 40) + "\n")
	sum := sha256.Sum256(cfg)
	cmdline := "console=ttyS0 tinfoil-config-hash=" + hex.EncodeToString(sum[:]) + " ro"
	if err := checkTinfoilConfig(cmdline, cfg); err != nil {
		t.Fatalf("a pinned config with its hash on the command line was refused: %v", err)
	}
	for _, tc := range []struct {
		name    string
		cmdline string
		cfg     []byte
		want    string
	}{
		{"no hash on the command line", "console=ttyS0", cfg, "measured command line"},
		{"another config", cmdline, append(bytes.Clone(cfg), '\n'), "measured command line"},
		{"two hashes", cmdline + " tinfoil-config-hash=00", cfg, "two config hashes"},
		{"an image by tag", "", []byte("image: ghcr.io/tinfoilsh/router:latest\n"), "not pinned by digest"},
		{"no image", "", []byte("models: []\n"), "names no container image"},
		{"weights at a branch", "", []byte("image: x@sha256:" + strings.Repeat("a", 64) + "\nrepo: org/model@main\n"), "not pinned to a commit"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cl := tc.cmdline
			if cl == "" {
				s := sha256.Sum256(tc.cfg)
				cl = "tinfoil-config-hash=" + hex.EncodeToString(s[:])
			}
			err := checkTinfoilConfig(cl, tc.cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

func TestCheckTinfoilModels(t *testing.T) {
	raw, err := os.ReadFile(tinfoilMapFixture)
	if err != nil {
		t.Fatal(err)
	}
	var m TinfoilRouterMap
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	allowed := []string{"tinfoilsh/confidential-gpt-oss-120b"}
	if err := CheckTinfoilModels(&m, []string{"gpt-oss-120b"}, allowed); err != nil {
		t.Fatalf("an allowed model: %v; want a pass (this map names no projects)", err)
	}
	for _, tc := range []struct {
		name     string
		declared []string
		allowed  []string
		want     string
	}{
		{"a model routed to an unlisted repository", []string{"gpt-oss-120b", "kimi-k3-1-pro"}, allowed, `"kimi-k3-1-pro" to "tinfoilsh/confidential-kimi-k3-1-pro", which is not in require_model_repos`},
		{"a model the router does not serve", []string{"gpt-5"}, allowed, "does not serve"},
		{"no allowed repositories", []string{"gpt-oss-120b"}, nil, "no allowed model enclaves"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckTinfoilModels(&m, tc.declared, tc.allowed)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// Since 2026-12-10 the map names a project and an empty repo on every model
// entry, and a repo alone on the enclaves outside the registry. The project
// is the pin, and a config still naming the pre-registry repository is told
// which project replaces it.
func TestCheckTinfoilModels_RegistryProjects(t *testing.T) {
	m := readTinfoilMap(t, tinfoilProjectOnlyMapFixture)
	if e := m.Models["deepseek-v4-1-flash"]; e.Repo != "" ||
		e.Project != "tinfoil-inference/deepseek-v4-1-flash" || e.Revision != "v0.0.16" {
		t.Fatalf("fixture entry decoded as %+v", e)
	}
	if e := m.Models["websearch"]; e.Repo != "tinfoilsh/confidential-websearch" || e.Project != "" {
		t.Fatalf("fixture entry decoded as %+v", e)
	}
	const hint = "in place of the old tinfoilsh/confidential-* repository name"

	for _, tc := range []struct {
		name     string
		declared []string
		allowed  []string
		wantErr  string
		noHint   bool
	}{
		{name: "the project", declared: []string{"deepseek-v4-1-flash", "glm-5-3"},
			allowed: []string{"tinfoil-inference/deepseek-v4-1-flash", "tinfoil-inference/glm-5-3"}},
		{name: "an entry with no project is pinned by its repo", declared: []string{"websearch"},
			allowed: []string{"tinfoilsh/confidential-websearch"}},
		{name: "the pre-registry repository", declared: []string{"deepseek-v4-1-flash"},
			allowed: []string{"tinfoilsh/confidential-deepseek-v4-1-flash"},
			wantErr: `list "tinfoil-inference/deepseek-v4-1-flash" ` + hint},
		{name: "one of each", declared: []string{"deepseek-v4-1-flash", "glm-5-3"},
			allowed: []string{"tinfoil-inference/deepseek-v4-1-flash", "tinfoilsh/confidential-glm5-3-nvfp4"},
			wantErr: `list "tinfoil-inference/glm-5-3" ` + hint},
		{name: "a project for an entry that has none", declared: []string{"websearch"},
			allowed: []string{"tinfoil-inference/websearch"}, wantErr: `"tinfoilsh/confidential-websearch", which is not in`, noHint: true},
		{name: "another model's project", declared: []string{"kimi-k3-1-pro"},
			allowed: []string{"tinfoil-inference/deepseek-v4-1-flash"}, wantErr: `"tinfoil-inference/kimi-k3-1-pro", which is not in`, noHint: true},
		// websearch's repo is current, so it marks nothing stale.
		{name: "a current tinfoilsh/confidential- repo beside an unlisted model", declared: []string{"websearch", "gpt-oss-120b"},
			allowed: []string{"tinfoilsh/confidential-websearch"}, wantErr: `"gpt-oss-120b" to "tinfoil-inference/gpt-oss-120b", which is not in`, noHint: true},
		{name: "every refused model at once", declared: []string{"deepseek-v4-1-flash", "gpt-oss-120b", "glm-5-3"},
			allowed: []string{"tinfoilsh/confidential-deepseek-v4-1-flash", "tinfoil-inference/gpt-oss-120b", "tinfoilsh/confidential-glm5-3-nvfp4"},
			wantErr: `routes "deepseek-v4-1-flash" to "tinfoil-inference/deepseek-v4-1-flash", "glm-5-3" to "tinfoil-inference/glm-5-3", which are not in require_model_repos; ` +
				`Tinfoil verifies its models against config-registry projects, so list "tinfoil-inference/deepseek-v4-1-flash", "tinfoil-inference/glm-5-3" ` + hint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckTinfoilModels(m, tc.declared, tc.allowed)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want it to mention %s", err, tc.wantErr)
			}
			if tc.noHint && strings.Contains(err.Error(), hint) {
				t.Errorf("err = %v, which points at a rename the config does not need", err)
			}
		})
	}
}

// The hint lists only refused models that have a project: an entry pinned by
// its repo has no project to rename to, even when the config also carries a
// stale name.
func TestCheckTinfoilModels_HintNamesOnlyProjects(t *testing.T) {
	m := &TinfoilRouterMap{Models: map[string]TinfoilRouterEntry{
		"m": {Project: "tinfoil-inference/m"},
		"w": {Repo: "tinfoilsh/confidential-websearch"},
	}}
	err := CheckTinfoilModels(m, []string{"m", "w"}, []string{"tinfoilsh/confidential-m", "tinfoil-inference/websearch"})
	const want = `so list "tinfoil-inference/m" in place of`
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want it to mention %s", err, want)
	}
	if strings.Contains(err.Error(), `list "tinfoil-inference/m", `) || strings.Count(err.Error(), "tinfoilsh/confidential-websearch") != 1 {
		t.Errorf("err = %v; the hint proposes a rename for the repo-pinned entry", err)
	}
}

// On the 2026-12-03 map, which still named the pre-registry repository beside
// each project, that repository admits nothing: it is not what the router
// verifies.
func TestCheckTinfoilModels_ARepoBesideAProjectIsNotThePin(t *testing.T) {
	m := readTinfoilMap(t, tinfoilRegistryMapFixture)
	if e := m.Models["deepseek-v4-1-flash"]; e.Repo != "tinfoilsh/confidential-deepseek-v4-1-flash" ||
		e.Project != "tinfoil-inference/deepseek-v4-1-flash" {
		t.Fatalf("fixture entry decoded as %+v", e)
	}
	err := CheckTinfoilModels(m, []string{"deepseek-v4-1-flash"}, []string{"tinfoilsh/confidential-deepseek-v4-1-flash"})
	if err == nil || !strings.Contains(err.Error(), `routes "deepseek-v4-1-flash" to "tinfoil-inference/deepseek-v4-1-flash"`) {
		t.Fatalf("err = %v, want a refusal naming the project", err)
	}
	if err := CheckTinfoilModels(m, []string{"deepseek-v4-1-flash"}, []string{"tinfoil-inference/deepseek-v4-1-flash"}); err != nil {
		t.Errorf("the project: %v", err)
	}
}

func readTinfoilMap(t *testing.T, path string) *TinfoilRouterMap {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var m TinfoilRouterMap
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return &m
}

// Every payer of one node shares its API key, so the secret is what keeps
// payers' prefix caches apart, and what lets one payer's requests share one
// (Tinfoil charges its cached-input rate on those hits).
func TestTinfoilAttestor_PinRequest(t *testing.T) {
	a := NewTinfoilAttestor(nil)
	secretOf := func(t *testing.T, payer, body string) string {
		t.Helper()
		out, err := a.PinRequest(payer, []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatal(err)
		}
		s, _ := m[tinfoilCacheSecretKey].(string)
		if len(s) != 64 {
			t.Fatalf("secret %q, want 32 bytes in hex", s)
		}
		return s
	}
	const body = `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`
	own := func(v string) string { return `{"model":"m","user_cache_secret":"` + v + `"}` }

	t.Run("one payer's requests share a namespace", func(t *testing.T) {
		if secretOf(t, "ALICE", body) != secretOf(t, "ALICE", body) {
			t.Error("a payer's second request got a fresh namespace, so no request could ever hit the cache")
		}
	})
	t.Run("two payers never share one", func(t *testing.T) {
		if secretOf(t, "ALICE", body) == secretOf(t, "BOB", body) {
			t.Error("two payers share a namespace")
		}
		// The case keeping the payer's value verbatim got wrong.
		if secretOf(t, "ALICE", own("default")) == secretOf(t, "BOB", own("default")) {
			t.Error("two payers sending the same string share a namespace")
		}
	})
	t.Run("a payer's own value splits its namespaces", func(t *testing.T) {
		a1, a2 := secretOf(t, "ALICE", own("user-1")), secretOf(t, "ALICE", own("user-2"))
		if a1 == a2 || a1 == secretOf(t, "ALICE", body) {
			t.Error("a payer's own values do not separate its namespaces")
		}
		if a1 != secretOf(t, "ALICE", own("user-1")) {
			t.Error("the same value did not land in the same namespace")
		}
		// Empty and non-string read as no value.
		if secretOf(t, "ALICE", own("")) != secretOf(t, "ALICE", body) ||
			secretOf(t, "ALICE", `{"model":"m","user_cache_secret":7}`) != secretOf(t, "ALICE", body) {
			t.Error("an empty or non-string value did not read as none")
		}
	})
	t.Run("the payer's raw value never reaches the router", func(t *testing.T) {
		out, _ := a.PinRequest("ALICE", []byte(own("payer-chosen")))
		if strings.Contains(string(out), "payer-chosen") {
			t.Errorf("forwarded %s", out)
		}
	})
	t.Run("the payer is length-prefixed", func(t *testing.T) {
		if secretOf(t, "AL", own("ICE")) == secretOf(t, "ALICE", body) {
			t.Error("(AL, ICE) and (ALICE, none) share a namespace")
		}
	})
	t.Run("a payer's namespace rotates hourly", func(t *testing.T) {
		at := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
		clock := NewTinfoilAttestor(nil)
		clock.now = func() time.Time { return at }
		secret := func() string {
			out, _ := clock.PinRequest("ALICE", []byte(body))
			var m map[string]any
			_ = json.Unmarshal(out, &m)
			return m[tinfoilCacheSecretKey].(string)
		}
		first := secret()
		at = at.Add(59*time.Minute + 59*time.Second)
		if secret() != first {
			t.Error("the namespace changed within the hour")
		}
		at = at.Add(time.Second)
		if secret() == first {
			t.Error("the namespace outlived its hour, so Tinfoil could tie the payer's requests together for as long as the process runs")
		}
	})
	t.Run("the rotation runs on the real clock", func(t *testing.T) {
		got := NewTinfoilAttestor(nil).now()
		if d := time.Since(got); d < 0 || d > time.Minute {
			t.Errorf("NewTinfoilAttestor's clock reads %v, so the namespace would never rotate", got)
		}
	})
	t.Run("a restart starts a payer in an unlinkable namespace", func(t *testing.T) {
		b := NewTinfoilAttestor(nil)
		out, _ := b.PinRequest("ALICE", []byte(body))
		if strings.Contains(string(out), secretOf(t, "ALICE", body)) {
			t.Error("two processes derived one namespace for a payer")
		}
	})
	t.Run("with no payer, every request is isolated", func(t *testing.T) {
		if secretOf(t, "", body) == secretOf(t, "", body) {
			t.Error("two unscoped requests share a namespace")
		}
		if secretOf(t, "", own("default")) == secretOf(t, "", own("default")) {
			t.Error("an unscoped request's own value was used")
		}
	})
	t.Run("other fields survive", func(t *testing.T) {
		out, _ := a.PinRequest("ALICE", []byte(body))
		var m map[string]any
		_ = json.Unmarshal(out, &m)
		if m["model"] != "gpt-oss-120b" || m["messages"] == nil {
			t.Errorf("the pin dropped request fields: %s", out)
		}
	})
	for _, b := range []string{``, `null`, `[]`, `"x"`, `{`} {
		if _, err := a.PinRequest("ALICE", []byte(b)); err == nil {
			t.Errorf("%q: a body that cannot carry the secret was forwarded", b)
		}
	}
}

// The derivation is node-local, not mirrored, so this literal is the only
// thing that notices a change to it.
func TestTinfoilCacheSecret_Vector(t *testing.T) {
	got := hex.EncodeToString(tinfoilCacheSecret(bytes.Repeat([]byte{7}, 32), 0x0102, "PAYER", "own"))
	m := hmac.New(sha256.New, bytes.Repeat([]byte{7}, 32))
	m.Write([]byte("zs/tinfoil-cache-secret/v1\x00\x00\x00\x00\x00\x00\x01\x02\x00\x00\x00\x05PAYERown"))
	if want := hex.EncodeToString(m.Sum(nil)); got != want {
		t.Errorf("got %s, want %s", got, want)
	}
	if tinfoilCacheRotation != time.Hour {
		t.Errorf("rotation = %v", tinfoilCacheRotation)
	}
}

// Without the flag the router discards user_cache_secret and salts nothing,
// so every caller shares one cache. The captured router passes (the router
// pass tests); these are the configs a signed release could ship.
func TestCheckTinfoilCacheSalt(t *testing.T) {
	const pre = "containers:\n  - name: router\n    env:\n      - LOG_LEVEL: info\n"
	for _, ok := range []string{`      - CACHE_SALT_ENABLED: "true"`, `      - CACHE_SALT_ENABLED: true`, `      CACHE_SALT_ENABLED: 'true'`} {
		if err := checkTinfoilCacheSalt([]byte(pre + ok + "\n")); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	// The router is held to it; a model enclave, whose config has no flag, is
	// not.
	if err := checkTinfoilRouterConfig(TinfoilRouterRepo, []byte(pre)); err == nil {
		t.Error("a router config without the flag passed the router check")
	}
	if err := checkTinfoilRouterConfig("tinfoilsh/confidential-gemma4-31b", []byte(pre)); err != nil {
		t.Errorf("a model enclave was held to the router's flag: %v", err)
	}
	for name, cfg := range map[string]string{
		"no flag":    pre,
		"false":      pre + `      - CACHE_SALT_ENABLED: "false"` + "\n",
		"empty":      pre + `      - CACHE_SALT_ENABLED: ""` + "\n",
		"set twice":  pre + `      - CACHE_SALT_ENABLED: "true"` + "\n" + `      - CACHE_SALT_ENABLED: "false"` + "\n",
		"true-ish":   pre + `      - CACHE_SALT_ENABLED: "true1"` + "\n",
		"in a value": pre + `      - NOTE: "CACHE_SALT_ENABLED: true"` + "\n",
	} {
		if err := checkTinfoilCacheSalt([]byte(cfg)); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

func TestTinfoilGate_RefusesAnEmptyCatalog(t *testing.T) {
	g := &TinfoilGate{Client: &Client{}}
	if _, err := g.Run(t.Context(), tinfoilFixtureNow); err == nil || !strings.Contains(err.Error(), "asserts nothing") {
		t.Fatalf("err = %v", err)
	}
}

// A fresh nonce can never match the fixture, so Run refuses; what this pins is
// that the document came from the host root, keyless, with our nonce.
func TestTinfoilGate_FetchesTheDocumentKeylessWithOurNonce(t *testing.T) {
	var gotPath, gotNonce, gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotNonce, gotAuth = r.URL.Path, r.URL.Query().Get("nonce"), r.Header.Get("Authorization")
		raw, _ := os.ReadFile(tinfoilRouterFixture)
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "secret-key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()
	g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{VerifySNP: passSNP}, DeclaredModels: []string{"gpt-oss-120b"},
		nonce: func() (string, error) { return strings.Repeat("cd", 32), nil }}
	_, err = g.Run(t.Context(), tinfoilFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "another nonce") {
		t.Errorf("err = %v, want a refusal of the fixture's nonce", err)
	}
	if gotPath != TinfoilAttestationPath {
		t.Errorf("fetched %q, want the host-root %q", gotPath, TinfoilAttestationPath)
	}
	if gotNonce != strings.Repeat("cd", 32) {
		t.Errorf("nonce %q", gotNonce)
	}
	if gotAuth != "" {
		t.Error("the attestation fetch sent the API key")
	}
}

// A router release brings a new TLS key. If the refresh read the document
// through the old pin it would fail, revoke, and never re-pin, so every
// Tinfoil node would stay down after a routine deploy until restarted.
func TestTinfoilGate_RefreshReadsTheDocumentPastAStalePin(t *testing.T) {
	raw, err := os.ReadFile(tinfoilRouterFixture)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.roots = pool
	c.unpinned = srv.Client()
	c.PinSPKI(strings.Repeat("11", 32)) // the previous release's key

	if _, err := c.FetchTinfoilAttestation(t.Context(), strings.Repeat("cd", 32)); err != nil {
		t.Fatalf("the stale pin blocked the attestation fetch: %v", err)
	}
	if _, err := c.FetchTinfoilRouterMap(t.Context()); !errors.Is(err, ErrSPKIMismatch) {
		t.Errorf("the map was read past the pin: err = %v", err)
	}
}

// The live key must be the attested one before it is pinned. Without this
// comparison a key the router never attested would be pinned, and only the
// map fetch would happen to refuse it.
func TestTinfoilGate_RefusesALiveKeyTheRouterDidNotAttest(t *testing.T) {
	const previous = "1111111111111111111111111111111111111111111111111111111111111111"
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	raw, err := os.ReadFile(tinfoilRouterFixture)
	if err != nil {
		t.Fatal(err)
	}
	var mapReads int
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == TinfoilRouterMapPath {
			mapReads++
		}
		_, _ = w.Write(raw)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.roots = pool
	c.unpinned = srv.Client()
	c.PinSPKI(previous)

	g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{VerifySNP: passSNP, ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}},
		DeclaredModels: []string{"gpt-oss-120b"}, nonce: func() (string, error) { return doc.Challenge.Nonce, nil }}
	_, err = g.Run(t.Context(), tinfoilFixtureNow)
	// Run's own refusal, not the pinned map fetch that would also fail on a
	// key nobody attested: that one pins the key first.
	if !errors.Is(err, ErrSPKIMismatch) || !strings.Contains(err.Error(), "the router attested") {
		t.Fatalf("err = %v, want Run's ErrSPKIMismatch: the document passed and the live key is not the attested one", err)
	}
	if c.PinnedSPKI() != previous {
		t.Error("a key the router did not attest was pinned")
	}
	if mapReads != 0 {
		t.Error("the map was read after the key check failed")
	}
}

// Every signed release verifies, an old one included, so the gate holds the
// router to the newest release it has admitted.
func TestTinfoilGate_RefusesARollback(t *testing.T) {
	g := &TinfoilGate{}
	admit := func(tag string) {
		t.Helper()
		v, err := g.refuseRollback(tag)
		if err != nil {
			t.Fatalf("%s refused: %v", tag, err)
		}
		g.admitRelease(v)
	}
	admit("v0.0.179")
	admit("v0.0.179") // the same release again, every refresh
	admit("v0.0.180")
	admit("v0.1.0")
	for _, older := range []string{"v0.0.180", "v0.0.999", "v0.0.9"} {
		if _, err := g.refuseRollback(older); err == nil || !strings.Contains(err.Error(), "older than v0.1.0") {
			t.Errorf("%s after v0.1.0: err = %v", older, err)
		}
	}
	// Numeric, not lexical: v0.0.10 is newer than v0.0.9.
	g2 := &TinfoilGate{}
	v9, _ := g2.refuseRollback("v0.0.9")
	g2.admitRelease(v9)
	if _, err := g2.refuseRollback("v0.0.10"); err != nil {
		t.Errorf("v0.0.10 after v0.0.9 refused: %v", err)
	}
	for _, bad := range []string{"", "0.0.179", "v0.0.179-rc1", "v0.0", "latest", "v0.0.179 "} {
		if _, err := g.refuseRollback(bad); err == nil {
			t.Errorf("%q: a tag the check cannot order was admitted", bad)
		}
	}
}

// Run applies the rollback check before it touches the network, and a refused
// run does not raise the floor.
func TestTinfoilGate_RunRefusesAnOlderRouter(t *testing.T) {
	doc := loadTinfoilDoc(t, tinfoilRouterFixture)
	raw, err := os.ReadFile(tinfoilRouterFixture)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(raw) }))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL+"/v1", "")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()
	g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{VerifySNP: passSNP, ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}},
		DeclaredModels: []string{"gpt-oss-120b"}, nonce: func() (string, error) { return doc.Challenge.Nonce, nil }}
	newer, _ := parseTinfoilTag("v0.0.180")
	g.admitRelease(newer)

	_, err = g.Run(t.Context(), tinfoilFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "v0.0.179, older than v0.0.180") {
		t.Fatalf("err = %v, want the rollback refusal", err)
	}
	if unreachable(err) {
		t.Error("a rollback was classified as an outage, which the lease rides out")
	}
	if g.newest.tag != "v0.0.180" {
		t.Errorf("floor moved to %q", g.newest.tag)
	}
}

// pinAndGateModels mirrors TestGate_PinAndCatalog: the map is read through the
// new pin, and a refusal leaves the standing pin alone.
func TestTinfoilGate_PinAndModels(t *testing.T) {
	const previous = "1111111111111111111111111111111111111111111111111111111111111111"
	mapJSON, err := os.ReadFile(tinfoilMapFixture)
	if err != nil {
		t.Fatal(err)
	}
	projectOnlyJSON, err := os.ReadFile(tinfoilProjectOnlyMapFixture)
	if err != nil {
		t.Fatal(err)
	}
	newRouterServing := func(t *testing.T, status int, body []byte) (*Client, string, *string) {
		t.Helper()
		var path string
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			path = r.URL.Path
			w.WriteHeader(status)
			_, _ = w.Write(body)
		}))
		t.Cleanup(srv.Close)
		c, err := NewClient(srv.URL+"/v1", "")
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		c.roots = pool
		c.unpinned = srv.Client()
		c.PinSPKI(previous)
		return c, SPKIDigest(srv.Certificate()), &path
	}
	newRouter := func(t *testing.T, status int) (*Client, string, *string) {
		t.Helper()
		return newRouterServing(t, status, mapJSON)
	}

	t.Run("a project-only map admits the project", func(t *testing.T) {
		c, spki, _ := newRouterServing(t, http.StatusOK, projectOnlyJSON)
		g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{ModelRepos: []string{"tinfoil-inference/gpt-oss-120b"}}, DeclaredModels: []string{"gpt-oss-120b"}}
		if err := g.pinAndGateModels(t.Context(), &Verdict{SPKI: spki}); err != nil {
			t.Fatal(err)
		}
		if c.PinnedSPKI() != spki {
			t.Error("the new pin was not kept")
		}
	})
	t.Run("a pre-registry repository rolls the pin back", func(t *testing.T) {
		c, spki, _ := newRouterServing(t, http.StatusOK, projectOnlyJSON)
		g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}}, DeclaredModels: []string{"gpt-oss-120b"}}
		if err := g.pinAndGateModels(t.Context(), &Verdict{SPKI: spki}); err == nil || !strings.Contains(err.Error(), `list "tinfoil-inference/gpt-oss-120b"`) {
			t.Fatalf("err = %v, want the refusal naming the project", err)
		}
		if c.PinnedSPKI() != previous {
			t.Error("a refused run left its pin installed")
		}
	})
	t.Run("an allowed catalog keeps the new pin", func(t *testing.T) {
		c, spki, path := newRouter(t, http.StatusOK)
		g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}}, DeclaredModels: []string{"gpt-oss-120b"}}
		if err := g.pinAndGateModels(t.Context(), &Verdict{SPKI: spki}); err != nil {
			t.Fatal(err)
		}
		if c.PinnedSPKI() != spki {
			t.Error("the new pin was not kept")
		}
		if *path != TinfoilRouterMapPath {
			t.Errorf("read %q, want %q through the pin", *path, TinfoilRouterMapPath)
		}
	})
	t.Run("a refused catalog rolls the pin back", func(t *testing.T) {
		c, spki, _ := newRouter(t, http.StatusOK)
		g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{ModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"}}, DeclaredModels: []string{"kimi-k3-1-pro"}}
		if err := g.pinAndGateModels(t.Context(), &Verdict{SPKI: spki}); err == nil {
			t.Fatal("a model routed to an unlisted repository was admitted")
		}
		if c.PinnedSPKI() != previous {
			t.Error("a refused run left its pin installed")
		}
	})
	t.Run("a map fetch failure rolls the pin back", func(t *testing.T) {
		c, spki, _ := newRouter(t, http.StatusBadGateway)
		g := &TinfoilGate{Client: c, Policy: TinfoilPolicy{ModelRepos: []string{"x/y"}}, DeclaredModels: []string{"gpt-oss-120b"}}
		err := g.pinAndGateModels(t.Context(), &Verdict{SPKI: spki})
		if !errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want unreachable", err)
		}
		if c.PinnedSPKI() != previous {
			t.Error("a failed run left its pin installed")
		}
	})
}
