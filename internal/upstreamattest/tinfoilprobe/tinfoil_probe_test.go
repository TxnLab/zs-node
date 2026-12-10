//go:build tinfoilprobe

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Probe for Tinfoil (tinfoil.sh) as a candidate tee.upstream_attestation
// protocol. Unlike the dstack and Confidential Space probes, nothing here runs
// inside an enclave. The question is what a third party with no account can
// establish about Tinfoil's enclaves from outside, which is what a node would
// rely on. Nothing here is part of the node.
//
//	cd internal/upstreamattest/tinfoilprobe
//	GOWORK=off go test -tags tinfoilprobe -run TestTF_ -v .
//
// ITS OWN MODULE, deliberately. sigstore-go's module graph raises node's AWS,
// GCP and Azure SDKs, gRPC and otel by minimum-version selection, and one of
// those raises is to an unreleased pseudo-version. Those SDKs back keystore's
// cloud-secret loading in the attested binary. A build-tagged test inside the
// node module would still move node's go.mod. GOWORK=off because go.work does
// not list this module.
//
// Every check RECOMPUTES a value from the fetched evidence and compares it
// with what the hardware or the transparency log committed to. None of them
// calls Tinfoil's own verifier. A probe that asked tinfoil-go whether
// Tinfoil's evidence is good would measure tinfoil-go, not Tinfoil.
//
// Signatures are checked with upstream libraries, never Tinfoil's forks:
//   - TDX quotes: the same Intel chain check an ACI quote gets in
//     upstreamattest/chain.go (go-tdx-guest, with revocation and TCB
//     collateral), restated here because a separate module cannot import it;
//   - SEV-SNP reports: google/go-sev-guest against its embedded AMD roots;
//   - reference values: sigstore-go against the public-good root, with the
//     signer pinned to the named tinfoilsh repository at the named tag.
//
// Three things skip by name rather than passing quietly:
//   - Turin SNP reports (upstream go-sev-guest cannot verify them yet);
//   - the NVIDIA GPU reports, for which there is no verifier in the tree;
//   - the freshness statements, which say how recently a release was re-signed,
//     not what it measures.
//
// Environment:
//
//	ZS_TF_ROUTER     router host (default inference.tinfoil.sh)
//	ZS_TF_HOSTS      comma-separated model-enclave hosts; default is one
//	                 reachable SEV-SNP and one reachable TDX replica,
//	                 picked from the router's published map
//	TINFOIL_API_KEY  enables the TestTF_Keyed* tests
//	ZS_TF_MODEL      model for TestTF_KeyedInference (default gpt-oss-120b)
//	ZS_TF_CACHE_MODEL  a model with a cached-input rate, for TestTF_KeyedPromptCache
//	ZS_TF_MODELS     comma-separated models for TestTF_KeyedNodeShapes (default gpt-oss-120b)
package tinfoilprobe

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	sevabi "github.com/google/go-sev-guest/abi"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sevverify "github.com/google/go-sev-guest/verify"
	tdxverify "github.com/google/go-tdx-guest/verify"
	sgbundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	sgverify "github.com/sigstore/sigstore-go/pkg/verify"
)

const (
	tfAttestationV3 = "https://tinfoil.sh/predicate/attestation/v3"
	tfReportDataV1  = "https://tinfoil.sh/report-data/v1"
	tfSNPReport     = "https://tinfoil.sh/format/sev-snp-report/v1"
	tfTDXQuote      = "https://tinfoil.sh/format/tdx-quote/v1"
	tfAttestPath    = "/.well-known/tinfoil-attestation"
	tfProxyMapPath  = "/.well-known/tinfoil-proxy"
)

// SEV-SNP ATTESTATION_REPORT offsets (AMD SEV-SNP ABI, Table 22). There is no
// SNP parser in the tree to borrow them from.
const (
	snpPolicyOff      = 0x08
	snpReportDataOff  = 0x50
	snpMeasurementOff = 0x90
	snpPolicyDebugBit = 19
	snpCPUIDFamilyOff = 0x188
	snpFamilyTurin    = 0x1A
	snpMinReportLen   = 0x2A0
)

type tfDocument struct {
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
	Collateral     []struct {
		ID   string          `json:"id"`
		Data json.RawMessage `json:"data"`
	} `json:"collateral"`
}

type tfSection struct {
	Format string `json:"format"`
	Items  []struct {
		ID     string          `json:"id"`
		Format string          `json:"format"`
		Data   json.RawMessage `json:"data"`
	} `json:"items"`
}

// tfSigstoreRef keeps the bundle as raw bytes: sigstore-go verifies the
// document as served, and a decode/re-encode round trip is not guaranteed to
// reproduce it.
type tfSigstoreRef struct {
	Repo           string          `json:"repo"`
	Tag            string          `json:"tag"`
	Digest         string          `json:"digest"`
	SigstoreBundle json.RawMessage `json:"sigstore_bundle"`
}

type tfCodeStatement struct {
	Subject []struct {
		Digest struct {
			SHA256 string `json:"sha256"`
		} `json:"digest"`
	} `json:"subject"`
	Predicate struct {
		SNPMeasurement string `json:"snp_measurement"`
		TDXMeasurement struct {
			RTMR1 string `json:"rtmr1"`
			RTMR2 string `json:"rtmr2"`
		} `json:"tdx_measurement"`
		Cmdline string         `json:"cmdline"`
		Config  string         `json:"config"`
		VMShape map[string]any `json:"vm_shape"`
	} `json:"predicate"`
}

type tfPlatformStatement struct {
	Predicate struct {
		Measurements map[string]struct {
			MRTD  string `json:"mrtd"`
			RTMR0 string `json:"rtmr0"`
		} `json:"measurements"`
	} `json:"predicate"`
}

type tfProxyMap struct {
	Models map[string]struct {
		Repo     string `json:"repo"`
		Project  string `json:"project"`
		Tag      string `json:"tag"`
		Enclaves map[string]struct {
			Predicate string `json:"predicate"`
			TLSKeyFP  string `json:"tls_key_fp"`
			HPKEKey   string `json:"hpke_key"`
		} `json:"enclaves"`
		Verification struct {
			Configured int `json:"configured"`
			Verified   int `json:"verified"`
		} `json:"verification"`
	} `json:"models"`
}

var tfHTTP = &http.Client{Timeout: 30 * time.Second}

// tfSPKI is upstreamattest.SPKIDigest: the SPKI rather than the certificate,
// so a renewal that keeps the key keeps the pin.
func tfSPKI(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// tfPinned narrows normal chain validation to one key; it does not replace it.
func tfPinned(want string) http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{
		MinVersion: tls.VersionTLS12,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return fmt.Errorf("no certificate")
			}
			leaf, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if got := tfSPKI(leaf); got != want {
				return fmt.Errorf("leaf presents %s, appraisal attested %s", got, want)
			}
			return nil
		},
	}
	return tr
}

// tfVerifyTDX restates upstreamattest.verifyChain's options: Intel's roots
// from attest, collateral and revocation both on. Without collateral the check
// degrades to "the embedded PCK chain roots at Intel", which a revoked
// platform satisfies.
func tfVerifyTDX(quote []byte) error {
	opts := tdxverify.DefaultOptions()
	opts.TrustedRoots = attest.IntelSGXRootCAs()
	opts.GetCollateral = true
	opts.CheckRevocations = true
	return tdxverify.RawTdxQuote(quote, opts)
}

func tfRouter() string { return cmp.Or(os.Getenv("ZS_TF_ROUTER"), "inference.tinfoil.sh") }

func tfGetJSON(t *testing.T, ctx context.Context, url string, out any) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := tfHTTP.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: HTTP %d (no API key was sent; this endpoint must be keyless)", url, resp.StatusCode)
	}
	if err := json.Unmarshal(body, out); err != nil {
		t.Fatalf("GET %s: decode: %v", url, err)
	}
}

func tfB64(t *testing.T, field, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatalf("%s: base64: %v", field, err)
	}
	return b
}

func tfSHA256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func (d *tfDocument) collateral(t *testing.T, id string, out any) bool {
	t.Helper()
	for _, c := range d.Collateral {
		if c.ID == id {
			if err := json.Unmarshal(c.Data, out); err != nil {
				t.Fatalf("collateral %q: %v", id, err)
			}
			return true
		}
	}
	return false
}

func tfStatement(t *testing.T, ref tfSigstoreRef, out any) {
	t.Helper()
	var b struct {
		DSSEEnvelope struct {
			Payload string `json:"payload"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(ref.SigstoreBundle, &b); err != nil {
		t.Fatalf("sigstore bundle: %v", err)
	}
	if err := json.Unmarshal(tfB64(t, "dsse payload", b.DSSEEnvelope.Payload), out); err != nil {
		t.Fatalf("dsse payload: %v", err)
	}
}

// The public-good Sigstore trust root, fetched once over TUF. The probe takes
// it from Sigstore rather than from the document, so the party under
// appraisal does not supply the root its own signatures are checked against.
var tfTrustedRoot = sync.OnceValues(root.FetchTrustedRoot)

// tfVerifySigstore checks that a reference-value statement was signed by
// GitHub Actions running a workflow in the named tinfoilsh repository, at
// exactly the tag the document claims, and that it covers the claimed digest.
// Pinning the repo alone would accept a statement from any tag of it,
// including one built from a branch nobody reviewed.
func tfVerifySigstore(t *testing.T, ref tfSigstoreRef) {
	signer, err := tfSigstoreErr(ref)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s@%s signed by %s", ref.Repo, ref.Tag, signer)
}

func tfSigstoreErr(ref tfSigstoreRef) (string, error) {
	if !strings.HasPrefix(ref.Repo, "tinfoilsh/") {
		return "", fmt.Errorf("reference values come from %q, outside the tinfoilsh organisation", ref.Repo)
	}
	trusted, err := tfTrustedRoot()
	if err != nil {
		return "", fmt.Errorf("sigstore trust root: %w", err)
	}
	var b sgbundle.Bundle
	if err := b.UnmarshalJSON(ref.SigstoreBundle); err != nil {
		return "", fmt.Errorf("bundle: %w", err)
	}
	v, err := sgverify.NewVerifier(trusted, sgverify.WithTransparencyLog(1), sgverify.WithIntegratedTimestamps(1))
	if err != nil {
		return "", err
	}
	san := "^" + regexp.QuoteMeta("https://github.com/"+ref.Repo+"/.github/workflows/") +
		`[^@/]+\.ya?ml@` + regexp.QuoteMeta("refs/tags/"+ref.Tag) + "$"
	id, err := sgverify.NewShortCertificateIdentity("https://token.actions.githubusercontent.com", "", "", san)
	if err != nil {
		return "", err
	}
	digest, err := hex.DecodeString(ref.Digest)
	if err != nil {
		return "", fmt.Errorf("digest: %w", err)
	}
	res, err := v.Verify(&b, sgverify.NewPolicy(sgverify.WithArtifactDigest("sha256", digest), sgverify.WithCertificateIdentity(id)))
	if err != nil {
		return "", fmt.Errorf("%s@%s: %w", ref.Repo, ref.Tag, err)
	}
	return res.Signature.Certificate.SubjectAlternativeName, nil
}

// tfVerifySNP checks AMD's signature over the report: VCEK → ASK → ARK, with
// the ARK compared against the AMD roots embedded in go-sev-guest, and the CRL
// fetched from AMD. The certificates ride the document, which is safe because
// the chain is checked to a root the document does not supply.
//
// Turin (Zen 5) is refused by name rather than attempted: go-sev-guest v0.15.0
// predates Turin VCEK, chip-id and TCB handling (google/go-sev-guest #199,
// #226, #229 open on 2026-11-29). That is the reason Tinfoil forked it.
func tfVerifySNP(t *testing.T, doc *tfDocument, raw []byte) {
	if raw[snpCPUIDFamilyOff] == snpFamilyTurin {
		t.Skip("NOT CHECKED: Turin report; upstream go-sev-guest v0.15.0 cannot verify Turin yet")
	}
	if err := tfSNPErr(t, doc, raw); err != nil {
		t.Fatal(err)
	}
}

func tfSNPErr(t *testing.T, doc *tfDocument, raw []byte) error {
	var endorsement struct {
		VCEKDERBase64 string `json:"vcek_der_base64"`
		CertChainPEM  string `json:"cert_chain_pem"`
	}
	if !doc.collateral(t, "cpu-endorsement", &endorsement) {
		return fmt.Errorf("no cpu-endorsement collateral")
	}
	var chain [][]byte
	rest := []byte(endorsement.CertChainPEM)
	for {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		chain = append(chain, blk.Bytes)
	}
	if len(chain) != 2 {
		return fmt.Errorf("cert_chain_pem holds %d certificates, want ASK then ARK", len(chain))
	}
	rep, err := sevabi.ReportToProto(raw)
	if err != nil {
		return err
	}
	att := &sevpb.Attestation{Report: rep, CertificateChain: &sevpb.CertificateChain{
		VcekCert: tfB64(t, "vcek_der_base64", endorsement.VCEKDERBase64),
		AskCert:  chain[0],
		ArkCert:  chain[1],
	}}
	opts := sevverify.DefaultOptions()
	opts.CheckRevocations = true
	opts.DisableCertFetching = true
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	return sevverify.SnpAttestationContext(ctx, att, opts)
}

// TestTF_ChecksFire runs the two signature checks against evidence altered
// in one place each and requires a refusal. A check that has only ever passed
// has never been seen doing anything.
func TestTF_ChecksFire(t *testing.T) {
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	var doc tfDocument
	tfGetJSON(t, t.Context(), fmt.Sprintf("https://%s%s?nonce=%x", tfRouter(), tfAttestPath, nonce), &doc)
	if doc.CPUEvidence.Format != tfSNPReport {
		t.Skipf("router serves %s; the SNP negative needs an SNP router", doc.CPUEvidence.Format)
	}
	raw := tfB64(t, "report", doc.CPUEvidence.ReportBase64)
	if raw[snpCPUIDFamilyOff] == snpFamilyTurin {
		t.Skip("router is Turin; upstream go-sev-guest cannot verify it, so there is no pass to contrast")
	}
	if err := tfSNPErr(t, &doc, raw); err != nil {
		t.Fatalf("unaltered report must pass first: %v", err)
	}
	t.Run("snp_report_data_flipped", func(t *testing.T) {
		bad := bytes.Clone(raw)
		bad[snpReportDataOff] ^= 0x01
		if err := tfSNPErr(t, &doc, bad); err == nil {
			t.Fatal("a report with one REPORT_DATA bit flipped verified")
		}
	})

	var code tfSigstoreRef
	if !doc.collateral(t, "code", &code) {
		t.Fatal("no code collateral")
	}
	if _, err := tfSigstoreErr(code); err != nil {
		t.Fatalf("unaltered statement must pass first: %v", err)
	}
	t.Run("sigstore_other_tag", func(t *testing.T) {
		alt := code
		alt.Tag = "v0.0.0"
		if _, err := tfSigstoreErr(alt); err == nil {
			t.Fatal("a statement verified against a tag it was not signed at")
		}
	})
	t.Run("sigstore_other_repo", func(t *testing.T) {
		alt := code
		alt.Repo = "tinfoilsh/cvmimage"
		if _, err := tfSigstoreErr(alt); err == nil {
			t.Fatal("a statement verified against a repository that did not sign it")
		}
	})
	t.Run("sigstore_other_digest", func(t *testing.T) {
		alt := code
		alt.Digest = strings.Repeat("00", 32)
		if _, err := tfSigstoreErr(alt); err == nil {
			t.Fatal("a statement verified for a digest it does not cover")
		}
	})
}

// tfLiveSPKI dials rather than reusing a pooled connection so the key compared
// is the one this hostname presents now, under normal chain validation.
func tfLiveSPKI(ctx context.Context, host string) (string, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: &tls.Config{ServerName: host}}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return "", fmt.Errorf("%s presented no certificate", host)
	}
	return tfSPKI(certs[0]), nil
}

// tfModelHosts returns the enclaves to appraise: ZS_TF_HOSTS when set,
// otherwise one reachable replica per CPU platform from the router's map. Many
// replicas do not answer from outside Tinfoil's network (§10.1), so
// "the first listed" would usually time out.
func tfModelHosts(t *testing.T, ctx context.Context) []string {
	t.Helper()
	if env := os.Getenv("ZS_TF_HOSTS"); env != "" {
		return strings.Split(env, ",")
	}
	var m tfProxyMap
	tfGetJSON(t, ctx, "https://"+tfRouter()+tfProxyMapPath, &m)
	picked := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(m.Models)) {
		for _, host := range slices.Sorted(maps.Keys(m.Models[name].Enclaves)) {
			platform := m.Models[name].Enclaves[host].Predicate
			if picked[platform] != "" {
				continue
			}
			pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
			req, _ := http.NewRequestWithContext(pctx, http.MethodHead, "https://"+host+tfAttestPath, nil)
			resp, err := tfHTTP.Do(req)
			cancel()
			if err == nil {
				resp.Body.Close()
				picked[platform] = host
			}
		}
	}
	if len(picked) == 0 {
		t.Fatal("no model enclave in the router's map answered from here")
	}
	return slices.Sorted(maps.Values(picked))
}

// TestTF_RouterAndEnclavesBind is the every-plaintext-hop check: for the
// router and each model enclave, the CPU evidence must commit to our nonce and
// to the TLS key the host presents, and the measured config must be readable
// and match what was measured.
func TestTF_RouterAndEnclavesBind(t *testing.T) {
	ctx := t.Context()
	hosts := append([]string{tfRouter()}, tfModelHosts(t, ctx)...)
	for _, host := range hosts {
		t.Run(host, func(t *testing.T) { tfAppraise(t, host) })
	}
}

// tfAppraise runs every check on one host and returns the attested TLS key,
// so a caller can pin exactly what was appraised.
func tfAppraise(t *testing.T, host string) string {
	ctx := t.Context()
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatal(err)
	}
	var doc tfDocument
	tfGetJSON(t, ctx, fmt.Sprintf("https://%s%s?nonce=%x", host, tfAttestPath, nonce), &doc)

	if doc.Format != tfAttestationV3 {
		t.Fatalf("format %q: only V3 binds a caller nonce; V2 is replayable", doc.Format)
	}
	if doc.Challenge.ReportDataAlgorithm != tfReportDataV1 {
		t.Fatalf("report_data_algorithm %q", doc.Challenge.ReportDataAlgorithm)
	}
	if doc.Challenge.Nonce != hex.EncodeToString(nonce) {
		t.Fatalf("nonce not echoed: sent %x, got %s", nonce, doc.Challenge.Nonce)
	}

	// The endorsed hashes are what the hardware signs (via report_data); the
	// sections are what a verifier reads. Comparing the two is what makes a
	// section's content attested rather than merely served.
	cm := tfB64(t, "crypto_material", doc.CryptoMaterial)
	de := tfB64(t, "device_evidence", doc.DeviceEvidence)
	if got := tfSHA256Hex(cm); got != doc.CPUEvidence.Endorsed.CryptoMaterialHash {
		t.Fatalf("crypto_material hash %s, endorsed %s", got, doc.CPUEvidence.Endorsed.CryptoMaterialHash)
	}
	if got := tfSHA256Hex(de); got != doc.CPUEvidence.Endorsed.DeviceEvidenceHash {
		t.Fatalf("device_evidence hash %s, endorsed %s", got, doc.CPUEvidence.Endorsed.DeviceEvidenceHash)
	}
	cmHash, deHash := sha256.Sum256(cm), sha256.Sum256(de)
	h := sha256.New()
	h.Write([]byte(tfReportDataV1))
	h.Write(nonce)
	h.Write(cmHash[:])
	h.Write(deHash[:])
	want := append(h.Sum(nil), make([]byte, 32)...)
	if hex.EncodeToString(want) != doc.Challenge.ReportData {
		t.Fatalf("recomputed report_data %x != document's %s", want, doc.Challenge.ReportData)
	}

	report := tfB64(t, "cpu_evidence.report_base64", doc.CPUEvidence.ReportBase64)
	var tdxRTMR [3][]byte
	var snpMeasurement []byte
	switch doc.CPUEvidence.Format {
	case tfSNPReport:
		if len(report) < snpMinReportLen {
			t.Fatalf("SNP report is %d bytes", len(report))
		}
		if !bytes.Equal(report[snpReportDataOff:snpReportDataOff+64], want) {
			t.Fatal("SNP REPORT_DATA does not carry the recomputed value")
		}
		policy := uint64(0)
		for i := range 8 {
			policy |= uint64(report[snpPolicyOff+i]) << (8 * i)
		}
		if policy>>snpPolicyDebugBit&1 == 1 {
			t.Fatal("SNP guest policy permits debug")
		}
		snpMeasurement = report[snpMeasurementOff : snpMeasurementOff+48]
		t.Run("amd_signature", func(t *testing.T) { tfVerifySNP(t, &doc, report) })
	case tfTDXQuote:
		rd, ok := attest.QuoteReportData(report)
		if !ok || !bytes.Equal(rd, want) {
			t.Fatal("TDX REPORTDATA does not carry the recomputed value")
		}
		if err := attest.VerifyNotDebug(report); err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			tdxRTMR[i], _ = attest.QuoteRTMR(report, i)
		}
		mrtd, _ := attest.QuoteMRTD(report)
		var platform tfSigstoreRef
		if !doc.collateral(t, "platform", &platform) {
			t.Fatal("no platform collateral: nothing endorses MRTD/RTMR0")
		}
		var ps tfPlatformStatement
		tfStatement(t, platform, &ps)
		t.Run("platform_sigstore", func(t *testing.T) { tfVerifySigstore(t, platform) })
		shape := ""
		for name, m := range ps.Predicate.Measurements {
			if m.MRTD == hex.EncodeToString(mrtd) && m.RTMR0 == hex.EncodeToString(tdxRTMR[0]) {
				shape = name
			}
		}
		if shape == "" {
			t.Fatalf("MRTD/RTMR0 match no endorsed platform shape in %s@%s", platform.Repo, platform.Tag)
		}
		t.Logf("platform shape %s (%s@%s)", shape, platform.Repo, platform.Tag)
		t.Run("intel_chain", func(t *testing.T) {
			if err := tfVerifyTDX(report); err != nil {
				t.Fatal(err)
			}
		})
	default:
		t.Fatalf("cpu_evidence.format %q", doc.CPUEvidence.Format)
	}

	var code tfSigstoreRef
	if !doc.collateral(t, "code", &code) {
		t.Fatal("no code collateral: the measurement names no source")
	}
	var st tfCodeStatement
	tfStatement(t, code, &st)
	if len(st.Subject) != 1 || st.Subject[0].Digest.SHA256 != code.Digest {
		t.Fatalf("code statement subject does not name the collateral's digest %s", code.Digest)
	}
	switch {
	case snpMeasurement != nil:
		if hex.EncodeToString(snpMeasurement) != st.Predicate.SNPMeasurement {
			t.Fatalf("SNP measurement %x, %s@%s predicts %s", snpMeasurement, code.Repo, code.Tag, st.Predicate.SNPMeasurement)
		}
	default:
		if hex.EncodeToString(tdxRTMR[1]) != st.Predicate.TDXMeasurement.RTMR1 ||
			hex.EncodeToString(tdxRTMR[2]) != st.Predicate.TDXMeasurement.RTMR2 {
			t.Fatalf("RTMR1/RTMR2 do not match %s@%s", code.Repo, code.Tag)
		}
	}
	t.Run("code_sigstore", func(t *testing.T) { tfVerifySigstore(t, code) })
	var freshness json.RawMessage
	if doc.collateral(t, "code-freshness", &freshness) {
		t.Run("code_freshness", func(t *testing.T) {
			t.Skip("NOT CHECKED: the freshness statement dates a release's last re-signing; it does not change what is measured")
		})
	}

	// The config is the document condition 1 needs readable. Its hash rides
	// the kernel command line, which the launch measurement covers, so a match
	// makes the published YAML the one that booted.
	cfg := tfB64(t, "predicate.config", st.Predicate.Config)
	var cfgHash string
	for f := range strings.FieldsSeq(st.Predicate.Cmdline) {
		if v, ok := strings.CutPrefix(f, "tinfoil-config-hash="); ok {
			cfgHash = v
		}
	}
	if cfgHash == "" || tfSHA256Hex(cfg) != cfgHash {
		t.Fatalf("sha256(config) %s, measured cmdline carries %q", tfSHA256Hex(cfg), cfgHash)
	}
	tfCheckConfigPins(t, cfg)

	var crypto tfSection
	if err := json.Unmarshal(cm, &crypto); err != nil {
		t.Fatal(err)
	}
	var tlsFP string
	for _, it := range crypto.Items {
		if it.ID == "tls" {
			_ = json.Unmarshal(it.Data, &tlsFP)
		}
	}
	live, err := tfLiveSPKI(ctx, host)
	if err != nil {
		t.Fatal(err)
	}
	if tlsFP == "" || live != tlsFP {
		t.Fatalf("live TLS SPKI %s, attested %q", live, tlsFP)
	}

	var devices tfSection
	if err := json.Unmarshal(de, &devices); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s@%s, %s, vm_shape %v, %d device-evidence item(s)",
		code.Repo, code.Tag, doc.CPUEvidence.Format, st.Predicate.VMShape, len(devices.Items))
	if len(devices.Items) > 0 {
		t.Run("nvidia_reports", func(t *testing.T) {
			t.Skip("NOT CHECKED: no NVIDIA verifier in the tree; the reports are hash-bound, not appraised")
		})
	}
	return tlsFP
}

var (
	tfImageLine  = regexp.MustCompile(`(?m)^\s*-?\s*image:\s*"?([^"#\s]+)`)
	tfPinnedRef  = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
	tfRepoLine   = regexp.MustCompile(`(?m)^\s*-?\s*repo:\s*"?([^"#\s]+)`)
	tfPinnedRepo = regexp.MustCompile(`@[0-9a-f]{40}$`)
	tfMPKLine    = regexp.MustCompile(`(?m)^\s*mpk:\s*"?([0-9a-f]{64})_`)
)

// tfCheckConfigPins: a measured config that named a mutable tag would make the
// measurement say "whatever that tag pointed at when it booted". Every
// container image must be a digest, and every weights repo a commit, with a
// dm-verity root hash per model.
func tfCheckConfigPins(t *testing.T, cfg []byte) {
	t.Helper()
	images := tfImageLine.FindAllSubmatch(cfg, -1)
	if len(images) == 0 {
		t.Fatal("measured config names no container image")
	}
	for _, m := range images {
		if !tfPinnedRef.Match(m[1]) {
			t.Errorf("image %s is not pinned by digest", m[1])
		}
	}
	repos := tfRepoLine.FindAllSubmatch(cfg, -1)
	for _, m := range repos {
		if !tfPinnedRepo.Match(m[1]) {
			t.Errorf("weights repo %s is not pinned to a commit", m[1])
		}
	}
	if mpks := tfMPKLine.FindAllSubmatch(cfg, -1); len(mpks) != len(repos) {
		t.Errorf("%d weights repo(s) but %d dm-verity root hash(es)", len(repos), len(mpks))
	}
	t.Logf("config pins: %d image(s), %d weights repo(s)", len(images), len(repos))
}

// TestTF_RouterMap records the router's published model → repo → replica map,
// keyless. Under the A design the node appraises the router and the router
// appraises the replicas, so this map is the node's view of the second hop.
func TestTF_RouterMap(t *testing.T) {
	var m tfProxyMap
	tfGetJSON(t, t.Context(), "https://"+tfRouter()+tfProxyMapPath, &m)
	platforms := map[string]int{}
	for name, model := range m.Models {
		// A registry model names a project and an empty repo; the enclaves
		// outside the registry name a repo alone.
		if (model.Repo == "" && model.Project == "") || model.Tag == "" {
			t.Errorf("%s: no project, repo or tag", name)
		}
		if model.Verification.Verified != model.Verification.Configured {
			t.Errorf("%s: router verified %d of %d replicas", name, model.Verification.Verified, model.Verification.Configured)
		}
		for _, e := range model.Enclaves {
			platforms[e.Predicate]++
		}
	}
	t.Logf("%d models; replicas by predicate: %v", len(m.Models), platforms)
}

// TestTF_KeyedInference measures what only an account can: the usage header a
// node would bill from, and that a response arrives through the pinned key.
func TestTF_KeyedInference(t *testing.T) {
	key := os.Getenv("TINFOIL_API_KEY")
	if key == "" {
		t.Skip("TINFOIL_API_KEY unset")
	}
	ctx := t.Context()
	// Pin the key the appraisal attested, not one read off a fresh dial: the
	// request must reach the enclave that was just checked.
	attested := tfAppraise(t, tfRouter())
	body, _ := json.Marshal(map[string]any{
		"model":      cmp.Or(os.Getenv("ZS_TF_MODEL"), "gpt-oss-120b"),
		"messages":   []map[string]string{{"role": "user", "content": "Reply with the single word: ping"}},
		"max_tokens": 16,
	})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tfRouter()+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tinfoil-Request-Usage-Metrics", "true")
	client := &http.Client{Timeout: 90 * time.Second, Transport: tfPinned(attested)}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Usage map[string]any `json:"usage"`
	}
	_ = json.Unmarshal(out, &parsed)
	usage := resp.Header.Get("X-Tinfoil-Usage-Metrics")
	t.Logf("X-Tinfoil-Usage-Metrics: %q; body usage: %v", usage, parsed.Usage)
	if usage == "" {
		t.Error("no X-Tinfoil-Usage-Metrics header on a request that asked for it")
	}
}

// TestTF_KeyedPromptCache measures what a node's cache_read_rate bills on:
// whether a repeat of a long prompt under one user_cache_secret reports
// cached tokens in usage.prompt_tokens_details.cached_tokens, and that another
// secret does not hit. ZS_TF_CACHE_MODEL names a model with a cached-input
// rate (Tinfoil's pricing page; the id as the router map lists it).
func TestTF_KeyedPromptCache(t *testing.T) {
	key, model := os.Getenv("TINFOIL_API_KEY"), os.Getenv("ZS_TF_CACHE_MODEL")
	if key == "" || model == "" {
		t.Skip("TINFOIL_API_KEY or ZS_TF_CACHE_MODEL unset")
	}
	attested := tfAppraise(t, tfRouter())
	client := &http.Client{Timeout: 120 * time.Second, Transport: tfPinned(attested)}

	// Caching needs a prefix of a few thousand characters. The random lead
	// keeps an earlier run's cache out of this one.
	lead := make([]byte, 16)
	_, _ = rand.Read(lead)
	prompt := hex.EncodeToString(lead) + "\n" + strings.Repeat("The quick brown fox jumps over the lazy dog. ", 400) + "\nReply with: ok"

	cached := func(t *testing.T, secret string) (uint64, bool) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{
			"model":             model,
			"messages":          []map[string]string{{"role": "user", "content": prompt}},
			"max_tokens":        8,
			"user_cache_secret": secret,
		})
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tfRouter()+"/v1/chat/completions", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Tinfoil-Request-Usage-Metrics", "true")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("HTTP %d", resp.StatusCode)
		}
		var parsed struct {
			Usage struct {
				PromptTokens        uint64 `json:"prompt_tokens"`
				PromptTokensDetails *struct {
					CachedTokens uint64 `json:"cached_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		_ = json.Unmarshal(out, &parsed)
		t.Logf("secret %s…: prompt_tokens %d, details %+v, X-Tinfoil-Usage-Metrics %q", secret[:8], parsed.Usage.PromptTokens,
			parsed.Usage.PromptTokensDetails, resp.Header.Get("X-Tinfoil-Usage-Metrics"))
		if parsed.Usage.PromptTokensDetails == nil {
			return 0, false
		}
		return parsed.Usage.PromptTokensDetails.CachedTokens, true
	}

	a, b := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	if _, ok := cached(t, a); !ok {
		t.Fatal("usage carries no prompt_tokens_details: a node's cache_read_rate would never apply")
	}
	hit, _ := cached(t, a)
	if hit == 0 {
		t.Error("the repeat under one secret reported no cached tokens (evicted, or caching is off for this model)")
	}
	if other, _ := cached(t, b); other != 0 {
		t.Errorf("another secret reported %d cached tokens: the namespace does not isolate", other)
	}

	// Chat clients stream, and a stream bills from its usage chunk, so the
	// hit has to be reported there too.
	body, _ := json.Marshal(map[string]any{
		"model":             model,
		"messages":          []map[string]string{{"role": "user", "content": prompt}},
		"max_tokens":        8,
		"user_cache_secret": a,
		"stream":            true,
		"stream_options":    map[string]any{"include_usage": true},
	})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tfRouter()+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var streamCached uint64
	r := bufio.NewReader(resp.Body)
	for {
		line, err := r.ReadBytes('\n')
		if s, ok := strings.CutPrefix(strings.TrimRight(string(line), "\r\n"), "data:"); ok {
			var f struct {
				Usage *struct {
					PromptTokensDetails *struct {
						CachedTokens uint64 `json:"cached_tokens"`
					} `json:"prompt_tokens_details"`
				} `json:"usage"`
			}
			if json.Unmarshal([]byte(strings.TrimSpace(s)), &f) == nil && f.Usage != nil && f.Usage.PromptTokensDetails != nil {
				streamCached = f.Usage.PromptTokensDetails.CachedTokens
			}
		}
		if err != nil {
			break
		}
	}
	t.Logf("streamed repeat under secret %s…: cached_tokens %d", a[:8], streamCached)
	if streamCached == 0 {
		t.Error("the streamed repeat reported no cached tokens in its usage chunk")
	}
}

// tfKeyedClient appraises the router and returns a client pinned to the key
// it attested, so every keyed request reaches the enclave just checked.
func tfKeyedClient(t *testing.T) (string, *http.Client) {
	t.Helper()
	key := os.Getenv("TINFOIL_API_KEY")
	if key == "" {
		t.Skip("TINFOIL_API_KEY unset")
	}
	return key, &http.Client{Timeout: 180 * time.Second, Transport: tfPinned(tfAppraise(t, tfRouter()))}
}

func tfDo(t *testing.T, c *http.Client, key, method, path string, body any) (*http.Response, []byte) {
	t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(t.Context(), method, "https://"+tfRouter()+path, rd)
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp, out
}

// tfClip keeps an error body short enough to log. These bodies answer our own
// probe prompts; none carries a payer's content.
func tfClip(b []byte) string {
	if len(b) > 400 {
		return string(b[:400]) + "…"
	}
	return string(b)
}

func tfModels() []string {
	return strings.Split(cmp.Or(os.Getenv("ZS_TF_MODELS"), "gpt-oss-120b"), ",")
}

// TestTF_KeyedNodeShapes measures, per model, the requests a zs-node sends
// that the attestation probes cannot: what boot's usage probe and Responses
// check would conclude, what discovery reads, and whether the fields the node
// injects or the tool loop relies on survive the router. ZS_TF_MODELS is a
// comma-separated list of router model ids.
func TestTF_KeyedNodeShapes(t *testing.T) {
	key, c := tfKeyedClient(t)

	t.Run("models_list", func(t *testing.T) {
		for _, k := range []string{key, ""} {
			resp, out := tfDo(t, c, k, http.MethodGet, "/v1/models", nil)
			var m struct {
				Data []struct {
					ID string `json:"id"`
				} `json:"data"`
			}
			_ = json.Unmarshal(out, &m)
			ids := make([]string, 0, len(m.Data))
			for _, d := range m.Data {
				ids = append(ids, d.ID)
			}
			t.Logf("keyed=%v: HTTP %d, %d ids %v", k != "", resp.StatusCode, len(ids), ids)
			if k != "" && resp.StatusCode != http.StatusOK {
				t.Errorf("keyed /v1/models HTTP %d: the node's health monitor reads this as the backend down", resp.StatusCode)
			}
		}
	})

	t.Run("unknown_model", func(t *testing.T) {
		resp, out := tfDo(t, c, key, http.MethodPost, "/v1/chat/completions", map[string]any{
			"model": "zs-probe-no-such-model", "messages": []map[string]string{{"role": "user", "content": "hi"}}, "max_tokens": 4,
		})
		t.Logf("HTTP %d, body %s", resp.StatusCode, tfClip(out))
	})

	for _, model := range tfModels() {
		t.Run(model, func(t *testing.T) {
			t.Run("stream_usage", func(t *testing.T) { tfStreamUsage(t, c, key, model) })
			t.Run("responses_route", func(t *testing.T) { tfResponsesRoute(t, c, key, model) })
			t.Run("node_body_extras", func(t *testing.T) { tfNodeBodyExtras(t, c, key, model) })
			t.Run("tool_call", func(t *testing.T) { tfToolCall(t, c, key, model) })
		})
	}
}

// tfStreamUsage is boot's usage probe: a stream with include_usage must end
// with a nonzero usage object, or the node refuses to start.
func tfStreamUsage(t *testing.T, c *http.Client, key, model string) {
	body, _ := json.Marshal(map[string]any{
		"model":          model,
		"messages":       []map[string]string{{"role": "user", "content": "Reply with the single word: ping"}},
		"max_tokens":     256,
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
	})
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+tfRouter()+"/v1/chat/completions", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		out, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		t.Fatalf("HTTP %d: %s", resp.StatusCode, tfClip(out))
	}
	t.Logf("content-type %q", resp.Header.Get("Content-Type"))
	r := bufio.NewReader(resp.Body)
	frames, done := 0, false
	var usage map[string]any
	var usageChoices int
	reasoningKeys := map[string]bool{}
	for {
		line, err := r.ReadBytes('\n')
		if s, ok := strings.CutPrefix(strings.TrimRight(string(line), "\r\n"), "data:"); ok {
			s = strings.TrimSpace(s)
			if s == "[DONE]" {
				done = true
			} else {
				frames++
				var f struct {
					Choices []struct {
						Delta map[string]any `json:"delta"`
					} `json:"choices"`
					Usage map[string]any `json:"usage"`
				}
				if json.Unmarshal([]byte(s), &f) == nil {
					if f.Usage != nil {
						usage, usageChoices = f.Usage, len(f.Choices)
					}
					for _, ch := range f.Choices {
						for k := range ch.Delta {
							if strings.Contains(k, "reason") {
								reasoningKeys[k] = true
							}
						}
					}
				}
			}
		}
		if err != nil {
			break
		}
	}
	t.Logf("%d frames, [DONE]=%v, usage %v on a chunk with %d choice(s), reasoning delta keys %v",
		frames, done, usage, usageChoices, slices.Sorted(maps.Keys(reasoningKeys)))
	if usage == nil {
		t.Fatal("no usage chunk: the node's boot usage probe would refuse this backend")
	}
	if n, _ := usage["total_tokens"].(float64); n == 0 {
		t.Error("usage chunk reports zero tokens")
	}
}

// tfResponsesRoute is boot's Responses check: 404/405/501 to a body with a
// model and no input means the route is missing, and the node then needs
// llm.openai.translate_responses_to_chat.
func tfResponsesRoute(t *testing.T, c *http.Client, key, model string) {
	resp, out := tfDo(t, c, key, http.MethodPost, "/v1/responses", map[string]any{"model": model})
	t.Logf("no input: HTTP %d, body %s", resp.StatusCode, tfClip(out))
	resp, out = tfDo(t, c, key, http.MethodPost, "/v1/responses", map[string]any{
		"model": model, "input": "Reply with the single word: ping", "max_output_tokens": 256, "store": false,
	})
	var r struct {
		Status string         `json:"status"`
		Usage  map[string]any `json:"usage"`
	}
	_ = json.Unmarshal(out, &r)
	t.Logf("with input: HTTP %d, status %q, usage %v", resp.StatusCode, r.Status, r.Usage)
	if resp.StatusCode != http.StatusOK {
		t.Logf("body %s", tfClip(out))
	}
}

// tfNodeBodyExtras sends the fields a zs-node adds to every chat body:
// store:false, safety_identifier, and its own user_cache_secret.
func tfNodeBodyExtras(t *testing.T, c *http.Client, key, model string) {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	resp, out := tfDo(t, c, key, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":             model,
		"messages":          []map[string]string{{"role": "user", "content": "Reply with the single word: ping"}},
		"max_tokens":        256,
		"store":             false,
		"safety_identifier": "zs-probe",
		"user_cache_secret": hex.EncodeToString(secret),
	})
	var r struct {
		Choices []struct {
			FinishReason string         `json:"finish_reason"`
			Message      map[string]any `json:"message"`
		} `json:"choices"`
		Usage map[string]any `json:"usage"`
	}
	_ = json.Unmarshal(out, &r)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP %d: %s", resp.StatusCode, tfClip(out))
	}
	var keys []string
	finish := ""
	if len(r.Choices) > 0 {
		keys, finish = slices.Sorted(maps.Keys(r.Choices[0].Message)), r.Choices[0].FinishReason
	}
	t.Logf("HTTP 200, finish %q, message keys %v, usage %v", finish, keys, r.Usage)
	var names []string
	for k := range resp.Header {
		names = append(names, k)
	}
	slices.Sort(names)
	t.Logf("response header names %v", names)
}

// tfToolCall checks the router returns a structured tool call, which the
// node's tool loop dispatches on, rather than markup in the content.
func tfToolCall(t *testing.T, c *http.Client, key, model string) {
	resp, out := tfDo(t, c, key, http.MethodPost, "/v1/chat/completions", map[string]any{
		"model":       model,
		"messages":    []map[string]string{{"role": "user", "content": "What time is it in UTC? Use the tool."}},
		"max_tokens":  1024,
		"tool_choice": "auto",
		"tools": []map[string]any{{
			"type": "function",
			"function": map[string]any{
				"name":        "zs_get_time",
				"description": "Returns the current time in a time zone.",
				"parameters": map[string]any{
					"type":       "object",
					"properties": map[string]any{"timezone": map[string]any{"type": "string"}},
					"required":   []string{"timezone"},
				},
			},
		}},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("HTTP %d: %s", resp.StatusCode, tfClip(out))
	}
	var r struct {
		Choices []struct {
			FinishReason string `json:"finish_reason"`
			Message      struct {
				Content   *string `json:"content"`
				ToolCalls []struct {
					Function struct {
						Name      string `json:"name"`
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	_ = json.Unmarshal(out, &r)
	if len(r.Choices) == 0 {
		t.Fatalf("no choices: %s", tfClip(out))
	}
	ch := r.Choices[0]
	leaked := ch.Message.Content != nil && strings.Contains(*ch.Message.Content, "zs_get_time")
	t.Logf("finish %q, %d tool call(s), content mentions the tool: %v", ch.FinishReason, len(ch.Message.ToolCalls), leaked)
	for _, tc := range ch.Message.ToolCalls {
		t.Logf("call %s(%s)", tc.Function.Name, tc.Function.Arguments)
	}
	if len(ch.Message.ToolCalls) == 0 {
		t.Error("no structured tool call")
	}
}
