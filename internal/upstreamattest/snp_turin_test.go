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
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/go-sev-guest/verify/trust"
)

const (
	// replicaSNPTurin7 is an amd-turin-prod-tsme host, at SNP 7 and microcode
	// 0x75. replicaSNPTurin is an amd-turin-prod host, at SNP 5.
	replicaSNPTurin7 = "testdata/tinfoil_replica_snp_turin7_gemma4-31b_2026-12-10.json"
	gemmaProject     = "tinfoil-inference/gemma4-31b"
)

// realTurin is the production Turin verifier with the document's own CRL
// served in place of AMD's KDS.
func realTurin(t *testing.T, doc *TinfoilDocument) func(context.Context, []byte, SNPEndorsement, time.Time) error {
	g, _ := carriedCRLGetter(t, doc)
	crls := &turinCRL{getter: g}
	return func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
		return verifyTurin(ctx, report, e, now, crls)
	}
}

func turinPolicy(t *testing.T, doc *TinfoilDocument, projects ...string) TinfoilPolicy {
	return TinfoilPolicy{ModelRepos: projects, VerifyTDX: passTDX, VerifyTurin: realTurin(t, doc), VerifyGPUs: replayGPUs(), noDriverFloor: true}
}

func turinReportOf(t *testing.T, doc *TinfoilDocument) []byte {
	t.Helper()
	r, err := base64.StdEncoding.DecodeString(doc.CPUEvidence.ReportBase64)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAppraiseTinfoilReplica_Turin(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaSNPTurin7)
	v, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, gemmaProject, turinPolicy(t, doc, gemmaProject), registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	// Read off the report's bytes by hand (MEASUREMENT at 0x90, HOST_DATA at
	// 0xC0), not by this code.
	const (
		measurement = "ac82ea2ca5895e53f9d8be96bbcef23b0b7d32ea3aa5c0b6da4cb4002afbfbebf3324413c001a7bd19b2b9616fb4d4e9"
		hostData    = "a5b8761634c086f38d8992f94288c8b5d82941294d8d8b86f1ffddbe4411e635"
	)
	if v.Measurements["snp_measurement"] != measurement || v.Measurements["host_data"] != hostData ||
		v.ImageDigest != hostData || v.Measurements["machine_class"] != "amd-turin-prod-tsme" {
		t.Fatalf("verdict = %+v", v)
	}
	if v.HPKEKey == nil || v.SPKI == "" {
		t.Fatalf("verdict carries no keys: %+v", v)
	}
	if want := registryFixtureNow.Add(tinfoilVerdictLifetime); !v.NotAfter.Equal(want) {
		t.Fatalf("NotAfter = %s, want %s", v.NotAfter, want)
	}
}

// The SNP 5 host passes every binding and is refused on the floor alone.
func TestAppraiseTinfoilReplica_TurinBelowTheFloor(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaSNPTurin)
	_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, turinPolicy(t, doc, glmProject), registryFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "snp 5, microcode 0x61) is below the floor (fmc 1, bootloader 3, tee 3, snp 7, microcode 0x75)") {
		t.Fatalf("err = %v, want a refusal on the firmware floor", err)
	}
}

// TestAppraiseTinfoilReplica_TurinRefusals edits the SNP 7 document one field
// at a time. Each case names its refusal, so a case refused for another
// reason fails.
func TestAppraiseTinfoilReplica_TurinRefusals(t *testing.T) {
	setTCB := func(off int, tcb string) func(r []byte) {
		return func(r []byte) {
			b, _ := hex.DecodeString(tcb)
			copy(r[off:], b)
		}
	}
	for name, tc := range map[string]struct {
		edit func(r []byte)
		doc  func(d *TinfoilDocument)
		pol  func(p *TinfoilPolicy)
		want string
	}{
		"HOST_DATA":           {edit: func(r []byte) { r[snpHostDataOff] ^= 1 }, want: "HOST_DATA"},
		"MEASUREMENT":         {edit: func(r []byte) { r[snpMeasurementOff] ^= 1 }, want: "MEASUREMENT"},
		"REPORT_DATA":         {edit: func(r []byte) { r[snpReportDataOff] ^= 1 }, want: "REPORT_DATA"},
		"an unlisted chip":    {edit: func(r []byte) { r[snpChipIDOff] ^= 1 }, want: "do not list SEV-SNP machine"},
		"debug":               {edit: func(r []byte) { r[snpPolicyOff+2] |= 1 << (snpPolicyDebugBit - 16) }, want: "guest policy"},
		"a migration agent":   {edit: func(r []byte) { r[snpPolicyOff+2] |= 1 << (snpPolicyMigrateMABit - 16) }, want: "guest policy"},
		"single socket":       {edit: func(r []byte) { r[snpPolicyOff+2] |= 1 << (snpPolicySingleSocketBit - 16) }, want: "guest policy"},
		"an older guest ABI":  {edit: func(r []byte) { r[snpPolicyOff] = 50 }, want: "guest ABI 1.50 is below 1.51"},
		"no alias check":      {edit: func(r []byte) { r[snpPlatformInfoOff] &^= 1 << snpAliasCheckCompleteBit }, want: "PLATFORM_INFO"},
		"no IOMMU write safe": {edit: func(r []byte) { r[snpPlatformInfoOff] &^= 1 << snpIOMMUWriteSafeBit }, want: "PLATFORM_INFO"},
		"older firmware":      {edit: func(r []byte) { r[snpCurrentBuildOff+1] = 57 }, want: "firmware 1.57"},
		"a VMPL":              {edit: func(r []byte) { r[snpVMPLOff] = 1 }, want: "VMPL 1"},
		"an ID block":         {edit: func(r []byte) { r[snpIDKeyDigestOff] = 1 }, want: "ID block"},
		"a masked chip key":   {edit: func(r []byte) { r[snpKeyFlagsOff] = 2 }, want: "ID block"},
		"an IMAGE_ID":         {edit: func(r []byte) { r[snpImageIDOff] = 1 }, want: "IMAGE_ID"},
		"current TCB below":   {edit: setTCB(snpCurrentTCBOff, "0103030600000075"), want: "current firmware"},
		"reported TCB below":  {edit: setTCB(snpReportedTCBOff, "0103030700000074"), want: "reported firmware"},
		"launch TCB below":    {edit: setTCB(snpLaunchTCBOff, "0103020700000075"), want: "launch firmware"},
		"provisional TCB":     {edit: setTCB(snpCommittedTCBOff, "0103030800000075"), want: "provisional"},
		"provisional version": {edit: func(r []byte) { r[snpCommittedBuildOff]++ }, want: "provisional"},
		"a reserved TCB byte": {edit: func(r []byte) { r[snpCurrentTCBOff+5] = 1 }, want: "reserved"},
		"another stepping":    {edit: func(r []byte) { r[snpCPUIDSteppingOff] = 2 }, want: "no firmware floor"},
		"Genoa":               {edit: func(r []byte) { r[snpCPUIDFamilyOff] = 0x19 }, want: "not AMD Turin"},
		"Turin Dense":         {edit: func(r []byte) { r[snpCPUIDModelOff] = 0x11 }, want: "model 0x11 stepping 1, for which this build has no firmware floor"},
		"version 6":           {edit: func(r []byte) { r[snpVersionOff] = 6 }, want: "versions 3 to 5"},
		"version 2":           {edit: func(r []byte) { r[snpVersionOff] = 2 }, want: "versions 3 to 5"},
		"another algorithm":   {edit: func(r []byte) { r[snpSigAlgoOff] = 2 }, want: "signature algorithm"},
		"a forged signature":  {edit: func(r []byte) { r[snpSignatureOff] ^= 1 }, want: "signature does not verify"},
		// The VCEK is issued at the TCB it certifies; a reported TCB above
		// it passes the floor and must still be refused.
		"a VCEK for another TCB": {edit: setTCB(snpReportedTCBOff, "0103030700000076"), want: "VCEK certifies"},
		"no Turin verifier":      {pol: func(p *TinfoilPolicy) { p.VerifyTurin = nil }, want: "no AMD Turin verifier"},
		"another ASK": {
			doc: func(d *TinfoilDocument) {
				editCollateral(t, d, "cpu-endorsement", func(m map[string]any) {
					m["cert_chain_pem"] = amdTurinARKPEM + "\n" + amdTurinARKPEM + "\n"
				})
			},
			want: "not AMD's Turin roots",
		},
	} {
		t.Run(name, func(t *testing.T) {
			doc := loadTinfoilDoc(t, replicaSNPTurin7)
			pol := turinPolicy(t, doc, gemmaProject)
			if tc.edit != nil {
				editReport(t, doc, tc.edit)
			}
			if tc.doc != nil {
				tc.doc(doc)
			}
			if tc.pol != nil {
				tc.pol(&pol)
			}
			_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, gemmaProject, pol, registryFixtureNow)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// verifyTurin's own refusals, reached directly where the appraisal's offline
// checks would refuse first.
func TestVerifyTurin(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaSNPTurin7)
	e, err := snpEndorsementFrom(doc)
	if err != nil {
		t.Fatal(err)
	}
	report := turinReportOf(t, doc)
	getter, fetches := carriedCRLGetter(t, doc)
	carried := &turinCRL{getter: getter}
	if err := verifyTurin(t.Context(), report, e, registryFixtureNow, carried); err != nil || *fetches != 1 {
		t.Fatalf("err = %v after %d CRL fetches", err, *fetches)
	}
	// The CRL is kept until its nextUpdate: a refresh asks AMD once, not
	// once per replica.
	if err := verifyTurin(t.Context(), report, e, registryFixtureNow.Add(time.Hour), carried); err != nil || *fetches != 1 {
		t.Fatalf("second appraisal: err = %v after %d CRL fetches", err, *fetches)
	}
	other, _ := carriedCRLGetter(t, doc)
	der, _ := other.serve(turinCRLURL)
	fixtureCRL, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyTurin(t.Context(), report, e, fixtureCRL.NextUpdate.Add(time.Second), carried); !errors.Is(err, ErrSNPCollateralUnavailable) || *fetches != 2 {
		t.Fatalf("past nextUpdate: err = %v after %d CRL fetches, want a fresh fetch", err, *fetches)
	}

	serving := func(der []byte, err error) *turinCRL {
		return &turinCRL{getter: &snpGetter{serve: func(string) ([]byte, error) { return der, err }}}
	}
	refused := func(t *testing.T, report []byte, e SNPEndorsement, now time.Time, crls *turinCRL, want string) {
		t.Helper()
		err := verifyTurin(t.Context(), report, e, now, crls)
		if err == nil || !strings.Contains(err.Error(), want) || errors.Is(err, ErrSNPCollateralUnavailable) {
			t.Fatalf("err = %v, want the refusal %q", err, want)
		}
	}
	unavailable := func(t *testing.T, now time.Time, crls *turinCRL) {
		t.Helper()
		if err := verifyTurin(t.Context(), report, e, now, crls); !errors.Is(err, ErrSNPCollateralUnavailable) {
			t.Fatalf("err = %v, want unavailability", err)
		}
	}
	t.Run("another ARK", func(t *testing.T) {
		e := e
		e.ARK = e.ASK
		refused(t, report, e, registryFixtureNow, serving(der, nil), "not AMD's Turin roots")
	})
	t.Run("another chip's VCEK", func(t *testing.T) {
		r := bytes.Clone(report)
		r[snpChipIDOff] ^= 1
		refused(t, r, e, registryFixtureNow, carried, "another chip")
	})
	t.Run("a CHIP_ID past the Turin bytes", func(t *testing.T) {
		r := bytes.Clone(report)
		r[snpChipIDOff+snpTurinChipIDLen] = 1
		refused(t, r, e, registryFixtureNow, carried, "another chip")
	})
	t.Run("an expired VCEK", func(t *testing.T) {
		refused(t, report, e, registryFixtureNow.AddDate(30, 0, 0), carried, "VCEK is valid")
	})
	t.Run("a VCEK not yet valid", func(t *testing.T) {
		refused(t, report, e, fixtureVCEK(t).NotBefore.Add(-time.Second), carried, "VCEK is valid")
	})
	t.Run("a VCEK the ASK did not sign", func(t *testing.T) {
		e := e
		e.VCEK = selfSignedVCEK(t, nil)
		refused(t, report, e, registryFixtureNow, carried, "not signed by AMD's Turin ASK")
	})
	t.Run("a CRL outage is unavailability", func(t *testing.T) {
		unavailable(t, registryFixtureNow, serving(nil, errors.New("down")))
	})
	// An AMD-side lapse is not evidence against a host, so the lease rides
	// it out rather than revoke every Turin replica at once.
	t.Run("an unparseable CRL is unavailability", func(t *testing.T) {
		unavailable(t, registryFixtureNow, serving([]byte("<html>"), nil))
	})
	t.Run("a stale CRL is unavailability", func(t *testing.T) {
		unavailable(t, fixtureCRL.NextUpdate.Add(time.Second), serving(der, nil))
		unavailable(t, fixtureCRL.ThisUpdate.Add(-time.Second), serving(der, nil))
	})
	t.Run("an outage does not stand in for a refusal", func(t *testing.T) {
		r := bytes.Clone(report)
		r[snpSignatureOff] ^= 1
		refused(t, r, e, registryFixtureNow, serving(nil, errors.New("down")), "signature does not verify")
	})
	t.Run("a CRL another key signed", func(t *testing.T) {
		ca, key := syntheticCA(t)
		refused(t, report, e, registryFixtureNow, serving(syntheticCRL(t, ca, key), nil), "not signed by the Turin ARK")
	})
}

// The revocation half of the CRL check, against a synthetic ARK, since only
// AMD can sign a CRL under the pinned one.
func TestTurinCRL_RevokedASK(t *testing.T) {
	ark, key := syntheticCA(t)
	ask := &x509.Certificate{SerialNumber: big.NewInt(0x030001)}
	for name, tc := range map[string]struct {
		revoked []*big.Int
		want    string
	}{
		"nothing revoked":     {nil, ""},
		"another key revoked": {[]*big.Int{big.NewInt(0x030002)}, ""},
		"a lower serial":      {[]*big.Int{big.NewInt(0x030000)}, ""},
		"the ASK revoked":     {[]*big.Int{big.NewInt(0x030002), big.NewInt(0x030001)}, "revoked its Turin ASK"},
	} {
		t.Run(name, func(t *testing.T) {
			crl, err := checkTurinCRL(syntheticCRL(t, ark, key, tc.revoked...), ark, registryFixtureNow)
			if err != nil {
				t.Fatal(err)
			}
			err = askRevoked(crl, ask)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// A CRL is current from its thisUpdate to its nextUpdate, both included.
func TestCRLValidAt(t *testing.T) {
	from := time.Date(2026, 11, 24, 4, 4, 25, 0, time.UTC)
	to := time.Date(2027, 1, 9, 1, 0, 0, 0, time.UTC)
	crl := &x509.RevocationList{ThisUpdate: from, NextUpdate: to}
	for now, want := range map[time.Time]bool{
		from.Add(-time.Nanosecond): false, from: true, to: true, to.Add(time.Nanosecond): false,
	} {
		if got := crlValidAt(crl, now); got != want {
			t.Errorf("at %s: %v, want %v", now, got, want)
		}
	}
	if !crlValidAt(&x509.RevocationList{ThisUpdate: from}, to.AddDate(10, 0, 0)) {
		t.Error("a CRL with no nextUpdate expired")
	}
}

func TestDecodeTurinTCB(t *testing.T) {
	raw, _ := hex.DecodeString("0103030700000075")
	if got, err := decodeTurinTCB(raw); err != nil || got != (turinTCB{FMC: 1, BL: 3, TEE: 3, SNP: 7, Ucode: 0x75}) {
		t.Fatalf("%s, %v", got, err)
	}
	for _, i := range []int{4, 5, 6} {
		r := bytes.Clone(raw)
		r[i] = 1
		if _, err := decodeTurinTCB(r); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("reserved byte %d set: %v", i, err)
		}
	}
	if _, err := decodeTurinTCB(raw[:7]); err == nil {
		t.Error("a 7-byte TCB decoded")
	}
}

// syntheticCA is a CRL-signing CA that is not AMD's.
func syntheticCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ARK-Turin"},
		NotBefore: registryFixtureNow.Add(-time.Hour), NotAfter: registryFixtureNow.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCRLSign | x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return ca, key
}

// syntheticCRL is ca's CRL, current at registryFixtureNow, listing revoked.
func syntheticCRL(t *testing.T, ca *x509.Certificate, key *ecdsa.PrivateKey, revoked ...*big.Int) []byte {
	t.Helper()
	var entries []x509.RevocationListEntry
	for _, s := range revoked {
		entries = append(entries, x509.RevocationListEntry{SerialNumber: s, RevocationTime: registryFixtureNow.Add(-time.Minute)})
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{Number: big.NewInt(1),
		ThisUpdate: registryFixtureNow.Add(-time.Hour), NextUpdate: registryFixtureNow.Add(time.Hour),
		RevokedCertificateEntries: entries}, ca, key)
	if err != nil {
		t.Fatal(err)
	}
	return crl
}

// selfSignedVCEK is a certificate carrying exts (the real VCEK's when nil),
// under a key of its own.
func selfSignedVCEK(t *testing.T, exts []pkix.Extension) []byte {
	t.Helper()
	if exts == nil {
		exts = fixtureVCEK(t).Extensions
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "SEV-VCEK"},
		NotBefore: registryFixtureNow.Add(-time.Hour), NotAfter: registryFixtureNow.Add(time.Hour), ExtraExtensions: exts}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func fixtureVCEK(t *testing.T) *x509.Certificate {
	t.Helper()
	e, err := snpEndorsementFrom(loadTinfoilDoc(t, replicaSNPTurin7))
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(e.VCEK)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestTurinVCEK(t *testing.T) {
	vcek := fixtureVCEK(t)
	tcb, hwid, err := turinVCEK(vcek)
	if err != nil {
		t.Fatal(err)
	}
	// The SNP 7 host's TCB and chip, as the report carries them.
	if tcb != (turinTCB{FMC: 1, BL: 3, TEE: 3, SNP: 7, Ucode: 0x75}) || hex.EncodeToString(hwid) != "be0753260e823f23" {
		t.Fatalf("tcb %s, hwid %x", tcb, hwid)
	}

	// kdsExts are the KDS extensions only, which ExtraExtensions re-adds.
	var kdsExts []pkix.Extension
	for _, x := range vcek.Extensions {
		if len(x.Id) > 7 && x.Id[:7].Equal(asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704}) {
			kdsExts = append(kdsExts, x)
		}
	}
	intExt := func(id asn1.ObjectIdentifier, v int) pkix.Extension {
		b, _ := asn1.Marshal(v)
		return pkix.Extension{Id: id, Value: b}
	}
	spl := func(n int) asn1.ObjectIdentifier { return append(append(asn1.ObjectIdentifier{}, oidKDSTCB...), n) }
	edit := func(f func([]pkix.Extension) []pkix.Extension) []pkix.Extension {
		return f(append([]pkix.Extension(nil), kdsExts...))
	}
	replace := func(id asn1.ObjectIdentifier, with pkix.Extension) []pkix.Extension {
		return edit(func(x []pkix.Extension) []pkix.Extension {
			for i := range x {
				if x[i].Id.Equal(id) {
					x[i] = with
				}
			}
			return x
		})
	}
	drop := func(id asn1.ObjectIdentifier) []pkix.Extension {
		return edit(func(x []pkix.Extension) []pkix.Extension {
			out := x[:0]
			for _, e := range x {
				if !e.Id.Equal(id) {
					out = append(out, e)
				}
			}
			return out
		})
	}
	// Each SPL lands in its own component: distinct values, so a swap shows.
	distinct := edit(func(x []pkix.Extension) []pkix.Extension {
		for i := range x {
			for n, v := range map[int]int{9: 2, 1: 4, 2: 6, 3: 8, 8: 0x76} {
				if x[i].Id.Equal(spl(n)) {
					x[i] = intExt(spl(n), v)
				}
			}
		}
		return x
	})
	c, err := x509.ParseCertificate(selfSignedVCEK(t, distinct))
	if err != nil {
		t.Fatal(err)
	}
	if got, _, err := turinVCEK(c); err != nil || got != (turinTCB{FMC: 2, BL: 4, TEE: 6, SNP: 8, Ucode: 0x76}) {
		t.Fatalf("distinct SPLs read as %s, %v", got, err)
	}

	genoa, _ := asn1.MarshalWithParams("Genoa", "ia5")
	for name, tc := range map[string]struct {
		exts []pkix.Extension
		want string
	}{
		"as issued":       {kdsExts, ""},
		"a Genoa VCEK":    {replace(oidKDSProductName, pkix.Extension{Id: oidKDSProductName, Value: genoa}), "not a Turin VCEK"},
		"a 64-byte hwid":  {replace(oidKDSHWID, pkix.Extension{Id: oidKDSHWID, Value: make([]byte, 64)}), "hardware ID is 64 bytes"},
		"no FMC":          {drop(spl(9)), "no SPL 9"},
		"no microcode":    {drop(spl(8)), "no SPL 8"},
		"an SPL 4":        {append(edit(func(x []pkix.Extension) []pkix.Extension { return x }), intExt(spl(4), 0)), "SPL 4"},
		"an SPL 5":        {replace(spl(5), intExt(spl(5), 1)), "reserved SPL 5"},
		"an SPL 6":        {replace(spl(6), intExt(spl(6), 1)), "reserved SPL 6"},
		"an SPL 7":        {replace(spl(7), intExt(spl(7), 1)), "reserved SPL 7"},
		"structure 2":     {replace(oidKDSStructVersion, intExt(oidKDSStructVersion, 2)), "structure version 2"},
		"no structure":    {drop(oidKDSStructVersion), "structure version 0"},
		"an SPL past 255": {replace(spl(3), intExt(spl(3), 256)), "SPL 3 is malformed"},
	} {
		t.Run(name, func(t *testing.T) {
			c, err := x509.ParseCertificate(selfSignedVCEK(t, tc.exts))
			if err != nil {
				t.Fatal(err)
			}
			_, _, err = turinVCEK(c)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// TestTurinFloor pins the floor as literals; the boundary cases move it to
// the fixture, so only this says what the node enforces.
func TestTurinFloor(t *testing.T) {
	want := map[snpCPU]turinTCB{{family: 0x1A, model: 0x02, stepping: 1}: {FMC: 1, BL: 3, TEE: 3, SNP: 7, Ucode: 0x75}}
	if len(snpTurinMinimumTCB) != len(want) {
		t.Fatalf("floor = %v", snpTurinMinimumTCB)
	}
	for cpu, tcb := range want {
		if snpTurinMinimumTCB[cpu] != tcb {
			t.Errorf("floor for %+v = %s, want %s", cpu, snpTurinMinimumTCB[cpu], tcb)
		}
	}
	// The effective floor is the higher of ours and the policy's in each
	// component, so a policy can raise one component and lower none.
	got := maxTCB(turinTCB{FMC: 1, BL: 3, TEE: 3, SNP: 7, Ucode: 0x75}, turinTCB{FMC: 2, BL: 1, TEE: 4, SNP: 4, Ucode: 0x82})
	if got != (turinTCB{FMC: 2, BL: 3, TEE: 4, SNP: 7, Ucode: 0x82}) {
		t.Errorf("maxTCB = %s", got)
	}
	r, err := parseTurinReport(turinReportOf(t, loadTinfoilDoc(t, replicaSNPTurin7)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checkTurinFirmware(r, turinTCB{}, turinTCB{}); err != nil {
		t.Fatalf("at the floor: %v", err)
	}
	for name, floor := range map[string]turinTCB{
		"fmc": {FMC: 2}, "bootloader": {BL: 4}, "tee": {TEE: 4}, "snp": {SNP: 8}, "microcode": {Ucode: 0x76},
	} {
		if err := checkTurinFirmware(r, floor, turinTCB{}); err == nil {
			t.Errorf("a policy floor one %s above the host admits it", name)
		}
		if err := checkTurinFirmware(r, turinTCB{}, floor); err == nil || !strings.Contains(err.Error(), "launch") {
			t.Errorf("a launch floor one %s above the host: %v", name, err)
		}
	}
}

// TestTurinPinnedRoots pins the roots' fingerprints, and that they are the
// chain go-sev-guest embeds as AMD's.
func TestTurinPinnedRoots(t *testing.T) {
	ark, ask := pinnedTurinRoots()
	for name, tc := range map[string]struct {
		c      *x509.Certificate
		sha256 string
		cn     string
	}{
		"ark": {ark, "1f084161a44bb6d93778a904877d4819cafa5d05ef4193b2ded9dd9c73dd3f6a", "ARK-Turin"},
		"ask": {ask, "5b77ef5fe7a7a004fd9032668fba9d0fda22f88c4442069a479636a6ae3b3185", "SEV-Turin"},
	} {
		if got := sha256.Sum256(tc.c.Raw); hex.EncodeToString(got[:]) != tc.sha256 || tc.c.Subject.CommonName != tc.cn {
			t.Errorf("%s: %x %q", name, got, tc.c.Subject.CommonName)
		}
	}
	var embedded [][]byte
	for rest := trust.AskArkTurinVcekBytes; ; {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		embedded = append(embedded, b.Bytes)
	}
	if len(embedded) != 2 || !bytes.Equal(embedded[0], ask.Raw) || !bytes.Equal(embedded[1], ark.Raw) {
		t.Errorf("the pinned roots are not go-sev-guest's Turin chain")
	}
}

func TestReplicaPlatformRefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		path string
		edit func(d *TinfoilDocument)
		want string
	}{
		"TDX":                      {path: replicaHeadedGLM},
		"Turin at SNP 7":           {path: replicaHeadedTurin7},
		"Turin at SNP 5":           {path: replicaSNPTurin, want: "snp 5"},
		"a driver below the floor": {path: replicaTDXGLM, want: "below the branch's floor"},
		"Genoa": {path: replicaSNPTurin7, want: "not Turin", edit: func(d *TinfoilDocument) {
			editReport(t, d, func(r []byte) { r[snpCPUIDFamilyOff] = 0x19 })
		}},
		"a report that is not base64": {path: replicaSNPTurin7, want: "not base64", edit: func(d *TinfoilDocument) {
			d.CPUEvidence.ReportBase64 = "!!"
		}},
		"an unknown format": {path: replicaTDXGLM, want: "evidence format", edit: func(d *TinfoilDocument) {
			d.CPUEvidence.Format = "https://example/other"
		}},
		"device evidence that is not base64": {path: replicaTDXGLM, want: "device evidence is not base64", edit: func(d *TinfoilDocument) {
			// Bytes before the bad character decode, so a check that only
			// looked at whether anything decoded would pass this.
			d.DeviceEvidence = "AAAA!!"
		}},
		// The CPU half passes, so only the GPU branch can refuse it.
		"a GPU answering another nonce": {path: replicaSNPTurin7, want: "answers another nonce", edit: func(d *TinfoilDocument) {
			d.Challenge.Nonce = strings.Repeat("ab", 32)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			doc := loadTinfoilDoc(t, tc.path)
			if tc.edit != nil {
				tc.edit(doc)
			}
			err := ReplicaPlatformRefusal(doc)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if !errors.Is(err, ErrTinfoilPlatformUnsupported) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// checkTurinGuest's own floor beside the policy's: a policy that let the
// alias check or IOMMU write safety go would still be refused.
func TestCheckTurinGuest_TheNodesOwnFloor(t *testing.T) {
	r, err := parseTurinReport(turinReportOf(t, loadTinfoilDoc(t, replicaSNPTurin7)))
	if err != nil {
		t.Fatal(err)
	}
	pol := &snpPlatformPolicy{apiMajor: 1, apiMinor: 58, abiMajor: 1, abiMinor: 51, imageID: make([]byte, 16), familyID: make([]byte, 16)}
	pol.GuestPolicy.SMT = true
	pol.PlatformInfo.TSMEEnabled, pol.PlatformInfo.ECCEnabled = true, true
	pol.PlatformInfo.AliasCheckComplete, pol.PlatformInfo.IOMMUWriteSafe = true, true
	if err := checkTurinGuest(r, pol, "c"); err != nil {
		t.Fatalf("as endorsed: %v", err)
	}
	for _, bit := range []int{snpAliasCheckCompleteBit, snpIOMMUWriteSafeBit} {
		r := *r
		r.platformInfo &^= 1 << bit
		p := *pol
		p.PlatformInfo.AliasCheckComplete = bit != snpAliasCheckCompleteBit
		p.PlatformInfo.IOMMUWriteSafe = bit != snpIOMMUWriteSafeBit
		if err := checkTurinGuest(&r, &p, "c"); err == nil || !strings.Contains(err.Error(), "lacks the memory alias check") {
			t.Errorf("bit %d clear, and the policy allowing it: %v", bit, err)
		}
	}
	// A mitigation the policy requires and the host lacks.
	p := *pol
	p.MinimumCurrentMitigationVector = 1 << 40
	if err := checkTurinGuest(r, &p, "c"); err == nil || !strings.Contains(err.Error(), "mitigation") {
		t.Errorf("a missing mitigation: %v", err)
	}
	// The build floor stands apart from the version floor: the host's 1.58
	// build 8 meets a 1.57 floor but not a build-9 one.
	p = *pol
	p.apiMinor, p.MinimumBuild = 57, 9
	if err := checkTurinGuest(r, &p, "c"); err == nil || !strings.Contains(err.Error(), "build 8") {
		t.Errorf("a build below the policy's at a newer version: %v", err)
	}
	p.MinimumBuild = 8
	if err := checkTurinGuest(r, &p, "c"); err != nil {
		t.Errorf("at the build floor: %v", err)
	}
	// A higher major version meets a floor with a higher minor: the host's
	// firmware 1.58 meets 0.59, and its guest ABI 1.51 meets 0.52.
	p = *pol
	p.apiMajor, p.apiMinor, p.abiMajor, p.abiMinor = 0, 59, 0, 52
	if err := checkTurinGuest(r, &p, "c"); err != nil {
		t.Errorf("a newer major version against a higher minor floor: %v", err)
	}
	p = *pol
	p.apiMinor = 59
	if err := checkTurinGuest(r, &p, "c"); err == nil || !strings.Contains(err.Error(), "firmware 1.58") {
		t.Errorf("firmware 1.58 against 1.59: %v", err)
	}
	p = *pol
	p.abiMinor = 52
	if err := checkTurinGuest(r, &p, "c"); err == nil || !strings.Contains(err.Error(), "guest ABI 1.51") {
		t.Errorf("guest ABI 1.51 against 1.52: %v", err)
	}
	p = *pol
	p.MinimumGuestSVN = 1
	if err := checkTurinGuest(r, &p, "c"); err == nil || !strings.Contains(err.Error(), "guest SVN") {
		t.Errorf("a guest SVN below the policy's: %v", err)
	}
}
