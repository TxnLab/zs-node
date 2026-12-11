/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	sevabi "github.com/google/go-sev-guest/abi"
	sevkds "github.com/google/go-sev-guest/kds"
	sevpb "github.com/google/go-sev-guest/proto/sevsnp"
	sevvalidate "github.com/google/go-sev-guest/validate"
	sevverify "github.com/google/go-sev-guest/verify"
)

// snpCPU is the CPUID family, model and stepping an SEV-SNP report carries.
type snpCPU struct{ family, model, stepping byte }

// snpMinimumTCB is the firmware floor per CPU stepping. AMD revokes nothing for
// old firmware: a VCEK certifies the TCB it was issued at, and a host on
// vulnerable firmware still gets a valid one, so this floor is the only thing
// that refuses it.
//
// Keyed by stepping, not product line, because the microcode SPL is the low
// byte of a per-stepping patch level: AMD-SB-3027 names 0x56 for Genoa B1 and
// 0x51 for Genoa-X. Genoa-X (stepping 2) has no entry yet, so it is refused
// until its floor is confirmed and added.
//
// Each value is the highest an AMD bulletin names for a fix in a Genoa PI the
// router ran on 2026-11-29 (SEV firmware 1.55.49):
//   - SNP 0x1B: SB-3020 (RMPocalypse), SB-3023, SB-3016.
//   - microcode 0x56: SB-3027 (StackWarp), SB-3020.
//   - bootloader 10, TEE 0: no current bulletin names either (SB-3030 named
//     bootloader 0x0C and withdrew it on 2026-09-24); these are the router's.
//
// RAISE IT as the router's firmware allows. SB-3037 and SB-3038 (2026-11-10)
// name SNP 0x1D and SB-3059 names 0x1E; the router reported 0x1B, so either
// would refuse it today.
//
// A CPU with no entry is refused by name rather than admitted with no floor.
// Turin has no row here: go-sev-guest v0.15.0 decomposes every TCB in the
// Milan/Genoa byte layout, so Turin has its own verifier and floor
// (snp_turin.go).
var snpMinimumTCB = map[snpCPU]sevkds.TCBParts{
	{family: 0x19, model: 0x11, stepping: 1}: {BlSpl: 10, TeeSpl: 0, SnpSpl: 0x1B, UcodeSpl: 0x56}, // Genoa B1
}

// snpAliasCheckCompleteBit is PLATFORM_INFO's ALIAS_CHECK_COMPLETE: the
// firmware found no aliased DRAM addresses since reset. Without it a host can
// remap memory under a guest (BadRAM, AMD-SB-3015), and no TCB value says so.
const snpAliasCheckCompleteBit = 5

// snpIOMMUWriteSafeBit is PLATFORM_INFO's IOMMU_WRITE_SAFE (SNP ABI 1.59): the
// platform has the hardware fix for CVE-2023-20585, so the IOMMU cannot be
// made to write guest memory. Turin sets it; Genoa predates it.
const snpIOMMUWriteSafeBit = 6

// ErrSNPCollateralUnavailable is ErrChainUnavailable's AMD twin: the CRL could
// not be fetched from AMD, so no verdict was reached. The lease keeps a
// standing verdict through it, as it does through an Intel PCS outage.
var ErrSNPCollateralUnavailable = errors.New("upstreamattest: AMD KDS unreachable")

// snpBudget bounds one verification. The only network step is the CRL fetch.
const snpBudget = 20 * time.Second

// NewSNPVerifier returns a TinfoilPolicy.VerifySNP.
//
// The VCEK, ASK and ARK ride the document, which is safe because go-sev-guest
// checks the ARK against the AMD roots it embeds: the party under appraisal
// supplies the certificates and not the root they chain to. The CRL is fetched
// from AMD's KDS rather than taken from the document's cpu-crl collateral, for
// the reason NewChainVerifier fetches from Intel: a CRL the appraised party
// serves is one whose vintage it chose.
func NewSNPVerifier() func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
	return func(ctx context.Context, report []byte, e SNPEndorsement, now time.Time) error {
		return verifySNP(ctx, report, e, now, &snpGetter{client: chainHTTPClient})
	}
}

// verifySNP is the check, with the CRL source as a parameter so the replay
// tests can serve a captured CRL instead of reaching AMD.
func verifySNP(ctx context.Context, report []byte, e SNPEndorsement, now time.Time, getter *snpGetter) error {
	ctx, cancel := context.WithTimeout(ctx, snpBudget)
	defer cancel()
	// go-sev-guest reaches the CRL through the context-free VcekNotRevoked,
	// so the getter carries ours or the boot budget and SIGTERM never reach
	// the fetch.
	getter.ctx = ctx

	rep, err := sevabi.ReportToProto(report)
	if err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP report: %w", err)
	}
	att := &sevpb.Attestation{Report: rep, CertificateChain: &sevpb.CertificateChain{
		VcekCert: e.VCEK,
		AskCert:  e.ASK,
		ArkCert:  e.ARK,
	}}

	// The offline half first, so a vendor outage at the CRL step cannot
	// stand in for a refusal the report already earns.
	f, m, s := sevabi.FmsFromCpuid1Eax(rep.GetCpuid1EaxFms())
	floor, ok := snpMinimumTCB[snpCPU{family: f, model: m, stepping: s}]
	if !ok {
		// A version 2 report carries no CPUID, so it reads as 0/0/0 here.
		return fmt.Errorf("upstreamattest: SEV-SNP host is CPU family %#x model %#x stepping %d (%s, report version %d), for which this build has no firmware floor",
			f, m, s, sevkds.ProductLineFromFms(rep.GetCpuid1EaxFms()), rep.GetVersion())
	}
	// Checked here rather than through go-sev-guest's PlatformInfo option,
	// which also refuses PLATFORM_INFO bit 6 as reserved; SNP ABI 1.59 gives
	// that bit to IOMMU_WRITE_SAFE, a hardware fix.
	if rep.GetPlatformInfo()>>snpAliasCheckCompleteBit&1 == 0 {
		return errors.New("upstreamattest: SEV-SNP report fails policy: the host has not completed its memory alias check " +
			"(PLATFORM_INFO ALIAS_CHECK_COMPLETE, AMD-SB-3015)")
	}
	if err := sevvalidate.SnpAttestation(att, &sevvalidate.Options{
		// The most a guest may permit. SMT is allowed (Tinfoil's router
		// guest policy permits it); a migration agent and debug are not,
		// since either lets code outside the measurement read guest memory.
		GuestPolicy: sevabi.SnpPolicy{SMT: true},
		MinimumTCB:  floor,
		// Firmware can be updated under a running guest, so a guest launched
		// on vulnerable firmware stays exposed after the update. The floor
		// holds for the firmware it launched on too.
		MinimumLaunchTCB: floor,
		// Committed must equal current: a provisional firmware update can
		// be rolled back by the host.
		PermitProvisionalFirmware: false,
	}); err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP report fails policy: %w", err)
	}

	// go-sev-guest checks the report's signature only after the CRL fetch, so
	// during an AMD outage a forged report would read as the outage and the
	// lease would ride it out. The signature needs nothing from AMD, so it is
	// checked here, against the VCEK whose chain SnpAttestationContext then
	// checks (offline too, before the fetch).
	vcek, err := x509.ParseCertificate(e.VCEK)
	if err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP VCEK: %w", err)
	}
	if err := sevverify.SnpProtoReportSignature(rep, vcek); err != nil {
		return fmt.Errorf("upstreamattest: SEV-SNP report does not verify to AMD: %w", err)
	}

	opts := sevverify.DefaultOptions()
	opts.Now = now
	// The CRL lists revoked ASKs. AMD does not revoke VCEKs, since a newer
	// TCB supersedes an older certificate, which is why the floor above
	// exists.
	opts.CheckRevocations = true
	// The certificates are in hand; nothing else may be fetched on the
	// appraised party's behalf.
	opts.DisableCertFetching = true
	opts.Getter = getter

	if err := sevverify.SnpAttestationContext(ctx, att, opts); err != nil {
		// go-sev-guest reports a CRL it could fetch from no distribution
		// point as CRLUnavailableErr, and nothing else as one. A failure at
		// one point that another answered is not an outage, so the getter's
		// own record is not consulted: it would turn a forged report's
		// signature failure into a verdict the lease rides out.
		var crl sevverify.CRLUnavailableErr
		if errors.As(err, &crl) {
			return fmt.Errorf("%w: %v", ErrSNPCollateralUnavailable, err)
		}
		return fmt.Errorf("upstreamattest: SEV-SNP report does not verify to AMD: %w", err)
	}
	return nil
}

// snpGetter is go-sev-guest's HTTPSGetter with a context. go-sev-guest's
// default getter retries for two minutes over a client with no timeout, which
// a boot gate cannot afford.
type snpGetter struct {
	client *http.Client
	// serve, when set, answers instead of the network (tests).
	serve func(url string) ([]byte, error)
	// ctx bounds every fetch, whatever context go-sev-guest passes.
	ctx context.Context
}

func (g *snpGetter) Get(url string) ([]byte, error) {
	return g.GetContext(context.Background(), url)
}

func (g *snpGetter) GetContext(ctx context.Context, url string) ([]byte, error) {
	if g.ctx != nil {
		ctx = g.ctx
	}
	return g.get(ctx, url)
}

func (g *snpGetter) get(ctx context.Context, url string) ([]byte, error) {
	if g.serve != nil {
		return g.serve(url)
	}
	ctx, cancel := context.WithTimeout(ctx, chainFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := g.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // body read below
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, chainMaxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > chainMaxBody {
		return nil, fmt.Errorf("GET %s: body exceeds %d bytes", url, chainMaxBody)
	}
	return b, nil
}

// pemBlocks decodes every PEM block in s, in order.
func pemBlocks(s string) ([][]byte, error) {
	var out [][]byte
	rest := []byte(s)
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		out = append(out, blk.Bytes)
	}
	if len(out) == 0 {
		return nil, errors.New("no PEM blocks")
	}
	return out, nil
}
