/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"
)

// capturedQuote is the real Phala CVM quote the rest of this package
// tests against. Everything here runs on those bytes rather than on a
// synthetic quote, because a synthetic one would agree with the walk by
// construction — the whole risk in QuotePCKCertChain is that the layout
// is not what we believe it is.
func capturedQuote(t *testing.T) []byte {
	t.Helper()
	quoteHex, _ := loadCapture(t)
	q, err := hex.DecodeString(strings.TrimPrefix(quoteHex, "0x"))
	if err != nil {
		t.Fatalf("decode captured quote: %v", err)
	}
	return q
}

func TestPCKPlatformID_FromRealCapture(t *testing.T) {
	chain, ok := attest.QuotePCKCertChain(capturedQuote(t))
	if !ok {
		t.Fatal("no PCK certificate chain in the captured quote")
	}
	// Three certs: the leaf PCK, its intermediate CA, and the Intel
	// root. A walk that landed one length field early or late would
	// still produce SOMETHING, so the count is part of the assertion.
	if n := strings.Count(string(chain), "BEGIN CERTIFICATE"); n != 3 {
		t.Errorf("PCK chain carries %d certificates, want 3", n)
	}

	fmspc, ca, err := attest.PCKPlatformID(capturedQuote(t))
	if err != nil {
		t.Fatalf("PCKPlatformID: %v", err)
	}
	// An FMSPC is six bytes. Anything else means the ASN.1 walk read
	// some other extension's value and would key the whole collateral
	// fetch off it.
	if len(fmspc) != 12 {
		t.Errorf("fmspc = %q (%d chars), want 12 hex characters", fmspc, len(fmspc))
	}
	if _, err := hex.DecodeString(fmspc); err != nil {
		t.Errorf("fmspc %q is not hex: %v", fmspc, err)
	}
	if fmspc != strings.ToUpper(fmspc) {
		t.Errorf("fmspc = %q, want upper-case: PCCS mirrors normalize to it and Intel accepts both", fmspc)
	}
	// The CONCRETE value this capture must produce, not membership in the
	// two-element set. Membership passes under a CN test that answers the
	// wrong one of the two — and that answer fetches a CRL which does not
	// cover this node's own PCK certificate: a complete, well-formed set
	// that fails at every verifier, which `check` cannot catch because
	// both CRLs parse as DER either way.
	if ca != "platform" {
		t.Errorf("ca = %q, want platform: the capture's PCK issuer is an Intel SGX PCK Platform CA", ca)
	}
	t.Logf("captured platform: fmspc=%s ca=%s", fmspc, ca)
}

func TestQuotePCKCertChain_RefusesTruncatedQuotes(t *testing.T) {
	full := capturedQuote(t)
	// Every prefix must be refused rather than panic or return a
	// half-read chain. The length fields are the attacker-controlled
	// part of this walk, and it runs on bytes a guest agent supplied.
	for _, n := range []int{0, 1, 47, 48, 631, 632, 700, 1000, len(full) - 100} {
		if _, ok := attest.QuotePCKCertChain(full[:n]); ok {
			t.Errorf("a %d-byte prefix of the quote yielded a chain", n)
		}
	}
	if _, ok := attest.QuotePCKCertChain(full); !ok {
		t.Error("the full quote was refused")
	}

	// The walk requires each declared length to FIT, not to consume the
	// input exactly, so a few trailing bytes past the chain are
	// tolerated — this capture has some. That is the right call for a
	// reader whose job is to locate a field rather than to validate the
	// container, but it means "truncate by one byte" is not a test of
	// anything: the assertion above truncates well inside the chain.
	if _, ok := attest.QuotePCKCertChain(append(full, 0x00)); !ok {
		t.Error("a trailing byte made the chain unreadable")
	}
}

// --- stub PCCS -------------------------------------------------------

// tcbInfoDoc is written as a literal rather than marshalled, and its
// keys are deliberately NOT in alphabetical order. That is the whole
// point of the verbatim assertions below: Go's encoding/json sorts map
// keys, so any implementation that decodes and re-encodes this document
// reorders it and invalidates Intel's signature over it — while every
// field still reads back correctly and nothing fails locally.
func tcbInfoDoc(fmspc string, nextUpdate time.Time) string {
	return fmt.Sprintf(
		`{"id":"TDX","version":3,"issueDate":"2026-08-01T00:00:00Z","nextUpdate":%q,"fmspc":%q,"pceId":"0000","tcbType":0,"tcbEvaluationDataNumber":17,"tcbLevels":[]}`,
		nextUpdate.UTC().Format(time.RFC3339), fmspc)
}

// The same document with the field simply absent — a shape Intel does
// not serve but a mirror can, and the one the expiry check reads as
// "unbounded" rather than "expired".
func tcbInfoDocNoNextUpdate(fmspc string) string {
	return fmt.Sprintf(
		`{"id":"TDX","version":3,"issueDate":"2026-08-01T00:00:00Z","fmspc":%q,"pceId":"0000","tcbType":0,"tcbEvaluationDataNumber":17,"tcbLevels":[]}`,
		fmspc)
}

func qeIdentityDoc(nextUpdate time.Time) string {
	return fmt.Sprintf(
		`{"id":"TD_QE","version":2,"issueDate":"2026-08-01T00:00:00Z","nextUpdate":%q,"tcbEvaluationDataNumber":17,"miscselect":"00000000","tcbLevels":[]}`,
		nextUpdate.UTC().Format(time.RFC3339))
}

// A PEM chain carries newlines, which cannot ride an HTTP header raw —
// Intel percent-encodes them. Every fixture here does the same, so a
// fetcher that forgot to decode fails these tests rather than shipping
// a chain that parses to zero certificates.
const stubIssuerChain = "-----BEGIN CERTIFICATE-----\nab+c/d\n-----END CERTIFICATE-----\n"

// intelEscape encodes a header the way Intel and its mirrors actually
// do, which is NOT url.QueryEscape.
//
// Measured against pccs.phala.network on 2026-08-30: space is %20 (not
// "+"), "+" is %2B, "/" is %2F, newline is %0A — i.e.
// encodeURIComponent semantics. Escaping with url.QueryEscape here
// would make the fixture a round trip against Go's own query encoder
// rather than against the real service.
//
// Note what this helper therefore CANNOT show: it escapes "+" to "%2B",
// so every test using it decodes identically under PathUnescape and
// QueryUnescape. The one asymmetry that matters is unreachable from
// here by construction — TestCollateralFetcher_KeepsALiteralPlusInAn-
// IssuerChain serves a raw "+" for exactly that reason.
func intelEscape(s string) string {
	var b strings.Builder
	for _, r := range []byte(s) {
		if (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') ||
			r == '-' || r == '_' || r == '.' || r == '!' || r == '~' || r == '*' || r == '\'' ||
			r == '(' || r == ')' {
			b.WriteByte(r)
			continue
		}
		_, _ = fmt.Fprintf(&b, "%%%02X", r)
	}
	return b.String()
}

// stubCRLDER is a real, parseable DER X.509 CRL — `check` now parses
// both CRLs, so a handful of arbitrary bytes is no longer a usable
// fixture. Generated once at init from a throwaway key.
var stubCRLDER = mustCRL(24 * time.Hour)

// The same CRL, valid in every way except that its window has closed — what a
// stale mirror serves. Parses fine, so only an explicit window check sees it.
var expiredCRLDER = mustCRL(-time.Hour)

func mustCRL(validFor time.Duration) []byte {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "stub CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IsCA:         true,
		KeyUsage:     x509.KeyUsageCRLSign | x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		panic(err)
	}
	crl, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: time.Now().Add(-2 * time.Hour),
		NextUpdate: time.Now().Add(validFor),
	}, ca, key)
	if err != nil {
		panic(err)
	}
	return crl
}

type stubPCCS struct {
	fmspc      string
	nextUpdate time.Time

	// knobs
	tcbFMSPC          string // overrides what the TCB info claims
	omitTCBChain      bool
	pckCRLStatus      int
	rootCRLAsDER      bool
	pckCRLAsPEM       bool
	rootCRLAsPEM      bool
	omitTCBNextUpdate bool
	oversizedRootCRL  bool
	expiredCRL        bool   // serve a syntactically valid CRL past its NextUpdate
	rawPlusInChain    bool   // serve the issuer chain with a LITERAL '+'
	redirectRootCRLTo string // when set, /rootcacrl answers 302 to it
	qeNextUpdate      time.Time
	tcbChainHeader    string
	hang              chan struct{} // when non-nil, every handler blocks on it

	hits atomic.Int64
}

func (s *stubPCCS) start(t *testing.T) string {
	t.Helper()
	if s.nextUpdate.IsZero() {
		s.nextUpdate = time.Now().Add(30 * 24 * time.Hour)
	}
	if s.tcbFMSPC == "" {
		s.tcbFMSPC = s.fmspc
	}
	if s.tcbChainHeader == "" {
		s.tcbChainHeader = "TCB-Info-Issuer-Chain"
	}

	if s.qeNextUpdate.IsZero() {
		s.qeNextUpdate = time.Now().Add(30 * 24 * time.Hour)
	}

	mux := http.NewServeMux()
	// A hanging mirror is a different failure from a refused connection
	// and is the one the budget is sized against — a closed server
	// answers instantly and exercises none of it.
	if s.hang != nil {
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			s.hits.Add(1)
			select {
			case <-s.hang:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(srv.Close)
		return srv.URL
	}
	mux.HandleFunc("/sgx/certification/v4/pckcrl", func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if s.pckCRLStatus != 0 {
			w.WriteHeader(s.pckCRLStatus)
			return
		}
		if ca := r.URL.Query().Get("ca"); ca != "platform" && ca != "processor" {
			t.Errorf("pckcrl ca=%q", ca)
		}
		if enc := r.URL.Query().Get("encoding"); enc != "der" {
			t.Errorf("pckcrl encoding=%q, want der", enc)
		}
		if s.rawPlusInChain {
			// A mirror that percent-encodes the newlines it must and
			// leaves '+' alone — legal, and the ONLY input on which
			// PathUnescape and QueryUnescape disagree.
			w.Header().Set("SGX-PCK-CRL-Issuer-Chain",
				strings.ReplaceAll(stubIssuerChain, "\n", "%0A"))
		} else {
			w.Header().Set("SGX-PCK-CRL-Issuer-Chain", intelEscape(stubIssuerChain))
		}
		if s.pckCRLAsPEM {
			// What a mirror that IGNORED `encoding=der` answers.
			_, _ = w.Write([]byte("-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n"))
			return
		}
		if s.expiredCRL {
			_, _ = w.Write(expiredCRLDER)
			return
		}
		_, _ = w.Write(stubCRLDER)
	})
	mux.HandleFunc("/sgx/certification/v4/rootcacrl", func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if s.redirectRootCRLTo != "" {
			http.Redirect(w, r, s.redirectRootCRLTo, http.StatusFound)
			return
		}
		if s.oversizedRootCRL {
			// One byte past the cap, which is the only size that can
			// tell "rejected" apart from "silently truncated".
			_, _ = w.Write(make([]byte, collateralMaxBody+1))
			return
		}
		if s.rootCRLAsPEM {
			// The root CRL's twin of pckCRLAsPEM. This endpoint takes
			// no `encoding` parameter at all, so a mirror serving PEM
			// here is not even ignoring a request — it is simply the
			// other shape, and nothing downstream inspects it.
			_, _ = w.Write([]byte("-----BEGIN X509 CRL-----\nMIIB\n-----END X509 CRL-----\n"))
			return
		}
		if s.rootCRLAsDER {
			_, _ = w.Write(stubCRLDER)
			return
		}
		_, _ = w.Write([]byte(hex.EncodeToString(stubCRLDER)))
	})
	mux.HandleFunc("/tdx/certification/v4/tcb", func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if got := r.URL.Query().Get("fmspc"); got != s.fmspc {
			t.Errorf("tcb fmspc=%q, want %q", got, s.fmspc)
		}
		if !s.omitTCBChain {
			w.Header().Set(s.tcbChainHeader, intelEscape(stubIssuerChain))
		}
		doc := tcbInfoDoc(s.tcbFMSPC, s.nextUpdate)
		if s.omitTCBNextUpdate {
			doc = tcbInfoDocNoNextUpdate(s.tcbFMSPC)
		}
		_, _ = fmt.Fprintf(w, `{"tcbInfo":%s,"signature":"aabbcc"}`, doc)
	})
	mux.HandleFunc("/tdx/certification/v4/qe/identity", func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if got := r.URL.Query().Get("update"); got != "standard" {
			t.Errorf("qe/identity update=%q, want standard", got)
		}
		w.Header().Set("SGX-Enclave-Identity-Issuer-Chain", intelEscape(stubIssuerChain))
		_, _ = fmt.Fprintf(w, `{"enclaveIdentity":%s,"signature":"ddeeff"}`,
			qeIdentityDoc(s.qeNextUpdate))
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL
}

// platformOfCapture returns the fmspc the captured quote really names,
// so the stub answers about the same platform the fetcher asks about.
func platformOfCapture(t *testing.T) string {
	t.Helper()
	fmspc, _, err := attest.PCKPlatformID(capturedQuote(t))
	if err != nil {
		t.Fatal(err)
	}
	return fmspc
}

func TestCollateralFetcher_AssemblesFromPCCS(t *testing.T) {
	fmspc := platformOfCapture(t)
	s := &stubPCCS{fmspc: fmspc}
	f := newCollateralFetcher(s.start(t))

	c, err := f.For(context.Background(), capturedQuote(t))
	if err != nil {
		t.Fatalf("For: %v", err)
	}

	// THE VERBATIM ASSERTION. Compared against the literal the stub
	// served, not against a re-marshal of it — a fetcher that decoded
	// and re-encoded would produce a document with the same fields in
	// alphabetical order, which reads back identically through any
	// field-wise check and verifies against Intel's signature never.
	if want := tcbInfoDoc(fmspc, s.nextUpdate); c.TCBInfo != want {
		t.Errorf("tcb_info was not carried verbatim:\n got %s\nwant %s", c.TCBInfo, want)
	}
	if want := qeIdentityDoc(s.qeNextUpdate); c.QEIdentity != want {
		t.Errorf("qe_identity was not carried verbatim:\n got %s\nwant %s", c.QEIdentity, want)
	}

	if c.TCBInfoSignature != "aabbcc" {
		t.Errorf("tcb_info_signature = %q", c.TCBInfoSignature)
	}
	if c.QEIdentitySignature != "ddeeff" {
		t.Errorf("qe_identity_signature = %q", c.QEIdentitySignature)
	}
	if want := hex.EncodeToString(stubCRLDER); c.PCKCRL != want {
		t.Errorf("pck_crl = %q, want the DER body hex-encoded", c.PCKCRL)
	}
	if want := hex.EncodeToString(stubCRLDER); c.RootCACRL != want {
		t.Errorf("root_ca_crl = %q", c.RootCACRL)
	}

	// Percent-decoded, or the chain parses to zero certificates at
	// every verifier while looking present here.
	for name, got := range map[string]string{
		"pck_crl_issuer_chain":     c.PCKCRLIssuerChain,
		"tcb_info_issuer_chain":    c.TCBInfoIssuerChain,
		"qe_identity_issuer_chain": c.QEIdentityIssuerChain,
	} {
		if got != stubIssuerChain {
			t.Errorf("%s = %q, want the URL-decoded PEM", name, got)
		}
	}
}

// The wire type's rule is that a partial set is an absent set, so the
// producer must not emit one either — an eight-of-nine bundle is a
// check the verifier silently cannot run.
func TestCollateralFetcher_PartialSetIsNotPublished(t *testing.T) {
	fmspc := platformOfCapture(t)
	for _, tc := range []struct {
		name string
		stub *stubPCCS
	}{
		{"no TCB issuer chain header", &stubPCCS{fmspc: fmspc, omitTCBChain: true}},
		{"PCK CRL unavailable", &stubPCCS{fmspc: fmspc, pckCRLStatus: http.StatusServiceUnavailable}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCollateralFetcher(tc.stub.start(t))
			c, err := f.For(context.Background(), capturedQuote(t))
			if err == nil {
				t.Fatalf("published a partial set: %+v", c)
			}
			if !errors.Is(err, errNoCollateral) {
				t.Errorf("err = %v, want errNoCollateral so the mint degrades rather than fails", err)
			}
		})
	}
}

// Intel changed the TCB issuer-chain header name; both spellings are
// live depending on the mirror's vintage. Getting this wrong loses the
// chain entirely, which the test above shows is a hard failure.
func TestCollateralFetcher_AcceptsBothTCBChainHeaderSpellings(t *testing.T) {
	fmspc := platformOfCapture(t)
	for _, name := range []string{"TCB-Info-Issuer-Chain", "SGX-TCB-Info-Issuer-Chain"} {
		t.Run(name, func(t *testing.T) {
			s := &stubPCCS{fmspc: fmspc, tcbChainHeader: name}
			f := newCollateralFetcher(s.start(t))
			c, err := f.For(context.Background(), capturedQuote(t))
			if err != nil {
				t.Fatalf("For: %v", err)
			}
			if c.TCBInfoIssuerChain != stubIssuerChain {
				t.Errorf("chain not read from %s", name)
			}
		})
	}
}

// A mirror answering about some other platform, and a document already
// past its validity window, are both well-formed and both produce a
// bundle that fails at every verifier for a reason none of them can
// attribute to the mirror. Publishing nothing is strictly better: a
// verifier reads absent collateral as "fetch it yourself".
func TestCollateralFetcher_RefusesUnusableDocuments(t *testing.T) {
	fmspc := platformOfCapture(t)
	for _, tc := range []struct {
		name string
		stub *stubPCCS
		want string
	}{
		{"TCB info for another platform", &stubPCCS{fmspc: fmspc, tcbFMSPC: "00606A000000"}, "fmspc"},
		{"TCB info already expired", &stubPCCS{fmspc: fmspc, nextUpdate: time.Now().Add(-time.Hour)}, "expired"},
		// The QE identity's window was the asymmetry: unchecked while
		// the TCB info's was checked, though an expired one is the same
		// unattributable verifier-side failure.
		{"QE identity already expired", &stubPCCS{fmspc: fmspc, qeNextUpdate: time.Now().Add(-time.Hour)}, "QE identity expired"},
		// `encoding=der` is a REQUEST. A mirror that ignores it answers
		// PEM, which hex-encodes into a perfectly well-formed document
		// that no verifier can parse — the exact silent shape `check`
		// exists to stop, arriving on the one document nothing else
		// inspects.
		{"PCK CRL served as PEM", &stubPCCS{fmspc: fmspc, pckCRLAsPEM: true}, "revocation list"},
		// The root CRL's twin. `check` claims to parse BOTH CRLs, and
		// with only the row above it the claim held for one of them —
		// the loop could drop the root entry with every test green.
		{"root CA CRL served as PEM", &stubPCCS{fmspc: fmspc, rootCRLAsPEM: true}, "revocation list"},
		// An absent nextUpdate is not an expired one: it reads as a
		// document with no window at all, so an expiry check that only
		// compares a parsed time fails OPEN and publishes collateral of
		// unbounded vintage — the rollback the window exists to bound.
		{"TCB info with no nextUpdate", &stubPCCS{fmspc: fmspc, omitTCBNextUpdate: true}, "nextUpdate"},
		// Over the body cap. The fetcher reads one byte PAST it so the
		// overrun is detectable; without that the response is silently
		// truncated into well-formed garbage and no error is returned.
		{"a response past the body cap", &stubPCCS{fmspc: fmspc, oversizedRootCRL: true}, "more than"},
		// Parses perfectly; only its window has closed. Both QVLs reject an
		// expired CRL, so publishing one yields a set that fails everywhere
		// under a tag that blames this node for a stale mirror.
		{"a CRL past its own nextUpdate", &stubPCCS{fmspc: fmspc, expiredCRL: true}, "expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newCollateralFetcher(tc.stub.start(t))
			if _, err := f.For(context.Background(), capturedQuote(t)); err == nil {
				t.Fatal("published an unusable set")
			} else if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to name %q", err, tc.want)
			}
		})
	}
}

// Keyed by PLATFORM, not by node or by quote: a re-mint twenty minutes
// later must be free, which is the entire reason the node carries these
// documents rather than every verifier fetching four of them per
// rotation.
func TestCollateralFetcher_CachesByPlatform(t *testing.T) {
	s := &stubPCCS{fmspc: platformOfCapture(t)}
	f := newCollateralFetcher(s.start(t))
	quote := capturedQuote(t)

	if _, err := f.For(context.Background(), quote); err != nil {
		t.Fatal(err)
	}
	first := s.hits.Load()
	if first != 4 {
		t.Errorf("first fetch made %d requests, want 4", first)
	}
	if _, err := f.For(context.Background(), quote); err != nil {
		t.Fatal(err)
	}
	if got := s.hits.Load(); got != first {
		t.Errorf("a second mint made %d more requests; the cache did not hold", got-first)
	}

	// ...and the entry expires, or a node that moved hardware would
	// keep publishing documents about where it used to run.
	f.now = func() time.Time { return time.Now().Add(collateralTTL + time.Minute) }
	if _, err := f.For(context.Background(), quote); err != nil {
		t.Fatal(err)
	}
	if got := s.hits.Load(); got != first*2 {
		t.Errorf("after the TTL the fetcher made %d total requests, want %d", got, first*2)
	}
}

// A PCCS mirror serves /rootcacrl as hex text; Intel's own PCS serves
// raw DER. Both must land on the same wire value, or one class of
// deployment ships a CRL the verifier reads as garbage.
func TestNormalizeDERHex_AcceptsBothRootCRLShapes(t *testing.T) {
	want := hex.EncodeToString(stubCRLDER)
	if got := normalizeDERHex([]byte(strings.ToUpper(want))); got != want {
		t.Errorf("hex text → %q", got)
	}
	if got := normalizeDERHex(stubCRLDER); got != want {
		t.Errorf("raw DER → %q", got)
	}

	// End-to-end, because the unit case above cannot show the fetcher
	// actually routes /rootcacrl through it.
	s := &stubPCCS{fmspc: platformOfCapture(t), rootCRLAsDER: true}
	f := newCollateralFetcher(s.start(t))
	c, err := f.For(context.Background(), capturedQuote(t))
	if err != nil {
		t.Fatal(err)
	}
	if c.RootCACRL != want {
		t.Errorf("a DER-serving PCS produced root_ca_crl = %q", c.RootCACRL)
	}
}

func TestNormalizePCCSBase(t *testing.T) {
	for in, want := range map[string]string{
		"https://pccs.example":                       "https://pccs.example",
		"https://pccs.example/":                      "https://pccs.example",
		"https://pccs.example/sgx/certification/v4":  "https://pccs.example",
		"https://pccs.example/tdx/certification/v4/": "https://pccs.example",
		"  https://api.trustedservices.intel.com/  ": "https://api.trustedservices.intel.com",
	} {
		if got := normalizePCCSBase(in); got != want {
			t.Errorf("normalizePCCSBase(%q) = %q, want %q", in, got, want)
		}
	}
}

// The mint must survive a PCCS outage. This is the opposite call from
// the compose-hash mismatch, which refuses — so it is worth pinning
// that the two did not converge: a third party's availability must
// never take a healthy node off the network, especially when the
// fallback is exactly the behavior every verifier had before the field
// existed.
func TestDstackProvider_RefreshMintsWithoutCollateralWhenPCCSIsDown(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)
	// A server that is started and immediately closed: a connection
	// refusal, not a hang, so the test does not wait out the timeout.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	p.usePCCS(dead.URL)

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh must not fail on an unreachable PCCS: %v", err)
	}
	if b.Collateral != nil {
		t.Error("collateral was published despite the PCCS being unreachable")
	}
	if b.CPUReport == "" || b.EventLog == "" {
		t.Error("the rest of the bundle was degraded too")
	}
}

// The budget, which nothing pinned before — and a closed server cannot
// pin it, because a refused connection returns instantly. Four
// per-request timeouts once summed to more than the caller's own
// deadline, so a blackholing mirror spent the whole of it on every
// mint, including the SYNCHRONOUS boot warm-up.
func TestCollateralFetcher_HangingPCCSIsBoundedByTheWholePhaseBudget(t *testing.T) {
	hang := make(chan struct{})
	defer close(hang)
	s := &stubPCCS{fmspc: platformOfCapture(t), hang: hang}
	f := newCollateralFetcher(s.start(t))

	start := time.Now()
	_, err := f.For(context.Background(), capturedQuote(t))
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("a hanging PCCS produced collateral")
	}
	if !errors.Is(err, errNoCollateral) {
		t.Errorf("err = %v, want errNoCollateral so the mint degrades", err)
	}
	// The phase budget, not the per-request one summed. A generous
	// margin: the assertion is "one budget bounds the phase", not a
	// stopwatch.
	if elapsed >= collateralBudget+2*time.Second {
		t.Errorf("a hanging PCCS took %v; the whole phase must be bounded by %v",
			elapsed, collateralBudget)
	}
	// And the caller's own deadline must still have room left, which is
	// the property that actually broke: 4 x collateralTimeout once
	// exceeded the 30s both callers give Refresh.
	if 4*collateralTimeout <= collateralBudget {
		t.Errorf("the per-request timeout (%v x4) no longer exceeds the phase budget (%v); "+
			"if that is intentional this test's premise is stale",
			collateralTimeout, collateralBudget)
	}
}

// A dead PCCS must cost one attempt per retry window, not one per mint.
func TestCollateralFetcher_DoesNotReprobeAFailedPlatformEveryMint(t *testing.T) {
	s := &stubPCCS{fmspc: platformOfCapture(t), pckCRLStatus: http.StatusServiceUnavailable}
	f := newCollateralFetcher(s.start(t))
	quote := capturedQuote(t)

	if _, err := f.For(context.Background(), quote); err == nil {
		t.Fatal("expected a failure")
	}
	after := s.hits.Load()
	if _, err := f.For(context.Background(), quote); err == nil {
		t.Fatal("expected a failure")
	}
	if got := s.hits.Load(); got != after {
		t.Errorf("a second mint re-probed a known-dead PCCS (%d more requests)", got-after)
	}

	// ...and it does resume, or a blip would suppress the feature for
	// the life of the process.
	f.now = func() time.Time { return time.Now().Add(collateralRetryAfter + time.Minute) }
	if _, err := f.For(context.Background(), quote); err == nil {
		t.Fatal("expected a failure")
	}
	if s.hits.Load() == after {
		t.Error("the fetcher never retried after the suppression window")
	}
}

// The cached set is handed out by pointer, and Refresher returns
// bundles by value — which makes every caller inside the TTL look like
// it holds an independent copy while aliasing one struct.
func TestCollateralFetcher_DoesNotShareItsCachedStruct(t *testing.T) {
	s := &stubPCCS{fmspc: platformOfCapture(t)}
	f := newCollateralFetcher(s.start(t))
	quote := capturedQuote(t)

	first, err := f.For(context.Background(), quote)
	if err != nil {
		t.Fatal(err)
	}
	second, err := f.For(context.Background(), quote)
	if err != nil {
		t.Fatal(err)
	}
	if first == second {
		t.Fatal("two mints share one *TEECollateral")
	}
	first.TCBInfo = "mutated"
	if second.TCBInfo == "mutated" {
		t.Error("mutating one bundle's collateral changed another's")
	}
	third, err := f.For(context.Background(), quote)
	if err != nil {
		t.Fatal(err)
	}
	if third.TCBInfo == "mutated" {
		t.Error("mutating a handed-out set poisoned the fetcher's cache")
	}

	// The pair above is miss-then-HIT, and it stays distinct even when
	// the read path hands back the cache entry itself — because the
	// write path copies. So the assertion that actually covers the read
	// path is the one between two consecutive HITS, which is every mint
	// after the first for the rest of the TTL.
	if second == third {
		t.Error("two cache hits share one *TEECollateral")
	}
	second.QEIdentity = "mutated by a later caller"
	if third.QEIdentity == "mutated by a later caller" {
		t.Error("mutating one cache hit changed another")
	}
}

// PathUnescape and QueryUnescape differ on exactly one input: a literal
// '+', which the query decoder turns into a space. Measured against
// pccs.phala.network, Intel's mirrors send '%2B', so this never fires
// there — which is why intelEscape's fixture cannot distinguish the two
// decoders, and why the comment claiming it does was wrong.
//
// A mirror is free to leave '+' alone (it is a legal path character),
// and base64 uses it heavily. Decoding it to a space corrupts the PEM
// into a chain that parses to zero certificates, so the check the
// issuer chain exists for silently stops running.
func TestCollateralFetcher_KeepsALiteralPlusInAnIssuerChain(t *testing.T) {
	s := &stubPCCS{fmspc: platformOfCapture(t), rawPlusInChain: true}
	f := newCollateralFetcher(s.start(t))

	c, err := f.For(context.Background(), capturedQuote(t))
	if err != nil {
		t.Fatalf("For: %v", err)
	}
	// The whole chain, byte for byte. Under QueryUnescape the '+' comes
	// back as a space and this is the only assertion that sees it — the
	// PEM banner carries spaces of its own, so a bare "no spaces" check
	// would fail on a correct decode.
	if c.PCKCRLIssuerChain != stubIssuerChain {
		t.Errorf("issuer chain = %q, want %q", c.PCKCRLIssuerChain, stubIssuerChain)
	}
}

// The no-redirect policy. Go's default chases ten hops, so without it a
// misconfigured or hostile mirror can serve the documents from another
// host entirely while every error message — and every log line — still
// names the endpoint we meant to contact.
func TestCollateralFetcher_DoesNotFollowRedirects(t *testing.T) {
	var elsewhere atomic.Int64
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		elsewhere.Add(1)
		_, _ = w.Write([]byte(hex.EncodeToString(stubCRLDER)))
	}))
	t.Cleanup(other.Close)

	s := &stubPCCS{fmspc: platformOfCapture(t), redirectRootCRLTo: other.URL}
	f := newCollateralFetcher(s.start(t))

	if _, err := f.For(context.Background(), capturedQuote(t)); err == nil {
		t.Fatal("published a set assembled through a redirect")
	}
	if n := elsewhere.Load(); n != 0 {
		t.Errorf("the redirect target was contacted %d times", n)
	}
}

// The cache key is (fmspc, ca) — the platform the documents describe.
// Exercised directly because For derives the key from the quote, and
// there is only one captured quote in the tree: every end-to-end cache
// test therefore uses one key, which leaves the key itself carrying no
// weight in any of them.
func TestCollateralFetcher_CacheKeyIsThePlatform(t *testing.T) {
	f := newCollateralFetcher("https://pccs.example")
	f.store("20A06F000000|platform", &inject.TEECollateral{TCBInfo: "a"})

	if c, _ := f.cached("20A06F000000|platform"); c == nil {
		t.Error("the platform that was cached did not read back")
	}
	// A node that MOVED hardware must fetch afresh rather than publish
	// documents about where it used to run.
	if c, suppressed := f.cached("00606A000000|platform"); c != nil || suppressed {
		t.Error("a different fmspc read the cached set")
	}
	// Same FMSPC, other CA — a distinct platform, and the half of the
	// key a string built from the fmspc alone would drop.
	if c, _ := f.cached("20A06F000000|processor"); c != nil {
		t.Error("a different issuing CA read the cached set")
	}

	// The negative cache is keyed too, or one dead platform suppresses
	// every other one for collateralRetryAfter.
	f.storeFailure("20A06F000000|platform")
	if _, suppressed := f.cached("00606A000000|platform"); suppressed {
		t.Error("one platform's failure suppressed another's fetch")
	}
}

// A cancellation of the CALLER's context is not evidence about the
// PCCS. Recording it would take the next collateralRetryAfter of mints
// down over an outage that never happened — and the cancellation that
// reaches here in production is a shutdown mid-refresh, i.e. exactly
// when the next process start wants a clean cache.
func TestCollateralFetcher_CallerCancellationDoesNotSuppressTheNextFetch(t *testing.T) {
	s := &stubPCCS{fmspc: platformOfCapture(t), hang: make(chan struct{})}
	f := newCollateralFetcher(s.start(t))
	quote := capturedQuote(t)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.For(ctx, quote); err == nil {
		t.Fatal("a cancelled context produced a set")
	}
	before := s.hits.Load()

	// No clock advance: an unsuppressed platform retries immediately.
	if _, err := f.For(context.Background(), quote); err == nil {
		t.Fatal("expected the hanging PCCS to fail")
	}
	if s.hits.Load() == before {
		t.Error("the cancelled attempt suppressed the next fetch")
	}
}

func TestDstackProvider_RefreshPublishesCollateral(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	s := &stubPCCS{fmspc: platformOfCapture(t)}
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)
	p.usePCCS(s.start(t))

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if b.Collateral == nil {
		t.Fatal("no collateral on the bundle")
	}
	// Every field, because the wire type treats a partial set as an
	// absent one — a bundle short one field is a check the verifier
	// cannot run, and it would reach here looking complete.
	for name, got := range map[string]string{
		"pck_crl_issuer_chain":     b.Collateral.PCKCRLIssuerChain,
		"root_ca_crl":              b.Collateral.RootCACRL,
		"pck_crl":                  b.Collateral.PCKCRL,
		"tcb_info_issuer_chain":    b.Collateral.TCBInfoIssuerChain,
		"tcb_info":                 b.Collateral.TCBInfo,
		"tcb_info_signature":       b.Collateral.TCBInfoSignature,
		"qe_identity_issuer_chain": b.Collateral.QEIdentityIssuerChain,
		"qe_identity":              b.Collateral.QEIdentity,
		"qe_identity_signature":    b.Collateral.QEIdentitySignature,
	} {
		if got == "" {
			t.Errorf("%s is empty", name)
		}
	}
}
