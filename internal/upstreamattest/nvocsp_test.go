/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"
)

type testCA struct {
	cert *x509.Certificate
	key  crypto.Signer
}

func newTestCert(t *testing.T, cn string, parent *testCA, tmpl x509.Certificate) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	tmpl.Subject = pkix.Name{CommonName: cn}
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore, tmpl.NotAfter = ocspNow.Add(-time.Hour), ocspNow.Add(24*time.Hour*365)
	}
	signer, parentCert := crypto.Signer(key), &tmpl
	if parent != nil {
		signer, parentCert = parent.key, parent.cert
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, parentCert, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{cert: c, key: key}
}

var ocspNow = time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)

func caTemplate() x509.Certificate {
	return x509.Certificate{IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
}

func TestNVOCSP(t *testing.T) {
	issuer := newTestCA(t)
	leaf := newTestCert(t, "BROM", issuer, x509.Certificate{})
	other := newTestCA(t)
	delegated := newTestCert(t, "responder", issuer, x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}})
	notDelegated := newTestCert(t, "not a responder", issuer, x509.Certificate{})
	notYet := newTestCert(t, "responder", issuer, x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		NotBefore:   ocspNow.Add(time.Hour), NotAfter: ocspNow.Add(24 * time.Hour * 365),
	})
	lapsed := newTestCert(t, "responder", issuer, x509.Certificate{
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning},
		NotBefore:   ocspNow.Add(-48 * time.Hour), NotAfter: ocspNow.Add(-time.Hour),
	})

	respond := func(signer *testCA, embed *x509.Certificate, edit func(*ocsp.Response)) []byte {
		tmpl := ocsp.Response{
			Status: ocsp.Good, SerialNumber: leaf.cert.SerialNumber,
			ThisUpdate: ocspNow.Add(-time.Minute), NextUpdate: ocspNow.Add(24 * time.Hour),
			Certificate: embed,
		}
		if edit != nil {
			edit(&tmpl)
		}
		der, err := ocsp.CreateResponse(issuer.cert, signer.cert, tmpl, signer.key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	for _, tc := range []struct {
		name        string
		resp        []byte
		serveErr    error
		unavailable bool
		want        string
	}{
		{"good, signed by the issuer", respond(issuer, nil, nil), nil, false, ""},
		{"good, signed by a delegated responder", respond(delegated, delegated.cert, nil), nil, false, ""},
		{"thisUpdate inside the skew", respond(issuer, nil, func(r *ocsp.Response) { r.ThisUpdate = ocspNow.Add(time.Minute) }), nil, false, ""},
		{"revoked", respond(issuer, nil, func(r *ocsp.Response) {
			r.Status, r.RevokedAt, r.RevocationReason = ocsp.Revoked, ocspNow.Add(-time.Hour), ocsp.KeyCompromise
		}), nil, false, "has revoked"},
		{"on hold", respond(issuer, nil, func(r *ocsp.Response) {
			r.Status, r.RevokedAt, r.RevocationReason = ocsp.Revoked, ocspNow.Add(-time.Hour), ocsp.CertificateHold
		}), nil, false, "reason 6"},
		{"unknown", respond(issuer, nil, func(r *ocsp.Response) { r.Status = ocsp.Unknown }), nil, false, "does not know"},
		{"signed by another CA", respond(other, nil, nil), nil, false, "not the issuer's"},
		{"signed by a certificate the issuer did not delegate to", respond(notDelegated, notDelegated.cert, nil), nil, false, "may not sign OCSP"},
		{"a responder not yet valid", respond(notYet, notYet.cert, nil), nil, true, "OCSP responder"},
		{"a responder no longer valid", respond(lapsed, lapsed.cert, nil), nil, true, "OCSP responder"},
		{"expired", respond(issuer, nil, func(r *ocsp.Response) {
			r.ThisUpdate, r.NextUpdate = ocspNow.Add(-48*time.Hour), ocspNow.Add(-time.Hour)
		}), nil, true, "is valid"},
		{"from the future", respond(issuer, nil, func(r *ocsp.Response) { r.ThisUpdate = ocspNow.Add(time.Hour) }), nil, true, "is valid"},
		{"no nextUpdate", respond(issuer, nil, func(r *ocsp.Response) { r.NextUpdate = time.Time{} }), nil, true, "is valid"},
		{"about another certificate", respond(issuer, nil, func(r *ocsp.Response) { r.SerialNumber = big.NewInt(1) }), nil, true, "no response matching"},
		{"try later", ocsp.TryLaterErrorResponse, nil, true, "try later"},
		{"an error page", []byte("<html>"), nil, true, "OCSP for"},
		{"unreachable", nil, errors.New("connection refused"), true, "connection refused"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := &nvOCSP{serve: func([]byte) ([]byte, error) { return tc.resp, tc.serveErr }}
			err := o.check(t.Context(), leaf.cert, issuer.cert, ocspNow)
			if tc.want == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) || unreachable(err) != tc.unavailable {
				t.Fatalf("err = %v (unavailable %v), want %q and unavailable %v", err, unreachable(err), tc.want, tc.unavailable)
			}
		})
	}
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	return newTestCert(t, "CA", nil, caTemplate())
}

func TestNVOCSP_KeepsAnAnswerUntilNextUpdate(t *testing.T) {
	issuer := newTestCA(t)
	leaf := newTestCert(t, "BROM", issuer, x509.Certificate{})
	status, signedAt := ocsp.Good, ocspNow
	asked := 0
	o := &nvOCSP{serve: func([]byte) ([]byte, error) {
		asked++
		tmpl := ocsp.Response{
			Status: status, SerialNumber: leaf.cert.SerialNumber, RevokedAt: ocspNow,
			ThisUpdate: signedAt, NextUpdate: signedAt.Add(time.Hour),
		}
		return ocsp.CreateResponse(issuer.cert, issuer.cert, tmpl, issuer.key)
	}}
	for _, at := range []time.Duration{0, 30 * time.Minute} {
		if err := o.check(t.Context(), leaf.cert, issuer.cert, ocspNow.Add(at)); err != nil {
			t.Fatal(err)
		}
	}
	if asked != 1 {
		t.Fatalf("asked %d times inside one window, want once", asked)
	}
	status, signedAt = ocsp.Revoked, ocspNow.Add(2*time.Hour)
	if err := o.check(t.Context(), leaf.cert, issuer.cert, signedAt); err == nil || unreachable(err) || asked != 2 {
		t.Fatalf("err = %v after %d asks; want the lapsed answer replaced, and the revocation seen", err, asked)
	}
}
