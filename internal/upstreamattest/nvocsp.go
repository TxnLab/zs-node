/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
	"golang.org/x/sync/singleflight"
)

// ErrGPUCollateralUnavailable is ErrSNPCollateralUnavailable's NVIDIA twin: a
// reference manifest or a revocation status could not be had from NVIDIA, so
// no verdict on the GPU was reached. The lease and the gateway gate keep a
// standing verdict through it.
var ErrGPUCollateralUnavailable = errors.New("upstreamattest: NVIDIA attestation service unreachable")

// nvOCSPURL is NVIDIA's responder for both the device and the RIM chains. It
// is fixed rather than read from a certificate's AIA, so a certificate cannot
// choose who vouches for it.
const nvOCSPURL = "https://ocsp.ndis.nvidia.com"

// nvOCSP asks NVIDIA's responder about certificates and keeps each answer
// until its nextUpdate, so an appraisal of hundreds of GPUs asks once per
// certificate per day rather than once per refresh. A request carries no
// nonce: NVIDIA's responses are signed for a window (a day on 2026-12-14),
// and a nonce per query would defeat the cache for no gain inside it.
type nvOCSP struct {
	client *http.Client
	// url overrides nvOCSPURL (tests).
	url string
	// serve, when set, answers instead of the network (tests).
	serve func(req []byte) ([]byte, error)

	group singleflight.Group
	mu    sync.Mutex
	cache map[string]*ocsp.Response
}

// nvMaxCachedOCSP bounds the cache: three per GPU device chain, most of them
// shared, and three per RIM.
const nvMaxCachedOCSP = 8192

// check refuses a certificate NVIDIA has revoked, put on hold, or does not
// know. A responder that cannot be reached, answers with an error, or serves
// a response that does not parse or is outside its window is
// ErrGPUCollateralUnavailable. One signed by anyone but the issuer or a
// responder the issuer delegated to is a refusal.
func (o *nvOCSP) check(ctx context.Context, cert, issuer *x509.Certificate, now time.Time) error {
	key := nvOCSPKey(cert, issuer)
	o.mu.Lock()
	resp, ok := o.cache[key]
	o.mu.Unlock()
	if !ok || !nvOCSPCurrent(resp, now) {
		v, err, _ := o.group.Do(key, func() (any, error) {
			r, err := o.query(ctx, cert, issuer, now)
			if err != nil {
				return nil, err
			}
			o.mu.Lock()
			if o.cache == nil {
				o.cache = map[string]*ocsp.Response{}
			}
			if len(o.cache) >= nvMaxCachedOCSP {
				for k, c := range o.cache {
					if !nvOCSPCurrent(c, now) {
						delete(o.cache, k)
					}
				}
			}
			if len(o.cache) < nvMaxCachedOCSP {
				o.cache[key] = r
			}
			o.mu.Unlock()
			return r, nil
		})
		if err != nil {
			return err
		}
		resp = v.(*ocsp.Response)
	}
	switch resp.Status {
	case ocsp.Good:
		return nil
	case ocsp.Revoked:
		// Reason 6, certificateHold, is how NVIDIA marks pre-release
		// drivers' RIMs: not for production, so refused like a revocation.
		return fmt.Errorf("upstreamattest: NVIDIA has revoked %q (reason %d, %s)", cert.Subject.CommonName, resp.RevocationReason, resp.RevokedAt.Format(time.DateOnly))
	default:
		return fmt.Errorf("upstreamattest: NVIDIA's responder does not know %q", cert.Subject.CommonName)
	}
}

func nvOCSPKey(cert, issuer *x509.Certificate) string {
	h := sha256.Sum256(issuer.RawSubjectPublicKeyInfo)
	return string(h[:]) + cert.SerialNumber.String()
}

// nvOCSPSkew is how far ahead of our clock a response's thisUpdate may be.
// NVIDIA's responder signs each answer as it is asked (thisUpdate is the
// request's own second, 2026-12-14), so any clock behind NVIDIA's would
// otherwise read every fresh answer as not yet valid.
const nvOCSPSkew = 5 * time.Minute

func nvOCSPCurrent(r *ocsp.Response, now time.Time) bool {
	return !now.Add(nvOCSPSkew).Before(r.ThisUpdate) && !r.NextUpdate.IsZero() && now.Before(r.NextUpdate)
}

func (o *nvOCSP) query(ctx context.Context, cert, issuer *x509.Certificate, now time.Time) (*ocsp.Response, error) {
	req, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{Hash: crypto.SHA256})
	if err != nil {
		return nil, fmt.Errorf("upstreamattest: OCSP request for %q: %w", cert.Subject.CommonName, err)
	}
	der, err := o.post(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("%w: OCSP for %q: %v", ErrGPUCollateralUnavailable, cert.Subject.CommonName, err)
	}
	resp, err := ocsp.ParseResponseForCert(der, cert, issuer)
	if err != nil {
		// A response that parses but is not the issuer's is a refusal, as an
		// AMD CRL the ARK did not sign is. x/crypto says so only in its
		// ParseError's text ("bad OCSP signature", "bad signature on embedded
		// certificate"). Anything else (tryLater, an error page served as
		// 200, an answer about another certificate) reached no verdict.
		var pe ocsp.ParseError
		if errors.As(err, &pe) && strings.HasPrefix(string(pe), "bad ") && strings.Contains(string(pe), "signature") {
			return nil, fmt.Errorf("upstreamattest: OCSP response for %q is not the issuer's: %w", cert.Subject.CommonName, err)
		}
		return nil, fmt.Errorf("%w: OCSP for %q: %v", ErrGPUCollateralUnavailable, cert.Subject.CommonName, err)
	}
	// x/crypto checks a delegated responder was issued by the issuer, not
	// that the issuer delegated OCSP signing to it.
	if rc := resp.Certificate; rc != nil {
		if !slices.Contains(rc.ExtKeyUsage, x509.ExtKeyUsageOCSPSigning) {
			return nil, fmt.Errorf("upstreamattest: OCSP response for %q is signed by %q, which may not sign OCSP", cert.Subject.CommonName, rc.Subject.CommonName)
		}
		if now.Before(rc.NotBefore) || now.After(rc.NotAfter) {
			return nil, fmt.Errorf("%w: OCSP responder for %q is valid %s to %s", ErrGPUCollateralUnavailable, cert.Subject.CommonName, rc.NotBefore, rc.NotAfter)
		}
	}
	if !nvOCSPCurrent(resp, now) {
		return nil, fmt.Errorf("%w: OCSP response for %q is valid %s to %s", ErrGPUCollateralUnavailable, cert.Subject.CommonName, resp.ThisUpdate, resp.NextUpdate)
	}
	return resp, nil
}

func (o *nvOCSP) post(ctx context.Context, body []byte) ([]byte, error) {
	if o.serve != nil {
		return o.serve(body)
	}
	ctx, cancel := context.WithTimeout(ctx, chainFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cmp.Or(o.url, nvOCSPURL), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() //nolint:errcheck // body read below
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, chainMaxBody))
}
