/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestNewClient_RefusesPlaintext(t *testing.T) {
	// Not a style rule. The binding is "the TLS key in the quote is the
	// key that terminated this connection"; over http there is no key,
	// so every appraisal downstream would be theatre.
	if _, err := NewClient("http://inference.example/v1", ""); err == nil {
		t.Fatal("an http base_url was accepted")
	}
}

// pinnedClient returns a client already pinned to spki and trusting srv's
// CA, so VerifyPeerCertificate is actually reached.
func pinnedClient(t *testing.T, srv *httptest.Server, spki string) *Client {
	t.Helper()
	c, err := NewClient(srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.roots = pool
	c.unpinned = srv.Client()
	c.PinSPKI(spki)
	return c
}

// TestPinnedTransport is the channel binding: the one step that connects
// "an enclave produced this quote" to "this TLS session ends in that
// enclave". Both directions matter — a pin that rejects everything is as
// broken as one that accepts everything, and only the second is noticed in
// production.
func TestPinnedTransport(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	t.Run("the attested key is accepted", func(t *testing.T) {
		c := pinnedClient(t, srv, SPKIDigest(srv.Certificate()))
		if _, err := c.FetchModels(context.Background()); err != nil {
			t.Fatalf("the pinned key was refused: %v", err)
		}
	})

	t.Run("any other key is refused", func(t *testing.T) {
		c := pinnedClient(t, srv, strings.Repeat("00", 32))
		_, err := c.FetchModels(context.Background())
		if err == nil {
			t.Fatal("a leaf whose key the keyset does not pin was accepted")
		}
		if !errors.Is(err, ErrSPKIMismatch) {
			t.Fatalf("err = %v, want it to wrap ErrSPKIMismatch", err)
		}
		// THE CLASSIFICATION, NOT JUST THE REFUSAL. A pin failure
		// arrives as a transport error from http.Client.Do, so the
		// natural implementation files the sharpest finding this
		// package can make as a network blip — which the lease would
		// then ride out instead of revoking.
		if errors.Is(err, ErrUpstreamUnreachable) {
			t.Error("a pin failure was classified as an outage, so the lease would survive it")
		}
	})
}

// TestPinnedTransport_IsLiveNotASnapshot.
//
// The provider's http.Client is built ONCE at boot from PinnedTransport(), so a
// value-returning PinnedTransport meant a later PinSPKI rebound the verifier's
// own fetches and left the inference path on the old key. That failure is closed
// (a rotated gateway key fails the handshake) and silent in the worst way: every
// refresh passes against the new keyset, the evidence keeps publishing, tickets
// keep being issued, and each request fails with a TLS error the provider
// normalizes to provider_overloaded.
//
// The test holds ONE RoundTripper across a re-pin, which is exactly what the
// provider does.
func TestPinnedTransport_IsLiveNotASnapshot(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	// Start pinned to a key the server does not present, then re-pin to the
	// real one. A snapshot taken before the re-pin keeps refusing.
	c := pinnedClient(t, srv, strings.Repeat("00", 32))
	rt := c.PinnedTransport()
	if rt == nil {
		t.Fatal("no transport after a pin")
	}
	hc := &http.Client{Transport: rt}

	if _, err := hc.Get(srv.URL); err == nil {
		t.Fatal("the wrong pin was accepted, so this test cannot observe the re-pin")
	}

	c.PinSPKI(SPKIDigest(srv.Certificate()))

	resp, err := hc.Get(srv.URL)
	if err != nil {
		t.Fatalf("the transport held from before the re-pin still enforces the OLD key (%v). "+
			"A rotated gateway key would take the inference path down while every other "+
			"signal reported healthy.", err)
	}
	_ = resp.Body.Close()

	// And the reverse, so the transport is not merely permissive: re-pinning
	// AWAY from the live key must start refusing on the same RoundTripper.
	c.PinSPKI(strings.Repeat("11", 32))
	if _, err := hc.Get(srv.URL); err == nil {
		t.Error("the transport accepted a key the client no longer pins, so it is not " +
			"reading the current pin at all")
	}
}

// TestClient_AuthorizationIsPerEndpoint pins both halves of a split that is
// wrong in opposite ways if collapsed either direction.
//
// The public documents must go out WITHOUT a credential: they are what lets a
// payer re-run the appraisal half themselves, and a key would let the gateway
// serve us one document and them another with nothing able to notice. The
// receipt must go out WITH one: §7.6 binds a receipt to the credential that
// made the request, and an unauthenticated fetch comes back `unauthorized` —
// or, with the wrong key, `not_found`, indistinguishable from an expired id,
// so the mistake presents as every receipt having aged out.
func TestClient_AuthorizationIsPerEndpoint(t *testing.T) {
	var mu sync.Mutex
	auth := map[string]string{}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		switch {
		case strings.Contains(r.URL.Path, "/receipts/"):
			_, _ = w.Write([]byte(`{"api_version":"aci/1","receipt_id":"r1"}`))
		case strings.HasSuffix(r.URL.Path, PathAttestation):
			_, _ = w.Write([]byte(`{"api_version":"aci/1"}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL+"/v1", "secret-key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()

	if _, err := c.FetchModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchAttestation(context.Background(), strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := c.FetchReceipt(context.Background(), "r1"); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	for path, got := range auth {
		wantKey := strings.Contains(path, "/receipts/")
		if wantKey && got != "Bearer secret-key" {
			t.Errorf("%s sent %q — the receipt fetch needs the credential that made the request", path, got)
		}
		if !wantKey && got != "" {
			t.Errorf("%s sent %q — a public document must be fetchable exactly as a payer would", path, got)
		}
	}
}

// TestClient_RefusesAnOversizedBody. Reading exactly maxBody truncates
// instead, and truncation surfaces as "unexpected end of JSON input" — a
// gateway serving too much diagnosed as a gateway serving malformed JSON.
func TestClient_RefusesAnOversizedBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Repeat(" ", maxBody) + "]"))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()
	_, err = c.FetchModels(context.Background())
	if err == nil {
		t.Fatal("an oversized body was accepted")
	}
	if !strings.Contains(err.Error(), "exceeds") {
		t.Errorf("err = %v, want it to name the cap rather than a parse failure", err)
	}
}

// TestLiveSPKI_ClassifiesACertificateFailureApartFromAnOutage.
//
// LiveSPKI had no test at all, and the branch that matters here is FAIL-OPEN in
// the lease's own terms: tls.Dialer folds "could not reach the host" and "the
// host presented a certificate that does not validate" into one error, and the
// lease's unreachable() allow-list KEEPS the lease on the first. So a gateway
// presenting an invalid certificate — evidence about the peer — was filed as a
// third party's outage and the appraisal stood.
//
// Both directions are asserted in one test because the branch is only correct if
// it separates the two: an implementation that returned a bare error for
// everything would pass a cert-only assertion.
func TestLiveSPKI_ClassifiesACertificateFailureApartFromAnOutage(t *testing.T) {
	t.Run("an untrusted certificate is NOT an outage", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer srv.Close()

		// roots left nil on purpose: the server's CA is a throwaway, so the
		// system pool cannot validate it and the handshake fails on the
		// certificate rather than on reachability.
		c, err := NewClient(srv.URL+"/v1", "k")
		if err != nil {
			t.Fatal(err)
		}

		_, err = c.LiveSPKI(context.Background())
		if err == nil {
			t.Fatal("an untrusted certificate was accepted")
		}
		if errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("a certificate failure was classified as unreachable, so the lease "+
				"KEEPS a verdict against a gateway whose channel did not validate: %v", err)
		}
		if !strings.Contains(err.Error(), "certificate") {
			t.Errorf("err = %v, want it to name the certificate", err)
		}
	})

	t.Run("an unreachable host IS an outage", func(t *testing.T) {
		// The positive control, and it carries the other half of the
		// classification: without it, a branch returning a bare error for
		// every failure passes the case above while making the lease revoke
		// on every network blip.
		srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		addr := srv.URL
		srv.Close() // nothing is listening now

		c, err := NewClient(strings.Replace(addr, "127.0.0.1", "localhost", 1)+"/v1", "k")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.LiveSPKI(context.Background()); !errors.Is(err, ErrUpstreamUnreachable) {
			t.Fatalf("err = %v, want ErrUpstreamUnreachable — a closed port reached no "+
				"verdict, and revoking on it lets one outage de-route every attested node",
				err)
		}
	})
}
