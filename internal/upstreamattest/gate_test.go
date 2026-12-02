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
	"os"
	"strings"
	"sync"
	"testing"
)

// Gate.Run cannot be made to PASS offline, and that is a property rather
// than a gap: the fixture's report_data commits to the nonce it was captured
// with, so any run generating a fresh one must refuse. Exercising a pass
// would require a gateway able to sign for our nonce, which is the live
// probe's job. What is testable here is the ordering and the classification
// — both of which decide what a real failure means.
func aciTestServer(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)

	c, err := NewClient(srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	// The bootstrap client must trust the test CA; nothing else about
	// the unpinned path changes.
	c.unpinned = srv.Client()
	return c, srv
}

func TestGate_RefusesAnEmptyCatalog(t *testing.T) {
	// A verifier over zero declared models asserts nothing, and would
	// report a clean pass while gating no traffic at all.
	g := &Gate{Client: &Client{}, Policy: fixturePolicy()}
	_, err := g.Run(context.Background(), fixtureNow)
	if err == nil {
		t.Fatal("a gate with no declared models reported success")
	}
	if !strings.Contains(err.Error(), "asserts nothing") {
		t.Errorf("err = %v", err)
	}
}

// TestGate_TheCatalogIsNeverConsultedBeforeTheAppraisal.
//
// The catalog gate is what keeps prompts out of a foreign upstream, and it
// is also the cheapest check to run — so hoisting it above the appraisal is
// the obvious optimization. It would let whatever terminates TLS answer the
// one question that decides where prompts go.
func TestGate_TheCatalogIsNeverConsultedBeforeTheAppraisal(t *testing.T) {
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var paths []string
	var nonces []string

	c, _ := aciTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		if n := r.URL.Query().Get("nonce"); n != "" {
			nonces = append(nonces, n)
		}
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, PathAttestation) {
			_, _ = w.Write(raw)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"z-ai/glm-5.3","providers":["chutes"]}]}`))
	})

	g := &Gate{Client: c, Policy: fixturePolicy(), DeclaredModels: []string{"z-ai/glm-5.3"}}
	if _, err := g.Run(context.Background(), fixtureNow); err == nil {
		t.Fatal("a report bound to somebody else's nonce was accepted")
	}

	mu.Lock()
	defer mu.Unlock()
	for _, p := range paths {
		if strings.HasSuffix(p, PathModels) {
			t.Fatalf("the catalog was fetched despite a failed appraisal (requests: %v)", paths)
		}
	}
	if len(nonces) != 1 || nonces[0] == fixtureNonce {
		t.Errorf("nonces = %v — the gate must send its OWN fresh nonce, not the one "+
			"the document was captured with", nonces)
	}
}

// TestGate_AFailedRunLeavesNoNewPin.
//
// The pin has to be installed BEFORE the catalog gate, because /v1/models must
// be read through it — otherwise who-serves-what comes from whatever answers
// that hostname rather than from the appraised enclave. That ordering has a
// cost the rollback pays: without it, a refresh that appraised a NEW deployment,
// pinned it, and then failed the catalog gate left the client bound to the new
// deployment while the OLD verdict stayed live (a 5xx there classifies as
// unreachable, which keeps the lease). Old keyset digest, old carve-outs, new
// channel — with the one check that would have caught the mismatch being the one
// that got skipped.
// WHAT THIS TEST DOES NOT DO, SAID PLAINLY, because the gap is not obvious.
//
// It drives the Client's pin state by hand — it calls PinSPKI itself — so what
// it proves is that PinSPKI/PinnedSPKI/the pinned transport behave as the
// rollback needs, NOT that anything calls them in that order. Deleting either
// rollback() from the production path leaves this test green.
//
// That half is covered by TestGate_PinAndCatalog below, which runs the real
// post-appraisal code. Reaching it through Gate.Run remains impossible against
// the captured evidence, and the reason is worth keeping: report_data commits to
// the nonce (the `nonce` seam handles that), and the keyset's tls_public_keys
// name the four real gateway domains, so BindChannel refuses any local server no
// matter what it presents. Faking that would mean editing the fixture's signed
// document, which is the one thing that makes it worth having — hence the split
// at pinAndGateCatalog rather than a smarter local server.
func TestGate_ThePinRollsBackToThePreviousOne(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL+"/v1", "test-key")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c.roots = pool
	c.unpinned = srv.Client()

	real := SPKIDigest(srv.Certificate())
	c.PinSPKI(real)

	// The shape Gate.Run takes: remember the standing pin, install the new one,
	// and put the old one back when a later step fails.
	previous := c.PinnedSPKI()
	if previous != real {
		t.Fatalf("PinnedSPKI = %q, want %q — the accessor does not report the live pin, so "+
			"Gate.Run cannot roll back to anything", previous, real)
	}

	c.PinSPKI(strings.Repeat("00", 32))
	if _, err := c.FetchModels(context.Background()); !errors.Is(err, ErrSPKIMismatch) {
		t.Fatalf("a fetch through the new pin did not fail as an SPKI mismatch (%v), so the "+
			"rollback below would be restoring a pin that was never displaced", err)
	}

	c.PinSPKI(previous)
	if got := c.PinnedSPKI(); got != real {
		t.Errorf("PinnedSPKI = %q after the rollback, want %q", got, real)
	}
	// The restored pin must WORK, not merely be the right string — a rollback
	// that recorded the digest without rebuilding the transport would leave the
	// node bound to a deployment it had not admitted.
	if _, err := c.FetchModels(context.Background()); err != nil {
		t.Errorf("the restored pin refuses the server it was taken from: %v", err)
	}
}

// TestGate_EachRunSendsAFreshNonce. A reused nonce reduces the whole binding
// to "this enclave existed once" — a recording satisfies it, which is
// precisely what an operator who has since repointed the deployment would
// serve.
func TestGate_EachRunSendsAFreshNonce(t *testing.T) {
	raw, err := os.ReadFile(fixturePath)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	seen := map[string]bool{}

	c, _ := aciTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen[r.URL.Query().Get("nonce")] = true
		mu.Unlock()
		_, _ = w.Write(raw)
	})

	g := &Gate{Client: c, Policy: fixturePolicy(), DeclaredModels: []string{"z-ai/glm-5.3"}}
	_, _ = g.Run(context.Background(), fixtureNow)
	_, _ = g.Run(context.Background(), fixtureNow)

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Errorf("two runs sent %d distinct nonces, want 2", len(seen))
	}
}

// TestGate_FailureClassification pins the boundary the lease branches on. A
// 5xx is the gateway having a bad minute; everything else here is the
// gateway answering, and answering wrongly.
func TestGate_FailureClassification(t *testing.T) {
	for _, tc := range []struct {
		name            string
		handler         http.HandlerFunc
		wantUnreachable bool
	}{
		{
			name: "503 from the gateway",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "unavailable", http.StatusServiceUnavailable)
			},
			wantUnreachable: true,
		},
		{
			// It answered. It is simply no longer the thing we admitted.
			name: "404 on the attestation route",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				http.Error(w, "gone", http.StatusNotFound)
			},
		},
		{
			name: "a protocol version this build has not appraised",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(`{"api_version":"aci/2"}`))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := aciTestServer(t, tc.handler)
			g := &Gate{Client: c, Policy: fixturePolicy(), DeclaredModels: []string{"m"}}
			_, err := g.Run(context.Background(), fixtureNow)
			if err == nil {
				t.Fatal("accepted")
			}
			if got := errors.Is(err, ErrUpstreamUnreachable); got != tc.wantUnreachable {
				t.Errorf("errors.Is(err, ErrUpstreamUnreachable) = %v, want %v (err: %v)",
					got, tc.wantUnreachable, err)
			}
		})
	}
}

// TestGate_PinAndCatalog runs the real post-appraisal code — the pin, the
// catalog fetch through it, the provider gate, and both rollback call sites.
//
// Everything after the appraisal in Gate.Run was unexecuted: reaching it needs a
// signed report whose keyset names a host a test can serve on, and the capture
// names the four real gateway domains. Driving pinAndGateCatalog with a
// hand-built *Verdict gets there, because the pin and the catalog are all it
// consumes and neither comes from the signed document.
//
// The rollback is the specific regression this closes. Deleting either call left
// the whole suite green while producing the state the 20-line comment above it
// describes: a NEW pin installed alongside the OLD verdict, because the catalog
// failure classifies as unreachable and so KEEPS the lease.
func TestGate_PinAndCatalog(t *testing.T) {
	// The pin standing before the run — a previous deployment's, which this
	// process can no longer reach.
	//
	// A synthetic digest rather than a second httptest server, and the reason is
	// worth recording: httptest.NewTLSServer hands EVERY server the same
	// built-in certificate, so two servers produce the same SPKI and a rollback
	// between them is unobservable. Anything that differs from the new pin
	// exercises the branch; what it points at does not matter, because the
	// property is "the run left the standing pin alone".
	const previousDeployment = "1111111111111111111111111111111111111111111111111111111111111111"

	newGateway := func(t *testing.T, status int, body string) (*Client, string, *int) {
		t.Helper()
		var hits int
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)

		c, err := NewClient(srv.URL+"/v1", "test-key")
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(srv.Certificate())
		c.roots = pool
		c.unpinned = srv.Client()
		c.PinSPKI(previousDeployment)
		return c, SPKIDigest(srv.Certificate()), &hits
	}

	t.Run("a clean run keeps the new pin", func(t *testing.T) {
		c, newSPKI, hits := newGateway(t, 200,
			`{"data":[{"id":"z-ai/glm-5.3","providers":["phala"]}]}`)
		g := &Gate{
			Client:         c,
			Policy:         Policy{RequireUpstreamProviders: []string{"phala"}},
			DeclaredModels: []string{"z-ai/glm-5.3"},
		}

		if err := g.pinAndGateCatalog(context.Background(), &Verdict{SPKI: newSPKI}); err != nil {
			t.Fatalf("a gateway serving only allowed providers was refused: %v", err)
		}
		if got := c.PinnedSPKI(); got != newSPKI {
			t.Errorf("PinnedSPKI = %q, want the appraised deployment's %q", got, newSPKI)
		}
		// THE ORDERING. The catalog must have been read through the new pin —
		// a fetch that reached the server proves the pin was installed first,
		// since the client trusts both CAs but is pinned to one SPKI.
		if *hits != 1 {
			t.Errorf("the gateway was called %d times, want 1 — the catalog was not read "+
				"through the pin", *hits)
		}
	})

	t.Run("a catalog FETCH failure rolls the pin back", func(t *testing.T) {
		// A 5xx: the class that classifies as unreachable and therefore KEEPS
		// the old verdict, which is what makes a surviving new pin a mismatch
		// rather than merely untidy.
		c, newSPKI, _ := newGateway(t, http.StatusBadGateway, `{"error":"nope"}`)
		old := c.PinnedSPKI()
		g := &Gate{
			Client:         c,
			Policy:         Policy{RequireUpstreamProviders: []string{"phala"}},
			DeclaredModels: []string{"z-ai/glm-5.3"},
		}

		if err := g.pinAndGateCatalog(context.Background(), &Verdict{SPKI: newSPKI}); err == nil {
			t.Fatal("a 5xx catalog was accepted")
		}
		assertPinRolledBack(t, c, old, newSPKI)
	})

	t.Run("a provider-GATE failure rolls the pin back", func(t *testing.T) {
		// The second call site, and it is a distinct branch: the fetch
		// succeeded, so a rollback written only on the fetch error would leave
		// this one pinned to a deployment whose catalog we just refused.
		c, newSPKI, _ := newGateway(t, 200,
			`{"data":[{"id":"z-ai/glm-5.3","providers":["chutes"]}]}`)
		old := c.PinnedSPKI()
		g := &Gate{
			Client:         c,
			Policy:         Policy{RequireUpstreamProviders: []string{"phala"}},
			DeclaredModels: []string{"z-ai/glm-5.3"},
		}

		err := g.pinAndGateCatalog(context.Background(), &Verdict{SPKI: newSPKI})
		if err == nil {
			t.Fatal("a model routable to a non-allowed upstream was accepted")
		}
		if !strings.Contains(err.Error(), "chutes") {
			t.Errorf("err = %v, want it to name the upstream that failed the gate", err)
		}
		assertPinRolledBack(t, c, old, newSPKI)
	})

	t.Run("with no previous pin, a failure leaves none", func(t *testing.T) {
		// previous == "" is the first-boot case, where there is nothing to
		// restore. Rolling back to "" would unpin the client entirely, which
		// is a weaker state than the one the run started in.
		c, newSPKI, _ := newGateway(t, http.StatusBadGateway, `{}`)
		c.PinSPKI("")
		g := &Gate{
			Client:         c,
			Policy:         Policy{RequireUpstreamProviders: []string{"phala"}},
			DeclaredModels: []string{"z-ai/glm-5.3"},
		}

		if err := g.pinAndGateCatalog(context.Background(), &Verdict{SPKI: newSPKI}); err == nil {
			t.Fatal("a 5xx catalog was accepted")
		}
		if got := c.PinnedSPKI(); got != newSPKI {
			t.Errorf("PinnedSPKI = %q, want the failed run's own pin %q left in place — "+
				"there was no previous pin to restore", got, newSPKI)
		}
	})
}

// assertPinRolledBack checks the restored pin by USE, not just by string: a
// rollback that wrote the digest into the field without rebuilding the transport
// would leave the node bound to a deployment it never admitted, with the right
// value on display.
//
// The client's base URL is the NEW server, so "the old pin is live" shows up as
// a mismatch on a fetch — which is exactly the discriminator wanted here. If the
// transport still carried the new pin the fetch would SUCCEED, so this
// distinguishes a real rollback from a cosmetic one.
func assertPinRolledBack(t *testing.T, c *Client, old, attempted string) {
	t.Helper()
	if got := c.PinnedSPKI(); got != old {
		t.Fatalf("PinnedSPKI = %q after a failed run, want the previous %q (the run "+
			"attempted %q) — the new pin outlived the verdict that justified it, so the "+
			"OLD verdict is now live over the NEW channel", got, old, attempted)
	}
	if _, err := c.FetchModels(context.Background()); !errors.Is(err, ErrSPKIMismatch) {
		t.Errorf("a fetch after the rollback did not fail as an SPKI mismatch (%v), so the "+
			"transport is still pinned to the deployment the run failed on — the rollback "+
			"updated the field only", err)
	}
}
