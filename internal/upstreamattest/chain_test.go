/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestVerifyChain_UnreachablePCSIsNotAForgedQuote is the whole reason this
// file distinguishes two errors.
//
// It runs the REAL captured quote — which parses and whose PCK chain is
// genuine — under a context that is already dead, so collateral gathering
// cannot start. The only honest verdict is "we could not check". Reporting
// it as a chain failure would, during one Intel outage, tell an operator
// their upstream's evidence is forged.
func TestVerifyChain_UnreachablePCSIsNotAForgedQuote(t *testing.T) {
	rep := loadFixture(t)
	quote, err := hex.DecodeString(strings.TrimPrefix(rep.Attestation.Evidence.Quote, "0x"))
	if err != nil {
		t.Fatalf("fixture quote is not hex: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err = verifyChain(ctx, quote)
	if err == nil {
		t.Fatal("verification passed with no reachable PCS")
	}
	if !errors.Is(err, ErrChainUnavailable) {
		t.Fatalf("an unreachable PCS was reported as a chain failure, which accuses the "+
			"upstream of forging evidence: %v", err)
	}
}

// TestVerifyChain_AMalformedQuoteIsAChainFailure is the negative control for
// the test above: with nothing to fetch, the failure must NOT be laundered
// into an availability problem.
func TestVerifyChain_AMalformedQuoteIsAChainFailure(t *testing.T) {
	err := verifyChain(context.Background(), []byte("not a quote"))
	if err == nil {
		t.Fatal("a 11-byte quote verified")
	}
	if errors.Is(err, ErrChainUnavailable) {
		t.Fatalf("a malformed quote was reported as an Intel outage: %v", err)
	}
}

func TestChainGetter(t *testing.T) {
	t.Run("a non-2xx is a fetch failure, not a verification one", func(t *testing.T) {
		// Intel answering 500 is evidence about Intel. Left unrecorded,
		// a PCS outage would surface as "the chain does not verify".
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		if _, _, err := g.Get(srv.URL); err == nil {
			t.Fatal("a 500 was accepted as collateral")
		}
		if g.err() == nil {
			t.Error("the failure was not recorded, so the caller cannot tell an outage from a refusal")
		}
		// A FAILED FETCH MUST NOT COUNT, and this used to assert 1.
		//
		// The counter feeds verifyChain's "a pass that consulted no collateral
		// is not a pass" guard, so counting attempts made that guard blind to
		// its own condition: a run where every fetch failed still reported a
		// non-zero count, and if go-tdx-guest ever treats a collateral fetch
		// failure as non-fatal, verifyChain would return a pass having read no
		// revocation or TCB data at all.
		if g.count() != 0 {
			t.Errorf("fetches = %d, want 0 — a 500 consulted no collateral, and counting it "+
				"leaves verifyChain's zero-fetch guard unable to detect the case it exists for",
				g.count())
		}
	})

	t.Run("a SUCCEEDED fetch counts", func(t *testing.T) {
		// The positive control for the subtest above. Without it, a getter
		// that never incremented would satisfy both the 0-on-failure
		// assertion and verifyChain's guard would refuse every real run.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("collateral"))
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		if _, body, err := g.Get(srv.URL); err != nil || string(body) != "collateral" {
			t.Fatalf("Get = (%q, %v), want the body and no error", body, err)
		}
		if g.count() != 1 {
			t.Errorf("fetches = %d, want 1", g.count())
		}
		if g.err() != nil {
			t.Errorf("a successful fetch recorded an error: %v", g.err())
		}
	})

	t.Run("a body past the cap is refused rather than truncated", func(t *testing.T) {
		// A short read with a nil error reaches the library as a
		// malformed document — our own cap reported as Intel serving
		// garbage.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write(make([]byte, chainMaxBody+64))
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		_, _, err := g.Get(srv.URL)
		if err == nil {
			t.Fatal("an oversized body was accepted")
		}
		if !strings.Contains(err.Error(), "more than") {
			t.Errorf("err = %v, want it to name the cap", err)
		}
	})

	t.Run("a redirect is not followed", func(t *testing.T) {
		// Following one would let an intercepted response steer the
		// fetch while every error still named Intel.
		var reached bool
		elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached = true
			_, _ = w.Write([]byte("{}"))
		}))
		defer elsewhere.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL, http.StatusFound)
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		if _, _, err := g.Get(srv.URL); err == nil {
			t.Fatal("a redirect was followed and its body accepted")
		}
		if reached {
			t.Error("the fetch was steered to a second host")
		}
	})

	t.Run("the FIRST failure is kept", func(t *testing.T) {
		// Collateral gathering aborts at the first failed Get, so the
		// first is the one that ended the attempt. A later error would
		// describe a fetch that never mattered.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Both fail, and both cleanly — a handler that panicked on
			// the second would leave this passing on a transport error
			// instead of on the precedence rule under test.
			if r.URL.Path == "/a" {
				http.Error(w, "gone", http.StatusNotFound)
				return
			}
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		_, _, _ = g.Get(srv.URL + "/a")
		_, _, _ = g.Get(srv.URL + "/b")
		if got := g.err(); got == nil || !strings.Contains(got.Error(), "/a") {
			t.Errorf("recorded error = %v, want the /a failure", got)
		}
	})

	t.Run("a 2xx returns the headers the library parses issuer chains from", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Tcb-Info-Issuer-Chain", "pem-here")
			_, _ = w.Write([]byte(`{"ok":true}`))
		}))
		defer srv.Close()

		g := &chainGetter{ctx: context.Background()}
		header, body, err := g.Get(srv.URL)
		if err != nil {
			t.Fatalf("a well-formed response was refused: %v", err)
		}
		if string(body) != `{"ok":true}` {
			t.Errorf("body = %q", body)
		}
		if got := http.Header(header).Get("Tcb-Info-Issuer-Chain"); got != "pem-here" {
			t.Errorf("issuer-chain header = %q — dropping it leaves the library with no chain to parse", got)
		}
		if g.err() != nil {
			t.Errorf("a success recorded a failure: %v", g.err())
		}
	})
}

// TestChainVerdict covers the two boundary assertions on the SUCCESS path,
// which no test reached while they were inlined in verifyChain.
//
// Every chain test feeds a malformed quote, so go-tdx-guest fails and returns
// from the error branch above these — they exist for a future in which the
// library treats a collateral fetch failure as non-fatal, i.e. for a state the
// current version cannot produce. That is exactly the kind of guard that is
// worth having and impossible to exercise in place, hence the extracted
// function.
func TestChainVerdict(t *testing.T) {
	fetchErr := errors.New("pcs: connection reset")

	for _, tc := range []struct {
		name    string
		fetches int
		err     error
		wantErr error  // sentinel it must wrap, or nil for "no error"
		wantIn  string // substring the message must carry
	}{
		{
			// The guard's whole point: the library passes a genuine quote
			// whether or not any collateral was read, so zero fetches means
			// the revocation and TCB checks did not happen.
			name: "no collateral was consulted", fetches: 0,
			wantIn: "consulted no Intel collateral",
		},
		{
			// Zero fetches AND an error: the count is checked first, because
			// "nothing was read" is the stronger statement and naming the
			// fetch error instead would suggest a retry would fix it.
			name: "no collateral, and a fetch failed", fetches: 0, err: fetchErr,
			wantIn: "consulted no Intel collateral",
		},
		{
			// ErrChainUnavailable, not a refusal: a fetch that did not happen
			// reached no verdict, and the lease keeps a verdict on that class
			// rather than revoking on a third party's outage.
			name: "the chain verified but a fetch failed", fetches: 4, err: fetchErr,
			wantErr: ErrChainUnavailable, wantIn: "at least one collateral fetch failed",
		},
		{
			// The positive control. Without it every assertion above is
			// satisfied by a function that refuses unconditionally.
			name: "collateral was read and nothing failed", fetches: 4,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := chainVerdict(tc.fetches, tc.err)
			if tc.wantIn == "" {
				if err != nil {
					t.Fatalf("a clean verification was refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("admitted an upstream on fetches=%d err=%v", tc.fetches, tc.err)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Errorf("err = %v, want it to name %q", err, tc.wantIn)
			}
			// The sentinel decides whether the lease keeps or revokes, so
			// asserting only the message would leave the consequence unpinned.
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Errorf("err does not wrap %v, so the lease will REVOKE on what is "+
					"actually an availability failure: %v", tc.wantErr, err)
			}
			if tc.wantErr == nil && errors.Is(err, ErrChainUnavailable) {
				t.Errorf("err wraps ErrChainUnavailable, so the lease will KEEP a verdict "+
					"reached on no collateral at all: %v", err)
			}
		})
	}
}
