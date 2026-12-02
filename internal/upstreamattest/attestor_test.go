/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// The server puts a payer on every admitted request, so the ACI pin must hold
// with one. It takes no part in the constraint: aci_verified is per request,
// not per payer.
func TestAttestor_PinRequestHoldsForEveryPayer(t *testing.T) {
	a := &Attestor{}
	for _, payer := range []string{"", "PAYERADDR"} {
		out, err := a.PinRequest(payer, []byte(`{"model":"m","messages":[]}`))
		if err != nil || !strings.Contains(string(out), `"aci_verified":true`) {
			t.Errorf("payer %q: %s, %v: want provider.aci_verified", payer, out, err)
		}
		if payer != "" && strings.Contains(string(out), payer) {
			t.Errorf("the payer reached the gateway: %s", out)
		}
	}
}

// attestorRig wires a real Attestor over a fake gateway serving one receipt.
func attestorRig(t *testing.T, r *Receipt) (*Attestor, *Lease) {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if r == nil {
			http.Error(w, "not_found", http.StatusNotFound)
			return
		}
		_, _ = w.Write(r.Raw())
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(srv.URL+"/v1", "key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()

	notAfter := time.Unix(1790000000, 0).UTC()
	v := &Verdict{
		KeysetDigest: testDigest,
		NotAfter:     notAfter,
	}
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, errors.New("not driven here") },
	}}, v, time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	return NewAttestor(c, l, quietLog()), l
}

func hdrFor(receiptID, keysetDigest string) http.Header {
	h := http.Header{}
	if receiptID != "" {
		h.Set(ReceiptHeader, receiptID)
	}
	if keysetDigest != "" {
		h.Set(KeysetDigestHeader, keysetDigest)
	}
	return h
}

func signedReceipt(t *testing.T) (*Receipt, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return receiptFixture(t, priv, nil), pub
}

// TestAttestor_RequireLive covers the PRODUCTION pre-egress gate.
//
// The provider-side test in the root package counts upstream hits and is a
// strong test — but it drives a hand-written stubAttestor, so what it pins is
// the provider's CONSUMPTION of this interface. The implementation the stub
// stands in for had no test at all, and `return nil` in its body passes the
// entire 42-package suite while turning the only check that runs before a
// prompt leaves the process into a no-op.
//
// Three cases, because the two ways a lease stops being live arrive by
// different mechanisms and a gate that consulted a revocation flag instead of
// Verdict() would pass the first two.
func TestAttestor_RequireLive(t *testing.T) {
	t.Run("a live lease permits egress", func(t *testing.T) {
		a, _ := attestorRig(t, nil)
		if err := a.RequireLive(); err != nil {
			t.Fatalf("a live appraisal refused egress: %v", err)
		}
	})

	t.Run("a REVOKED lease refuses", func(t *testing.T) {
		a, l := attestorRig(t, nil)
		l.Revoke(errors.New("a receipt contradicted the appraisal"))
		err := a.RequireLive()
		if !errors.Is(err, ErrNoLease) {
			t.Fatalf("RequireLive() = %v, want ErrNoLease — without this a revocation has "+
				"no consequence on the streaming path, which is the whole reason this "+
				"gate exists", err)
		}
		if !strings.Contains(err.Error(), "contradicted") {
			t.Errorf("the refusal drops the reason, so an operator cannot tell a revocation "+
				"from an expiry: %v", err)
		}
	})

	t.Run("an EXPIRED keyset refuses with no revocation involved", func(t *testing.T) {
		// Nothing calls Revoke here. The lease is untouched and simply past
		// its keyset's not_after, which is the case a cached bool or a
		// revocation flag would sail straight through — Verdict() re-checks
		// NotAfter on every call precisely so a wedged refresher expires the
		// lease instead of extending it.
		a, l := attestorRig(t, nil)
		v, err := l.Verdict()
		if err != nil {
			t.Fatalf("the rig did not start live: %v", err)
		}
		l.now = func() time.Time { return v.NotAfter.Add(time.Second) }

		if err := a.RequireLive(); !errors.Is(err, ErrNoLease) {
			t.Fatalf("RequireLive() = %v, want ErrNoLease for a lapsed keyset", err)
		}
	})
}

func TestAttestor_VerifyResponse(t *testing.T) {
	t.Run("a matching receipt and response verify", func(t *testing.T) {
		r, pub := signedReceipt(t)
		a, l := attestorRig(t, r)
		l.v.ReceiptSigningKeys = map[string]string{testKeyID: hex.EncodeToString(pub)}

		err := a.VerifyResponse(context.Background(), hdrFor(r.ReceiptID, testDigest), testModel, testResponse)
		if err != nil {
			t.Fatalf("a matching receipt was refused: %v", err)
		}
	})

	t.Run("a response with no receipt header is refused", func(t *testing.T) {
		// Every request this node sends carries the §5.3 constraint, and
		// §5.2 guarantees the header for such a request — so its absence
		// means the constraint did not arrive and the response may have
		// been served best-effort.
		r, _ := signedReceipt(t)
		a, _ := attestorRig(t, r)
		err := a.VerifyResponse(context.Background(), hdrFor("", testDigest), testModel, testResponse)
		if err == nil {
			t.Fatal("a response naming no receipt was accepted")
		}
		if !strings.Contains(err.Error(), ReceiptHeader) {
			t.Errorf("err = %v, want it to name the missing header", err)
		}
	})

	t.Run("a mid-lease redeploy is refused on the header alone", func(t *testing.T) {
		// §5.2 puts the serving keyset digest on every response, so a
		// value other than the leased one says this came from a
		// deployment we never appraised — refused before a receipt is
		// even fetched.
		r, _ := signedReceipt(t)
		a, _ := attestorRig(t, r)
		err := a.VerifyResponse(context.Background(),
			hdrFor(r.ReceiptID, "sha256:"+strings.Repeat("0", 64)), testModel, testResponse)
		if err == nil {
			t.Fatal("a response from an unappraised keyset was accepted")
		}
		if !strings.Contains(err.Error(), "redeployed mid-lease") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("a matching digest header is not treated as evidence", func(t *testing.T) {
		// Headers are unauthenticated hints (§5.2). A matching one must
		// not short-circuit the receipt check, or the whole per-request
		// half could be satisfied by a string the gateway chose.
		a, _ := attestorRig(t, nil) // gateway serves no receipt
		err := a.VerifyResponse(context.Background(), hdrFor("r1", testDigest), testModel, testResponse)
		if err == nil {
			t.Fatal("a matching keyset header let a response through with no receipt at all")
		}
	})

	t.Run("an unusable lease refuses before any fetch", func(t *testing.T) {
		r, _ := signedReceipt(t)
		a, l := attestorRig(t, r)
		l.Revoke(errors.New("policy refused"))
		err := a.VerifyResponse(context.Background(), hdrFor(r.ReceiptID, testDigest), testModel, testResponse)
		if !errors.Is(err, ErrNoLease) {
			t.Fatalf("err = %v, want ErrNoLease", err)
		}
	})
}

func TestAttestor_StreamServed(t *testing.T) {
	t.Run("a contradicting receipt revokes the lease", func(t *testing.T) {
		// The frames are already delivered, so revoking — which refuses
		// the NEXT request — is the only action left.
		r, pub := signedReceipt(t)
		a, l := attestorRig(t, r)
		l.v.ReceiptSigningKeys = map[string]string{testKeyID: hex.EncodeToString(pub)}

		a.StreamServed(context.Background(), hdrFor(r.ReceiptID, testDigest), "some/other-model")
		if _, err := l.Verdict(); err == nil {
			t.Fatal("a receipt for a different model left the lease live")
		}
	})

	t.Run("a good receipt leaves the lease alone", func(t *testing.T) {
		r, pub := signedReceipt(t)
		a, l := attestorRig(t, r)
		l.v.ReceiptSigningKeys = map[string]string{testKeyID: hex.EncodeToString(pub)}

		a.StreamServed(context.Background(), hdrFor(r.ReceiptID, testDigest), testModel)
		if _, err := l.Verdict(); err != nil {
			t.Fatalf("a verified stream revoked the lease: %v", err)
		}
	})

	t.Run("an unreachable receipt endpoint does NOT revoke", func(t *testing.T) {
		// It reached no verdict. Revoking here would let one bad minute
		// at the gateway stop the node serving, which is the failure the
		// lease's whole classification exists to avoid.
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "down", http.StatusServiceUnavailable)
		}))
		defer srv.Close()

		c, err := NewClient(srv.URL+"/v1", "key")
		if err != nil {
			t.Fatal(err)
		}
		c.unpinned = srv.Client()

		notAfter := time.Unix(1790000000, 0).UTC()
		l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
			func() (*Verdict, error) { return nil, errors.New("unused") },
		}}, &Verdict{KeysetDigest: testDigest, NotAfter: notAfter}, time.Minute, quietLog())
		l.now = func() time.Time { return notAfter.Add(-time.Hour) }

		NewAttestor(c, l, quietLog()).StreamServed(context.Background(), hdrFor("r1", testDigest), testModel)
		if _, err := l.Verdict(); err != nil {
			t.Fatalf("an unreachable receipt endpoint revoked the lease: %v", err)
		}
	})

	t.Run("an already-revoked lease keeps its original reason", func(t *testing.T) {
		// Re-revoking would overwrite the cause with a consequence of
		// it, and the cause is what an operator needs.
		r, _ := signedReceipt(t)
		a, l := attestorRig(t, r)
		l.Revoke(errors.New("the original reason"))

		a.StreamServed(context.Background(), hdrFor(r.ReceiptID, testDigest), testModel)
		_, err := l.Verdict()
		if err == nil || !strings.Contains(err.Error(), "the original reason") {
			t.Errorf("err = %v, want the original revocation reason", err)
		}
	})
}

// TestAttestor_ReceiptIsFetchedWithTheCredential. §7.6 binds a receipt to the
// key that made the request; without it the gateway answers not_found, which
// presents as every receipt having aged out.
func TestAttestor_ReceiptIsFetchedWithTheCredential(t *testing.T) {
	r, _ := signedReceipt(t)
	var gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		gotAuth = req.Header.Get("Authorization")
		_, _ = w.Write(r.Raw())
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL+"/v1", "operator-key")
	if err != nil {
		t.Fatal(err)
	}
	c.unpinned = srv.Client()

	notAfter := time.Unix(1790000000, 0).UTC()
	l := NewLease(&stubAppraiser{steps: []func() (*Verdict, error){
		func() (*Verdict, error) { return nil, errors.New("unused") },
	}}, &Verdict{KeysetDigest: testDigest, NotAfter: notAfter}, time.Minute, quietLog())
	l.now = func() time.Time { return notAfter.Add(-time.Hour) }

	_ = NewAttestor(c, l, quietLog()).VerifyResponse(
		context.Background(), hdrFor(r.ReceiptID, testDigest), testModel, testResponse)
	if gotAuth != "Bearer operator-key" {
		t.Errorf("receipt fetch sent %q", gotAuth)
	}
}
