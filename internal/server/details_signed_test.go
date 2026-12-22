/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// newSigningDetailsServer is node (42, 7) serving "alpha", or serving nothing
// when provider is nil, as a relay-only node.
func newSigningDetailsServer(t *testing.T, provider llm.Provider) (*Server, ed25519.PublicKey) {
	t.Helper()
	addr, pub, priv, err := ticket.GenerateAlgorandKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ks := testKeystoreFromPrivKey(t, priv)
	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID: 42, NodeID: 7, OwnerAddr: "OWNER", SigningAddr: addr, AllowPrivateRelayTargets: true,
		Models: map[string]config.ModelConfig{
			"alpha": {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}},
			"beta":  {Pricing: &config.ModelPricing{InputRate: config.Rate(0.10), OutputRate: config.Rate(0.30)}},
		},
	}}
	return NewWithOptions(cfg, quietLog(), provider, ks, Options{
		Deployment: testDeployment(t, 1), AnswerSigner: ks,
	}), pub
}

func getSigned(t *testing.T, h http.Handler, query string) ticket.SignedDetails {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details?"+query, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ?%s = %d %s", query, rec.Code, rec.Body)
	}
	var s ticket.SignedDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &s); err != nil {
		t.Fatalf("GET ?%s: %v", query, err)
	}
	return s
}

const testNonce = "00000000000000000000000000000000000000000000000000000000000000ab"

// A payer verifies against the ids and key it reads from the chain and the
// query it sent, so the signature has to cover the node's own ids and the
// query byte for byte, parameter order and escaping included.
func TestDetails_SignsTheAnswerToANonce(t *testing.T) {
	serving := &fakeProvider{discovered: map[string]llm.DiscoveredModel{"alpha": {}, "beta": {}}}
	for _, tc := range []struct {
		name     string
		provider llm.Provider
		query    string
		models   string
	}{
		{"lean", serving, "nonce=" + testNonce, "alpha,beta"},
		{"scoped to a model", serving, "nonce=" + testNonce + "&model=alpha&expand=digest", "alpha"},
		{"another order and escaping", serving, "expand=coordinates%2Cdigest&model=%61lpha&nonce=" + testNonce, "alpha"},
		{"relay-only", nil, "nonce=" + testNonce, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, pub := newSigningDetailsServer(t, tc.provider)
			dep := testDeployment(t, 1)
			got := getSigned(t, s.Handler(), tc.query)
			if err := got.VerifyFor(pub, 42, 7, dep, tc.query); err != nil {
				t.Fatalf("VerifyFor: %v", err)
			}
			if got.VerifyFor(pub, 42, 7, dep, tc.query+"&") == nil {
				t.Error("the signature does not cover the query as sent")
			}
			if got.VerifyFor(pub, 42, 8, dep, tc.query) == nil {
				t.Error("the signature does not cover the node id")
			}
			var d inject.OperatorDetails
			if err := json.Unmarshal([]byte(got.Details), &d); err != nil {
				t.Fatalf("details text: %v", err)
			}
			if d.OperatorID != 42 || d.NodeID != 7 || d.Deployment != dep.String() || d.ProtoVersion != wire.ProtoVersion {
				t.Errorf("details = %+v, want this node's document", d)
			}
			var ids []string
			for _, m := range d.Models {
				ids = append(ids, m.ID)
			}
			slices.Sort(ids)
			if strings.Join(ids, ",") != tc.models {
				t.Errorf("models = %v, want %q", ids, tc.models)
			}
		})
	}
}

// Dashboards read the document without a nonce, and get it unwrapped.
func TestDetails_WithoutANonceIsThePlainDocument(t *testing.T) {
	s, _ := newSigningDetailsServer(t, nil)
	if got := getDetails(t, s, "/v1/zs/details"); got.OperatorID != 42 || got.NodeID != 7 {
		t.Fatalf("details = %+v, want the plain document", got)
	}
}

func TestDetails_RefusesAMalformedNonce(t *testing.T) {
	s, _ := newSigningDetailsServer(t, nil)
	for _, query := range []string{
		"nonce=", "nonce", "nonce=ab", "nonce=" + testNonce + "00", "nonce=" + strings.Repeat("zz", 32),
		"nonce=" + strings.Repeat("0", 64), "nonce=" + testNonce + "&nonce=" + testNonce,
		// Queries url.Query() would answer with the offending pair dropped.
		"nonce=%zz", "%6eonce=%zz", "nonce=" + testNonce + ";model=alpha", "nonce=" + testNonce + "&model=%zz",
	} {
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details?"+query, nil))
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid_nonce") {
			t.Errorf("GET ?%s = %d %s, want 400 invalid_nonce", query, rec.Code, rec.Body)
		}
	}
}

// A node that cannot sign must say so: the plain document in place of the
// signed one would read to the payer as a relay's tampering.
func TestDetails_FailsWhenItCannotSign(t *testing.T) {
	s, _ := newSigningDetailsServer(t, nil)
	s.answerSigner = nil
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details?nonce="+testNonce, nil))
	if rec.Code != http.StatusInternalServerError || !strings.Contains(rec.Body.String(), "details_signing_failed") {
		t.Fatalf("= %d %s, want 500 details_signing_failed", rec.Code, rec.Body)
	}
}

// Through a relay the target must sign the query the payer put in the relay
// header, so the relay may not re-encode it.
func TestDetails_SignatureSurvivesARelay(t *testing.T) {
	target, pub := newSigningDetailsServer(t, nil)
	ts := httptest.NewServer(target.Handler())
	defer ts.Close()

	query := "nonce=" + testNonce + "&model=a%2Fb&expand=coordinates%2Cdigest"
	req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
	req.Header.Set(wire.RelayTargetHeader, "42")
	req.Header.Set(wire.RelayTargetNodeHeader, "7")
	req.Header.Set(wire.RelayPathHeader, "/v1/zs/details?"+query)
	req.Header.Set(wire.RelayMethodHeader, http.MethodGet)
	rec := httptest.NewRecorder()
	newRelayServer(t, fakeRelayDir{42: ts.URL}).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("relay = %d %s", rec.Code, rec.Body)
	}
	var got ticket.SignedDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if err := got.VerifyFor(pub, 42, 7, testDeployment(t, 1), query); err != nil {
		t.Fatalf("VerifyFor: %v", err)
	}
}
