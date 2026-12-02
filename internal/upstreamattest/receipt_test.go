/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
)

// Receipts are SYNTHETIC here, unlike the attestation fixture, and the reason
// is worth stating: a receipt requires an operator's API key to produce, so
// there is no capture to test against. The document SHAPE comes from Phala's
// published verification cookbook rather than from this code, and the signing
// key is ours on both sides — so what these tests establish is that our
// verification refuses every shape it should, not that the gateway produces
// this shape. The latter is the live probe's job.
const (
	testKeyID  = "dstack-kms-receipt-ed25519-v1"
	testDigest = "sha256:ef8a03c0c5e349310394c0d5865f766f8a1258f1acdb5fcb6ed2ebcd757e5f5a"
	testModel  = "z-ai/glm-5.3"
)

// testResponse is the body the fixture's response.returned hash is built
// over, so the binding is exercised rather than stubbed.
var testResponse = []byte(`{"id":"chatcmpl-1","choices":[]}`)

func responseHash(b []byte) string {
	return "sha256:" + hex.EncodeToString(sha256Sum(b))
}

// receiptFixture builds a receipt as a map (so a test can edit any member,
// including ones the struct does not model), signs it, and decodes it back
// through the real Receipt path so raw is populated exactly as it would be in
// production.
func receiptFixture(t *testing.T, priv ed25519.PrivateKey, edit func(map[string]any)) *Receipt {
	t.Helper()

	doc := map[string]any{
		"api_version":            APIVersion,
		"receipt_id":             "rcpt-5958a8a0b1fa82b145a261ef",
		"chat_id":                "req_01abc",
		"endpoint":               "/v1/chat/completions",
		"method":                 "POST",
		"model":                  testModel,
		"served_at":              1790000123,
		"key_id":                 testKeyID,
		"workload_keyset_digest": testDigest,
		"event_log": []any{
			map[string]any{"type": "request.received", "body_hash": "sha256:aa"},
			map[string]any{
				"type":       EventUpstreamVerified,
				"result":     ResultVerified,
				"required":   true,
				"model_id":   testModel,
				"session_id": "8e9a09b1a3f79e2ac57cd952d4ad6c0875f2f612bdbf4a869ce4c62377e4efaa",
			},
			map[string]any{"type": EventResponseReturned, "body_hash": responseHash(testResponse)},
		},
	}
	if edit != nil {
		edit(doc)
	}

	// Sign JCS(document WITHOUT a signature member) — the same preimage
	// receiptSigningBytes reconstructs.
	unsigned, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := attest.JCSCanonicalize(unsigned)
	if err != nil {
		t.Fatalf("canonicalize the unsigned receipt: %v", err)
	}
	doc["signature"] = hex.EncodeToString(ed25519.Sign(priv, canon))

	signed, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	var r Receipt
	if err := json.Unmarshal(signed, &r); err != nil {
		t.Fatalf("decode the signed receipt: %v", err)
	}
	return &r
}

func testVerdict(pub ed25519.PublicKey) *Verdict {
	return &Verdict{
		KeysetDigest:       testDigest,
		ReceiptSigningKeys: map[string]string{testKeyID: hex.EncodeToString(pub)},
	}
}

func TestVerifyReceipt_Valid(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(receiptFixture(t, priv, nil), testVerdict(pub), testModel, testResponse); err != nil {
		t.Fatalf("a well-formed receipt was refused: %v", err)
	}
}

// TestVerifyReceipt_BindsTheResponse is what makes a receipt about THIS
// response. Without it a gateway hands back any well-formed receipt it holds
// and every other check in the function passes.
func TestVerifyReceipt_BindsTheResponse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("a different response body is refused", func(t *testing.T) {
		err := VerifyReceipt(receiptFixture(t, priv, nil), testVerdict(pub), testModel,
			[]byte(`{"id":"chatcmpl-2","choices":[]}`))
		if err == nil {
			t.Fatal("a receipt describing another response verified")
		}
		if !strings.Contains(err.Error(), "different response") {
			t.Errorf("err = %v", err)
		}
	})

	t.Run("a receipt with no response event is refused", func(t *testing.T) {
		// §7.4 makes response.returned mandatory, so its absence is a
		// receipt that binds nothing — not a capability gap to skip.
		r := receiptFixture(t, priv, func(d map[string]any) {
			evs := d["event_log"].([]any)
			d["event_log"] = evs[:2]
		})
		if err := VerifyReceipt(r, testVerdict(pub), testModel, testResponse); err == nil {
			t.Fatal("a receipt with no response.returned event verified")
		}
	})

	t.Run("the unbound variant still runs every other check", func(t *testing.T) {
		// The weakened call site must not weaken anything else.
		if err := VerifyReceiptUnbound(receiptFixture(t, priv, nil), testVerdict(pub), testModel); err != nil {
			t.Fatalf("the unbound check refused a valid receipt: %v", err)
		}
		r := receiptFixture(t, priv, func(d map[string]any) {
			d["event_log"].([]any)[1].(map[string]any)["required"] = false
		})
		if err := VerifyReceiptUnbound(r, testVerdict(pub), testModel); err == nil {
			t.Fatal("the unbound check accepted a non-required verification")
		}
	})
}

// TestVerifyReceipt_Refusals. Every case is a receipt a gateway could serve
// that must not be accepted, and each one is a distinct way the tier's claim
// could be hollow while the crypto checks out.
func TestVerifyReceipt_Refusals(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		edit  func(map[string]any)
		want  string
		model string
	}{
		{
			// A SIGNATURE-VALID RECEIPT IS NOT A SUCCESSFUL
			// VERIFICATION. The gateway signs its record of failure
			// just as faithfully as its record of success, so
			// checking the signature and stopping accepts a
			// correctly-signed "I could not verify the upstream".
			name: "upstream verification failed",
			edit: func(d map[string]any) {
				ev := d["event_log"].([]any)[1].(map[string]any)
				ev["result"] = "failed"
				delete(ev, "session_id")
			},
			want: `result "failed"`,
		},
		{
			// required:false means the gateway would have served the
			// request even had verification failed. The result says
			// it passed this time; the flag says nothing was gating.
			name: "verification was not required",
			edit: func(d map[string]any) {
				d["event_log"].([]any)[1].(map[string]any)["required"] = false
			},
			want: "not REQUIRED",
		},
		{
			name: "no upstream.verified event at all",
			edit: func(d map[string]any) {
				d["event_log"] = []any{
					map[string]any{"type": "request.received", "body_hash": "sha256:aa"},
				}
			},
			want: "records no upstream check",
		},
		{
			name: "verified but nameless session",
			edit: func(d map[string]any) {
				delete(d["event_log"].([]any)[1].(map[string]any), "session_id")
			},
			want: "names no session",
		},
		{
			// A redeploy rotates the keyset, so a receipt under a
			// different digest is another deployment's — verifying
			// it would let a stale verdict cover fresh traffic.
			name: "signed under a different keyset",
			edit: func(d map[string]any) { d["workload_keyset_digest"] = "sha256:" + strings.Repeat("0", 64) },
			want: "we appraised",
		},
		{
			name: "key_id not in the appraised keyset",
			edit: func(d map[string]any) { d["key_id"] = "some-other-key" },
			want: "not in the appraised keyset",
		},
		{
			// The gap between "some upstream was verified" and "the
			// upstream that was verified served what we ordered".
			name:  "a different model was served",
			edit:  nil,
			model: "meta/muse-glimmer-30b",
			want:  "we asked for",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			model := tc.model
			if model == "" {
				model = testModel
			}
			err := VerifyReceipt(receiptFixture(t, priv, tc.edit), testVerdict(pub), model, testResponse)
			if err == nil {
				t.Fatal("accepted")
			}
			if !errors.Is(err, ErrReceiptUnverified) {
				t.Errorf("refusal does not wrap ErrReceiptUnverified: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// TestVerifyReceipt_RefusesAForeignSignature is the plain forgery case: the
// document is well-formed and every field agrees, but it was signed by
// somebody else.
func TestVerifyReceipt_RefusesAForeignSignature(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, otherPriv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyReceipt(receiptFixture(t, otherPriv, nil), testVerdict(pub), testModel, testResponse)
	if err == nil {
		t.Fatal("a receipt signed by another key was accepted")
	}
	if !strings.Contains(err.Error(), "ed25519 verification failed") {
		t.Errorf("err = %v", err)
	}
}

// TestVerifyReceipt_SignatureCoversUnmodelledFields.
//
// The signing preimage is reconstructed from the receipt's RAW bytes, not by
// re-marshalling the struct. A field a later ACI revision adds is therefore
// covered: edit it and the signature must break.
//
// Re-marshalling the struct would DROP such a field, so the preimage would
// still match and the edit would be invisible — and the same bug read the
// other way means every signature fails the day Phala adds a member, which
// looks like a lying gateway rather than a stale client.
func TestVerifyReceipt_SignatureCoversUnmodelledFields(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	// A member no struct in this package models, present at signing time.
	r := receiptFixture(t, priv, func(d map[string]any) {
		d["future_aci_field"] = "signed-over"
	})
	if err := VerifyReceipt(r, testVerdict(pub), testModel, testResponse); err != nil {
		t.Fatalf("a receipt carrying an unmodelled field was refused: %v", err)
	}

	// Now tamper with exactly that field, post-signature.
	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.Raw(), &m); err != nil {
		t.Fatal(err)
	}
	m["future_aci_field"] = json.RawMessage(`"tampered"`)
	edited, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var tampered Receipt
	if err := json.Unmarshal(edited, &tampered); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(&tampered, testVerdict(pub), testModel, testResponse); err == nil {
		t.Fatal("editing a field this build does not model left the signature valid — " +
			"the preimage is being rebuilt from the struct, not from the received bytes")
	}
}

// TestVerifyReceipt_RefusesAnEmptiedRatherThanRemovedSignature pins the one
// detail that is easy to get backwards.
//
// The preimage is the document with `signature` REMOVED. A verifier that
// emptied it instead would canonicalize `{"signature":""}` — a different
// document — so every honest receipt would fail. This test signs the
// emptied-member form and requires it to be REJECTED, which is what proves the
// production path removes rather than empties.
func TestVerifyReceipt_RefusesAnEmptiedRatherThanRemovedSignature(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := receiptFixture(t, priv, nil)

	var m map[string]json.RawMessage
	if err := json.Unmarshal(r.Raw(), &m); err != nil {
		t.Fatal(err)
	}
	m["signature"] = json.RawMessage(`""`)
	emptied, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	canon, err := attest.JCSCanonicalize(emptied)
	if err != nil {
		t.Fatal(err)
	}
	m["signature"] = json.RawMessage(`"` + hex.EncodeToString(ed25519.Sign(priv, canon)) + `"`)
	signed, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var wrong Receipt
	if err := json.Unmarshal(signed, &wrong); err != nil {
		t.Fatal(err)
	}
	if err := VerifyReceipt(&wrong, testVerdict(pub), testModel, testResponse); err == nil {
		t.Fatal("a receipt signed over the EMPTIED-signature form verified, so the " +
			"production preimage empties the member instead of removing it")
	}
}
