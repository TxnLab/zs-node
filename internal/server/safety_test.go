/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/llm"
)

// recordingProvider/llm satisfies llm.Provider (interface in node/internal/llm).
var _ llm.Provider = (*recordingProvider)(nil)

// recordingProvider captures the exact bytes the handler hands to the
// provider — the test observes what upstream would actually see.
type recordingProvider struct {
	lastChat []byte
	resp     []byte
}

func (p *recordingProvider) ChatCompletion(_ context.Context, req []byte) ([]byte, error) {
	p.lastChat = append([]byte(nil), req...)
	return p.resp, nil
}
func (p *recordingProvider) ChatCompletionStream(_ context.Context, req []byte, _ llm.FrameEmitter) error {
	p.lastChat = append([]byte(nil), req...)
	return nil
}
func (p *recordingProvider) Response(_ context.Context, req []byte) ([]byte, error) {
	p.lastChat = append([]byte(nil), req...)
	return p.resp, nil
}
func (p *recordingProvider) ResponseStream(_ context.Context, _ []byte, _ llm.FrameEmitter) error {
	return nil
}
func (p *recordingProvider) ListModels(_ context.Context) ([]byte, error) { return nil, nil }
func (p *recordingProvider) GetModel(_ context.Context, _ string) ([]byte, error) {
	return nil, nil
}
func (p *recordingProvider) DiscoveredModels(_ context.Context) (map[string]llm.DiscoveredModel, error) {
	return nil, nil
}

// recordingProviderAdapter wraps recordingProvider so it satisfies the
// fakeProvider-shaped interface needed by newAdmissionServer.
func newRecordingProviderServer(t *testing.T) (*Server, *recordingProvider) {
	t.Helper()
	rp := &recordingProvider{resp: []byte(`{"ok":true}`)}
	srv, _ := newAdmissionServer(t, 4, &fakeProvider{}) // placeholder for keystore wiring
	srv.provider = rp                                   // swap in the recording provider
	return srv, rp
}

// When rc.payerAddr is empty (no on-chain payment verification ran in
// these tests because escrow_app_id == 0), the provider's body must not
// carry a safety_identifier field.
func TestSafetyInjection_NoopWhenPayerEmpty(t *testing.T) {
	srv, rp := newRecordingProviderServer(t)

	resp := sendChat(t, srv, `{"model":"gpt-test","messages":[]}`)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}
	var seen map[string]json.RawMessage
	if err := json.Unmarshal(rp.lastChat, &seen); err != nil {
		t.Fatalf("unmarshal provider body: %v", err)
	}
	if _, present := seen["safety_identifier"]; present {
		t.Errorf("safety_identifier must not be set when payer is empty; body=%s", rp.lastChat)
	}
}

// TestSafetyInjection_InjectsWhenPayerSet pins the end-to-end property
// that if a body is pre-injected with safety_identifier (mirroring what
// the post-admission injection path produces when payerAddr is non-empty),
// the provider sees those bytes. Driving payerAddr through a real on-chain
// verification path is out of scope for this unit; the injection helper is
// covered by inject's own tests.
func TestSafetyInjection_InjectsWhenPayerSet(t *testing.T) {
	srv, rp := newRecordingProviderServer(t)

	// Any fixed key works here — the test only checks that a pre-injected
	// identifier round-trips through the provider, not the key derivation.
	key := []byte("safety-test-key")
	orig := []byte(`{"model":"gpt-test","messages":[]}`)
	injected, err := inject.InjectSafetyIdentifier(orig, inject.SafetyIdentifierFor(key, "PAYER-ADDR"))
	if err != nil {
		t.Fatal(err)
	}

	resp := sendChat(t, srv, string(injected))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d", resp.StatusCode)
	}

	var obj map[string]any
	_ = json.Unmarshal(rp.lastChat, &obj)
	want := inject.SafetyIdentifierFor(key, "PAYER-ADDR")
	if obj["safety_identifier"] != want {
		t.Errorf("safety_identifier = %v, want %q", obj["safety_identifier"], want)
	}
}
