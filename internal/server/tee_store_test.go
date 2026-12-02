/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/TxnLab/zs-node/internal/config"
)

// Under tee.dataflow=attested_passthrough the node forwards decrypted
// prompts to an upstream account the OPERATOR owns, so upstream
// retention is exactly the channel through which an operator reads
// prompts back with every attestation claim still literally true. The
// `store` override therefore stops being a default and becomes
// unconditional.
//
// This is an END-TO-END assertion on the bytes the provider receives,
// not on the helper. inject's own tests already prove ForceStoreFalse
// overrides; what can silently regress here is the WIRING — a handler
// that keeps calling DefaultStoreFalse compiles, passes every inject
// test, and ships the hole.
func TestStoreOverride_ForcedUnderAttestedPassthrough(t *testing.T) {
	cases := []struct {
		name      string
		mode      string
		dataflow  string
		body      string
		wantStore string
	}{
		{
			name:      "passthrough overrides an explicit true",
			mode:      config.TEEModeDstackTDX,
			dataflow:  config.TEEDataflowAttestedPassthrough,
			body:      `{"model":"gpt-test","store":true,"messages":[]}`,
			wantStore: "false",
		},
		{
			// The control. Without it, "always false" and "false under
			// passthrough" are the same statement and the test proves
			// nothing about the gate.
			name:      "no TEE preserves an explicit true",
			mode:      "",
			dataflow:  "",
			body:      `{"model":"gpt-test","store":true,"messages":[]}`,
			wantStore: "true",
		},
		{
			// sealed_local runs the weights in-CVM, so there is no
			// upstream account to retain anything and no reason to
			// overrule the caller.
			name:      "sealed_local preserves an explicit true",
			mode:      config.TEEModeDstackTDX,
			dataflow:  config.TEEDataflowSealedLocal,
			body:      `{"model":"gpt-test","store":true,"messages":[]}`,
			wantStore: "true",
		},
		{
			name:      "omitted store still defaults to false everywhere",
			mode:      "",
			dataflow:  "",
			body:      `{"model":"gpt-test","messages":[]}`,
			wantStore: "false",
		},
	}

	// BOTH ENDPOINTS. `store` + previous_response_id continuation is a
	// RESPONSES-API concept, so the documented cost of this feature
	// lives entirely on the path a Chat-only test does not touch — a
	// refactor that moved the override into a Chat branch would leave
	// the operator-owned upstream account retaining every prompt with
	// the whole suite green.
	endpoints := []struct {
		name string
		send func(*testing.T, *Server, string) *http.Response
	}{
		{"chat", sendChat},
		{"responses", sendResponses},
	}

	for _, ep := range endpoints {
		for _, tc := range cases {
			t.Run(ep.name+"/"+tc.name, func(t *testing.T) {
				srv, rp := newRecordingProviderServer(t)
				srv.cfg.TEE.Mode = tc.mode
				srv.cfg.TEE.Dataflow = tc.dataflow

				resp := ep.send(t, srv, tc.body)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("status = %d", resp.StatusCode)
				}
				var seen map[string]json.RawMessage
				if err := json.Unmarshal(rp.lastChat, &seen); err != nil {
					t.Fatalf("unmarshal provider body: %v", err)
				}
				got, present := seen["store"]
				if !present {
					t.Fatalf("no store field reached the provider; body=%s", rp.lastChat)
				}
				if string(got) != tc.wantStore {
					t.Errorf("store = %s, want %s; body=%s", got, tc.wantStore, rp.lastChat)
				}
			})
		}
	}
}
