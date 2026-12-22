/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
	"github.com/TxnLab/zs-node/internal/upstreamattest"
	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp/ehbptest"
)

// stubAttestor records what the provider handed it.
type stubAttestor struct {
	verifyCalls  int
	streamCalls  int
	lastModel    string
	lastResponse []byte
	lastHeader   http.Header
	refuse       error
	// notLive stands in for a revoked or expired lease.
	notLive   error
	liveCalls int
	// pinErr stands in for a body the protocol's constraint cannot be
	// written into.
	pinErr error
}

func (s *stubAttestor) RequireLive() error {
	s.liveCalls++
	return s.notLive
}

func (s *stubAttestor) VerifyResponse(_ context.Context, hdr http.Header, model string, body []byte) error {
	s.verifyCalls++
	s.lastModel, s.lastResponse, s.lastHeader = model, body, hdr
	return s.refuse
}

func (s *stubAttestor) StreamServed(_ context.Context, hdr http.Header, model string) {
	s.streamCalls++
	s.lastModel, s.lastHeader = model, hdr
}

// PinRequest is the ACI pin, so the provider tests here see the body an ACI
// node sends.
func (s *stubAttestor) PinRequest(_ string, body []byte) ([]byte, error) {
	if s.pinErr != nil {
		return nil, s.pinErr
	}
	return inject.PinACIVerified(body)
}

// A body the serving constraint cannot be written into must not leave
// unconstrained: the constraint is the guarantee, not a best-effort shaper.
func TestUpstreamAttestation_ABodyThatCannotBePinnedIsRefused(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[]}`))
	}))
	defer srv.Close()

	p, _, _, err := buildProvider(aciUpstreamConfig(srv.URL+"/v1"), discardLogger(), &upstreamAttestation{
		Attestor: &stubAttestor{pinErr: errors.New("not an object")},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.ChatCompletion(t.Context(), []byte(`{"model":"z-ai/glm-5.3","messages":[]}`))
	var refusal *llm.ProviderRefusalError
	if !errors.As(err, &refusal) {
		t.Fatalf("err = %v, want a refusal", err)
	}
	if err := p.ChatCompletionStream(t.Context(), []byte(`{"model":"z-ai/glm-5.3","messages":[],"stream":true}`),
		func([]byte) error { return nil }); !errors.As(err, &refusal) {
		t.Fatalf("stream: err = %v, want a refusal", err)
	}
	if calls != 0 {
		t.Errorf("the upstream saw %d requests the constraint was never written into", calls)
	}
}

// Every call shape a payer's turn can take carries the payer's one cache
// namespace: chat and Responses, buffered and streamed, and Responses
// translated onto chat. Dropping the context on any of them would not leak
// anything, but it would send that shape with a random secret, so it could
// never hit the cache or earn the cached-input rate.
func TestUpstreamAttestation_TinfoilPayerScopeOnEveryCallShape(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readAllLimited(r)
		bodies = append(bodies, string(b))
		if strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"id\":\"c\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"c","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer srv.Close()

	cfg := aciUpstreamConfig(srv.URL + "/v1")
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{
		Protocol:          config.TEEUpstreamProtocolTinfoilV3,
		RequireModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"},
	}
	v := &upstreamattest.Verdict{KeysetDigest: "sha256:aa", NotAfter: time.Now().Add(time.Hour), VerifiedAt: time.Now()}
	lease := upstreamattest.NewLease(noopAppraiser{}, v, time.Minute, discardLogger())
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{Attestor: upstreamattest.NewTinfoilAttestor(lease)})
	if err != nil {
		t.Fatal(err)
	}
	translated := llm.WrapWithResponsesTranslation(p, discardLogger())
	alice := llm.WithPayerScope(t.Context(), "ALICE")
	noop := func([]byte) error { return nil }
	const chat = `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}]}`
	const chatStream = `{"model":"gpt-oss-120b","messages":[{"role":"user","content":"hi"}],"stream":true}`
	const resp = `{"model":"gpt-oss-120b","input":"hi"}`
	const respStream = `{"model":"gpt-oss-120b","input":"hi","stream":true}`

	// The translated shapes' own output is not the point; what reached the
	// upstream is.
	_, _ = p.ChatCompletion(alice, []byte(chat))
	_ = p.ChatCompletionStream(alice, []byte(chatStream), noop)
	_, _ = p.Response(alice, []byte(resp))
	_ = p.ResponseStream(alice, []byte(respStream), noop)
	_, _ = translated.Response(alice, []byte(resp))
	_ = translated.ResponseStream(alice, []byte(respStream), noop)
	if len(bodies) != 6 {
		t.Fatalf("upstream saw %d requests, want 6", len(bodies))
	}
	shapes := []string{"chat", "chat stream", "responses", "responses stream", "translated responses", "translated responses stream"}
	var first string
	for i, b := range bodies {
		var sent struct {
			Secret string `json:"user_cache_secret"`
		}
		if err := json.Unmarshal([]byte(b), &sent); err != nil || len(sent.Secret) != 64 {
			t.Fatalf("%s: no cache secret in %s", shapes[i], b)
		}
		if i == 0 {
			first = sent.Secret
		} else if sent.Secret != first {
			t.Errorf("%s left the payer's cache namespace", shapes[i])
		}
	}
}

// What a payer is told: the verifier class, and a document URL it can fetch
// with its own nonce. The literal path is Tinfoil's, so it is pinned as one.
func TestUpstreamAttestation_TinfoilEvidence(t *testing.T) {
	client, err := upstreamattest.NewClient("https://inference.tinfoil.sh/v1", "k")
	if err != nil {
		t.Fatal(err)
	}
	v := &upstreamattest.Verdict{KeysetDigest: "sha256:aa", NotAfter: time.Now().Add(time.Hour), VerifiedAt: time.Now()}
	lease := upstreamattest.NewLease(noopAppraiser{}, v, time.Minute, discardLogger())
	ua := newTinfoilUpstreamAttestation(client, lease, v)
	ev := ua.Evidence("https://inference.tinfoil.sh/v1")
	if ev == nil {
		t.Fatal("no evidence on a live lease")
	}
	if ev.Protocol != "tinfoil/v3" {
		t.Errorf("protocol = %q", ev.Protocol)
	}
	if ev.ReportURL != "https://inference.tinfoil.sh/.well-known/tinfoil-attestation" {
		t.Errorf("report_url = %q", ev.ReportURL)
	}
	if ev.KeysetDigest != "sha256:aa" {
		t.Errorf("keyset_digest = %q, want the lease's verdict", ev.KeysetDigest)
	}

	// The attestor is what main hands the provider; without it nothing pins
	// the cache secret and nothing refuses on a revoked lease.
	if ua.Attestor == nil {
		t.Fatal("no attestor")
	}
	pinned, err := ua.Attestor.PinRequest("PAYER", []byte(`{"model":"gpt-oss-120b"}`))
	if err != nil || !strings.Contains(string(pinned), `"user_cache_secret"`) {
		t.Errorf("PinRequest = %s, %v: want the payer's cache secret", pinned, err)
	}
	lease.Revoke(errors.New("refresh refused the router"))
	if err := ua.Attestor.RequireLive(); err == nil {
		t.Error("the attestor does not read the lease it was built with")
	}
}

// aciUpstreamConfig is a node configured to verify an ACI/1 gateway at base.
func aciUpstreamConfig(base string) *config.Config {
	cfg := &config.Config{}
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = base
	cfg.LLM.OpenAI.APIKey = "k"
	cfg.TEE.Mode = config.TEEModeDstackTDX
	cfg.TEE.Dataflow = config.TEEDataflowAttestedPassthrough
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{
		Protocol:                 config.TEEUpstreamProtocolACI1,
		RequireUpstreamProviders: []string{"phala"},
	}
	return cfg
}

// TestUpstreamAttestation_ProviderWiring is the one test that reads the
// outbound body and the post-hoc check together.
//
// Both halves are one line from silently disappearing, and neither failure
// shows up anywhere else: a provider built without the attestor forwards
// prompts with no serving constraint pinned and no receipt checked, and the
// node goes on advertising a verified upstream. Everything else in the tree
// still passes.
func TestUpstreamAttestation_ProviderWiring(t *testing.T) {
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBody, _ = readAllLimited(r)
		w.Header().Set(upstreamattest.ReceiptHeader, "rcpt-1")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[]}`))
	}))
	defer srv.Close()

	att := &stubAttestor{}
	cfg := aciUpstreamConfig(srv.URL + "/v1")
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{
		Attestor: att,
		// The test server is plain HTTP, so there is no pin to install;
		// the transport half is covered by TestUpstreamAttestation_PinnedTransportIsUsed.
		Transport: nil,
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := p.ChatCompletion(context.Background(), []byte(`{"model":"z-ai/glm-5.3","messages":[]}`))
	if err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}

	t.Run("the serving constraint is pinned on the outbound body", func(t *testing.T) {
		var sent struct {
			Provider map[string]any `json:"provider"`
		}
		if err := json.Unmarshal(gotBody, &sent); err != nil {
			t.Fatalf("outbound body is not JSON: %v", err)
		}
		if sent.Provider["aci_verified"] != true {
			t.Errorf("provider = %v — without aci_verified the gateway falls back to its own "+
				"setting and may serve best-effort", sent.Provider)
		}
	})

	t.Run("the receipt check ran against the bytes we received", func(t *testing.T) {
		if att.verifyCalls != 1 {
			t.Fatalf("VerifyResponse called %d times, want 1", att.verifyCalls)
		}
		if string(att.lastResponse) != string(raw) {
			t.Errorf("checked %q, returned %q — the receipt must be bound to the response "+
				"the payer gets", att.lastResponse, raw)
		}
		if att.lastModel != "z-ai/glm-5.3" {
			t.Errorf("model = %q, want the requested id", att.lastModel)
		}
		if att.lastHeader.Get(upstreamattest.ReceiptHeader) != "rcpt-1" {
			t.Errorf("the response headers did not reach the verifier")
		}
	})
}

// The tinfoil/v3 twin of the test above, with the real attestor: the body
// carries the payer's cache namespace (one per payer, across both call
// shapes) and no ACI constraint, and a revoked lease refuses before the
// prompt leaves.
func TestUpstreamAttestation_TinfoilProviderWiring(t *testing.T) {
	var bodies [][]byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := readAllLimited(r)
		bodies = append(bodies, b)
		if strings.Contains(string(b), `"stream":true`) {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[]}\n\ndata: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[]}`))
	}))
	defer srv.Close()

	cfg := aciUpstreamConfig(srv.URL + "/v1")
	cfg.TEE.UpstreamAttestation = config.TEEUpstreamAttestationConfig{
		Protocol:          config.TEEUpstreamProtocolTinfoilV3,
		RequireModelRepos: []string{"tinfoilsh/confidential-gpt-oss-120b"},
	}
	v := &upstreamattest.Verdict{KeysetDigest: "sha256:aa", NotAfter: time.Now().Add(time.Hour), VerifiedAt: time.Now()}
	lease := upstreamattest.NewLease(noopAppraiser{}, v, time.Minute, discardLogger())
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{
		Attestor: upstreamattest.NewTinfoilAttestor(lease),
	})
	if err != nil {
		t.Fatal(err)
	}

	alice := llm.WithPayerScope(t.Context(), "ALICE")
	if _, err := p.ChatCompletion(alice, []byte(`{"model":"gpt-oss-120b","messages":[]}`)); err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	if err := p.ChatCompletionStream(alice, []byte(`{"model":"gpt-oss-120b","messages":[],"stream":true}`),
		func([]byte) error { return nil }); err != nil {
		t.Fatalf("stream: %v", err)
	}
	if _, err := p.ChatCompletion(llm.WithPayerScope(t.Context(), "BOB"), []byte(`{"model":"gpt-oss-120b","messages":[]}`)); err != nil {
		t.Fatalf("ChatCompletion: %v", err)
	}
	if len(bodies) != 3 {
		t.Fatalf("upstream saw %d requests, want 3", len(bodies))
	}
	var secrets []string
	for i, b := range bodies {
		var sent struct {
			Secret   string         `json:"user_cache_secret"`
			Provider map[string]any `json:"provider"`
		}
		if err := json.Unmarshal(b, &sent); err != nil {
			t.Fatalf("body %d is not JSON: %v", i, err)
		}
		if len(sent.Secret) != 64 {
			t.Errorf("body %d carries no cache secret: %s", i, b)
		}
		secrets = append(secrets, sent.Secret)
		if _, ok := sent.Provider["aci_verified"]; ok {
			t.Errorf("body %d carries the ACI constraint on a Tinfoil route", i)
		}
	}
	if secrets[0] != secrets[1] {
		t.Error("one payer's two requests got two cache namespaces")
	}
	if secrets[0] == secrets[2] {
		t.Error("two payers shared one cache namespace")
	}

	lease.Revoke(errors.New("refresh refused the router"))
	_, err = p.ChatCompletion(alice, []byte(`{"model":"gpt-oss-120b","messages":[]}`))
	var refusal *llm.ProviderRefusalError
	if !errors.As(err, &refusal) || refusal.Code != llm.UpstreamAttestationCode {
		t.Fatalf("err = %v, want the attestation refusal", err)
	}
	if len(bodies) != 3 {
		t.Error("a revoked lease still let the prompt reach the upstream")
	}
}

// TestUpstreamAttestation_StreamReportsAfterTheFact.
//
// A streamed receipt only exists once the response completes (§7.1), so the
// check cannot gate a frame. It must still RUN — the lease revocation it can
// produce is what refuses the next request — and a stream that quietly skipped
// it would leave a node advertising verification it performs on non-streaming
// traffic only, which is nearly all of it on the other side.
func TestUpstreamAttestation_StreamReportsAfterTheFact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(upstreamattest.ReceiptHeader, "rcpt-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[]}\n\ndata: [DONE]\n\n"))
	}))
	defer srv.Close()

	att := &stubAttestor{}
	cfg := aciUpstreamConfig(srv.URL + "/v1")
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{Attestor: att})
	if err != nil {
		t.Fatal(err)
	}

	err = p.ChatCompletionStream(context.Background(),
		[]byte(`{"model":"z-ai/glm-5.3","messages":[],"stream":true}`),
		func([]byte) error { return nil })
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if att.streamCalls != 1 {
		t.Fatalf("StreamServed called %d times, want 1", att.streamCalls)
	}
	if att.verifyCalls != 0 {
		t.Error("the streaming path used the refusing check, which cannot un-send delivered frames")
	}
	if att.lastHeader.Get(upstreamattest.ReceiptHeader) != "rcpt-stream" {
		t.Error("the stream's response headers did not reach the verifier")
	}
}

// TestUpstreamAttestation_AFAILEDStreamIsStillReported.
//
// The streaming check is the only enforcement the streaming path has, and
// gating it on a clean pump handed the party being checked a way to skip it:
// a gateway that kills its own stream mid-response is exactly the case the
// post-hoc receipt would contradict, and it was the one case that never ran.
// The failure here is one `err == nil &&` away and shows up nowhere else —
// TestUpstreamAttestation_StreamReportsAfterTheFact passes either way,
// because it streams cleanly.
func TestUpstreamAttestation_AFAILEDStreamIsStillReported(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set(upstreamattest.ReceiptHeader, "rcpt-broken")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("data: {\"choices\":[]}\n\n"))
	}))
	defer srv.Close()

	att := &stubAttestor{}
	cfg := aciUpstreamConfig(srv.URL + "/v1")
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{Attestor: att})
	if err != nil {
		t.Fatal(err)
	}

	// A delivery failure is the shape that reaches pumpStream as an error
	// after frames are accepted — the same window a mid-stream upstream drop
	// lands in, and reproducible without tearing down a connection.
	wantErr := errors.New("delivery failed")
	err = p.ChatCompletionStream(context.Background(),
		[]byte(`{"model":"z-ai/glm-5.3","messages":[],"stream":true}`),
		func([]byte) error { return wantErr })

	if !errors.Is(err, wantErr) {
		t.Fatalf("stream error = %v, want the delivery failure — the test asserts nothing "+
			"about a failed pump if the pump did not fail", err)
	}
	if att.streamCalls != 1 {
		t.Fatalf("StreamServed called %d times on a failed stream, want 1", att.streamCalls)
	}
	if att.lastHeader.Get(upstreamattest.ReceiptHeader) != "rcpt-broken" {
		t.Error("the failed stream's response headers did not reach the verifier")
	}
}

// TestUpstreamAttestation_ARefusalWithholdsTheBody. The upstream call
// SUCCEEDED, so the successful body is exactly what is being withheld — a
// provider that returned it alongside the error would hand the payer a
// response no verified session is known to have served.
func TestUpstreamAttestation_ARefusalWithholdsTheBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[]}`))
	}))
	defer srv.Close()

	cfg := aciUpstreamConfig(srv.URL + "/v1")
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{
		Attestor: &stubAttestor{refuse: errors.New("receipt named no session")},
	})
	if err != nil {
		t.Fatal(err)
	}

	raw, err := p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`))
	if err == nil {
		t.Fatal("a response the verifier refused was handed back")
	}
	if raw != nil {
		t.Errorf("body = %q, want nil so the handler synthesizes a clean sealed error", raw)
	}
	if !strings.Contains(err.Error(), "upstream_attestation_required") {
		t.Errorf("err = %v, want the refusal code", err)
	}
}

// TestUpstreamAttestation_ARevokedLeaseStopsEgressOnBOTHPATHS.
//
// THE STREAMING HALF IS THE POINT, and it is why this test asserts that no
// request reached the upstream rather than merely that an error came back.
//
// The two post-hoc checks are asymmetric: a revoked lease makes VerifyResponse
// refuse, so non-streaming already failed closed — but a receipt exists only
// once a response is complete, so StreamServed has nothing left to refuse and
// can only log. Without a pre-egress gate the node therefore went on serving
// every streamed request in full, indefinitely, one WARN line each, while
// publishing an appraisal it had withdrawn. Streaming is the dominant chat
// path, so that was the feature silently off.
//
// The handler counting hits is the assertion. An error return alone would pass
// on an implementation that sent the prompt, got a response, and refused
// afterwards — which is exactly the state this closes.
func TestUpstreamAttestation_ARevokedLeaseStopsEgressOnBOTHPATHS(t *testing.T) {
	var hits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","choices":[]}`))
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name string
		call func(llm.Provider) error
	}{
		{"non-streaming", func(p llm.Provider) error {
			_, err := p.ChatCompletion(context.Background(),
				[]byte(`{"model":"m","messages":[]}`))
			return err
		}},
		{"streaming", func(p llm.Provider) error {
			return p.ChatCompletionStream(context.Background(),
				[]byte(`{"model":"m","messages":[],"stream":true}`),
				func([]byte) error { return nil })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits = 0
			att := &stubAttestor{notLive: upstreamattest.ErrNoLease}
			cfg := aciUpstreamConfig(srv.URL + "/v1")
			p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{Attestor: att})
			if err != nil {
				t.Fatal(err)
			}

			err = tc.call(p)
			if err == nil {
				t.Fatal("a request was served while the lease was revoked")
			}
			if !strings.Contains(err.Error(), "upstream_attestation_required") {
				t.Errorf("err = %v, want the refusal code", err)
			}
			// THE REAL ASSERTION: the prompt never left.
			if hits != 0 {
				t.Errorf("the upstream received %d request(s) on a revoked lease — the "+
					"refusal is post-hoc, so the prompt was disclosed before it fired", hits)
			}
			if att.liveCalls == 0 {
				t.Error("RequireLive was never consulted, so nothing here depends on the " +
					"lease and this test would pass with the gate deleted")
			}
			// Positive control, inside the same subtest so it cannot drift: the
			// identical call with a live lease must reach the upstream.
			live := &stubAttestor{}
			p2, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{Attestor: live})
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.call(p2); err != nil {
				t.Fatalf("a live lease refused the same request: %v", err)
			}
			if hits == 0 {
				t.Error("the live-lease call reached no upstream either, so the assertion " +
					"above proves nothing about the lease")
			}
		})
	}
}

// TestUpstreamAttestation_PinnedTransportIsUsed.
//
// The appraisal establishes which enclave holds the attested keys; the pinned
// transport is the only thing that makes the PROMPTS travel there rather than
// wherever the web PKI vouches for. A provider built without it would verify
// receipts from an enclave it never actually talked to.
func TestUpstreamAttestation_PinnedTransportIsUsed(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"x","choices":[]}`))
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	// A transport that trusts the test CA but pins a key the server does
	// not present: if the provider uses it, the request must fail.
	wrong := srv.Client().Transport.(*http.Transport).Clone()
	wrong.TLSClientConfig.RootCAs = pool
	wrong.TLSClientConfig.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
		leaf, perr := x509.ParseCertificate(rawCerts[0])
		if perr != nil {
			return perr
		}
		sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
		if hex.EncodeToString(sum[:]) == strings.Repeat("00", 32) {
			return nil
		}
		return errors.New("pinned-key-mismatch")
	}

	cfg := aciUpstreamConfig(srv.URL + "/v1")
	p, _, _, err := buildProvider(cfg, discardLogger(), &upstreamAttestation{
		Attestor:  &stubAttestor{},
		Transport: wrong,
	})
	if err != nil {
		t.Fatal(err)
	}

	_, err = p.ChatCompletion(context.Background(), []byte(`{"model":"m","messages":[]}`))
	if err == nil {
		t.Fatal("the request succeeded, so the provider is not sending over the pinned transport")
	}
	if !strings.Contains(err.Error(), "pinned-key-mismatch") {
		t.Errorf("err = %v, want the pin's own refusal", err)
	}
}

// TestUpstreamAttestation_EvidenceTracksTheLease pins the two directions of
// the bundle field. Publishing a lease that has lapsed or been revoked would
// advertise evidence the node has stopped being able to produce, which is the
// whole failure the honesty field exists to prevent.
func TestUpstreamAttestation_EvidenceTracksTheLease(t *testing.T) {
	notAfter := time.Now().Add(time.Hour)
	v := &upstreamattest.Verdict{
		KeysetDigest: "sha256:aa",
		NotAfter:     notAfter,
		VerifiedAt:   time.Now().UTC(),
		CarveOuts:    []string{"root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"},
	}
	lease := upstreamattest.NewLease(noopAppraiser{}, v, time.Minute, discardLogger())
	ua := &upstreamAttestation{
		Protocol:  inject.UpstreamProtocolACI1,
		ReportURL: "https://inference.example/v1" + upstreamattest.PathAttestation,
		Lease:     lease,
		Verdict:   v,
	}

	got := ua.Evidence("https://inference.example/v1")
	if got == nil {
		t.Fatal("a live lease published nothing")
	}
	if got.Protocol != inject.UpstreamProtocolACI1 {
		t.Errorf("protocol = %q", got.Protocol)
	}
	if got.ReportURL != "https://inference.example/v1/aci/attestation" {
		t.Errorf("report_url = %q — a payer must be able to re-fetch with their own nonce", got.ReportURL)
	}
	if len(got.CarveOuts) != 1 {
		t.Errorf("carve_outs = %v, want the concession the appraisal made", got.CarveOuts)
	}
	// Mutating the published copy must not reach the live verdict.
	got.CarveOuts[0] = "tampered"
	if v.CarveOuts[0] == "tampered" {
		t.Error("the published slice aliases the verdict's")
	}

	lease.Revoke(errors.New("a receipt contradicted the appraisal"))
	if ua.Evidence("https://inference.example/v1") != nil {
		t.Error("a revoked lease is still being advertised")
	}

	// And nil is safe: every node that verifies no upstream takes this path.
	var none *upstreamAttestation
	if none.Evidence("x") != nil {
		t.Error("a node with no upstream verifier published something")
	}
}

// noopAppraiser never runs — these tests drive the lease directly.
// pinningAppraiser passes, pinning the client as a real appraisal does.
type pinningAppraiser struct {
	client *upstreamattest.Client
	pin    bool
}

func (a pinningAppraiser) Run(context.Context, time.Time) (*upstreamattest.Verdict, error) {
	if a.pin {
		a.client.PinSPKI("00")
	}
	return &upstreamattest.Verdict{KeysetDigest: "sha256:aa", NotAfter: time.Now().Add(time.Hour), VerifiedAt: time.Now()}, nil
}

// The boot path, past the appraisal: each protocol must come out publishing
// its own evidence (a Tinfoil node advertising aci/1 would send payers to the
// wrong verifier), and an appraisal that pinned nothing must stop boot.
func TestSetUpUpstreamAttestation_DispatchesOnProtocol(t *testing.T) {
	const base = "https://inference.tinfoil.sh/v1"
	for _, tc := range []struct {
		protocol, want string
		pin            bool
	}{
		{config.TEEUpstreamProtocolTinfoilV3, inject.UpstreamProtocolTinfoilV3, true},
		{config.TEEUpstreamProtocolACI1, inject.UpstreamProtocolACI1, true},
		{config.TEEUpstreamProtocolTinfoilV3, "", false},
	} {
		cfg := aciUpstreamConfig(base)
		cfg.TEE.UpstreamAttestation.Protocol = tc.protocol
		prev := buildUpstreamGate
		buildUpstreamGate = func(*config.Config, string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
			c, err := upstreamattest.NewClient(base, "k")
			return pinningAppraiser{client: c, pin: tc.pin}, c, err
		}
		ua, err := setUpUpstreamAttestation(t.Context(), cfg, discardLogger())
		buildUpstreamGate = prev

		if !tc.pin {
			if err == nil || !strings.Contains(err.Error(), "unpinned") {
				t.Errorf("%s with nothing pinned: err = %v, want boot refused", tc.protocol, err)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", tc.protocol, err)
		}
		if ev := ua.Evidence(base); ev == nil || ev.Protocol != tc.want {
			t.Errorf("%s: evidence %+v, want protocol %s", tc.protocol, ev, tc.want)
		}
		if ua.Transport == nil {
			t.Errorf("%s: no pinned transport handed to the provider", tc.protocol)
		}
	}
}

// gatewayAppraiser stands in for a tinfoil-gateway/v1 appraisal: one admitted
// enclave, and no pin, since the gateway is no enclave.
type gatewayAppraiser struct{ v *upstreamattest.Verdict }

func (a gatewayAppraiser) Run(context.Context, time.Time) (*upstreamattest.Verdict, error) {
	return a.v, nil
}

// Under the gateway the provider must get the sealing transport, never the
// router's pinned one (which pins nothing here) and never none, and the
// evidence must list the enclaves the digest is derived from.
func TestSetUpUpstreamAttestation_GatewaySealsRatherThanPins(t *testing.T) {
	const base = "https://inference-gateway.tinfoil.sh/v1"
	v := &upstreamattest.Verdict{
		KeysetDigest: "sha256:bb",
		Enclaves: []upstreamattest.GatewayEnclave{{
			Model: "glm-5-3", Host: "inf1.tinfoil.example", Key: ehbptest.New(t).Key,
			KeysetDigest: "sha256:" + strings.Repeat("a", 64), NotAfter: time.Now().Add(time.Hour),
		}},
		NotAfter: time.Now().Add(time.Hour), VerifiedAt: time.Now(),
	}
	cfg := aciUpstreamConfig(base)
	cfg.TEE.UpstreamAttestation.Protocol = config.TEEUpstreamProtocolTinfoilGatewayV1
	prev := buildUpstreamGate
	buildUpstreamGate = func(*config.Config, string) (upstreamattest.Appraiser, *upstreamattest.Client, error) {
		c, err := upstreamattest.NewClient(base, "k")
		return gatewayAppraiser{v}, c, err
	}
	ua, err := setUpUpstreamAttestation(t.Context(), cfg, discardLogger())
	buildUpstreamGate = prev
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ua.Transport.(*upstreamattest.GatewayTransport); !ok {
		t.Fatalf("transport = %T, want the sealing transport", ua.Transport)
	}
	if _, ok := ua.Attestor.(*upstreamattest.TinfoilGatewayAttestor); !ok {
		t.Fatalf("attestor = %T", ua.Attestor)
	}
	ev := ua.Evidence(base)
	if ev == nil || ev.Protocol != "tinfoil-gateway/v1" || ev.KeysetDigest != "sha256:bb" ||
		ev.ReportURL != "https://inference-gateway.tinfoil.sh/.well-known/tinfoil-attestation" {
		t.Fatalf("evidence = %+v", ev)
	}
	if len(ev.Enclaves) != 1 || ev.Enclaves[0] != (inject.UpstreamEnclave{Model: "glm-5-3", Host: "inf1.tinfoil.example", KeysetDigest: "sha256:" + strings.Repeat("a", 64)}) {
		t.Fatalf("enclaves = %+v", ev.Enclaves)
	}
	// The posture and the block are built apart, and the payer's rule compares
	// them: a base URL spelled two ways would keep the node off the enclave
	// level with nothing logged.
	if p := cfg.TEEPosture(); !inject.SealedToModelEnclaves(p, ua.Evidence(cfg.LLM.OpenAI.BaseURL)) {
		t.Errorf("a gateway node does not meet the enclave level: posture %+v, block %+v", p, ev)
	}
	cfg.ImageLLM.Provider = config.ImageBackendOpenAIPassthrough
	cfg.ImageLLM.OpenAI.BaseURL = "https://api.x.ai/v1"
	if inject.SealedToModelEnclaves(cfg.TEEPosture(), ev) {
		t.Error("a gateway node with a hosted image route meets the enclave level")
	}
	if _, err := ua.Attestor.PinRequest("PAYER", []byte(`{"model":"glm-5-3"}`)); err != nil {
		t.Fatalf("PinRequest for an admitted model: %v", err)
	}
	if _, err := ua.Attestor.PinRequest("PAYER", []byte(`{"model":"other"}`)); err == nil {
		t.Fatal("PinRequest passed a model no enclave serves")
	}
}

type noopAppraiser struct{}

func (noopAppraiser) Run(context.Context, time.Time) (*upstreamattest.Verdict, error) {
	return nil, errors.New("not driven in this test")
}

// readAllLimited reads a whole request body under a cap, so a runaway body
// fails the test rather than the machine.
//
// io.ReadAll over a LimitReader, not a single Read: one Read returns whatever
// happens to be buffered, which for a chunked body is one chunk. The callers
// json.Unmarshal the result and assert on a field, so an under-read would read
// as "the provider did not pin the serving constraint" — a failure attributed
// to the code under test rather than to this helper.
func readAllLimited(r *http.Request) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	return io.ReadAll(io.LimitReader(r.Body, 1<<20))
}

// TestSetUpUpstreamAttestation_TheTwoBranchesReachableWithoutAGateway.
//
// The boot gate is a ~90-line function with no executed lines: everything past
// the client construction needs a live ACI/1 gateway to appraise, and the
// captured fixture's keyset names the four real domains, so no local server can
// stand in (see TestGate_PinAndCatalog in internal/upstreamattest for the part
// that was split out to be testable). These two branches are the ones that need
// no gateway at all, and both are consequential:
//
//   - The disabled path decides whether the feature is wired. Returning a
//     non-nil here for an unconfigured node would put every node on the ACI
//     path; returning nil for a configured one turns the gate off silently,
//     which is the failure this whole package exists to prevent.
//   - The protocol boundary assertion is what makes a protocol added to config
//     without a verifier fail loudly. config's own validation refuses it first,
//     but that check is one `if` and this is the backstop behind it.
func TestSetUpUpstreamAttestation_TheTwoBranchesReachableWithoutAGateway(t *testing.T) {
	t.Run("an unconfigured node gets no attestation and no error", func(t *testing.T) {
		cfg := &config.Config{}
		ua, err := setUpUpstreamAttestation(context.Background(), cfg, discardLogger())
		if err != nil {
			t.Fatalf("a node with no upstream_attestation block failed to start: %v", err)
		}
		if ua != nil {
			t.Fatal("a node that configured no upstream verifier got one anyway, so every " +
				"node would take the ACI path")
		}
	})

	t.Run("a protocol with no verifier refuses to start", func(t *testing.T) {
		// Enabled() is "protocol is non-empty", so this is genuinely enabled
		// and genuinely unserviceable — the state config validation refuses,
		// asserted here at the layer that must not proceed regardless.
		cfg := aciUpstreamConfig("https://example.invalid/v1")
		cfg.TEE.UpstreamAttestation.Protocol = "aci/2"

		ua, err := setUpUpstreamAttestation(context.Background(), cfg, discardLogger())
		if err == nil {
			t.Fatal("a protocol with no verifier in this build was accepted, so the node " +
				"would serve while appraising nothing")
		}
		if ua != nil {
			t.Error("a failed set-up returned a usable attestation")
		}
		if !strings.Contains(err.Error(), "aci/2") {
			t.Errorf("err = %v, want it to name the unsupported protocol", err)
		}
	})
}
