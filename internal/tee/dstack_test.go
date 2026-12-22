/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/TxnLab/zerosignal/go/inject"

	"github.com/TxnLab/zs-node/internal/config"
)

// The captured quote binds THESE values — it is a real quote minted on
// a live Phala CVM, so its report_data echoes the probe's placeholder
// recipient and operator id and nothing else. Using them here is what
// makes the whole mint path testable against hardware output rather
// than against a mock that agrees with us by construction.
const (
	capturedKey        = "age1probeplaceholderrecipientvalue000000000000000000"
	capturedOperatorID = 42
)

func loadCapture(t *testing.T) (quoteHex, eventLog string) {
	t.Helper()
	q, err := os.ReadFile("testdata/ds_quote_hex.txt")
	if err != nil {
		t.Fatalf("read quote vector: %v", err)
	}
	l, err := os.ReadFile("testdata/ds_event_log.json")
	if err != nil {
		t.Fatalf("read event log vector: %v", err)
	}
	return strings.TrimSpace(string(q)), string(l)
}

// fakeAgent is a stand-in dstack guest agent on a unix socket.
type fakeAgent struct {
	quoteHex    string
	eventLog    string
	quoteStatus int
	info        string
	infoStatus  int
	versionCode int
	sawReport   string // the report_data hex the provider asked for
	// onInfo, when set, runs on each /Info request, after which the handler
	// blocks until the request's context ends: an agent that never answers.
	onInfo func()
	// echo says how faithfully the agent embeds the requested report_data.
	// The zero value is echoBoth, so a fake behaves like real hardware
	// unless a test deliberately asks for a packing failure.
	echo echoMode
}

// echoMode selects which halves of report_data the fake agent honours.
// echoBoth models correct hardware. echoAuxOnly and echoNone are the two
// failures Refresh must report with different errors.
type echoMode int

const (
	// echoBoth is what real hardware does: all 64 bytes, verbatim.
	echoBoth echoMode = iota
	// echoAuxOnly honours the aux binding but leaves the capture's own key
	// binding in the lower half. Without this mode the wrong-key case is
	// unreachable: echoBoth embeds whichever key was requested, and
	// echoNone fails earlier on the zero upper half.
	echoAuxOnly
	// echoNone ignores the payload, so the canned quote's zero upper half
	// comes back — the pre-9.9 shape, which is now a refusal.
	echoNone
	// echoKeyOnly honours the key binding and returns a non-zero upper half
	// that is not the aux binding, as an agent that hashed or re-packed it
	// would. Neither other failure mode reaches the aux comparison.
	echoKeyOnly
)

func startFakeAgent(t *testing.T, a *fakeAgent) string {
	t.Helper()
	// A short dir: unix socket paths are capped near 104 bytes on
	// darwin, and t.TempDir() under a long test name overruns it.
	dir, err := os.MkdirTemp("", "dsagent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "d.sock")

	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("listen unix %s: %v", sock, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/Version", func(w http.ResponseWriter, _ *http.Request) {
		code := a.versionCode
		if code == 0 {
			code = http.StatusOK
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"version":"0.5.9"}`))
	})
	mux.HandleFunc("/Info", func(w http.ResponseWriter, r *http.Request) {
		if a.onInfo != nil {
			a.onInfo()
			<-r.Context().Done()
			return
		}
		code := a.infoStatus
		if code == 0 {
			code = http.StatusOK
		}
		body := a.info
		if body == "" {
			body = `{"app_id":"abc","compose_hash":"6e6f3898b6c2"}`
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/GetQuote", func(w http.ResponseWriter, r *http.Request) {
		// THE FAKE MUST BE NO MORE PERMISSIVE THAN THE REAL AGENT.
		// dstack's guest agent is an axum `Json<T>` extractor: it
		// rejects a missing or wrong Content-Type with 415 and a
		// non-POST with 405. A fake that decodes regardless would let
		// every Refresh test pass against a provider that cannot talk
		// to real hardware at all.
		if r.Method != http.MethodPost {
			t.Errorf("/GetQuote called with %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("/GetQuote Content-Type = %q, want application/json", ct)
		}
		var req map[string]string
		_ = json.NewDecoder(r.Body).Decode(&req)
		a.sawReport = req["report_data"]

		code := a.quoteStatus
		if code == 0 {
			code = http.StatusOK
		}
		if code != http.StatusOK {
			w.WriteHeader(code)
			_, _ = w.Write([]byte(`{"error":"nope"}`))
			return
		}
		// THE FAKE MUST ECHO report_data INTO THE QUOTE, because real
		// hardware does: the agent hands the bytes to the CPU, which signs
		// them into REPORTDATA verbatim. A fake that returned a canned quote
		// regardless would make Refresh's own echo check unfalsifiable — it
		// would be comparing the capture's bytes against the capture's bytes
		// and passing whatever the provider sent, including nothing.
		//
		// a.echo is how a test asks for a packing failure instead.
		quoteHex := spliceReportData(t, a.quoteHex, a.sawReport, a.echo)
		resp, _ := json.Marshal(dstackQuoteResp{Quote: quoteHex, EventLog: a.eventLog})
		_, _ = w.Write(resp)
	})

	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// spliceReportData rewrites a hex quote's 64-byte REPORTDATA field with the
// hex payload the provider sent, mimicking what the CPU does. An empty or
// malformed payload is returned unchanged, so a test exercising a bad request
// still sees the canned quote.
func spliceReportData(t *testing.T, quoteHex, sentHex string, mode echoMode) string {
	t.Helper()
	if sentHex == "" || mode == echoNone {
		return quoteHex
	}
	quote, err := hex.DecodeString(strings.TrimPrefix(quoteHex, "0x"))
	if err != nil {
		return quoteHex
	}
	sent, err := hex.DecodeString(sentHex)
	if err != nil {
		return quoteHex
	}
	const off = 48 + 520 // quote header + body report_data offset
	if len(quote) < off+64 || len(sent) > 64 {
		return quoteHex
	}
	// Zero-pad to 64, exactly as the agent's pad64 does for a short payload.
	var field [64]byte
	copy(field[:], sent)
	if mode == echoAuxOnly {
		// Keep the capture's own key binding, honour the aux half.
		copy(field[:32], quote[off:off+32])
	}
	if mode == echoKeyOnly {
		for i := 32; i < 64; i++ {
			field[i] ^= 0xa5
		}
	}
	copy(quote[off:off+64], field[:])
	return hex.EncodeToString(quote)
}

func mustHApp(t *testing.T, entries []inject.ModelEntry) [32]byte {
	t.Helper()
	h, err := attest.HApp(entries)
	if err != nil {
		t.Fatalf("HApp over the test catalog: %v", err)
	}
	return h
}

func mustHPosture(t *testing.T, p *inject.TEEPosture) [32]byte {
	t.Helper()
	h, err := attest.HPosture(p)
	if err != nil {
		t.Fatalf("HPosture over the test posture: %v", err)
	}
	return h
}

func mustHUpstream(t *testing.T, u *inject.UpstreamAttestation) [32]byte {
	t.Helper()
	h, err := attest.HUpstream(u)
	if err != nil {
		t.Fatalf("HUpstream over the test block: %v", err)
	}
	return h
}

// testAux is the aux-binding input the provider tests use unless one needs a
// specific catalog.
//
// NodeID is non-zero and byte-asymmetric because it enters the preimage as
// be64, so 0 or a palindrome would hide an endianness error. The catalog is
// non-empty so the aux binding differs from the empty-catalog value.
func testAux() AuxInputs {
	return AuxInputs{
		NodeID: 0x0102030405060708,
		Models: func() []inject.ModelEntry {
			return []inject.ModelEntry{
				{ModelID: "m", Source: "hf/m", WeightsDigest: "sha256:ab12", State: inject.WeightsMeasured},
			}
		},
	}
}

func newTestProvider(t *testing.T, a *fakeAgent, key string, posture *inject.TEEPosture) *DstackProvider {
	t.Helper()
	sock := startFakeAgent(t, a)
	p := NewDstackProvider(func() string { return key }, capturedOperatorID, testAux(), 20*time.Minute, posture, "", nil)
	p.useSocket(sock)
	p.usePCCS("")
	return p
}

// A posture HPosture refuses must stop the mint. Config validation keeps such
// a URL out today; if that ever lapses, publishing anyway would ship a bundle
// every verifier refuses, with nothing in the node's log to say why.
func TestDstackProvider_RefusesToMintAnUnhashablePosture(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey,
		&inject.TEEPosture{PlaintextTerminates: inject.PlaintextNamedUpstream, UpstreamBaseURL: "https://api.x.ai/\xff"})
	if _, err := p.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "posture") {
		t.Fatalf("Refresh = %v, want a mint refusal naming the posture", err)
	}
}

// The published app_models must be the list that was hashed, not a second
// read of the catalog. The /GetQuote round trip between the two can take
// seconds, and a catalog change in that window would publish a list the
// signed half does not commit to: every verifier refuses it, and nothing in
// the node's log says why.
func TestDstackProvider_PublishesTheListItHashed(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	sock := startFakeAgent(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog})

	first := []inject.ModelEntry{{ModelID: "a", Source: "hf/a", WeightsDigest: "sha256:aa", State: inject.WeightsMeasured}}
	later := []inject.ModelEntry{{ModelID: "b", Source: "hf/b", WeightsDigest: "sha256:bb", State: inject.WeightsMeasured}}
	calls := 0
	aux := AuxInputs{NodeID: testAux().NodeID, Models: func() []inject.ModelEntry {
		calls++
		if calls == 1 {
			return first
		}
		return later
	}}
	p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, aux,
		20*time.Minute, nil, "", nil)
	p.useSocket(sock)
	p.usePCCS("")

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if len(b.AppModels) != 1 || b.AppModels[0].ModelID != "a" {
		t.Fatalf("AppModels = %+v, want the first read [a]", b.AppModels)
	}
	raw, err := base64.StdEncoding.DecodeString(b.CPUReport)
	if err != nil {
		t.Fatal(err)
	}
	halves, err := attest.SplitReportData(raw)
	if err != nil {
		t.Fatalf("SplitReportData: %v", err)
	}
	if err := halves.VerifyAux(aux.NodeID, b.AppModels, b.Posture, b.UpstreamAttestation, b.Nonce, nil); err != nil {
		t.Errorf("the published list does not verify against the signed half: %v", err)
	}
}

// TestDstackProvider_UpstreamAttestationIsReadPerMint.
//
// The supplier is a function, not a value, and that is the whole point: the
// lease behind it is re-appraised on its own cadence and can be revoked by a
// single contradicting receipt. A value captured at construction would go on
// publishing the carve-outs of a gateway that is no longer there — and the
// carve-outs are exactly the field a payer reads to know what the appraisal
// conceded.
func TestDstackProvider_UpstreamAttestationIsReadPerMint(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	sock := startFakeAgent(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog})

	calls := 0
	live := &inject.UpstreamAttestation{
		Protocol:     inject.UpstreamProtocolACI1,
		KeysetDigest: "sha256:aa",
		CarveOuts:    []string{"root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"},
	}
	p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, testAux(),
		20*time.Minute, nil, "", func() *inject.UpstreamAttestation {
			calls++
			if calls > 1 {
				// The lease was revoked between mints.
				return nil
			}
			return live
		})
	p.useSocket(sock)
	p.usePCCS("")

	first, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("first mint: %v", err)
	}
	if first.UpstreamAttestation == nil {
		t.Fatal("a live lease published no upstream_attestation")
	}
	if len(first.UpstreamAttestation.CarveOuts) != 1 {
		t.Errorf("carve_outs = %v, want the concession", first.UpstreamAttestation.CarveOuts)
	}
	// One read per mint: the lease was already gone on the second call, so a
	// block read again for publishing would be missing here, under a quote
	// that commits to one.
	want := attest.AuxBinding(testAux().NodeID, mustHApp(t, testAux().Models()), mustHPosture(t, nil), mustHUpstream(t, live), nil)
	if got := auxOf(t, first); got != want {
		t.Errorf("the quote signs aux %x, want the one over the published block %x", got, want)
	}

	second, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("second mint: %v", err)
	}
	if second.UpstreamAttestation != nil {
		t.Errorf("a revoked lease was still advertised: %+v", second.UpstreamAttestation)
	}
	want = attest.AuxBinding(testAux().NodeID, mustHApp(t, testAux().Models()), mustHPosture(t, nil), mustHUpstream(t, nil), nil)
	if got := auxOf(t, second); got != want {
		t.Errorf("the quote signs aux %x, want the one over no block %x", got, want)
	}
}

// A block HUpstream refuses must stop the mint, as an unhashable posture does.
func TestDstackProvider_RefusesToMintAnUnhashableUpstreamBlock(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)
	p.upstreamFn = func() *inject.UpstreamAttestation {
		return &inject.UpstreamAttestation{Protocol: inject.UpstreamProtocolACI1, CarveOuts: []string{"\xff"}}
	}
	if _, err := p.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "upstream attestation") {
		t.Fatalf("Refresh = %v, want a mint refusal naming the upstream attestation", err)
	}
}

// The quote signs the upstream block, so a live block that differs must
// re-mint, and a re-appraisal that only moved its timestamps must not: that
// would cost a quote every refresh_interval.
func TestDstackProvider_CatalogChangedOnTheUpstreamBlock(t *testing.T) {
	block := func(edit func(*inject.UpstreamAttestation)) *inject.UpstreamAttestation {
		u := &inject.UpstreamAttestation{
			Protocol:       inject.UpstreamProtocolTinfoilGatewayV1,
			BaseURL:        "https://gateway.example/v1",
			VerifiedAt:     time.Unix(1_700_000_000, 0),
			LeaseExpiresAt: time.Unix(1_700_007_200, 0),
			Enclaves:       []inject.UpstreamEnclave{{Model: "m", Host: "a.example", KeysetDigest: "sha256:aa"}},
		}
		if edit != nil {
			edit(u)
		}
		return u
	}
	signed := block(nil)
	for _, tc := range []struct {
		name string
		live *inject.UpstreamAttestation
		want bool
	}{
		{"the same block", block(nil), false},
		{"later timestamps", block(func(u *inject.UpstreamAttestation) {
			u.VerifiedAt, u.LeaseExpiresAt = u.VerifiedAt.Add(time.Hour), u.LeaseExpiresAt.Add(time.Hour)
		}), false},
		{"the lease ended", nil, true},
		{"another enclave", block(func(u *inject.UpstreamAttestation) {
			u.Enclaves = append(u.Enclaves, inject.UpstreamEnclave{Model: "m", Host: "b.example", KeysetDigest: "sha256:bb"})
		}), true},
		{"a concession used", block(func(u *inject.UpstreamAttestation) { u.CarveOuts = []string{"x"} }), true},
		{"unhashable", block(func(u *inject.UpstreamAttestation) { u.Protocol = "\xff" }), true},
	} {
		p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, testAux(),
			20*time.Minute, nil, "", func() *inject.UpstreamAttestation { return tc.live })
		if got := p.CatalogChanged(inject.TEEEvidenceBundle{AppModels: testAux().Models(), UpstreamAttestation: signed}); got != tc.want {
			t.Errorf("%s: CatalogChanged = %v, want %v", tc.name, got, tc.want)
		}
	}
	p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, testAux(),
		20*time.Minute, nil, "", func() *inject.UpstreamAttestation { return signed })
	if !p.CatalogChanged(inject.TEEEvidenceBundle{AppModels: testAux().Models()}) {
		t.Error("a lease that came back after a mint without one was not reported")
	}
}

// TestDstackProvider_NoUpstreamSupplierIsTheOrdinaryCase — every node that
// verifies no upstream passes nil, and that must not be a panic or an empty
// object on the wire (an empty object would read as "verified, conceding
// nothing").
func TestDstackProvider_NoUpstreamSupplierIsTheOrdinaryCase(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	if b.UpstreamAttestation != nil {
		t.Errorf("upstream_attestation = %+v, want absent", b.UpstreamAttestation)
	}
}

func TestDstackProvider_RefreshAgainstRealCapture(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	agent := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}
	posture := &inject.TEEPosture{
		PlaintextTerminates: inject.PlaintextNamedUpstream,
		UpstreamBaseURL:     "https://api.x.ai/v1",
		ZeroRetention:       true,
	}
	p := newTestProvider(t, agent, capturedKey, posture)

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}

	if b.Mode != config.TEEModeDstackTDX {
		t.Errorf("mode = %q", b.Mode)
	}
	// The agent must have been asked to bind ALL 64 BYTES — our key
	// binding in the lower half and the aux binding in the upper. Asserted
	// as the full concatenation rather than a length check, because the
	// pre-9.9 bug this replaces was sending 32 and letting the agent
	// zero-pad: a length assertion alone would pass on a node that sent 64
	// bytes of anything.
	// The posture enters the upper half too. This provider was built with a
	// non-nil posture, so a mint that hashed nil (or skipped H_posture) would
	// fail here rather than pass on the catalog alone.
	aux := attest.AuxBinding(testAux().NodeID, mustHApp(t, testAux().Models()), mustHPosture(t, posture), mustHUpstream(t, nil), nil)
	wantHex := hex.EncodeToString(ReportData(capturedKey, capturedOperatorID)) +
		hex.EncodeToString(aux[:])
	if agent.sawReport != wantHex {
		t.Errorf("asked the agent to bind %q, want %q", agent.sawReport, wantHex)
	}
	// Nobody sent a challenge, so the bundle must not claim to answer one.
	if b.Nonce != "" {
		t.Errorf("unchallenged bundle carries nonce %q", b.Nonce)
	}
	// CPUReport is base64 of the RAW quote, not of the hex string. The
	// two are both plausible and only one is decodable by a verifier.
	raw, err := base64.StdEncoding.DecodeString(b.CPUReport)
	if err != nil {
		t.Fatalf("cpu_report is not base64: %v", err)
	}
	// The fake embeds the requested field, as hardware does, so this is the
	// capture with report_data rewritten — not byte-identical to quoteHex.
	// What must hold is that the carried quote's field is the one we asked
	// for, which is the property a verifier depends on.
	halves, err := attest.SplitReportData(raw)
	if err != nil {
		t.Fatalf("cpu_report's report_data does not split: %v", err)
	}
	if got := hex.EncodeToString(halves.KeyBinding[:]) + hex.EncodeToString(halves.AuxBinding[:]); got != wantHex {
		t.Errorf("cpu_report carries report_data %q, want %q", got, wantHex)
	}
	if b.EventLog != eventLog {
		t.Error("event_log was not carried through verbatim")
	}
	if b.NodePubkey != capturedKey {
		t.Errorf("node_pubkey = %q", b.NodePubkey)
	}
	if b.ReportData != ReportDataB64(capturedKey, capturedOperatorID) {
		t.Errorf("report_data = %q", b.ReportData)
	}
	// The bundle's own operator id, which every other assertion here
	// skipped. Dropping it leaves a bundle whose report_data binds 42
	// while the bundle says 0 — internally inconsistent, and rejected
	// by every verifier's `bundle.OperatorID != op.ID` check.
	if b.OperatorID != capturedOperatorID {
		t.Errorf("operator_id = %d, want %d", b.OperatorID, capturedOperatorID)
	}
	if b.Posture == nil || *b.Posture != *posture {
		t.Errorf("posture = %+v, want %+v", b.Posture, posture)
	}
	// The published posture is the one the quote commits to, and a relay
	// that rewrites the upstream (the lookalike attack's last step, against
	// an honest node) or strips the block no longer verifies.
	if err := halves.VerifyAux(testAux().NodeID, b.AppModels, b.Posture, b.UpstreamAttestation, b.Nonce, nil); err != nil {
		t.Errorf("the published posture does not verify against the signed half: %v", err)
	}
	rewritten := *b.Posture
	rewritten.UpstreamBaseURL = "https://api.x.ai.attacker.example/v1"
	if err := halves.VerifyAux(testAux().NodeID, b.AppModels, &rewritten, b.UpstreamAttestation, b.Nonce, nil); !errors.Is(err, attest.ErrAuxBindingMismatch) {
		t.Errorf("a rewritten upstream verified: got %v, want ErrAuxBindingMismatch", err)
	}
	if err := halves.VerifyAux(testAux().NodeID, b.AppModels, nil, b.UpstreamAttestation, b.Nonce, nil); !errors.Is(err, attest.ErrAuxBindingMismatch) {
		t.Errorf("a stripped posture verified: got %v, want ErrAuxBindingMismatch", err)
	}
	if b.RefreshSeconds != 1200 {
		t.Errorf("refresh_seconds = %d, want 1200", b.RefreshSeconds)
	}
	if b.Stub {
		t.Error("a real bundle set Stub")
	}
	// A CPU-only mode has no GPU evidence, and an empty string here
	// would serialize as an absent key — which is what a verifier's
	// "is there GPU evidence" presence test reads.
	if b.GPUEAT != "" {
		t.Errorf("gpu_eat = %q on a CPU-only mode", b.GPUEAT)
	}
	if b.GeneratedAt.IsZero() {
		t.Error("generated_at is zero; the proxy's staleness gate reads it")
	}
	// BoundKey is what Refresher.LoadCached and rebindNeeded branch on,
	// both treating "" as a distinguished value — a stubbed-out BoundKey
	// discards the evidence cache on every restart and stops rotation
	// re-mints from ever firing.
	if p.BoundKey() != capturedKey {
		t.Errorf("BoundKey() = %q, want %q", p.BoundKey(), capturedKey)
	}
}

// TestDstackProvider_BootSequenceAttestsEmptyThenReal pins that the provider
// reads Models on every mint. main.go builds the provider before the Server,
// so the first mint sees no catalog. An empty catalog and then a real one
// must produce different aux bindings, neither of them 32 zero bytes. The
// main.go wiring that triggers the second mint is pinned separately
// (TestTEECatalogWiring in the main package).
func TestDstackProvider_BootSequenceAttestsEmptyThenReal(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	// Nil until the Server exists, exactly as the closure in main.go behaves
	// while attestedCatalog holds no pointer.
	var catalog []inject.ModelEntry
	aux := AuxInputs{
		NodeID: testAux().NodeID,
		Models: func() []inject.ModelEntry { return catalog },
	}

	sock := startFakeAgent(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog})
	p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, aux,
		20*time.Minute, nil, "", nil)
	p.useSocket(sock)
	p.usePCCS("")

	pending, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("the pending mint failed; a node loading weights must still publish evidence: %v", err)
	}
	if len(pending.AppModels) != 0 {
		t.Errorf("pending bundle published %d models, want none", len(pending.AppModels))
	}
	pendingAux := auxOf(t, pending)
	if want := attest.AuxBinding(aux.NodeID, attest.HAppPending(), mustHPosture(t, nil), mustHUpstream(t, nil), nil); pendingAux != want {
		t.Errorf("pending aux binding = %x, want the empty-catalog value %x", pendingAux, want)
	}

	// The Server lands. main.go stores the pointer and triggers a re-mint.
	catalog = []inject.ModelEntry{
		{ModelID: "m", Source: "hf/m", WeightsDigest: "sha256:ab12", State: inject.WeightsMeasured},
	}
	live, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("the re-mint failed: %v", err)
	}
	if len(live.AppModels) != len(catalog) || live.AppModels[0].ModelID != "m" {
		t.Errorf("re-minted bundle published %+v, want the real catalog", live.AppModels)
	}
	liveAux := auxOf(t, live)
	if want := attest.AuxBinding(aux.NodeID, mustHApp(t, catalog), mustHPosture(t, nil), mustHUpstream(t, nil), nil); liveAux != want {
		t.Errorf("re-minted aux binding = %x, want %x", liveAux, want)
	}

	if pendingAux == liveAux {
		t.Fatal("the pending and real aux bindings are identical, so this sequence asserts nothing " +
			"and a dropped re-mint would be invisible")
	}
	var zero [32]byte
	if pendingAux == zero || liveAux == zero {
		t.Error("an aux binding is 32 zero bytes — that is the pre-9.9 shape every verifier refuses, " +
			"so the node would be unroutable rather than reporting an empty catalog")
	}
}

// A hung /Info and a caller who hangs up both end in a done context, and they
// must not be handled alike. The refresher's deadline expiring on a wedged
// agent is the degrade case: publish the quote without the compose preimage.
// A cancelled challenged mint is the caller leaving: return the cancellation,
// so no WARN is logged for a bundle nobody will read.
func TestDstackProvider_InfoDeadlineDegradesButCancelAborts(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	t.Run("deadline publishes without the preimage", func(t *testing.T) {
		a := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, onInfo: func() {}}
		p := newTestProvider(t, a, capturedKey, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		b, err := p.Refresh(ctx)
		if err != nil {
			t.Fatalf("Refresh: %v; a hung /Info must degrade, not fail the mint", err)
		}
		if b.CPUReport == "" || b.AppCompose != "" {
			t.Errorf("CPUReport empty = %v, AppCompose = %q; want a quote and no preimage",
				b.CPUReport == "", b.AppCompose)
		}
	})

	t.Run("cancel aborts the mint", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		a := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, onInfo: cancel}
		p := newTestProvider(t, a, capturedKey, nil)
		var n [32]byte
		n[0] = 1
		if _, err := p.RefreshWithNonce(ctx, &n); !errors.Is(err, context.Canceled) {
			t.Errorf("err = %v, want context.Canceled", err)
		}
	})
}

// TestDstackProvider_RefreshWithNonceBindsTheNonce pins the provider half of
// ?nonce=: the nonce reaches the aux binding sent to the agent, and the
// bundle echoes it. A RefreshWithNonce that minted with a nil nonce, or
// hashed one value and echoed another, fails here.
func TestDstackProvider_RefreshWithNonceBindsTheNonce(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	a := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}
	p := newTestProvider(t, a, capturedKey, nil)
	aux := testAux()

	var n [32]byte
	for i := range n {
		n[i] = byte(0xa0 + i)
	}
	b, err := p.RefreshWithNonce(context.Background(), &n)
	if err != nil {
		t.Fatalf("RefreshWithNonce: %v", err)
	}

	sent, err := hex.DecodeString(a.sawReport)
	if err != nil || len(sent) != 64 {
		t.Fatalf("agent saw report_data %q, want 64 hex bytes", a.sawReport)
	}
	want := attest.AuxBinding(aux.NodeID, mustHApp(t, aux.Models()), mustHPosture(t, nil), mustHUpstream(t, nil), &n)
	if [32]byte(sent[32:]) != want {
		t.Errorf("aux half sent to the agent = %x, want AuxBinding over the nonce %x", sent[32:], want)
	}
	if b.Nonce != hex.EncodeToString(n[:]) {
		t.Errorf("bundle nonce = %q, want %x", b.Nonce, n)
	}

	raw, _ := base64.StdEncoding.DecodeString(b.CPUReport)
	halves, err := attest.SplitReportData(raw)
	if err != nil {
		t.Fatalf("SplitReportData: %v", err)
	}
	if err := halves.VerifyAux(aux.NodeID, b.AppModels, b.Posture, b.UpstreamAttestation, b.Nonce, &n); err != nil {
		t.Errorf("the challenger's own check refused the bundle: %v", err)
	}
	other := n
	other[0] ^= 1
	if err := halves.VerifyAux(aux.NodeID, b.AppModels, b.Posture, b.UpstreamAttestation, b.Nonce, &other); !errors.Is(err, attest.ErrNonceMismatch) {
		t.Errorf("a different challenge verified: got %v, want ErrNonceMismatch", err)
	}
}

// TestDstackProvider_CatalogChanged pins the comparison the refresher's
// catalog poll relies on.
func TestDstackProvider_CatalogChanged(t *testing.T) {
	catalog := []inject.ModelEntry{
		{ModelID: "m", Source: "hf/m", WeightsDigest: "sha256:ab12", State: inject.WeightsMeasured},
	}
	p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID,
		AuxInputs{NodeID: 7, Models: func() []inject.ModelEntry { return catalog }},
		20*time.Minute, nil, "", nil)

	signed := inject.TEEEvidenceBundle{AppModels: []inject.ModelEntry{catalog[0]}}
	if p.CatalogChanged(signed) {
		t.Error("an identical catalog reported as changed")
	}
	reordered := []inject.ModelEntry{
		{ModelID: "z", State: inject.WeightsUnverifiable},
		{ModelID: "m", Source: "hf/m", WeightsDigest: "sha256:ab12", State: inject.WeightsMeasured},
	}
	catalog = []inject.ModelEntry{reordered[1], reordered[0]}
	if p.CatalogChanged(inject.TEEEvidenceBundle{AppModels: reordered}) {
		t.Error("the same catalog in a different order reported as changed")
	}
	if !p.CatalogChanged(signed) {
		t.Error("an added model not reported")
	}
	catalog = nil
	if !p.CatalogChanged(signed) {
		t.Error("an emptied catalog (every upstream unhealthy) not reported")
	}
	if p.CatalogChanged(inject.TEEEvidenceBundle{}) {
		t.Error("an empty catalog against an empty bundle reported as changed")
	}
	// A live catalog that cannot be hashed must reach the mint, which fails
	// and is logged; "unchanged" would keep the old bundle silently until
	// the next rotation.
	catalog = []inject.ModelEntry{{ModelID: "", State: inject.WeightsUnverifiable}}
	if !p.CatalogChanged(signed) {
		t.Error("an unhashable live catalog reported as unchanged")
	}
}

// auxOf pulls the signed aux binding out of a bundle's carried quote. Read from
// CPUReport rather than from any bundle field, because that is the only copy a
// verifier trusts — a field carrying it would be a self-report.
func auxOf(t *testing.T, b inject.TEEEvidenceBundle) [32]byte {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(b.CPUReport)
	if err != nil {
		t.Fatalf("cpu_report is not base64: %v", err)
	}
	halves, err := attest.SplitReportData(raw)
	if err != nil {
		t.Fatalf("cpu_report's report_data does not split: %v", err)
	}
	return halves.AuxBinding
}

// The bundle must be SELF-CONSISTENT even while the key rotates under
// it. report_data is computed from the key captured at the top of
// Refresh and the hardware signs THAT, so a second read of boundKey()
// for NodePubkey yields a bundle whose report_data binds key A while it
// claims key B — internally inconsistent, rejected by every verifier,
// and reported by the node as a successful mint.
//
// Every other test here uses a constant closure, so the single capture
// and a second read agree by coincidence and the hazard is invisible.
func TestDstackProvider_RefreshIsSelfConsistentUnderRotation(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	// Hands out the captured key once, then rotates. A provider that
	// re-reads gets the second value for NodePubkey.
	var calls int
	rotating := func() string {
		calls++
		if calls == 1 {
			return capturedKey
		}
		return "age1rotatedaway00000000000000000000000000000000000000"
	}

	sock := startFakeAgent(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog})
	p := NewDstackProvider(rotating, capturedOperatorID, testAux(), 20*time.Minute, nil, "", nil)
	p.useSocket(sock)
	p.usePCCS("")

	b, err := p.Refresh(context.Background())
	if err != nil {
		// A provider that re-read the key would fail the echo check
		// instead — also a correct outcome, and far better than
		// publishing an inconsistent bundle. Accept it, but say which.
		if strings.Contains(err.Error(), "does not echo the key binding") {
			t.Fatalf("Refresh re-read the rotating key mid-mint: %v", err)
		}
		t.Fatalf("Refresh: %v", err)
	}
	if b.NodePubkey != capturedKey {
		t.Errorf("node_pubkey = %q, want the key report_data was computed from (%q)",
			b.NodePubkey, capturedKey)
	}
	if b.ReportData != ReportDataB64(b.NodePubkey, b.OperatorID) {
		t.Error("the bundle's report_data does not match its own node_pubkey/operator_id — " +
			"a verifier would reject it and the node would report a successful mint")
	}
}

func TestDstackProvider_RefreshFailsClosed(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	// A log with one runtime event appended: it parses, it is the right
	// shape, and it does not replay to the quote's RTMR3.
	tamperedLog := strings.TrimSuffix(strings.TrimSpace(eventLog), "]") +
		`,{"imr":3,"event_type":134217729,"digest":"","event":"extra","event_payload":"00"}]`

	cases := []struct {
		name    string
		agent   *fakeAgent
		key     string
		wantErr string
	}{
		{
			name:    "no bound key",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: eventLog},
			key:     "",
			wantErr: "", // checked as ErrNoBoundKey below
		},
		{
			// The quote is genuine but binds a DIFFERENT key. Publishing
			// it would advertise hardware-signed evidence for a key this
			// node does not seal to.
			// echoAuxOnly, or the fake would embed whatever key the
			// provider asked about and this case could never fail. The
			// capture binds capturedKey, so against any other key it IS
			// the wrong-key quote — with a valid aux half, so the failure
			// is the key comparison rather than an unusable field.
			name:    "quote binds someone else's key",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, echo: echoAuxOnly},
			key:     "age1someotherrecipient00000000000000000000000000000",
			wantErr: "does not echo the key binding",
		},
		{
			// The pre-9.9 shape, from an agent that ignored the payload:
			// 32 bytes in and zero padding above. It must fail as an
			// unusable field, NOT as a key mismatch — the lower half here
			// is correct, and reporting a binding mismatch would send an
			// operator after a key problem that does not exist.
			name:    "agent ignores the payload and zero-pads",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, echo: echoNone},
			key:     capturedKey,
			wantErr: "did not sign them verbatim",
		},
		{
			// Right key, wrong upper half. Published, it would fail every
			// payer's aux check with nothing in this node's log saying why.
			name:    "agent alters the aux binding",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, echo: echoKeyOnly},
			key:     capturedKey,
			wantErr: "does not echo the aux binding",
		},
		{
			name:    "no event log",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: ""},
			key:     capturedKey,
			wantErr: "no event log",
		},
		{
			name:    "event log does not replay to the quote",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: tamperedLog},
			key:     capturedKey,
			wantErr: "does not verify against itself",
		},
		{
			name:    "event log is not JSON",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: "{oh no"},
			key:     capturedKey,
			wantErr: "does not verify against itself",
		},
		{
			name:    "quote is not hex",
			agent:   &fakeAgent{quoteHex: "zzzz", eventLog: eventLog},
			key:     capturedKey,
			wantErr: "not hex",
		},
		{
			name:    "agent rejects the call",
			agent:   &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, quoteStatus: http.StatusServiceUnavailable},
			key:     capturedKey,
			wantErr: "returned 503",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newTestProvider(t, tc.agent, tc.key, nil)
			b, err := p.Refresh(context.Background())
			if err == nil {
				t.Fatalf("Refresh succeeded; bundle = %+v", b)
			}
			if tc.key == "" {
				if !errors.Is(err, ErrNoBoundKey) {
					t.Fatalf("err = %v, want ErrNoBoundKey", err)
				}
				return
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("err = %v, want it to mention %q", err, tc.wantErr)
			}
			// A failed mint must yield NOTHING publishable. A partially
			// filled bundle returned alongside an error is the shape a
			// caller ignoring err would happily serve.
			if b.CPUReport != "" || b.EventLog != "" || b.Mode != "" || b.AppCompose != "" {
				t.Errorf("failed Refresh returned a populated bundle: %+v", b)
			}
		})
	}
}

func TestDstackProvider_CheckAvailable(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	t.Run("healthy agent", func(t *testing.T) {
		p := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err != nil {
			t.Errorf("CheckAvailable = %v, want nil", err)
		}
	})

	t.Run("socket absent names the compose fix", func(t *testing.T) {
		p := NewDstackProvider(func() string { return capturedKey }, capturedOperatorID, testAux(), time.Minute, nil, "", nil)
		p.useSocket(filepath.Join(t.TempDir(), "nope.sock"))
		p.usePCCS("")
		err := p.CheckAvailable(context.Background())
		if err == nil {
			t.Fatal("CheckAvailable passed with no socket")
		}
		// The message is the deliverable here: this is the likeliest
		// first-run failure and the fix is one line of compose the
		// operator has no reason to guess at.
		if !strings.Contains(err.Error(), "dstack.sock:") {
			t.Errorf("err = %v; it must name the bind-mount the compose needs", err)
		}
	})

	t.Run("empty compose_hash is refused", func(t *testing.T) {
		agent := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, info: `{"app_id":"abc"}`}
		p := newTestProvider(t, agent, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err == nil ||
			!strings.Contains(err.Error(), "compose_hash") {
			t.Errorf("err = %v, want an empty-compose_hash rejection", err)
		}
	})

	t.Run("info error is refused", func(t *testing.T) {
		agent := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, infoStatus: http.StatusInternalServerError}
		p := newTestProvider(t, agent, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err == nil {
			t.Error("CheckAvailable passed against a failing /Info")
		}
	})

	// A /v1/Version THAT DOES NOT ANSWER MUST NOT BLOCK THE BOOT, and
	// this is a regression test with a deployment behind it.
	//
	// CheckAvailable used to require 200 from /v1/Version, on the theory
	// that a 404 meant a frozen-v0 agent deriving different key
	// material. Wrong for this provider twice over: it asks the agent to
	// derive nothing, and the two endpoints it does use — /Info and
	// /GetQuote — are unversioned and answer fine on an agent that 404s
	// /v1/Version. dstack-0.5.9 on Phala Cloud is exactly such an agent,
	// it is where this file's own fixtures came from, and the gate
	// crash-looped a CVM whose attestation surface was fully working.
	//
	// The old cases were a table over four non-200 statuses, so they
	// looked thorough while pinning an invariant the platform does not
	// have. Thoroughness about the wrong property is what made it
	// survive review — mutation testing can only show a test CATCHES a
	// change, never that the behaviour it protects is correct.
	for _, code := range []int{
		http.StatusNotFound,
		http.StatusForbidden,
		http.StatusInternalServerError,
		http.StatusMovedPermanently,
	} {
		t.Run("version probe does not gate on "+http.StatusText(code), func(t *testing.T) {
			agent := &fakeAgent{quoteHex: quoteHex, eventLog: eventLog, versionCode: code}
			p := newTestProvider(t, agent, capturedKey, nil)
			if err := p.CheckAvailable(context.Background()); err != nil {
				t.Fatalf("CheckAvailable = %v against a /v1/Version answering %d; "+
					"the provider does not use that endpoint, and /Info answered", err, code)
			}
		})
	}

	// The converse, so the loop above cannot pass by CheckAvailable
	// having become unconditional: the endpoints the provider DOES
	// depend on still gate, even while /v1/Version is failing.
	t.Run("info still gates when version is also down", func(t *testing.T) {
		agent := &fakeAgent{
			quoteHex:    quoteHex,
			eventLog:    eventLog,
			versionCode: http.StatusNotFound,
			infoStatus:  http.StatusInternalServerError,
		}
		p := newTestProvider(t, agent, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err == nil {
			t.Error("CheckAvailable passed against a failing /Info")
		}
	})
}

// The guest agent may 0x-prefix the quote — dstackQuoteResp's godoc says
// so, and the stripping is load-bearing against such an agent. The
// captured fixture is UNPREFIXED, so every other Refresh test runs the
// same branch and deleting the TrimPrefix costs nothing visible: every
// mint would then fail "not hex", the refresher would swallow it as a
// routine retry, and the node would serve while advertising a TEE it
// can never evidence. CheckAvailable does not catch it either — it
// probes /v1/Version and /Info, never /GetQuote.
func TestDstackProvider_AcceptsAPrefixedQuote(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	plain := newTestProvider(t, &fakeAgent{quoteHex: quoteHex, eventLog: eventLog}, capturedKey, nil)
	want, err := plain.Refresh(context.Background())
	if err != nil {
		t.Fatalf("unprefixed Refresh: %v", err)
	}

	prefixed := newTestProvider(t, &fakeAgent{quoteHex: "0x" + quoteHex, eventLog: eventLog}, capturedKey, nil)
	got, err := prefixed.Refresh(context.Background())
	if err != nil {
		t.Fatalf("0x-prefixed Refresh: %v", err)
	}
	if got.CPUReport != want.CPUReport {
		t.Error("a 0x-prefixed quote decoded to different bytes than the same quote unprefixed")
	}
}

// The documented "zero falls back to an hour" contract, which nothing
// exercised. A zero would ship refresh_seconds: 0 on the wire straight
// into the proxy's staleness gate.
func TestNewDstackProvider_RefreshIntervalFallback(t *testing.T) {
	for _, in := range []time.Duration{0, -time.Minute} {
		p := NewDstackProvider(func() string { return capturedKey }, 1, testAux(), in, nil, "", nil)
		if p.refresh != time.Hour {
			t.Errorf("NewDstackProvider(..., %v).refresh = %v, want 1h", in, p.refresh)
		}
	}
	p := NewDstackProvider(func() string { return capturedKey }, 1, testAux(), 20*time.Minute, nil, "", nil)
	if p.refresh != 20*time.Minute {
		t.Errorf("an explicit interval was overridden: %v", p.refresh)
	}
}

func TestNewProvider_DstackArm(t *testing.T) {
	cfg := &config.Config{}
	cfg.TEE.Mode = config.TEEModeDstackTDX
	cfg.TEE.Dataflow = config.TEEDataflowAttestedPassthrough
	cfg.TEE.Attestation.RefreshInterval = 20 * time.Minute
	cfg.LLM.Provider = "openai_passthrough"
	cfg.LLM.OpenAI.BaseURL = "https://api.x.ai/v1"

	p, err := NewProvider(cfg, func() string { return capturedKey }, capturedOperatorID, testAux(), nil)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if p == nil {
		t.Fatal("NewProvider returned nil for a configured mode")
	}
	if p.Mode() != config.TEEModeDstackTDX {
		t.Errorf("Mode = %q", p.Mode())
	}
	// The posture must be derived from the LLM config, which is the
	// reason NewProvider takes the whole Config. A provider built with
	// a nil posture would mint bundles that say nothing about where
	// plaintext goes, and every check here would still pass.
	ds, ok := p.(*DstackProvider)
	if !ok {
		t.Fatalf("provider is %T", p)
	}
	// The operator id has to survive the constructor. Passing the wrong
	// one binds every bundle to ReportData(key, 0), which the proxy's
	// `bundle.OperatorID != op.ID` check rejects — a node that looks
	// healthy while every relying party silently drops its evidence.
	if ds.operatorID != capturedOperatorID {
		t.Errorf("operatorID = %d, want %d", ds.operatorID, capturedOperatorID)
	}
	// Same failure one half up: a dropped node id hashes be64(0) into every
	// aux binding, and every 9.9 verifier refuses the node.
	if ds.aux.NodeID != testAux().NodeID {
		t.Errorf("aux.NodeID = %#x, want %#x", ds.aux.NodeID, testAux().NodeID)
	}
	// And the configured refresh interval. Dropping it here is silently
	// clamped to an hour by NewDstackProvider, so a node configured for
	// 20m advertises refresh_seconds: 3600 into the proxy's staleness
	// gate — while the constructor's own fallback test stays green,
	// because it builds the provider directly.
	if ds.refresh != 20*time.Minute {
		t.Errorf("refresh = %v, want the configured 20m", ds.refresh)
	}
	if ds.posture == nil || ds.posture.PlaintextTerminates != inject.PlaintextNamedUpstream {
		t.Errorf("posture = %+v, want a named_upstream block", ds.posture)
	}
	if ds.posture.UpstreamBaseURL != "https://api.x.ai/v1" {
		t.Errorf("posture upstream = %q", ds.posture.UpstreamBaseURL)
	}
	// It must implement the startup check, or main.go's type assertion
	// silently skips the loud-failure path this mode depends on.
	if _, ok := p.(StartupChecker); !ok {
		t.Error("DstackProvider does not implement StartupChecker")
	}
}

// validateTEE deliberately ACCEPTS nvidia-cc-tdx / nvidia-cc-snp, so
// this arm is the only thing stopping such a node from booting — and
// nothing asserted it. Replaced with a stub provider, the node starts,
// mints developer-grade untrusted evidence, and advertises mode "stub"
// (which every production proxy rejects) instead of refusing to start
// with the message that tells the operator why.
func TestNewProvider_NvidiaModesRefuseToStart(t *testing.T) {
	for _, mode := range []string{config.TEEModeNvidiaCCTDX, config.TEEModeNvidiaCCSEVSNP} {
		t.Run(mode, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.TEE.Mode = mode
			cfg.TEE.Attestation.RefreshInterval = time.Hour
			cfg.LLM.Provider = "local"

			p, err := NewProvider(cfg, func() string { return capturedKey }, 1, testAux(), nil)
			if err == nil {
				t.Fatalf("NewProvider(%s) = (%T, nil), want a not-implemented error", mode, p)
			}
			if p != nil {
				t.Errorf("NewProvider(%s) returned a %T alongside its error", mode, p)
			}
			if !strings.Contains(err.Error(), mode) {
				t.Errorf("err = %v, want it to name the unsupported mode", err)
			}
		})
	}
}

func TestNewProvider_StubIsNotAStartupChecker(t *testing.T) {
	// The optional interface must stay optional: asserting it on every
	// provider would be a compile-time coupling, and a stub that grew
	// one would start failing laptop boots.
	cfg := &config.Config{}
	cfg.TEE.Mode = config.TEEModeStub
	p, err := NewProvider(cfg, func() string { return capturedKey }, 1, testAux(), nil)
	if err != nil {
		t.Fatalf("NewProvider: %v", err)
	}
	if _, ok := p.(StartupChecker); ok {
		t.Error("StubProvider implements StartupChecker; laptop dev would need a platform")
	}
}
