/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package tee

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
)

// capturedInfo is the /Info body a live Phala tdx.small CVM returned,
// captured alongside the quote and event log the rest of this file
// uses. Its tcb_info.app_compose is the document that CVM's hardware
// actually measured, so a test pairing the two is asserting against a
// real measurement rather than against a fixture we hashed ourselves.
func capturedInfo(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/ds_info.json")
	if err != nil {
		t.Fatalf("read /Info capture: %v", err)
	}
	return string(b)
}

// composeHashOf is a deliberately independent second implementation of
// the one rule this whole feature rests on. Asserting with
// attest.VerifyComposeHash instead would let a broken hash gate agree
// with a broken carrier and report success.
func composeHashOf(doc string) string {
	sum := sha256.Sum256([]byte(doc))
	return hex.EncodeToString(sum[:])
}

// measuredComposeHash recovers the compose-hash the HARDWARE signed, by
// replaying the captured event log against the captured quote. Read off
// the replay rather than out of /Info's own compose_hash field, because
// /Info is the same self-report the preimage arrives on — a test that
// compared the agent's document to the agent's digest would pass for an
// agent that made both of them up.
func measuredComposeHash(t *testing.T) string {
	t.Helper()
	quoteHex, eventLog := loadCapture(t)
	quote, err := hex.DecodeString(quoteHex)
	if err != nil {
		t.Fatalf("captured quote is not hex: %v", err)
	}
	m, err := attest.VerifyEventLog(eventLog, quote)
	if err != nil {
		t.Fatalf("captured event log does not replay: %v", err)
	}
	got := m[attest.EventComposeHash]
	if got == "" {
		t.Fatal("the replay recovered no compose-hash, so this file can assert nothing")
	}
	return got
}

func TestDstackInfo_AppCompose(t *testing.T) {
	cases := []struct {
		name string
		info DstackInfo
		want string
		// True only for the one absence an operator cannot fix by
		// upgrading: a tcb_info this build cannot decode. The two get
		// different messages and different remedies, so a test that
		// only checked the document would let them collapse.
		wantDecodeErr bool
	}{
		{
			// The pre-feature shape, and the one an older guest agent
			// still serves. It must read as "no document", never as an
			// error — see AppCompose's godoc for why the node keeps
			// minting through it.
			name: "no tcb_info at all",
			info: DstackInfo{ComposeHash: "abc"},
		},
		{
			name: "tcb_info is whitespace",
			info: DstackInfo{TCBInfo: "  \n "},
		},
		{
			// tcb_info is a string CONTAINING JSON, so this is the
			// second decode failing, not the first. It is the one case
			// that reports an error, because the remedy differs: every
			// other row here means "upgrade the guest agent", this one
			// means "this build cannot read a shape dstack now emits".
			name:          "tcb_info is not JSON",
			info:          DstackInfo{TCBInfo: "{oh no"},
			wantDecodeErr: true,
		},
		{
			name: "tcb_info carries no app_compose",
			info: DstackInfo{TCBInfo: `{"mrtd":"aa","rtmr3":"bb"}`},
		},
		{
			name: "tcb_info carries an empty app_compose",
			info: DstackInfo{TCBInfo: `{"app_compose":""}`},
		},
		{
			name: "present",
			info: DstackInfo{TCBInfo: `{"app_compose":"{\"manifest_version\":2}"}`},
			want: `{"manifest_version":2}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.info.AppCompose()
			if got != tc.want {
				t.Errorf("AppCompose() = %q, want %q", got, tc.want)
			}
			if (err != nil) != tc.wantDecodeErr {
				t.Errorf("AppCompose() err = %v, want an error: %v", err, tc.wantDecodeErr)
			}
		})
	}
}

// TestDstackProvider_RefreshCarriesTheComposePreimage is the end-to-end
// claim of this phase: the document a verifier will hash is the one the
// hardware measured, carried byte-for-byte.
//
// Both halves matter. Dropping the "verbatim" assertion would pass for
// a provider that re-marshalled the document — which changes key order
// and whitespace, changes the digest, and makes every verifier reject
// evidence the node considers fine. Dropping the digest assertion would
// pass for a provider carrying some other well-formed document.
func TestDstackProvider_RefreshCarriesTheComposePreimage(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{
		quoteHex: quoteHex,
		eventLog: eventLog,
		info:     capturedInfo(t),
	}, capturedKey, nil)

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v", err)
	}
	if b.AppCompose == "" {
		t.Fatal("the bundle carries no app_compose, so a verifier can check only " +
			"WHETHER this CVM is measured and never WHAT it runs")
	}
	if got, want := composeHashOf(b.AppCompose), measuredComposeHash(t); got != want {
		t.Errorf("the carried document hashes to %s; the hardware measured %s", got, want)
	}

	var tcb struct {
		AppCompose string `json:"app_compose"`
	}
	var info struct {
		TCBInfo string `json:"tcb_info"`
	}
	if err := json.Unmarshal([]byte(capturedInfo(t)), &info); err != nil {
		t.Fatalf("decode capture: %v", err)
	}
	if err := json.Unmarshal([]byte(info.TCBInfo), &tcb); err != nil {
		t.Fatalf("decode captured tcb_info: %v", err)
	}
	if b.AppCompose != tcb.AppCompose {
		t.Error("app_compose was not carried verbatim — any re-encoding moves the " +
			"digest and every verifier then rejects this bundle")
	}
}

// TestDstackProvider_RefreshRefusesAPreimageThatIsNotTheOneMeasured
// covers the disagreement the self-check exists for: the digest comes
// from replaying the log against the hardware-signed RTMR3, the
// document comes from /Info, and an agent describing some other
// deployment is caught only by comparing the two.
func TestDstackProvider_RefreshRefusesAPreimageThatIsNotTheOneMeasured(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	p := newTestProvider(t, &fakeAgent{
		quoteHex: quoteHex,
		eventLog: eventLog,
		info:     infoWithAppCompose(t, `{"manifest_version":2,"name":"something-else"}`),
	}, capturedKey, nil)

	b, err := p.Refresh(context.Background())
	if err == nil {
		t.Fatalf("Refresh accepted a document that hashes to something else; bundle = %+v", b)
	}
	if !strings.Contains(err.Error(), "does not hash to the compose-hash") {
		t.Errorf("err = %v, want it to name the mismatch", err)
	}
	if b.AppCompose != "" || b.CPUReport != "" {
		t.Errorf("a refused mint returned a populated bundle: %+v", b)
	}
}

// TestDstackProvider_RefreshMintsWithoutAPreimage pins the degradation
// as a DECISION. An agent that publishes no app_compose leaves a
// verifier exactly where it was before this feature — falling back to a
// hand-blessed compose-hash allowlist — and refusing to mint would take
// that node off the network entirely, which is worse for the payer than
// evidence a content-checking verifier declines.
//
// Absent must also not be mistaken for a mismatch: an empty document
// still hashes to a perfectly well-formed digest, so a self-check that
// ran unconditionally would refuse every such node with an error about
// a document it never received.
func TestDstackProvider_RefreshMintsWithoutAPreimage(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)
	cases := map[string]*fakeAgent{
		// The fake's default /Info body, which carries no tcb_info —
		// the shape an older guest agent serves.
		"agent publishes no tcb_info": {quoteHex: quoteHex, eventLog: eventLog},
		// A transient. CheckAvailable already proved /Info answers at
		// boot, so failing the mint here would down a node over one
		// unlucky read the refresher would have retried anyway.
		"info call fails": {quoteHex: quoteHex, eventLog: eventLog, infoStatus: http.StatusServiceUnavailable},
	}
	for name, agent := range cases {
		t.Run(name, func(t *testing.T) {
			p := newTestProvider(t, agent, capturedKey, nil)
			b, err := p.Refresh(context.Background())
			if err != nil {
				t.Fatalf("Refresh: %v — a missing preimage must degrade, not fail", err)
			}
			if b.AppCompose != "" {
				t.Errorf("app_compose = %q, want empty", b.AppCompose)
			}
			// The rest of the evidence must be intact, or "degrade"
			// quietly became "publish something unusable".
			if b.CPUReport == "" || b.EventLog == "" {
				t.Error("the bundle lost its quote or event log along with the preimage")
			}
		})
	}
}

// TestDstackProvider_RefreshLogsAnInfoFailure covers the degradation
// that can actually happen on a supported platform.
//
// The boot WARN sits on the branch dstack-0.5.9 never takes (it does
// publish the document — this package's own capture proves it). A
// guest agent that wedges or restarts after boot takes THIS branch, on
// every mint, forever, while /v1/zs/attestation keeps answering 200
// with evidence that looks fine. Without a line here the node's logs
// say nothing at all about why payers stopped routing to it.
func TestDstackProvider_RefreshLogsAnInfoFailure(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })

	p := newTestProvider(t, &fakeAgent{
		quoteHex: quoteHex, eventLog: eventLog,
		infoStatus: http.StatusServiceUnavailable,
	}, capturedKey, nil)
	if _, err := p.Refresh(context.Background()); err != nil {
		t.Fatalf("Refresh: %v — an /Info blip must degrade, not fail", err)
	}
	if out := buf.String(); !strings.Contains(out, "/Info failed") {
		t.Errorf("the mint dropped the preimage silently; log was:\n%s", out)
	}
}

// TestDstackProvider_RefreshTreatsAMissingMeasurementAsAnAbsence covers
// the OTHER side's absence, which the first version of this code
// reported as a document mismatch.
//
// VerifyEventLog does not require a compose-hash runtime event —
// RuntimeMeasurements just omits a name that is not there — so a log
// that replays perfectly can still carry no digest to compare against.
// Blaming the document for that was two bugs in one: a misdiagnosis,
// and a node permanently off the network, since CheckAvailable gates on
// /Info's self-reported compose_hash rather than the log and would let
// the boot pass while every mint failed.
func TestDstackProvider_RefreshTreatsAMissingMeasurementAsAnAbsence(t *testing.T) {
	log, quote := logWithoutComposeHash(t)

	// Precondition, or this test proves nothing: the trimmed log must
	// still REPLAY. If it did not, Refresh would fail one step earlier
	// and never reach the branch under test.
	m, err := attest.VerifyEventLog(log, quote)
	if err != nil {
		t.Fatalf("the trimmed log no longer replays, so this test cannot reach "+
			"the branch it exists for: %v", err)
	}
	if m[attest.EventComposeHash] != "" {
		t.Fatal("the trimmed log still carries a compose-hash")
	}

	// The PATCHED quote, not the captured one — its RTMR3 is what the
	// trimmed log replays to. Serving the original here would fail the
	// replay one step earlier and never reach the branch under test,
	// which is exactly what happened on the first run.
	p := newTestProvider(t, &fakeAgent{
		quoteHex: hex.EncodeToString(quote), eventLog: log, info: capturedInfo(t),
	}, capturedKey, nil)

	b, err := p.Refresh(context.Background())
	if err != nil {
		t.Fatalf("Refresh: %v — a log with no compose-hash is an absence, not a "+
			"mismatched document", err)
	}
	// Dropped, not published: an unanchored preimage is exactly what a
	// verifier must not read.
	if b.AppCompose != "" {
		t.Error("published a compose document with no measurement to anchor it to")
	}
	if b.CPUReport == "" || b.EventLog == "" {
		t.Error("the quote and event log should be unaffected")
	}
}

// logWithoutComposeHash returns the captured event log with its
// compose-hash event removed, plus a quote whose RTMR3 that shorter log
// replays to.
//
// The RTMR3 has to be REBUILT rather than reused: dropping an event
// changes the accumulator, so the original quote's RTMR3 would no
// longer match and Refresh would fail at the replay instead of at the
// branch under test.
func logWithoutComposeHash(t *testing.T) (string, []byte) {
	t.Helper()
	quoteHex, eventLog := loadCapture(t)
	quote, err := hex.DecodeString(quoteHex)
	if err != nil {
		t.Fatalf("captured quote is not hex: %v", err)
	}

	var events []attest.Event
	if err := json.Unmarshal([]byte(eventLog), &events); err != nil {
		t.Fatalf("decode captured event log: %v", err)
	}
	kept := make([]attest.Event, 0, len(events))
	for _, e := range events {
		if e.Event == attest.EventComposeHash {
			continue
		}
		kept = append(kept, e)
	}
	if len(kept) == len(events) {
		t.Fatal("the capture has no compose-hash event to drop")
	}
	out, err := json.Marshal(kept)
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}

	replayed, _, err := attest.ReplayRTMR3(kept)
	if err != nil {
		t.Fatalf("replay the trimmed log: %v", err)
	}

	// Write the new accumulator into the quote. QuoteRTMR returns a
	// SUBSLICE of the quote, so this patches it in place.
	//
	// The quote's signature no longer covers these bytes, which is
	// fine here and would not be anywhere else: Refresh checks the
	// replay and the report_data binding, never the vendor chain —
	// that is the proxy's step. A test needing a signature-valid quote
	// cannot be built this way.
	r3, ok := attest.QuoteRTMR(quote, 3)
	if !ok {
		t.Fatal("captured quote is too short to hold RTMR3")
	}
	copy(r3, replayed)
	return string(out), quote
}

// TestDstackProvider_CheckAvailableWarnsWithoutAPreimage covers the one
// operator-visible trace of that degradation. Without it the node
// silently publishes weaker evidence than the operator believes they
// deployed, and the first sign is a payer refusing to route.
func TestDstackProvider_CheckAvailableWarnsWithoutAPreimage(t *testing.T) {
	quoteHex, eventLog := loadCapture(t)

	run := func(t *testing.T, info string) string {
		t.Helper()
		var buf bytes.Buffer
		prev := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
		t.Cleanup(func() { slog.SetDefault(prev) })

		p := newTestProvider(t, &fakeAgent{
			quoteHex: quoteHex, eventLog: eventLog, info: info,
		}, capturedKey, nil)
		if err := p.CheckAvailable(context.Background()); err != nil {
			t.Fatalf("CheckAvailable = %v — a missing preimage must not refuse the boot", err)
		}
		return buf.String()
	}

	t.Run("absent preimage warns", func(t *testing.T) {
		// "" selects the fake's default body, which has no tcb_info.
		if out := run(t, ""); !strings.Contains(out, "no tcb_info.app_compose") {
			t.Errorf("no warning about the missing preimage; log was:\n%s", out)
		}
	})

	// The other half, and the one that keeps the assertion honest: a
	// warning that fired unconditionally would satisfy the case above
	// while telling every healthy operator their node is degraded.
	t.Run("present preimage is silent", func(t *testing.T) {
		if out := run(t, capturedInfo(t)); strings.Contains(out, "app_compose") {
			t.Errorf("warned about a preimage that is present; log was:\n%s", out)
		}
	})
}

// infoWithAppCompose rebuilds the captured /Info body around a
// different app_compose, and — this is the part that carries the
// test's meaning — makes the agent's OWN self-reported digests agree
// with the substituted document.
//
// THE FIXTURE MUST MODEL A COHERENT LIAR, NOT A CARELESS ONE. /Info
// reports `compose_hash` in two places (top level and inside
// `tcb_info`) alongside the document. Rewriting only the document
// leaves those digests describing the original, so the substitution is
// detectable by comparing the agent's document to the agent's own
// digest — and an implementation that did exactly that, never
// consulting the hardware-anchored replay at all, would pass. That is
// the tautology `Refresh`'s comment claims not to be, and without
// these two lines nothing here could tell the two apart.
//
// With them, the only thing that still rejects this fixture is code
// reading the digest recovered from the EVENT-LOG REPLAY.
//
// Through the marshaller, never a string replace: the document lives
// JSON-ESCAPED inside a string that is itself a field of an outer JSON
// document, so a replace keyed on its literal text matches nothing and
// hands the test a fixture identical to the real capture — which then
// passes for the opposite reason to the one intended.
func infoWithAppCompose(t *testing.T, doc string) string {
	t.Helper()
	var info map[string]any
	if err := json.Unmarshal([]byte(capturedInfo(t)), &info); err != nil {
		t.Fatalf("decode capture: %v", err)
	}
	rawTCB, ok := info["tcb_info"].(string)
	if !ok {
		t.Fatal("the capture has no tcb_info string to rebuild")
	}
	var tcb map[string]any
	if err := json.Unmarshal([]byte(rawTCB), &tcb); err != nil {
		t.Fatalf("decode captured tcb_info: %v", err)
	}
	// Assert both self-reports are present and describe the ORIGINAL
	// before overwriting them. Without this the helper would happily
	// "make the liar coherent" against a capture that had drifted to
	// some other shape, and the test would pass having verified
	// nothing.
	for _, m := range []map[string]any{info, tcb} {
		if _, ok := m["compose_hash"].(string); !ok {
			t.Fatal("the capture no longer self-reports compose_hash in both places, " +
				"so this fixture can no longer model an agent whose document and " +
				"digest agree with each other and disagree with the hardware")
		}
	}
	if _, ok := tcb["app_compose"].(string); !ok {
		t.Fatal("the capture has no app_compose to replace")
	}
	tcb["app_compose"] = doc
	tcb["compose_hash"] = composeHashOf(doc)
	info["compose_hash"] = composeHashOf(doc)

	out, err := json.Marshal(tcb)
	if err != nil {
		t.Fatalf("re-marshal tcb_info: %v", err)
	}
	info["tcb_info"] = string(out)
	body, err := json.Marshal(info)
	if err != nil {
		t.Fatalf("re-marshal /Info: %v", err)
	}
	return string(body)
}
