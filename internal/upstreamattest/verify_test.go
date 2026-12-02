/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"
)

// The fixture is a REAL attestation report from inference.phala.com, captured
// 2026-09-24 with a nonce of 64 'a's so the report_data binding is
// reproducible offline.
//
// WHY A FIXTURE IS RIGHT HERE, when the live PROBE deliberately has none:
// that probe asserts things
// about the gateway, and a recording of a gateway rots into a test about
// history. These tests assert things about OUR ARITHMETIC, and for that a real
// signed document is the only fixture worth having — a synthetic one agrees
// with the code by construction, which is the failure mode the whole package
// is built to avoid.
//
// The one field that would rot is not_after, and it cannot, because Appraise
// takes `now` as a parameter rather than reading the clock.
//
// There are TWO captures of the same gateway, and they test opposite halves
// of the carve-out. The 2026-09-24 one declares DSTACK_ROOT_PUBLIC_KEY, so it
// is the only real document that exercises the exemption and its refusal.
// The 2026-10-21 one is the in-place update that dropped the env, and it is
// what the strict policy has to admit.
const (
	fixturePath  = "testdata/aci_attestation.json"
	fixtureNonce = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

	strictFixturePath  = "testdata/aci_attestation_2026-10-21.json"
	strictFixtureNonce = "069b95ce00d39f776ef98ef255f3b0f09b0f1acd0cf198773c8e0b0ea02e7e14"

	// dstack-0.5.9, which the gateway ran when both captures were taken.
	fixtureOSImage = "bd369a8c2f9edb2b52dad48ac8e0b32dde5f1337c423a506b48d07403a7d8033"

	// The KMS both captures' key-provider events record: Phala's earlier
	// KMS, whose root leaked.
	fixtureKMS = "3059301306072a8648ce3d020106082a8648ce3d030107034200048844eb42ccdf8c52fd4f174f362fcb9bbd19c45fd48f1edec2d8f1ca23536ec1a74021b4cee610c074f8294d431b2b7fee2c39e5333fdaf0a4522d43fb159d9f"
)

// fixtureBootChain is dstack-0.5.9's row as it was listed, with the
// gateway's own RTMR0 shape.
var fixtureBootChain = attest.BootChain{
	OSImage: fixtureOSImage,
	Name:    "dstack-0.5.9",
	MRTD:    "f06dfda6dce1cf904d4e2bab1dc370634cf95cefa2ceb2de2eee127c9382698090d7a4a13e14c536ec6c9c3c8fa87077",
	RTMR0:   []string{"46a83f6bbbeaa274aaf04861ef47d7e8898d4e699126b642f72f582e8d7f5349cb266a188bbabf619940d4fece06594b"},
	RTMR1:   "07e6f51aa763abfe75c3ddfbf4f425fe3f0ceff66d807a75e049303dce9addf68e7218729bd419638af63a370f65878c",
	RTMR2:   "df67e467e60edc1737bcf8e682d48131bfb427f523226aa7f197a7608e9b3784783fa759ef5b28191fa12f9ddb36b858",
}

// capturePolicy trusts what the captures ran on, which the shipped lists no
// longer do: dstack-0.5.9 and the KMS whose root leaked
// (TestAppraise_ShippedTrustRefusesTheCaptures). These tests check our
// arithmetic over real signed evidence, so the policy names the capture's
// own image, boot chain and KMS. 0.5.9 was scanned for an SSH daemon (see
// attest.OSImagesWithoutSSHDaemon) and left that list with the boot chain,
// so a concession is honoured on it here and nowhere in production.
func capturePolicy(concessions []string) Policy {
	pol := Policy{
		TrustedOSImages:   []string{fixtureOSImage},
		TrustedBootChains: []attest.BootChain{fixtureBootChain},
		Compose:           attest.ACIUpstreamComposePolicy(concessions),
	}
	pol.Compose.KeyProviderIDs = []string{fixtureKMS}
	pol.Compose.RootBackdoorSafeOSImages = []string{fixtureOSImage}
	return pol
}

// fixtureNow and strictFixtureNow are inside each captured keyset's validity
// window. Literals, so the suite's verdict never depends on when it runs.
var (
	fixtureNow       = time.Unix(1790000000, 0).UTC()
	strictFixtureNow = time.Unix(1792600000, 0).UTC()
)

func loadFixture(t *testing.T) *AttestationReport {
	t.Helper()
	return loadReport(t, fixturePath)
}

func loadReport(t *testing.T, path string) *AttestationReport {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var rep AttestationReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
	return &rep
}

// fixturePolicy is the policy that ADMITS the captured gateway: the carve-out
// its allowed_envs requires, and its pre-launch digest.
func fixturePolicy() Policy {
	return capturePolicy([]string{"DSTACK_ROOT_PUBLIC_KEY"})
}

// TestAppraise_RealGatewayVerifies is the crux: our own arithmetic, unmodified,
// over a third party's signed evidence.
//
// It also pins the carve-out. The captured gateway declares
// DSTACK_ROOT_PUBLIC_KEY in its measured allowed_envs — our own compose policy
// refuses that name on our own nodes — so a PASS here must come back carrying
// the concession that made it possible.
func TestAppraise_RealGatewayVerifies(t *testing.T) {
	v, err := Appraise(context.Background(), loadFixture(t), fixtureNonce, fixturePolicy(), fixtureNow)
	if err != nil {
		t.Fatalf("the captured gateway did not verify: %v", err)
	}

	if v.KeysetDigest != "sha256:ef8a03c0c5e349310394c0d5865f766f8a1258f1acdb5fcb6ed2ebcd757e5f5a" {
		t.Errorf("keyset digest = %s", v.KeysetDigest)
	}
	if v.OSImageHash != fixtureOSImage {
		t.Errorf("os image = %s", v.OSImageHash)
	}
	if v.ComposeHash == "" || v.AppID == "" {
		t.Errorf("appraisal recovered no compose_hash / app_id: %+v", v)
	}
	if len(v.ReceiptSigningKeys) == 0 {
		t.Error("no receipt signing key, so no per-request evidence could be checked")
	}

	// THE HONESTY ASSERTION. A pass that did not report the concession
	// would let the node advertise a clean appraisal it did not get.
	if len(v.CarveOuts) != 1 {
		t.Fatalf("carve-outs = %v, want exactly the root-backdoor concession", v.CarveOuts)
	}
	// EXACT, not Contains. SPEC § 3e specifies `<rule>:<detail>` and a payer's
	// verifier compares the token; a Contains assertion passes just as well on
	// the prose form, which is well-formed and matches nowhere.
	if got, want := v.CarveOuts[0], "root_backdoor_env:DSTACK_ROOT_PUBLIC_KEY"; got != want {
		t.Errorf("carve-out = %q, want %q", got, want)
	}
}

// TestAppraise_RefusesWithoutTheCarveOut. The blocker is real and measured:
// without the exemption the same gateway fails our policy outright. This is
// the negative control for the test above — without it, a build where the
// root-backdoor rule had been quietly dropped would pass both.
func TestAppraise_RefusesWithoutTheCarveOut(t *testing.T) {
	pol := capturePolicy(nil)

	_, err := Appraise(context.Background(), loadFixture(t), fixtureNonce, pol, fixtureNow)
	if err == nil {
		t.Fatal("the gateway verified with NO root-backdoor exemption — either the rule " +
			"is not running, or the gateway dropped the env (check before relaxing anything)")
	}
	if !strings.Contains(err.Error(), "root_backdoor_env") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestAppraise_CapturedGatewayPassesTheStrictPolicy is the strict compose rule,
// no concession, over the 2026-10-21 capture, with that capture's own image
// and KMS trusted (capturePolicy). If Phala reintroduces a root-shell env this
// fixture keeps passing, because it is a recording; the live boot gate is what
// refuses.
func TestAppraise_CapturedGatewayPassesTheStrictPolicy(t *testing.T) {
	pol := capturePolicy(nil)
	v, err := Appraise(context.Background(), loadReport(t, strictFixturePath), strictFixtureNonce, pol, strictFixtureNow)
	if err != nil {
		t.Fatalf("the current gateway did not verify under the strict policy: %v", err)
	}
	if v.ComposeHash != "59841fee0e6f92234160f25af828734e99fe05a5c6c8706c57d9380e6a7bf5d7" {
		t.Errorf("compose hash = %s", v.ComposeHash)
	}
	if v.OSImageHash != fixtureOSImage {
		t.Errorf("os image = %s", v.OSImageHash)
	}
	if len(v.CarveOuts) != 0 {
		t.Errorf("carve-outs = %v under a policy that grants none", v.CarveOuts)
	}
}

// TestAppraise_UnusedConcessionPublishesNoCarveOut. A node that still names
// DSTACK_ROOT_PUBLIC_KEY in allow_root_backdoor_env keeps verifying a gateway
// that dropped the env (the 2026-10-21 capture, under capturePolicy), and its
// published carve_outs must stay empty: the field reports an
// exception the appraisal used, not one the config permits.
func TestAppraise_UnusedConcessionPublishesNoCarveOut(t *testing.T) {
	pol := capturePolicy([]string{"DSTACK_ROOT_PUBLIC_KEY"})
	v, err := Appraise(context.Background(), loadReport(t, strictFixturePath), strictFixtureNonce, pol, strictFixtureNow)
	if err != nil {
		t.Fatalf("the current gateway did not verify: %v", err)
	}
	if len(v.CarveOuts) != 0 {
		t.Errorf("carve-outs = %v for a root-shell env the gateway does not declare", v.CarveOuts)
	}
}

// TestAppraise_RefusesAnUnencryptedDataDisk pins that Appraise runs
// attest.VerifyStorageEncrypted; the function's own rows are proto's. Both
// captures are dstack-0.5.9 and record nothing, so the event is appended and
// the replay written into RTMR3 — possible only because these tests run with
// no vendor chain. The "31" row is the control: the same edit passes, so the
// "30" refusal can only come from the record.
func TestAppraise_RefusesAnUnencryptedDataDisk(t *testing.T) {
	pol := capturePolicy(nil)
	for _, tc := range []struct {
		payload string
		refused bool
	}{{"31", false}, {"30", true}} {
		t.Run(tc.payload, func(t *testing.T) {
			rep := withStorageEvent(t, loadReport(t, strictFixturePath), tc.payload)
			_, err := Appraise(context.Background(), rep, strictFixtureNonce, pol, strictFixtureNow)
			switch {
			case tc.refused && !errors.Is(err, attest.ErrStorageUnencrypted):
				t.Fatalf("err = %v, want ErrStorageUnencrypted", err)
			case !tc.refused && err != nil:
				t.Fatalf("an encrypted disk was refused: %v", err)
			}
		})
	}
}

// TestAppraise_RefusesADebugTD sets the DEBUG attribute on the strict capture's
// quote, which nothing else here reads, so the refusal can only come from it.
// The unedited capture passing under the same policy is
// TestAppraise_CapturedGatewayPassesTheStrictPolicy.
func TestAppraise_RefusesADebugTD(t *testing.T) {
	rep := loadReport(t, strictFixturePath)
	quote, err := hex.DecodeString(rep.Attestation.Evidence.Quote)
	if err != nil {
		t.Fatal(err)
	}
	attrs, ok := attest.QuoteTDAttributes(quote)
	if !ok {
		t.Fatal("the capture's quote has no TDATTRIBUTES")
	}
	attrs[0] |= 0x01
	rep.Attestation.Evidence.Quote = hex.EncodeToString(quote)
	pol := capturePolicy(nil)
	if _, err := Appraise(context.Background(), rep, strictFixtureNonce, pol, strictFixtureNow); !errors.Is(err, attest.ErrDebugTD) {
		t.Fatalf("err = %v, want ErrDebugTD", err)
	}
}

// TestAppraise_ShippedTrustRefusesTheCaptures. Both captures ran dstack-0.5.9
// on the KMS whose root leaked, and the shipped lists trust neither. Each
// refusal is reached with the other trust value granted, so each is pinned on
// its own.
func TestAppraise_ShippedTrustRefusesTheCaptures(t *testing.T) {
	for _, c := range []struct{ path, nonce string }{
		{fixturePath, fixtureNonce},
		{strictFixturePath, strictFixtureNonce},
	} {
		now := fixtureNow
		if c.path == strictFixturePath {
			now = strictFixtureNow
		}
		pol := capturePolicy(nil)
		pol.TrustedBootChains = nil
		if _, err := Appraise(context.Background(), loadReport(t, c.path), c.nonce, pol, now); !errors.Is(err, attest.ErrBootChainUnknown) {
			t.Errorf("%s under the shipped boot chains: err = %v, want ErrBootChainUnknown", c.path, err)
		}
		pol = capturePolicy(nil)
		pol.Compose.KeyProviderIDs = attest.PhalaKMSKeyProviderIDs()
		if _, err := Appraise(context.Background(), loadReport(t, c.path), c.nonce, pol, now); !errors.Is(err, attest.ErrKeyProviderUntrusted) {
			t.Errorf("%s under the shipped KMS list: err = %v, want ErrKeyProviderUntrusted", c.path, err)
		}
		// An empty list refuses outright, rather than falling back to
		// Phala's list as attest.VerifyKeyProvider alone would.
		pol = capturePolicy(nil)
		pol.Compose.KeyProviderIDs = nil
		// Both captures name the leaked KMS, which the fallback refuses too,
		// so only the message tells the guard from the fallback.
		if _, err := Appraise(context.Background(), loadReport(t, c.path), c.nonce, pol, now); !errors.Is(err, attest.ErrKeyProviderUntrusted) ||
			!strings.Contains(err.Error(), "names no KMS") {
			t.Errorf("%s with no KMS listed: err = %v, want ErrKeyProviderUntrusted from the empty-list guard", c.path, err)
		}
	}
}

// The strict fixture is the real gateway, whose RTMR0 is a shape of its own,
// so the pass is pinned along with each register's refusal.
func TestAppraise_PinsTheBootChain(t *testing.T) {
	pol := capturePolicy(nil)
	if _, err := Appraise(context.Background(), loadReport(t, strictFixturePath), strictFixtureNonce, pol, strictFixtureNow); err != nil {
		t.Fatalf("the capture refused: %v", err)
	}
	for _, n := range []int{-1, 0, 1, 2} {
		rep := loadReport(t, strictFixturePath)
		quote, err := hex.DecodeString(rep.Attestation.Evidence.Quote)
		if err != nil {
			t.Fatal(err)
		}
		reg, ok := attest.QuoteMRTD(quote)
		if n >= 0 {
			reg, ok = attest.QuoteRTMR(quote, n)
		}
		if !ok {
			t.Fatalf("register %d absent", n)
		}
		reg[0] ^= 1
		rep.Attestation.Evidence.Quote = hex.EncodeToString(quote)
		if _, err := Appraise(context.Background(), rep, strictFixtureNonce, pol, strictFixtureNow); !errors.Is(err, attest.ErrBootChainMismatch) {
			t.Errorf("register %d flipped: err = %v, want ErrBootChainMismatch", n, err)
		}
	}
	// A caller's empty table refuses rather than skipping the check.
	pol.TrustedBootChains = []attest.BootChain{}
	if _, err := Appraise(context.Background(), loadReport(t, strictFixturePath), strictFixtureNonce, pol, strictFixtureNow); !errors.Is(err, attest.ErrBootChainUnknown) {
		t.Errorf("empty table: err = %v, want ErrBootChainUnknown", err)
	}
}

// withStorageEvent appends a storage-encrypted runtime event to rep's log and
// writes the edited log's replay into the quote's RTMR3.
func withStorageEvent(t *testing.T, rep *AttestationReport, payload string) *AttestationReport {
	t.Helper()
	var events []map[string]json.RawMessage
	if err := json.Unmarshal([]byte(rep.Attestation.Evidence.EventLog), &events); err != nil {
		t.Fatal(err)
	}
	events = append(events, map[string]json.RawMessage{
		"imr":           json.RawMessage("3"),
		"event_type":    json.RawMessage(strconv.FormatUint(uint64(attest.DstackRuntimeEventType), 10)),
		"digest":        json.RawMessage(`""`),
		"event":         json.RawMessage(`"` + attest.EventStorageEncrypted + `"`),
		"event_payload": json.RawMessage(`"` + payload + `"`),
	})
	logBytes, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := attest.ParseEventLog(string(logBytes))
	if err != nil {
		t.Fatal(err)
	}
	rtmr3, _, err := attest.ReplayRTMR3(parsed)
	if err != nil {
		t.Fatal(err)
	}
	quote, err := hex.DecodeString(rep.Attestation.Evidence.Quote)
	if err != nil {
		t.Fatal(err)
	}
	reg, ok := attest.QuoteRTMR(quote, 3)
	if !ok {
		t.Fatal("the capture's quote has no RTMR3")
	}
	copy(reg, rtmr3)
	rep.Attestation.Evidence.Quote = hex.EncodeToString(quote)
	rep.Attestation.Evidence.EventLog = string(logBytes)
	return rep
}

// TestAppraise_RefusesAStaleNonce is the freshness binding, and it is the step
// that carries the whole guarantee.
//
// Without it, every other check proves only that SOME enclave produced a
// well-formed document at SOME point — which is exactly what an operator who
// has since repointed the deployment would replay.
func TestAppraise_RefusesAStaleNonce(t *testing.T) {
	_, err := Appraise(context.Background(), loadFixture(t), strings.Repeat("b", 64), fixturePolicy(), fixtureNow)
	if err == nil {
		t.Fatal("a report bound to a DIFFERENT nonce verified — the report is a recording, " +
			"and nothing establishes the enclave is answering now")
	}
	if !strings.Contains(err.Error(), "report_data") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestAppraise_RefusesAnUntrustedOSImage, and specifically an EMPTY allowlist,
// which must refuse everything rather than read as "no constraint".
func TestAppraise_RefusesAnUntrustedOSImage(t *testing.T) {
	for _, tc := range []struct {
		name   string
		images []string
	}{
		{"empty list refuses everything", nil},
		{"a different image", []string{strings.Repeat("00", 32)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pol := fixturePolicy()
			pol.TrustedOSImages = tc.images
			_, err := Appraise(context.Background(), loadFixture(t), fixtureNonce, pol, fixtureNow)
			if err == nil {
				t.Fatal("an unrecognized guest image was admitted")
			}
			if !strings.Contains(err.Error(), "os-image-hash") {
				t.Errorf("refused for the wrong reason: %v", err)
			}
		})
	}
}

// TestAppraise_RefusesAnExpiredKeyset. The keyset's not_after bounds the whole
// chain — quote → digest → keyset → TLS pin and receipt key — so past it the
// gateway no longer claims those keys even though the quote still verifies.
// The quote verifying is precisely why this needs its own check.
func TestAppraise_RefusesAnExpiredKeyset(t *testing.T) {
	rep := loadFixture(t)
	ks, err := rep.Attestation.Keyset()
	if err != nil {
		t.Fatal(err)
	}
	after := time.Unix(ks.NotAfter, 0).Add(time.Second)

	if _, err := Appraise(context.Background(), rep, fixtureNonce, fixturePolicy(), after); err == nil {
		t.Fatal("an expired keyset verified")
	} else if !strings.Contains(err.Error(), "expired") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestAppraise_RefusesATamperedKeyset. The digest is recomputed from the raw
// bytes, so editing any byte of the keyset — including a field this build does
// not model — must break the binding rather than be silently dropped by a
// struct round-trip.
func TestAppraise_RefusesATamperedKeyset(t *testing.T) {
	rep := loadFixture(t)
	var m map[string]json.RawMessage
	if err := json.Unmarshal(rep.Attestation.WorkloadKeyset, &m); err != nil {
		t.Fatal(err)
	}
	// A field no struct here models. A round-trip through WorkloadKeyset
	// would drop it and the digest would still match — which is the bug
	// the raw-bytes rule exists to prevent.
	m["some_field_this_build_does_not_model"] = json.RawMessage(`"x"`)
	edited, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	rep.Attestation.WorkloadKeyset = edited

	if _, err := Appraise(context.Background(), rep, fixtureNonce, fixturePolicy(), fixtureNow); err == nil {
		t.Fatal("an edited keyset verified — the digest is not over the bytes as received")
	} else if !strings.Contains(err.Error(), "keyset digest") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestAppraise_RefusesATamperedEventLog. The replay is what turns the log from
// a self-report into evidence; an edited log must not reach the compose gate.
func TestAppraise_RefusesATamperedEventLog(t *testing.T) {
	rep := loadFixture(t)
	var events []attest.Event
	if err := json.Unmarshal([]byte(rep.Attestation.Evidence.EventLog), &events); err != nil {
		t.Fatal(err)
	}
	// Rewrite the measured os-image-hash to one this test's policy
	// trusts. If the replay were skipped, the substitution would sail
	// through check 6.
	for i := range events {
		if events[i].Event == attest.EventOSImageHash {
			events[i].EventPayload = strings.Repeat("11", 32)
		}
	}
	edited, err := json.Marshal(events)
	if err != nil {
		t.Fatal(err)
	}
	rep.Attestation.Evidence.EventLog = string(edited)

	pol := fixturePolicy()
	pol.TrustedOSImages = []string{strings.Repeat("11", 32)}

	if _, err := Appraise(context.Background(), rep, fixtureNonce, pol, fixtureNow); err == nil {
		t.Fatal("a rewritten event log verified — the replay is not gating")
	} else if !strings.Contains(err.Error(), "replay") {
		t.Errorf("refused for the wrong reason: %v", err)
	}
}

// TestAppraise_ChainFailureIsFatal. A nil VerifyChain means "established
// elsewhere"; a non-nil one that refuses must stop the appraisal.
func TestAppraise_ChainFailureIsFatal(t *testing.T) {
	sentinel := errors.New("intel says no")
	pol := fixturePolicy()
	pol.VerifyChain = func(context.Context, []byte) error { return sentinel }

	if _, err := Appraise(context.Background(), loadFixture(t), fixtureNonce, pol, fixtureNow); err == nil {
		t.Fatal("a refused vendor chain was ignored")
	} else if !errors.Is(err, sentinel) {
		t.Errorf("the chain error did not survive: %v", err)
	}
}

// ---------------------------------------------------------------------------
// Channel binding
// ---------------------------------------------------------------------------

// TestBindChannel is the step that connects "an enclave produced this quote"
// to "the connection I am about to send a prompt over ends in that enclave".
func TestBindChannel(t *testing.T) {
	rep := loadFixture(t)
	ks, err := rep.Attestation.Keyset()
	if err != nil {
		t.Fatal(err)
	}
	const host = "inference.phala.com"
	pinned, ok := ks.TLSKeyFor(host)
	if !ok {
		t.Fatalf("the captured keyset binds no TLS key for %s; it names %v", host, ks.TLSPublicKeys)
	}

	t.Run("matching SPKI binds", func(t *testing.T) {
		var v Verdict
		if err := v.BindChannel(ks, host, pinned.SPKISHA256); err != nil {
			t.Fatalf("the attested SPKI was rejected: %v", err)
		}
		if v.SPKI != strings.ToLower(pinned.SPKISHA256) {
			t.Errorf("pin = %s, want %s", v.SPKI, pinned.SPKISHA256)
		}
	})

	t.Run("a different SPKI is refused", func(t *testing.T) {
		var v Verdict
		err := v.BindChannel(ks, host, strings.Repeat("ff", 32))
		if !errors.Is(err, ErrSPKIMismatch) {
			t.Fatalf("a foreign key bound successfully: %v", err)
		}
		if v.SPKI != "" {
			t.Error("a failed binding still recorded a pin")
		}
	})

	// An unlisted domain must refuse rather than fall back to any entry.
	// A keyset entry scoped to a domain we did not ask about binds a
	// different service.
	t.Run("an unlisted domain is refused", func(t *testing.T) {
		var v Verdict
		if err := v.BindChannel(ks, "not-in-the-keyset.example", pinned.SPKISHA256); err == nil {
			t.Fatal("a domain the keyset never named was bound")
		}
	})
}

// ---------------------------------------------------------------------------
// The provider gate
// ---------------------------------------------------------------------------

// TestCheckModelProviders is the gate that decides who reads the prompt.
//
// Measured 2026-09-24: inference.phala.com fans out to Chutes, NEAR AI and
// Tinfoil as well as Phala's own GPU CVMs, so verifying the gateway's enclave
// establishes which code read the prompt FIRST and not which vendor ran the
// model.
func TestCheckModelProviders(t *testing.T) {
	list := &ModelList{Data: []ModelEntry{
		{ID: "z-ai/glm-5.3", Providers: []string{"phala"}},
		{ID: "deepseek/deepseek-v4-flash-0731", Providers: []string{"chutes"}},
		{ID: "qwen/qwen3.8-27b", Providers: []string{"chutes", "phala"}},
		{ID: "no/providers", Providers: nil},
	}}
	allow := []string{"phala"}

	if err := CheckModelProviders(list, []string{"z-ai/glm-5.3"}, allow); err != nil {
		t.Fatalf("a phala-only model was refused: %v", err)
	}
	for _, tc := range []struct{ name, model, wantIn string }{
		{"a foreign provider", "deepseek/deepseek-v4-flash-0731", "chutes"},
		{"ANY foreign provider in a multi-provider model", "qwen/qwen3.8-27b", "chutes"},
		{"no declared provider", "no/providers", "names no upstream provider"},
		{"absent from the catalog", "made/up", "not in the gateway's catalog"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := CheckModelProviders(list, []string{tc.model}, allow)
			if err == nil {
				t.Fatalf("%q was admitted", tc.model)
			}
			if !strings.Contains(err.Error(), tc.wantIn) {
				t.Errorf("err = %v, want it to mention %q", err, tc.wantIn)
			}
		})
	}

	// A multi-provider model is the one worth stating twice: the gate is
	// "every provider is allowed", not "some provider is allowed".
	// Reading it the other way admits a model the gateway may route to
	// anyone, on the strength of one acceptable option.
	if err := CheckModelProviders(list, []string{"qwen/qwen3.8-27b"}, []string{"phala", "chutes"}); err != nil {
		t.Errorf("a model whose every provider is allowed was refused: %v", err)
	}

	if err := CheckModelProviders(list, []string{"z-ai/glm-5.3"}, nil); err == nil {
		t.Error("an empty allow-list admitted a model; empty must refuse, not mean 'any'")
	}
}
