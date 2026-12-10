/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// at walks a decoded JSON value by object keys and array indexes.
func at(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("at %v: not an object", path)
			}
			v = m[k]
		case int:
			a, ok := v.([]any)
			if !ok || k >= len(a) {
				t.Fatalf("at %v: not an array long enough", path)
			}
			v = a[k]
		}
	}
	return v
}

// set replaces the value at path, whose last element is an object key.
func set(t *testing.T, root any, value any, path ...any) {
	t.Helper()
	parent := at(t, root, path[:len(path)-1]...).(map[string]any)
	parent[path[len(path)-1].(string)] = value
}

// flipB64 flips one bit of the base64 string's decoded byte i (from the end
// when negative).
func flipB64(t *testing.T, s string, i int) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 {
		t.Fatalf("flipB64: %v", err)
	}
	if i < 0 {
		i += len(b)
	}
	b[i] ^= 0x01
	return base64.StdEncoding.EncodeToString(b)
}

func editCollateral(t *testing.T, doc *TinfoilDocument, id string, f func(map[string]any)) {
	t.Helper()
	for i := range doc.Collateral {
		if doc.Collateral[i].ID != id {
			continue
		}
		d := json.NewDecoder(bytes.NewReader(doc.Collateral[i].Data))
		d.UseNumber()
		var m map[string]any
		if err := d.Decode(&m); err != nil {
			t.Fatal(err)
		}
		f(m)
		raw, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		doc.Collateral[i].Data = raw
		return
	}
	t.Fatalf("no %q collateral", id)
}

// editCheckpointLogLine rewrites the signature on the config entry's
// checkpoint line from the pinned log; an empty result drops the line.
func editCheckpointLogLine(t *testing.T, doc *TinfoilDocument, f func(sig string) string) {
	t.Helper()
	editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
		cp := at(t, m, "sigstore_bundle", "verificationMaterial", "tlogEntries", 0, "inclusionProof", "checkpoint").(map[string]any)
		prefix := "— " + rekorV2Origin + " "
		var out []string
		found := false
		for _, line := range strings.Split(cp["envelope"].(string), "\n") {
			if sig, ok := strings.CutPrefix(line, prefix); ok {
				found = true
				if s := f(sig); s != "" {
					out = append(out, prefix+s)
				}
				continue
			}
			out = append(out, line)
		}
		if !found {
			t.Fatal("checkpoint carries no line from the pinned log")
		}
		cp["envelope"] = strings.Join(out, "\n")
	})
}

const (
	glmProject   = "tinfoil-inference/glm-5-3"
	glmContainer = "container:sha256:54c8c7744c7c9a5f4a0519194dbadbc6a103de264b775561d073d0ff6549a2be"
)

// TestAppraiseTinfoilReplica_Refusals breaks one link of the chain at a time.
// Each case names the refusal it expects, so a case refused for some other
// reason (an earlier check tripping on the edit) fails rather than passes.
func TestAppraiseTinfoilReplica_Refusals(t *testing.T) {
	bundle := []any{"sigstore_bundle"}
	vm := append(bundle, "verificationMaterial")
	tlog := append(vm, "tlogEntries", 0)

	for _, tc := range []struct {
		name    string
		project string
		pol     func(*TinfoilPolicy)
		now     time.Time
		nonce   string
		edit    func(t *testing.T, doc *TinfoilDocument)
		want    string
	}{
		{
			name: "a config byte",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					m["config_base64"] = flipB64(t, m["config_base64"].(string), 40)
				})
			},
			want: "not the endorsed digest",
		},
		{
			name: "the endorsement reference",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					m["endorsement_ref"] = "sha256:" + strings.Repeat("0", 64)
				})
			},
			want: "endorsement_ref",
		},
		{
			name: "the statement signature",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					p := append(bundle, "dsseEnvelope", "signatures", 0)
					s := at(t, m, p...).(map[string]any)
					s["sig"] = flipB64(t, s["sig"].(string), -2)
				})
			},
			// The outer timestamp is over the signature bytes, so it
			// is what notices first.
			want: "timestamp is over other bytes",
		},
		{
			name: "the signature timestamp",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					ts := at(t, m, append(vm, "timestampVerificationData", "rfc3161Timestamps", 0)...).(map[string]any)
					ts["signedTimestamp"] = flipB64(t, ts["signedTimestamp"].(string), -3)
				})
			},
			want: "signature timestamp",
		},
		{
			name: "no signature timestamp",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					set(t, m, []any{}, append(vm, "timestampVerificationData", "rfc3161Timestamps")...)
				})
			},
			want: "0 signature timestamps",
		},
		{
			name: "the issuer certificate is the leaf",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					m["issuer_certificate_der"] = at(t, m, append(vm, "certificate", "rawBytes")...)
				})
			},
			want: "pinned registry root key",
		},
		{
			name: "another registry root",
			pol: func(p *TinfoilPolicy) {
				k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				tr := *publicRegistryTrust
				tr.root = &k.PublicKey
				p.registry = &tr
			},
			want: "pinned registry root key",
		},
		{
			name: "the inclusion proof",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					h := at(t, m, append(tlog, "inclusionProof", "hashes")...).([]any)
					h[0] = flipB64(t, h[0].(string), 0)
				})
			},
			want: "inclusion",
		},
		{
			// The log's own line, not a witness's: the checkpoint
			// carries witness cosignatures too, which we do not read.
			name: "the log's checkpoint signature",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCheckpointLogLine(t, doc, func(sig string) string { return flipB64(t, sig, -1) })
			},
			want: "not signed by the pinned Rekor v2 key",
		},
		{
			name: "only witness signatures on the checkpoint",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCheckpointLogLine(t, doc, func(string) string { return "" })
			},
			want: "not signed by the pinned Rekor v2 key",
		},
		{
			name: "a log entry from another log only",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					lid := at(t, m, append(tlog, "logId")...).(map[string]any)
					lid["keyId"] = base64.StdEncoding.EncodeToString(make([]byte, 32))
				})
			},
			want: "no entry from the pinned Rekor v2 log",
		},
		{
			// A bound on work, not trust: Rekor writes one entry.
			name: "nine log entries",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					entry := at(t, m, tlog...)
					set(t, m, []any{entry, entry, entry, entry, entry, entry, entry, entry, entry}, append(vm, "tlogEntries")...)
				})
			},
			want: "9 log entries",
		},
		{
			name: "an entry naming another index than its proof",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "tinfoil-config", func(m map[string]any) {
					at(t, m, tlog...).(map[string]any)["logIndex"] = "1"
				})
			},
			want: "different indexes",
		},
		{
			name: "a stale approval",
			now:  registryFixtureNow.Add(4 * 24 * time.Hour),
			want: "more than",
		},
		{
			name: "an approval from the future",
			now:  registryFixtureNow.Add(-10 * 24 * time.Hour),
			want: "in the future",
		},
		{
			name: "a project the operator did not list",
			pol:  func(p *TinfoilPolicy) { p.ModelRepos = []string{"tinfoil-inference/gpt-oss-120b"} },
			want: "not in require_model_repos",
		},
		{
			name:    "another listed project's name",
			project: "tinfoil-inference/gpt-oss-120b",
			pol:     func(p *TinfoilPolicy) { p.ModelRepos = append(p.ModelRepos, "tinfoil-inference/gpt-oss-120b") },
			want:    "endorsed for",
		},
		{
			name: "MRCONFIGID",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editReport(t, doc, func(r []byte) { r[tdxQuoteHeaderLen+tdxBodyMRConfigID] ^= 1 })
			},
			want: "machine class",
		},
		{
			name: "MRTD",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editReport(t, doc, func(r []byte) { r[tdxQuoteHeaderLen+tdxMRTDOff] ^= 1 })
			},
			want: "machine class",
		},
		{
			name: "RTMR3",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editReport(t, doc, func(r []byte) { r[tdxQuoteHeaderLen+tdxRTMR3Off] ^= 1 })
			},
			want: "machine class",
		},
		{
			name:  "another nonce",
			nonce: strings.Repeat("ab", 32),
			want:  "REPORTDATA",
		},
		{
			name: "a runtime the config does not pin",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "runtime", func(m map[string]any) { m["tag"] = "v0.15.4+gpu" })
			},
			want: "the config pins",
		},
		{
			name: "a runtime manifest byte",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "runtime", func(m map[string]any) {
					m["manifest_base64"] = flipB64(t, m["manifest_base64"].(string), 20)
				})
			},
			want: "not the pinned digest",
		},
		{
			name: "the platform approval in place of the runtime's",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				pf := collateralRaw(t, doc, "platform-freshness")
				for i := range doc.Collateral {
					if doc.Collateral[i].ID == "runtime-freshness" {
						doc.Collateral[i].Data = pf
					}
				}
			},
			want: "freshness approves",
		},
		{
			name: "a platform release under another tag",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, "platform", func(m map[string]any) { m["tag"] = "platform-v0.1.19" })
			},
			want: "platform platform-v0.1.19",
		},
		{
			name: "container provenance for another image",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				editCollateral(t, doc, glmContainer, func(m map[string]any) { m["digest"] = strings.Repeat("0", 64) })
			},
			want: "names digest",
		},
		{
			name: "a collateral entry twice",
			edit: func(t *testing.T, doc *TinfoilDocument) {
				doc.Collateral = append(doc.Collateral, doc.Collateral[1])
			},
			want: "twice",
		},
		{
			name: "no collateral format",
			edit: func(t *testing.T, doc *TinfoilDocument) { doc.CollateralFormat = "" },
			want: "collateral format",
		},
		{
			name: "the vendor refuses the quote",
			pol: func(p *TinfoilPolicy) {
				p.VerifyTDX = func(context.Context, []byte) error { return errors.New("vendor says no") }
			},
			want: "vendor says no",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := loadTinfoilDoc(t, replicaTDXGLM)
			if tc.edit != nil {
				tc.edit(t, doc)
			}
			pol := replicaPolicy(glmProject)
			if tc.pol != nil {
				tc.pol(&pol)
			}
			project := tc.project
			if project == "" {
				project = glmProject
			}
			now := tc.now
			if now.IsZero() {
				now = registryFixtureNow
			}
			nonce := tc.nonce
			if nonce == "" {
				nonce = doc.Challenge.Nonce
			}
			v, err := AppraiseTinfoilReplica(t.Context(), doc, nonce, project, pol, now)
			if err == nil {
				t.Fatalf("admitted: %+v", v)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("refused for another reason: %v (want %q)", err, tc.want)
			}
		})
	}
}

// crypto_material is bound by report_data, so a tampered key never reaches
// the parser through a document (the next test pins that); these are the
// shapes a genuine one could still take.
func TestTinfoilHPKEKey(t *testing.T) {
	const (
		x25519 = "https://tinfoil.sh/key/x25519-hpke/v1"
		hybrid = "https://tinfoil.sh/key/mlkem768-x25519-hpke/v1"
	)
	key := strings.Repeat("ab", 32)
	sk, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pqKey := hex.EncodeToString(sk.PublicKey().Bytes())
	item := func(id, format, data string) string {
		return `{"id":"` + id + `","format":"` + format + `","data":"` + data + `"}`
	}
	cm := func(items ...string) []byte {
		return []byte(`{"format":"https://tinfoil.sh/crypto-material/v1","items":[` + strings.Join(items, ",") + `]}`)
	}
	tls := item("tls", "https://tinfoil.sh/key/spki-fp-sha256/v1", strings.Repeat("cd", 32))
	for name, tc := range map[string]struct {
		cm      []byte
		kem     uint16
		wantHex string
	}{
		"X25519 alone":                 {cm(tls, item("hpke", x25519, key)), ehbp.KEMX25519, key},
		"hpke-pq over hpke":            {cm(tls, item("hpke", x25519, key), item("hpke-pq", hybrid, pqKey)), ehbp.KEMMLKEM768X25519, pqKey},
		"hpke-pq listed first":         {cm(item("hpke-pq", hybrid, pqKey), item("hpke", x25519, key)), ehbp.KEMMLKEM768X25519, pqKey},
		"a hybrid key under hpke":      {cm(item("hpke", hybrid, pqKey)), ehbp.KEMMLKEM768X25519, pqKey},
		"hpke-pq with no X25519 entry": {cm(item("hpke-pq", hybrid, pqKey)), ehbp.KEMMLKEM768X25519, pqKey},
	} {
		got, err := tinfoilHPKEKey(tc.cm)
		if err != nil || got.KEM() != tc.kem || hex.EncodeToString(got.Bytes()) != tc.wantHex {
			t.Errorf("%s: = %v, %v", name, got, err)
		}
	}
	for name, c := range map[string][]byte{
		"no HPKE key":            cm(tls),
		"two HPKE keys":          cm(item("hpke", x25519, key), item("hpke", x25519, strings.Repeat("ef", 32))),
		"two hpke-pq keys":       cm(item("hpke-pq", hybrid, pqKey), item("hpke-pq", hybrid, pqKey)),
		"an X25519 hpke-pq":      cm(item("hpke", x25519, key), item("hpke-pq", x25519, key)),
		"a bad hpke beside pq":   cm(item("hpke", x25519, key[:62]), item("hpke-pq", hybrid, pqKey)),
		"an unknown format":      cm(item("hpke", "https://tinfoil.sh/key/p256-hpke/v1", key)),
		"a short key":            cm(item("hpke", x25519, key[:62])),
		"not hex":                cm(item("hpke", x25519, strings.Repeat("zz", 32))),
		"X25519 bytes as hybrid": cm(item("hpke", hybrid, key)),
		"hybrid bytes as X25519": cm(item("hpke", x25519, pqKey)),
	} {
		if _, err := tinfoilHPKEKey(c); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

// The replica path binds crypto_material as the router path does: a swapped
// HPKE key fails report_data before it is read.
func TestAppraiseTinfoilReplica_SwappedHPKEKeyIsRefused(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	editSection(t, &doc.CryptoMaterial, func(m map[string]any) {
		for _, it := range m["items"].([]any) {
			if it := it.(map[string]any); it["id"] == "hpke" {
				it["data"] = strings.Repeat("ab", 32)
			}
		}
	})
	_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, replicaPolicy(glmProject), registryFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "does not commit to our nonce") {
		t.Fatalf("err = %v", err)
	}
}

// TestAppraiseTinfoilReplica_EveryCollateralIsRequired drops each entry in
// turn: the cpu endorsement aside (the TDX quote carries its own chain), a
// document missing any of them names no source for part of what it runs.
func TestAppraiseTinfoilReplica_EveryCollateralIsRequired(t *testing.T) {
	for _, id := range []string{"tinfoil-config", "runtime", "runtime-freshness", "platform", "platform-freshness", glmContainer} {
		t.Run(id, func(t *testing.T) {
			doc := loadTinfoilDoc(t, replicaTDXGLM)
			dropCollateral(doc, id)
			if _, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, replicaPolicy(glmProject), registryFixtureNow); err == nil {
				t.Fatal("admitted")
			}
		})
	}
}

// TestAppraiseTinfoilReplica_LastsAsLongAsItsApprovals: a verdict must not
// outlive the oldest approval it rests on, even inside the day a verdict
// otherwise lasts.
func TestAppraiseTinfoilReplica_LastsAsLongAsItsApprovals(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	// The platform was approved 2026-12-04T23:47:35Z, the oldest of the
	// three (runtime 12-06, config 12-07).
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	v, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, replicaPolicy(glmProject), now)
	if err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 12, 11, 23, 47, 35, 0, time.UTC); !v.NotAfter.Equal(want) {
		t.Fatalf("NotAfter = %s, want %s", v.NotAfter, want)
	}
}

// The time rules, each at its boundary: just inside admits, just past refuses.
// No real document sits past any of them, so the instant (or, for the two
// trust values, the rule itself) is moved to the document instead.
func TestVerifyRegistryConfig_TimeBoundaries(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	raw := collateralRaw(t, doc, "tinfoil-config")
	rc, err := verifyRegistryConfig(publicRegistryTrust, raw, registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	withTrust := func(f func(*registryTrust)) *registryTrust {
		tr := *publicRegistryTrust
		f(&tr)
		return &tr
	}
	gap := rc.ApprovedAt.Sub(rc.SignedAt)
	earliest := minTime(rc.SignedAt, rc.ApprovedAt)

	for _, tc := range []struct {
		name  string
		trust *registryTrust
		now   time.Time
		want  string // "" admits
	}{
		{"signed at the edge of the future skew", publicRegistryTrust, rc.SignedAt.Add(-registryFutureSkew), ""},
		{"signed past the future skew", publicRegistryTrust, rc.SignedAt.Add(-registryFutureSkew - time.Second), "signature timestamp is in the future"},
		{"approved as late as the skew allows", withTrust(func(tr *registryTrust) { tr.approvalSkew = gap }), registryFixtureNow, ""},
		{"approved after the skew", withTrust(func(tr *registryTrust) { tr.approvalSkew = gap - time.Nanosecond }), registryFixtureNow, "approval follows its signature"},
		{"timestamped as the TSA's trust begins", withTrust(func(tr *registryTrust) { tr.tsaValidFrom = earliest }), registryFixtureNow, ""},
		{"timestamped before the TSA was trusted", withTrust(func(tr *registryTrust) { tr.tsaValidFrom = earliest.Add(time.Nanosecond) }), registryFixtureNow, "predates the TSA's trusted period"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifyRegistryConfig(tc.trust, raw, tc.now)
			switch {
			case tc.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Fatalf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

// The approval timestamp's own future bound, reached through a freshness
// statement, which has no signature timestamp to trip first.
func TestVerifyArtifactFreshness_FutureBoundary(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	rc, err := verifyRegistryConfig(publicRegistryTrust, collateralRaw(t, doc, "tinfoil-config"), registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	want := registryArtifact{Kind: "runtime", Repo: tinfoilRuntimeRepo, Tag: rc.Runtime.canonicalTag(),
		Name: runtimeManifestName(rc.Runtime.Tag), Digest: rc.Runtime.Digest}
	raw := collateralRaw(t, doc, "runtime-freshness")
	approved, err := verifyArtifactFreshness(publicRegistryTrust, raw, want, registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifyArtifactFreshness(publicRegistryTrust, raw, want, approved.Add(-registryFutureSkew)); err != nil {
		t.Fatalf("at the edge: %v", err)
	}
	if _, err := verifyArtifactFreshness(publicRegistryTrust, raw, want, approved.Add(-registryFutureSkew-time.Second)); err == nil || !strings.Contains(err.Error(), "in the future") {
		t.Fatalf("past the edge: err = %v", err)
	}
}

func TestAppraiseTinfoilReplica_TurinIsRefusedByName(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaSNPTurin)
	_, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, glmProject, replicaPolicy(glmProject), registryFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "Turin") {
		t.Fatalf("err = %v, want a Turin refusal", err)
	}
}

// The router's identity in the registry is unknown, so a router document in
// that format is refused rather than appraised against a guessed name.
func TestAppraiseTinfoil_RouterInRegistryFormatIsRefused(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	_, err := AppraiseTinfoil(t.Context(), doc, doc.Challenge.Nonce, TinfoilPolicy{ModelRepos: []string{glmProject}, VerifyTDX: passTDX}, registryFixtureNow)
	if err == nil || !strings.Contains(err.Error(), "router identity") {
		t.Fatalf("err = %v", err)
	}
}

func TestRegistryPinnedTrust(t *testing.T) {
	// The root's hint is what Tinfoil's freshness bundles name it by, and
	// the log's key id is what Rekor v2 entries carry: both are read here
	// from the PEMs and compared with values taken from the captured
	// documents, not from this code.
	if publicRegistryTrust.rootHint != "J4/dwixneOvUPEEizF3WGcRiLOpQvzk5Kd8ThACLK60=" {
		t.Errorf("registry root hint = %s", publicRegistryTrust.rootHint)
	}
	if got := hex.EncodeToString(publicRegistryTrust.rekorKeyID); !strings.HasPrefix(got, "cf119915") {
		t.Errorf("rekor v2 key id = %s", got)
	}
	// The time rules, as literals: the boundary tests move each to the
	// document, so only this says what the node enforces.
	if !publicRegistryTrust.tsaValidFrom.Equal(time.Date(2025, 7, 4, 0, 0, 0, 0, time.UTC)) || publicRegistryTrust.approvalSkew != time.Minute ||
		registryFutureSkew != 5*time.Minute || registryMaxAge != 7*24*time.Hour || registryCertValidity != 10*time.Minute {
		t.Errorf("time rules: tsa from %s, approval skew %s, future %s, max age %s, cert %s",
			publicRegistryTrust.tsaValidFrom, publicRegistryTrust.approvalSkew, registryFutureSkew, registryMaxAge, registryCertValidity)
	}

	// After a Sigstore TSA rotation the first registry timestamp under the
	// new certificate is a refusal; update the PEMs and these together.
	for name, tc := range map[string]struct{ pem, sha256 string }{
		"tsa leaf": {sigstoreTSALeafPEM, "85f927bc07ab62cac3b44356c10efc81b2c6883fda7ab9e6d870d9d13acd05b7"},
		"tsa root": {sigstoreTSARootPEM, "2aca8fea5d3ce48b01cc77076293c280e6c23ffe44034757ee7833ca9f45d633"},
	} {
		c, err := parsePEMCert(tc.pem)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := sha256.Sum256(c.Raw); hex.EncodeToString(got[:]) != tc.sha256 {
			t.Errorf("%s fingerprint = %x, want %s", name, got, tc.sha256)
		}
	}
}

// testRegistryCA is an issuer under a test root key, standing in for the
// registry's own, so the certificate profile can be exercised case by case.
type testRegistryCA struct {
	trust  *registryTrust
	key    *ecdsa.PrivateKey
	issuer *x509.Certificate
}

func newTestRegistryCA(t *testing.T) *testRegistryCA {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test registry root"},
		NotBefore:             time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testRegistryCA{trust: &registryTrust{root: &k.PublicKey}, key: k, issuer: c}
}

var testCertTime = time.Date(2026, 12, 7, 3, 33, 0, 0, time.UTC)

func (ca *testRegistryCA) leaf(t *testing.T, edit func(*x509.Certificate, **ecdsa.PrivateKey)) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	scope, _ := url.Parse(registryPublicScope)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		NotBefore:             testCertTime.Add(-time.Minute),
		NotAfter:              testCertTime.Add(9 * time.Minute),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
		BasicConstraintsValid: true,
		URIs:                  []*url.URL{scope},
	}
	signer := ca.key
	if edit != nil {
		edit(tmpl, &k)
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.issuer, &k.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func sanExtension(t *testing.T, critical bool, uris ...string) pkix.Extension {
	t.Helper()
	var names []asn1.RawValue
	for _, u := range uris {
		names = append(names, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(u)})
	}
	v, err := asn1.Marshal(names)
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSubjectAltName, Critical: critical, Value: v}
}

func TestVerifyRegistryCertificate_Profile(t *testing.T) {
	ca := newTestRegistryCA(t)
	if _, err := verifyRegistryCertificate(ca.trust, ca.leaf(t, nil), ca.issuer.Raw, testCertTime); err != nil {
		t.Fatalf("the profile itself: %v", err)
	}
	for _, tc := range []struct {
		name string
		edit func(*x509.Certificate, **ecdsa.PrivateKey)
		at   time.Time
	}{
		{name: "valid for longer than ten minutes", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
			c.NotAfter = c.NotBefore.Add(registryCertValidity + time.Second)
		}},
		{name: "a CA", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) { c.IsCA = true }},
		{name: "no basic constraints", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) { c.BasicConstraintsValid = false }},
		{name: "another key usage", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign
		}},
		{name: "server auth too", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
			c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageServerAuth)
		}},
		{name: "a subject", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) { c.Subject = pkix.Name{CommonName: "x"} }},
		{name: "a second URI", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
			c.ExtraExtensions = []pkix.Extension{sanExtension(t, true, registryPublicScope, "https://example.com")}
		}},
		{name: "a DNS name", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) { c.DNSNames = []string{"example.com"} }},
		{name: "a non-critical SAN", edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
			c.ExtraExtensions = []pkix.Extension{sanExtension(t, false, registryPublicScope)}
		}},
		{name: "the root key itself", edit: func(_ *x509.Certificate, k **ecdsa.PrivateKey) { *k = ca.key }},
		// Valid at the signing time, but outside the issuer's window: x509
		// checks each certificate at that instant only, so containment is
		// ours to check.
		{name: "starting before its issuer", at: time.Date(2026, 1, 1, 0, 1, 0, 0, time.UTC),
			edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
				c.NotBefore = time.Date(2025, 12, 31, 23, 59, 0, 0, time.UTC)
				c.NotAfter = c.NotBefore.Add(9 * time.Minute)
			}},
		{name: "ending after its issuer", at: time.Date(2026, 12, 31, 23, 58, 0, 0, time.UTC),
			edit: func(c *x509.Certificate, _ **ecdsa.PrivateKey) {
				c.NotBefore = time.Date(2026, 12, 31, 23, 55, 0, 0, time.UTC)
				c.NotAfter = c.NotBefore.Add(9 * time.Minute)
			}},
		{name: "before its validity", at: testCertTime.Add(-2 * time.Minute)},
		{name: "after its validity", at: testCertTime.Add(10 * time.Minute)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			when := tc.at
			if when.IsZero() {
				when = testCertTime
			}
			if _, err := verifyRegistryCertificate(ca.trust, ca.leaf(t, tc.edit), ca.issuer.Raw, when); err == nil {
				t.Fatal("admitted")
			}
		})
	}

	t.Run("an issuer carrying the root key but signed by another", func(t *testing.T) {
		other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tmpl := *ca.issuer
		parent := tmpl
		parent.PublicKey = nil // else x509 refuses to sign with a key the parent does not carry
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &parent, &ca.key.PublicKey, other)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := verifyRegistryCertificate(ca.trust, ca.leaf(t, nil), der, testCertTime); err == nil || !strings.Contains(err.Error(), "self-signed") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestPlatformPolicies_TDXPolicyFor(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	p, _, err := verifyRegistryPlatform(publicRegistryTrust, collateralRaw(t, doc, "platform"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.tdxPolicyFor(strings.Repeat("0", 32)); err == nil {
		t.Fatal("an unlisted machine was given a policy")
	}
	for ppid, class := range p.Machines {
		pol := p.Policies[class]
		if pol.Platform != "tdx" {
			continue
		}
		if _, got, err := p.tdxPolicyFor(ppid); err != nil || got != class {
			t.Fatalf("%s: class %q err %v", ppid, got, err)
		}
		break
	}
}
