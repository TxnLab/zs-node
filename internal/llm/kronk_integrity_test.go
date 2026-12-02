/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package llm

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
)

// kronkIntegrityPayload is the shape a live Kronk 1.30.x returns, captured from
// a server serving mtp-Qwen3.6-35B-A3B-Q8_0. Note the two properties the
// provider's contract rests on: the weights artifact's local filename carries an
// "mtp-" prefix the source repo does not publish, and the projection artifact is
// stored under the weights file's own stem rather than the repo's
// "mmproj-F16.gguf" — which is why nothing downstream may key on filename.
const kronkIntegrityPayload = `{
  "object": "model_integrity.list",
  "data": [
    {"id": "mtp-Qwen3.6-35B-A3B-Q8_0", "owned_by": "unsloth",
     "model_family": "Qwen3.6-35B-A3B-MTP-GGUF", "status": "verified", "verified": true,
     "artifacts": [
       {"role": "weights", "filename": "mtp-Qwen3.6-35B-A3B-Q8_0.gguf",
        "digest": "sha256:c1283d8b80c3e38b2735ddbc9766d3b3126f44d6c484be419d4e101d09a76131",
        "size": 37801097504, "status": "verified", "verified": true,
        "verified_at": "2026-08-08T06:24:58Z"},
       {"role": "projection", "filename": "mmproj-mtp-Qwen3.6-35B-A3B-Q8_0.gguf",
        "digest": "sha256:71f3cbc1f7cc0f30d09d41cfa924c0060827ebc33bf15ace7e86661e856f0160",
        "size": 899283584, "status": "verified", "verified": true,
        "verified_at": "2026-08-08T06:25:00Z"}
     ]}
  ]
}`

func newKronkIntegrityServer(t *testing.T, status int, body string) *KronkProvider {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/kronk/models/integrity", func(w http.ResponseWriter, _ *http.Request) {
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return NewKronkProvider(NewOpenAIPassthrough(srv.URL+"/v1", "", 0, nil), nil)
}

// A live payload yields the WEIGHTS artifact's digest and nothing else. The
// projection is a real verified file, but folding it in would make two operators
// serving identical weights disagree over a deployment choice.
func TestKronkProvider_WeightsIntegrity(t *testing.T) {
	got, err := newKronkIntegrityServer(t, http.StatusOK, kronkIntegrityPayload).
		WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatalf("WeightsIntegrity: %v", err)
	}
	// Two keys, one record: the payload's `id` is a LEGACY bare index key, so the
	// canonical shape an operator configures is aliased onto it. See
	// TestKronkProvider_WeightsIntegrity_CanonicalIDResolvesLegacyIndexKey.
	if len(got) != 2 {
		t.Fatalf("want the id plus its canonical alias, got %d (%v)", len(got), got)
	}
	m, ok := got["mtp-Qwen3.6-35B-A3B-Q8_0"]
	if !ok {
		t.Fatalf("model absent from report: %v", got)
	}
	if alias := got["unsloth/mtp-Qwen3.6-35B-A3B-Q8_0"]; !reflect.DeepEqual(alias, m) {
		t.Errorf("canonical alias = %+v, want the same record as the exact id %+v", alias, m)
	}
	const wantDigest = "sha256:c1283d8b80c3e38b2735ddbc9766d3b3126f44d6c484be419d4e101d09a76131"
	if m.Digest != wantDigest {
		t.Errorf("digest = %q, want the weights artifact's %q", m.Digest, wantDigest)
	}
	if !m.Verified {
		t.Error("Verified = false, want true for a status:verified artifact")
	}
	if m.Split {
		t.Error("Split = true for a single weights artifact")
	}
	if m.Filename != "mtp-Qwen3.6-35B-A3B-Q8_0.gguf" {
		t.Errorf("Filename = %q, want the local name verbatim", m.Filename)
	}
}

// The per-ARTIFACT verdict decides, not the model-level rollup: a stale mmproj
// must not suppress a weights digest that is itself verified. The model-level
// status/verified pair here says "unverified" while the weights artifact says
// otherwise.
func TestKronkProvider_WeightsIntegrity_ArtifactVerdictWinsOverModelRollup(t *testing.T) {
	payload := `{"object":"model_integrity.list","data":[
	  {"id":"m","status":"unverified","verified":false,"artifacts":[
	    {"role":"weights","filename":"m.gguf","digest":"sha256:` + strings.Repeat("ab", 32) + `",
	     "status":"verified","verified":true},
	    {"role":"projection","filename":"mmproj.gguf","digest":"sha256:` + strings.Repeat("cd", 32) + `",
	     "status":"stale","verified":false,"reason":"file_metadata_changed"}
	  ]}
	]}`
	got, err := newKronkIntegrityServer(t, http.StatusOK, payload).WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatalf("WeightsIntegrity: %v", err)
	}
	if !got["m"].Verified {
		t.Errorf("Verified = false; the weights artifact is verified, only the projection is stale (%+v)", got["m"])
	}
}

func TestKronkProvider_WeightsIntegrity_Verdicts(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	tests := []struct {
		name         string
		artifacts    string
		wantAbsent   bool
		wantSplit    bool
		wantVerified bool
		wantParts    []string
	}{
		{
			name:      "stale artifact is reported unverified, not dropped",
			artifacts: `{"role":"weights","filename":"m.gguf","digest":"` + digest + `","status":"stale","verified":false}`,
			// Present but unverified: the caller must be able to tell this from
			// "the runtime said nothing", because the two advertise different
			// unverifiable reasons.
			wantVerified: false,
		},
		{
			name:      "verified:true with a contradictory status is not trusted",
			artifacts: `{"role":"weights","filename":"m.gguf","digest":"` + digest + `","status":"unavailable","verified":true}`,
		},
		{
			name:      "status omitted falls back to the boolean",
			artifacts: `{"role":"weights","filename":"m.gguf","digest":"` + digest + `","verified":true}`,
			// Forward/backward compatibility: a build that only sets the bool.
			wantVerified: true,
		},
		{
			name:       "no weights-role artifact says nothing at all",
			artifacts:  `{"role":"projection","filename":"mmproj.gguf","digest":"` + digest + `","status":"verified","verified":true}`,
			wantAbsent: true,
		},
		{
			// The shape of every model above HuggingFace's 50GB per-file cap.
			// The PART DIGESTS are carried: they are content-addressed, so they
			// are exactly what does not diverge between installs, and discarding
			// them left runtime_attested unable to cover a frontier-scale model
			// at all.
			name: "several weights artifacts are a split set whose parts are carried",
			artifacts: `{"role":"weights","filename":"a-00002-of-00002.gguf","digest":"sha256:` + strings.Repeat("cd", 32) + `","status":"verified","verified":true},
			            {"role":"weights","filename":"a-00001-of-00002.gguf","digest":"` + digest + `","status":"verified","verified":true}`,
			wantSplit:    true,
			wantVerified: true,
			// SORTED, not in the order Kronk listed them — note the payload
			// above deliberately lists part 2 first. The composite is a function
			// of the set, and two operators whose runtimes enumerate differently
			// must produce the same digest or § 3c reads them as a mismatch.
			wantParts: []string{digest, "sha256:" + strings.Repeat("cd", 32)},
		},
		{
			// ALL-OR-NOTHING. A composite folded from the verified subset would
			// be a digest for weights nobody serves: no peer reproduces it and
			// no registry publishes it. So the set drops to an unverified split
			// report, which the server turns into runtime_unverified.
			name: "one unverified part drops the whole split set",
			artifacts: `{"role":"weights","filename":"a-00001-of-00002.gguf","digest":"` + digest + `","status":"verified","verified":true},
			            {"role":"weights","filename":"a-00002-of-00002.gguf","digest":"sha256:` + strings.Repeat("cd", 32) + `","status":"stale","verified":false}`,
			wantSplit: true,
		},
		{
			// A DIFFERENT verdict from the one above, and the difference is the
			// point: an unverified part is a real report the runtime stands
			// behind refusing, while a malformed one is not a digest at all. The
			// single-file branch already omits the model for exactly this, and
			// reporting a parse failure as "the runtime won't vouch for it"
			// sends the operator after their runtime for a defect in the bytes
			// it sent.
			name: "one malformed part says nothing at all",
			artifacts: `{"role":"weights","filename":"a-00001-of-00002.gguf","digest":"` + digest + `","status":"verified","verified":true},
			            {"role":"weights","filename":"a-00002-of-00002.gguf","digest":"not-a-digest","status":"verified","verified":true}`,
			wantAbsent: true,
		},
		{
			name:       "a malformed digest is no digest",
			artifacts:  `{"role":"weights","filename":"m.gguf","digest":"not-a-digest","status":"verified","verified":true}`,
			wantAbsent: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload := `{"object":"model_integrity.list","data":[{"id":"m","artifacts":[` + tc.artifacts + `]}]}`
			got, err := newKronkIntegrityServer(t, http.StatusOK, payload).WeightsIntegrity(t.Context())
			if err != nil {
				t.Fatalf("WeightsIntegrity: %v", err)
			}
			m, present := got["m"]
			if tc.wantAbsent {
				if present {
					t.Fatalf("model present (%+v), want absent so the caller falls back to config", m)
				}
				return
			}
			if !present {
				t.Fatalf("model absent from report %v", got)
			}
			if m.Split != tc.wantSplit {
				t.Errorf("Split = %v, want %v", m.Split, tc.wantSplit)
			}
			if m.Verified != tc.wantVerified {
				t.Errorf("Verified = %v, want %v", m.Verified, tc.wantVerified)
			}
			if tc.wantSplit && m.Digest != "" {
				// The provider reports EVIDENCE; config owns the digest scheme,
				// so a split report never carries a minted composite.
				t.Errorf("Digest = %q, want empty on a split set — the composite is the node's to mint", m.Digest)
			}
			if !reflect.DeepEqual(m.Parts, tc.wantParts) {
				t.Errorf("Parts = %v, want %v", m.Parts, tc.wantParts)
			}
		})
	}
}

// The surface is admin-gated on every KRONK_AUTHORIZATION_MODE but `open`, so a
// 403 must surface as an ordinary error the caller degrades on — never a panic
// or a silently empty report that would read as "no models have weights".
func TestKronkProvider_WeightsIntegrity_AdminGatedIsAnError(t *testing.T) {
	got, err := newKronkIntegrityServer(t, http.StatusForbidden, "").WeightsIntegrity(t.Context())
	if err == nil {
		t.Fatalf("want an error for a 403, got report %v", got)
	}
	if got != nil {
		t.Errorf("want a nil report alongside the error, got %v", got)
	}
}

// A 200 whose body isn't the documented envelope must error rather than report
// an empty (and therefore trusted-as-authoritative) set.
func TestKronkProvider_WeightsIntegrity_MissingDataArray(t *testing.T) {
	if _, err := newKronkIntegrityServer(t, http.StatusOK, `{"object":"model_integrity.list"}`).
		WeightsIntegrity(t.Context()); err == nil {
		t.Fatal("want an error when the data array is absent")
	}
}

// The regression this alias pass exists for. Unlike /kronk/models, this endpoint
// serves the raw models-index key, so an index built before Kronk moved to
// provider-qualified keys reports a BARE stem — while the operator's zs.models
// key is canonical, because a Kronk that rejects bare ids forces it to be. The
// lookup in Server.ComputeWeightsDigests is by the configured id, so without the
// alias every model missed and the runtime_attested tier silently never fired.
func TestKronkProvider_WeightsIntegrity_CanonicalIDResolvesLegacyIndexKey(t *testing.T) {
	digest := "sha256:" + strings.Repeat("ab", 32)
	payload := `{"object":"model_integrity.list","data":[
	  {"id":"Qwen3-8B-Q8_0","owned_by":"unsloth","artifacts":[
	    {"role":"weights","filename":"Qwen3-8B-Q8_0.gguf","digest":"` + digest + `",
	     "status":"verified","verified":true}
	  ]}
	]}`
	got, err := newKronkIntegrityServer(t, http.StatusOK, payload).WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatalf("WeightsIntegrity: %v", err)
	}
	m, ok := got["unsloth/Qwen3-8B-Q8_0"]
	if !ok {
		t.Fatalf("canonical id absent — an operator on a modern Kronk gets no digest: %v", got)
	}
	if m.Digest != digest {
		t.Errorf("digest = %q, want %q", m.Digest, digest)
	}
	if !m.Verified {
		t.Error("Verified = false; the alias must carry the record verbatim, not a weakened copy")
	}
	// The bare form still resolves, so a legacy-configured node is unaffected.
	if !reflect.DeepEqual(got["Qwen3-8B-Q8_0"], m) {
		t.Error("the exact index key stopped resolving")
	}
}

// An alias two models both derive is dropped rather than awarded to whichever
// the response listed first: attributing one model's weights digest to another
// is worse than reporting no digest, and the caller already treats absence as
// "fall back to config". Mirrors kronkCatalog.byStem's ambiguity rule.
func TestKronkProvider_WeightsIntegrity_AmbiguousAliasIsDropped(t *testing.T) {
	a := "sha256:" + strings.Repeat("ab", 32)
	b := "sha256:" + strings.Repeat("cd", 32)
	// Two orgs are irrelevant here — what collides is that BOTH entries derive
	// "acme/m", one from a bare id + owned_by and one by already being canonical.
	payload := `{"object":"model_integrity.list","data":[
	  {"id":"m","owned_by":"acme","artifacts":[
	    {"role":"weights","filename":"m.gguf","digest":"` + a + `","status":"verified","verified":true}]},
	  {"id":"acme/m","owned_by":"acme","artifacts":[
	    {"role":"weights","filename":"m2.gguf","digest":"` + b + `","status":"verified","verified":true}]}
	]}`
	got, err := newKronkIntegrityServer(t, http.StatusOK, payload).WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatalf("WeightsIntegrity: %v", err)
	}
	// "acme/m" is the SECOND model's exact id, so it must keep that model's
	// digest — an alias may never shadow an exact id.
	if got["acme/m"].Digest != b {
		t.Errorf("acme/m digest = %q, want the exact id's own %q — an alias shadowed a real id",
			got["acme/m"].Digest, b)
	}
	if got["m"].Digest != a {
		t.Errorf("m digest = %q, want %q", got["m"].Digest, a)
	}
}

// Same rule, without an exact id to protect: when two DIFFERENT models derive
// one alias and nothing claims it exactly, the alias is emitted for neither.
func TestKronkProvider_WeightsIntegrity_ContestedAliasGoesToNobody(t *testing.T) {
	a := "sha256:" + strings.Repeat("ab", 32)
	b := "sha256:" + strings.Repeat("cd", 32)
	payload := `{"object":"model_integrity.list","data":[
	  {"id":"m/PROFILE","owned_by":"acme","artifacts":[
	    {"role":"weights","filename":"m.gguf","digest":"` + a + `","status":"verified","verified":true}]},
	  {"id":"m","owned_by":"acme","artifacts":[
	    {"role":"weights","filename":"m2.gguf","digest":"` + b + `","status":"verified","verified":true}]}
	]}`
	got, err := newKronkIntegrityServer(t, http.StatusOK, payload).WeightsIntegrity(t.Context())
	if err != nil {
		t.Fatalf("WeightsIntegrity: %v", err)
	}
	// Both entries derive "acme/m" (the profile via its trimmed base). Neither
	// may claim it.
	if e, ok := got["acme/m"]; ok {
		t.Errorf("contested alias acme/m was awarded to a model (%+v); want it dropped", e)
	}
	// The exact ids are untouched.
	if got["m"].Digest != b || got["m/PROFILE"].Digest != a {
		t.Errorf("exact ids perturbed by the ambiguity: %v", got)
	}
}
