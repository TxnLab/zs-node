//go:build tinfoildiff

/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Differential test: our registry appraiser (upstreamattest) against
// Tinfoil's own verifier (tinfoil-go/verify) over the same captured
// documents, at the same instant. Nothing here is part of the node.
//
//	cd internal/upstreamattest/tinfoildiff
//	GOWORK=off go test -tags tinfoildiff -v .
//	TINFOILDIFF_DIR=<captured gateway documents> GOWORK=off go test -tags tinfoildiff -v .
//
// The node's appraiser is our own on purpose: a verifier that can change
// underneath us must not be what decides. This module is where the two are
// held to the same answers, so a disagreement surfaces here rather than in
// production. It is its own module so tinfoil-go never enters node's module
// graph, and so the independent probe beside it (tinfoilprobe) stays free of
// it too. tinfoil-go runs in a separate process (./theirs): its fork of
// go-sev-guest and the upstream one register the same protobuf files and
// global flag, so they cannot share a binary.
//
// TINFOILDIFF_DIR holds documents named "<model>__<host>__<nonce>.json" and a
// catalog.json mapping each model to its registry project, as the gateway
// relay serves them. Without it the node's own fixtures run.
//
// Ours runs with the Intel chain stubbed: tinfoil-go checks it against the
// collateral the document carries, ours against Intel's PCS live (chain.go),
// whose current answers postdate a capture. AMD's half runs in full, with the
// document's own CRL in place of AMD's KDS. Every other check runs on both
// sides.
package tinfoildiff

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/upstreamattest"
)

// diffNow is the instant both verifiers judge at: when the documents were
// captured, so every approval is within its week.
var diffNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

type captured struct {
	name, project, path string
}

func capturedDocs(t *testing.T) []captured {
	t.Helper()
	dir := os.Getenv("TINFOILDIFF_DIR")
	if dir == "" {
		td, err := filepath.Abs(filepath.Join("..", "testdata"))
		if err != nil {
			t.Fatal(err)
		}
		return []captured{
			{"glm-5-3", "tinfoil-inference/glm-5-3", filepath.Join(td, "tinfoil_replica_tdx_glm-5-3_2026-12-10.json")},
			{"gpt-oss-120b", "tinfoil-inference/gpt-oss-120b", filepath.Join(td, "tinfoil_replica_tdx_gpt-oss-120b_2026-12-10.json")},
			{"glm-5-3 turin", "tinfoil-inference/glm-5-3", filepath.Join(td, "tinfoil_replica_snp_turin_glm-5-3_2026-12-10.json")},
			{"gemma4-31b turin", "tinfoil-inference/gemma4-31b", filepath.Join(td, "tinfoil_replica_snp_turin7_gemma4-31b_2026-12-10.json")},
		}
	}
	var catalog map[string]struct {
		Project string `json:"project"`
	}
	raw, err := os.ReadFile(filepath.Join(dir, "catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	files, err := filepath.Glob(filepath.Join(dir, "*__*__*.json"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	var out []captured
	for _, f := range files {
		base := filepath.Base(f)
		model, _, _ := strings.Cut(base, "__")
		entry, ok := catalog[model]
		if !ok || entry.Project == "" {
			t.Fatalf("%s: catalog names no project for %q", base, model)
		}
		out = append(out, captured{name: strings.TrimSuffix(base, ".json"), project: entry.Project, path: f})
	}
	if len(out) == 0 {
		t.Fatalf("no documents in %s", dir)
	}
	return out
}

// theirResult mirrors theirs.Result.
type theirResult struct {
	File         string `json:"file"`
	Err          string `json:"err"`
	ConfigDigest string `json:"config_digest"`
	ConfigName   string `json:"config_name"`
	TLSKeyFP     string `json:"tls_key_fp"`
	HPKEKey      string `json:"hpke_key"`
	HPKEFormat   string `json:"hpke_format"`
	HPKEPQKey    string `json:"hpke_pq_key"`
	Measurement  string `json:"measurement"`
	RuntimeRepo  string `json:"runtime_repo"`
	RuntimeTag   string `json:"runtime_tag"`
	PlatformTag  string `json:"platform_tag"`
}

// runTheirs builds ./theirs and runs it over docs.
func runTheirs(t *testing.T, docs []captured) map[string]theirResult {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "theirs")
	build := exec.Command("go", "build", "-o", bin, "./theirs")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build theirs: %v\n%s", err, out)
	}
	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, d := range docs {
		_ = enc.Encode(map[string]string{"file": d.path, "project": d.project})
	}
	cmd := exec.Command(bin, "-now", diffNow.Format(time.RFC3339))
	cmd.Stdin = &in
	cmd.Env = append(os.Environ(), "GOLANG_PROTOBUF_REGISTRATION_CONFLICT=warn")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("theirs: %v\n%s", err, stderr.String())
	}
	results := map[string]theirResult{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var r theirResult
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		results[r.File] = r
	}
	if len(results) != len(docs) {
		t.Fatalf("theirs answered %d of %d documents", len(results), len(docs))
	}
	return results
}

func passTDX(context.Context, []byte) error { return nil }

// carriedTurin is our Turin check with the document's own CRL served in place
// of AMD's KDS: the VCEK, its binding to the report and the signature all
// run, which tinfoil-go also checks.
func carriedTurin(t *testing.T, doc *upstreamattest.TinfoilDocument) func(context.Context, []byte, upstreamattest.SNPEndorsement, time.Time) error {
	for _, c := range doc.Collateral {
		if c.ID != "cpu-crl" {
			continue
		}
		var crl struct {
			DER []byte `json:"crl_der_base64"`
		}
		if err := json.Unmarshal(c.Data, &crl); err != nil {
			t.Fatal(err)
		}
		return upstreamattest.NewTurinVerifierWithCRL(crl.DER)
	}
	return nil
}

// TestDifferential_RegistryReplicas requires the two verifiers to agree on
// every document: both admit or both refuse, and where both admit, on the
// config, the TLS key, the boot measurement and the runtime and platform
// releases. Ours holds Turin to a higher firmware floor than theirs (SNP 7
// against the platform policy's 4), so a Turin document ours refuses on that
// floor and theirs admits is counted and named, not a disagreement.
func TestDifferential_RegistryReplicas(t *testing.T) {
	docs := capturedDocs(t)
	theirs := runTheirs(t, docs)
	var agreedAdmit, agreedRefuse, oursFloor int
	for _, c := range docs {
		t.Run(c.name, func(t *testing.T) {
			raw, err := os.ReadFile(c.path)
			if err != nil {
				t.Fatal(err)
			}
			var doc upstreamattest.TinfoilDocument
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			th := theirs[c.path]
			pol := upstreamattest.TinfoilPolicy{ModelRepos: []string{c.project}, VerifyTDX: passTDX, VerifyTurin: carriedTurin(t, &doc)}
			ours, ourErr := upstreamattest.AppraiseTinfoilReplica(t.Context(), &doc, doc.Challenge.Nonce, c.project, pol, diffNow)

			snp := strings.Contains(doc.CPUEvidence.Format, "sev-snp")
			switch {
			case snp && th.Err == "" && ourErr != nil && strings.Contains(ourErr.Error(), "is below the floor"):
				oursFloor++
				t.Logf("Turin below our firmware floor, which tinfoil-go's is under: %v", ourErr)
				return
			case th.Err != "" && ourErr != nil:
				agreedRefuse++
				t.Logf("both refuse\n  ours:   %v\n  theirs: %s", ourErr, th.Err)
				return
			case th.Err != "":
				t.Fatalf("we admit what tinfoil-go refuses: %s", th.Err)
			case ourErr != nil:
				t.Fatalf("we refuse what tinfoil-go admits: %v", ourErr)
			}
			agreedAdmit++

			if got := strings.TrimPrefix(th.ConfigDigest, "sha256:"); got != ours.ImageDigest {
				t.Errorf("config digest: ours %s, theirs %s", ours.ImageDigest, th.ConfigDigest)
			}
			project, revision, _ := strings.Cut(ours.RepoCommit, "@")
			if !strings.Contains(th.ConfigName, project) || !strings.Contains(th.ConfigName, revision) {
				t.Errorf("config name: ours %s, theirs %s", ours.RepoCommit, th.ConfigName)
			}
			if !strings.EqualFold(th.TLSKeyFP, ours.SPKI) {
				t.Errorf("TLS key: ours %s, theirs %s", ours.SPKI, th.TLSKeyFP)
			}
			// The key EHBP seals prompts to, as tinfoil-go's transport picks
			// it: the hybrid hpke-pq key when there is one, else hpke.
			wantKey, wantKEM := th.HPKEPQKey, uint16(0x647a)
			if wantKey == "" {
				wantKey, wantKEM = th.HPKEKey, map[string]uint16{
					"https://tinfoil.sh/key/x25519-hpke/v1":          0x0020,
					"https://tinfoil.sh/key/mlkem768-x25519-hpke/v1": 0x647a,
				}[th.HPKEFormat]
			}
			if ours.HPKEKey == nil || !strings.EqualFold(wantKey, hex.EncodeToString(ours.HPKEKey.Bytes())) || ours.HPKEKey.KEM() != wantKEM {
				t.Errorf("HPKE key: ours %v, theirs %s / pq %s (%s)", ours.HPKEKey, th.HPKEKey, th.HPKEPQKey, th.HPKEFormat)
			}
			// The boot measurement: MRTD on TDX, MEASUREMENT on SEV-SNP.
			key := "mrtd"
			if snp {
				key = "snp_measurement"
			}
			if m := ours.Measurements[key]; m == "" || !strings.Contains(strings.ToLower(th.Measurement), m) {
				t.Errorf("%s: ours %q not in theirs %s", key, m, th.Measurement)
			}
			// tinfoil-go reports the release tag, ours the pin's tag with
			// its build suffix ("v0.15.5+gpu").
			if release, _, _ := strings.Cut(ours.Measurements["runtime"], "+"); th.RuntimeRepo != "tinfoilsh/cvmimage" || th.RuntimeTag != release {
				t.Errorf("runtime: ours %s, theirs %s@%s", ours.Measurements["runtime"], th.RuntimeRepo, th.RuntimeTag)
			}
			if th.PlatformTag != ours.Measurements["platform"] {
				t.Errorf("platform: ours %s, theirs %s", ours.Measurements["platform"], th.PlatformTag)
			}
		})
	}
	t.Logf("agree: %d admitted, %d refused; Turin below our floor only: %d", agreedAdmit, agreedRefuse, oursFloor)
}
