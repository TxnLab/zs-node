/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package upstreamattest

import (
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/upstreamattest/ehbp"
)

// Replica documents relayed by Tinfoil's inference gateway on 2026-12-10,
// fetched with the nonce each file records.
const (
	replicaTDXGLM    = "testdata/tinfoil_replica_tdx_glm-5-3_2026-12-10.json"
	replicaTDXGPTOSS = "testdata/tinfoil_replica_tdx_gpt-oss-120b_2026-12-10.json"
	replicaSNPTurin  = "testdata/tinfoil_replica_snp_turin_glm-5-3_2026-12-10.json"
)

// Replicas relayed on 2026-12-14, after driver 595.112.13 moved every GPU's
// opaque data to the headed (NVDAOD) layout. The 2026-12-10 replicas' driver,
// 595.71.05, is below the floor, so only these pass the whole GPU check.
const (
	replicaHeadedGLM    = "testdata/tinfoil_replica_tdx_glm-5-3_2026-12-14.json"
	replicaHeadedGPTOSS = "testdata/tinfoil_replica_tdx_gpt-oss-120b_2026-12-14.json"
	// An amd-turin-prod-tsme host at SNP 7, like replicaSNPTurin7.
	replicaHeadedTurin7 = "testdata/tinfoil_replica_snp_turin7_gemma4-31b_2026-12-14.json"
)

// registryFixtureNow is when the replica fixtures were captured. Their
// approvals are at most a week old then.
var registryFixtureNow = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// replicaCapturedAt is when a replica fixture was captured.
func replicaCapturedAt(path string) time.Time {
	switch path {
	case replicaHeadedGLM, replicaHeadedGPTOSS, replicaHeadedTurin7:
		return time.Date(2026, 12, 14, 8, 0, 0, 0, time.UTC)
	}
	return registryFixtureNow
}

func collateralRaw(t *testing.T, doc *TinfoilDocument, id string) json.RawMessage {
	t.Helper()
	for _, c := range doc.Collateral {
		if c.ID == id {
			return c.Data
		}
	}
	t.Fatalf("fixture has no %q collateral", id)
	return nil
}

func TestVerifyRegistryConfig(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	rc, err := verifyRegistryConfig(publicRegistryTrust, collateralRaw(t, doc, "tinfoil-config"), registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	if rc.Project != "tinfoil-inference/glm-5-3" || rc.Revision != "v0.0.15" {
		t.Fatalf("identity = %s @ %s", rc.Project, rc.Revision)
	}
	if rc.Runtime.Tag != "v0.15.5+gpu" {
		t.Fatalf("runtime = %+v", rc.Runtime)
	}
	t.Logf("signed %s approved %s", rc.SignedAt, rc.ApprovedAt)
}

func TestVerifyArtifactFreshness(t *testing.T) {
	doc := loadTinfoilDoc(t, replicaTDXGLM)
	rc, err := verifyRegistryConfig(publicRegistryTrust, collateralRaw(t, doc, "tinfoil-config"), registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	at, err := verifyArtifactFreshness(publicRegistryTrust, collateralRaw(t, doc, "runtime-freshness"), registryArtifact{
		Kind: "runtime", Repo: tinfoilRuntimeRepo, Tag: rc.Runtime.canonicalTag(),
		Name: "tinfoil-inference-" + rc.Runtime.Tag + "-manifest.json", Digest: rc.Runtime.Digest,
	}, registryFixtureNow)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("runtime approved %s", at)
}

func replicaPolicy(projects ...string) TinfoilPolicy {
	return TinfoilPolicy{ModelRepos: projects, VerifyTDX: passTDX, VerifySNP: passSNP, VerifyGPUs: replayGPUs(), noDriverFloor: true}
}

func TestAppraiseTinfoilReplica_TDX(t *testing.T) {
	// Expected values read off the documents by tinfoil-go v0.18.1, not by
	// this code: the config digest it binds into MRCONFIGID, the machine
	// class it selects, and the TLS and HPKE keys it attests.
	const mrtd = "68c097db7f1a2f33cd5e0d366368b193012a337def96462548665caf7dbb95f254dc7c1710c3a3b4b78b153f2b296e0e"
	for _, tc := range []struct{ path, project, revision, configDigest, class, spki, hpke string }{
		{replicaTDXGLM, "tinfoil-inference/glm-5-3", "v0.0.15",
			"3e0beabb5540487d1efd6cd804ecbc91943df9d1d1e3e03a0104285fabf04495", "tdx-b300-prod",
			"3128660a39762b8415ffa3a6bca1cf86fb64c53fc22fe97fe94a0958e40356dc",
			"deb46e00e91c4da9049e061b0e6fe2202079ec3eacabd12eb9b3d1ecab58a454"},
		{replicaTDXGPTOSS, "tinfoil-inference/gpt-oss-120b", "v0.0.33",
			"cb4904df534a10627f56fd5a3e486ff397ee43b21ae82bd31bb9ee37ed875ce6", "tdx-h200-prod",
			"38947564f607497e32cc6819cd15fe83cc5cbe01e4f543a513ca60c96d88f820",
			"c8b3bd14eb31af1a1f508a7712bdf0faea64fb1c3323f75563ce8a2edffa336b"},
	} {
		t.Run(tc.project, func(t *testing.T) {
			doc := loadTinfoilDoc(t, tc.path)
			v, err := AppraiseTinfoilReplica(t.Context(), doc, doc.Challenge.Nonce, tc.project, replicaPolicy(tc.project), registryFixtureNow)
			if err != nil {
				t.Fatal(err)
			}
			if v.RepoCommit != tc.project+"@"+tc.revision || v.ImageDigest != tc.configDigest || v.SPKI != tc.spki ||
				v.Measurements["mrconfigid"] != tc.configDigest || v.Measurements["mrtd"] != mrtd || v.Measurements["machine_class"] != tc.class {
				t.Fatalf("verdict = %+v", v)
			}
			if v.HPKEKey == nil || v.HPKEKey.KEM() != ehbp.KEMX25519 || hex.EncodeToString(v.HPKEKey.Bytes()) != tc.hpke {
				t.Fatalf("HPKE key = %+v", v.HPKEKey)
			}
			if want := registryFixtureNow.Add(tinfoilVerdictLifetime); !v.NotAfter.Equal(want) {
				t.Fatalf("NotAfter = %s, want %s", v.NotAfter, want)
			}
		})
	}
}
