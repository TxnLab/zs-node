/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package releaserecordtest

import (
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
)

// To rewrite record.json after the record format changes:
//
//	go test ./internal/releaserecord/releaserecordtest -run TestFixture \
//	  -vectors <zerosignal checkout>/testdata/release_record_vectors.json
var vectors = flag.String("vectors", "", "rewrite record.json from this copy of release_record_vectors.json")

func TestFixture(t *testing.T) {
	if *vectors != "" {
		rewrite(t, *vectors)
	}
	f := Load(t)
	if _, err := attest.VerifyReleaseRecord(f.Record, f.Image, f.Policy); err != nil {
		t.Errorf("the good record: %v", err)
	}
	if _, err := attest.VerifyReleaseRecord(f.Unapproved, f.Image, f.Policy); err == nil {
		t.Error("the unapproved record verifies")
	}
}

func rewrite(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var in struct {
		TestPolicy struct {
			FulcioCA    []byte `json:"fulcio_ca"`
			RekorKey    []byte `json:"rekor_key"`
			Image       string `json:"image"`
			Repo        string `json:"repo"`
			RepoID      string `json:"repo_id"`
			OwnerID     string `json:"owner_id"`
			Workflow    string `json:"workflow"`
			Environment string `json:"environment"`
			MinVersion  string `json:"min_version"`
		} `json:"test_policy"`
		Cases []struct {
			Name     string `json:"name"`
			Record   string `json:"record"`
			ImageRef string `json:"image_ref"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	p := in.TestPolicy
	out := Fixture{Policy: attest.ReleasePolicy{
		Trust: attest.SigstoreTrust{FulcioCA: p.FulcioCA, RekorKey: p.RekorKey},
		Image: p.Image, Repo: p.Repo, RepoID: p.RepoID, OwnerID: p.OwnerID,
		Workflow: p.Workflow, Environment: p.Environment, MinVersion: p.MinVersion,
	}}
	for _, c := range in.Cases {
		switch c.Name {
		case "measured_workload":
			out.Image, out.Record = c.ImageRef, c.Record
		case "measured_workload_signed_without_approval":
			out.Unapproved = c.Record
		}
	}
	if out.Record == "" || out.Unapproved == "" {
		t.Fatalf("%s has no measured_workload cases", path)
	}
	if raw, err = json.MarshalIndent(out, "", "  "); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("record.json", append(raw, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}
