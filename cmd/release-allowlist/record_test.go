/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord/releaserecordtest"
)

func TestPredicate_NamesEveryShape(t *testing.T) {
	var out bytes.Buffer
	if err := runPredicate(&out); err != nil {
		t.Fatal(err)
	}
	// Two $GITHUB_OUTPUT lines, so neither value may hold a newline.
	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	if len(lines) != 2 || lines[0] != "type=https://zerosignal.ai/attestation/node-release/v1" {
		t.Fatalf("output:\n%s", out.String())
	}
	var got map[string][]string
	if err := json.Unmarshal([]byte(strings.TrimPrefix(lines[1], "predicate=")), &got); err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"compose_skeletons": dstack.ReleaseSkeletonDigests()}; !reflect.DeepEqual(got, want) {
		t.Errorf("predicate %v, want %v", got, want)
	}
}

func TestCheck(t *testing.T) {
	f := releaserecordtest.Load(t)
	release, err := attest.VerifyReleaseRecord(f.Record, f.Image, f.Policy)
	if err != nil {
		t.Fatal(err)
	}
	signed := release.ComposeSkeletons
	another := strings.Repeat("0", 64)
	for _, tc := range []struct {
		name, tag, image string
		record           string // "" is none
		shipped          []string
		want             string // "" when payers accept it
		requests         int64
	}{
		{"what this release ships", "v1.2.3", f.Image, f.Record, signed, "", 1},
		{"a shape is missing", "v1.2.3", f.Image, f.Record, append([]string{another}, signed...), "names compose skeletons", 1},
		{"a compose no release shipped", "v1.2.3", f.Image, f.Record, signed[1:], "names compose skeletons", 1},
		{"another compose", "v1.2.3", f.Image, f.Record, []string{another}, "names compose skeletons", 1},
		{"another tag", "v1.2.4", f.Image, f.Record, signed, "is for v1.2.3", 1},
		{"no tag", "", f.Image, f.Record, signed, "-tag is required", 0},
		{"signed without approval", "v1.2.3", f.Image, f.Unapproved, signed, "signer_mismatch", 1},
		{"another image", "v1.2.3", "ghcr.io/txnlab/zs-node@sha256:" + strings.Repeat("1", 64), f.Record, signed, "statement_mismatch", 1},
		{"no record", "v1.2.3", f.Image, "", signed, "holds no release record", checkAttempts},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			if tc.record != "" {
				gh.Serve(tc.record)
			}
			err := runCheck([]string{"-tag", tc.tag, "-image", tc.image}, gh.Start(t, f.Policy), tc.shipped, 0)
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("got %v, want %q", err, tc.want)
			}
			if n := gh.Requests.Load(); n != tc.requests {
				t.Errorf("%d requests, want %d", n, tc.requests)
			}
		})
	}
}

// GitHub may not list a record the moment it stores it.
func TestCheck_WaitsForTheRecordToAppear(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	source := gh.Start(t, f.Policy)
	go func() {
		for gh.Requests.Load() < 2 {
			time.Sleep(time.Millisecond)
		}
		gh.Serve(f.Record)
	}()
	if _, err := fetchSigned(source, f.Image, 50*time.Millisecond); err != nil {
		t.Error(err)
	}
}
