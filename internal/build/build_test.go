/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package build

import (
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/internal/version"
)

// vcs is the metadata a normal build carries: `go test` does NOT stamp
// vcs.* into the test binary, so every case below supplies its own rather
// than reading version.Get() and skipping.
var vcs = version.Info{Commit: "5f344de", CommitTime: "2026-09-03T06:05:20Z"}

// THE invariant this package exists for: an operator who compiled the source
// and an operator who downloaded the release must advertise the SAME commit
// tail, so a third party can tell the two are running identical code. Only
// the release name ahead of the "+" may differ.
//
// Asserting two full strings against literals would not catch this — both
// were "correct" back when a release build reported a bare semver and a
// source build reported a bare commit, which is precisely the bug.
func TestStampedAndUnstampedDifferOnlyInTheReleaseName(t *testing.T) {
	// The release binary: goreleaser stamped both vars.
	stamped := describe("0.21.0", "5f344de", vcs)
	// The operator who ran `go build` at that same commit: neither var set.
	unstamped := describe("", "", vcs)

	relStamped, tailStamped, ok := cutTail(stamped)
	if !ok {
		t.Fatalf("describe() = %q, want a %q separator", stamped, "+")
	}
	relUnstamped, tailUnstamped, ok := cutTail(unstamped)
	if !ok {
		t.Fatalf("describe() = %q, want a %q separator", unstamped, "+")
	}

	if tailStamped != tailUnstamped {
		t.Errorf("commit tails differ: stamped %q, unstamped %q — a release build and a\n"+
			"source build of the same commit must be recognizable as the same code",
			tailStamped, tailUnstamped)
	}
	if relStamped != "0.21.0" {
		t.Errorf("stamped release name = %q, want %q", relStamped, "0.21.0")
	}
	if relUnstamped != devRelease {
		t.Errorf("unstamped release name = %q, want %q", relUnstamped, devRelease)
	}
}

func TestDescribe(t *testing.T) {
	tests := []struct {
		name          string
		release       string
		stampedCommit string
		info          version.Info
		want          string
	}{
		{
			name:          "release build",
			release:       "0.21.0",
			stampedCommit: "5f344de",
			info:          vcs,
			want:          "0.21.0+5f344de [2026-09-03T06:05:20Z]",
		},
		{
			name: "source build at the same commit",
			info: vcs,
			want: "dev+5f344de [2026-09-03T06:05:20Z]",
		},
		{
			name: "uncommitted changes",
			info: version.Info{Commit: vcs.Commit, CommitTime: vcs.CommitTime, Dirty: true},
			want: "dev+5f344de-dirty [2026-09-03T06:05:20Z]",
		},
		{
			// The VCS side is authoritative when present: it also carries the
			// commit time and the dirty flag, which the ldflags stamp does not.
			name:          "vcs metadata wins over a disagreeing stamp",
			release:       "0.21.0",
			stampedCommit: "9999999",
			info:          vcs,
			want:          "0.21.0+5f344de [2026-09-03T06:05:20Z]",
		},
		{
			// -buildvcs=false. Without the stamp fallback a release binary
			// would report no commit at all, which is the whole failure mode.
			name:          "no vcs metadata falls back to the stamped commit",
			release:       "0.21.0",
			stampedCommit: "5f344de",
			want:          "0.21.0+5f344de [unknown]",
		},
		{
			name: "nothing known at all",
			want: "dev+unknown [unknown]",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := describe(tc.release, tc.stampedCommit, tc.info); got != tc.want {
				t.Errorf("describe(%q, %q, %+v) = %q, want %q",
					tc.release, tc.stampedCommit, tc.info, got, tc.want)
			}
		})
	}
}

// The exported helpers must read the live package vars, or the whole matrix
// above tests a function nothing calls with real inputs.
//
// The expectations are literals rather than a re-evaluation of each helper's
// own body: `go test -c` builds with -buildvcs=auto, which does not stamp, so
// version.Get() is empty here and the whole string is deterministic. Writing
// them as describe(Version, Commit, version.Get()) would still catch an
// argument-wiring mutation today, but would go quiet the day a toolchain
// starts stamping test binaries — the stamp-fallback branch would stop being
// exercised with nothing turning red.
func TestExportedHelpersReadTheStampedVars(t *testing.T) {
	if got := version.Get(); got != (version.Info{}) {
		t.Skipf("test binary carries VCS metadata (%+v); literals below assume none", got)
	}
	defer stub("0.21.0", "abc1234")()

	if got, want := DetailsVersion(), "0.21.0+abc1234 [unknown]"; got != want {
		t.Errorf("DetailsVersion() = %q, want %q", got, want)
	}
	// `zs-node version` output and the advertised value must never drift apart.
	if got, want := CLIVersion(), "zs-node 0.21.0+abc1234 [unknown]"; got != want {
		t.Errorf("CLIVersion() = %q, want %q", got, want)
	}
}

// cutTail splits a build id at the separator before its commit tail. It cuts
// at the LAST "+", not the first: a semver release name may legitimately carry
// build metadata after a "+" of its own, while the tail
// ("<commit>[-dirty] [<time>]") never contains one.
func cutTail(v string) (release, tail string, ok bool) {
	i := strings.LastIndex(v, "+")
	if i < 0 {
		return v, "", false
	}
	return v[:i], v[i+1:], true
}

// stub overrides the ldflags-stamped package vars for one test and returns a
// restore func meant to be deferred.
func stub(v, c string) func() {
	origV, origC := Version, Commit
	Version, Commit = v, c
	return func() { Version, Commit = origV, origC }
}
