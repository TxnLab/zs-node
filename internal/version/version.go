/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package version exposes build-time identification for the node.
//
// Values are read from the binary's embedded VCS metadata via
// runtime/debug.ReadBuildInfo (Go 1.18+ stamps vcs.revision / vcs.time
// / vcs.modified into every `go build` from a git checkout). This
// requires the .git directory to be present in the build context — for
// the reference Dockerfile that is already true since `COPY . ./` runs
// without a .dockerignore filter on .git.
//
// THE CONVERSE ALSO MATTERS, and is easy to miss: because .git is in the
// context, `git status` runs inside the builder against a tree
// .dockerignore has already filtered — so excluding any TRACKED file
// makes git see a deletion and stamps every binary `-dirty`. That was
// live for 13 files, which made the flag permanently on and therefore
// useless: it could no longer distinguish CI from a build with real
// uncommitted changes. TestDockerignoreExcludesNoTrackedFile is what
// keeps the flag meaningful.
//
// SOME BUILDS CARRY NO VCS METADATA AT ALL, and `go run .` is one of
// them — not only a build outside a checkout or an explicit
// `-buildvcs=false`. `go run` and `go test -c` default to
// `-buildvcs=auto`, which does not stamp, so the dev command in the
// workspace's own Commands section reports "unknown" for a tree it is
// sitting inside. `go run -buildvcs=true .` stamps it.
//
// Those builds leave the fields empty and render as "unknown", so
// /v1/zs/details is always self-describing rather than silently empty
// — but "unknown" is the SAME string for every commit and every tree,
// so it identifies nothing. internal/build's doc carries the
// consequence for anyone comparing two nodes' version strings.
package version

import (
	"fmt"
	"runtime/debug"
)

// Info is the VCS metadata the toolchain embedded in this binary. Every
// field is a function of the COMMIT, never of the build — vcs.time is the
// commit's timestamp, not the moment the compiler ran — which is what lets
// internal/build render a tail that two independently produced binaries of
// the same source agree on byte-for-byte.
type Info struct {
	// Commit is the revision abbreviated by ShortCommit, or "" when the
	// build carried no VCS metadata at all.
	Commit string
	// CommitTime is the RFC3339 commit timestamp, or "".
	CommitTime string
	// Dirty reports uncommitted changes in the build tree. See the
	// .dockerignore warning above for why this flag is only meaningful as
	// long as TestDockerignoreExcludesNoTrackedFile passes.
	Dirty bool
}

// info is computed once at package init. Reading BuildInfo is cheap
// (~µs) but the result is invariant for the lifetime of the binary, so
// there's no reason to recompute it per /v1/zs/details request.
var info = computeInfo()

// Get returns this binary's VCS metadata.
func Get() Info { return info }

// Summary is the commit-derived tail of the advertised version string:
// "<short-commit>[-dirty] [<commit-time>]", with "unknown" standing in for
// either half a build didn't record. Informational — clients MUST NOT parse
// it to make routing or settlement decisions.
func (i Info) Summary() string {
	commit, commitTime := i.Commit, i.CommitTime
	if commit == "" {
		commit = "unknown"
	}
	if i.Dirty {
		commit += "-dirty"
	}
	if commitTime == "" {
		commitTime = "unknown"
	}
	return fmt.Sprintf("%s [%s]", commit, commitTime)
}

func computeInfo() Info {
	bi, ok := debug.ReadBuildInfo()
	if !ok {
		return Info{}
	}
	return infoFromSettings(bi.Settings)
}

// ShortCommit abbreviates a revision to the length this package reports, so
// a caller substituting a commit from another source (an ldflags stamp, say)
// renders the same tail the VCS path would for that commit. A value already
// this short or shorter is returned unchanged rather than sliced out of
// range.
func ShortCommit(rev string) string {
	if len(rev) > shortCommitLen {
		return rev[:shortCommitLen]
	}
	return rev
}

const shortCommitLen = 7

func infoFromSettings(settings []debug.BuildSetting) Info {
	var i Info
	for _, s := range settings {
		switch s.Key {
		case "vcs.revision":
			i.Commit = ShortCommit(s.Value)
		case "vcs.time":
			i.CommitTime = s.Value
		case "vcs.modified":
			i.Dirty = s.Value == "true"
		}
	}
	return i
}
