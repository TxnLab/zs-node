/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package build holds the release identity stamped into the binary via
// -ldflags -X at release time (goreleaser). On a plain `go build` /
// `go install` these stay empty and the reporting helpers say "dev" in the
// release position — but they always append the commit-derived tail from
// internal/version.
//
// That is the point of the format, not decoration. The release name is the
// only part that differs between a downloaded binary and one an operator
// compiled themselves; if it were reported alone (as it was until this
// package started composing) a release build advertised "0.21.0" while a
// source build at the very same commit advertised "5f344de [...]", and
// nothing on the wire, in the TUI, or in the operator dashboard could tell
// that the two were running identical code.
//
// EQUALITY OF TWO TAILS MEANS "same source" ONLY WHEN THE TAIL NAMES A
// REAL COMMIT AND IS NOT DIRTY. Two tails are otherwise equal for reasons
// that have nothing to do with the source, in both directions:
//
//   - "<commit>-dirty [...]" names the commit the build departed from and
//     carries nothing about the departure, so two different working trees
//     at one commit render identically.
//   - "unknown [unknown]" is what a build with no VCS metadata renders —
//     `go run .` and `go test -c` among them, since -buildvcs defaults to
//     auto and does not stamp. It is the SAME string for every commit and
//     every tree, and unlike -dirty it does not look damaged, so it is the
//     easier of the two to mistake for a match.
//
// Both are self-announcing — "unknown" is not a hex sha, and "-dirty" is
// a literal suffix — so a consumer CAN exclude them from the string alone.
// It just has to, and the second one is why "not dirty" is not sufficient
// on its own.
//
// Contrast with the proxy's internal/build, which defaults Version to "dev":
// node keys its "is this a release build?" decision on Version == "" —
// update_notice.go, internal/update, internal/cli/ghcr.go's releaseTag and
// internal/cli/tee.go all read the raw var — so the zero value must stay
// empty rather than a sentinel string.
package build

import (
	"github.com/TxnLab/zs-node/internal/version"
)

// Version and Commit are release-stamped via
// -ldflags "-X .../internal/build.<Name>=<value>" (goreleaser and the release
// Dockerfile are the only stampers). Empty on any non-release build.
var (
	Version = ""
	Commit  = ""
)

// devRelease stands in for the semver tag on an unstamped build. Go's VCS
// metadata carries the revision but no tag, so a source build genuinely
// cannot know which release it sits on — only which commit.
const devRelease = "dev"

// DetailsVersion is the version string advertised on /v1/zs/details:
//
//	<release>+<commit>[-dirty] [<commit-time>]
//	0.21.0+5f344de [2026-09-03T06:05:20Z]        release build
//	dev+5f344de [2026-09-03T06:05:20Z]           `go build` of the same commit
//	dev+5f344de-dirty [2026-09-03T06:05:20Z]     ...with uncommitted changes
//
// Informational only — clients MUST NOT parse it to make routing or
// settlement decisions. Reading two tails side by side is the intended use;
// nothing may be gated on the result.
func DetailsVersion() string { return describe(Version, Commit, version.Get()) }

// CLIVersion is the human-facing line printed by the `zs-node version`
// subcommand.
func CLIVersion() string { return "zs-node " + DetailsVersion() }

// describe is the pure core of both helpers, taking its three inputs as
// arguments so the build matrix is testable without rebuilding this test
// binary under different -ldflags and -buildvcs settings.
//
// It prefers the toolchain's VCS metadata over the ldflags stamp: both name
// the same commit on a release build, but only the VCS side also carries the
// commit time and the dirty flag. The stamp is the fallback for a build made
// with -buildvcs=false, the one case where a release binary would otherwise
// report no commit at all.
func describe(release, stampedCommit string, info version.Info) string {
	if release == "" {
		release = devRelease
	}
	if info.Commit == "" {
		// Truncated to match the VCS path's own abbreviation, so the two
		// sources can't render different tails for one commit. Both stampers
		// happen to pass 7 chars today (goreleaser's .ShortCommit,
		// release-docker.yml's ${GITHUB_SHA::7}), which makes this a
		// convention nothing enforces — doing it here makes it structural.
		info.Commit = version.ShortCommit(stampedCommit)
	}
	return release + "+" + info.Summary()
}
