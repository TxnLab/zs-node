/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Command release-allowlist computes the two per-release TEE trust values and
// inserts them into the protocol repository that carries them.
//
// WHY THIS EXISTS. The compose skeleton digest and the published image
// reference live in the Go SDK's attest.TrustedComposeSkeletons /
// TrustedNodeImages (TxnLab/zerosignal), a separate git repository with
// nothing executable spanning it and this one. zs-proxy reads those lists, and
// the TypeScript SDK the browser client runs is generated from them. A release
// that is missing from them, on a node that serves no release record, is
// refused by every payer, silently: the deploy succeeds, the quote verifies,
// and payers route elsewhere. Hand-copying those values produced three distinct
// bugs in one afternoon.
//
// It does not change who a payer trusts. The values still land through a
// reviewed pull request and the protocol's normal release; only the copy-paste
// step is removed.
//
// It also computes and checks the release record release-docker.yml signs
// (record.go), by which a payer recognizes a release those lists don't name.
package main

import (
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TxnLab/zs-node/deploy/dstack"
	"github.com/TxnLab/zs-node/internal/releaserecord"
)

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "print":
		err = runPrint(os.Args[2:])
	case "apply":
		err = runApply(os.Args[2:])
	case "predicate":
		err = runPredicate(os.Stdout)
	case "check":
		source := releaserecord.GitHub()
		// Runners share addresses, so without a token the limit is often spent.
		source.Token = os.Getenv("GH_TOKEN")
		err = runCheck(os.Args[2:], source, dstack.ReleaseSkeletonDigests(), 10*time.Second)
	case "-h", "--help", "help":
		usage(os.Stdout)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "release-allowlist: %v\n", err)
		os.Exit(1)
	}
}

func usage(w *os.File) {
	fmt.Fprint(w, `Usage: release-allowlist <subcommand> [flags]

  print      emit the release values as KEY=VALUE lines (for $GITHUB_OUTPUT)
  apply      insert them into a checked-out consumer repository
  predicate  emit what the release record signs, as KEY=VALUE lines
  check      fetch a release's signed record and run a payer's check on it
`)
}

// ---------------------------------------------------------------------------
// print
// ---------------------------------------------------------------------------

func runPrint(args []string) error {
	fs := flag.NewFlagSet("print", flag.ContinueOnError)
	image := fs.String("image", "", "the published image reference (ghcr.io/...@sha256:...)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// WITHOUT -image THIS PRINTS THE SKELETON DIGEST ALONE, which is the form
	// you want when re-pinning ReleaseComposeSkeletonDigest after editing the
	// compose. The alternative was reading the value out of a deliberately
	// failing test, or inventing an image reference to satisfy a flag the
	// skeleton does not depend on.
	//
	// CI always passes -image, so it always gets both lines. A caller who
	// omits it there emits no node_image, and `apply` refuses an empty one —
	// loud, not silent.
	if *image != "" {
		if err := checkReleaseImage(*image); err != nil {
			return err
		}
	}
	// Computed from the EMBEDDED composes, through the same extractor every
	// verifier runs. A second implementation here would agree with the code
	// under test by construction.
	//
	// ONE LINE PER SHAPE, and the CPU one keeps the unsuffixed key it has
	// always had. A release publishes both, because a consumer that received
	// one refuses every node running the other — and that refusal is reported
	// by nothing. The two lists are append-only, so emitting a digest that is
	// already there costs a no-op rather than a duplicate.
	for _, shape := range dstack.Shapes() {
		digest, err := shape.SkeletonDigest()
		if err != nil {
			return err
		}
		key := "skeleton_digest"
		if shape.Name != dstack.ShapeCPU.Name {
			key += "_" + shape.Name
		}
		fmt.Printf("%s=%s\n", key, digest)
	}
	if *image != "" {
		fmt.Printf("node_image=%s\n", *image)
	}
	return nil
}

// checkReleaseImage is shared by print and apply so the compute job and the
// per-consumer job cannot disagree about what a release reference is.
//
// print is where a bad value SHOULD die: it runs once, before any cross-repository
// token is used, and its own job summary renders the value as a release. apply
// keeps the same check because it is also the manual fallback in RELEASE.md,
// reached when the workflow itself is what failed.
func checkReleaseImage(ref string) error {
	if !dstack.IsReleaseImageRef(ref) {
		return fmt.Errorf("-image %q is not a %s reference pinned by a full sha256 digest",
			ref, dstack.ImageRepository)
	}
	if dstack.IsPlaceholderRef(ref) {
		// Well-formed, and the one reference guaranteed not to exist. Reaching
		// here means the digest was never substituted, so trusting it would be
		// trusting nothing while looking like a release.
		return fmt.Errorf("-image is the unfilled all-zeros placeholder — "+
			"the release digest was never resolved (%s)", ref)
	}
	return nil
}

// ---------------------------------------------------------------------------
// apply
// ---------------------------------------------------------------------------

// Sentinels. These strings exist in the consumer repository for the sole
// purpose of being found here; see the comment beside each one there.
const (
	sentinelSkeletons = "zs-node-release-list: compose-skeletons"
	sentinelImages    = "zs-node-release-list: node-images"
)

// fileSpec describes the lists in one consumer file.
type fileSpec struct {
	path  string
	quote string
	gofmt bool

	// opener is the text that distinguishes this file's LIST literals from
	// every other block. In Go the list opens on its own line, below the
	// declaration.
	opener string

	// declPrefix starts the line a list is declared on, so the walk up from a
	// literal can tell a declaration from any other enclosing construct.
	declPrefix string

	// owners maps each marker to the declaration that MUST enclose it.
	//
	// Without this, a marker moved from one list into the other still sits
	// inside a valid literal, so the insertion succeeds, reports changed=true,
	// and writes an image reference into the skeleton list. Nothing downstream
	// can catch it in general — an image ref never equals a skeleton digest,
	// so the release is simply refused by every payer with no diagnostic, the
	// exact silent split-brain this tool exists to remove. "Is it inside a
	// list" is not the question; "is it inside THIS list" is.
	owners map[string]string
}

var targets = map[string][]fileSpec{
	// The Go SDK in TxnLab/zerosignal. zs-proxy seeds its config from these
	// lists and the TypeScript SDK's are generated from them, so both payers
	// list a release after a protocol release and their pin bumps. Until then
	// they recognize it by its release record (record.go).
	"proto": {{
		path:       filepath.Join("go", "attest", "releases.go"),
		quote:      `"`,
		gofmt:      true,
		opener:     "return []string{",
		declPrefix: "func ",
		owners: map[string]string{
			sentinelSkeletons: "func TrustedComposeSkeletons()",
			sentinelImages:    "func TrustedNodeImages()",
		},
	}},
}

func runApply(args []string) error {
	fs := flag.NewFlagSet("apply", flag.ContinueOnError)
	var (
		target   = fs.String("target", "", "which consumer: proto")
		root     = fs.String("root", "", "path to the checked-out consumer repository")
		tag      = fs.String("tag", "", "the release tag these values come from")
		skeleton = fs.String("skeleton", "", "the CPU compose skeleton digest")
		gpuSkel  = fs.String("skeleton-gpu", "", "the sealed_local (GPU) compose skeleton digest")
		image    = fs.String("image", "", "the published image reference")
		dryRun   = fs.Bool("dry-run", false, "report what would change without writing")
	)
	if err := fs.Parse(args); err != nil {
		return err
	}
	specs, ok := targets[*target]
	if !ok {
		return fmt.Errorf("-target must be proto (got %q)", *target)
	}
	// -skeleton-gpu is REQUIRED, not optional-for-compatibility. A workflow
	// that stopped passing it would publish only the CPU shape, and every node
	// running the other one would be refused by consumers built from the
	// resulting lists — with nothing on either side reporting why. An omitted
	// flag must fail here, where it is one line of output, rather than in a
	// fleet's routing months later.
	for name, v := range map[string]string{
		"root": *root, "tag": *tag, "skeleton": *skeleton,
		"skeleton-gpu": *gpuSkel, "image": *image,
	} {
		if v == "" {
			return fmt.Errorf("-%s is required", name)
		}
	}
	if *skeleton == *gpuSkel {
		return fmt.Errorf("-skeleton and -skeleton-gpu are both %s — one of them is a "+
			"copy-paste, and the shape it belongs to would be published nowhere", *skeleton)
	}

	// SHAPE-CHECK BOTH VALUES BEFORE WRITING EITHER. Nothing downstream will:
	// an entry that cannot match is not an error anywhere, it is just a line
	// that never fires, so a truncated digest or an empty `docker/build-push`
	// output lands in the payers' trust lists and reads to a reviewer as one
	// more release. The protocol repo checks nothing about the shape.
	for name, v := range map[string]string{"skeleton": *skeleton, "skeleton-gpu": *gpuSkel} {
		if !dstack.IsSkeletonDigest(v) {
			return fmt.Errorf("-%s %q is not a compose skeleton digest "+
				"(want 64 lowercase hex characters, no sha256: prefix)", name, v)
		}
	}
	if err := checkReleaseImage(*image); err != nil {
		return err
	}

	changed := false
	for _, spec := range specs {
		path := filepath.Join(*root, spec.path)
		for _, ins := range []struct {
			sentinel string
			value    string
			comment  []string
		}{
			{sentinelSkeletons, *skeleton, []string{
				"node/deploy/dstack/docker-compose.yaml.example as published at",
				*tag + ". Inserted by zs-node's release-allowlist workflow.",
			}},
			{sentinelSkeletons, *gpuSkel, []string{
				"node/deploy/dstack/docker-compose.gpu.yaml.example (sealed_local:",
				"node + digest-pinned engine) as published at " + *tag + ".",
			}},
			{sentinelImages, *image, []string{
				*tag + " — multi-arch index digest, which is what a compose `image:`",
				"pins. Inserted by zs-node's release-allowlist workflow.",
			}},
		} {
			did, err := insert(path, spec, ins.sentinel, ins.value, ins.comment, *dryRun)
			if err != nil {
				return err
			}
			changed = changed || did
		}
	}

	fmt.Printf("changed=%t\n", changed)
	return nil
}

// insert adds value to the list marked by sentinel in path.
//
// THREE PROPERTIES CARRY THIS FUNCTION'S CORRECTNESS, and each replaces a way a
// naive text edit fails silently:
//
//   - A missing or duplicated sentinel is an ERROR, never a skip. `sed -i`
//     exits 0 when its pattern matches nothing, which here would push an empty
//     branch and open a pull request that reads as "already current".
//   - A value already present is a no-op reported as changed=false. This is the
//     COMMON case for the skeleton: it covers many releases, so most tags insert
//     an image and no skeleton. The marker is still validated first — see the
//     ordering note in the body for why that is not merely tidy.
//   - The result is re-read and re-checked before it is written. Producing a
//     file that does not compile is the one outcome the consumer's own CI would
//     catch late and noisily, after a branch and a pull request already exist.
func insert(path string, spec fileSpec, sentinel, value string, comment []string, dryRun bool) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read %s: %w", path, err)
	}
	text := string(raw)
	quoted := spec.quote + value + spec.quote

	// Presence is tested against the BARE value, never the quoted form. A
	// consumer reformatted to another quote style (a raw string, or a hand
	// edit) would make an entry that is plainly there invisible to a
	// quote-sensitive test, so every subsequent release would re-insert it and
	// open a duplicate-adding PR — destroying the changed=false idempotency
	// the whole "already current" path is built on.
	alreadyPresent := strings.Contains(text, value)

	// THE MARKER IS CHECKED EVEN WHEN THERE IS NOTHING TO INSERT, and the
	// ordering is the whole point. Returning early on already-present would
	// make a broken anchor undetectable on exactly the releases that are most
	// common: the skeleton covers many releases, so most tags insert only an
	// image and never touch the skeleton list. A marker deleted by a comment
	// cleanup would then sit unnoticed through every such release and surface
	// as a blocked release months later, on the one tag that finally moves the
	// skeleton — which is the delayed, disconnected failure the consumer's
	// anchor comments promise this job prevents.
	lines := strings.Split(text, "\n")
	idx := -1
	for i, line := range lines {
		if !strings.Contains(line, sentinel) {
			continue
		}
		if idx >= 0 {
			return false, fmt.Errorf("%s: the marker %q appears on lines %d and %d; "+
				"it must be unique so an insertion cannot be ambiguous",
				path, sentinel, idx+1, i+1)
		}
		idx = i
	}
	if idx < 0 {
		return false, fmt.Errorf("%s: the marker %q is absent — it is what this tool "+
			"anchors on, so it must be restored (or this tool taught a new anchor) "+
			"before the release lists can be updated", path, sentinel)
	}
	if err := checkSentinelIsInItsOwnList(path, spec, sentinel, lines, idx); err != nil {
		return false, err
	}

	if alreadyPresent {
		return false, nil
	}

	indent := lines[idx][:len(lines[idx])-len(strings.TrimLeft(lines[idx], " \t"))]
	block := make([]string, 0, len(comment)+1)
	for _, c := range comment {
		block = append(block, indent+"// "+c)
	}
	block = append(block, indent+quoted+",")

	out := make([]string, 0, len(lines)+len(block))
	out = append(out, lines[:idx]...)
	out = append(out, block...)
	out = append(out, lines[idx:]...)
	result := strings.Join(out, "\n")

	if err := verify(path, spec, result, value, quoted); err != nil {
		return false, err
	}
	if dryRun {
		return true, nil
	}
	if err := os.WriteFile(path, []byte(result), 0o644); err != nil {
		return false, fmt.Errorf("write %s: %w", path, err)
	}
	return true, nil
}

// bracketDelta counts unmatched list/block brackets on one line.
//
// Adequate ONLY because of what the target file contains: every value is a hex
// digest or an image reference, so no string literal in it can hold a bracket,
// and comment lines never reach here. A real parser would be the right tool in
// a file where that is not true.
func bracketDelta(line string) int {
	n := 0
	for _, r := range line {
		switch r {
		case '[', '{':
			n++
		case ']', '}':
			n--
		}
	}
	return n
}

// enclosingLiteral returns the index of the line that opens the literal the
// marker at idx sits inside.
//
// IT WALKS BRACKET DEPTH RATHER THAN TAKING THE NEAREST OPENING LINE, and that
// is the whole point. A sibling literal that opens AND closes above the marker
// is not an enclosure, so scanning up for the first line ending in `[` finds a
// list the marker is not in — which is how a marker relocated into a newly
// added third array still resolved to the array above it, and the release value
// was written into a list no verifier reads. Depth accumulates over the closers
// passed on the way up and is paid back by their openers, so only a bracket
// still open at the marker's line can win.
func enclosingLiteral(lines []string, idx int) (int, bool) {
	depth := 0
	for i := idx - 1; i >= 0; i-- {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		switch d := bracketDelta(lines[i]); {
		case d < 0:
			depth -= d
		case d > 0 && depth > 0:
			depth -= d
			if depth < 0 {
				depth = 0
			}
		case d > 0:
			return i, true
		}
	}
	return 0, false
}

// checkSentinelIsInItsOwnList refuses a marker that is not inside the list it
// names — whether it drifted out of every literal, into a neighbouring one, or
// into the other one of the pair.
//
// THE THREE FAILURES IT SEPARATES ALL LOOK IDENTICAL FROM THE INSERTION SITE,
// and the expensive one is silent everywhere else. A value written into the
// wrong list is still valid Go, still gofmt-clean, still compiles, and is
// simply a string no verifier compares against — so the release is refused by
// every payer with nothing logged in any repository. "Is the marker inside a
// list" is not the question; "is it inside THIS list" is.
//
// Two things are checked, and the second is not implied by the first:
//
//  1. The literal enclosing the marker must be a LIST literal, per spec.opener.
//     Without this a marker parked between a function's own brace and its
//     `return []string{` reads as enclosed — the nearest opening line ends in
//     `{` either way — and the insertion emits a bare expression, caught only
//     one step later by gofmt and with a less useful message.
//  2. The nearest DECLARATION above that literal must be the one this marker
//     names. Finding a declaration somewhere above is not enough: an array
//     added between the two owning declarations has one above it too.
func checkSentinelIsInItsOwnList(path string, spec fileSpec, sentinel string, lines []string, idx int) error {
	want, ok := spec.owners[sentinel]
	if !ok {
		return fmt.Errorf("%s: no owning declaration is configured for marker %q", path, sentinel)
	}

	open, ok := enclosingLiteral(lines, idx)
	if !ok {
		return fmt.Errorf("%s: the marker %q is not inside any literal — inserting "+
			"there would produce loose text", path, sentinel)
	}
	if !strings.Contains(lines[open], spec.opener) {
		return fmt.Errorf("%s: the marker %q is not inside a list literal (its "+
			"enclosing block opens at line %d, %q, and a list opens with %q) — "+
			"inserting there would produce an expression where a statement belongs",
			path, sentinel, open+1, strings.TrimSpace(lines[open]), spec.opener)
	}

	// From the literal's own opening line, in case a declaration and its
	// opener share one.
	for i := open; i >= 0; i-- {
		if !strings.HasPrefix(strings.TrimSpace(lines[i]), spec.declPrefix) {
			continue
		}
		if strings.Contains(lines[i], want) {
			return nil
		}
		for marker, owner := range spec.owners {
			if strings.Contains(lines[i], owner) {
				return fmt.Errorf("%s: marker %q sits in the list for %q (line %d) — "+
					"inserting there would write this release's value into the wrong "+
					"list, which no verifier would ever match", path, sentinel, marker, i+1)
			}
		}
		return fmt.Errorf("%s: marker %q sits in %q (line %d), not in %q — a list "+
			"added between the two owning declarations still has one above it",
			path, sentinel, strings.TrimSpace(lines[i]), i+1, want)
	}
	return fmt.Errorf("%s: marker %q has no %q declaration above it", path, sentinel, want)
}

// verify re-reads the produced text before it is written.
func verify(path string, spec fileSpec, result, value, quoted string) error {
	if n := strings.Count(result, value); n != 1 {
		return fmt.Errorf("%s: after insertion the value appears %d times, want exactly 1", path, n)
	}
	if !strings.Contains(result, quoted) {
		return fmt.Errorf("%s: the inserted value is not quoted as %s…%s", path, spec.quote, spec.quote)
	}
	if spec.gofmt {
		if _, err := format.Source([]byte(result)); err != nil {
			return fmt.Errorf("%s: the insertion produced a file that is not valid Go: %w", path, err)
		}
	}
	return nil
}
