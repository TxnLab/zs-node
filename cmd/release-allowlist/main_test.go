/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"go/format"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TxnLab/zs-node/deploy/dstack"
)

const goFixture = `package attest

func TrustedComposeSkeletons() []string {
	return []string{
		"aaaa",
		// zs-node-release-list: compose-skeletons
	}
}
`

// The REAL spec, not a copy. A hand-built fileSpec passes against whatever
// its author remembered to fill in — the zero value of a newly added field is
// permissive in every check here, so a copy silently stops testing each rule
// added after it was written. Only `path` is unused: insert takes it directly.
var goSpec = targets["proto"][0]

func write(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	return string(b)
}

func TestInsert_Go(t *testing.T) {
	path := write(t, goFixture)

	changed, err := insert(path, goSpec, sentinelSkeletons, "bbbb", []string{"from v9.9.9"}, false)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if !changed {
		t.Fatal("changed = false for a value that was absent")
	}

	got := read(t, path)
	// Tab-indented, matching the sentinel line it was inserted above.
	if !strings.Contains(got, "\t\t\"bbbb\",\n") {
		t.Errorf("value not inserted with the sentinel's indentation:\n%s", got)
	}
	if !strings.Contains(got, "\t\t// from v9.9.9\n") {
		t.Errorf("provenance comment missing:\n%s", got)
	}
	// Inserted ABOVE the marker, so the marker stays available for the next
	// release. An insertion below it would work once and then anchor every
	// later release to the wrong place.
	if strings.Index(got, `"bbbb"`) > strings.Index(got, sentinelSkeletons) {
		t.Error("value was inserted below the marker")
	}
	if _, err := format.Source([]byte(got)); err != nil {
		t.Errorf("result is not valid Go: %v", err)
	}
}

// TestInsert_IsIdempotent covers an ordinary case, not an edge one: a skeleton
// digest covers many releases, so adding one often inserts an image and no
// skeleton. Reporting changed=true for a listed value would open an empty pull
// request.
func TestInsert_IsIdempotent(t *testing.T) {
	path := write(t, goFixture)

	changed, err := insert(path, goSpec, sentinelSkeletons, "aaaa", []string{"c"}, false)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if changed {
		t.Error("changed = true for a value already present")
	}
	if got := read(t, path); got != goFixture {
		t.Errorf("file was modified for an already-present value:\n%s", got)
	}
}

// TestInsert_DryRunWritesNothing. The dry run is what validates the token, the
// checkouts and the anchors before a real tag is cut, so it must genuinely not
// write while still reporting what it would do.
func TestInsert_DryRunWritesNothing(t *testing.T) {
	path := write(t, goFixture)

	changed, err := insert(path, goSpec, sentinelSkeletons, "bbbb", []string{"c"}, true)
	if err != nil {
		t.Fatalf("insert: %v", err)
	}
	if !changed {
		t.Error("dry run reported no change for a value that was absent")
	}
	if got := read(t, path); got != goFixture {
		t.Errorf("dry run modified the file:\n%s", got)
	}
}

// TestInsert_RefusesRatherThanSkipping is the reason this is a Go program
// instead of a sed line. Every case here is one where a text substitution
// exits 0 having done nothing, and the workflow then pushes an empty branch
// that reads as success.
func TestInsert_RefusesRatherThanSkipping(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    fileSpec
		content string
		want    string
	}{
		{
			name:    "marker absent",
			spec:    goSpec,
			content: "package attest\n\nfunc f() []string {\n\treturn []string{\n\t\t\"aaaa\",\n\t}\n}\n",
			want:    "is absent",
		},
		{
			name: "marker duplicated",
			spec: goSpec,
			content: "package attest\n\nfunc f() []string {\n\treturn []string{\n" +
				"\t\t// zs-node-release-list: compose-skeletons\n" +
				"\t\t// zs-node-release-list: compose-skeletons\n\t}\n}\n",
			want: "must be unique",
		},
		{
			name: "marker drifted out of the list",
			spec: goSpec,
			content: "package attest\n\n" +
				"// zs-node-release-list: compose-skeletons\n" +
				"func f() []string { return nil }\n",
			want: "not inside any literal",
		},
		{
			name: "insertion would produce invalid Go",
			spec: goSpec,
			content: "package attest\n\nfunc TrustedComposeSkeletons() []string {\n\treturn []string{\n" +
				"\t\t// zs-node-release-list: compose-skeletons\n",
			want: "not valid Go",
		},
		{
			// Inside the function, above its `return []string{`. The nearest
			// opening line ends in `{` either way, so a check that took it as
			// the enclosure accepted this and emitted a bare expression.
			name: "marker in the function body but outside the literal",
			spec: goSpec,
			content: "package attest\n\nfunc TrustedComposeSkeletons() []string {\n" +
				"\t// zs-node-release-list: compose-skeletons\n" +
				"\treturn []string{\n\t\t\"aaaa\",\n\t}\n}\n",
			want: "not inside a list literal",
		},
		{
			// A third list added AFTER both owners. Scanning up for the
			// nearest owning declaration walks straight past this literal's
			// own opener and finds TrustedNodeImages, so the value went
			// into a list nothing reads — valid Go, gofmt-clean, silent.
			name: "marker in a list added below both owners",
			spec: goSpec,
			content: "package attest\n\n" +
				"func TrustedComposeSkeletons() []string {\n\treturn []string{\n\t\t\"aaaa\",\n\t}\n}\n\n" +
				"func TrustedNodeImages() []string {\n\treturn []string{\n\t\t\"cccc\",\n\t}\n}\n\n" +
				"func somethingElse() []string {\n\treturn []string{\n" +
				"\t\t// zs-node-release-list: compose-skeletons\n\t}\n}\n",
			want: "not in",
		},
		{
			// Same shape, between the two owners rather than below them.
			name: "marker in a list added between the owners",
			spec: goSpec,
			content: "package attest\n\n" +
				"func TrustedComposeSkeletons() []string {\n\treturn []string{\n\t\t\"aaaa\",\n\t}\n}\n\n" +
				"func somethingElse() []string {\n\treturn []string{\n" +
				"\t\t// zs-node-release-list: compose-skeletons\n\t}\n}\n\n" +
				"func TrustedNodeImages() []string {\n\treturn []string{\n\t\t\"cccc\",\n\t}\n}\n",
			want: "not in",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := write(t, tc.content)
			_, err := insert(path, tc.spec, sentinelSkeletons, "bbbb", []string{"c"}, false)
			if err == nil {
				t.Fatal("insertion succeeded where it must refuse")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to mention %q", err, tc.want)
			}
			if got := read(t, path); got != tc.content {
				t.Error("the file was modified despite the refusal")
			}
		})
	}
}

// TestTargetsAreWellFormed checks the shape of the target table only.
//
// IT CANNOT VERIFY THE PATH EXISTS, and saying so matters: zerosignal is not
// checked out in this repository, so a rename of `go/attest/releases.go`
// passes here and fails during a release. The workflow is where that is caught
// — it checks the consumer out before calling `apply`, and `insert` returns a
// read error naming the path.
func TestTargetsAreWellFormed(t *testing.T) {
	for name, specs := range targets {
		if len(specs) == 0 {
			t.Errorf("target %q has no files", name)
		}
		for _, spec := range specs {
			if spec.path == "" {
				t.Errorf("target %q has an empty path", name)
			}
			// A Go target: a single-quoted entry would be a rune literal,
			// which format.Source rejects.
			if spec.quote != `"` {
				t.Errorf("target %q uses quote %q", name, spec.quote)
			}
			// Every marker the tool can be asked to insert must name the list
			// it belongs to, or checkSentinelIsInItsOwnList degrades to the
			// weaker "inside some list" check it exists to replace.
			for _, sentinel := range []string{sentinelSkeletons, sentinelImages} {
				if spec.owners[sentinel] == "" {
					t.Errorf("target %q declares no owning list for marker %q", name, sentinel)
				}
			}
		}
	}
}

// TestInsert_RefusesTheWrongList is the case a plain "is it inside a list"
// check cannot see, and it is the expensive one: an image reference written
// into the skeleton list is never equal to any skeleton digest, so the release
// is refused by every payer with nothing logged anywhere.
func TestInsert_RefusesTheWrongList(t *testing.T) {
	// The images marker, sitting inside the skeletons list — a valid literal,
	// just the wrong one.
	const crossed = `package attest

func TrustedComposeSkeletons() []string {
	return []string{
		"aaaa",
		// zs-node-release-list: node-images
	}
}
`
	path := write(t, crossed)
	spec := targets["proto"][0]

	_, err := insert(path, spec, sentinelImages, "bbbb", []string{"c"}, false)
	if err == nil {
		t.Fatal("an image entry was inserted into the skeleton list")
	}
	if !strings.Contains(err.Error(), "wrong list") && !strings.Contains(err.Error(), "sits inside the list") {
		t.Errorf("error = %v, want it to name the mismatch", err)
	}
	if got := read(t, path); got != crossed {
		t.Error("the file was modified despite the refusal")
	}
}

// TestInsert_ChecksTheMarkerEvenWhenAlreadyCurrent pins the ordering that makes
// the consumer's anchor comments true.
//
// The skeleton covers many releases, so most tags insert only an image and find
// the skeleton already present. If already-present returned before the marker
// was validated, a deleted anchor would go unreported through every one of
// those releases and surface on the one tag that finally moves the skeleton —
// months later, disconnected from the edit that caused it, which is exactly the
// failure the anchors exist to prevent.
func TestInsert_ChecksTheMarkerEvenWhenAlreadyCurrent(t *testing.T) {
	// "aaaa" is already in the list, and the marker has been removed.
	const noMarker = `package attest

func TrustedComposeSkeletons() []string {
	return []string{
		"aaaa",
	}
}
`
	path := write(t, noMarker)
	changed, err := insert(path, goSpec, sentinelSkeletons, "aaaa", []string{"c"}, false)
	if err == nil {
		t.Fatal("a missing marker went unreported because the value was already present")
	}
	if !strings.Contains(err.Error(), "is absent") {
		t.Errorf("error = %v, want it to name the absent marker", err)
	}
	if changed {
		t.Error("changed=true on a refusal")
	}
	if got := read(t, path); got != noMarker {
		t.Error("the file was modified despite the refusal")
	}
}

// applyFixture carries BOTH lists, because runApply inserts into both and a
// single-list fixture would fail for the wrong reason.
const applyFixture = `package attest

func TrustedComposeSkeletons() []string {
	return []string{
		// zs-node-release-list: compose-skeletons
	}
}

func TrustedNodeImages() []string {
	return []string{
		// zs-node-release-list: node-images
	}
}
`

func writeApplyRoot(t *testing.T) (root, path string) {
	t.Helper()
	root = t.TempDir()
	path = filepath.Join(root, targets["proto"][0].path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(path, []byte(applyFixture), 0o644); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return root, path
}

// TestRunApply_RefusesMalformedValues covers the one place a value enters this
// tool from outside — the release workflow's inputs, one of which is typed by a
// human on workflow_dispatch.
//
// Nothing downstream catches a malformed entry. It is not a parse error in the
// consumer; it is a string that can never equal any node's skeleton digest or
// image reference, so it costs a line in a security-critical list that a
// reviewer skimming a generated pull request reads as one more release. The
// protocol repo checks nothing about the shape.
func TestRunApply_RefusesMalformedValues(t *testing.T) {
	const (
		okSkeleton = "abababababababababababababababababababababababababababababababab"
		okGPUSkel  = "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc"
		okImage    = "ghcr.io/txnlab/zs-node@sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	)

	for _, tc := range []struct {
		name     string
		skeleton string
		gpuSkel  string
		image    string
		wantErr  string
	}{
		{"short skeleton", "deadbeef", okGPUSkel, okImage, "-skeleton"},
		{"sha256-prefixed skeleton", "sha256:" + okSkeleton[7:], okGPUSkel, okImage, "-skeleton"},
		{"uppercase skeleton", strings.ToUpper(okSkeleton), okGPUSkel, okImage, "-skeleton"},
		{"short gpu skeleton", okSkeleton, "deadbeef", okImage, "-skeleton-gpu"},
		{"uppercase gpu skeleton", okSkeleton, strings.ToUpper(okGPUSkel), okImage, "-skeleton-gpu"},
		// One digest given for both shapes publishes one of them nowhere, and
		// every consumer list would read as if a release had landed.
		{"both shapes given the same digest", okSkeleton, okSkeleton, okImage, "copy-paste"},
		{"unparseable image", okSkeleton, okGPUSkel, "not-a-ref", "-image"},
		{"image pinned by tag", okSkeleton, okGPUSkel, "ghcr.io/txnlab/zs-node:v1.2.3", "-image"},
		{"image from another repository", okSkeleton, okGPUSkel, "ghcr.io/evil/zs-node@sha256:" + okImage[38:], "-image"},
		{"unfilled placeholder image", okSkeleton, okGPUSkel, dstack.ImagePlaceholder, "placeholder"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, path := writeApplyRoot(t)
			err := runApply([]string{
				"-target", "proto", "-root", root, "-tag", "v9.9.9",
				"-skeleton", tc.skeleton, "-skeleton-gpu", tc.gpuSkel, "-image", tc.image,
			})
			if err == nil {
				t.Fatal("the value was accepted and written into a trust list")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want it to name %q", err, tc.wantErr)
			}
			// Both values are checked before either is written, so a bad image
			// must not leave a good skeleton behind — a half-applied release is
			// the split-brain this tool exists to prevent, now inside one repo.
			if got := read(t, path); got != applyFixture {
				t.Error("the file was modified despite the refusal")
			}
		})
	}
}

// The browser client reads the SDK's generated lists and no longer carries its
// own, so a stale workflow asking for it must fail rather than write anywhere.
func TestRunApply_RefusesTheRetiredClientTarget(t *testing.T) {
	root := t.TempDir()
	err := runApply([]string{
		"-target", "client", "-root", root, "-tag", "v9.9.9",
		"-skeleton", strings.Repeat("ab", 32), "-skeleton-gpu", strings.Repeat("bc", 32),
		"-image", "ghcr.io/txnlab/zs-node@sha256:" + strings.Repeat("cd", 32),
	})
	if err == nil || !strings.Contains(err.Error(), "-target") || !strings.Contains(err.Error(), `"client"`) {
		t.Errorf("err = %v, want a refusal naming -target and \"client\"", err)
	}
	entries, rerr := os.ReadDir(root)
	if rerr != nil {
		t.Fatal(rerr)
	}
	if len(entries) != 0 {
		t.Errorf("the refusal wrote %d entries under -root", len(entries))
	}
}

// TestRunPrint_RefusesMalformedImage covers print's own call into
// checkReleaseImage. Sharing the helper with apply does not cover this: the
// call site is what makes the compute job — the one that runs before any
// cross-repository token is used, and whose summary renders the value as a
// release — the place a bad digest dies.
func TestRunPrint_RefusesMalformedImage(t *testing.T) {
	for _, image := range []string{"not-a-ref", "ghcr.io/txnlab/zs-node:v1.2.3", dstack.ImagePlaceholder} {
		if err := runPrint([]string{"-image", image}); err == nil {
			t.Errorf("print accepted %q and emitted it as node_image", image)
		}
	}
	if err := runPrint([]string{"-image", "ghcr.io/txnlab/zs-node@sha256:" +
		"cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"}); err != nil {
		t.Errorf("print refused a well-formed reference: %v", err)
	}
	// The re-pinning form. Omitting -image is not an error: the skeleton does
	// not depend on the image, and reading the digest out of a deliberately
	// failing test was the alternative.
	if err := runPrint(nil); err != nil {
		t.Errorf("print with no -image should emit the skeleton digest alone: %v", err)
	}
}

// TestRunApply_AcceptsWellFormedValues is the control for the test above: it
// fails if runApply has simply become unable to write anything, which would
// leave every case up there passing for the wrong reason.
func TestRunApply_AcceptsWellFormedValues(t *testing.T) {
	const (
		skeleton = "abababababababababababababababababababababababababababababababab"
		gpuSkel  = "bcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbcbc"
		image    = "ghcr.io/txnlab/zs-node@sha256:cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
	)
	root, path := writeApplyRoot(t)
	if err := runApply([]string{
		"-target", "proto", "-root", root, "-tag", "v9.9.9",
		"-skeleton", skeleton, "-skeleton-gpu", gpuSkel, "-image", image,
	}); err != nil {
		t.Fatalf("well-formed values were refused: %v", err)
	}
	got := read(t, path)
	// BOTH skeletons must land. A release that published only the CPU shape
	// would refuse every sealed_local node, and nothing on either side reports
	// it — the same silence the whole tool exists to remove.
	for _, want := range []string{skeleton, gpuSkel, image} {
		if !strings.Contains(got, `"`+want+`"`) {
			t.Errorf("%q is not in the written file", want)
		}
	}
}
