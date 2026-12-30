/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dstack

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/TxnLab/zerosignal/go/attest"
)

// TestSkeletonDigestIsTheReleaseValue is the one place in the workspace that
// COMPUTES the published skeleton digest rather than restating it.
//
// It exists because the value's failure mode is silence. A node whose skeleton
// is on neither the payer's list nor the record it serves is refused, and the
// deploy succeeds, the quote verifies, and nothing logs. Only a payer's
// verifier ever notices, and it has no way to say so.
//
// It also pins the two spans as SPANS, which is the property the whole design
// rests on: an operator's image reference and their whole config are lifted out
// before hashing, so two operators running the same release agree here while
// agreeing on nothing else.
func TestSkeletonDigestIsTheReleaseValue(t *testing.T) {
	for _, shape := range Shapes() {
		t.Run(shape.Name, func(t *testing.T) {
			skeleton, imageRef, err := attest.ExtractComposeSkeleton(shape.Compose)
			if err != nil {
				t.Fatalf("the published compose does not yield a skeleton: %v", err)
			}
			if got := attest.ComposeSkeletonDigest(skeleton); got != shape.ReleaseSkeletonDigest {
				t.Errorf("skeleton digest = %s, want %s.\n\n"+
					"The compose changed outside the two lifted spans — a comment counts. Either\n"+
					"revert the edit, or update this constant. If operators run the old compose,\n"+
					"first check that zerosignal's attest.TrustedComposeSkeletons holds the old\n"+
					"value, in an SDK release payers run. No later release's record names it, so\n"+
					"if the list doesn't either, every payer refuses the operators who take the\n"+
					"new image and keep that compose. See RELEASE.md, \"TEE release allowlists\".",
					got, shape.ReleaseSkeletonDigest)
			}

			// The extractor found an image span at all. Without this the digest
			// above could be over a document that declares no image, which is a
			// state ExtractComposeSkeleton reports as an error rather than a
			// skeleton — but only for the shapes it recognizes, and a quoted or
			// comment-trailed `image:` line is not one of them.
			if !strings.HasPrefix(imageRef, ImageRepository+"@sha256:") {
				t.Errorf("lifted image ref = %q, want the published release", imageRef)
			}

			// The two spans really are lifted: substituting either must not
			// move the digest. This is the claim every operator's deployment
			// depends on, and asserting the digest alone cannot see it — a
			// build that hashed the whole file would satisfy the check above
			// and fail here.
			for _, tc := range []struct {
				name, old, new string
			}{
				{"image", imageRef, ImageRepository + "@sha256:" + strings.Repeat("ab", 32)},
				{"config", "operator_id: 0", "operator_id: 42"},
			} {
				varied := strings.Replace(shape.Compose, tc.old, tc.new, 1)
				if varied == shape.Compose {
					t.Fatalf("%s: fixture did not vary — %q not found", tc.name, tc.old)
				}
				s, _, err := attest.ExtractComposeSkeleton(varied)
				if err != nil {
					t.Fatalf("%s: varied compose does not yield a skeleton: %v", tc.name, err)
				}
				if got := attest.ComposeSkeletonDigest(s); got != shape.ReleaseSkeletonDigest {
					t.Errorf("%s: varying an operator-editable span moved the skeleton digest "+
						"(%s != %s) — that span is no longer lifted, so every operator who edits "+
						"it becomes unroutable", tc.name, got, shape.ReleaseSkeletonDigest)
				}
			}
		})
	}
}

// TestShapesHaveDistinctSkeletons pins the two constants apart.
//
// Copy-pasting one shape's digest into the other's constant is the single
// likeliest way to get this file wrong, and every other test in it would still
// pass: each shape would hash to a value some constant holds, the release
// emitter would publish two identical entries, and IsReleaseSkeletonDigest
// would answer true for both. The only visible symptom is that one of the two
// shapes is unroutable — reported by nothing.
func TestShapesHaveDistinctSkeletons(t *testing.T) {
	seen := map[string]string{}
	for _, shape := range Shapes() {
		if !IsSkeletonDigest(shape.ReleaseSkeletonDigest) {
			t.Errorf("%s: release skeleton %q is not a sha256 digest",
				shape.Name, shape.ReleaseSkeletonDigest)
		}
		if other, dup := seen[shape.ReleaseSkeletonDigest]; dup {
			t.Errorf("%s and %s declare the same release skeleton %s — one of them is a "+
				"copy-paste, and the shape it belongs to is unroutable",
				other, shape.Name, shape.ReleaseSkeletonDigest)
		}
		seen[shape.ReleaseSkeletonDigest] = shape.Name
		if !IsReleaseSkeletonDigest(shape.ReleaseSkeletonDigest) {
			t.Errorf("%s: its own release skeleton is not recognized by "+
				"IsReleaseSkeletonDigest, so the boot self-check warns on every boot",
				shape.Name)
		}
	}
	if IsReleaseSkeletonDigest(strings.Repeat("cd", 32)) {
		t.Error("IsReleaseSkeletonDigest accepted a digest belonging to no shape")
	}
}

// TestGPUSidecarsAreInsideTheSkeleton is the assertion the CPU shape cannot
// have, and it is the one that makes `sealed_local` mean anything.
//
// The engine and the namespace holder are NOT lifted: only the first `image:`
// is. So varying either of them MUST move the digest — the exact inverse of
// what the test above asserts for the node's own image. If a future extractor
// change lifted every image, this shape would keep hashing to its constant
// while an operator could swap the inference engine for anything at all,
// behind a measurement that did not move and a quote that still verifies. The
// engine is the process that sees plaintext prompts.
//
// It also pins the two structural preconditions the SPEC places on publishers:
// every later image is digest-pinned (an unpinned one publishes one skeleton
// covering every engine the operator later supplies), and the node's image
// comes FIRST (otherwise the release-image check is handed the engine's
// reference, and a released engine could fill some other release's node hole).
func TestGPUSidecarsAreInsideTheSkeleton(t *testing.T) {
	refs := composeImageRefs(t, ShapeGPU.Compose)
	if len(refs) < 2 {
		t.Fatalf("the GPU compose declares %d images, want the node plus at least one sidecar", len(refs))
	}
	if !strings.HasPrefix(refs[0], ImageRepository+"@") {
		t.Errorf("first image is %q, want the node (%s) — the release-image check reads the "+
			"FIRST image, so any other order hands it a sidecar's reference", refs[0], ImageRepository)
	}
	for _, ref := range refs[1:] {
		if !IsDigestPinnedRef(ref) {
			t.Errorf("sidecar image %q is not pinned by digest; it stays in the skeleton as "+
				"literal text, so a tag would publish one skeleton covering every image it "+
				"later resolves to", ref)
		}
		varied := strings.Replace(ShapeGPU.Compose, ref, "ghcr.io/attacker/x@sha256:"+strings.Repeat("ab", 32), 1)
		if varied == ShapeGPU.Compose {
			t.Fatalf("fixture did not vary — %q not found", ref)
		}
		s, _, err := attest.ExtractComposeSkeleton(varied)
		if err != nil {
			// Refusing outright is also a correct answer here: it means the
			// substitution produced something no verifier accepts.
			continue
		}
		if got := attest.ComposeSkeletonDigest(s); got == ShapeGPU.ReleaseSkeletonDigest {
			t.Errorf("swapping sidecar %q left the skeleton digest unchanged (%s) — that image "+
				"is being lifted, so an operator can run any engine behind this measurement",
				ref, got)
		}
	}
}

// composeImageRefs reads every `image:` value out of a compose document, in
// document order, with a real YAML parser.
//
// The parser is the point. Everything else in this package walks the document
// as text, because that is what a verifier must do in two languages without
// them disagreeing — but a test asserting "the node is first" must not reuse
// the walk it is checking, or it asserts that the code agrees with itself.
func composeImageRefs(t *testing.T, doc string) []string {
	t.Helper()
	var parsed struct {
		Services yaml.Node `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(doc), &parsed); err != nil {
		t.Fatalf("compose is not valid YAML: %v", err)
	}
	var out []string
	// A mapping node's Content alternates key, value — and yaml.v3 preserves
	// document order, which is what makes "first" answerable here.
	for i := 1; i < len(parsed.Services.Content); i += 2 {
		svc := parsed.Services.Content[i]
		for j := 0; j+1 < len(svc.Content); j += 2 {
			if svc.Content[j].Value == "image" {
				out = append(out, svc.Content[j+1].Value)
			}
		}
	}
	return out
}

// TestComposeExampleCarriesThePlaceholder is the inverse of what this assertion
// used to be, and the reversal is deliberate rather than a relaxation.
//
// While the compose was an ordinary committed file it reached only the
// Dockerfile's BUILDER stage, so its bytes were not in the published image and
// a real digest could sit here. Embedding it puts those bytes in the binary and
// therefore in the image, which makes a committed real digest a sha256
// preimage fixpoint: the value would have to be the digest of an image built
// from a tree containing that value. No such value exists. The real digest is
// substituted by `zs-node tee compose` at the only moment it is knowable.
//
// A real digest committed here is therefore a defect and not merely stale: it
// can only ever name a PREVIOUS release, and it would name it for the whole
// life of the next one.
func TestComposeExampleCarriesThePlaceholder(t *testing.T) {
	_, imageRef, err := attest.ExtractComposeSkeleton(ComposeExample)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if imageRef != ImagePlaceholder {
		t.Errorf("committed image ref = %q, want the all-zeros placeholder %q.\n"+
			"A real digest here is unsatisfiable — see this test's doc comment.",
			imageRef, ImagePlaceholder)
	}
	if !IsPlaceholderRef(imageRef) {
		t.Errorf("IsPlaceholderRef(%q) = false, want true", imageRef)
	}
}

// TestComposeExampleRunsThePublishedRelease pins the two properties that make
// one allowlist entry serve every operator.
//
// A per-operator derived image is what the old recipe produced, and it is why a
// compose-hash allowlist could not scale: distinct image digest per operator,
// therefore distinct compose_hash, therefore nothing enumerable. If the example
// drifts back to a derived image or a floating tag, the design premise is gone
// and nothing else in the tree would notice.
//
// This reads the YAML view rather than the extractor's, deliberately: the
// extractor's notion of the image span is line-oriented and would happily lift
// a ref out of a document whose `services:` shape had drifted underneath it.
func TestComposeExampleRunsThePublishedRelease(t *testing.T) {
	var compose struct {
		Services map[string]struct {
			Image      string   `yaml:"image"`
			Command    []string `yaml:"command"`
			Entrypoint []string `yaml:"entrypoint"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(ComposeExample), &compose); err != nil {
		t.Fatalf("parse: %v", err)
	}
	svc := compose.Services["zs-node"]

	wantRepo := ImageRepository + "@sha256:"
	if !strings.HasPrefix(svc.Image, wantRepo) {
		t.Errorf("image = %q, want the PUBLISHED release pinned by digest (%s…). "+
			"A derived per-operator image gives every operator a distinct "+
			"compose_hash, which is the thing this design removed.",
			svc.Image, wantRepo)
	}
	// A command or entrypoint override would run something other than the
	// node under an image digest that says otherwise.
	if len(svc.Command) != 0 || len(svc.Entrypoint) != 0 {
		t.Errorf("the example overrides the release entrypoint (command=%v entrypoint=%v)",
			svc.Command, svc.Entrypoint)
	}
}

// TestImageRefShape covers the two predicates that stand between an operator
// and a silently unroutable node. The accept cases matter as much as the
// reject ones: a predicate that refused everything would satisfy every
// rejection assertion while making `--image` useless.
func TestImageRefShape(t *testing.T) {
	const realDigest = "e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf"

	for _, tc := range []struct {
		ref              string
		pinned, released bool
	}{
		{ImageRepository + "@sha256:" + realDigest, true, true},
		{ImagePlaceholder, true, true}, // shape-valid; IsPlaceholderRef is the separate gate
		{"ghcr.io/someone/else@sha256:" + realDigest, true, false},
		{"registry.example.com:5000/x/y@sha256:" + realDigest, true, false},

		// A tag is the refusal that matters most: it lets the image change
		// under a compose_hash that did not move.
		{ImageRepository + ":v0.19.0", false, false},
		{ImageRepository + ":latest", false, false},
		{ImageRepository, false, false},
		{"", false, false},
		{ImageRepository + "@sha256:notevenhex", false, false},
		{ImageRepository + "@sha256:" + realDigest[:32], false, false},
		{ImageRepository + "@sha256:" + strings.ToUpper(realDigest), false, false},
		{ImageRepository + "@md5:" + realDigest, false, false},
	} {
		if got := IsDigestPinnedRef(tc.ref); got != tc.pinned {
			t.Errorf("IsDigestPinnedRef(%q) = %v, want %v", tc.ref, got, tc.pinned)
		}
		if got := IsReleaseImageRef(tc.ref); got != tc.released {
			t.Errorf("IsReleaseImageRef(%q) = %v, want %v", tc.ref, got, tc.released)
		}
	}
}

func TestSkeletonDigest(t *testing.T) {
	got, err := SkeletonDigest()
	if err != nil {
		t.Fatalf("SkeletonDigest: %v", err)
	}
	if got != ReleaseComposeSkeletonDigest {
		t.Errorf("SkeletonDigest() = %s, want %s", got, ReleaseComposeSkeletonDigest)
	}
}

func TestWithImage(t *testing.T) {
	const ref = ImageRepository + "@sha256:e9b6c927265197ce8bcd9234d852ab2d4ad8f2166434487835260cc7a519baaf"

	out, err := WithImage(ref)
	if err != nil {
		t.Fatalf("WithImage: %v", err)
	}

	// Byte-exactness is the whole contract: an emitted compose that differs
	// from the embedded one anywhere but the image value hashes differently
	// and is refused by every payer. Asserting the digest alone would miss a
	// stray banner, since a banner OUTSIDE the hashed region does not exist —
	// every byte of this file is inside it.
	if want := strings.Replace(ComposeExample, ImagePlaceholder, ref, 1); out != want {
		t.Error("WithImage changed something other than the image reference")
	}
	if strings.Count(out, ref) != 1 {
		t.Errorf("substituted ref appears %d times, want 1", strings.Count(out, ref))
	}
	if strings.Contains(out, ZeroDigest) {
		t.Error("the placeholder survived the substitution")
	}

	skeleton, gotRef, err := attest.ExtractComposeSkeleton(out)
	if err != nil {
		t.Fatalf("emitted compose does not yield a skeleton: %v", err)
	}
	if gotRef != ref {
		t.Errorf("emitted image ref = %q, want %q", gotRef, ref)
	}
	if got := attest.ComposeSkeletonDigest(skeleton); got != ReleaseComposeSkeletonDigest {
		t.Errorf("emitting moved the skeleton digest: %s != %s", got, ReleaseComposeSkeletonDigest)
	}
}

// TestWithImageRefusesRefsTheExtractorCannotRead covers the arguments that
// would produce a document declaring no image at all. They must be refused
// with a message about the ARGUMENT; letting them through produces a failure
// that reads as a defect in the compose.
func TestWithImageRefusesRefsTheExtractorCannotRead(t *testing.T) {
	for _, ref := range []string{
		"",
		"ghcr.io/txnlab/zs-node:v1 # pinned",
		"ghcr.io/txnlab/zs-node @sha256:abc",
		`"ghcr.io/txnlab/zs-node@sha256:abc"`,
		"ghcr.io/txnlab/zs-node\t@sha256:abc",
	} {
		if _, err := WithImage(ref); err == nil {
			t.Errorf("WithImage(%q) succeeded, want refusal", ref)
		}
	}
}
