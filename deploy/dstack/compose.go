/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package dstack carries the measured deployment artifact for confidential
// mode, and the arithmetic that turns it into the two values a payer's
// verifier allowlists.
//
// WHY THE COMPOSE IS EMBEDDED RATHER THAN JUST COMMITTED. The file is the
// artifact dstack hashes into RTMR3, so an operator must deploy it byte for
// byte — and an operator who installed through `curl | sh` or Homebrew has the
// binary and no source tree to take the file from. Shipping the bytes inside the binary that was built from them also makes the
// value CI publishes and the value the operator deploys the same bytes by
// construction, rather than by two people looking at the same tag.
package dstack

import (
	_ "embed"
	"fmt"
	"regexp"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"
)

// ComposeExample is the measured artifact, verbatim.
//
// The pattern names the file EXACTLY and must keep doing so. A glob such as
// `*.yaml` would also match the untracked `docker-compose.yaml` an operator or
// developer leaves in this directory after a deploy, so the binary's contents
// would depend on the state of the machine that built it — reproducible in CI
// and different on every laptop.
//
//go:embed docker-compose.yaml.example
var ComposeExample string

// ComposeExampleGPU is the `sealed_local` shape: the node, a digest-pinned
// inference engine, and an inert container holding the network namespace they
// share. Same embedding rule as above — the pattern names the file exactly.
//
// It is a SEPARATE embed rather than a variant generated from the CPU one, and
// the reason is the measurement: the two documents differ in service count,
// volumes, environment and comments, and anything that produced one from the
// other would have to reproduce every byte of that difference to stay
// verifiable. A second file that is hashed as it stands has no such failure
// mode.
//
//go:embed docker-compose.gpu.yaml.example
var ComposeExampleGPU string

// ReleaseComposeSkeletonDigest is the skeleton digest of ComposeExample — the
// document with the two operator-varying spans (`image:` and the
// `NODE_CONFIG_YAML:` block body) lifted out, hashed as text.
//
// THIS PACKAGE IS WHERE THE VALUE IS COMPUTED; every other copy in the
// workspace asserts against it. The protocol module carries it in
// attest.TrustedComposeSkeletons, which zs-proxy and the Go SDK read and the
// TypeScript SDK the browser client runs is generated from — two copies of one
// hex string in two separate git repositories, which is a cost worth naming:
// nothing executable spans them, so a change here that is not carried there
// de-routes the whole fleet with every suite green. That is what
// .github/workflows/release-allowlist.yml exists to stop being a manual step.
//
// IT IS DELIBERATELY NOT WRITTEN INTO THE COMPOSE ITSELF. The comments are
// inside the hashed text, so a file stating its own skeleton digest changes
// that digest by stating it, and no value converges.
//
// WHEN IT MOVES: any edit to the compose outside the two lifted spans, and a
// comment counts. Editing the `NODE_CONFIG_YAML` block body — including its own
// comments — moves nothing, since the whole block scalar is lifted.
//
// HOW TO UPDATE IT, in one commit. Never reason about whether an edit moved it;
// the test computes it.
//
//  1. Edit deploy/dstack/docker-compose.yaml.example.
//  2. `go test ./deploy/dstack/` — TestSkeletonDigestIsTheReleaseValue
//     fails and prints the new digest.
//  3. Paste it here. Re-run until green.
//  4. Carry it to zerosignal's attest.TrustedComposeSkeletons. Cutting a v*
//     tag does this via release-allowlist.yml; by hand it is
//     `go run ./cmd/release-allowlist print -image <ref>`, appended above the
//     list's `zs-node-release-list:` marker. Browsers and zs-proxy then list
//     it after a protocol release and their pin bumps. Until then they know it
//     from the release record, which release-docker.yml signs from this value.
//
// Step 4 is the one with no failure mode of its own: a release added here and
// not there is refused on every node that serves no record, while every test in
// both repos stays green. See deploy/dstack/README.md, "Maintaining the trust
// values".
//
// DO NOT write this value into the compose file. The comments are inside the
// hashed text, so a file stating its own skeleton digest changes that digest by
// stating it, and no value converges.
const ReleaseComposeSkeletonDigest = "85a744453fe36a7715a1dafaef30078a3763841b62ea8508c6075aa70c77c094"

// ReleaseComposeSkeletonDigestGPU is the same value for ComposeExampleGPU, and
// everything said above about updating and carrying it applies unchanged.
//
// ONE THING IS DIFFERENT AND IT IS THE WHOLE POINT OF THE SHAPE. This document
// carries three `image:` lines; the extractor lifts only the FIRST, so the
// engine's and the namespace holder's digests are inside the hashed text.
// Bumping either is therefore a release event that moves this constant — which
// is exactly what makes the engine a pinned part of the measurement rather
// than something an operator chooses. `zs-node tee compose --gpu` substitutes
// the node's reference and nothing else.
const ReleaseComposeSkeletonDigestGPU = "0a828510c8b50488ee985903ec171dd67db0c9d29d9301cfbe9fcc963c76bc95"

// ImageRepository is the published operator image. Releases are pinned by
// digest against it; a tag would let the image change under a compose_hash
// that did not move, which is the single thing the measurement prevents.
const ImageRepository = "ghcr.io/txnlab/zs-node"

// ZeroDigest is the all-zeros sha256 the committed compose carries in place of
// a release digest.
//
// IT IS THE ONLY VALUE THAT CAN BE COMMITTED THERE, and the reason is not
// tidiness. This package embeds the compose into the binary, the Dockerfile
// copies that binary into a `FROM scratch` image, and the image's digest is
// therefore a function of the compose's bytes. A compose naming the digest of
// the image built from a tree containing that compose is a sha256 preimage
// fixpoint — not merely stale, unsatisfiable. The real digest is substituted at
// emit time by `zs-node tee compose`, which is also the only moment it is
// knowable.
//
// Nothing rejects it structurally: it parses as a digest-pinned reference and
// simply is not on any verifier's release list, so a node deployed with it
// unfilled is refused rather than mis-trusted. The CVM also never starts, since
// the registry has no such image — a loud failure, which is the intent.
const ZeroDigest = "0000000000000000000000000000000000000000000000000000000000000000"

// ImagePlaceholder is the unfilled reference as it appears in ComposeExample.
const ImagePlaceholder = ImageRepository + "@sha256:" + ZeroDigest

// digestPinnedRef matches any repository pinned by a full lowercase sha256.
// A tag is deliberately not accepted: it would let the image change under a
// compose_hash that did not move, which is the one thing the measurement
// exists to prevent.
var digestPinnedRef = regexp.MustCompile(`^[^\s@:]+(?::[0-9]+)?(?:/[^\s@]+)?@sha256:[0-9a-f]{64}$`)

// IsDigestPinnedRef reports whether ref pins an image by full sha256 digest.
func IsDigestPinnedRef(ref string) bool { return digestPinnedRef.MatchString(ref) }

// skeletonDigestShape is the encoding attest.ComposeSkeletonDigest produces:
// sha256, lowercase hex, no `sha256:` prefix.
var skeletonDigestShape = regexp.MustCompile(`^[0-9a-f]{64}$`)

// IsSkeletonDigest reports whether s has the shape of a compose skeleton
// digest.
//
// It exists for the ONE caller that takes the value from outside the process —
// cmd/release-allowlist, which writes it into zerosignal's trust lists.
// Everywhere else the digest comes from ComposeSkeletonDigest and cannot
// be malformed. A malformed entry does not fail loudly anywhere downstream: it
// simply never matches, so it is a line of dead weight in a security-critical
// list that a reviewer skimming a generated PR reads as one more release.
func IsSkeletonDigest(s string) bool { return skeletonDigestShape.MatchString(s) }

// IsReleaseImageRef reports whether ref has the shape of a PUBLISHED release
// reference — this repository, pinned by digest.
//
// It is a shape test and nothing more, and the gap is worth stating because it
// is the one an operator falls into: an index digest and a per-ARCHITECTURE
// digest are both 64 hex characters and are indistinguishable here. A compose
// pins the index digest, which is what a payer's list carries, so a per-arch
// digest — what `docker inspect` and `docker images --digests` report — is
// well-formed, passes every local check, and is refused by every payer.
// `zs-node tee compose` avoids that by resolving the digest from the registry
// itself and asserting the manifest is an index; the `--image` escape cannot,
// which is why it warns.
func IsReleaseImageRef(ref string) bool {
	return strings.HasPrefix(ref, ImageRepository+"@") && IsDigestPinnedRef(ref)
}

// Shape pairs one published compose document with the skeleton digest payers
// hold for it. There are two, and every consumer that used to name the CPU
// pair directly now ranges over Shapes() instead.
//
// It exists to stop the second shape being a bool. `zs-node tee compose`, the
// boot self-check, the release-allowlist emitter and the gate tests each need
// "which document, and which digest belongs to it"; four independent
// `if gpu {}` branches is four places for the pairing to be got wrong, and the
// failure is silent in the way everything else in this file is — the node
// boots, the quote verifies, and payers do not route.
type Shape struct {
	// Name is the operator-facing selector: the `--gpu` flag's presence, and
	// what the release-allowlist emitter labels its output with.
	Name string
	// Compose is the embedded document.
	Compose string
	// ReleaseSkeletonDigest is what payers hold for it.
	ReleaseSkeletonDigest string
}

var (
	// ShapeCPU is the single-service document: the node, with its inference
	// engine a supervised child process inside the same image.
	ShapeCPU = Shape{
		Name:                  "cpu",
		Compose:               ComposeExample,
		ReleaseSkeletonDigest: ReleaseComposeSkeletonDigest,
	}
	// ShapeGPU is the three-service `sealed_local` document.
	ShapeGPU = Shape{
		Name:                  "gpu",
		Compose:               ComposeExampleGPU,
		ReleaseSkeletonDigest: ReleaseComposeSkeletonDigestGPU,
	}
)

// Shapes returns every published shape, CPU first.
//
// A fresh slice per call, as attest.TrustedComposeSkeletons returns: the
// values land in structures callers mutate.
func Shapes() []Shape { return []Shape{ShapeCPU, ShapeGPU} }

// ReleaseSkeletonDigests returns every published skeleton digest, for the boot
// self-check's message and for the release emitter.
func ReleaseSkeletonDigests() []string {
	out := make([]string, 0, len(Shapes()))
	for _, s := range Shapes() {
		out = append(out, s.ReleaseSkeletonDigest)
	}
	return out
}

// IsReleaseSkeletonDigest reports whether d is the published skeleton of ANY
// shape.
//
// The boot self-check asks this rather than comparing against one constant.
// With a single constant a GPU node warns on every boot that it is not the
// published release — advice that is both wrong and, being the only channel
// that failure has, actively harmful: an operator who learns to ignore this
// warning stops reading the one message that reports a genuinely unroutable
// compose.
func IsReleaseSkeletonDigest(d string) bool {
	for _, s := range Shapes() {
		if d == s.ReleaseSkeletonDigest {
			return true
		}
	}
	return false
}

// SkeletonDigest computes the release value from the embedded bytes.
func (s Shape) SkeletonDigest() (string, error) {
	skeleton, _, err := attest.ExtractComposeSkeleton(s.Compose)
	if err != nil {
		return "", fmt.Errorf("the embedded %s compose does not yield a skeleton: %w", s.Name, err)
	}
	return attest.ComposeSkeletonDigest(skeleton), nil
}

// SkeletonDigest computes the CPU shape's release value. Retained because it
// is the shape most callers mean; new call sites should name a Shape.
func SkeletonDigest() (string, error) { return ShapeCPU.SkeletonDigest() }

// IsPlaceholderRef reports whether ref is the unfilled all-zeros digest.
func IsPlaceholderRef(ref string) bool {
	return strings.HasSuffix(ref, ZeroDigest)
}

// WithImage returns ComposeExample with its image reference replaced by ref,
// and everything else byte-identical.
//
// THE SUBSTITUTION ANCHORS ON THE REF THE EXTRACTOR FOUND, never on
// ImagePlaceholder. Keying off the constant would make this a silent no-op the
// day the committed placeholder changes and nobody updates the constant with
// it: strings.Replace matches nothing, returns the input unchanged, reports no
// error, and the operator deploys a compose pinning an image that does not
// exist. Reading the anchor out of the same parser the verifier uses makes the
// mismatch impossible instead of unlikely.
//
// The verification below is not an optional extra pass — it is why this
// function exists rather than the caller doing a Replace. Nothing is returned
// unless the result still hashes to the release value, so a caller cannot write
// a compose that every payer will refuse.
// On the GPU shape the count check below carries a second meaning worth
// keeping in mind: the document names three images, and only the node's may be
// substituted. `strings.Count` is over the reference the extractor returned —
// the FIRST — so the engine and the namespace holder are never candidates, and
// a release that made one of them equal to the node's reference would be
// refused here rather than silently rewriting two services.
func (s Shape) WithImage(ref string) (string, error) {
	if strings.ContainsAny(ref, " \t#\"'") || ref == "" {
		// composeImageRef refuses these outright, so the substituted document
		// would read as declaring no image at all — a failure whose message
		// points at the compose rather than at the argument that caused it.
		return "", fmt.Errorf("image reference %q contains characters the compose extractor refuses", ref)
	}

	_, oldRef, err := attest.ExtractComposeSkeleton(s.Compose)
	if err != nil {
		return "", fmt.Errorf("the embedded %s compose does not yield a skeleton: %w", s.Name, err)
	}
	if n := strings.Count(s.Compose, oldRef); n != 1 {
		return "", fmt.Errorf("the embedded %s compose mentions its image reference %d times, want exactly 1",
			s.Name, n)
	}
	out := strings.Replace(s.Compose, oldRef, ref, 1)

	skeleton, gotRef, err := attest.ExtractComposeSkeleton(out)
	if err != nil {
		return "", fmt.Errorf("substituting %q leaves a document with no usable image span: %w", ref, err)
	}
	if gotRef != ref {
		return "", fmt.Errorf("substitution produced image ref %q, want %q", gotRef, ref)
	}
	if got := attest.ComposeSkeletonDigest(skeleton); got != s.ReleaseSkeletonDigest {
		return "", fmt.Errorf("substitution moved the %s skeleton digest (%s != %s) — "+
			"the image span is not being lifted, so this compose would be refused by every payer",
			s.Name, got, s.ReleaseSkeletonDigest)
	}
	return out, nil
}

// WithImage substitutes into the CPU shape. Retained for the same reason
// SkeletonDigest is.
func WithImage(ref string) (string, error) { return ShapeCPU.WithImage(ref) }
