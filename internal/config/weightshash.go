/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

// weightsMultiScheme is the domain/version tag prefixed before the folded
// content digests of a MULTI-ARTIFACT weight set (mirrors the domain-tag →
// sha256 convention used by PolicyHash and by signed structures in
// proto/go/ticket).
//
// It is deliberately NOT applied to the single-file fast path: a lone GGUF's
// digest is its raw file sha256 (see ComputeWeightsDigest) so it stays
// byte-identical to `sha256sum model.gguf` and HuggingFace's LFS `oid sha256`.
//
// "-v2" REPLACES a v1 that folded each file's model-root-relative PATH and SIZE
// into a JSON manifest alongside its content hash. That made the digest
// install-dependent, and the cost only became visible once a second producer
// existed: a runtime reporting a split (multi-part) GGUF knows the parts'
// CONTENT digests and nothing trustworthy about their names — runtimes rename
// on download — so the two producers minted different values for identical
// bytes. Since § 3c's cross-operator rule reads two distinct digests for one
// model as `weights_mismatch` and demotes on it, that made honest peers accuse
// each other purely for having provisioned the same weights differently.
//
// The bump is a real, one-time cost: every operator already declaring a
// multi-file `weights.files` set advertises a different digest after upgrading,
// so a mixed-version fleet disagrees until it converges. That was accepted
// deliberately — the alternative is a permanent split between provisioning
// methods rather than a transient one between versions.
const weightsMultiScheme = "zs-weights-digest-v2\x00"

// foldWeightsDigests folds a set of per-artifact CONTENT digests into one
// advisory "sha256:<hex>". It is the single definition of "the digest of a
// multi-artifact weight set", shared by ComputeWeightsDigest (which hashes
// local files first) and ComputeSplitWeightsDigest (whose digests come from the
// serving runtime) — one function precisely so those two cannot disagree about
// the same bytes.
//
// Contents and nothing else: no filename, no path, no size. Digests are
// lowercased, de-duplicated and sorted, so the value is a function of the SET
// of contents — independent of the order they were enumerated in and of what
// the local install calls them. A malformed digest is an error rather than a
// skipped entry, because folding the rest would mint a value describing a
// weight set nobody has.
//
// The caller owns the arity rule: what counts as "more than one artifact"
// differs between a file list and a runtime's part report, and only the caller
// can tell a duplicate FILE from a double-listed part.
func foldWeightsDigests(digests []string) (string, error) {
	seen := make(map[string]struct{}, len(digests))
	norm := make([]string, 0, len(digests))
	for _, d := range digests {
		s := strings.ToLower(strings.TrimSpace(d))
		if !IsWellFormedDigest(s) {
			return "", fmt.Errorf("weights digest: %q is not a well-formed content digest", d)
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		norm = append(norm, s)
	}
	if len(norm) == 0 {
		return "", fmt.Errorf("weights digest: nothing to fold")
	}
	sort.Strings(norm)
	sum := sha256.Sum256([]byte(weightsMultiScheme + strings.Join(norm, "\n")))
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// ComputeWeightsDigest returns an advisory "sha256:<hex>" fingerprint of the
// model weight files at paths (each resolved against modelRoot). It is the
// primitive behind cross-operator weights-mismatch detection — purely
// informational, never a routing/admission/settlement input.
//
// Single file (the GGUF fast path): the digest IS that file's "sha256:<hex>"
// directly — no wrapper, no domain tag — so it equals `sha256sum model.gguf`
// and HuggingFace's LFS `oid sha256`. That keeps the cross-operator compare and
// the public-reference compare on the SAME primitive.
//
// Multiple files (safetensors shards, or a split GGUF): the files' content
// digests, folded by foldWeightsDigests. PATH AND SIZE DO NOT ENTER IT — see
// weightsMultiScheme for why they used to and what that cost. The practical
// consequence for an operator is that renaming a declared file no longer moves
// the digest, which is the point: it is the same weights.
//
// Returns ("", err) on an empty path set or ANY I/O failure; callers degrade to
// an "unverifiable" marker (Reason="hash_failed") rather than failing startup —
// the digest is advisory and must never block boot.
func ComputeWeightsDigest(modelRoot string, paths []string) (string, error) {
	digest, _, err := ComputeWeightsDigestParts(modelRoot, paths)
	return digest, err
}

// ComputeWeightsDigestParts is ComputeWeightsDigest plus the per-file content
// digests it folded, or nil for the single-file path (where the digest IS the
// file's content digest and a parts list would say the same thing twice).
//
// The parts exist for the registry cross-check and for nothing else. A folded
// digest is minted by us and published by no repository, so looking IT up
// answers `mismatch` on every honest multi-artifact model — an operator-facing
// accusation manufactured by our own scheme. The lookup has to ask about the
// artifacts a repository actually publishes, which is these.
func ComputeWeightsDigestParts(modelRoot string, paths []string) (string, []string, error) {
	if len(paths) == 0 {
		return "", nil, fmt.Errorf("weights digest: no files to hash")
	}

	// Single-file fast path: the file's own sha256, byte-identical to
	// `sha256sum`. No domain tag.
	if len(paths) == 1 {
		sum, _, err := hashWeightsFile(filepath.Join(modelRoot, paths[0]))
		return sum, nil, err
	}

	sums := make([]string, 0, len(paths))
	for _, p := range paths {
		sum, _, err := hashWeightsFile(filepath.Join(modelRoot, p))
		if err != nil {
			return "", nil, err
		}
		sums = append(sums, sum)
	}
	// Two declared paths whose CONTENTS are identical fold to one entry, and
	// that is deliberate: they are the same bytes twice, and a set containing
	// them describes the same weights as one containing either. The arity check
	// is on paths, above, so this cannot fall through to a single-file digest.
	digest, err := foldWeightsDigests(sums)
	if err != nil {
		return "", nil, err
	}
	sort.Strings(sums)
	return digest, slices.Compact(sums), nil
}

// ComputeSplitWeightsDigest folds a SPLIT (multi-part) weight set's per-part
// content digests — as reported by the serving runtime — into one advisory
// "sha256:<hex>".
//
// IT IS THE SAME VALUE ComputeWeightsDigest produces for those same bytes
// declared as a file list, because both go through foldWeightsDigests. That
// equality is the entire reason this function exists as a thin wrapper rather
// than a scheme of its own: an operator serving a split GGUF through Kronk and
// one declaring its parts in `zs.models[].weights.files` are serving identical
// weights, and § 3c reads two distinct digests for one model as
// `weights_mismatch`. Anything that makes these two diverge re-opens that.
//
// Requires at least two DISTINCT parts. A runtime that lists one artifact twice
// has reported one part, and a one-part set is a single file, whose digest is
// its raw sha256 — folding it here instead would make two operators serving one
// file disagree because their runtimes described it differently. (The file-list
// caller counts PATHS instead: two paths with identical contents are two real
// artifacts.) A malformed part is likewise an error; callers degrade to
// WeightsReasonSplitWeights rather than minting a partial value.
func ComputeSplitWeightsDigest(parts []string) (string, error) {
	distinct := make(map[string]struct{}, len(parts))
	for _, p := range parts {
		distinct[strings.ToLower(strings.TrimSpace(p))] = struct{}{}
	}
	if len(distinct) < 2 {
		return "", fmt.Errorf("split weights digest: need at least 2 distinct parts, got %d", len(distinct))
	}
	return foldWeightsDigests(parts)
}

// Weights-unverifiable reason enums advertised on the deep ?expand=digest path
// (as weights_unverifiable_reason). Stable strings — clients may switch on them.
const (
	// WeightsReasonNoLocalWeights: a remote/HTTP provider (lmstudio, llamacpp,
	// openai_passthrough, vertexai) the node reaches over the wire, with no
	// operator-declared local file set or digest pin — the node has no bytes.
	WeightsReasonNoLocalWeights = "no_local_weights"
	// WeightsReasonImageModel: an image-route model; its identity is the image
	// backend/workflow, not a single weights repo (unverifiable for v1).
	WeightsReasonImageModel = "image_model"
	// WeightsReasonHashFailed: file-backed model whose digest computation hit an
	// I/O error (missing file, read failure) — degraded rather than failing boot.
	WeightsReasonHashFailed = "hash_failed"
	// WeightsReasonRuntimeUnverified: the serving runtime knows this model's
	// weights artifact but does not claim to have verified its digest against
	// the local file (never checked, or the file changed since it last did).
	// The digest is withheld rather than advertised, because an unverified one
	// is typically the runtime echoing the pointer it downloaded — it would
	// agree with the registry by construction, including on a node serving
	// something else entirely.
	WeightsReasonRuntimeUnverified = "runtime_unverified"
	// WeightsReasonSplitWeights: the runtime reports the model's weights as
	// several artifacts (a multi-part GGUF) and no composite could be minted
	// from them — fewer than two distinct parts, or a part whose digest is
	// malformed.
	//
	// NARROWER THAN IT WAS. A split set used to be unverifiable by definition,
	// which meant `runtime_attested` could not cover ANY model above
	// HuggingFace's 50GB per-file cap — i.e. every frontier-scale open-weight
	// model. The runtime reports one content digest PER PART, and content
	// digests are exactly what does not diverge between installs, so
	// ComputeSplitWeightsDigest folds them into a reproducible composite and
	// this reason is left for the cases where that genuinely cannot be done.
	WeightsReasonSplitWeights = "split_weights"
)

// Weights-registry-corroboration enums, advertised on the deep ?expand=digest
// path (as weights_registry_match) for a VERIFIABLE digest. ORTHOGONAL to the
// trust tier below: the tier says how the digest was produced, this says whether
// an independent registry publishes that exact content digest for the model's
// declared source repo. Stable strings — clients may switch on them. See
// inject.OperatorDetailsModel.WeightsRegistryMatch for the trust discussion.
const (
	// WeightsRegistryMatched: the digest IS among the artifacts the declared
	// source repo publishes.
	WeightsRegistryMatched = "matched"
	// WeightsRegistryMismatch: the repo's artifact list was read in full and
	// does not contain the digest. A flag for a human, NOT a fraud finding — a
	// locally requantized copy, or a repo that re-uploaded the file after the
	// operator pulled it, mismatches honestly.
	WeightsRegistryMismatch = "mismatch"
	// WeightsRegistryUnchecked: no conclusive lookup — no source pointer, HF
	// discovery disabled by the operator, a gated/missing repo, a network
	// failure, or a listing too large to rule the digest out.
	WeightsRegistryUnchecked = "unchecked"
)

// Weights-digest-trust tier enums, advertised on the deep ?expand=digest path
// (as weights_digest_trust) for a VERIFIABLE digest — they answer "how was this
// digest produced" rather than "is it verifiable" (that's Reason, above). Stable
// strings — clients may switch on them. See WeightsSource.Trust and
// inject.OperatorDetailsModel.WeightsDigestTrust for the full trust discussion.
//
// They are declared strongest-first and are meant to be RANKED, not merely
// distinguished. The gap between the ends is not a nuance: node_supervised and
// runtime_attested both mean a process hashed real local bytes and reported what
// it found, while operator_pinned means a human typed a string the node never
// checked against anything. A consumer that treats a pin as equivalent to a
// runtime attestation reduces the entire weights chain to a copy-paste, since
// the cheapest way to claim a model you do not serve is to paste its real digest
// off the public registry page. Rank them, and prefer the top of the list.
const (
	// WeightsTrustNodeSupervised: provider:local — the node itself is the
	// process supervisor and hashed the exact path it exec'd into the child
	// llama-server. No separate operator-declared file list to diverge from
	// what's actually loaded.
	WeightsTrustNodeSupervised = "node_supervised"
	// WeightsTrustRuntimeAttested: the SERVING RUNTIME reported the digest of
	// the artifact it loaded, and states it verified that digest against the
	// file on its own disk (Kronk's /kronk/models/integrity today). Weaker than
	// node_supervised — the node did not hash anything and is relaying a claim —
	// but stronger than operator_declared, because the claim comes from the
	// process actually serving the request rather than from a path an operator
	// typed, and it names the artifact that process really loaded.
	//
	// Note what it does NOT claim: a live re-hash. The runtime verified at some
	// earlier point and tracks file metadata to notice changes since, so this is
	// "the bytes matched when last checked", not "the bytes match right now".
	WeightsTrustRuntimeAttested = "runtime_attested"
	// WeightsTrustOperatorDeclared: the operator pointed weights.files at a
	// path; the node hashed real bytes there, but has no supervisory tie to
	// whatever process is actually serving requests.
	WeightsTrustOperatorDeclared = "operator_declared"
	// WeightsTrustOperatorPinned: weights.digest was pasted in verbatim, no
	// local hashing performed at all — the weakest tier.
	WeightsTrustOperatorPinned = "operator_pinned"
)

// WeightsSource is the provider-aware resolution of how a model's advisory
// weights digest is produced, computed once at config-resolve time and consumed
// by the startup background compute. It encodes the local-vs-remote decision
// so the server just acts on the verdict.
type WeightsSource struct {
	// Root + Files: the on-disk weight set to hash (Files resolved against Root,
	// or absolute). Empty Files ⇒ nothing to hash.
	Root  string
	Files []string
	// PinnedDigest: operator-precomputed "sha256:<hex>" advertised verbatim with
	// no I/O (the tier-3 / CVM-baked seam). When non-empty, Files is ignored.
	PinnedDigest string
	// Unverifiable: the node cannot produce a digest from local bytes (remote
	// provider or image model, with no operator opt-in). Reason explains which.
	Unverifiable bool
	Reason       string
	// Trust is the WeightsTrust* tier for a verifiable source (PinnedDigest set
	// or Files non-empty) — empty when Unverifiable (no digest ⇒ no trust tier
	// to report). See the WeightsTrust* consts above.
	Trust string
}

// WeightsSourceFor resolves how model's weights digest is produced, applying the
// local-vs-remote decision. Operator opt-in wins regardless of provider shape:
// an explicit digest pin is advertised verbatim, a declared file set is hashed.
// Otherwise image-route models and remote/HTTP providers are unverifiable, while
// provider:local falls back to the supervised GGUF at llm.local.models[].model_path.
// Pure/read-only — no I/O (the actual hashing happens later, in the startup
// background compute). Advisory: the result never gates routing/admission/settlement.
func (c *Config) WeightsSourceFor(model string) WeightsSource {
	decl, _ := c.Zs.WeightsFor(model)

	// Operator opt-in always wins — honored regardless of provider/image shape.
	// Both opt-in tiers are weaker than the provider:local fallback below: they
	// trust the operator's declaration, not the node's own process supervision.
	if decl.Digest != "" {
		return WeightsSource{PinnedDigest: decl.Digest, Trust: WeightsTrustOperatorPinned}
	}
	if len(decl.Files) > 0 {
		return WeightsSource{Root: decl.Root, Files: decl.Files, Trust: WeightsTrustOperatorDeclared}
	}

	// No declared weights → provider/shape-based default.
	// Image-route models have no single weights repo in v1.
	if c.Zs.IsImageModel(model) {
		return WeightsSource{Unverifiable: true, Reason: WeightsReasonImageModel}
	}
	// provider:local supervises a llama-server over a GGUF on disk — hash it.
	// This is the strongest tier: the node itself constructs the exec argv, so
	// there is no operator-declared file list that could diverge from what's
	// actually loaded.
	if c.LLM.Provider == "local" {
		if path, ok := c.LLM.Local.modelPath(model); ok && path != "" {
			return WeightsSource{Files: []string{path}, Trust: WeightsTrustNodeSupervised}
		}
	}
	// Remote/HTTP providers (lmstudio, llamacpp, openai_passthrough, vertexai)
	// expose no bytes to hash.
	return WeightsSource{Unverifiable: true, Reason: WeightsReasonNoLocalWeights}
}

// modelPath returns the on-disk GGUF path for the local model id, if declared.
func (c LocalLLMConfig) modelPath(id string) (string, bool) {
	for _, m := range c.Models {
		if m.ID == id {
			return m.ModelPath, true
		}
	}
	return "", false
}

// IsWellFormedDigest reports whether s is a "sha256:<64-lowercase-hex>" string —
// the shape ComputeWeightsDigest emits and the only accepted
// WeightsConfig.Digest pin format. Used at config-validation time to reject a
// typo'd precomputed pin (a malformed pin is operator error, unlike missing
// weight files which degrade to "unverifiable").
func IsWellFormedDigest(s string) bool {
	const prefix = "sha256:"
	hexPart, ok := strings.CutPrefix(s, prefix)
	if !ok || len(hexPart) != 64 {
		return false
	}
	for _, c := range hexPart {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// hashWeightsFile streams the file at path and returns its content digest
// ("sha256:<hex>") and byte size. Streaming via io.Copy keeps multi-GB
// safetensors shards off the heap.
func hashWeightsFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("weights digest: open %s: %w", path, err)
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("weights digest: read %s: %w", path, err)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}
