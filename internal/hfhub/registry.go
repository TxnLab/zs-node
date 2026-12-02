/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package hfhub

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Verdict is the answer to "does this repo publish this exact content digest".
// It is deliberately NOT a wire string: the enum advertised on
// ?expand=digest lives in internal/config (WeightsRegistry*), and the node maps
// these onto it. Keeping them separate stops a rename here from silently
// changing a published protocol value.
type Verdict int

const (
	// VerdictUnchecked — no conclusive lookup happened: discovery disabled, no
	// source ref, a gated/missing repo, a transport failure, a repo publishing
	// no large artifacts at all, or a listing truncated before the digest could
	// be ruled out. Never claim a mismatch on a partial view.
	VerdictUnchecked Verdict = iota
	// VerdictMatched — the digest is among the repo's published artifacts.
	VerdictMatched
	// VerdictMismatch — the repo's artifact list was read in full and does not
	// contain the digest.
	VerdictMismatch
)

// DefaultRevision is the revision assumed when a source pointer names none
// (`hf:org/model` with no `@rev`). Matches HuggingFace's own default branch.
const DefaultRevision = "main"

// maxTreeBytes caps ONE page of the file listing. Far larger than maxBytes (the
// model-info cap) because a tree page enumerates up to a thousand files.
const maxTreeBytes = 4 << 20

// maxTreePages bounds pagination. A repo with more files than this yields a
// partial view, which downgrades a non-match to VerdictUnchecked rather than
// producing a false mismatch — so the bound costs precision, never correctness.
const maxTreePages = 8

// treeTimeout bounds the WHOLE paginated walk, and is longer than DefaultTimeout
// (which bounds a single model-info fetch) because this may issue several
// sequential requests. It can afford to be: the only caller is the background
// startup weights pass, never a request path.
const treeTimeout = 15 * time.Second

// PublishedDigest reports whether ref (an "org/model" repo) publishes digest
// ("sha256:<hex>") as one of its artifacts at revision, and at what path when it
// does. The path is for operator diagnostics only.
//
// The comparison is CONTENT-ADDRESSED — the digest is looked up in the set of
// published artifact digests, and the filename is never part of the question.
// That is not an optimization, it is the whole correctness story: runtimes
// rename artifacts on download (a Kronk install serves HF's
// "Qwen3.6-35B-A3B-Q8_0.gguf" as "mtp-Qwen3.6-35B-A3B-Q8_0.gguf", and stores
// that repo's "mmproj-F16.gguf" under the weights file's own stem), so a
// name-keyed compare reports mismatch on entirely honest nodes.
//
// Fail-open by construction: every failure path returns VerdictUnchecked.
func (c *Client) PublishedDigest(ctx context.Context, ref, revision, digest string) (Verdict, string) {
	if c == nil || ref == "" || digest == "" {
		return VerdictUnchecked, ""
	}
	arts, ok := c.repoArtifacts(ctx, ref, revision)
	if !ok {
		return VerdictUnchecked, ""
	}
	if paths, found := arts.digests[strings.ToLower(strings.TrimSpace(digest))]; found {
		return VerdictMatched, paths[0]
	}
	if !arts.complete {
		// The digest is absent from the part of the listing we read, which is
		// not the same as absent from the repo.
		return VerdictUnchecked, ""
	}
	return VerdictMismatch, ""
}

// PublishedDigests is PublishedDigest for a multi-artifact weight set. It
// answers one question: is this set of files one model the repo publishes?
//
// Two rules, in order. Every digest must be published (ALL-OR-NOTHING: a set
// where two of three parts are published and the third is not describes weights
// this repo does not contain, and a majority verdict would corroborate a model
// nobody published). Then, for every file the repo names as a shard —
// <stem>-NNNNN-of-MMMMM — the WHOLE of that file's shard group must be in the
// set. Membership alone is not enough there: a repo carries several
// quantizations side by side (unsloth/DeepSeek-V3-GGUF publishes 64 artifacts
// across 7 quants), so parts drawn from two quants, or three shards of a
// nine-shard model, are each "published" and none of them is a model. The set
// may hold MORE than one complete group — a diffusers repo publishes its
// transformer and its text encoder as two shard sets and a node serving the
// pipeline declares both — which is why the rule is "each group held in full"
// and not "equal to one group".
//
// A partial group can only be a DECLARED subset, never a failed transfer: a
// truncated file fails its own per-artifact verification and never gets here.
//
// The group check keys on the REPOSITORY's names and never the caller's, so it
// does not reopen the local-rename problem that makes the digest comparison
// content-addressed. And it only ever fires on positive evidence: a file the
// repo does not name as a shard — a projection declared alongside the weights,
// a layout this package does not recognise — is exempt, and answers by
// membership alone. Tightening on a name we merely failed to parse would
// manufacture an accusation, which is the failure this whole package exists to
// avoid.
//
// Fail-open on a partial listing throughout: an absent digest, or a group whose
// published set may be truncated, is unchecked, never mismatch. So is a group
// whose published size disagrees with the arity its own names declare; see
// coversShardGroups.
//
// It returns no path, deliberately. PublishedDigest's path exists so a reader
// can deep-link to the artifact page that prints the very digest being claimed;
// no page prints a composite, and naming one arbitrary part would hand the
// reader a receipt for a different value than the one advertised.
func (c *Client) PublishedDigests(ctx context.Context, ref, revision string, digests []string) Verdict {
	if c == nil || ref == "" || len(digests) == 0 {
		return VerdictUnchecked
	}
	arts, ok := c.repoArtifacts(ctx, ref, revision)
	if !ok {
		return VerdictUnchecked
	}
	asked := make(map[string]struct{}, len(digests))
	for _, d := range digests {
		d = strings.ToLower(strings.TrimSpace(d))
		if _, found := arts.digests[d]; !found {
			if !arts.complete {
				return VerdictUnchecked
			}
			return VerdictMismatch
		}
		asked[d] = struct{}{}
	}
	return arts.coversShardGroups(asked)
}

// coversShardGroups is the second rule of PublishedDigests: every digest in
// asked is already known to be published, and this decides whether asked holds
// each shard-named digest's group in full. A digest can sit in more than one
// group when the repo publishes the same bytes at two paths, so every group it
// belongs to is tried, and it is covered if ANY of them is a subset of asked.
//
// A group whose published size disagrees with the arity its own names declare
// is not a group this package understands, and it neither covers nor accuses.
// It cannot cover: a repo that still lists two of a nine-shard model publishes
// a two-file group that any caller holding both would hold "in full", and the
// verdict would corroborate a fragment. And once it is set aside, the digest
// it named is uncovered, so a complete listing would resolve to mismatch — an
// accusation aimed at a caller holding every file the repo has left after a
// deletion. So meeting one costs the whole call its ability to answer
// mismatch: an uncovered digest then degrades to unchecked, the same rule a
// truncated listing follows, for the same reason.
//
// The decision is made after the loop, not inside it, because asked is a map:
// an early return would make the verdict depend on whether the uncovered
// digest or the unevaluable group was visited first.
func (a repoArtifacts) coversShardGroups(asked map[string]struct{}) Verdict {
	uncovered, unevaluable := false, false
	for d := range asked {
		shaped, covered := false, false
		for _, p := range a.digests[d] {
			g, ok := parseShard(p)
			if !ok {
				continue
			}
			shaped = true
			if total, err := strconv.Atoi(g.total); err != nil || len(a.shards[g]) != total {
				unevaluable = true
				continue
			}
			if isSubset(a.shards[g], asked) {
				covered = true
			}
		}
		// A digest the repo does not call a shard is exempt: the repo has told
		// us nothing about its grouping, and membership is the whole answer.
		if shaped && !covered {
			uncovered = true
		}
	}
	switch {
	case !uncovered:
		return VerdictMatched
	case !a.complete || unevaluable:
		return VerdictUnchecked
	default:
		return VerdictMismatch
	}
}

// isSubset reports whether every key of sub is a key of super.
func isSubset(sub, super map[string]struct{}) bool {
	for k := range sub {
		if _, ok := super[k]; !ok {
			return false
		}
	}
	return true
}

// repoArtifacts returns the cached-or-fetched published artifact set for
// ref@revision. ok=false means "no usable view" — see fetchRepoArtifacts.
func (c *Client) repoArtifacts(ctx context.Context, ref, revision string) (repoArtifacts, bool) {
	if revision == "" {
		revision = DefaultRevision
	}
	key := ref + "@" + revision

	c.treeMu.RLock()
	cached, hit := c.treeCache[key]
	c.treeMu.RUnlock()
	if hit {
		if cached == nil {
			return repoArtifacts{}, false
		}
		return *cached, true
	}

	arts, cacheable := c.fetchRepoArtifacts(ctx, ref, revision)
	usable := len(arts.digests) > 0
	if cacheable {
		// Memoize permanent outcomes only — a 404/410 (or a repo publishing
		// nothing large) caches as a nil entry so it isn't re-fetched, while a
		// timeout / 429 / 5xx / gated 401-403 stays uncached for a later retry.
		// Mirrors lookup's policy for model-info.
		var stored *repoArtifacts
		if usable {
			a := arts
			stored = &a
		}
		c.treeMu.Lock()
		c.treeCache[key] = stored
		c.treeMu.Unlock()
	}
	return arts, usable
}

// repoArtifacts is one repo revision's published content digests.
type repoArtifacts struct {
	// digests maps "sha256:<hex>" → every repo-relative path publishing it, in
	// listing order. Plural because a repo may publish identical bytes at two
	// paths, and a set check that pinned the first path seen could file that
	// artifact under the wrong group and accuse an honest node.
	digests map[string][]string
	// shards maps each multi-part group the repo names → the digests in it.
	shards map[shardGroup]map[string]struct{}
	// complete is false when pagination was cut short at maxTreePages, i.e. the
	// absence of a digest proves nothing.
	complete bool
}

// shardGroup identifies one multi-part artifact set inside a repository by the
// name both llama.cpp's gguf-split and safetensors sharding emit:
// <dir>/<stem>-NNNNN-of-MMMMM.<ext>. It is the ONLY notion of "these files are
// one model" a registry offers — a repo routinely carries several
// quantizations side by side, each its own group, and nothing else in the
// listing says which artifacts belong together.
type shardGroup struct {
	dir, stem string
	total     string
}

// shardName is deliberately strict about the five-digit zero-padded form both
// tools produce. Anything looser is not a shard as far as this package is
// concerned and falls back to per-artifact membership, because the cost of a
// false parse is an accusation and the cost of a missed one is today's answer.
var shardName = regexp.MustCompile(`^(.+)-\d{5}-of-(\d{5})\.(?:gguf|safetensors)$`)

// parseShard reports the group a repo-relative path belongs to, or ok=false
// when the name is not shard-shaped.
func parseShard(p string) (g shardGroup, ok bool) {
	m := shardName.FindStringSubmatch(path.Base(p))
	if m == nil {
		return shardGroup{}, false
	}
	return shardGroup{dir: path.Dir(p), stem: m[1], total: m[2]}, true
}

// fetchRepoArtifacts walks the repo file listing and collects the content
// digests of its large (LFS-tracked) artifacts. cacheable reports whether the
// outcome is permanent enough to memoize.
//
// Only LFS entries contribute. A plain git entry's `oid` is a git blob hash —
// sha1 over a prefixed, differently-framed input — so treating it as a content
// digest would compare two unrelated primitives and report mismatch forever.
// Model weights are always LFS-tracked, so nothing of interest is lost.
//
// A repo whose listing carries no LFS entries at all yields an empty set, which
// the caller reads as "no usable view" rather than "nothing matches": there is
// no artifact set to be absent from.
func (c *Client) fetchRepoArtifacts(ctx context.Context, ref, revision string) (repoArtifacts, bool) {
	ctx, cancel := context.WithTimeout(ctx, treeTimeout)
	defer cancel()

	next := c.baseURL + "/api/models/" + ref + "/tree/" + url.PathEscape(revision) + "?recursive=1"
	out := repoArtifacts{
		digests: make(map[string][]string),
		shards:  make(map[shardGroup]map[string]struct{}),
	}

	for range maxTreePages {
		entries, link, status, err := c.fetchTreePage(ctx, next)
		if err != nil {
			// Transport / read failure, or a non-2xx. A 404/410 is permanent
			// (repo gone) but still not a verdict about the digest: HF answers
			// 404 for a repo you merely cannot see, so a private or gated repo
			// is indistinguishable from a deleted one and neither may be read
			// as "this operator's weights aren't in it".
			cacheable := status == http.StatusNotFound || status == http.StatusGone
			return repoArtifacts{}, cacheable
		}
		for _, e := range entries {
			if e.Type != "file" || e.LFS == nil {
				continue
			}
			oid := strings.ToLower(strings.TrimSpace(e.LFS.OID))
			if len(oid) != 64 {
				continue
			}
			// Normalize to the "sha256:<hex>" shape the node's own digests use,
			// so the two are comparable without either side re-deriving it.
			// HF's lfs.oid is the raw sha256 of the file content — the same
			// primitive config.ComputeWeightsDigest emits for a single file.
			key := "sha256:" + oid
			out.digests[key] = append(out.digests[key], e.Path)
			if g, ok := parseShard(e.Path); ok {
				if out.shards[g] == nil {
					out.shards[g] = make(map[string]struct{})
				}
				out.shards[g][key] = struct{}{}
			}
		}
		if link == "" {
			out.complete = true
			return out, true
		}
		if !strings.HasPrefix(link, c.baseURL+"/") {
			// A next-page link pointing off our own origin is refused, and the
			// listing stays INCOMPLETE — marking it complete here would turn a
			// walk we abandoned into a "the repo doesn't publish this digest"
			// verdict. Pagination follows a URL the server chose, so without the
			// origin check a hostile or compromised response could walk the node
			// onto an arbitrary host under the node's own timeout.
			return out, true
		}
		next = link
	}
	// Ran out of pages: a partial but real view. Cacheable — re-walking would
	// truncate at the same place.
	return out, true
}

// hfTreeEntry is the subset of one file-listing entry we read.
type hfTreeEntry struct {
	Type string `json:"type"` // "file" | "directory"
	Path string `json:"path"`
	LFS  *struct {
		OID string `json:"oid"` // raw sha256 hex of the file content
	} `json:"lfs"`
}

// fetchTreePage GETs one page of the listing and returns its entries plus the
// absolute URL of the next page (empty when this is the last one). status is 0
// when no response was received.
func (c *Client) fetchTreePage(ctx context.Context, pageURL string) ([]hfTreeEntry, string, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", resp.StatusCode, errUnexpectedStatus
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxTreeBytes))
	if err != nil {
		return nil, "", resp.StatusCode, err
	}
	var entries []hfTreeEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, "", resp.StatusCode, err
	}
	return entries, nextPageURL(resp.Header.Get("Link")), resp.StatusCode, nil
}

// nextPageURL extracts the `rel="next"` target from a Link header, or "" when
// there is none. It does NOT decide whether the target is safe to follow — the
// caller enforces same-origin, because refusing a link and reaching the end of
// the listing mean different things about completeness.
func nextPageURL(header string) string {
	for part := range strings.SplitSeq(header, ",") {
		seg := strings.Split(strings.TrimSpace(part), ";")
		if len(seg) < 2 {
			continue
		}
		isNext := false
		for _, param := range seg[1:] {
			p := strings.TrimSpace(param)
			if p == `rel="next"` || p == "rel=next" {
				isNext = true
				break
			}
		}
		if !isNext {
			continue
		}
		raw := strings.TrimSpace(seg[0])
		raw = strings.TrimPrefix(raw, "<")
		raw = strings.TrimSuffix(raw, ">")
		u, err := url.Parse(raw)
		if err != nil {
			return ""
		}
		return u.String()
	}
	return ""
}

// errUnexpectedStatus marks a non-200 page fetch. The caller keys its decisions
// on the status returned alongside it; this only exists so the error is non-nil.
var errUnexpectedStatus = errors.New("huggingface: unexpected status")
