/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package hfhub

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
)

const (
	weightsOID = "c1283d8b80c3e38b2735ddbc9766d3b3126f44d6c484be419d4e101d09a76131"
	mmprojOID  = "71f3cbc1f7cc0f30d09d41cfa924c0060827ebc33bf15ace7e86661e856f0160"
)

func lfsEntry(path, oid string) string {
	return fmt.Sprintf(`{"type":"file","oid":"deadbeef","size":10,"lfs":{"oid":%q,"size":10},"path":%q}`, oid, path)
}

// treeServer serves one repo listing and counts requests, so cache behavior is
// observable.
type treeServer struct {
	*httptest.Server
	hits atomic.Int32
}

func newTreeServer(t *testing.T, status int, entries string) *treeServer {
	t.Helper()
	ts := &treeServer{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		ts.hits.Add(1)
		if status != http.StatusOK {
			w.WriteHeader(status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + entries + "]"))
	})
	ts.Server = httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return ts
}

// The load-bearing case, taken from live data: the repo publishes the weights as
// "Qwen3.6-35B-A3B-Q8_0.gguf" and the projection as "mmproj-F16.gguf", while the
// runtime serving them stored both under different local names. Matching is by
// CONTENT, so both resolve; a filename-keyed compare would report mismatch on a
// completely honest node.
func TestPublishedDigest_MatchesAcrossRenamedArtifacts(t *testing.T) {
	srv := newTreeServer(t, http.StatusOK, strings.Join([]string{
		lfsEntry("Qwen3.6-35B-A3B-Q8_0.gguf", weightsOID),
		lfsEntry("mmproj-F16.gguf", mmprojOID),
	}, ","))
	c := New(srv.URL, nil)

	for _, tc := range []struct{ digest, wantPath string }{
		{"sha256:" + weightsOID, "Qwen3.6-35B-A3B-Q8_0.gguf"},
		{"sha256:" + mmprojOID, "mmproj-F16.gguf"},
	} {
		verdict, path := c.PublishedDigest(t.Context(), "unsloth/repo", "main", tc.digest)
		if verdict != VerdictMatched {
			t.Errorf("%s: verdict = %v, want matched", tc.digest, verdict)
		}
		if path != tc.wantPath {
			t.Errorf("%s: published as %q, want %q", tc.digest, path, tc.wantPath)
		}
	}
	// Both lookups shared one fetch — the repo listing is cached per repo@rev.
	if got := srv.hits.Load(); got != 1 {
		t.Errorf("fetched the listing %d times, want 1 (cached)", got)
	}
}

func TestPublishedDigest_MismatchOnCompleteListing(t *testing.T) {
	srv := newTreeServer(t, http.StatusOK, lfsEntry("other.gguf", mmprojOID))
	verdict, _ := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID)
	if verdict != VerdictMismatch {
		t.Fatalf("verdict = %v, want mismatch — the listing was read in full and lacks the digest", verdict)
	}
}

// A plain git entry's oid is a sha1 blob hash over differently-framed input, so
// it must never be treated as a content digest. A repo of only such entries
// therefore offers no artifact set to be absent from, and yields unchecked
// rather than a mismatch against every peer.
func TestPublishedDigest_NonLFSEntriesAreNotDigests(t *testing.T) {
	srv := newTreeServer(t, http.StatusOK,
		fmt.Sprintf(`{"type":"file","oid":%q,"size":10,"path":"README.md"}`, weightsOID))
	verdict, _ := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID)
	if verdict != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked; a git blob oid must not match a content digest", verdict)
	}
}

func TestPublishedDigest_FollowsPagination(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Query().Get("cursor") == "" {
			w.Header().Set("Link", `<`+srv.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
			_, _ = w.Write([]byte("[" + lfsEntry("page1.gguf", mmprojOID) + "]"))
			return
		}
		_, _ = w.Write([]byte("[" + lfsEntry("page2.gguf", weightsOID) + "]"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	verdict, path := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID)
	if verdict != VerdictMatched {
		t.Fatalf("verdict = %v, want matched — the digest is on page 2", verdict)
	}
	if path != "page2.gguf" {
		t.Errorf("published as %q, want page2.gguf", path)
	}
}

// A listing longer than maxTreePages leaves a partial view, and a digest missing
// from a partial view is NOT a mismatch.
func TestPublishedDigest_TruncatedListingIsUnchecked(t *testing.T) {
	var srv *httptest.Server
	var pages atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		n := pages.Add(1)
		w.Header().Set("Content-Type", "application/json")
		// Always advertise another page: the walk can only end at the bound.
		w.Header().Set("Link", `<`+srv.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
		_, _ = w.Write([]byte("[" + lfsEntry(fmt.Sprintf("p%d.gguf", n), mmprojOID) + "]"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	verdict, _ := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID)
	if verdict != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked on a truncated listing", verdict)
	}
	if got := pages.Load(); got != maxTreePages {
		t.Errorf("walked %d pages, want the bound %d", got, maxTreePages)
	}
}

// A next-page link off our own origin is refused AND leaves the listing
// incomplete — following it would let a hostile response steer the node's
// fetches, but silently treating the truncated walk as complete would convert
// that refusal into a mismatch verdict against an honest operator.
func TestPublishedDigest_CrossOriginNextPageRefusedAndNotComplete(t *testing.T) {
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("followed a cross-origin next-page link")
		w.WriteHeader(http.StatusOK)
	}))
	defer elsewhere.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `<`+elsewhere.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
		_, _ = w.Write([]byte("[" + lfsEntry("p1.gguf", mmprojOID) + "]"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	verdict, _ := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID)
	if verdict != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked: the walk stopped early, so absence proves nothing", verdict)
	}
}

func TestPublishedDigest_UnreadableRepoIsUnchecked(t *testing.T) {
	tests := []struct {
		name        string
		status      int
		wantFetches int32
	}{
		// 404 is permanent — but HF answers 404 for a repo you merely cannot
		// see, so a private/gated repo is indistinguishable from a deleted one
		// and neither may be read as "the weights aren't in it".
		{name: "missing or invisible repo is cached", status: http.StatusNotFound, wantFetches: 1},
		// Gated / rate-limited / broken: transient, so a later pass retries.
		{name: "gated repo is retried", status: http.StatusUnauthorized, wantFetches: 2},
		{name: "rate limited is retried", status: http.StatusTooManyRequests, wantFetches: 2},
		{name: "server error is retried", status: http.StatusBadGateway, wantFetches: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTreeServer(t, tc.status, "")
			c := New(srv.URL, nil)
			for range 2 {
				if verdict, _ := c.PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID); verdict != VerdictUnchecked {
					t.Fatalf("verdict = %v, want unchecked for HTTP %d", verdict, tc.status)
				}
			}
			if got := srv.hits.Load(); got != tc.wantFetches {
				t.Errorf("fetched %d times across two lookups, want %d", got, tc.wantFetches)
			}
		})
	}
}

func TestPublishedDigest_NoLookupWithoutInputs(t *testing.T) {
	srv := newTreeServer(t, http.StatusOK, lfsEntry("m.gguf", weightsOID))
	c := New(srv.URL, nil)
	for _, tc := range []struct{ name, ref, digest string }{
		{"no repo", "", "sha256:" + weightsOID},
		{"no digest", "org/repo", ""},
	} {
		if verdict, _ := c.PublishedDigest(t.Context(), tc.ref, "main", tc.digest); verdict != VerdictUnchecked {
			t.Errorf("%s: verdict = %v, want unchecked", tc.name, verdict)
		}
	}
	// A nil client is the discovery-disabled case and must not panic.
	var nilClient *Client
	if verdict, _ := nilClient.PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+weightsOID); verdict != VerdictUnchecked {
		t.Errorf("nil client: verdict = %v, want unchecked", verdict)
	}
	if got := srv.hits.Load(); got != 0 {
		t.Errorf("made %d fetches, want none", got)
	}
}

// The revision is part of the cache key and of the request path: two revisions
// of one repo are two different listings.
func TestPublishedDigest_RevisionIsPartOfTheLookup(t *testing.T) {
	var seen atomic.Value
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, r *http.Request) {
		seen.Store(r.PathValue("rev"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("[" + lfsEntry("m.gguf", weightsOID) + "]"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := New(srv.URL, nil)
	if verdict, _ := c.PublishedDigest(t.Context(), "org/repo", "abc123", "sha256:"+weightsOID); verdict != VerdictMatched {
		t.Fatalf("verdict = %v, want matched", verdict)
	}
	if got := seen.Load(); got != "abc123" {
		t.Errorf("requested revision %v, want the pinned abc123", got)
	}
}

func TestNextPageURL(t *testing.T) {
	tests := []struct {
		header string
		want   string
	}{
		{"", ""},
		{`<https://h/next>; rel="next"`, "https://h/next"},
		{`<https://h/prev>; rel="prev"`, ""},
		{`<https://h/prev>; rel="prev", <https://h/next>; rel="next"`, "https://h/next"},
		{`<https://h/next>; rel=next`, "https://h/next"},
		{"malformed", ""},
	}
	for _, tc := range tests {
		if got := nextPageURL(tc.header); got != tc.want {
			t.Errorf("nextPageURL(%q) = %q, want %q", tc.header, got, tc.want)
		}
	}
}

// partOIDs are three distinct part hashes for a multi-part GGUF.
var partOIDs = []string{
	strings.Repeat("11", 32),
	strings.Repeat("22", 32),
	strings.Repeat("33", 32),
}

func partDigests(oids ...string) []string {
	out := make([]string, 0, len(oids))
	for _, o := range oids {
		out = append(out, "sha256:"+o)
	}
	return out
}

// PublishedDigests is ALL-OR-NOTHING, which is why it is not a loop over
// PublishedDigest at the call site. A set where some parts are published and
// one is not describes weights this repo does not contain, so a majority
// answering "matched" would corroborate a model nobody published.
func TestPublishedDigests_AllOrNothing(t *testing.T) {
	entries := []string{
		// Renamed on upload relative to what the runtime stores locally — the
		// compare is content-addressed here exactly as it is for one file.
		lfsEntry("model-00001-of-00003.gguf", partOIDs[0]),
		lfsEntry("model-00002-of-00003.gguf", partOIDs[1]),
		lfsEntry("model-00003-of-00003.gguf", partOIDs[2]),
	}
	tests := []struct {
		name    string
		serve   []string
		ask     []string
		want    Verdict
		wantMsg string
	}{
		{
			name:  "every part published",
			serve: entries,
			ask:   partDigests(partOIDs...),
			want:  VerdictMatched,
		},
		{
			name:  "one part absent from a complete listing",
			serve: entries[:2],
			ask:   partDigests(partOIDs...),
			want:  VerdictMismatch,
		},
		{
			name:  "no part published",
			serve: []string{lfsEntry("other.gguf", weightsOID)},
			ask:   partDigests(partOIDs...),
			want:  VerdictMismatch,
		},
		{
			// Not a verdict about anything — the caller must never treat an
			// empty ask as corroboration.
			name:  "nothing asked",
			serve: entries,
			ask:   nil,
			want:  VerdictUnchecked,
		},
		{
			// Two of three shards are published, and they are not a model.
			name:  "a published subset of one shard group is a mismatch",
			serve: entries,
			ask:   partDigests(partOIDs[0], partOIDs[2]),
			want:  VerdictMismatch,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTreeServer(t, http.StatusOK, strings.Join(tc.serve, ","))
			got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", tc.ask)
			if got != tc.want {
				t.Errorf("verdict = %v, want %v", got, tc.want)
			}
		})
	}
}

// Membership is not identity. A repo publishes several quantizations side by
// side (unsloth/DeepSeek-V3-GGUF: 64 artifacts, 7 quants), so a set whose every
// part is "published" can still be parts of two different models, or a fragment
// of one. When the repo itself names a file as a shard, the set must hold that
// file's whole group; when it doesn't, there is no grouping evidence and
// membership is the whole answer. The layout below is the live DeepSeek one,
// reduced.
func TestPublishedDigests_ShardGroupsHeldInFull(t *testing.T) {
	q2 := []string{strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("cc", 32)}
	repo := []string{
		lfsEntry("DeepSeek-V3-Q4_K_M/DeepSeek-V3-Q4_K_M-00001-of-00003.gguf", partOIDs[0]),
		lfsEntry("DeepSeek-V3-Q4_K_M/DeepSeek-V3-Q4_K_M-00002-of-00003.gguf", partOIDs[1]),
		lfsEntry("DeepSeek-V3-Q4_K_M/DeepSeek-V3-Q4_K_M-00003-of-00003.gguf", partOIDs[2]),
		lfsEntry("DeepSeek-V3-Q2_K/DeepSeek-V3-Q2_K-00001-of-00002.gguf", q2[0]),
		lfsEntry("DeepSeek-V3-Q2_K/DeepSeek-V3-Q2_K-00002-of-00002.gguf", q2[1]),
		lfsEntry("mmproj-F16.gguf", mmprojOID),
		lfsEntry("DeepSeek-V3-Q8_0.gguf", weightsOID),
	}
	tests := []struct {
		name  string
		serve []string
		ask   []string
		want  Verdict
	}{
		{
			name:  "one complete quant",
			serve: repo,
			ask:   partDigests(partOIDs...),
			want:  VerdictMatched,
		},
		{
			// Every part is published. None of this is a model.
			name:  "parts drawn from two quants",
			serve: repo,
			ask:   partDigests(partOIDs[0], partOIDs[1], q2[0]),
			want:  VerdictMismatch,
		},
		{
			name:  "one complete quant plus a shard of another",
			serve: repo,
			ask:   partDigests(partOIDs[0], partOIDs[1], partOIDs[2], q2[0]),
			want:  VerdictMismatch,
		},
		{
			// A declared weights.files of [weights, projection]: the repo names
			// neither as a shard, so it has said nothing about grouping.
			name:  "files the repo does not call shards fall back to membership",
			serve: repo,
			ask:   partDigests(weightsOID, mmprojOID),
			want:  VerdictMatched,
		},
		{
			// The whole group plus a companion the repo does not group: the
			// companion is exempt, the group is held in full.
			name:  "a whole group plus an ungrouped companion",
			serve: repo,
			ask:   partDigests(partOIDs[0], partOIDs[1], partOIDs[2], mmprojOID),
			want:  VerdictMatched,
		},
		{
			// An exempt companion does not exempt the shards beside it: two
			// of three plus the projection is still a fragment.
			name:  "a partial group plus an ungrouped companion",
			serve: repo,
			ask:   partDigests(partOIDs[0], partOIDs[1], mmprojOID),
			want:  VerdictMismatch,
		},
		{
			// A diffusers repo publishes its transformer and its text encoder
			// as two shard sets, and a node serving the pipeline declares both.
			// Two whole groups are two models the repo publishes, not a mix.
			name:  "two whole groups",
			serve: repo,
			ask:   partDigests(partOIDs[0], partOIDs[1], partOIDs[2], q2[0], q2[1]),
			want:  VerdictMatched,
		},
		{
			// The same bytes at two paths put the digest in two groups, and
			// the OTHER group is listed first and is itself whole. The digest
			// is covered through whichever group the set holds, so every path
			// has to be consulted, not the first one seen.
			name: "a digest published at two paths is covered through either group",
			serve: append([]string{
				lfsEntry("other/DeepSeek-V3-Q4_K_M-00001-of-00002.gguf", partOIDs[0]),
				lfsEntry("other/DeepSeek-V3-Q4_K_M-00002-of-00002.gguf", q2[2]),
			}, repo...),
			ask:  partDigests(partOIDs...),
			want: VerdictMatched,
		},
		{
			// Same stem and count at the root is a DIFFERENT group from the
			// one in the directory, so a mix across them is two models. The
			// root group is published COMPLETE (all three of its declared
			// shards) so the verdict turns on the directory split rather than
			// on the arity guard, which would answer unchecked for a short one.
			name: "same stem in two directories is two groups",
			serve: append(slices.Clone(repo),
				lfsEntry("DeepSeek-V3-Q4_K_M-00001-of-00003.gguf", q2[0]),
				lfsEntry("DeepSeek-V3-Q4_K_M-00002-of-00003.gguf", q2[1]),
				lfsEntry("DeepSeek-V3-Q4_K_M-00003-of-00003.gguf", q2[2]),
			),
			ask:  partDigests(partOIDs[0], q2[1]),
			want: VerdictMismatch,
		},
		{
			// Two stems in one directory, same count — the bartowski layout —
			// are two groups, and one of them whole is a match. Grouping on
			// (dir, total) alone would merge them into a four-file group that
			// claims to be two, and answer unchecked.
			name: "two stems in one directory are two groups",
			serve: []string{
				lfsEntry("Model-Q4_K_M-00001-of-00002.gguf", partOIDs[0]),
				lfsEntry("Model-Q4_K_M-00002-of-00002.gguf", partOIDs[1]),
				lfsEntry("Model-Q6_K-00001-of-00002.gguf", q2[0]),
				lfsEntry("Model-Q6_K-00002-of-00002.gguf", q2[1]),
			},
			ask:  partDigests(partOIDs[0], partOIDs[1]),
			want: VerdictMatched,
		},
		{
			// Not the five-digit form either tool emits, so not a shard as
			// far as this package is concerned: a subset of it is membership.
			name: "a loosely shard-like name is not parsed as one",
			serve: []string{
				lfsEntry("model-1-of-3.gguf", partOIDs[0]),
				lfsEntry("model-2-of-3.gguf", partOIDs[1]),
				lfsEntry("model-3-of-3.gguf", partOIDs[2]),
			},
			ask:  partDigests(partOIDs[0], partOIDs[2]),
			want: VerdictMatched,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTreeServer(t, http.StatusOK, strings.Join(tc.serve, ","))
			got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", tc.ask)
			if got != tc.want {
				t.Errorf("verdict = %v, want %v", got, tc.want)
			}
		})
	}
}

// A shard group whose published set may continue past the pagination bound
// cannot be compared: the caller's set differing from the part we read is not
// evidence of anything.
func TestPublishedDigests_TruncatedGroupIsUnchecked(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `<`+srv.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
		// Both asked parts are visible and published; the group has more
		// shards somewhere past the bound, so its set is not this one.
		_, _ = w.Write([]byte("[" + strings.Join([]string{
			lfsEntry("model-00001-of-00003.gguf", partOIDs[0]),
			lfsEntry("model-00002-of-00003.gguf", partOIDs[1]),
		}, ",") + "]"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", partDigests(partOIDs[0]))
	if got != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked: the group's published set was cut off", got)
	}
}

// A truncated listing downgrades a missing part to unchecked, never mismatch —
// the same fail-open rule PublishedDigest follows, applied to the WEAKEST part.
// Without it a large repo would produce a false accusation against an operator
// whose parts are all present past the pagination bound.
func TestPublishedDigests_TruncatedListingIsUnchecked(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `<`+srv.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
		// Part 1 is visible; the other two are somewhere past the bound.
		_, _ = w.Write([]byte("[" + lfsEntry("model-00001-of-00003.gguf", partOIDs[0]) + "]"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", partDigests(partOIDs...))
	if got != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked: absence from a view we truncated proves nothing", got)
	}
}

// A group that publishes fewer files than its own names declare is not a group
// this package understands, and the two wrong answers sit on opposite sides of
// it. Set equality against such a group would corroborate a FRAGMENT — three
// shards of a nine-shard model are each published and equal the three the repo
// still lists — so the group cannot be a candidate. But once it is dropped,
// nothing matches, and a complete listing would otherwise resolve to mismatch:
// an accusation aimed at a caller holding every file the repo has left. Both
// directions are pinned here; the guard is only correct if it produces neither.
func TestPublishedDigests_GroupArityDisagreesIsUnchecked(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// A COMPLETE listing (no Link header): these two files are all the repo
		// publishes, and their own names claim to be two of nine.
		_, _ = w.Write([]byte("[" + strings.Join([]string{
			lfsEntry("model-00001-of-00009.gguf", partOIDs[0]),
			lfsEntry("model-00002-of-00009.gguf", partOIDs[1]),
		}, ",") + "]"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main",
		partDigests(partOIDs[0], partOIDs[1]))
	if got != VerdictUnchecked {
		t.Fatalf("verdict = %v, want unchecked: a group disagreeing with its own declared arity "+
			"can neither corroborate nor accuse", got)
	}
}

// A set of ONE reaches the plural function when an operator declares two paths
// with identical contents (ComputeWeightsDigestParts compacts them), and it is
// judged by the same rule as any other set. De-duplication changed nothing
// about what was declared: one shard of three written twice is still one shard
// of three, a fragment; while a repo that splits a model into a single
// -00001-of-00001 file publishes a group the singleton holds in full.
func TestPublishedDigests_SingleDigest(t *testing.T) {
	tests := []struct {
		name  string
		serve []string
		want  Verdict
	}{
		{
			name: "one shard of a three-shard group is a fragment",
			serve: []string{
				lfsEntry("model-00001-of-00003.gguf", partOIDs[0]),
				lfsEntry("model-00002-of-00003.gguf", partOIDs[1]),
				lfsEntry("model-00003-of-00003.gguf", partOIDs[2]),
			},
			want: VerdictMismatch,
		},
		{
			name:  "a one-shard group is held in full",
			serve: []string{lfsEntry("model-00001-of-00001.safetensors", partOIDs[0])},
			want:  VerdictMatched,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := newTreeServer(t, http.StatusOK, strings.Join(tc.serve, ","))
			got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", partDigests(partOIDs[0]))
			if got != tc.want {
				t.Errorf("verdict = %v, want %v", got, tc.want)
			}
		})
	}
}

// Truncation is not a blanket unchecked: a group whose declared arity matches
// what the pages we did read publish has been seen whole, and a set holding it
// is positive evidence regardless of what lies past the bound.
func TestPublishedDigests_TruncatedListingStillMatchesAGroupSeenWhole(t *testing.T) {
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Link", `<`+srv.URL+`/api/models/org/repo/tree/main?cursor=x>; rel="next"`)
		_, _ = w.Write([]byte("[" + strings.Join([]string{
			lfsEntry("model-00001-of-00002.gguf", partOIDs[0]),
			lfsEntry("model-00002-of-00002.gguf", partOIDs[1]),
		}, ",") + "]"))
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	got := New(srv.URL, nil).PublishedDigests(t.Context(), "org/repo", "main", partDigests(partOIDs[0], partOIDs[1]))
	if got != VerdictMatched {
		t.Fatalf("verdict = %v, want matched: both shards of a two-shard group were read", got)
	}
}

// parseShard recognises exactly the form llama.cpp's gguf-split and
// safetensors emit, keyed on the repository's own path. Anything looser would
// group files the repo never grouped, and a wrong grouping is an accusation.
func TestParseShard(t *testing.T) {
	tests := []struct {
		path string
		want shardGroup
		ok   bool
	}{
		{"Q4/model-00001-of-00003.gguf", shardGroup{dir: "Q4", stem: "model", total: "00003"}, true},
		{"model-00001-of-00003.safetensors", shardGroup{dir: ".", stem: "model", total: "00003"}, true},
		{"a/b/best-of-n-00002-of-00002.gguf", shardGroup{dir: "a/b", stem: "best-of-n", total: "00002"}, true},
		{"model-1-of-3.gguf", shardGroup{}, false},
		{"model-000001-of-000003.gguf", shardGroup{}, false},
		{"model-00001-of-00003.GGUF", shardGroup{}, false},
		{"model-00001-of-00003.gguf.part", shardGroup{}, false},
		{"-00001-of-00003.gguf", shardGroup{}, false},
		{"model.gguf", shardGroup{}, false},
	}
	for _, tc := range tests {
		got, ok := parseShard(tc.path)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseShard(%q) = %+v, %v; want %+v, %v", tc.path, got, ok, tc.want, tc.ok)
		}
	}
}

// PublishedDigest advertises paths[0], and the struct comment makes "in listing
// order" load-bearing: the path is the deep link a reader follows to check the
// digest for themselves. Every other duplicate-path test calls the plural
// function, which returns no path at all — so without this, reversing the
// ordering changes what operators advertise and leaves the suite green.
func TestPublishedDigest_AdvertisesTheFirstPathInListingOrder(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/models/{org}/{repo}/tree/{rev}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// The same bytes published twice: HuggingFace lists the canonical path
		// first, and that is the one a reader should be sent to.
		_, _ = w.Write([]byte("[" + strings.Join([]string{
			lfsEntry("model.gguf", partOIDs[0]),
			lfsEntry("mirror/model.gguf", partOIDs[0]),
		}, ",") + "]"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	got, path := New(srv.URL, nil).PublishedDigest(t.Context(), "org/repo", "main", "sha256:"+partOIDs[0])
	if got != VerdictMatched {
		t.Fatalf("verdict = %v, want matched", got)
	}
	if path != "model.gguf" {
		t.Fatalf("path = %q, want %q: the FIRST listed path, not whichever landed last", path, "model.gguf")
	}
}
