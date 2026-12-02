/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestReleaseTag is deliberately its own test rather than a case inside a
// larger one. goreleaser stamps build.Version V-STRIPPED while the GHCR tag
// keeps the v, so this one-character difference 404s every operator's emit on
// every release, and it is invisible in any test that supplies its own tag.
func TestReleaseTag(t *testing.T) {
	for _, tc := range []struct {
		in, want string
	}{
		{"0.19.0-alpha.1", "v0.19.0-alpha.1"},  // what goreleaser stamps
		{"v0.19.0-alpha.1", "v0.19.0-alpha.1"}, // what an operator types
		{"1.2.3", "v1.2.3"},
		{"  1.2.3  ", "v1.2.3"},
	} {
		got, err := releaseTag(tc.in)
		if err != nil {
			t.Errorf("releaseTag(%q): %v", tc.in, err)
			continue
		}
		if got != tc.want {
			t.Errorf("releaseTag(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	// An unstamped source build must be a NAMED error, because the caller
	// turns it into the one message that tells the operator to pass
	// --version. A generic failure there reads as a network problem.
	if _, err := releaseTag(""); !errors.Is(err, errUnstampedBuild) {
		t.Errorf("releaseTag(\"\") error = %v, want errUnstampedBuild", err)
	}
	if _, err := releaseTag("   "); !errors.Is(err, errUnstampedBuild) {
		t.Errorf("releaseTag(whitespace) error = %v, want errUnstampedBuild", err)
	}
}

func TestSplitRegistryRepo(t *testing.T) {
	host, repo, err := splitRegistryRepo("ghcr.io/txnlab/zs-node")
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if host != "ghcr.io" || repo != "txnlab/zs-node" {
		t.Errorf("split = (%q, %q), want (ghcr.io, txnlab/zs-node)", host, repo)
	}
	if _, _, err := splitRegistryRepo("zs-node"); err == nil {
		t.Error("a bare name was accepted as <registry>/<repository>")
	}
}

// fakeRegistry serves a token and one manifest body.
func fakeRegistry(t *testing.T, body, mediaTypeHeader, digestHeader string) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/token") {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"token":"t"}`))
			return
		}
		if digestHeader != "" {
			w.Header().Set("Docker-Content-Digest", digestHeader)
		}
		w.Header().Set("Content-Type", mediaTypeHeader)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func bodyDigest(body string) string {
	sum := sha256.Sum256([]byte(body))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestResolveImageDigest(t *testing.T) {
	const body = `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`
	want := bodyDigest(body)

	srv := fakeRegistry(t, body, "application/vnd.oci.image.index.v1+json", want)
	image := strings.TrimPrefix(srv.URL, "https://") + "/txnlab/zs-node"

	got, err := resolveImageDigest(context.Background(), srv.Client(), image, "v1.2.3")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if got != want {
		t.Errorf("digest = %s, want %s", got, want)
	}
}

// TestResolveImageDigest_HeaderMustAgreeWithBody is the reason the body is
// hashed at all. Taking the header on faith would make the registry the sole
// authority for a value that becomes an attested measurement.
func TestResolveImageDigest_HeaderMustAgreeWithBody(t *testing.T) {
	const body = `{"mediaType":"application/vnd.oci.image.index.v1+json"}`
	lie := "sha256:" + strings.Repeat("ab", 32)

	srv := fakeRegistry(t, body, "application/vnd.oci.image.index.v1+json", lie)
	image := strings.TrimPrefix(srv.URL, "https://") + "/txnlab/zs-node"

	_, err := resolveImageDigest(context.Background(), srv.Client(), image, "v1.2.3")
	if err == nil {
		t.Fatal("a header disagreeing with the body was accepted")
	}
	if !strings.Contains(err.Error(), lie) {
		t.Errorf("error does not name the reported digest: %v", err)
	}
}

// TestResolveImageDigest_AbsentHeaderFallsBackToTheBody keeps the check above
// from becoming a hard dependency on a header that is not mandatory.
func TestResolveImageDigest_AbsentHeaderFallsBackToTheBody(t *testing.T) {
	const body = `{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json"}`

	srv := fakeRegistry(t, body, "application/json", "")
	image := strings.TrimPrefix(srv.URL, "https://") + "/txnlab/zs-node"

	got, err := resolveImageDigest(context.Background(), srv.Client(), image, "v1.2.3")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	if want := bodyDigest(body); got != want {
		t.Errorf("digest = %s, want %s", got, want)
	}
}

// TestResolveImageDigest_RefusesASingleArchManifest. A compose pins the INDEX
// digest, so resolving a per-architecture manifest would hand the operator a
// reference that is not the one payers allowlist — and it would look right.
func TestResolveImageDigest_RefusesASingleArchManifest(t *testing.T) {
	const body = `{"mediaType":"application/vnd.oci.image.manifest.v1+json"}`

	srv := fakeRegistry(t, body, "application/vnd.oci.image.manifest.v1+json", bodyDigest(body))
	image := strings.TrimPrefix(srv.URL, "https://") + "/txnlab/zs-node"

	_, err := resolveImageDigest(context.Background(), srv.Client(), image, "v1.2.3")
	if err == nil {
		t.Fatal("a single-architecture manifest was accepted as a release reference")
	}
	if !strings.Contains(err.Error(), "multi-arch index") {
		t.Errorf("error does not explain the index requirement: %v", err)
	}
}

func TestResolveImageDigest_StatusMapping(t *testing.T) {
	for _, tc := range []struct {
		status int
		want   string
	}{
		{http.StatusNotFound, `has no tag "v1.2.3"`},
		{http.StatusUnauthorized, "not publicly readable"},
		{http.StatusForbidden, "not publicly readable"},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/token") {
				_, _ = w.Write([]byte(`{"token":"t"}`))
				return
			}
			w.WriteHeader(tc.status)
		}))
		image := strings.TrimPrefix(srv.URL, "https://") + "/txnlab/zs-node"
		_, err := resolveImageDigest(context.Background(), srv.Client(), image, "v1.2.3")
		srv.Close()
		if err == nil {
			t.Errorf("HTTP %d was accepted", tc.status)
			continue
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Errorf("HTTP %d error = %v, want it to mention %q", tc.status, err, tc.want)
		}
	}
}
