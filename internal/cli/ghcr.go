/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// registryTimeout bounds the whole token+manifest exchange, and the look for a
// release record after it. `zs-node tee compose` makes no other outbound call,
// and a hang here strands an operator mid-deploy with no output; --image is the
// documented way past both.
const registryTimeout = 15 * time.Second

// maxManifestBytes caps the manifest read. A release index is a few hundred
// bytes; the cap exists because the body is hashed, so an unbounded read would
// let a hostile or broken registry decide this process's memory use.
const maxManifestBytes = 4 << 20

// indexMediaTypes are the two shapes a multi-arch tag resolves to. A compose
// `image:` pins the INDEX digest, which is what a payer's allowlist then
// carries, so resolving to a per-architecture manifest would produce a
// reference that works on the machine that generated it and on no other.
var indexMediaTypes = map[string]bool{
	"application/vnd.oci.image.index.v1+json":                   true,
	"application/vnd.docker.distribution.manifest.list.v2+json": true,
}

// manifestAccept asks for an index first but still names the single-manifest
// types, so a single-arch tag resolves far enough to produce the specific
// error below rather than a 404 that reads as "no such tag".
const manifestAccept = "application/vnd.oci.image.index.v1+json, " +
	"application/vnd.docker.distribution.manifest.list.v2+json, " +
	"application/vnd.oci.image.manifest.v1+json, " +
	"application/vnd.docker.distribution.manifest.v2+json"

// errUnstampedBuild is returned when there is no version to resolve against.
var errUnstampedBuild = errors.New("this binary carries no stamped release version")

// releaseTag turns a build version into the GHCR tag that names it.
//
// GORELEASER STAMPS THE VERSION V-STRIPPED ("0.19.0-alpha.1") WHILE THE IMAGE
// TAG KEEPS THE V ("v0.19.0-alpha.1"). release-docker.yml strips it a second
// time for the Docker VERSION build-arg, so the binary's own idea of its
// version can never be used as a tag directly. Getting this wrong 404s every
// operator's emit, on every release, which is why it is a function with its own
// test rather than an inline concatenation.
func releaseTag(version string) (string, error) {
	v := strings.TrimSpace(version)
	if v == "" {
		return "", errUnstampedBuild
	}
	return "v" + strings.TrimPrefix(v, "v"), nil
}

// splitRegistryRepo splits "ghcr.io/txnlab/zs-node" into host and repo path.
func splitRegistryRepo(image string) (host, repo string, err error) {
	host, repo, found := strings.Cut(image, "/")
	if !found || host == "" || repo == "" {
		return "", "", fmt.Errorf("%q is not a <registry>/<repository> reference", image)
	}
	return host, repo, nil
}

// resolveImageDigest returns the digest a multi-arch tag resolves to, as
// "sha256:<hex>".
//
// The digest is taken from the Docker-Content-Digest header AND recomputed over
// the body, and a disagreement is fatal. That costs one hash of a few hundred
// bytes and turns "trust whatever header the registry sent" into a checked
// claim — worth it because the value goes straight into a compose that becomes
// an attested measurement.
func resolveImageDigest(ctx context.Context, client *http.Client, image, tag string) (string, error) {
	host, repo, err := splitRegistryRepo(image)
	if err != nil {
		return "", err
	}

	token, tokenStatus, err := registryPullToken(ctx, client, host, repo)
	if err != nil {
		return "", err
	}

	url := fmt.Sprintf("https://%s/v2/%s/manifests/%s", host, repo, tag)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", manifestAccept)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("fetch manifest for %s:%s: %w", image, tag, err)
	}
	defer func() { _ = resp.Body.Close() }()

	// The status is mapped HERE and not on the token request on purpose. GHCR
	// issues an anonymous pull token for a package that is still PRIVATE, so
	// the token step succeeds and the manifest step is where the one-time
	// "flip the package to Public" omission actually surfaces.
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return "", fmt.Errorf("%s has no tag %q", image, tag)
	case http.StatusUnauthorized, http.StatusForbidden:
		// The token step's outcome decides which of two very different
		// remedies this is. A registry that rate-limits or 5xx's its anonymous
		// token endpoint leaves the manifest request unauthenticated, which
		// answers 401 identically to a genuinely private package — and sending
		// an operator to hunt through org package settings for a problem that
		// does not exist is worse than saying nothing.
		if tokenStatus != http.StatusOK {
			return "", fmt.Errorf("%s:%s could not be read (HTTP %d) because no pull token "+
				"was issued (the token endpoint answered HTTP %d). That is usually transient — "+
				"retry, or pass --image to skip resolution entirely",
				image, tag, resp.StatusCode, tokenStatus)
		}
		return "", fmt.Errorf("%s:%s is not publicly readable (HTTP %d) — if this is a "+
			"fresh package, its GHCR visibility still needs the one-time flip to Public",
			image, tag, resp.StatusCode)
	default:
		return "", fmt.Errorf("fetch manifest for %s:%s: HTTP %d", image, tag, resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxManifestBytes))
	if err != nil {
		return "", fmt.Errorf("read manifest for %s:%s: %w", image, tag, err)
	}

	sum := sha256.Sum256(body)
	computed := "sha256:" + hex.EncodeToString(sum[:])
	if hdr := strings.TrimSpace(resp.Header.Get("Docker-Content-Digest")); hdr != "" && hdr != computed {
		return "", fmt.Errorf("registry reported digest %s for %s:%s but its body hashes to %s",
			hdr, image, tag, computed)
	}

	var manifest struct {
		MediaType string `json:"mediaType"`
	}
	if err := json.Unmarshal(body, &manifest); err != nil {
		return "", fmt.Errorf("parse manifest for %s:%s: %w", image, tag, err)
	}
	if !indexMediaTypes[manifest.MediaType] {
		return "", fmt.Errorf("%s:%s resolved to %q, not a multi-arch index — a compose "+
			"pins the index digest, so this reference would not be the one payers allowlist",
			image, tag, manifest.MediaType)
	}
	return computed, nil
}

// registryPullToken fetches an anonymous pull token, returning the token and
// the status the token endpoint answered with.
//
// A non-200 is NOT an error here — a registry needing no token answers this
// with something unusable, and the manifest request is what decides. But the
// status is returned rather than discarded, because it is the only thing that
// distinguishes "this package is private" from "the token endpoint was having
// a bad minute", and those two 401s want opposite remedies.
//
// A TRANSPORT failure is different again and does abort: nothing was reached,
// so the manifest request has nothing to decide with.
func registryPullToken(ctx context.Context, client *http.Client, host, repo string) (string, int, error) {
	url := fmt.Sprintf("https://%s/token?scope=repository:%s:pull&service=%s", host, repo, host)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("fetch pull token from %s: %w", host, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", resp.StatusCode, nil
	}
	var tok struct {
		Token string `json:"token"`
	}
	// A 200 that yields no usable token is returned as an ERROR, not as an
	// empty token with a 200 status. Handing the caller ("", 200, nil) makes
	// the anonymous request that follows 401, and the caller reads status 200
	// as "the token endpoint was happy" — so it blames GHCR package visibility
	// and sends the operator to a settings page for a problem that is not
	// there. That mis-diagnosis is the entire reason this function reports a
	// status separately from its error.
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxManifestBytes)).Decode(&tok); err != nil {
		return "", resp.StatusCode, fmt.Errorf("pull token from %s was HTTP 200 but is not "+
			"readable JSON: %w", host, err)
	}
	if tok.Token == "" {
		return "", resp.StatusCode, fmt.Errorf("pull token from %s was HTTP 200 but carried "+
			"no token", host)
	}
	return tok.Token, resp.StatusCode, nil
}
