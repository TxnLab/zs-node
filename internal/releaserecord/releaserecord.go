/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package releaserecord fetches the signed record of a zs-node release image
// from GitHub, which stores what release-docker.yml's trusted-release job signs.
//
// A payer checks the record itself (attest.VerifyReleaseRecord), so nothing
// here is trusted by anyone. The same check runs here only so that a record
// payers would refuse is reported on the operator's side, where nothing else
// would say why traffic never came.
package releaserecord

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/golang/snappy"
)

var (
	// ErrNotFound means GitHub holds no release record for the image: a build
	// that is not a release, or a release whose signing job has not been
	// approved yet.
	ErrNotFound = errors.New("GitHub holds no release record for this image")

	// ErrRateLimited means GitHub's API turned the request away. Without a
	// token it allows 60 an hour from one address.
	ErrRateLimited = errors.New("GitHub limits requests from this address")

	// ErrStorage means the API listed a record and the storage it points at
	// did not yield one. That is another host, which a firewall can block
	// while it allows the API.
	ErrStorage = errors.New("GitHub's record storage")
)

// apiVersion is named because a request that names none gets a version that
// GitHub retires in March 2028. This one lists where each record is stored
// rather than the record.
const apiVersion = "2026-03-10"

// maxResponseBytes caps each answer, and a record once decompressed. A record
// is about 15 KB.
const maxResponseBytes = 2 << 20

// Source is where records come from and what one must show.
type Source struct {
	BaseURL string
	HTTP    *http.Client
	Policy  attest.ReleasePolicy

	// Token, when set, is sent to BaseURL and nowhere else. The records are
	// public; it only raises the rate limit.
	Token string
}

// GitHub is the source for our own releases.
func GitHub() Source {
	return Source{
		BaseURL: "https://api.github.com",
		HTTP:    http.DefaultClient,
		Policy:  attest.NodeReleasePolicy(),
	}
}

// Fetch returns the record for image, a repository@sha256:… reference, once it
// passes the check a payer will make. The caller bounds it with ctx.
func (s Source) Fetch(ctx context.Context, image string) (string, error) {
	_, digest, ok := strings.Cut(image, "@")
	if !ok {
		return "", fmt.Errorf("%q names no digest", image)
	}
	body, err := s.list(ctx, digest)
	if err != nil {
		return "", err
	}
	var listing struct {
		Attestations []struct {
			BundleURL string `json:"bundle_url"`
		} `json:"attestations"`
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		return "", fmt.Errorf("GitHub's answer does not decode: %w", err)
	}

	// Several when the signing job ran more than once; any that verifies does.
	refused := ErrNotFound
	for _, a := range listing.Attestations {
		record, err := s.stored(ctx, a.BundleURL)
		if err == nil {
			_, err = attest.VerifyReleaseRecord(record, image, s.Policy)
		}
		if err != nil {
			refused = err
			continue
		}
		return record, nil
	}
	return "", refused
}

// list asks the API which release records it holds for digest.
func (s Source) list(ctx context.Context, digest string) ([]byte, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/attestations/%s?predicate_type=%s", s.BaseURL, s.Policy.Repo,
		url.PathEscape(digest), url.QueryEscape(attest.ReleaseRecordPredicateType))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", apiVersion)
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	status, body, err := read(s.HTTP.Do, req)
	switch {
	case err != nil:
		return nil, err
	case status == http.StatusOK:
		return body, nil
	case status == http.StatusNotFound:
		return nil, ErrNotFound
	case status == http.StatusForbidden, status == http.StatusTooManyRequests:
		return nil, fmt.Errorf("GitHub answered %d: %w", status, ErrRateLimited)
	default:
		return nil, fmt.Errorf("GitHub answered %d", status)
	}
}

// stored reads one record from the storage the API points at, which holds it
// as a snappy block. Every error is an ErrStorage, and none may print address:
// it carries a signature that lets anyone use it, and callers log the error.
func (s Source) stored(ctx context.Context, address string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || req.URL.Host == "" {
		return "", fmt.Errorf("%w: GitHub listed a record at an address that is not one", ErrStorage)
	}
	// Through the transport because the client's own errors print the address.
	// All it would add here is following redirects.
	var transport http.RoundTripper = http.DefaultTransport
	if s.HTTP.Transport != nil {
		transport = s.HTTP.Transport
	}
	status, body, err := read(transport.RoundTrip, req)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrStorage, req.URL.Host, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("%w: %s answered %d", ErrStorage, req.URL.Host, status)
	}
	if n, err := snappy.DecodedLen(body); err != nil || n > maxResponseBytes {
		return "", fmt.Errorf("%w: not a snappy block of a sane size (%d bytes, %v)", ErrStorage, n, err)
	}
	raw, err := snappy.Decode(nil, body)
	if err != nil {
		return "", fmt.Errorf("%w: the record does not decompress: %w", ErrStorage, err)
	}
	var record bytes.Buffer
	if err := json.Compact(&record, raw); err != nil {
		return "", fmt.Errorf("%w: the record is not JSON: %w", ErrStorage, err)
	}
	return record.String(), nil
}

func read(send func(*http.Request) (*http.Response, error), req *http.Request) (int, []byte, error) {
	req.Header.Set("User-Agent", "zs-node")
	resp, err := send(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	return resp.StatusCode, body, err
}
