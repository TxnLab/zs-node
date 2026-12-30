/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package releaserecord_test

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/attest"

	"github.com/TxnLab/zs-node/internal/releaserecord"
	"github.com/TxnLab/zs-node/internal/releaserecord/releaserecordtest"
)

func TestFetch(t *testing.T) {
	f := releaserecordtest.Load(t)
	otherImage := "ghcr.io/txnlab/zs-node@sha256:" + strings.Repeat("7", 64)
	for _, tc := range []struct {
		name    string
		status  int // the API's
		stored  int // the storage's
		records []string
		image   string
		want    string
		code    attest.ReleaseRecordCode // the refusal, when a record was refused
		wantErr error
	}{
		{name: "the record", records: []string{f.Record}, image: f.Image, want: f.Record},
		{name: "a good record after a refused one", records: []string{f.Unapproved, f.Record}, image: f.Image, want: f.Record},
		{name: "a good record before a refused one", records: []string{f.Record, f.Unapproved}, image: f.Image, want: f.Record},
		{name: "whitespace is dropped", records: []string{strings.Replace(f.Record, "{", "{ \n", 1)}, image: f.Image, want: f.Record},
		{name: "only a refused record", records: []string{f.Unapproved}, image: f.Image, code: attest.RecordSignerMismatch},
		{name: "a record for another image", records: []string{f.Record}, image: otherImage, code: attest.RecordStatementMismatch},
		{name: "not JSON", records: []string{"{"}, image: f.Image, want: ""},
		{name: "none", image: f.Image, wantErr: releaserecord.ErrNotFound},
		{name: "forbidden", status: http.StatusForbidden, image: f.Image, wantErr: releaserecord.ErrRateLimited},
		{name: "too many requests", status: http.StatusTooManyRequests, image: f.Image, wantErr: releaserecord.ErrRateLimited},
		{name: "GitHub is down", status: http.StatusBadGateway, image: f.Image},
		{name: "the storage is down", records: []string{f.Record}, stored: http.StatusBadGateway, image: f.Image},
		// Not a missing record, which would be read as not approved yet.
		{name: "the storage lost it", records: []string{f.Record}, stored: http.StatusNotFound, image: f.Image},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			gh.Status.Store(int64(tc.status))
			gh.StorageStatus.Store(int64(tc.stored))
			gh.Serve(tc.records...)
			got, err := gh.Start(t, f.Policy).Fetch(context.Background(), tc.image)
			if got != tc.want || (err == nil) != (tc.want != "") {
				t.Fatalf("got %d bytes, %v; want %d bytes", len(got), err, len(tc.want))
			}
			var refused *attest.ReleaseRecordError
			if errors.As(err, &refused) != (tc.code != "") || (refused != nil && refused.Code != tc.code) {
				t.Errorf("error %v, want a refusal with code %q", err, tc.code)
			}
			for _, known := range []error{releaserecord.ErrNotFound, releaserecord.ErrRateLimited} {
				if errors.Is(err, known) != (tc.wantErr == known) {
					t.Errorf("error %v, want %v", err, tc.wantErr)
				}
			}
		})
	}
}

// A nil error with no record would read as success, and a caller would ask
// again at once. A proxy's own page is no answer about the release.
func TestFetch_ListingsWithNoRecord(t *testing.T) {
	f := releaserecordtest.Load(t)
	for name, tc := range map[string]struct {
		listing string
		missing bool
	}{
		"an empty list":     {`{"attestations":[]}`, true},
		"no list":           {`{}`, true},
		"a proxy's page":    {`<html>Sign in</html>`, false},
		"an answer cut off": {`{"attestations":[`, false},
	} {
		t.Run(name, func(t *testing.T) {
			var gh releaserecordtest.GitHub
			gh.Listing.Store(&tc.listing)
			_, err := gh.Start(t, f.Policy).Fetch(context.Background(), f.Image)
			if err == nil || errors.Is(err, releaserecord.ErrNotFound) != tc.missing {
				t.Errorf("got %v; want ErrNotFound: %v", err, tc.missing)
			}
		})
	}
}

func TestFetch_AsksForOurRecordOfThatImage(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Serve(f.Record)
	if _, err := gh.Start(t, f.Policy).Fetch(context.Background(), f.Image); err != nil {
		t.Fatal(err)
	}
	api := gh.LastAPI.Load()
	_, digest, _ := strings.Cut(f.Image, "@")
	if want := "/repos/TxnLab/zs-node/attestations/" + digest; api.URL.Path != want {
		t.Errorf("path %s, want %s", api.URL.Path, want)
	}
	if got := api.URL.Query().Get("predicate_type"); got != "https://zerosignal.ai/attestation/node-release/v1" {
		t.Errorf("predicate_type %q", got)
	}
	if got := api.Header.Get("X-GitHub-Api-Version"); got != "2026-03-10" {
		t.Errorf("API version %q", got)
	}
	if got, sent := api.Header["Authorization"]; sent {
		t.Errorf("sent a credential nobody gave it: %q", got)
	}
}

func TestFetch_SendsTheTokenToTheAPIAlone(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Serve(f.Record)
	source := gh.Start(t, f.Policy)
	source.Token = "secret"
	if _, err := source.Fetch(context.Background(), f.Image); err != nil {
		t.Fatal(err)
	}
	if got := gh.LastAPI.Load().Header.Get("Authorization"); got != "Bearer secret" {
		t.Errorf("the API got %q", got)
	}
	if got, sent := gh.LastStorage.Load().Header["Authorization"]; sent {
		t.Errorf("the storage got %q", got)
	}
}

// The storage address holds a signature that lets anyone use it, and callers
// log the error.
func TestFetch_ErrorsLeaveOutTheStorageAddress(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Serve(f.Record)
	gh.StorageHang.Store(true)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := gh.Start(t, f.Policy).Fetch(ctx, f.Image)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v, want the deadline", err)
	}
	if strings.Contains(err.Error(), "sig=") || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Errorf("error %q, want the host alone", err)
	}

	gh.StorageHang.Store(false)
	source := gh.Start(t, f.Policy)
	for name, address := range map[string]string{
		"a bad escape":   "https://storage.example/%zz?sig=private",
		"a bad port":     "https://storage.example:port/1?sig=private",
		"a control code": "https://storage.example/\x7f?sig=private",
		"another scheme": "ftp://storage.example/1?sig=private",
		"no host":        "/1?sig=private",
		"nothing":        "",
		"a bad redirect": source.BaseURL + "/redirect?sig=private",
		"a closed port":  "http://127.0.0.1:1/1?sig=private",
	} {
		t.Run(name, func(t *testing.T) {
			gh.Address.Store(&address)
			_, err := source.Fetch(context.Background(), f.Image)
			if !errors.Is(err, releaserecord.ErrStorage) {
				t.Errorf("got %v, want the storage's error", err)
			}
			if err != nil && strings.Contains(err.Error(), "private") {
				t.Errorf("the error prints the signature: %v", err)
			}
		})
	}
}

func TestFetch_RefusesARecordThatExpandsTooFar(t *testing.T) {
	f := releaserecordtest.Load(t)
	var gh releaserecordtest.GitHub
	gh.Serve(`"` + strings.Repeat("a", 3<<20) + `"`)
	_, err := gh.Start(t, f.Policy).Fetch(context.Background(), f.Image)
	if err == nil || !strings.Contains(err.Error(), "sane size") {
		t.Errorf("got %v", err)
	}
}

func TestFetch_RefusesAnImageWithNoDigest(t *testing.T) {
	var gh releaserecordtest.GitHub
	if _, err := gh.Start(t, attest.NodeReleasePolicy()).Fetch(context.Background(), "ghcr.io/txnlab/zs-node:v1.2.3"); err == nil {
		t.Error("fetched a record for a tag")
	}
	if n := gh.Requests.Load(); n != 0 {
		t.Errorf("%d requests", n)
	}
}

func TestGitHub_IsOurReleases(t *testing.T) {
	s := releaserecord.GitHub()
	if s.BaseURL != "https://api.github.com" || s.Token != "" || !reflect.DeepEqual(s.Policy, attest.NodeReleasePolicy()) {
		t.Errorf("source %s with a token or another policy", s.BaseURL)
	}
}
