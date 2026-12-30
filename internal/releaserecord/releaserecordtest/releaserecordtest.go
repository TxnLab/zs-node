/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package releaserecordtest holds release records signed by a made-up
// Sigstore, and a stand-in for the GitHub API that serves them.
package releaserecordtest

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/TxnLab/zerosignal/go/attest"
	"github.com/golang/snappy"

	"github.com/TxnLab/zs-node/internal/releaserecord"
)

// Copied out of zerosignal's testdata/release_record_vectors.json by
// TestFixture, so its made-up Sigstore is the one that verifier's own tests use.
//
//go:embed record.json
var raw []byte

// Fixture is one image with a record that verifies under Policy and one that
// does not, because its signing job skipped the approval environment.
type Fixture struct {
	Policy     attest.ReleasePolicy `json:"policy"`
	Image      string               `json:"image"`
	Record     string               `json:"record"`
	Unapproved string               `json:"unapproved"`
}

func Load(t testing.TB) Fixture {
	t.Helper()
	var f Fixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("record.json: %v", err)
	}
	return f
}

// GitHub is a stand-in for the attestations API and the storage it points at.
type GitHub struct {
	// Status is the API's answer when it is not 200, and StorageStatus the
	// storage's.
	Status, StorageStatus atomic.Int64
	// Records are listed in order. None is a 404, as GitHub answers.
	Records atomic.Pointer[[]string]
	// Hang, when set, holds every API request until its caller gives up, and
	// StorageHang every storage one.
	Hang, StorageHang atomic.Bool
	// Address, when set, is where the API says every record is stored.
	Address atomic.Pointer[string]
	// Listing, when set, is the API's whole answer.
	Listing atomic.Pointer[string]

	// Requests counts those to the API, which is what GitHub limits.
	Requests             atomic.Int64
	LastAPI, LastStorage atomic.Pointer[http.Request]
}

// Serve lists records in order.
func (g *GitHub) Serve(records ...string) { g.Records.Store(&records) }

// Start returns a source that reads from g under policy.
func (g *GitHub) Start(t testing.TB, policy attest.ReleasePolicy) releaserecord.Source {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /storage/{n}", func(w http.ResponseWriter, r *http.Request) {
		g.LastStorage.Store(r)
		if stopped(w, r, &g.StorageHang, &g.StorageStatus) {
			return
		}
		n, err := strconv.Atoi(r.PathValue("n"))
		records := g.Records.Load()
		if err != nil || n >= len(*records) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/x-snappy")
		_, _ = w.Write(snappy.Encode(nil, []byte((*records)[n])))
	})
	mux.HandleFunc("GET /redirect", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "http://bad host/?"+r.URL.RawQuery)
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		g.Requests.Add(1)
		g.LastAPI.Store(r)
		if stopped(w, r, &g.Hang, &g.Status) {
			return
		}
		if l := g.Listing.Load(); l != nil {
			_, _ = w.Write([]byte(*l))
			return
		}
		records := g.Records.Load()
		if records == nil || len(*records) == 0 {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		type attestation struct {
			BundleURL    string `json:"bundle_url"`
			RepositoryID int    `json:"repository_id"`
		}
		var list []attestation
		for i := range *records {
			address := fmt.Sprintf("http://%s/storage/%d?sig=private", r.Host, i)
			if a := g.Address.Load(); a != nil {
				address = *a
			}
			list = append(list, attestation{BundleURL: address, RepositoryID: 1})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"attestations": list})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return releaserecord.Source{BaseURL: srv.URL, HTTP: srv.Client(), Policy: policy}
}

// stopped holds or refuses a request when the test asked for that.
func stopped(w http.ResponseWriter, r *http.Request, hang *atomic.Bool, status *atomic.Int64) bool {
	if hang.Load() {
		<-r.Context().Done()
		return true
	}
	if s := status.Load(); s != 0 {
		w.WriteHeader(int(s))
		return true
	}
	return false
}
