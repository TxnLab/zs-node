/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// startFakeAPI spins up an httptest server with the given handler and
// returns a Client pointed at it.
func startFakeAPI(t *testing.T, h http.HandlerFunc) (*Client, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return NewClient(srv.URL, srv.Client()), srv
}

func TestClient_GetNFD_DecodesAndPreservesRaw(t *testing.T) {
	body := `{
		"name": "patrick.algo",
		"appID": 1234567,
		"owner": "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ4",
		"caAlgo": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA4"],
		"properties": {"userDefined": {"bio": "hello"}, "verified": {"twitter": "patrick"}}
	}`
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.Path != "/nfd/patrick.algo" {
			t.Errorf("path = %s, want /nfd/patrick.algo", r.URL.Path)
		}
		if got := r.URL.Query().Get("view"); got != "brief" {
			t.Errorf("view = %s, want brief", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})

	nfd, err := c.GetNFD(context.Background(), "patrick.algo", ViewBrief)
	if err != nil {
		t.Fatalf("GetNFD: %v", err)
	}
	if nfd.Name != "patrick.algo" {
		t.Errorf("Name = %q", nfd.Name)
	}
	if nfd.AppID != 1234567 {
		t.Errorf("AppID = %d", nfd.AppID)
	}
	if nfd.Owner == "" {
		t.Error("Owner empty")
	}
	if nfd.Properties == nil || nfd.Properties.UserDefined["bio"] != "hello" {
		t.Errorf("Properties.UserDefined.bio = %v", nfd.Properties)
	}
	if len(nfd.Raw) == 0 {
		t.Error("Raw empty")
	}
}

func TestClient_GetNFD_NoView(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("view"); got != "" {
			t.Errorf("view = %s, want empty (not sent)", got)
		}
		_, _ = w.Write([]byte(`{"name":"x.algo"}`))
	})
	if _, err := c.GetNFD(context.Background(), "x.algo", ""); err != nil {
		t.Fatalf("GetNFD: %v", err)
	}
}

func TestClient_GetNFD_404(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not found"}`))
	})
	_, err := c.GetNFD(context.Background(), "missing.algo", ViewBrief)
	if err == nil {
		t.Fatal("expected error for 404")
	}
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("error type = %T, want *APIError", err)
	}
	if apiErr.Status != 404 {
		t.Errorf("Status = %d, want 404", apiErr.Status)
	}
}

func TestClient_Lookup_QueryParams(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nfd/lookup" {
			t.Errorf("path = %s", r.URL.Path)
		}
		addrs := r.URL.Query()["address"]
		if len(addrs) != 2 || addrs[0] != "AAA" || addrs[1] != "BBB" {
			t.Errorf("address params = %v", addrs)
		}
		if r.URL.Query().Get("view") != "brief" {
			t.Errorf("view = %q", r.URL.Query().Get("view"))
		}
		if r.URL.Query().Get("allowUnverified") != "true" {
			t.Errorf("allowUnverified = %q", r.URL.Query().Get("allowUnverified"))
		}
		_, _ = w.Write([]byte(`{"AAA":{"name":"a.algo"},"BBB":{"name":"b.algo"}}`))
	})
	out, err := c.Lookup(context.Background(), []string{"AAA", "BBB"}, ViewBrief, true)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if got := out["AAA"].Name; got != "a.algo" {
		t.Errorf("AAA.Name = %q", got)
	}
	if got := out["BBB"].Name; got != "b.algo" {
		t.Errorf("BBB.Name = %q", got)
	}
}

func TestClient_Lookup_RequiresAddresses(t *testing.T) {
	c := NewClient("http://example.invalid", nil)
	if _, err := c.Lookup(context.Background(), nil, "", false); err == nil {
		t.Fatal("expected error for empty addresses")
	}
}

// TestClient_Lookup_RejectsOverCap covers the local 20-address ceiling
// the upstream API enforces. The check fires before any HTTP round-trip
// so a hostile caller can't burn a slot on the API just to learn the
// limit; the http.Client points at an unreachable host to make the
// "no round-trip" guarantee testable.
func TestClient_Lookup_RejectsOverCap(t *testing.T) {
	c := NewClient("http://example.invalid", nil)
	addrs := make([]string, 21)
	for i := range addrs {
		addrs[i] = "AAA"
	}
	_, err := c.Lookup(context.Background(), addrs, "", false)
	if err == nil {
		t.Fatal("expected error for >20 addresses")
	}
	if !strings.Contains(err.Error(), "at most 20") {
		t.Errorf("error should mention the 20-address cap, got: %v", err)
	}
}

func TestClient_GetQuote(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nfd/getQuote/patrick.algo" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if r.URL.Query().Get("buyer") != "ADDR" {
			t.Errorf("buyer = %q", r.URL.Query().Get("buyer"))
		}
		_, _ = w.Write([]byte(`{"price":1000000,"carryCost":100,"exists":false,"isExpired":false,"inAuction":false}`))
	})
	q, err := c.GetQuote(context.Background(), "patrick.algo", "ADDR")
	if err != nil {
		t.Fatalf("GetQuote: %v", err)
	}
	if q.Price != 1000000 {
		t.Errorf("Price = %d", q.Price)
	}
	if q.Exists {
		t.Errorf("Exists = true")
	}
}

func TestClient_Mint_PostsBodyAndDecodesGroup(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.URL.Path != "/nfd/mint" {
			t.Errorf("path = %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var got MintRequest
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if got.Name != "newname.algo" {
			t.Errorf("Name = %q", got.Name)
		}
		if got.Buyer != "ADDR" {
			t.Errorf("Buyer = %q", got.Buyer)
		}
		if got.Years == nil || *got.Years != 3 {
			t.Errorf("Years = %v", got.Years)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`"[[\"u\",\"AAEC\"]]"`))
	})
	years := int64(3)
	group, err := c.Mint(context.Background(), MintRequest{Name: "newname.algo", Buyer: "ADDR", Years: &years})
	if err != nil {
		t.Fatalf("Mint: %v", err)
	}
	if !strings.HasPrefix(group, `[["u",`) {
		t.Errorf("group = %q", group)
	}
}

func TestClient_Renew_PostsBody(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/nfd/renew" {
			t.Errorf("path = %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`"[]"`))
	})
	if _, err := c.Renew(context.Background(), RenewRequest{Name: "x.algo", Buyer: "ADDR"}); err != nil {
		t.Fatalf("Renew: %v", err)
	}
}

func TestClient_UpdatePartial_PatchAndPath(t *testing.T) {
	c, _ := startFakeAPI(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			t.Errorf("method = %s, want PATCH", r.Method)
		}
		if r.URL.Path != "/nfd/update/x.algo" {
			t.Errorf("path = %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var got UpdatePartialRequest
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("decode body: %v", err)
		}
		if got.Sender != "OWNER" {
			t.Errorf("Sender = %q", got.Sender)
		}
		if got.Properties.UserDefined["bio"] != "hello" {
			t.Errorf("UserDefined = %v", got.Properties.UserDefined)
		}
		if got.Properties.Verified["twitter"] != "" {
			t.Errorf("Verified twitter must be empty (clear), got %q", got.Properties.Verified["twitter"])
		}
		_, _ = w.Write([]byte(`"[]"`))
	})
	body := UpdatePartialRequest{
		Sender: "OWNER",
		Properties: NFDProperties{
			UserDefined: map[string]string{"bio": "hello"},
			Verified:    map[string]string{"twitter": ""},
		},
	}
	if _, err := c.UpdatePartial(context.Background(), "x.algo", body); err != nil {
		t.Fatalf("UpdatePartial: %v", err)
	}
}

func TestClient_BaseURLTrailingSlashStripped(t *testing.T) {
	c := NewClient("https://api.nf.domains/", nil)
	if c.BaseURL != "https://api.nf.domains" {
		t.Errorf("BaseURL = %q", c.BaseURL)
	}
}
