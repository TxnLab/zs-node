/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package oracle

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCoinGeckoFetch_HappyPath(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "ids=algorand") {
			t.Errorf("unexpected query: %s", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"algorand":{"usd":0.2789}}`))
	}))
	defer ts.Close()

	f := NewCoinGeckoFetcher(2*time.Second, ts.URL+"/?ids=algorand&vs_currencies=usd")
	price, err := f.Fetch(context.Background())
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if price != 0.2789 {
		t.Errorf("price = %v, want 0.2789", price)
	}
}

func TestCoinGeckoFetch_HTTP500(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"bonk"}`))
	}))
	defer ts.Close()

	f := NewCoinGeckoFetcher(2*time.Second, ts.URL)
	_, err := f.Fetch(context.Background())
	if err == nil {
		t.Fatal("want error on HTTP 500")
	}
	if !strings.Contains(err.Error(), "500") {
		t.Errorf("error should mention status 500: %v", err)
	}
}

func TestCoinGeckoFetch_Malformed(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`not json at all`))
	}))
	defer ts.Close()

	f := NewCoinGeckoFetcher(2*time.Second, ts.URL)
	_, err := f.Fetch(context.Background())
	if err == nil {
		t.Fatal("want error on malformed body")
	}
}

func TestCoinGeckoFetch_NonPositivePrice(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"zero", `{"algorand":{"usd":0}}`},
		{"negative", `{"algorand":{"usd":-1.5}}`},
		{"missing", `{"algorand":{}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(tc.body))
			}))
			defer ts.Close()
			f := NewCoinGeckoFetcher(2*time.Second, ts.URL)
			_, err := f.Fetch(context.Background())
			if err == nil {
				t.Fatalf("want error on body %q", tc.body)
			}
		})
	}
}

func TestCoinGeckoFetch_DefaultEndpoint(t *testing.T) {
	// When endpoint is empty the constructor picks the public URL.
	// We don't actually call it — just assert the constructor sets it.
	f := NewCoinGeckoFetcher(time.Second, "")
	if want := "https://api.coingecko.com/api/v3/simple/price?ids=algorand&vs_currencies=usd"; f.endpoint != want {
		t.Errorf("endpoint = %q, want default %q", f.endpoint, want)
	}
	f = NewCoinGeckoFetcherFor(CoinSolana, time.Second, "")
	if want := "https://api.coingecko.com/api/v3/simple/price?ids=solana&vs_currencies=usd"; f.endpoint != want {
		t.Errorf("endpoint = %q, want default %q", f.endpoint, want)
	}
}

// A SOL fetcher reads the solana key, and refuses an answer for another
// coin, as an endpoint override still asking for ALGO would give.
func TestCoinGeckoFetch_Solana(t *testing.T) {
	for _, tc := range []struct {
		body string
		want float64
	}{
		{`{"solana":{"usd":187.5}}`, 187.5},
		{`{"algorand":{"usd":0.2789}}`, 0},
		{`{"solana":{"usd":187.5},"algorand":"unpriced"}`, 187.5},
		{`{"solana":"unpriced"}`, 0},
	} {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(tc.body))
		}))
		got, err := NewCoinGeckoFetcherFor(CoinSolana, 2*time.Second, ts.URL).Fetch(context.Background())
		ts.Close()
		if got != tc.want || (tc.want == 0) != (err != nil) {
			t.Errorf("%s: price %v err %v, want %v", tc.body, got, err, tc.want)
		}
	}
}
