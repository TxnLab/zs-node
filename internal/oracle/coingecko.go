/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package oracle

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// CoinGecko's ids for the rails' native coins.
const (
	CoinAlgorand = "algorand"
	CoinSolana   = "solana"
)

// coinGeckoEndpoint is the public simple-price URL for coin. CoinGecko's
// free tier has no auth; a paid tier can override via OracleConfig.Endpoint.
func coinGeckoEndpoint(coin string) string {
	return "https://api.coingecko.com/api/v3/simple/price?ids=" + coin + "&vs_currencies=usd"
}

// CoinGeckoFetcher calls the simple-price API and returns one coin's USD
// price. One fetch = one HTTP request; the Refresher handles cadence
// and retry.
type CoinGeckoFetcher struct {
	http     *http.Client
	endpoint string
	coin     string
}

// NewCoinGeckoFetcher returns an ALGO/USD fetcher that deadlines each
// request after timeout. endpoint "" selects the public CoinGecko URL.
func NewCoinGeckoFetcher(timeout time.Duration, endpoint string) *CoinGeckoFetcher {
	return NewCoinGeckoFetcherFor(CoinAlgorand, timeout, endpoint)
}

// NewCoinGeckoFetcherFor is NewCoinGeckoFetcher for coin's USD price. An
// endpoint override must ask for that coin, whose id keys the answer.
func NewCoinGeckoFetcherFor(coin string, timeout time.Duration, endpoint string) *CoinGeckoFetcher {
	if endpoint == "" {
		endpoint = coinGeckoEndpoint(coin)
	}
	return &CoinGeckoFetcher{
		http:     &http.Client{Timeout: timeout},
		endpoint: endpoint,
		coin:     coin,
	}
}

// Fetch returns the coin's USD price. Returns a descriptive error on
// any failure path — transport, non-2xx, decode failure, or a
// non-positive price from the API.
func (f *CoinGeckoFetcher) Fetch(ctx context.Context) (float64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.endpoint, nil)
	if err != nil {
		return 0, fmt.Errorf("coingecko: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")

	resp, err := f.http.Do(req)
	if err != nil {
		return 0, fmt.Errorf("coingecko: http: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		// Read a bit of the body for diagnostics; CoinGecko error
		// bodies are small JSON and the limit keeps a misbehaving
		// proxy from filling our logs.
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return 0, fmt.Errorf("coingecko: http %d: %s", resp.StatusCode, string(snippet))
	}

	// Only our coin's entry is decoded, so a mirror that answers with other
	// coins in another shape still yields ours.
	var payload map[string]json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return 0, fmt.Errorf("coingecko: decode: %w", err)
	}
	raw, ok := payload[f.coin]
	if !ok {
		return 0, fmt.Errorf("coingecko: no %s price in the answer", f.coin)
	}
	var price struct {
		USD float64 `json:"usd"`
	}
	if err := json.Unmarshal(raw, &price); err != nil {
		return 0, fmt.Errorf("coingecko: decode %s: %w", f.coin, err)
	}
	if price.USD <= 0 {
		return 0, fmt.Errorf("coingecko: non-positive price: %v", price.USD)
	}
	return price.USD, nil
}
