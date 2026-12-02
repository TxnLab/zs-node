/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Client is a minimal HTTP client over the NFD HTTP API. It implements
// only the endpoints the node consumes: GetNFD, Lookup, GetQuote, Mint,
// Renew, UpdatePartial. There is no admin, search, vault, or auction
// surface here — that's handled by the upstream nfd-cli for human use.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// NewClient constructs a Client. Pass nil for httpClient to use
// http.DefaultClient. baseURL must include the scheme (e.g.
// "https://api.nf.domains") with no trailing slash; trailing slashes are
// trimmed defensively.
func NewClient(baseURL string, httpClient *http.Client) *Client {
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		HTTP:    httpClient,
	}
}

// GetNFD resolves an NFD by name (e.g. "patrick.algo") or by application
// id (e.g. "1234567" — pass it as a string). view defaults to "brief"
// when empty.
func (c *Client) GetNFD(ctx context.Context, nameOrAppID string, view View) (*NFD, error) {
	if nameOrAppID == "" {
		return nil, fmt.Errorf("nfd: nameOrAppID is required")
	}
	u, err := c.url("/nfd/" + url.PathEscape(nameOrAppID))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if view != "" {
		q.Set("view", string(view))
	}
	u.RawQuery = q.Encode()

	body, err := c.get(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var nfd NFD
	if err := json.Unmarshal(body, &nfd); err != nil {
		return nil, fmt.Errorf("nfd: decoding NFD response: %w", err)
	}
	nfd.Raw = json.RawMessage(append([]byte(nil), body...))
	return &nfd, nil
}

// Lookup performs a reverse lookup by Algorand address. Up to 20
// addresses per call. view defaults to "tiny" when empty.
func (c *Client) Lookup(ctx context.Context, addresses []string, view View, allowUnverified bool) (map[string]LookupRecord, error) {
	if len(addresses) == 0 {
		return nil, fmt.Errorf("nfd: at least one address is required")
	}
	if len(addresses) > 20 {
		return nil, fmt.Errorf("nfd: lookup accepts at most 20 addresses per call (got %d)", len(addresses))
	}
	u, err := c.url("/nfd/lookup")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	for _, a := range addresses {
		q.Add("address", a)
	}
	if view != "" {
		q.Set("view", string(view))
	}
	if allowUnverified {
		q.Set("allowUnverified", "true")
	}
	u.RawQuery = q.Encode()

	body, err := c.get(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var out map[string]LookupRecord
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("nfd: decoding lookup response: %w", err)
	}
	return out, nil
}

// GetQuote returns the price quote for minting or renewing the named NFD
// at the given buyer address. The buyer affects price for expired NFDs
// (the original owner gets the base renewal price; everyone else hits
// the 28-day reverse-auction curve).
func (c *Client) GetQuote(ctx context.Context, name, buyer string) (*Quote, error) {
	if name == "" {
		return nil, fmt.Errorf("nfd: name is required")
	}
	if buyer == "" {
		return nil, fmt.Errorf("nfd: buyer is required for quote")
	}
	u, err := c.url("/nfd/getQuote/" + url.PathEscape(name))
	if err != nil {
		return nil, err
	}
	q := u.Query()
	q.Set("buyer", buyer)
	u.RawQuery = q.Encode()

	body, err := c.get(ctx, u.String())
	if err != nil {
		return nil, err
	}
	var quote Quote
	if err := json.Unmarshal(body, &quote); err != nil {
		return nil, fmt.Errorf("nfd: decoding quote response: %w", err)
	}
	return &quote, nil
}

// Mint submits a mint request and returns the JSON-encoded transaction
// group string for the caller to sign and submit.
func (c *Client) Mint(ctx context.Context, body MintRequest) (string, error) {
	return c.postTxnGroup(ctx, http.MethodPost, "/nfd/mint", body)
}

// Renew submits a renewal request and returns the JSON-encoded
// transaction group string.
func (c *Client) Renew(ctx context.Context, body RenewRequest) (string, error) {
	return c.postTxnGroup(ctx, http.MethodPost, "/nfd/renew", body)
}

// UpdatePartial sets userDefined fields and/or clears verified fields on
// the named NFD. The HTTP method is PATCH — the upstream OpenAPI spec
// calls this endpoint /nfd/update/{name} despite the operationId
// "updatePartial".
func (c *Client) UpdatePartial(ctx context.Context, name string, body UpdatePartialRequest) (string, error) {
	if name == "" {
		return "", fmt.Errorf("nfd: name is required")
	}
	return c.postTxnGroup(ctx, http.MethodPatch, "/nfd/update/"+url.PathEscape(name), body)
}

// url builds an absolute URL by joining BaseURL with the given path. The
// path must start with "/".
func (c *Client) url(path string) (*url.URL, error) {
	u, err := url.Parse(c.BaseURL + path)
	if err != nil {
		return nil, fmt.Errorf("nfd: build url for %s: %w", path, err)
	}
	return u, nil
}

// get issues a GET and returns the response body bytes for non-empty
// 2xx responses.
func (c *Client) get(ctx context.Context, fullURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, fmt.Errorf("nfd: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("nfd: request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("nfd: read body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &APIError{
			Status: resp.StatusCode,
			URL:    fullURL,
			Body:   string(body),
		}
	}
	return body, nil
}

// postTxnGroup encodes body as JSON, dispatches to method+path, and
// decodes the JSON-quoted transaction-group string the API returns.
func (c *Client) postTxnGroup(ctx context.Context, method, path string, body any) (string, error) {
	u, err := c.url(path)
	if err != nil {
		return "", err
	}
	buf, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("nfd: encode request body: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(buf))
	if err != nil {
		return "", fmt.Errorf("nfd: build request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", fmt.Errorf("nfd: request: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("nfd: read body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", &APIError{
			Status: resp.StatusCode,
			URL:    u.String(),
			Body:   string(respBody),
		}
	}
	var s string
	if err := json.Unmarshal(respBody, &s); err != nil {
		return "", fmt.Errorf("nfd: decoding txn-group response (status %d): %w", resp.StatusCode, err)
	}
	return s, nil
}

// APIError is returned when the NFD API responds with a non-2xx status.
type APIError struct {
	Status int
	URL    string
	Body   string
}

func (e *APIError) Error() string {
	return "nfd api: status " + strconv.Itoa(e.Status) + " for " + e.URL + ": " + e.Body
}
