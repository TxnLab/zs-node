/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
)

// Service is the high-level operator-facing facade. It bundles the HTTP
// client (read paths and txn-group fetch) with the keystore-backed
// signer (write paths) and exposes a small set of typed operations:
// resolve, lookup, quote, mint, renew, update fields. Mutations
// pre-flight HasAccount on the responsible signing address before
// touching the API so misconfiguration surfaces cleanly without a
// side-effecting call.
//
// Service is read-only after construction and safe for concurrent use.
type Service struct {
	client      *Client
	signer      *Signer
	keystore    *keystore.KeyStore
	signingAddr string
	log         *slog.Logger
}

// Options configures Service construction.
type Options struct {
	// Network is one of "mainnet", "testnet", "betanet", or
	// "localnet". The empty string maps to mainnet for parity with
	// nfd-cli. "localnet" picks no real NFD endpoint — it falls
	// through to the mainnet API URL, so callers running an
	// algod localnet must set APIURL explicitly to talk to a real
	// NFD server.
	Network string

	// APIURL overrides the default API endpoint for Network. Useful
	// for tests and required when Network is "localnet"; in
	// production pick a network and let the package pick the URL.
	APIURL string

	// Algod is the shared algod client built once in main.go.
	Algod algod.Client

	// Keystore holds the signing keys for any address that may sign
	// an NFD-API-issued transaction (typically the operator's signing
	// address and/or the NFD owner address).
	Keystore *keystore.KeyStore

	// SigningAddr is the default sender for mint / renew calls when
	// the caller passes "". It is NOT consulted for UpdateFields —
	// edits always sign as the resolved NFD owner.
	SigningAddr string

	// Logger receives info/debug events. nil falls back to a discard
	// logger so the service is usable without explicit wiring.
	Logger *slog.Logger

	// HTTPClient overrides the default *http.Client. nil uses the
	// stdlib default. Useful for tests and timeout tuning.
	HTTPClient *http.Client
}

// NewService validates options, builds the underlying Client + Signer,
// and returns a Service. Returns an error on missing required fields.
func NewService(opts Options) (*Service, error) {
	if opts.Algod == nil {
		return nil, errors.New("nfd: Algod is required")
	}
	if opts.Keystore == nil {
		return nil, errors.New("nfd: Keystore is required")
	}
	switch opts.Network {
	case "", "mainnet", "testnet", "betanet", "localnet":
	default:
		return nil, fmt.Errorf("nfd: unknown network %q (want mainnet | testnet | betanet | localnet)", opts.Network)
	}

	apiURL := opts.APIURL
	if apiURL == "" {
		apiURL = ConfigForNetwork(opts.Network).APIURL
	}

	signer, err := NewSigner(opts.Keystore, opts.Algod)
	if err != nil {
		return nil, err
	}

	log := opts.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}

	return &Service{
		client:      NewClient(apiURL, opts.HTTPClient),
		signer:      signer,
		keystore:    opts.Keystore,
		signingAddr: opts.SigningAddr,
		log:         log,
	}, nil
}

// Resolve fetches an NFD by name (e.g. "patrick.algo") or by its
// application id (passed as a string). view defaults to "brief" when
// empty.
func (s *Service) Resolve(ctx context.Context, nameOrAppID string, view View) (*NFD, error) {
	if view == "" {
		view = ViewBrief
	}
	return s.client.GetNFD(ctx, nameOrAppID, view)
}

// Lookup performs a reverse address lookup. view defaults to "tiny"
// when empty.
func (s *Service) Lookup(ctx context.Context, addresses []string, view View, allowUnverified bool) (map[string]LookupRecord, error) {
	if view == "" {
		view = ViewTiny
	}
	return s.client.Lookup(ctx, addresses, view, allowUnverified)
}

// Quote returns the price quote for minting or renewing the named NFD.
// buyer defaults to the configured signing address when empty.
func (s *Service) Quote(ctx context.Context, name, buyer string) (*Quote, error) {
	if buyer == "" {
		buyer = s.signingAddr
	}
	if buyer == "" {
		return nil, errors.New("nfd quote: buyer is required (no default signing address configured)")
	}
	return s.client.GetQuote(ctx, name, buyer)
}

// Mint mints a new NFD. buyer defaults to the configured signing
// address when empty. years sets the prepaid term (1..20). On success
// returns the confirmed on-chain group txID.
//
// Pre-flight: errors when the keystore has no key for buyer before
// any HTTP call.
func (s *Service) Mint(ctx context.Context, name, buyer string, years int) (string, error) {
	if name == "" {
		return "", errors.New("nfd mint: name is required")
	}
	if buyer == "" {
		buyer = s.signingAddr
	}
	if buyer == "" {
		return "", errors.New("nfd mint: buyer is required (no default signing address configured)")
	}
	if !s.keystore.HasAccount(buyer) {
		return "", fmt.Errorf("nfd mint: keystore has no key for buyer %s", buyer)
	}
	body := MintRequest{Name: name, Buyer: buyer}
	if years > 0 {
		y := int64(years)
		body.Years = &y
	}
	group, err := s.client.Mint(ctx, body)
	if err != nil {
		return "", fmt.Errorf("nfd mint %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd mint: signing group",
		slog.String("name", name),
		slog.String("buyer", buyer),
		slog.Int("years", years),
	)
	txID, err := s.signer.SignAndSubmit(ctx, group)
	if err != nil {
		return "", fmt.Errorf("nfd mint %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd mint: confirmed",
		slog.String("name", name),
		slog.String("txid", txID),
	)
	return txID, nil
}

// Renew extends the expiration of an NFD. buyer defaults to the
// configured signing address when empty. If the buyer is the current
// owner this renews at the base price; for other addresses (only valid
// when the NFD is expired) it follows the contract's reverse-auction
// pricing curve.
func (s *Service) Renew(ctx context.Context, name, buyer string, years int) (string, error) {
	if name == "" {
		return "", errors.New("nfd renew: name is required")
	}
	if buyer == "" {
		buyer = s.signingAddr
	}
	if buyer == "" {
		return "", errors.New("nfd renew: buyer is required (no default signing address configured)")
	}
	if !s.keystore.HasAccount(buyer) {
		return "", fmt.Errorf("nfd renew: keystore has no key for buyer %s", buyer)
	}
	body := RenewRequest{Name: name, Buyer: buyer}
	if years > 0 {
		y := int64(years)
		body.Years = &y
	}
	group, err := s.client.Renew(ctx, body)
	if err != nil {
		return "", fmt.Errorf("nfd renew %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd renew: signing group",
		slog.String("name", name),
		slog.String("buyer", buyer),
		slog.Int("years", years),
	)
	txID, err := s.signer.SignAndSubmit(ctx, group)
	if err != nil {
		return "", fmt.Errorf("nfd renew %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd renew: confirmed",
		slog.String("name", name),
		slog.String("txid", txID),
	)
	return txID, nil
}

// UpdateFields is the payload for UpdateFields. UserDefined sets or
// clears arbitrary owner-controlled properties (set to "" to clear);
// ClearVerified clears verified-protocol properties (verified entries
// can only be cleared by the owner, never set — the API rejects any
// non-empty verified value).
type UpdateFields struct {
	UserDefined   map[string]string
	ClearVerified []string
}

// UpdateFields edits owner-controlled properties on the named NFD. The
// service first resolves the NFD to discover the current owner address,
// verifies the keystore holds that owner's signing key, and only then
// dispatches the API call. This guards against silent failures when the
// node is configured for an NFD whose ownership has changed since
// startup.
func (s *Service) UpdateFields(ctx context.Context, name string, fields UpdateFields) (string, error) {
	if name == "" {
		return "", errors.New("nfd update: name is required")
	}
	if len(fields.UserDefined) == 0 && len(fields.ClearVerified) == 0 {
		return "", errors.New("nfd update: at least one field is required")
	}
	for k := range fields.UserDefined {
		if k == "" {
			return "", errors.New("nfd update: user-defined key cannot be empty")
		}
	}

	nfd, err := s.client.GetNFD(ctx, name, ViewBrief)
	if err != nil {
		return "", fmt.Errorf("nfd update %q: resolve owner: %w", name, err)
	}
	owner := nfd.Owner
	if owner == "" {
		return "", fmt.Errorf("nfd update %q: NFD has no owner address (not minted yet?)", name)
	}
	if !s.keystore.HasAccount(owner) {
		return "", fmt.Errorf("nfd update %q: keystore has no key for owner %s", name, owner)
	}

	props := NFDProperties{}
	if len(fields.UserDefined) > 0 {
		props.UserDefined = map[string]string{}
		for k, v := range fields.UserDefined {
			props.UserDefined[k] = v
		}
	}
	if len(fields.ClearVerified) > 0 {
		props.Verified = map[string]string{}
		for _, k := range fields.ClearVerified {
			if k == "" {
				return "", errors.New("nfd update: verified key cannot be empty")
			}
			props.Verified[k] = ""
		}
	}

	group, err := s.client.UpdatePartial(ctx, name, UpdatePartialRequest{
		Sender:     owner,
		Properties: props,
	})
	if err != nil {
		return "", fmt.Errorf("nfd update %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd update: signing group",
		slog.String("name", name),
		slog.String("owner", owner),
		slog.Int("user_defined", len(fields.UserDefined)),
		slog.Int("clear_verified", len(fields.ClearVerified)),
	)
	txID, err := s.signer.SignAndSubmit(ctx, group)
	if err != nil {
		return "", fmt.Errorf("nfd update %q: %w", name, err)
	}
	s.log.InfoContext(ctx, "nfd update: confirmed",
		slog.String("name", name),
		slog.String("txid", txID),
	)
	return txID, nil
}
