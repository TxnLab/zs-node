/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package dns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"

	"github.com/TxnLab/zs-node/internal/nfd"
)

// nfdSvc is the subset of *nfd.Service the provider depends on.
// Defined as an interface so tests can substitute a fake without
// spinning up an HTTP+keystore round-trip.
type nfdSvc interface {
	Resolve(ctx context.Context, nameOrAppID string, view nfd.View) (*nfd.NFD, error)
	UpdateFields(ctx context.Context, name string, fields nfd.UpdateFields) (string, error)
}

// nfdProvider implements libdns.RecordAppender + RecordDeleter
// against the operator's NFD u.dns field. Each Append/Delete is a
// read-modify-write of that single string-valued field, so writes
// are serialized through mu to avoid losing concurrent updates the
// provider issues to itself (e.g. multi-SAN ACME challenges that
// libdns may issue in parallel). Cross-process races against a
// second writer (operator manually editing through the NFD UI, a
// second node holding the same NFD) remain a known risk; document,
// don't try to solve.
type nfdProvider struct {
	svc     nfdSvc
	appID   uint64
	network string
	log     *slog.Logger
	mu      sync.Mutex
}

func init() {
	Register("nfd", buildNFDProvider)
}

func buildNFDProvider(deps Deps, _ map[string]string) (Provider, error) {
	if deps.NFD == nil {
		return nil, errors.New("dns provider 'nfd' requires the NFD service (deps.NFD is nil) — main.go always wires it for the daemon, so this is a programmer error")
	}
	if deps.NFDAppID == 0 {
		return nil, errors.New("dns provider 'nfd' requires the operator's NFD app id (zs.nfd_app_id, normally loaded from the operator box on chain)")
	}
	switch strings.ToLower(strings.TrimSpace(deps.Network)) {
	case "mainnet", "testnet":
	case "":
		return nil, errors.New("dns provider 'nfd' requires algod.network to be set (testnet or mainnet)")
	default:
		return nil, fmt.Errorf("dns provider 'nfd' is not supported on network %q (testnet | mainnet only)", deps.Network)
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	// Identify the provider with a separate "provider" attr rather
	// than overwriting the caller-supplied "component". main.go passes
	// component=tls.dns on deps.Logger; chaining another "component"
	// attr would land both in the record (slog's text handler emits
	// every attr, even on duplicate keys).
	return &nfdProvider{
		svc:     deps.NFD,
		appID:   deps.NFDAppID,
		network: strings.ToLower(strings.TrimSpace(deps.Network)),
		log:     log.With(slog.String("provider", "nfd")),
	}, nil
}

// AppendRecords adds the given records to the operator's NFD u.dns
// field, preserving any entries already present. Returns the input
// records on success.
func (p *nfdProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	name, existing, err := p.fetchDNS(ctx)
	if err != nil {
		return nil, err
	}
	updated := append([]nfd.DNSRecord(nil), existing...)
	for _, r := range recs {
		rr := r.RR()
		rel, err := p.relativeName(name, zone, rr.Name)
		if err != nil {
			return nil, err
		}
		updated = nfd.AddDNSValue(updated, rel, rr.Type, rr.Data, ttlSeconds(rr.TTL))
	}
	if err := p.writeDNS(ctx, name, existing, updated, "append", len(recs)); err != nil {
		return nil, err
	}
	return recs, nil
}

// DeleteRecords removes the given records from the operator's NFD
// u.dns field. Missing records are silently ignored (libdns
// semantics). Returns the input records on success.
func (p *nfdProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	name, existing, err := p.fetchDNS(ctx)
	if err != nil {
		return nil, err
	}
	updated := append([]nfd.DNSRecord(nil), existing...)
	for _, r := range recs {
		rr := r.RR()
		rel, err := p.relativeName(name, zone, rr.Name)
		if err != nil {
			return nil, err
		}
		updated = nfd.RemoveDNSValue(updated, rel, rr.Type, rr.Data)
	}
	if err := p.writeDNS(ctx, name, existing, updated, "delete", len(recs)); err != nil {
		return nil, err
	}
	return recs, nil
}

// fetchDNS resolves the operator's NFD by app id and parses the
// current u.dns array. Returns the NFD name (needed for the
// subsequent UpdateFields call) and the parsed records.
func (p *nfdProvider) fetchDNS(ctx context.Context) (string, []nfd.DNSRecord, error) {
	rec, err := p.svc.Resolve(ctx, strconv.FormatUint(p.appID, 10), nfd.ViewFull)
	if err != nil {
		return "", nil, fmt.Errorf("nfd dns: resolve operator nfd %d: %w", p.appID, err)
	}
	if rec == nil || rec.Name == "" {
		return "", nil, fmt.Errorf("nfd dns: operator nfd %d returned no name", p.appID)
	}
	var raw string
	if rec.Properties != nil {
		raw = rec.Properties.UserDefined["dns"]
	}
	parsed, err := nfd.ParseDNSRecords(raw)
	if err != nil {
		return "", nil, fmt.Errorf("nfd dns: parse u.dns on %s: %w", rec.Name, err)
	}
	return rec.Name, parsed, nil
}

// writeDNS commits updated records to u.dns when they differ from
// existing. Skips the on-chain write (cost + latency) when the set
// is unchanged — important for DeleteRecords on entries the caller
// never registered.
func (p *nfdProvider) writeDNS(ctx context.Context, name string, existing, updated []nfd.DNSRecord, op string, n int) error {
	encExist, err := nfd.EncodeDNSRecords(existing)
	if err != nil {
		return fmt.Errorf("nfd dns: encode existing: %w", err)
	}
	encNew, err := nfd.EncodeDNSRecords(updated)
	if err != nil {
		return fmt.Errorf("nfd dns: encode updated: %w", err)
	}
	if encExist == encNew {
		p.log.DebugContext(ctx, "nfd dns: no-op",
			slog.String("op", op),
			slog.String("nfd", name),
			slog.Int("input_records", n))
		return nil
	}
	txID, err := p.svc.UpdateFields(ctx, name, nfd.UpdateFields{
		UserDefined: map[string]string{"dns": encNew},
	})
	if err != nil {
		return fmt.Errorf("nfd dns: update %s: %w", name, err)
	}
	p.log.InfoContext(ctx, "nfd dns: updated",
		slog.String("op", op),
		slog.String("nfd", name),
		slog.Int("input_records", n),
		slog.Int("total_records", len(updated)),
		slog.String("txid", txID))
	return nil
}

func (p *nfdProvider) relativeName(nfdName, zone, recName string) (string, error) {
	fqdn := libdns.AbsoluteName(recName, zone)
	rel, err := nfd.RelativeName(p.network, nfdName, fqdn)
	if err != nil {
		return "", fmt.Errorf("nfd dns: %w", err)
	}
	return rel, nil
}

func ttlSeconds(d time.Duration) int {
	if d <= 0 {
		return 0
	}
	return int(d / time.Second)
}
