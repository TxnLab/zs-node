/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

// DNSRecord is one entry in the JSON array stored in the NFD's
// `userDefined.dns` (a.k.a. `u.dns`) field. Example value (with two
// records):
//
//	[
//	  {"name":"@",   "rrData":["127.0.0.1"],            "type":"a",   "ttl":3600},
//	  {"name":"node","rrData":["10 5 14682 localhost"], "type":"srv", "ttl":60}
//	]
//
// Names are partially qualified, relative to the NFD's public DNS
// apex (e.g. "patrick.algo.xyz" on mainnet); "@" is the apex itself.
// Type is always lowercase. rrData carries one entry per RDATA value
// — multiple values for the same (name, type) pair share a single
// record entry rather than appearing as separate records.
type DNSRecord struct {
	Name   string   `json:"name"`
	RRData []string `json:"rrData"`
	Type   string   `json:"type"`
	TTL    int      `json:"ttl"`
}

// Lower-cased RR-type tokens used for DNSRecord.Type values. The
// helper functions in this package normalize callers' inputs to
// lowercase, but call sites that need to compare or write a known
// type should reach for these constants instead of duplicating the
// string literal.
const (
	RRTypeA    = "a"
	RRTypeAAAA = "aaaa"
)

// ParseDNSRecords decodes the raw u.dns string. An empty input yields
// (nil, nil) — common for newly minted NFDs that haven't published
// any records yet.
func ParseDNSRecords(raw string) ([]DNSRecord, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []DNSRecord
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("nfd: decode u.dns: %w", err)
	}
	return out, nil
}

// EncodeDNSRecords serializes records back into the u.dns JSON shape.
// An empty/nil slice encodes as "[]" so callers can clear the field
// by passing nil.
func EncodeDNSRecords(recs []DNSRecord) (string, error) {
	if len(recs) == 0 {
		return "[]", nil
	}
	b, err := json.Marshal(recs)
	if err != nil {
		return "", fmt.Errorf("nfd: encode u.dns: %w", err)
	}
	return string(b), nil
}

// AddDNSValue adds a single rrData value for (name, type). If an entry
// for that (name, type) already exists, the value is appended (skipped
// when already present) and the entry's TTL is updated to ttl. If no
// entry exists, a new one is created. The returned slice is never
// aliased with the input.
//
// Matching identity: (lowercase type, name). Values are compared
// byte-for-byte after trimming surrounding whitespace.
func AddDNSValue(recs []DNSRecord, name, typ string, value string, ttl int) []DNSRecord {
	typ = strings.ToLower(typ)
	value = strings.TrimSpace(value)
	out := make([]DNSRecord, len(recs))
	copy(out, recs)
	for i := range out {
		if out[i].Name == name && strings.ToLower(out[i].Type) == typ {
			for _, v := range out[i].RRData {
				if strings.TrimSpace(v) == value {
					out[i].TTL = ttl
					return out
				}
			}
			out[i].RRData = append(append([]string(nil), out[i].RRData...), value)
			out[i].TTL = ttl
			return out
		}
	}
	return append(out, DNSRecord{
		Name:   name,
		Type:   typ,
		RRData: []string{value},
		TTL:    ttl,
	})
}

// RemoveDNSValue removes a single rrData value from the (name, type)
// entry. If the entry's rrData becomes empty after removal, the whole
// entry is dropped. Missing entries / values are silently ignored
// (matching libdns DeleteRecords semantics).
func RemoveDNSValue(recs []DNSRecord, name, typ string, value string) []DNSRecord {
	typ = strings.ToLower(typ)
	value = strings.TrimSpace(value)
	out := make([]DNSRecord, 0, len(recs))
	for _, r := range recs {
		if r.Name == name && strings.ToLower(r.Type) == typ {
			kept := make([]string, 0, len(r.RRData))
			for _, v := range r.RRData {
				if strings.TrimSpace(v) == value {
					continue
				}
				kept = append(kept, v)
			}
			if len(kept) == 0 {
				continue
			}
			r.RRData = kept
		}
		out = append(out, r)
	}
	return out
}

// RemoveDNSEntry removes every rrData value under (name, type),
// dropping the entry entirely. Used by the admin CLI's `delete`
// command when no specific value is given.
func RemoveDNSEntry(recs []DNSRecord, name, typ string) []DNSRecord {
	typ = strings.ToLower(typ)
	out := make([]DNSRecord, 0, len(recs))
	for _, r := range recs {
		if r.Name == name && strings.ToLower(r.Type) == typ {
			continue
		}
		out = append(out, r)
	}
	return out
}

// SortDNSRecords sorts records by (name, type) for stable on-chain
// output. Callers that care about wire-byte stability across writes
// should sort before encoding.
func SortDNSRecords(recs []DNSRecord) {
	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Name != recs[j].Name {
			return recs[i].Name < recs[j].Name
		}
		return strings.ToLower(recs[i].Type) < strings.ToLower(recs[j].Type)
	})
}

// PublicDomainSuffix returns the public DNS suffix NFDs are reachable
// under on the given network: "algo.xyz" on mainnet, "dotalgo.io" on
// testnet. betanet/localnet have none. PublicSuffix prepends an NFD's
// base name to this.
func PublicDomainSuffix(network string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "":
		return "", fmt.Errorf("nfd: network is required (mainnet | testnet)")
	case "mainnet":
		return "algo.xyz", nil
	case "testnet":
		return "dotalgo.io", nil
	case "betanet":
		return "", fmt.Errorf("nfd: no public DNS suffix configured for betanet")
	case "localnet":
		return "", fmt.Errorf("nfd: dns is disabled on localnet")
	default:
		return "", fmt.Errorf("nfd: unknown network %q", network)
	}
}

// PublicSuffix returns the public DNS apex an NFD is reachable under
// for the given network. The mapping is:
//
//	mainnet  patrick.algo  -> patrick.algo.xyz
//	testnet  patrick.algo  -> patrick.dotalgo.io
//	betanet                -> error (no DNS suffix)
//	localnet               -> error (DNS disabled)
//
// Sub-NFD names (e.g. "node.patrick.algo") are preserved:
//
//	mainnet  node.patrick.algo  -> node.patrick.algo.xyz
//	testnet  node.patrick.algo  -> node.patrick.dotalgo.io
func PublicSuffix(network, nfdName string) (string, error) {
	if !strings.HasSuffix(nfdName, ".algo") {
		return "", fmt.Errorf("nfd: name %q does not end in .algo", nfdName)
	}
	base := strings.TrimSuffix(nfdName, ".algo")
	if base == "" {
		return "", fmt.Errorf("nfd: name %q has empty base", nfdName)
	}
	suffix, err := PublicDomainSuffix(network)
	if err != nil {
		return "", err
	}
	return base + "." + suffix, nil
}

// RecordName maps a node-local record label to the DNSRecord.Name to
// write in u.dns: an empty label selects the apex ("@"); any other
// value is the label verbatim. This is the single source of truth for
// the apex-vs-named-record decision — the ip_sync loop and the nfd-dns
// CLI both call it so neither re-derives the "" -> "@" rule. Pass a
// label already accepted by ValidateRecordLabel.
func RecordName(label string) string {
	label = strings.TrimSpace(label)
	if label == "" {
		return "@"
	}
	return label
}

// RecordFQDN returns the public FQDN the node is reachable at: the NFD's
// public suffix when label is empty (apex), otherwise
// "<label>.<public-suffix>". For example base.algo with label "node1"
// on mainnet yields node1.base.algo.xyz. Errors propagate from
// PublicSuffix (betanet/localnet have no public DNS suffix).
func RecordFQDN(network, nfdName, label string) (string, error) {
	suffix, err := PublicSuffix(network, nfdName)
	if err != nil {
		return "", err
	}
	label = strings.TrimSpace(label)
	if label == "" {
		return suffix, nil
	}
	return label + "." + suffix, nil
}

// labelRE matches a single DNS label: 1-63 chars of lowercase letters /
// digits, with internal hyphens only (no leading or trailing hyphen).
var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidateRecordLabel validates a node-local record label — the
// zs.nfd_record_name config value and the nfd-dns set-apex --name
// flag. An empty label is valid and selects the apex. Otherwise the
// label must be a dot-separated sequence of lowercase DNS labels (e.g.
// "node1" or "api.node1"), each 1-63 chars of [a-z0-9] with internal
// hyphens only. The literal "@" is rejected (leave the value empty for
// the apex) and a value ending in ".algo" is rejected with a pointer at
// nfd_app_id, since that's a full NFD name rather than a record label.
//
// Uppercase is rejected rather than lowercased: DNSRecord.Name
// comparisons downstream (AddDNSValue / RemoveDNSEntry / the ip_sync
// recordMatches check) are case-sensitive, so silently lowercasing here
// would let an operator hand-edit "Node1" in the NFD UI while the node
// writes "node1", producing two divergent entries.
func ValidateRecordLabel(label string) error {
	if strings.TrimSpace(label) == "" {
		return nil
	}
	if label != strings.TrimSpace(label) {
		return fmt.Errorf("nfd: record label %q has surrounding whitespace", label)
	}
	if label == "@" {
		return fmt.Errorf("nfd: record label %q is invalid; leave nfd_record_name empty for the apex", label)
	}
	if strings.HasSuffix(label, ".algo") {
		return fmt.Errorf("nfd: record label %q looks like a full NFD name; set the NFD via nfd_app_id and use a bare label here (e.g. \"node1\")", label)
	}
	for _, seg := range strings.Split(label, ".") {
		if !labelRE.MatchString(seg) {
			return fmt.Errorf("nfd: record label %q has invalid segment %q (each segment must be 1-63 chars of lowercase letters, digits, or internal hyphens)", label, seg)
		}
	}
	return nil
}

// BuildOperatorURL returns the canonical operator base URL for the node
// on the given network: "https://<host>:<port>", where host is the
// FQDN from RecordFQDN (the NFD's public DNS apex, or
// "<label>.<apex>" when label is non-empty) and port is the port
// component of the node's HTTP listen address. The ip_sync URL
// reconcile loop publishes this onto NodeRecord.baseUrl via the
// contract's updateNodeUrl method.
//
// label is the node-local record label (see RecordName / RecordFQDN);
// "" means the apex. listenAddr accepts either the bare-port form
// (":9090") or a full host:port form ("127.0.0.1:9090"); only the port
// matters since the hostname is always NFD-derived. Errors when the
// network has no public DNS suffix (betanet, localnet — via
// RecordFQDN) or when listenAddr is unparseable / has no port.
func BuildOperatorURL(network, nfdName, label, listenAddr string) (string, error) {
	host, err := RecordFQDN(network, nfdName, label)
	if err != nil {
		return "", err
	}
	_, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil {
		return "", fmt.Errorf("nfd: parse listen addr %q: %w", listenAddr, err)
	}
	if port == "" {
		return "", fmt.Errorf("nfd: listen addr %q has empty port", listenAddr)
	}
	return "https://" + host + ":" + port, nil
}

// RelativeName converts a fully-qualified domain name into its
// NFD-relative form (the value placed in DNSRecord.Name). Examples
// for nfdName="patrick.algo" on mainnet (apex "patrick.algo.xyz"):
//
//	patrick.algo.xyz                       -> "@"
//	_acme-challenge.patrick.algo.xyz       -> "_acme-challenge"
//	_acme-challenge.node.patrick.algo.xyz  -> "_acme-challenge.node"
//
// Returns an error when fqdn is not under the NFD's public suffix
// (e.g. caller passed an unrelated zone).
func RelativeName(network, nfdName, fqdn string) (string, error) {
	suffix, err := PublicSuffix(network, nfdName)
	if err != nil {
		return "", err
	}
	fqdn = strings.TrimSuffix(strings.TrimSpace(fqdn), ".")
	if fqdn == "" {
		return "", fmt.Errorf("nfd: fqdn is empty")
	}
	if fqdn == suffix {
		return "@", nil
	}
	if strings.HasSuffix(fqdn, "."+suffix) {
		return strings.TrimSuffix(fqdn, "."+suffix), nil
	}
	return "", fmt.Errorf("nfd: fqdn %q is not under suffix %q (nfd %q on %q)", fqdn, suffix, nfdName, network)
}
