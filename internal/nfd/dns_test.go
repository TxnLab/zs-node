/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package nfd

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseDNSRecords_EmptyAndWhitespace(t *testing.T) {
	for _, in := range []string{"", "  ", "\n\t"} {
		out, err := ParseDNSRecords(in)
		if err != nil {
			t.Fatalf("ParseDNSRecords(%q): %v", in, err)
		}
		if out != nil {
			t.Errorf("ParseDNSRecords(%q) = %v, want nil", in, out)
		}
	}
}

func TestParseDNSRecords_RoundTrip(t *testing.T) {
	raw := `[{"name":"@","rrData":["127.0.0.1"],"type":"a","ttl":3600},{"name":"node","rrData":["10 5 14682 localhost"],"type":"srv","ttl":60}]`
	recs, err := ParseDNSRecords(raw)
	if err != nil {
		t.Fatalf("ParseDNSRecords: %v", err)
	}
	want := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"127.0.0.1"}, TTL: 3600},
		{Name: "node", Type: "srv", RRData: []string{"10 5 14682 localhost"}, TTL: 60},
	}
	if !reflect.DeepEqual(recs, want) {
		t.Fatalf("records:\n got %#v\nwant %#v", recs, want)
	}
	enc, err := EncodeDNSRecords(recs)
	if err != nil {
		t.Fatalf("EncodeDNSRecords: %v", err)
	}
	if enc != raw {
		t.Errorf("encode:\n got  %s\nwant %s", enc, raw)
	}
}

func TestEncodeDNSRecords_EmptyIsBracketBracket(t *testing.T) {
	enc, err := EncodeDNSRecords(nil)
	if err != nil {
		t.Fatalf("EncodeDNSRecords(nil): %v", err)
	}
	if enc != "[]" {
		t.Errorf("EncodeDNSRecords(nil) = %q, want %q", enc, "[]")
	}
}

func TestAddDNSValue_NewEntry(t *testing.T) {
	recs := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"127.0.0.1"}, TTL: 3600},
	}
	out := AddDNSValue(recs, "_acme-challenge", "TXT", "tok123", 60)
	if len(out) != 2 {
		t.Fatalf("len(out) = %d, want 2", len(out))
	}
	got := out[1]
	if got.Name != "_acme-challenge" || got.Type != "txt" || got.TTL != 60 ||
		!reflect.DeepEqual(got.RRData, []string{"tok123"}) {
		t.Errorf("appended record:\n got %#v", got)
	}
	// input unchanged
	if len(recs) != 1 {
		t.Errorf("input mutated: len = %d, want 1", len(recs))
	}
}

func TestAddDNSValue_AppendsToExisting(t *testing.T) {
	recs := []DNSRecord{
		{Name: "_acme-challenge", Type: "txt", RRData: []string{"tok-a"}, TTL: 60},
	}
	out := AddDNSValue(recs, "_acme-challenge", "txt", "tok-b", 60)
	if len(out) != 1 {
		t.Fatalf("len(out) = %d, want 1", len(out))
	}
	want := []string{"tok-a", "tok-b"}
	if !reflect.DeepEqual(out[0].RRData, want) {
		t.Errorf("rrData:\n got %v\nwant %v", out[0].RRData, want)
	}
}

func TestAddDNSValue_DuplicateValueIsNoOpButRefreshesTTL(t *testing.T) {
	recs := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"127.0.0.1"}, TTL: 60},
	}
	out := AddDNSValue(recs, "@", "a", "127.0.0.1", 3600)
	if len(out) != 1 || len(out[0].RRData) != 1 {
		t.Fatalf("got %#v, want single record with single value", out)
	}
	if out[0].TTL != 3600 {
		t.Errorf("TTL = %d, want 3600 (set by latest call)", out[0].TTL)
	}
}

func TestRemoveDNSValue_PreservesUnrelated(t *testing.T) {
	recs := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"127.0.0.1"}, TTL: 3600},
		{Name: "_acme-challenge", Type: "txt", RRData: []string{"tok-a", "tok-b"}, TTL: 60},
	}
	out := RemoveDNSValue(recs, "_acme-challenge", "TXT", "tok-a")
	if len(out) != 2 {
		t.Fatalf("len(out) = %d, want 2", len(out))
	}
	if !reflect.DeepEqual(out[0], recs[0]) {
		t.Errorf("first record changed: got %#v", out[0])
	}
	if !reflect.DeepEqual(out[1].RRData, []string{"tok-b"}) {
		t.Errorf("second record rrData: got %v, want [tok-b]", out[1].RRData)
	}
}

func TestRemoveDNSValue_LastValueDropsEntry(t *testing.T) {
	recs := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"127.0.0.1"}, TTL: 3600},
		{Name: "_acme-challenge", Type: "txt", RRData: []string{"only"}, TTL: 60},
	}
	out := RemoveDNSValue(recs, "_acme-challenge", "txt", "only")
	if len(out) != 1 {
		t.Fatalf("len(out) = %d, want 1 (entry should drop when rrData empties)", len(out))
	}
	if out[0].Name != "@" {
		t.Errorf("wrong record kept: %#v", out[0])
	}
}

func TestRemoveDNSValue_MissingIsNoOp(t *testing.T) {
	recs := []DNSRecord{{Name: "@", Type: "a", RRData: []string{"1.2.3.4"}, TTL: 60}}
	out := RemoveDNSValue(recs, "_acme-challenge", "txt", "nope")
	if !reflect.DeepEqual(out, recs) {
		t.Errorf("missing-value remove changed records:\n got %#v\nwant %#v", out, recs)
	}
}

func TestRemoveDNSEntry(t *testing.T) {
	recs := []DNSRecord{
		{Name: "@", Type: "a", RRData: []string{"1.2.3.4"}, TTL: 60},
		{Name: "node", Type: "srv", RRData: []string{"10 5 14682 localhost"}, TTL: 60},
	}
	out := RemoveDNSEntry(recs, "node", "SRV")
	if len(out) != 1 || out[0].Name != "@" {
		t.Errorf("RemoveDNSEntry: %#v", out)
	}
}

func TestPublicDomainSuffix(t *testing.T) {
	cases := []struct {
		network, want string
		wantErr       bool
	}{
		{"mainnet", "algo.xyz", false},
		{"MainNet", "algo.xyz", false},
		{"testnet", "dotalgo.io", false},
		{" testnet ", "dotalgo.io", false},
		{"", "", true},
		{"betanet", "", true},
		{"localnet", "", true},
		{"mars", "", true},
	}
	for _, tc := range cases {
		got, err := PublicDomainSuffix(tc.network)
		if (err != nil) != tc.wantErr {
			t.Errorf("PublicDomainSuffix(%q): err=%v wantErr=%v", tc.network, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("PublicDomainSuffix(%q) = %q, want %q", tc.network, got, tc.want)
		}
	}
}

func TestPublicSuffix(t *testing.T) {
	cases := []struct {
		network, nfd, want string
		wantErr            bool
	}{
		{"mainnet", "patrick.algo", "patrick.algo.xyz", false},
		{"", "patrick.algo", "", true}, // empty network is rejected — callers must select mainnet or testnet explicitly
		{"MainNet", "patrick.algo", "patrick.algo.xyz", false},
		{"testnet", "patrick.algo", "patrick.dotalgo.io", false},
		{"testnet", "node.patrick.algo", "node.patrick.dotalgo.io", false},
		{"mainnet", "node.patrick.algo", "node.patrick.algo.xyz", false},
		{"localnet", "patrick.algo", "", true},
		{"betanet", "patrick.algo", "", true},
		{"mars", "patrick.algo", "", true},
		{"mainnet", "patrick", "", true}, // no .algo suffix
		{"mainnet", ".algo", "", true},   // empty base
	}
	for _, tc := range cases {
		got, err := PublicSuffix(tc.network, tc.nfd)
		if (err != nil) != tc.wantErr {
			t.Errorf("PublicSuffix(%q,%q): err=%v wantErr=%v", tc.network, tc.nfd, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("PublicSuffix(%q,%q) = %q, want %q", tc.network, tc.nfd, got, tc.want)
		}
	}
}

func TestBuildOperatorURL(t *testing.T) {
	cases := []struct {
		name, network, nfd, label, listen, want string
		wantErr                                 bool
	}{
		{"testnet bare colon port", "testnet", "patrick.algo", "", ":9090", "https://patrick.dotalgo.io:9090", false},
		{"mainnet bare colon port", "mainnet", "patrick.algo", "", ":443", "https://patrick.algo.xyz:443", false},
		{"testnet host port", "testnet", "patrick.algo", "", "127.0.0.1:9090", "https://patrick.dotalgo.io:9090", false},
		{"testnet wildcard host", "testnet", "patrick.algo", "", "0.0.0.0:8080", "https://patrick.dotalgo.io:8080", false},
		// IPv6 literal listen addr: SplitHostPort unwraps the brackets,
		// the function discards the host (the public URL hostname is
		// always NFD-derived), and only the port survives.
		{"ipv6 host literal", "testnet", "patrick.algo", "", "[::1]:9090", "https://patrick.dotalgo.io:9090", false},
		{"testnet sub-nfd", "testnet", "node.patrick.algo", "", ":9090", "https://node.patrick.dotalgo.io:9090", false},
		// label (RR mode): prepended to the public suffix.
		{"mainnet labelled", "mainnet", "patrick.algo", "node1", ":9443", "https://node1.patrick.algo.xyz:9443", false},
		{"testnet labelled", "testnet", "patrick.algo", "node1", ":9090", "https://node1.patrick.dotalgo.io:9090", false},
		{"testnet dotted label", "testnet", "patrick.algo", "api.node1", ":9090", "https://api.node1.patrick.dotalgo.io:9090", false},
		{"localnet rejected", "localnet", "patrick.algo", "", ":9090", "", true}, // PublicSuffix error
		{"betanet rejected", "betanet", "patrick.algo", "", ":9090", "", true},
		{"unknown network rejected", "mars", "patrick.algo", "", ":9090", "", true},
		{"missing .algo rejected", "testnet", "patrick", "", ":9090", "", true},
		{"empty listen rejected", "testnet", "patrick.algo", "", "", "", true},
		{"no port rejected", "testnet", "patrick.algo", "", "127.0.0.1", "", true},
		{"only colon rejected", "testnet", "patrick.algo", "", ":", "", true}, // SplitHostPort accepts but port is empty
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := BuildOperatorURL(tc.network, tc.nfd, tc.label, tc.listen)
			if (err != nil) != tc.wantErr {
				t.Fatalf("BuildOperatorURL(%q,%q,%q,%q): err=%v wantErr=%v", tc.network, tc.nfd, tc.label, tc.listen, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("BuildOperatorURL(%q,%q,%q,%q) = %q, want %q", tc.network, tc.nfd, tc.label, tc.listen, got, tc.want)
			}
		})
	}
}

func TestRecordName(t *testing.T) {
	cases := []struct{ label, want string }{
		{"", "@"},
		{"   ", "@"},
		{"node1", "node1"},
		{"  node1  ", "node1"},
		{"api.node1", "api.node1"},
	}
	for _, tc := range cases {
		if got := RecordName(tc.label); got != tc.want {
			t.Errorf("RecordName(%q) = %q, want %q", tc.label, got, tc.want)
		}
	}
}

func TestRecordFQDN(t *testing.T) {
	cases := []struct {
		name, network, nfd, label, want string
		wantErr                         bool
	}{
		{"apex empty", "mainnet", "patrick.algo", "", "patrick.algo.xyz", false},
		{"apex whitespace", "mainnet", "patrick.algo", "  ", "patrick.algo.xyz", false},
		{"labelled mainnet", "mainnet", "patrick.algo", "node1", "node1.patrick.algo.xyz", false},
		{"labelled testnet", "testnet", "patrick.algo", "node1", "node1.patrick.dotalgo.io", false},
		{"dotted label", "testnet", "patrick.algo", "api.node1", "api.node1.patrick.dotalgo.io", false},
		{"sub-nfd plus label", "mainnet", "node.patrick.algo", "api", "api.node.patrick.algo.xyz", false},
		{"localnet rejected", "localnet", "patrick.algo", "node1", "", true},
		{"betanet rejected", "betanet", "patrick.algo", "", "", true},
		{"missing .algo rejected", "mainnet", "patrick", "node1", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := RecordFQDN(tc.network, tc.nfd, tc.label)
			if (err != nil) != tc.wantErr {
				t.Fatalf("RecordFQDN(%q,%q,%q): err=%v wantErr=%v", tc.network, tc.nfd, tc.label, err, tc.wantErr)
			}
			if got != tc.want {
				t.Fatalf("RecordFQDN(%q,%q,%q) = %q, want %q", tc.network, tc.nfd, tc.label, got, tc.want)
			}
		})
	}
}

func TestValidateRecordLabel(t *testing.T) {
	cases := []struct {
		name, label string
		wantErr     bool
	}{
		{"empty ok (apex)", "", false},
		{"whitespace-only ok (apex)", "   ", false},
		{"single label", "node1", false},
		{"hyphenated", "node-1", false},
		{"dotted labels", "api.node1", false},
		{"digits only", "01", false},
		{"max length segment", strings.Repeat("a", 63), false},
		{"uppercase rejected", "Node1", true},
		{"at sign rejected", "@", true},
		{"trailing .algo rejected", "node1.base.algo", true},
		{"bare .algo rejected", "patrick.algo", true},
		{"leading hyphen rejected", "-node1", true},
		{"trailing hyphen rejected", "node1-", true},
		{"empty segment rejected", "api..node1", true},
		{"leading dot rejected", ".node1", true},
		{"trailing dot rejected", "node1.", true},
		{"embedded space rejected", "node 1", true},
		{"surrounding space rejected", " node1 ", true},
		{"over-63 segment rejected", strings.Repeat("a", 64), true},
		{"underscore rejected", "_node1", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateRecordLabel(tc.label)
			if (err != nil) != tc.wantErr {
				t.Fatalf("ValidateRecordLabel(%q): err=%v wantErr=%v", tc.label, err, tc.wantErr)
			}
		})
	}
}

func TestRelativeName(t *testing.T) {
	cases := []struct {
		network, nfd, fqdn, want string
		wantErr                  bool
	}{
		{"mainnet", "patrick.algo", "patrick.algo.xyz", "@", false},
		{"mainnet", "patrick.algo", "patrick.algo.xyz.", "@", false},
		{"mainnet", "patrick.algo", "_acme-challenge.patrick.algo.xyz", "_acme-challenge", false},
		{"mainnet", "patrick.algo", "_acme-challenge.node.patrick.algo.xyz", "_acme-challenge.node", false},
		{"testnet", "patrick.algo", "node.patrick.dotalgo.io", "node", false},
		// RR-mode (label "node1" published in parent NFD base.algo): the
		// ACME DNS-01 provider resolves the labelled cert domain and its
		// challenge name against the parent NFD with no provider change.
		{"mainnet", "base.algo", "node1.base.algo.xyz", "node1", false},
		{"mainnet", "base.algo", "_acme-challenge.node1.base.algo.xyz", "_acme-challenge.node1", false},
		{"mainnet", "patrick.algo", "unrelated.example.com", "", true},
		{"localnet", "patrick.algo", "patrick.algo.xyz", "", true}, // no suffix on localnet
	}
	for _, tc := range cases {
		got, err := RelativeName(tc.network, tc.nfd, tc.fqdn)
		if (err != nil) != tc.wantErr {
			t.Errorf("RelativeName(%q,%q,%q): err=%v wantErr=%v", tc.network, tc.nfd, tc.fqdn, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("RelativeName(%q,%q,%q) = %q, want %q", tc.network, tc.nfd, tc.fqdn, got, tc.want)
		}
	}
}

func TestSortDNSRecords(t *testing.T) {
	recs := []DNSRecord{
		{Name: "node", Type: "srv"},
		{Name: "@", Type: "txt"},
		{Name: "@", Type: "a"},
	}
	SortDNSRecords(recs)
	wantOrder := []struct{ name, typ string }{
		{"@", "a"}, {"@", "txt"}, {"node", "srv"},
	}
	for i, w := range wantOrder {
		if recs[i].Name != w.name || recs[i].Type != w.typ {
			t.Errorf("[%d] got (%s,%s), want (%s,%s)", i, recs[i].Name, recs[i].Type, w.name, w.typ)
		}
	}
}
