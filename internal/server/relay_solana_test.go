/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

var relayProgram = solana.PublicKey{7}

// relayCluster is a program holding operators 1 and 3, active, and 2,
// evicted, each with nodes at the given base URLs.
func relayCluster(nodes map[[2]uint64]string) *solanafake.Chain {
	c := &solanafake.Chain{Accounts: map[solana.PublicKey]*rpc.Account{
		{1, 1}: solanafake.RegisteredOperator(relayProgram, 1, zsescrow.OperatorStatusActive),
		{1, 2}: solanafake.RegisteredOperator(relayProgram, 2, zsescrow.OperatorStatusEvicted),
		{1, 3}: solanafake.RegisteredOperator(relayProgram, 3, zsescrow.OperatorStatusActive),
	}}
	var i byte
	for id, url := range nodes {
		i++
		c.Accounts[solana.PublicKey{2, i}] = solanafake.RegisteredNode(relayProgram, id[0], id[1], url)
	}
	return c
}

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// The directory holds the nodes payers route to, at the URLs they read: an
// evicted operator's node keeps its account and its URL, and is left out.
func TestSolanaRelayDirectory_HoldsTheNodesPayersRouteTo(t *testing.T) {
	c := relayCluster(map[[2]uint64]string{
		{1, 1}: "https://one.example/",
		{2, 1}: "https://evicted.example",
		{3, 5}: "http://three.example:8080\x00\x00",
		{3, 6}: "file:///etc/passwd",
	})
	dir := NewSolanaRelayDirectory(c, relayProgram, quietLog())
	for _, tc := range []struct {
		op, node uint64
		want     string
	}{
		{1, 1, "https://one.example"},
		{2, 1, ""},
		{3, 5, "http://three.example:8080"},
		{3, 6, ""},
		{1, 2, ""},
	} {
		got, ok := dir.BaseURL(t.Context(), tc.op, tc.node)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("BaseURL(%d, %d) = %q, %v; want %q", tc.op, tc.node, got, ok, tc.want)
		}
	}
}

// An undecodable node fails the read rather than drop the node, so a
// directory that read once keeps that snapshot.
func TestSolanaRelayDirectory_UndecodableNodeFailsTheRead(t *testing.T) {
	c := relayCluster(map[[2]uint64]string{{1, 1}: "https://one.example"})
	bad := solanafake.RegisteredNode(relayProgram, 3, 1, "https://three.example")
	bad.Data = bad.Data[:40]
	c.Accounts[solana.PublicKey{3}] = bad
	if got, err := fetchSolanaNodes(t.Context(), &zs.SolanaChainReader{RPC: c, Program: relayProgram, Log: quietLog()}); err == nil {
		t.Fatalf("got %+v, want the read refused", got)
	}
}

// A Solana node registers the relay route over the program's directory: a
// registered node is forwarded to, and an unknown one is the relay's refusal
// rather than the mux's 404.
func TestSolanaRelay_RouteForwardsToARegisteredNode(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"models":[]}`))
	}))
	defer target.Close()
	c := relayCluster(map[[2]uint64]string{{1, 1}: target.URL})
	cfg := &config.Config{Zs: config.HayaiConfig{OperatorID: 3, NodeID: 1, RelayOnly: true, AllowPrivateRelayTargets: true}}
	s := NewWithOptions(cfg, quietLog(), nil, nil, Options{
		Solana: &SolanaRail{RPC: c, Program: relayProgram, Config: &zsescrow.Config{}},
	})
	t.Cleanup(s.Close)

	relay := func(op string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, wire.RelayPath, nil)
		req.Header.Set(wire.RelayTargetHeader, op)
		req.Header.Set(wire.RelayTargetNodeHeader, "1")
		req.Header.Set(wire.RelayPathHeader, "/v1/zs/details")
		req.Header.Set(wire.RelayMethodHeader, http.MethodGet)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	if rec := relay("1"); rec.Code != http.StatusOK || rec.Body.String() != `{"models":[]}` {
		t.Fatalf("relay to 1/1: %d %s", rec.Code, rec.Body)
	}
	rec := relay("2")
	var e struct {
		Error struct{ Code string } `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Error.Code != "relay_unknown_target" {
		t.Fatalf("relay to evicted 2/1: %d %s, want relay_unknown_target", rec.Code, rec.Body)
	}
}
