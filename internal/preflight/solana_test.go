/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package preflight

import (
	"context"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

var testNode = solanafake.Node{
	Program: solana.PublicKey{1}, Mint: solana.PublicKey{5}, Owner: solana.PublicKey{2}, Signing: solana.PublicKey{3}, Vault: solana.PublicKey{4},
	OperatorID: 7, NodeID: 2,
}

func solanaConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Chain = config.ChainConfig{ResolvedRail: ticket.RailSolana, ResolvedRPCURL: "http://rpc.test", ResolvedProgram: testNode.Program}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = testNode.OperatorID, testNode.NodeID
	return cfg
}

func TestLoadSolanaNode_FillsFromTheAccounts(t *testing.T) {
	cfg := solanaConfig()
	id, err := LoadSolanaNode(context.Background(), cfg, solanafake.Healthy(testNode))
	if err != nil {
		t.Fatalf("LoadSolanaNode: %v", err)
	}
	if cfg.Zs.OwnerAddr != testNode.Owner.String() || cfg.Zs.SigningAddr != testNode.Signing.String() {
		t.Errorf("owner %s, signing %s; want the operator's owner and the node's signing key", cfg.Zs.OwnerAddr, cfg.Zs.SigningAddr)
	}
	if id.Config == nil || id.Operator == nil || id.Node == nil || id.Node.Vault != testNode.Vault {
		t.Errorf("identity = %+v", id)
	}
}

func TestLoadSolanaNode_ExplicitAddresses(t *testing.T) {
	t.Run("owner kept", func(t *testing.T) {
		cfg := solanaConfig()
		cfg.Zs.OwnerAddr = solana.PublicKey{8}.String()
		if _, err := LoadSolanaNode(context.Background(), cfg, solanafake.Healthy(testNode)); err != nil {
			t.Fatal(err)
		}
		if cfg.Zs.OwnerAddr != (solana.PublicKey{8}).String() {
			t.Errorf("owner = %s, want the configured one", cfg.Zs.OwnerAddr)
		}
	})
	t.Run("the node's signing key", func(t *testing.T) {
		cfg := solanaConfig()
		cfg.Zs.SigningAddr = testNode.Signing.String()
		if _, err := LoadSolanaNode(context.Background(), cfg, solanafake.Healthy(testNode)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("another signing key", func(t *testing.T) {
		cfg := solanaConfig()
		cfg.Zs.SigningAddr = solana.PublicKey{9}.String()
		_, err := LoadSolanaNode(context.Background(), cfg, solanafake.Healthy(testNode))
		if err == nil || !strings.Contains(err.Error(), "is not node 7/2's signing key on chain") {
			t.Errorf("err = %v, want the signing key refused", err)
		}
	})
}

func TestLoadSolanaNode_Refusals(t *testing.T) {
	d := zsescrow.Deployment{Program: testNode.Program}
	cases := map[string]struct {
		damage func(*solanafake.Chain)
		want   string
	}{
		"no program":                {func(c *solanafake.Chain) { delete(c.Accounts, testNode.Program) }, "is not deployed at http://rpc.test"},
		"not a program":             {func(c *solanafake.Chain) { c.Accounts[testNode.Program].Executable = false }, "is not executable"},
		"no Config":                 {func(c *solanafake.Chain) { delete(c.Accounts, d.Config()) }, "has no Config"},
		"no operator":               {func(c *solanafake.Chain) { delete(c.Accounts, d.Operator(7)) }, "operator 7 not found on chain"},
		"no node":                   {func(c *solanafake.Chain) { delete(c.Accounts, d.Node(7, 2)) }, "node 7/2 not found on chain"},
		"no vault":                  {func(c *solanafake.Chain) { delete(c.Accounts, testNode.Vault) }, "vault " + testNode.Vault.String() + " does not exist"},
		"not a node":                {func(c *solanafake.Chain) { c.Accounts[d.Node(7, 2)].Data[0]++ }, "decode node 7/2"},
		"not a Config":              {func(c *solanafake.Chain) { c.Accounts[d.Config()].Data[0]++ }, "decode Config"},
		"not an operator":           {func(c *solanafake.Chain) { c.Accounts[d.Operator(7)].Data[0]++ }, "decode operator 7"},
		"node of another version":   {func(c *solanafake.Chain) { c.Accounts[d.Node(7, 2)].Data[8]++ }, "decode node 7/2"},
		"vault not a token account": {func(c *solanafake.Chain) { c.Accounts[testNode.Vault].Owner = testNode.Program }, "is not a token account"},
		"vault not decodable":       {func(c *solanafake.Chain) { c.Accounts[testNode.Vault].Data = []byte{1} }, "decode node 7/2's vault"},
		"vault of another mint":     {func(c *solanafake.Chain) { c.Accounts[testNode.Vault].Data[0]++ }, "not the escrow's USDC"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := solanafake.Healthy(testNode)
			tc.damage(c)
			_, err := LoadSolanaNode(context.Background(), solanaConfig(), c)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want one containing %q", err, tc.want)
			}
		})
	}
}

// The boot floor is one ending's fee over the reserve payers subtract, and
// under their routing floor, so a key too thin to be routed to still boots
// to settle.
func TestVerifySolanaSigningBalance(t *testing.T) {
	if MinSolanaSigningLamports >= selection.MinSignerSpendableLamports {
		t.Fatalf("the boot floor %d is not under the routing floor %d", MinSolanaSigningLamports, selection.MinSignerSpendableLamports)
	}
	floor := balance.SolanaSignerReserveLamports + MinSolanaSigningLamports
	for _, tc := range []struct {
		lamports uint64
		ok       bool
	}{{0, false}, {balance.SolanaSignerReserveLamports, false}, {floor - 1, false}, {floor, true},
		{balance.SolanaSignerReserveLamports + selection.MinSignerSpendableLamports - 1, true}, {balance.LamportsPerSOL, true}} {
		c := &solanafake.Chain{Balances: map[solana.PublicKey]uint64{testNode.Signing: tc.lamports}}
		err := VerifySolanaSigningBalance(context.Background(), c, testNode.Signing)
		if (err == nil) != tc.ok {
			t.Errorf("%d lamports: err = %v, want ok %v", tc.lamports, err, tc.ok)
		}
		if err != nil && !strings.Contains(err.Error(), testNode.Signing.String()) {
			t.Errorf("the refusal doesn't name the signing key: %v", err)
		}
	}
}
