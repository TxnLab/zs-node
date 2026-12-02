/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

const initFundSigner = "zs-node fund-signer --config=/etc/zs/config.yaml --airdrop"

// runInitSolanaPreflight runs the wizard's Solana chain check over doctorNode
// and returns the plan it annotated and what it printed.
func runInitSolanaPreflight(t *testing.T, c *solanafake.Chain, keys fakeKeyring, keysErr error, relayOnly bool) (*configPlan, string) {
	t.Helper()
	var out bytes.Buffer
	p := newPrompter(strings.NewReader(""), &out, true, true)
	plan := &configPlan{Solana: true, SolanaNetwork: "localnet", OperatorID: doctorNode.OperatorID, NodeID: doctorNode.NodeID, RelayOnly: relayOnly}
	cfg := doctorSolanaConfig()
	cfg.Zs.RelayOnly = relayOnly
	runSolanaChainPreflightWith(t.Context(), p, plan, cfg, c, func() (solanaKeyring, error) { return keys, keysErr }, initFundSigner)
	return plan, out.String()
}

// A node the daemon boots and payers route to leaves no note, and its
// on-chain base URL is carried to the listen-port reconcile.
func TestInitSolanaPreflight_Healthy(t *testing.T) {
	plan, out := runInitSolanaPreflight(t, doctorCluster(), signingHeld, nil, false)
	if len(plan.Notes) != 0 {
		t.Errorf("notes on a healthy node: %q\n%s", plan.Notes, out)
	}
	if plan.OnChainBaseURL != "https://node.example" {
		t.Errorf("on-chain base URL = %q", plan.OnChainBaseURL)
	}
	if !plan.SigningKeyLoaded {
		t.Error("the keystore held the signing key, but the plan doesn't record it")
	}
	for _, want := range []string{"signing " + doctorNode.Signing.String(), "holds the node's signing key", "signing balance:", "owner USDC account: yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// Each shortfall the daemon refuses to start on, or starts but is never paid
// or reached for, becomes a note naming its fix. Under either SOL floor the
// fix is fund-signer against the config being written.
func TestInitSolanaPreflight_Findings(t *testing.T) {
	balanceAt := func(lamports uint64) func(*solanafake.Chain) {
		return func(c *solanafake.Chain) {
			c.Balances[doctorNode.Signing] = balance.SolanaSignerReserveLamports + lamports
		}
	}
	for _, tc := range []struct {
		name    string
		chain   func(*solanafake.Chain)
		keys    fakeKeyring
		keysErr error
		want    []string
	}{
		{name: "unfunded signer", chain: balanceAt(0),
			want: []string{"refuses to start", "fund the signing key", initFundSigner}},
		{name: "under the routing floor", chain: balanceAt(selection.MinSignerSpendableLamports - 1),
			want: []string{"payers don't route", initFundSigner}},
		{name: "keystore without the key", keys: fakeKeyring{solana.PublicKey{9}.String(): true},
			want: []string{doctorNode.Signing.String(), preflight.SolanaKeyForms}},
		{name: "keystore that won't load", keysErr: errors.New("boom"),
			want: []string{"boom", preflight.SolanaKeyForms}},
		{name: "no node", chain: func(c *solanafake.Chain) {
			delete(c.Accounts, zsescrow.Deployment{Program: doctorNode.Program}.Node(doctorNode.OperatorID, doctorNode.NodeID))
		}, want: []string{"chain load fails", "node 7/2 not found"}},
		{name: "evicted", chain: func(c *solanafake.Chain) {
			c.SetOperatorStatus(doctorNode.Program, doctorNode.OperatorID, zsescrow.OperatorStatusEvicted)
		}, want: []string{"EVICTED"}},
		{name: "owner cannot take a payout", chain: func(c *solanafake.Chain) {
			delete(c.Accounts, zsescrow.Deployment{Program: doctorNode.Program, Mint: doctorNode.Mint}.TokenAccount(doctorNode.Owner))
		}, want: []string{"can't take payouts"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := doctorCluster()
			if tc.chain != nil {
				tc.chain(c)
			}
			keys := tc.keys
			if keys == nil {
				keys = signingHeld
			}
			plan, out := runInitSolanaPreflight(t, c, keys, tc.keysErr, false)
			if (tc.keys != nil || tc.keysErr != nil) && plan.SigningKeyLoaded {
				t.Error("the plan records a signing key the keystore didn't hold")
			}
			notes := strings.Join(plan.Notes, "\n")
			for _, want := range tc.want {
				if !strings.Contains(notes, want) {
					t.Errorf("notes lack %q:\n%s\n--- output ---\n%s", want, notes, out)
				}
			}
		})
	}
}

// A relay sends no transaction and takes no payout, so the daemon skips its
// SOL precheck, and the wizard must not tell its operator to fund the key.
func TestInitSolanaPreflight_RelayNeedsNoSOL(t *testing.T) {
	c := doctorCluster()
	c.Balances[doctorNode.Signing] = 0
	plan, out := runInitSolanaPreflight(t, c, signingHeld, nil, true)
	if len(plan.Notes) != 0 || strings.Contains(out, "signing balance") {
		t.Errorf("a relay was held to the SOL floors: %q\n%s", plan.Notes, out)
	}
}

// The wizard's chain check reads the RPC and program the daemon will, which
// NODE_CHAIN_* overrides at runtime.
func TestSolanaChainConfig_HonorsTheEnvironment(t *testing.T) {
	plan := &configPlan{Solana: true, SolanaNetwork: "devnet", OperatorID: 7, NodeID: 2}
	cfg, err := solanaChainConfig(plan)
	if err != nil {
		t.Fatal(err)
	}
	devnet, _ := zsescrow.ClusterPreset(zsescrow.ClusterDevnet)
	if cfg.Chain.ResolvedRPCURL != devnet.RPCEndpoint || cfg.Chain.ResolvedProgram != devnet.Program || cfg.Zs.OperatorID != 7 || cfg.Zs.NodeID != 2 {
		t.Errorf("preset: %s %s %d/%d", cfg.Chain.ResolvedRPCURL, cfg.Chain.ResolvedProgram, cfg.Zs.OperatorID, cfg.Zs.NodeID)
	}
	program := solana.PublicKey{8}
	t.Setenv("NODE_CHAIN_RPC_URL", "http://127.0.0.1:18999")
	t.Setenv("NODE_CHAIN_PROGRAM_ID", program.String())
	if cfg, err = solanaChainConfig(plan); err != nil {
		t.Fatal(err)
	}
	if cfg.Chain.ResolvedRPCURL != "http://127.0.0.1:18999" || cfg.Chain.ResolvedProgram != program {
		t.Errorf("overrides: %s %s", cfg.Chain.ResolvedRPCURL, cfg.Chain.ResolvedProgram)
	}
}

func TestFundSignerCommand(t *testing.T) {
	t.Setenv("NODE_CONFIG", "config.yaml")
	for out, want := range map[string]string{
		"-":                      "zs-node fund-signer --config=PATH --airdrop",
		"config.yaml":            "zs-node fund-signer --airdrop",
		"/etc/zs/config.yaml":    initFundSigner,
		"/srv/my node/it's.yaml": `zs-node fund-signer --config='/srv/my node/it'\''s.yaml' --airdrop`,
	} {
		if got := fundSignerCommand(out); got != want {
			t.Errorf("fundSignerCommand(%q) = %q, want %q", out, got, want)
		}
	}
}
