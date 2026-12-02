/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

var doctorNode = solanafake.Node{
	Program: solana.PublicKey{1}, Mint: solana.PublicKey{5}, Owner: solana.PublicKey{2}, Signing: solana.PublicKey{3}, Vault: solana.PublicKey{4},
	OperatorID: 7, NodeID: 2,
}

type fakeKeyring map[string]bool

func (k fakeKeyring) HasAccount(addr string) bool { return k[addr] }
func (k fakeKeyring) Addresses() []string {
	var out []string
	for a := range k {
		out = append(out, a)
	}
	return out
}

// doctorCluster is a cluster on which doctorNode boots and is routed to: the
// signer above the routing floor, the owner able to take a payout, and a base
// URL set.
func doctorCluster() *solanafake.Chain {
	c := solanafake.Healthy(doctorNode)
	c.Balances = map[solana.PublicKey]uint64{doctorNode.Signing: balance.SolanaSignerReserveLamports + 10*selection.MinSignerSpendableLamports}
	d := zsescrow.Deployment{Program: doctorNode.Program, Mint: doctorNode.Mint}
	c.Accounts[d.TokenAccount(doctorNode.Owner)] = solanafake.USDCAccount(doctorNode.Mint)
	c.SetNodeBaseURL(doctorNode.Program, doctorNode.OperatorID, doctorNode.NodeID, "https://node.example")
	return c
}

func doctorSolanaConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Chain = config.ChainConfig{ResolvedRail: ticket.RailSolana, ResolvedRPCURL: "http://rpc.test", ResolvedProgram: doctorNode.Program}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = doctorNode.OperatorID, doctorNode.NodeID
	return cfg
}

func runSolanaChain(t *testing.T, cfg *config.Config, c *solanafake.Chain, keys fakeKeyring, keysErr error) *doctorReport {
	t.Helper()
	var rep doctorReport
	checkSolanaChainWith(t.Context(), &rep, cfg, c, func() (solanaKeyring, error) { return keys, keysErr })
	return &rep
}

var signingHeld = fakeKeyring{doctorNode.Signing.String(): true}

// A node the daemon boots and payers route to passes every row, and the
// rows are the ones the daemon's boot checks.
func TestCheckSolanaChain_Healthy(t *testing.T) {
	cfg := doctorSolanaConfig()
	rep := runSolanaChain(t, cfg, doctorCluster(), signingHeld, nil)
	want := []string{
		"Solana RPC reachable", "operator 7 and node 7/2 registered",
		"keystore holds the signing key", "the RPC serves the Config's cluster", "signer can pay a transaction's fee",
		"signer clears the payers' routing floor", "owner's USDC account can take payouts", "on-chain base_url is set",
	}
	checks := rep.at(secChain).Checks
	if len(checks) != len(want) {
		t.Fatalf("got %d rows, want %d: %+v", len(checks), len(want), checks)
	}
	for i, c := range checks {
		if c.Label != want[i] || c.Status != statusOK {
			t.Errorf("row %d = %q %s, want %q ok", i, c.Label, c.Status, want[i])
		}
	}
	if cfg.Zs.SigningAddr != "" || cfg.Zs.OwnerAddr != "" {
		t.Errorf("the exam gap-filled the caller's config: signing %q, owner %q", cfg.Zs.SigningAddr, cfg.Zs.OwnerAddr)
	}
}

// Each row fails where the daemon refuses to start, or starts but can never
// be paid or reached, and only warns where it starts and works: a doctor that
// fails such a node is as wrong as one that passes a node the daemon refuses.
// A warning case therefore fails no row at all.
func TestCheckSolanaChain_Verdicts(t *testing.T) {
	under := func(lamports uint64) func(*solanafake.Chain) {
		return func(c *solanafake.Chain) {
			c.Balances[doctorNode.Signing] = balance.SolanaSignerReserveLamports + lamports
		}
	}
	for _, tc := range []struct {
		name    string
		chain   func(*solanafake.Chain)
		cfg     func(*config.Config)
		keys    fakeKeyring
		keysErr error
		row     string
		want    status
	}{
		{name: "no node", chain: func(c *solanafake.Chain) {
			delete(c.Accounts, zsescrow.Deployment{Program: doctorNode.Program}.Node(doctorNode.OperatorID, doctorNode.NodeID))
		}, row: "operator 7 and node 7/2 registered", want: statusFail},
		{name: "a pinned signing key that isn't the node's", cfg: func(cfg *config.Config) { cfg.Zs.SigningAddr = solana.PublicKey{8}.String() },
			row: "configured signing_addr is the node's current key", want: statusFail},
		{name: "a pinned signing key that is the node's", cfg: func(cfg *config.Config) { cfg.Zs.SigningAddr = doctorNode.Signing.String() },
			row: "keystore holds the signing key", want: statusOK},
		{name: "evicted", chain: func(c *solanafake.Chain) {
			c.SetOperatorStatus(doctorNode.Program, doctorNode.OperatorID, zsescrow.OperatorStatusEvicted)
		}, row: "operator is not evicted", want: statusFail},
		{name: "paused", chain: func(c *solanafake.Chain) { c.SetPaused(doctorNode.Program) }, row: "the escrow is not paused", want: statusWarn},
		{name: "keystore without the key", keys: fakeKeyring{"other": true}, row: "keystore holds the signing key", want: statusFail},
		{name: "keystore that won't load", keysErr: errors.New("no mnemonic"), row: "keystore holds the signing key", want: statusFail},
		{name: "another cluster's RPC", chain: func(c *solanafake.Chain) { c.Genesis = solana.Hash{8} },
			row: "the RPC serves the Config's cluster", want: statusFail},
		{name: "signer under the boot floor", chain: under(preflight.MinSolanaSigningLamports - 1),
			row: "signer can pay a transaction's fee", want: statusFail},
		{name: "signer at the boot floor", chain: under(preflight.MinSolanaSigningLamports),
			row: "signer can pay a transaction's fee", want: statusOK},
		{name: "signer under the routing floor", chain: under(selection.MinSignerSpendableLamports - 1),
			row: "signer clears the payers' routing floor", want: statusWarn},
		{name: "signer at the routing floor", chain: under(selection.MinSignerSpendableLamports),
			row: "signer clears the payers' routing floor", want: statusOK},
		{name: "owner with no USDC account", chain: func(c *solanafake.Chain) {
			delete(c.Accounts, zsescrow.Deployment{Program: doctorNode.Program, Mint: doctorNode.Mint}.TokenAccount(doctorNode.Owner))
		}, row: "owner's USDC account can take payouts", want: statusWarn},
		{name: "no base URL", chain: func(c *solanafake.Chain) {
			c.SetNodeBaseURL(doctorNode.Program, doctorNode.OperatorID, doctorNode.NodeID, "")
		}, row: "on-chain base_url is set", want: statusFail},
		{name: "a base URL payers skip", chain: func(c *solanafake.Chain) {
			c.SetNodeBaseURL(doctorNode.Program, doctorNode.OperatorID, doctorNode.NodeID, "node.example")
		}, row: "on-chain base_url is set", want: statusFail},
		{name: "a base URL payers trim", chain: func(c *solanafake.Chain) {
			c.SetNodeBaseURL(doctorNode.Program, doctorNode.OperatorID, doctorNode.NodeID, "https://node.example/\x00")
		}, row: "on-chain base_url is set", want: statusOK},
		{name: "a base URL on another port", chain: func(c *solanafake.Chain) {
			c.SetNodeBaseURL(doctorNode.Program, doctorNode.OperatorID, doctorNode.NodeID, "http://node.example:9000")
		}, cfg: func(cfg *config.Config) { cfg.Server.Listen = "127.0.0.1:0" }, row: "on-chain base_url names the listen port", want: statusWarn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, cfg, keys := doctorCluster(), doctorSolanaConfig(), signingHeld
			if tc.chain != nil {
				tc.chain(c)
			}
			if tc.cfg != nil {
				tc.cfg(cfg)
			}
			if tc.keys != nil {
				keys = tc.keys
			}
			rep := runSolanaChain(t, cfg, c, keys, tc.keysErr)
			if got, ok := chainStatusOf(rep, tc.row); !ok || got != tc.want {
				t.Errorf("%q = %q (present %v), want %q", tc.row, got, ok, tc.want)
			}
			if tc.want != statusFail {
				assertNoChainFail(t, rep)
			}
		})
	}
}

func assertNoChainFail(t *testing.T, rep *doctorReport) {
	t.Helper()
	for _, c := range rep.at(secChain).Checks {
		if c.Status == statusFail {
			t.Errorf("%q fails on a node the daemon runs", c.Label)
		}
	}
}

// A Solana node has no escrow_app_id, which on Algorand means test isolation
// and skips the section, so the Solana branch must come first.
func TestCheckChain_ExaminesASolanaNode(t *testing.T) {
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}`))
	}))
	defer rpcSrv.Close()
	cfg := doctorSolanaConfig()
	cfg.Chain.ResolvedRPCURL = rpcSrv.URL
	var rep doctorReport
	checkChain(t.Context(), &rep, cfg)
	if why := rep.at(secChain).Skipped; why != "" {
		t.Fatalf("section skipped: %s", why)
	}
	if st, ok := chainStatusOf(&rep, "Solana RPC reachable"); !ok || st != statusFail {
		t.Errorf("RPC row = %q (present %v), want fail against an RPC that answers nothing", st, ok)
	}
}

// The report's header names the rail and the program, not an empty Algorand
// network.
func TestDescribeConfig_Solana(t *testing.T) {
	cfg := doctorSolanaConfig()
	cfg.Chain.Network = "devnet"
	want := "rail=solana  network=devnet  program=" + doctorNode.Program.String() + "  operator=7/2"
	if got := describeConfig(cfg); !strings.HasPrefix(got, want) {
		t.Errorf("describeConfig = %q, want it to start %q", got, want)
	}
}

// A relay sends no transaction and takes no payout, so the daemon skips the
// SOL precheck and the payout check for one, and the exam shows neither row.
func TestCheckSolanaChain_RelayOnly(t *testing.T) {
	c, cfg := doctorCluster(), doctorSolanaConfig()
	c.Balances[doctorNode.Signing] = 0
	cfg.Zs.RelayOnly = true
	rep := runSolanaChain(t, cfg, c, signingHeld, nil)
	for _, row := range []string{"signer can pay", "signer clears", "owner's USDC account"} {
		if st, ok := chainStatusOf(rep, row); ok {
			t.Errorf("%q = %q on a relay, want no row", row, st)
		}
	}
	if st, ok := chainStatusOf(rep, "keystore holds the signing key"); !ok || st != statusOK {
		t.Errorf("keystore row = %q (present %v), want ok: a relay still proves it holds the node's key", st, ok)
	}
	assertNoChainFail(t, rep)
}
