/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
)

// solanaNetworkPrefix marks a --network value as a Solana cluster preset. The
// two rails share the name localnet, so a bare one stays Algorand's.
const solanaNetworkPrefix = "solana-"

// applyNetworkFlag points the plan at the rail and network --network names;
// with no flag the plan keeps what --from gave it. A --from config's RPC URL
// and program id belong to its cluster, so they are dropped when the flag
// names another.
func applyNetworkFlag(network string, plan *configPlan) error {
	if network == "" {
		return nil
	}
	cluster, isSolana := strings.CutPrefix(strings.ToLower(strings.TrimSpace(network)), solanaNetworkPrefix)
	if !isSolana {
		// devnet is what a Solana config's chain.network says, so it is the
		// name a Solana operator types; as an algod network it only fails
		// later, on an escrow app id they have no reason to know about.
		if _, ok := zsescrow.ClusterPreset(cluster); ok && !isAlgodNetwork(cluster) {
			return fmt.Errorf("--network %q is a Solana cluster; pass --network=%s%s", network, solanaNetworkPrefix, cluster)
		}
		plan.Solana, plan.SolanaNetwork, plan.SolanaRPCURL, plan.SolanaWSURL, plan.SolanaProgramID = false, "", "", "", ""
		plan.SolanaSettings = nil
		return nil
	}
	if _, ok := zsescrow.ClusterPreset(cluster); !ok {
		names := make([]string, 0, len(zsescrow.Clusters()))
		for _, c := range zsescrow.Clusters() {
			names = append(names, solanaNetworkPrefix+c)
		}
		return fmt.Errorf("--network %q: the Solana networks are %s", network, strings.Join(names, " | "))
	}
	if !plan.Solana || plan.SolanaNetwork != cluster {
		plan.SolanaRPCURL, plan.SolanaWSURL, plan.SolanaProgramID = "", "", ""
		// Issuer keys are a cluster's: the localnet preset's is public and
		// refused off a loopback RPC.
		plan.SolanaSettings = slices.DeleteFunc(plan.SolanaSettings, func(s planChainSetting) bool {
			return s.Key == "free_credit_issuers"
		})
	}
	plan.Solana, plan.SolanaNetwork = true, cluster
	return nil
}

func isAlgodNetwork(name string) bool {
	switch algod.Network(name) {
	case algod.NetworkLocalnet, algod.NetworkTestnet, algod.NetworkMainnet:
		return true
	}
	return false
}

// planChainSetting is one chain setting a --from config carries verbatim,
// its value already a YAML literal.
type planChainSetting struct{ Key, Value string }

// solanaChainSettings are the chain block's tuning settings a --from config
// sets. The wizard asks about none of them, and two decide what the node
// risks: open_policy: strict holds work until the open lands, and
// free_credit_issuers: [] trusts no issuer, so a re-run must not reset them
// to the defaults.
func solanaChainSettings(c config.ChainConfig) []planChainSetting {
	var out []planChainSetting
	add := func(key, value string) { out = append(out, planChainSetting{key, value}) }
	if c.OpenPolicy != "" {
		add("open_policy", strconv.Quote(c.OpenPolicy))
	}
	if c.OpenCommitment != "" {
		add("open_commitment", strconv.Quote(c.OpenCommitment))
	}
	if c.PayoutInterval != 0 {
		add("payout_interval", strconv.Quote(c.PayoutInterval.String()))
	}
	if c.PayoutMinMicroUSDC != 0 {
		add("payout_min_micro_usdc", strconv.FormatUint(c.PayoutMinMicroUSDC, 10))
	}
	if c.FreeDailyTokens != 0 {
		add("free_daily_tokens", strconv.FormatUint(c.FreeDailyTokens, 10))
	}
	if c.FreeMaxInFlight != 0 {
		add("free_max_in_flight", strconv.Itoa(c.FreeMaxInFlight))
	}
	if c.FreeCreditIssuers != nil {
		add("free_credit_issuers", yamlList(*c.FreeCreditIssuers))
	}
	if c.FreeUncreditedShare != nil {
		add("free_uncredited_share", strconv.FormatFloat(*c.FreeUncreditedShare, 'g', -1, 64))
	}
	return out
}

// fundSignerCommand is the fund-signer invocation that reads the config this
// run writes.
func fundSignerCommand(out string) string {
	switch out {
	case "-":
		return "zs-node fund-signer --config=PATH --airdrop"
	case defaultConfigPath():
		return "zs-node fund-signer --airdrop"
	}
	return "zs-node fund-signer --config=" + shellQuote(out) + " --airdrop"
}

// shellQuote is s as one shell word, so a printed command runs as shown.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return !(r == '/' || r == '.' || r == '-' || r == '_' || r == ':' || r == '~' ||
			'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9')
	}) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// solanaChainConfig resolves the plan's chain block the way config.Load
// does, so the wizard reads the cluster and program the daemon would.
// NODE_CHAIN_RPC_URL and NODE_CHAIN_PROGRAM_ID are honored for the same
// reason resolveAlgod honors NODE_ALGOD_*.
func solanaChainConfig(plan *configPlan) (*config.Config, error) {
	cfg := &config.Config{}
	cfg.Chain = config.ChainConfig{
		Rail:      config.RailSolana,
		Network:   plan.SolanaNetwork,
		RPCURL:    plan.SolanaRPCURL,
		WSURL:     plan.SolanaWSURL,
		ProgramID: plan.SolanaProgramID,
	}
	if v := os.Getenv("NODE_CHAIN_RPC_URL"); v != "" {
		cfg.Chain.RPCURL = v
	}
	if v := os.Getenv("NODE_CHAIN_WS_URL"); v != "" {
		cfg.Chain.WSURL = v
	}
	if v := os.Getenv("NODE_CHAIN_PROGRAM_ID"); v != "" {
		cfg.Chain.ProgramID = v
	}
	if _, err := cfg.Chain.Resolve(); err != nil {
		return nil, err
	}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = plan.OperatorID, plan.NodeID
	cfg.Zs.RelayOnly = plan.RelayOnly
	return cfg, nil
}

// runSolanaChainPreflight is runChainPreflight for a node on the Solana rail.
func runSolanaChainPreflight(ctx context.Context, p *prompter, plan *configPlan, fundSigner string) {
	ctx, cancel := context.WithTimeout(ctx, chainPreflightTimeout)
	defer cancel()

	cfg, err := solanaChainConfig(plan)
	if err != nil {
		p.printf("\n  could not resolve the Solana cluster: %v\n", err)
		return
	}
	c, err := rpc.NewClient(cfg.Chain.ResolvedRPCURL)
	if err != nil {
		p.printf("\n  solana rpc client: %v\n", err)
		return
	}
	runSolanaChainPreflightWith(ctx, p, plan, cfg, c,
		func() (solanaKeyring, error) { return keystore.LoadSolanaFromEnv(ctx) }, fundSigner)
}

// runSolanaChainPreflightWith runs the daemon's Solana boot checks (bootSolana,
// then its SOL precheck) through the same preflight calls, and reports the
// owner's payout account and the payers' routing floor besides. As on
// Algorand every finding is a note: an operator legitimately runs this before
// registering or funding anything.
func runSolanaChainPreflightWith(ctx context.Context, p *prompter, plan *configPlan, cfg *config.Config, c rpc.Client, loadKeys func() (solanaKeyring, error), fundSigner string) {
	// The URL can carry a provider's API key, and the notes land in the file.
	endpoint := redactURL(cfg.Chain.ResolvedRPCURL)
	cluster := plan.SolanaNetwork
	if cluster == "" {
		cluster = "custom cluster"
	}
	p.printf("\nChecking operator %d / node %d on Solana %s (%s) ...\n", plan.OperatorID, plan.NodeID, cluster, endpoint)

	genesis, err := c.GetGenesisHash(ctx)
	if err != nil {
		p.printf("  RPC unreachable: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("Could not reach the Solana RPC at %s: %v", endpoint, err))
		return
	}

	id, err := preflight.LoadSolanaNode(ctx, cfg, c)
	if err != nil {
		p.printf("  chain load failed: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The node's Solana chain load fails (%v), and the node refuses to start until it passes: the program, its Config, operator %d, node %d/%d and the node's USDC vault must all be on chain.",
			err, plan.OperatorID, plan.OperatorID, plan.NodeID))
		return
	}
	p.printf("  operator %d: owner %s", plan.OperatorID, id.Operator.Owner)
	if id.Operator.Status == zsescrow.OperatorStatusEvicted {
		p.printf(" [EVICTED]")
		plan.Notes = append(plan.Notes,
			fmt.Sprintf("Operator %d is EVICTED on chain — discovery hides it and open refuses its tickets. It must be reinstated before this node can serve.", plan.OperatorID))
	}
	p.printf("\n")
	p.printf("  node %d/%d: signing %s\n", plan.OperatorID, plan.NodeID, id.Node.Signing)
	if url, ok := solanaNodeBaseURL(id.Node.BaseURL); ok {
		p.printf("  node base_url on chain: %s\n", url)
		// Reconciled against the listen port once askServing fixes it.
		plan.OnChainBaseURL = url
	} else {
		plan.Notes = append(plan.Notes, fmt.Sprintf(
			"This node's on-chain base_url (%q) is not an http(s) URL — payers skip it. Set it with update_node_url.", url))
	}
	if id.Config.Paused {
		p.printf("  escrow: PAUSED\n")
		plan.Notes = append(plan.Notes, "The escrow is paused: payers cannot open tickets until its admin unpauses it. The node starts and settles what it already served.")
	}
	if id.Config.GenesisHash != genesis {
		msg := fmt.Sprintf("Program %s's Config is for the cluster with genesis %s, but %s serves genesis %s, so the node refuses to start. Point the chain block at the cluster the program was initialized on.",
			cfg.Chain.ResolvedProgram, solana.Hash(id.Config.GenesisHash), endpoint, genesis)
		p.printf("  cluster: MISMATCH\n")
		plan.Notes = append(plan.Notes, msg)
	}

	checkSolanaInitKeystore(p, plan, cfg.Zs.SigningAddr, loadKeys)

	// A relay sends no transaction, so the daemon skips its SOL precheck
	// and it receives no payouts.
	if plan.RelayOnly {
		return
	}
	checkSolanaInitBalance(ctx, p, plan, c, id.Node.Signing, fundSigner)
	d := zsescrow.Deployment{Program: cfg.Chain.ResolvedProgram, Mint: id.Config.USDCMint}
	if err := preflight.SolanaPayoutReceivable(ctx, c, d, id.Operator.Owner); err != nil {
		p.printf("  owner USDC account: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The owner %s's USDC account can't take payouts (%v). The node starts and keeps settles in its vault, retrying the payout each pass; create or unfreeze the owner's USDC account.",
			id.Operator.Owner, err))
	} else {
		p.printf("  owner USDC account: yes\n")
	}
}

// checkSolanaInitKeystore is bootSolana's keystore check, which the chain
// load's gap-filled signing address makes possible.
func checkSolanaInitKeystore(p *prompter, plan *configPlan, signing string, loadKeys func() (solanaKeyring, error)) {
	keys, err := loadKeys()
	if err != nil {
		p.printf("  keystore: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The keystore did not load (%v), so the node refuses to start without its signing key %s; %s.",
			err, signing, preflight.SolanaKeyForms))
		return
	}
	if keys.HasAccount(signing) {
		p.printf("  keystore: holds the node's signing key\n")
		plan.SigningKeyLoaded = true
		return
	}
	p.printf("  keystore: MISSING signing key %s\n", signing)
	if addrs := keys.Addresses(); len(addrs) > 0 {
		p.printf("            loaded instead: %s\n", strings.Join(addrs, ", "))
	}
	plan.Notes = append(plan.Notes, fmt.Sprintf("The keystore does not hold this node's signing key %s, so the node refuses to start; %s.",
		signing, preflight.SolanaKeyForms))
}

// checkSolanaInitBalance is the daemon's SOL precheck, then the payers'
// routing floor, which the daemon starts under but receives no traffic.
// Either shortfall points at fund-signer, which can only run once the
// config this wizard writes exists.
func checkSolanaInitBalance(ctx context.Context, p *prompter, plan *configPlan, c rpc.Client, signing solana.PublicKey, fundSigner string) {
	fund := fmt.Sprintf("Once this config is written, `%s` asks the cluster's faucet for the shortfall (devnet or a local validator; elsewhere send SOL from a wallet).", fundSigner)
	if err := preflight.VerifySolanaSigningBalance(ctx, c, signing); err != nil {
		p.printf("  signing balance: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The node's SOL check fails, so it refuses to start: %v. %s", err, fund))
		return
	}
	total, spendable, err := balance.SolanaBalances(ctx, c, signing)
	if err != nil {
		p.printf("  (could not read the signing balance: %v)\n", err)
		return
	}
	if selection.SignerLamportsUnderfunded(&spendable) {
		p.printf("  signing balance: %s SOL (%d lamports spendable) — BELOW the payers' routing floor\n", formatSOL(total), spendable)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The signing key has %d lamports spendable above the %d-lamport reserve; payers don't route to a node with under %d, since it pays each ticket's open fee. %s",
			spendable, balance.SolanaSignerReserveLamports, selection.MinSignerSpendableLamports, fund))
		return
	}
	p.printf("  signing balance: %s SOL (%d lamports spendable)\n", formatSOL(total), spendable)
}
