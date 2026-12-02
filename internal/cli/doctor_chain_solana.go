/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"strings"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
)

// solanaKeyring is the part of the Solana keystore the exam reads.
type solanaKeyring interface {
	HasAccount(addr string) bool
	Addresses() []string
}

// checkSolanaChain is checkChain for a node on the Solana rail.
func checkSolanaChain(ctx context.Context, rep *doctorReport, cfg *config.Config) {
	ctx, cancel := context.WithTimeout(ctx, chainPreflightTimeout)
	defer cancel()
	c, err := rpc.NewClient(cfg.Chain.ResolvedRPCURL)
	if err != nil {
		rep.fail(secChain, "Solana RPC client", err.Error(), cfg.Chain.ResolvedRPCURL)
		return
	}
	checkSolanaChainWith(ctx, rep, cfg, c, func() (solanaKeyring, error) { return keystore.LoadSolanaFromEnv(ctx) })
}

// checkSolanaChainWith runs the Solana boot's checks (the daemon's
// bootSolana, then its signing-balance precheck) and adds the advisories the
// daemon only logs. A row FAILS where the daemon refuses to start, and also,
// as on Algorand, where it starts but no payer can ever pay or reach it (an
// evicted operator, a base URL payers skip); it WARNS where the daemon
// starts and works, only short of something (traffic, a payout). It works on
// a copy of cfg, since the chain load gap-fills the signing and owner
// addresses.
func checkSolanaChainWith(ctx context.Context, rep *doctorReport, cfg *config.Config, c rpc.Client, loadKeys func() (solanaKeyring, error)) {
	url := cfg.Chain.ResolvedRPCURL
	genesis, err := c.GetGenesisHash(ctx)
	if err != nil {
		rep.fail(secChain, "Solana RPC reachable",
			"the node reads its accounts at startup and refuses to run without them.",
			fmt.Sprintf("%s: %v", url, err))
		return
	}
	rep.ok(secChain, "Solana RPC reachable", url)

	// The load refuses a pinned signing_addr that isn't the node's, which
	// the exam reports on its own row so the rest still runs, against the
	// node's key the load fills in.
	local := *cfg
	local.Zs.SigningAddr = ""
	id, err := preflight.LoadSolanaNode(ctx, &local, c)
	label := fmt.Sprintf("operator %d and node %d/%d registered", cfg.Zs.OperatorID, cfg.Zs.OperatorID, cfg.Zs.NodeID)
	if err != nil {
		rep.fail(secChain, label,
			"the node refuses to start until the program, its Config, the operator, the node and its USDC vault are all on chain. Register at https://operator.zerosignal.ai/.",
			err.Error())
		return
	}
	rep.ok(secChain, label, "owner "+id.Operator.Owner.String(), "signing "+id.Node.Signing.String())
	if pinned := cfg.Zs.SigningAddr; pinned != "" && pinned != local.Zs.SigningAddr {
		rep.fail(secChain, "configured signing_addr is the node's current key",
			"the program checks the node's key on every open the node co-signs, so the node refuses to start until it matches. Update zs.signing_addr or remove it to use the on-chain key.",
			fmt.Sprintf("configured %s, on chain %s", pinned, local.Zs.SigningAddr))
	}
	if id.Operator.Status == zsescrow.OperatorStatusEvicted {
		rep.fail(secChain, "operator is not evicted",
			"an evicted operator is hidden from discovery and open refuses its tickets, so no payer can pay this node. It must be reinstated.",
			"(EVICTED)")
	}
	if id.Config.Paused {
		rep.warn(secChain, "the escrow is not paused",
			"payers can't open tickets until the program's admin unpauses it. The node starts and settles what it already served.")
	}
	checkSolanaKeystore(rep, local.Zs.SigningAddr, loadKeys)
	rep.verdict(secChain, "the RPC serves the Config's cluster", id.Config.GenesisHash == genesis,
		"acks sign the Config's genesis and payers bind the RPC's, so the node refuses to start on another cluster's RPC. Point chain.rpc_url at the cluster the program was initialized on.",
		fmt.Sprintf("Config genesis %s, RPC genesis %s", solana.Hash(id.Config.GenesisHash), genesis))

	// A relay sends no transaction, so the daemon skips its float check and
	// payers relay through it at any balance.
	if !cfg.Zs.RelayOnly {
		checkSolanaSigningBalance(ctx, rep, c, id.Node.Signing)
		d := zsescrow.Deployment{Program: cfg.Chain.ResolvedProgram, Mint: id.Config.USDCMint}
		if err := preflight.SolanaPayoutReceivable(ctx, c, d, id.Operator.Owner); err != nil {
			rep.warn(secChain, "owner's USDC account can take payouts",
				"the node keeps paying settles into its vault and retries the payout each pass; create or unfreeze the owner's USDC account.",
				fmt.Sprintf("owner %s: %v", id.Operator.Owner, err))
		} else {
			rep.ok(secChain, "owner's USDC account can take payouts")
		}
	}
	checkSolanaBaseURL(rep, cfg, id.Node.BaseURL)
	checkListenPort(rep, cfg)
}

// checkSolanaKeystore is bootSolana's keystore check: the keystore must hold
// the node's signing key.
func checkSolanaKeystore(rep *doctorReport, signing string, loadKeys func() (solanaKeyring, error)) {
	const label = "keystore holds the signing key"
	keys, err := loadKeys()
	if err != nil {
		rep.fail(secChain, label,
			"set <NAME>_MNEMONIC or ZS_MNEMONIC_URLS — see "+keystoreDocURL+".",
			"keystore did not load: "+err.Error())
		return
	}
	if keys.HasAccount(signing) {
		rep.ok(secChain, label)
		return
	}
	detail := "missing " + signing
	if addrs := keys.Addresses(); len(addrs) > 0 {
		detail += "; loaded instead: " + strings.Join(addrs, ", ")
	}
	rep.fail(secChain, label,
		"the node refuses to start without it: "+preflight.SolanaKeyForms+".",
		detail)
}

// checkSolanaSigningBalance is the daemon's SOL precheck, a failure, and the
// payers' routing floor, a warning: the daemon starts under the second and
// only receives no traffic.
func checkSolanaSigningBalance(ctx context.Context, rep *doctorReport, c rpc.Client, signing solana.PublicKey) {
	const boot = "signer can pay a transaction's fee"
	total, spendable, err := balance.SolanaBalances(ctx, c, signing)
	if err != nil {
		rep.warn(secChain, boot, "could not read the balance: "+err.Error())
		return
	}
	detail := fmt.Sprintf("%.6f SOL, %d lamports above the %d-lamport reserve",
		float64(total)/balance.LamportsPerSOL, spendable, balance.SolanaSignerReserveLamports)
	if preflight.SolanaSigningUnderfunded(spendable) {
		rep.fail(secChain, boot,
			fmt.Sprintf("the node pays every open, settle and payout fee from this key and refuses to start with under %d lamports above the reserve. Fund it.", preflight.MinSolanaSigningLamports),
			detail)
		return
	}
	rep.ok(secChain, boot, detail)
	const floor = "signer clears the payers' routing floor"
	if selection.SignerLamportsUnderfunded(&spendable) {
		rep.warn(secChain, floor,
			fmt.Sprintf("payers skip a node whose signing key has under %d lamports above the reserve, because it pays each ticket's open fee. The node starts, but receives no inference requests until you top it up.", selection.MinSignerSpendableLamports),
			detail)
		return
	}
	rep.ok(secChain, floor, detail)
}

// checkSolanaBaseURL is checkChainBaseURL for a Node account's base URL,
// read as payers read it.
func checkSolanaBaseURL(rep *doctorReport, cfg *config.Config, stored string) {
	url, ok := solanaNodeBaseURL(stored)
	if !ok {
		rep.fail(secChain, "on-chain base_url is set",
			"payers find this node by its on-chain base_url and skip one that isn't http(s). Set it with update_node_url.",
			fmt.Sprintf("%q", url))
		return
	}
	if note := baseURLNote(url, cfg.Server.Listen, true, cfg.TEE.Mode == config.TEEModeDstackTDX); note != "" {
		rep.warn(secChain, "on-chain base_url names the listen port",
			"fix the listen port, or update the node's base URL in the operator dashboard (update_node_url).",
			url)
		return
	}
	rep.ok(secChain, "on-chain base_url is set", url)
}

// solanaNodeBaseURL is a Node account's base URL as payers read it, and
// whether they route to it at all.
func solanaNodeBaseURL(stored string) (string, bool) {
	url := strings.TrimRight(strings.TrimRight(stored, "\x00"), "/")
	return url, strings.HasPrefix(url, "http://") || strings.HasPrefix(url, "https://")
}
