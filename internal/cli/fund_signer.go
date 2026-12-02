/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"time"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
)

// airdropFunc asks the cluster's faucet to send lamports to to.
type airdropFunc func(ctx context.Context, to solana.PublicKey, lamports uint64) (solana.Signature, error)

// RunFundSigner is `zs-node fund-signer`.
func RunFundSigner(args []string) int {
	fs := flag.NewFlagSet("fund-signer", flag.ContinueOnError)
	fs.Usage = func() { printFundSignerUsage(fs.Output()) }
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	airdrop := fs.Bool("airdrop", false, "ask the cluster's faucet for the shortfall (devnet or a local validator only)")
	sol := fs.Float64("sol", 0, "with --airdrop, the SOL to request instead of the shortfall")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "fund-signer takes no arguments, got %q\n", fs.Args())
		return 2
	}
	var lamports uint64
	if set := *sol != 0; set {
		if !*airdrop || math.IsNaN(*sol) || *sol < 0 || *sol*balance.LamportsPerSOL >= math.MaxUint64 {
			fmt.Fprintln(os.Stderr, "--sol is a finite positive amount, and only with --airdrop")
			return 2
		}
		if lamports = uint64(math.Round(*sol * balance.LamportsPerSOL)); lamports == 0 {
			fmt.Fprintln(os.Stderr, "--sol is under one lamport")
			return 2
		}
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load: %v\n", err)
		return 1
	}
	// On a node serving both rails, the signing key with SOL to fund is the
	// Solana rail's.
	if sol := cfg.SolanaRail(); sol != nil {
		cfg = sol
	}
	if !cfg.Chain.Solana() {
		fmt.Fprintln(os.Stderr, "fund-signer is not available on the Algorand rail: send ALGO to the signing address yourself; "+
			"`zs-node doctor` checks it against the node's floors.")
		return 1
	}
	c, err := rpc.NewClient(cfg.Chain.ResolvedRPCURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "solana rpc client: %v\n", err)
		return 1
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	request := func(ctx context.Context, to solana.PublicKey, lamports uint64) (solana.Signature, error) {
		return rpc.RequestAirdrop(ctx, cfg.Chain.ResolvedRPCURL, to, lamports)
	}
	return fundSignerWith(ctx, os.Stdout, os.Stderr, cfg, c, request, *airdrop, lamports)
}

func printFundSignerUsage(w io.Writer) {
	fmt.Fprintln(w, `fund-signer: show a Solana node's signing key, its SOL and how much to send.

Usage:
  zs-node fund-signer [--config=PATH] [--airdrop [--sol=N]]

The node pays every open, settle and payout fee from its signing key. It
refuses to start under the boot floor, and payers stop routing to it under
their routing floor; zs.signing_balance.warn_below_sol (default 0.05) is the
float the node warns under, and the shortfall to it, or to the routing floor
if that is higher, is what this suggests sending. Each is counted above the
rent-exempt reserve an account keeps. A relay-only node needs no SOL.

--airdrop asks the cluster's faucet for the shortfall, or for --sol SOL, on
devnet or a validator on this machine only. Nothing here sends SOL from any key.`)
}

// fundSignerWith prints the report and, with airdrop, asks the faucet for
// want lamports, or for the shortfall when want is 0.
func fundSignerWith(ctx context.Context, out, errOut io.Writer, cfg *config.Config, c rpc.Client, request airdropFunc, airdrop bool, want uint64) int {
	// The URL can carry a provider's API key, and this output gets pasted.
	endpoint := redactURL(cfg.Chain.ResolvedRPCURL)
	genesis, err := c.GetGenesisHash(ctx)
	if err != nil {
		fmt.Fprintf(errOut, "solana rpc %s: %v\n", endpoint, err)
		return 1
	}
	signing, err := fundSignerKey(ctx, out, cfg, c)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	total, spendable, err := balance.SolanaBalances(ctx, c, signing)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	fmt.Fprintf(out, "signing key  %s\n", signing)
	fmt.Fprintf(out, "cluster      %s (genesis %s)\n", endpoint, genesis)
	printSignerBalance(out, total, spendable)
	fmt.Fprintln(out)
	if cfg.Zs.RelayOnly {
		// The daemon skips its SOL precheck and the monitor's floors for a
		// relay, which sends no transaction.
		fmt.Fprintln(out, "a relay-only node sends no transaction, so it needs no SOL.")
		if airdrop {
			fmt.Fprintln(errOut, "--airdrop: a relay-only node needs no SOL; nothing requested.")
			return 1
		}
		return 0
	}

	warn := cfg.Zs.SigningBalance.WarnBelowLamports()
	for _, f := range []struct {
		name  string
		floor uint64
		why   string
	}{
		{"boot floor", preflight.MinSolanaSigningLamports, "the node refuses to start under it"},
		{"routing floor", selection.MinSignerSpendableLamports, "payers skip the node under it"},
		{"warn_below_sol", warn, "the node warns under it"},
	} {
		if f.floor == 0 {
			fmt.Fprintf(out, "  %-15s off\n", f.name)
			continue
		}
		state := "ok"
		if n := lamportsToReach(f.floor, total); n > 0 {
			state = fmt.Sprintf("short by %d", n)
		}
		fmt.Fprintf(out, "  %-15s %12d lamports  %-24s (%s)\n", f.name, f.floor, state, f.why)
	}
	fmt.Fprintln(out)

	// A warn_below_sol under the routing floor only draws a config notice,
	// and a key that meets it is still one payers skip.
	target, targetName := warn, "zs.signing_balance.warn_below_sol"
	if target < selection.MinSignerSpendableLamports {
		target, targetName = selection.MinSignerSpendableLamports, "the payers' routing floor"
	}
	short := lamportsToReach(target, total)
	faucet := rpc.FaucetCluster(genesis, cfg.Chain.ResolvedRPCURL)
	if !airdrop {
		if short == 0 {
			fmt.Fprintf(out, "nothing to send: the key holds %s.\n", targetName)
			return 0
		}
		fmt.Fprintf(out, "send at least %s SOL to %s to reach %s.\n", formatSOL(short), signing, targetName)
		if faucet {
			fmt.Fprintln(out, "This cluster has a faucet: rerun with --airdrop to ask it.")
		}
		return 0
	}
	if !faucet {
		fmt.Fprintf(errOut, "--airdrop asks only devnet's faucet or a local validator's, and %s serves neither (genesis %s); send the SOL from a wallet.\n", endpoint, genesis)
		return 1
	}
	if want == 0 {
		want = short
	}
	if want == 0 {
		fmt.Fprintf(out, "nothing to request: the key holds %s.\n", targetName)
		return 0
	}
	fmt.Fprintf(out, "requesting %s SOL from the faucet…\n", formatSOL(want))
	sig, err := request(ctx, signing, want)
	if err != nil {
		fmt.Fprintf(errOut, "airdrop: %v\n", err)
		if genesis.String() == rpc.DevnetGenesis {
			fmt.Fprintln(errOut, "devnet's faucet is rate-limited and caps each request; ask for less with --sol, or use https://faucet.solana.com.")
		}
		return 1
	}
	height, err := c.GetBlockHeight(ctx, rpc.Confirmed)
	if err != nil {
		fmt.Fprintf(errOut, "airdrop %s sent; read the block height: %v\n", sig, err)
		return 1
	}
	// The faucet's blockhash lasts 150 blocks past the faucet's height, which
	// an RPC behind a load balancer can read lower than this; the margin keeps
	// a lagging read from declaring a live airdrop expired, and ctx bounds the
	// wait.
	res, err := rpc.Confirm(ctx, c, sig, height+300, rpc.Confirmed, rpc.ConfirmOptions{Poll: 500 * time.Millisecond})
	switch {
	case err != nil:
		fmt.Fprintf(errOut, "airdrop %s not confirmed: %v\n", sig, err)
		return 1
	case res.Err != nil:
		fmt.Fprintf(errOut, "airdrop %s failed: %s\n", sig, res.Err)
		return 1
	}
	if total, spendable, err = balance.SolanaBalances(ctx, c, signing); err != nil {
		fmt.Fprintf(errOut, "airdrop %s confirmed; %v\n", sig, err)
		return 1
	}
	fmt.Fprintf(out, "airdrop %s confirmed.\n", sig)
	printSignerBalance(out, total, spendable)
	return 0
}

// fundSignerKey is the signing key the node's account names, which is the
// key the node runs with. Before the node is registered, it is
// zs.signing_addr. Only the Node account is read, so a fault elsewhere in
// the node's accounts (doctor's to report) doesn't hide the key.
func fundSignerKey(ctx context.Context, out io.Writer, cfg *config.Config, c rpc.Client) (solana.PublicKey, error) {
	opID, nodeID, program := cfg.Zs.OperatorID, cfg.Zs.NodeID, cfg.Chain.ResolvedProgram
	pinned := cfg.Zs.SigningAddr
	acct, err := c.GetAccountInfo(ctx, zsescrow.Deployment{Program: program}.Node(opID, nodeID), rpc.Confirmed)
	switch {
	case errors.Is(err, rpc.ErrNotFound):
		if pinned == "" {
			return solana.PublicKey{}, fmt.Errorf("node %d/%d is not registered (program %s), and zs.signing_addr is unset; "+
				"set zs.signing_addr to the key you will register", opID, nodeID, program)
		}
		key, err := solana.ParsePublicKey(pinned)
		if err != nil {
			return solana.PublicKey{}, fmt.Errorf("zs.signing_addr: %w", err)
		}
		fmt.Fprintf(out, "note: node %d/%d is not registered yet; showing zs.signing_addr.\n\n", opID, nodeID)
		return key, nil
	case err != nil:
		return solana.PublicKey{}, fmt.Errorf("read node %d/%d: %w", opID, nodeID, err)
	case acct.Owner != program:
		return solana.PublicKey{}, fmt.Errorf("node %d/%d's account is owned by %s, not the program %s", opID, nodeID, acct.Owner, program)
	}
	node, err := zsescrow.DecodeNode(acct.Data)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("decode node %d/%d: %w", opID, nodeID, err)
	}
	if pinned != "" && pinned != node.Signing.String() {
		fmt.Fprintf(out, "note: zs.signing_addr %s is not node %d/%d's key on chain; the node refuses to start until it is. Showing the on-chain key.\n\n",
			pinned, opID, nodeID)
	}
	return node.Signing, nil
}

func printSignerBalance(out io.Writer, total, spendable uint64) {
	fmt.Fprintf(out, "balance      %s SOL; %d lamports spendable above the %d-lamport reserve\n",
		formatSOL(total), spendable, balance.SolanaSignerReserveLamports)
}

// lamportsToReach is what to send a key holding total so that floor is
// spendable: under the reserve, the reserve is filled first.
func lamportsToReach(floor, total uint64) uint64 {
	need := floor + balance.SolanaSignerReserveLamports
	return max(need, total) - total
}

// formatSOL is lamports as SOL, exactly.
func formatSOL(lamports uint64) string {
	return fmt.Sprintf("%d.%09d", lamports/balance.LamportsPerSOL, lamports%balance.LamportsPerSOL)
}

// redactURL is raw's scheme and host, leaving out the path, query and
// credentials a provider's key can ride in.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "the RPC"
	}
	return u.Scheme + "://" + u.Host
}
