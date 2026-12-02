/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/selection"

	"github.com/TxnLab/zs-node/internal/preflight"
)

// chainPreflightTimeout bounds the whole on-chain check. Every read is small
// and the wizard should never appear hung on a slow algod.
const chainPreflightTimeout = 20 * time.Second

// keystoreDocURL is where the CLI's hints send an operator to load a signing
// key: a URL, since an installed binary has no source tree beside it.
const keystoreDocURL = "https://github.com/TxnLab/zerosignal/blob/main/go/keystore/README.md"

// askIdentity collects the node's on-chain identity and then verifies it —
// the checks that otherwise only fail when the daemon refuses to boot.
//
// Every check reports rather than aborts: an operator legitimately runs this
// before registering on chain, and a config that isn't yet usable is still
// worth writing. Nothing here submits a transaction.
func askIdentity(ctx context.Context, f initFlags, p *prompter, plan *configPlan) error {
	p.section("On-chain identity")

	if err := applyNetworkFlag(f.network, plan); err != nil {
		return err
	}

	var network string
	if plan.Solana {
		// The cluster preset names the program, so there is no app id to ask.
		plan.EscrowAppID, plan.EscrowAppDefault = 0, false
	} else {
		// Mainnet is the default and the expected deployment — it is not asked and
		// not written to the config (config.Load defaults algod.network to mainnet).
		// --network (or a --from value) selects testnet/localnet for dev.
		network = f.network
		if network == "" {
			network = plan.Network
		}
		if network == "" {
			network = string(algod.NetworkMainnet)
		}
		plan.Network = network

		// The canonical escrow app id is embedded per network, so a mainnet or
		// testnet node needs no explicit value. Recording that it's a preset lets
		// the template omit the field entirely with an explanatory comment.
		if preset := algod.EscrowAppID(network); preset != 0 {
			plan.EscrowAppID = preset
			plan.EscrowAppDefault = true
		} else {
			plan.EscrowAppDefault = false
			plan.EscrowAppID = p.askUint("ZeroSignalEscrow app id (no preset for this network)", plan.EscrowAppID)
		}
	}

	if f.operatorID >= 0 {
		plan.OperatorID = uint64(f.operatorID)
	} else {
		plan.OperatorID = p.askRequiredUint("Operator id (from https://operator.zerosignal.ai/)", plan.OperatorID)
	}
	if f.nodeID >= 0 {
		plan.NodeID = uint64(f.nodeID)
	} else {
		plan.NodeID = p.askRequiredUint("Node id for this endpoint", plan.NodeID)
	}

	// Hard-require non-zero ids up front. config.Load rejects 0 for both (id 0 is
	// the reserved/unset sentinel), so without this early gate the operator would
	// answer every model/pricing/serving question only for the final validation
	// to fail. This is why askIdentity runs before the interrogation.
	if plan.OperatorID == 0 || plan.NodeID == 0 {
		register := "ZeroSignalEscrow (createOperator / createNode)"
		if plan.Solana {
			register = "the zs_escrow program (create_operator / create_node)"
		}
		return fmt.Errorf("operator_id and node_id are required and must be non-zero — register your operator and this node with %s at https://operator.zerosignal.ai/, then re-run with --operator-id and --node-id (or answer the prompts). The generated config will not load without them", register)
	}

	if f.noChain {
		p.printf("  (--no-chain: skipping the on-chain and keystore checks)\n")
		return nil
	}
	if plan.Solana {
		runSolanaChainPreflight(ctx, p, plan, fundSignerCommand(f.out))
		return nil
	}
	if plan.EscrowAppID == 0 {
		// No preset for this network (localnet / unknown) and none entered. The
		// node can still load in the escrow-app-id-0 test-isolation mode, but it
		// can't admit or settle, so flag it rather than probe the chain.
		plan.Notes = append(plan.Notes,
			"escrow_app_id is 0 (no preset for this network). Set it before serving — a node with escrow_app_id 0 runs in test-isolation mode and can't admit or settle.")
		p.printf("\n  escrow_app_id is 0 — skipping the on-chain check.\n")
		return nil
	}

	runChainPreflight(ctx, p, plan, network)
	return nil
}

// runChainPreflight reads the operator and node boxes, checks the keystore
// holds this node's signing key, and reports the two account prerequisites
// (owner USDC opt-in, signer ALGO float). Findings become notes in the
// generated file so the operator has them after the terminal scrolls away.
func runChainPreflight(ctx context.Context, p *prompter, plan *configPlan, network string) {
	ctx, cancel := context.WithTimeout(ctx, chainPreflightTimeout)
	defer cancel()

	// Resolve the network's default algod endpoint the same way the daemon
	// does — by loading a config with just the network set.
	endpoint, token, err := resolveAlgod(network)
	if err != nil {
		p.printf("\n  could not resolve an algod endpoint for %s: %v\n", network, err)
		return
	}
	ac, err := algod.NewClient(endpoint, token)
	if err != nil {
		p.printf("\n  algod client: %v\n", err)
		return
	}

	p.printf("\nChecking operator %d / node %d on %s (%s) ...\n",
		plan.OperatorID, plan.NodeID, network, endpoint)

	id, err := preflight.ReadIdentity(ctx, plan.EscrowAppID, plan.OperatorID, plan.NodeID, ac)
	if err != nil {
		p.printf("  chain read failed: %v\n", err)
		plan.Notes = append(plan.Notes, fmt.Sprintf("Could not read the operator/node boxes: %v", err))
		return
	}
	if id.Operator == nil {
		msg := fmt.Sprintf("Operator %d is not registered on ZeroSignalEscrow app %d (%s). The node will refuse to start.",
			plan.OperatorID, plan.EscrowAppID, network)
		p.printf("  MISSING: %s\n", msg)
		plan.Notes = append(plan.Notes, msg)
		return
	}
	p.printf("  operator %d: owner %s", plan.OperatorID, id.Operator.OwnerAddr)
	if id.Operator.NFDAppID != 0 {
		p.printf(", nfd app %d", id.Operator.NFDAppID)
	}
	if id.Operator.Status == escrow.OperatorStatusEvicted {
		p.printf(" [EVICTED]")
		plan.Notes = append(plan.Notes,
			fmt.Sprintf("Operator %d is EVICTED on chain — discovery hides it and open() reverts. It must be reinstated before this node can serve.", plan.OperatorID))
	}
	p.printf("\n")

	if id.Node == nil {
		msg := fmt.Sprintf("Node %d/%d is not registered (createNode). The node will refuse to start.",
			plan.OperatorID, plan.NodeID)
		p.printf("  MISSING: %s\n", msg)
		plan.Notes = append(plan.Notes, msg)
		return
	}
	p.printf("  node %d/%d: signing %s\n", plan.OperatorID, plan.NodeID, id.Node.SigningAddr)
	if id.Node.BaseURL != "" {
		p.printf("  node base_url on chain: %s\n", id.Node.BaseURL)
		// The listen port isn't final until askServing runs (after this
		// preflight), so defer the port-mismatch reconcile — carry the on-chain
		// URL forward and compute the note against the final plan.Listen.
		plan.OnChainBaseURL = id.Node.BaseURL
	} else {
		plan.Notes = append(plan.Notes,
			"This node's on-chain baseUrl is empty — clients cannot discover it. Set it with updateNodeUrl, or enable server.tls.ip_sync.url.")
	}

	checkKeystore(ctx, p, plan, id.Node.SigningAddr)
	checkAccounts(ctx, p, plan, ac, id)
}

// checkKeystore verifies the node's hot signing key is loadable from this
// environment — the same precheck main() runs, which is a hard startup
// failure when it doesn't hold the node box's address.
func checkKeystore(ctx context.Context, p *prompter, plan *configPlan, signingAddr string) {
	ks, err := keystore.LoadFromEnv(ctx)
	if err != nil {
		msg := fmt.Sprintf("Keystore did not load (%v). Set <NAME>_MNEMONIC or ZS_MNEMONIC_URLS — see %s.", err, keystoreDocURL)
		p.printf("  keystore: %v\n", err)
		plan.Notes = append(plan.Notes, msg)
		return
	}
	if ks.HasAccount(signingAddr) {
		p.printf("  keystore: holds the node's signing key\n")
		plan.SigningKeyLoaded = true
		return
	}
	msg := fmt.Sprintf("The keystore does not hold this node's signing address %s — the node cannot sign tickets, receipts, or settlements and will refuse to start. Loaded: %s",
		signingAddr, strings.Join(ks.Addresses(), ", "))
	p.printf("  keystore: MISSING signing key %s\n", signingAddr)
	if addrs := ks.Addresses(); len(addrs) > 0 {
		p.printf("            loaded instead: %s\n", strings.Join(addrs, ", "))
	}
	plan.Notes = append(plan.Notes, msg)
}

// checkAccounts reports the owner's USDC opt-in and the signer's ALGO float.
// The opt-in and the 1 ALGO floor are boot-time hard failures on a settling
// node, so surfacing them here converts "the daemon exits with a cryptic error"
// into a to-do list. The routing floor is a note, not a blocker: the node starts
// below it but proxies and clients won't send it inference requests.
func checkAccounts(ctx context.Context, p *prompter, plan *configPlan, ac algod.Client, id preflight.Identity) {
	if total, spendable, err := preflight.SigningBalances(ctx, id.Node.SigningAddr, ac); err != nil {
		p.printf("  (could not read the signing balance: %v)\n", err)
	} else {
		algos, spendAlgos := float64(total)/1e6, float64(spendable)/1e6
		switch {
		case total < preflight.MinSigningMicroAlgos:
			msg := fmt.Sprintf("The signing address holds %.3f ALGO; the node requires at least 1 ALGO to pay on-chain fees and refuses to start below it.", algos)
			p.printf("  signing balance: %.3f ALGO — BELOW the 1 ALGO floor\n", algos)
			plan.Notes = append(plan.Notes, msg)
		case !plan.RelayOnly && selection.SignerUnderfunded(&spendable):
			msg := fmt.Sprintf("The signing address has %.3f ALGO spendable; proxies and clients won't send inference requests to a node with less than 5 ALGO spendable (it pays every request's network fees). Top it up before expecting traffic.", spendAlgos)
			p.printf("  signing balance: %.3f ALGO (%.3f spendable) — BELOW the 5 ALGO routing floor\n", algos, spendAlgos)
			plan.Notes = append(plan.Notes, msg)
		default:
			p.printf("  signing balance: %.3f ALGO (%.3f spendable)\n", algos, spendAlgos)
		}
	}

	if plan.RelayOnly {
		// A relay receives no payouts, so the USDC opt-in is irrelevant to it.
		return
	}
	// The payout asset id lives in the contract's global state.
	esc, err := escrow.NewClient(plan.EscrowAppID, ac)
	if err != nil {
		return
	}
	if err := esc.RefreshConfig(ctx, id.Operator.OwnerAddr); err != nil {
		p.printf("  (could not read the escrow contract config: %v)\n", err)
		return
	}
	optedIn, frozen, err := preflight.OwnerUSDCHolding(ctx, id.Operator.OwnerAddr, ac, esc.UsdcAssetID)
	if err != nil {
		p.printf("  (could not read the owner USDC opt-in: %v)\n", err)
		return
	}
	switch {
	case !optedIn:
		p.printf("  owner USDC opt-in (asset %d): NO\n", esc.UsdcAssetID)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The owner address %s is not opted into USDC asset %d, so it can't receive settlement payouts, and the node refuses to start. Opt in from the cold owner account.",
			id.Operator.OwnerAddr, esc.UsdcAssetID))
	case frozen:
		p.printf("  owner USDC opt-in (asset %d): FROZEN\n", esc.UsdcAssetID)
		plan.Notes = append(plan.Notes, fmt.Sprintf("The owner address %s holds USDC asset %d frozen, so it can't receive settlement payouts, and the node refuses to start. Register an owner address whose USDC isn't frozen.",
			id.Operator.OwnerAddr, esc.UsdcAssetID))
	default:
		p.printf("  owner USDC opt-in (asset %d): yes\n", esc.UsdcAssetID)
	}
}

// resolveAlgod returns the network's algod endpoint and token through the
// shared proto resolver — the same code path config.Load runs, so the wizard
// talks to exactly the node the daemon would. NODE_ALGOD_* overrides are
// honored for the same reason.
func resolveAlgod(network string) (endpoint, token string, err error) {
	ac := algod.Config{
		Network:  network,
		Endpoint: os.Getenv("NODE_ALGOD_ENDPOINT"),
		Token:    os.Getenv("NODE_ALGOD_TOKEN"),
	}
	if err := ac.Resolve(); err != nil {
		return "", "", err
	}
	if ac.ResolvedEndpoint == "" {
		return "", "", fmt.Errorf("no default algod endpoint for network %q", network)
	}
	return ac.ResolvedEndpoint, ac.ResolvedToken, nil
}

// baseURLNote flags a mismatch between the port a node listens on and the URL
// clients were told to reach it at — clients would not reach the node. WARN
// rather than an error because TLS/ip_sync can legitimately manage the URL, but
// it describes a node nobody can reach, so it must not read as a remark.
//
// dstack says the URL is a dstack gateway's, which names the container port in
// the host's first label (https://<app-id>-9090.<gateway-domain>) rather than
// after a colon.
func baseURLNote(onChain, listen string, solana, dstack bool) string {
	if onChain == "" {
		return "" // no on-chain baseUrl read (unregistered node / --no-chain)
	}
	port := portOf(listen)
	if port == "" || strings.Contains(onChain, ":"+port) || (dstack && gatewayHostNamesPort(onChain, port)) {
		return ""
	}
	if solana {
		return fmt.Sprintf("WARN: The on-chain base_url (%s) does not name this node's listen port (%s) — clients will not reach this node. Fix the listen port or update the node's base URL in the operator dashboard (update_node_url).", onChain, port)
	}
	return fmt.Sprintf("WARN: The on-chain baseUrl (%s) does not name this node's listen port (%s) — clients will not reach this node. Fix the listen port or update the on-chain baseUrl (updateNodeUrl / server.tls.ip_sync.url).", onChain, port)
}

func gatewayHostNamesPort(rawURL, port string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	label, _, _ := strings.Cut(u.Hostname(), ".")
	return strings.HasSuffix(label, "-"+port)
}
