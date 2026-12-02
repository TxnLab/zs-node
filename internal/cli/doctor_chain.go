/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/selection"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
)

const secChain = "Chain"

// checkChain runs the on-chain and keystore prerequisites. Most are hard
// startup failures in main.go, so the exam's job is to turn "the daemon exits
// with a cryptic error" into a to-do list, in the order main.go hits them.
// The rest fail where the daemon starts but no payer can pay or reach it, and
// warn where it starts short of traffic.
//
// It reads only; nothing here submits a transaction.
func checkChain(ctx context.Context, rep *doctorReport, cfg *config.Config) {
	if cfg.Chain.Solana() {
		checkSolanaChain(ctx, rep, cfg)
		return
	}
	if cfg.Zs.EscrowAppID == 0 {
		rep.skip(secChain, "zs.escrow_app_id is 0 — the node runs in test-isolation mode and cannot admit or settle, so there is no on-chain identity to check")
		return
	}

	ctx, cancel := context.WithTimeout(ctx, chainPreflightTimeout)
	defer cancel()

	endpoint, token, err := resolveAlgod(cfg.Algod.Network)
	if err != nil {
		rep.fail(secChain, "algod endpoint resolves", err.Error(), cfg.Algod.Network)
		return
	}
	ac, err := algod.NewClient(endpoint, token)
	if err != nil {
		rep.fail(secChain, "algod client", err.Error(), endpoint)
		return
	}

	id, err := preflight.ReadIdentity(ctx, cfg.Zs.EscrowAppID, cfg.Zs.OperatorID, cfg.Zs.NodeID, ac)
	if err != nil {
		rep.fail(secChain, "algod reachable",
			"the node reads its operator and node records at startup and refuses to run without them.",
			fmt.Sprintf("%s: %v", endpoint, err))
		return
	}
	rep.ok(secChain, "algod reachable", endpoint)
	checkChainIdentity(ctx, rep, cfg, ac, id)
}

// checkChainIdentity judges the boxes checkChain read. It is split out so a
// test can hand it an Identity directly: the rows below are wired to different
// keys (the daemon's vs the node box's), and only a test at this level notices
// when a call site swaps them.
func checkChainIdentity(ctx context.Context, rep *doctorReport, cfg *config.Config, ac algod.Client, id preflight.Identity) {
	if id.Operator == nil {
		rep.fail(secChain, fmt.Sprintf("operator %d registered", cfg.Zs.OperatorID),
			"register the operator (createOperator) at https://operator.zerosignal.ai/. The node refuses to start without it.",
			fmt.Sprintf("not on ZeroSignalEscrow app %d (%s)", cfg.Zs.EscrowAppID, cfg.Algod.Network))
		return
	}
	rep.ok(secChain, fmt.Sprintf("operator %d registered", cfg.Zs.OperatorID),
		"owner "+string(id.Operator.OwnerAddr))
	if id.Operator.Status == escrow.OperatorStatusEvicted {
		rep.fail(secChain, "operator is not evicted",
			"an evicted operator is hidden from discovery and open() reverts, so no client can pay this node. It must be reinstated.",
			"(EVICTED)")
	}

	if id.Node == nil {
		rep.fail(secChain, fmt.Sprintf("node %d/%d registered", cfg.Zs.OperatorID, cfg.Zs.NodeID),
			"register this endpoint (createNode) at https://operator.zerosignal.ai/. The node refuses to start without it.")
		return
	}
	rep.ok(secChain, fmt.Sprintf("node %d/%d registered", cfg.Zs.OperatorID, cfg.Zs.NodeID),
		"signing "+id.Node.SigningAddr)

	checkChainKeystore(ctx, rep, daemonSigningAddr(cfg, id))
	checkPinnedSigningAddr(rep, cfg, id.Node.SigningAddr)
	checkChainBalances(ctx, rep, cfg, ac, id)
	checkChainBaseURL(rep, cfg, id)
	checkListenPort(rep, cfg)
}

// daemonSigningAddr is the key the daemon's prechecks run against: the node
// box's. A pinned zs.signing_addr either matches it or stops the boot before
// those prechecks (checkPinnedSigningAddr reports that case).
func daemonSigningAddr(_ *config.Config, id preflight.Identity) string {
	return id.Node.SigningAddr
}

// checkChainKeystore mirrors main.go's hard precheck: the hot keystore must
// hold the signing address, or the node can sign nothing.
func checkChainKeystore(ctx context.Context, rep *doctorReport, signingAddr string) {
	ks, err := keystore.LoadFromEnv(ctx)
	if err != nil {
		rep.fail(secChain, "keystore holds the signing key",
			"set <NAME>_MNEMONIC or ZS_MNEMONIC_URLS — see "+keystoreDocURL+".",
			"keystore did not load: "+err.Error())
		return
	}
	if ks.HasAccount(signingAddr) {
		rep.ok(secChain, "keystore holds the signing key")
		return
	}
	detail := fmt.Sprintf("missing %s", signingAddr)
	if addrs := ks.Addresses(); len(addrs) > 0 {
		detail += "; loaded instead: " + strings.Join(addrs, ", ")
	}
	rep.fail(secChain, "keystore holds the signing key",
		"without it the node can sign no tickets, receipts, or settlements, and refuses to start.",
		detail)
}

// checkPinnedSigningAddr catches a zs.signing_addr pinned in config that the
// node box no longer names. The daemon refuses to start on it
// (preflight.LoadOperatorFromChain), because the contract accepts open() and
// the node's half of settle() only under the box's current key, so doctor
// fails it too.
func checkPinnedSigningAddr(rep *doctorReport, cfg *config.Config, chainSigning string) {
	if cfg.Zs.SigningAddr == "" || cfg.Zs.SigningAddr == chainSigning {
		return
	}
	rep.fail(secChain, "configured signing_addr is the node's current key",
		"the node refuses to start until it matches the node box. Update zs.signing_addr or remove it to use the on-chain key.",
		fmt.Sprintf("configured %s, on chain %s", cfg.Zs.SigningAddr, chainSigning))
}

// checkChainBalances covers the funding prerequisites. The 1 ALGO signer floor
// and the USDC opt-in are boot-time hard failures on a settling node (the
// opt-in is skipped for a relay, which never receives a payout). The routing
// floor is a warning, not a failure: the daemon starts below it, it just
// receives no traffic — and doctor must not FAIL where the daemon starts.
func checkChainBalances(ctx context.Context, rep *doctorReport, cfg *config.Config, ac algod.Client, id preflight.Identity) {
	total, spendable, err := preflight.SigningBalances(ctx, id.Node.SigningAddr, ac)
	if err != nil {
		rep.warn(secChain, "signer holds at least 1 ALGO", "could not read the balance: "+err.Error())
	} else {
		rep.verdict(secChain, "signer holds at least 1 ALGO",
			total >= preflight.MinSigningMicroAlgos,
			"the node pays on-chain fees from this address and refuses to start below the floor. Fund it.",
			fmt.Sprintf("%.3f ALGO", float64(total)/1e6))
	}

	if cfg.Zs.RelayOnly {
		return
	}
	if err == nil {
		checkRoutingFloor(rep, spendable)
	}
	esc, err := escrow.NewClient(cfg.Zs.EscrowAppID, ac)
	if err != nil {
		return
	}
	if err := esc.RefreshConfig(ctx, string(id.Operator.OwnerAddr)); err != nil {
		rep.warn(secChain, "owner opted into USDC", "could not read the escrow contract config: "+err.Error())
		return
	}
	optedIn, frozen, err := preflight.OwnerUSDCHolding(ctx, string(id.Operator.OwnerAddr), ac, esc.UsdcAssetID)
	if err != nil {
		rep.warn(secChain, "owner opted into USDC", "could not read the opt-in: "+err.Error())
		return
	}
	fix := fmt.Sprintf("opt %s into asset %d from the cold owner account — it can't receive settlement payouts until it is, and the node refuses to start.",
		id.Operator.OwnerAddr, esc.UsdcAssetID)
	if frozen {
		fix = fmt.Sprintf("%s holds asset %d frozen, so it can't receive settlement payouts, and the node refuses to start. Register an owner address whose USDC isn't frozen.",
			id.Operator.OwnerAddr, esc.UsdcAssetID)
	}
	rep.verdict(secChain, "owner opted into USDC", optedIn && !frozen, fix, fmt.Sprintf("(asset %d)", esc.UsdcAssetID))
}

// checkRoutingFloor reports whether the signer's spendable ALGO clears the
// floor under which proxies and clients skip this node as a target. Split out
// so the verdict is testable without an algod.
func checkRoutingFloor(rep *doctorReport, spendable uint64) {
	const label = "signer has at least 5 ALGO spendable (routing floor)"
	detail := fmt.Sprintf("%.3f ALGO spendable", float64(spendable)/1e6)
	if selection.SignerUnderfunded(&spendable) {
		rep.warn(secChain, label,
			"proxies and clients skip a node whose signing account has less than 5 ALGO spendable (balance minus the Algorand minimum balance), because it pays the network fees of every request. The node starts, but receives no inference requests until you top it up.",
			detail)
		return
	}
	rep.ok(secChain, label, detail)
}

// checkChainBaseURL catches a node listening somewhere clients aren't told to
// look. Advisory, because TLS/ip_sync can legitimately manage the URL and a
// reverse proxy can legitimately change the port.
func checkChainBaseURL(rep *doctorReport, cfg *config.Config, id preflight.Identity) {
	if id.Node.BaseURL == "" {
		rep.fail(secChain, "on-chain baseUrl is set",
			"clients discover this node by its on-chain baseUrl; empty means nobody can reach it. Set it with updateNodeUrl, or enable server.tls.ip_sync.url.",
			"(empty)")
		return
	}
	if note := baseURLNote(id.Node.BaseURL, cfg.Server.Listen, false, cfg.TEE.Mode == config.TEEModeDstackTDX); note != "" {
		rep.warn(secChain, "on-chain baseUrl names the listen port",
			"fix the listen port, or update the on-chain baseUrl (updateNodeUrl / server.tls.ip_sync.url).",
			id.Node.BaseURL)
		return
	}
	rep.ok(secChain, "on-chain baseUrl is set", id.Node.BaseURL)
}

// checkListenPort reports whether the public listener could bind. A busy port
// is ambiguous — most often it is this operator's own node already running —
// so it is a warning with that reading spelled out rather than a failure.
func checkListenPort(rep *doctorReport, cfg *config.Config) {
	addr := cfg.Server.Listen
	if addr == "" {
		return
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		rep.warn(secChain, fmt.Sprintf("listen port %s is free", addr),
			"usually this node is already running, which is fine. If it isn't, something else holds the port and the daemon will fail to bind.",
			err.Error())
		return
	}
	_ = ln.Close()
	rep.ok(secChain, fmt.Sprintf("listen port %s is free", addr))
}
