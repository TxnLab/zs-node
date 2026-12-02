/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package preflight holds the boot-time checks that answer "can this node
// actually run?" — the on-chain operator/node box load and the two account
// prechecks (owner USDC opt-in, signing-address ALGO floor).
//
// These used to live as near-duplicate unexported helpers in main.go and
// internal/cli/nfd_dns.go. They are shared here because a third consumer —
// the `zs-node init` wizard — needs them in a *reporting* shape (tell the
// operator what's wrong, don't os.Exit), while the daemon needs them in the
// original fail-fast shape. ReadIdentity is the reporting primitive;
// LoadOperatorFromChain is the fail-fast wrapper the daemon and the admin
// subcommands use.
//
// Nothing here submits a transaction — every call is a read.
package preflight

import (
	"context"
	"fmt"

	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"

	"github.com/TxnLab/zs-node/internal/config"
)

// MinSigningMicroAlgos is the boot-time floor for the signing address's ALGO
// balance. The signing address pays the network fee on every txn the node
// submits (settlement, ACME DNS-01, ip_sync u.dns / baseUrl updates), so a
// drained signer breaks those paths at runtime; 1 ALGO covers a healthy burst
// of them and is trivially fundable.
const MinSigningMicroAlgos uint64 = 1_000_000

// Identity is the pair of on-chain boxes that together describe "this node":
// the operator box (the economic entity — cold owner address, NFD) and this
// node's own box (the running endpoint — hot signing key, base URL). Either
// may be nil when the corresponding box does not exist on chain.
type Identity struct {
	Operator *escrow.OperatorRecord
	Node     *escrow.NodeRecord
}

// ReadIdentity fetches the operator and node boxes for (operatorID, nodeID)
// without judging them: a box that does not exist comes back as a nil field,
// not an error. Only a transport / decode failure is an error. This is the
// shape the init wizard wants — it reports "operator 7 not found on chain"
// as a finding the operator can act on rather than aborting the whole run.
//
// The node box read is skipped when the operator box is absent: the node box
// key is scoped under the operator, so a missing operator makes the second
// round-trip pointless.
func ReadIdentity(ctx context.Context, appID, operatorID, nodeID uint64, ac algod.Client) (Identity, error) {
	var id Identity
	op, err := escrow.ReadOperatorBox(ctx, appID, operatorID, ac)
	if err != nil {
		return id, fmt.Errorf("read operator %d box: %w", operatorID, err)
	}
	id.Operator = op
	if op == nil {
		return id, nil
	}
	node, err := escrow.ReadNodeBox(ctx, appID, operatorID, nodeID, ac)
	if err != nil {
		return id, fmt.Errorf("read node %d/%d box: %w", operatorID, nodeID, err)
	}
	id.Node = node
	return id, nil
}

// Apply gap-fills cfg from the on-chain records: OwnerAddr and NFDAppID from
// the operator box, SigningAddr from this node's box (the operator/node split
// puts the hot key on the node). Explicit config always wins — a field that
// is already set is left alone. Absent records fill nothing.
func Apply(cfg *config.Config, id Identity) {
	if id.Operator != nil {
		if cfg.Zs.OwnerAddr == "" {
			cfg.Zs.OwnerAddr = id.Operator.OwnerAddr
		}
		if cfg.Zs.NFDAppID == 0 {
			cfg.Zs.NFDAppID = id.Operator.NFDAppID
		}
	}
	if id.Node != nil && cfg.Zs.SigningAddr == "" {
		cfg.Zs.SigningAddr = id.Node.SigningAddr
	}
}

// readIdentity is ReadIdentity, swapped by tests, which have no algod that
// serves boxes.
var readIdentity = ReadIdentity

// LoadOperatorFromChain is the fail-fast form the daemon and nfd-dns use,
// both of which sign as the node: FillOperatorFromChain, then a refusal of a
// signing_addr set in config that is not the node box's. The contract accepts
// this node's open() and its half of settle() only from the node box's
// current key, so such a node could boot and then open no paid ticket and
// settle none; refusing at boot also catches a restart mid key rotation that
// still names the old key.
func LoadOperatorFromChain(ctx context.Context, cfg *config.Config, ac algod.Client) error {
	id, err := FillOperatorFromChain(ctx, cfg, ac)
	if err != nil {
		return err
	}
	if cfg.Zs.SigningAddr != id.Node.SigningAddr {
		return fmt.Errorf("zs.signing_addr %s is not node %d/%d's signing address on chain (%s)",
			cfg.Zs.SigningAddr, cfg.Zs.OperatorID, cfg.Zs.NodeID, id.Node.SigningAddr)
	}
	return nil
}

// FillOperatorFromChain reads both boxes, treats a missing one as a hard
// error, and gap-fills cfg, without LoadOperatorFromChain's signing-key
// check. The settlement subcommands use it: each either signs nothing or
// calls a permissionless method, and they warn per ticket when the key would
// be refused. A zero EscrowAppID is a caller error here — callers that
// tolerate it (the nfd-dns / settlement subcommands, which can run against a
// ticket-only node) check for it before calling.
func FillOperatorFromChain(ctx context.Context, cfg *config.Config, ac algod.Client) (Identity, error) {
	if cfg.Zs.EscrowAppID == 0 {
		return Identity{}, fmt.Errorf("zs.escrow_app_id is required to load operator data from chain")
	}
	id, err := readIdentity(ctx, cfg.Zs.EscrowAppID, cfg.Zs.OperatorID, cfg.Zs.NodeID, ac)
	if err != nil {
		return id, err
	}
	if id.Operator == nil {
		return id, fmt.Errorf("operator %d not found on chain (escrow app %d)", cfg.Zs.OperatorID, cfg.Zs.EscrowAppID)
	}
	if id.Node == nil {
		return id, fmt.Errorf("node %d/%d not found on chain (escrow app %d)", cfg.Zs.OperatorID, cfg.Zs.NodeID, cfg.Zs.EscrowAppID)
	}
	Apply(cfg, id)
	return id, nil
}

// VerifyOperatorAccounts is the full-node boot-time precheck: owner opted
// into USDC, signer funded. Relay-only mode calls VerifySigningBalance alone
// (a relay receives no payouts, so the USDC opt-in is irrelevant, but it
// still submits ACME / ip_sync txns when those are on).
func VerifyOperatorAccounts(ctx context.Context, cfg *config.Config, ac algod.Client, usdcAssetID uint64) error {
	if err := VerifyOwnerUSDCOptIn(ctx, cfg, ac, usdcAssetID); err != nil {
		return err
	}
	return VerifySigningBalance(ctx, cfg, ac)
}

// VerifyOwnerUSDCOptIn fails when the cold owner address can't hold the USDC
// asset id the escrow app routes payouts in: not opted in, or frozen by the
// asset's freeze address. The contract forfeits a payout it can't deliver to
// the treasury, so a node serving in that state works for nothing. The read
// goes through the same algod client the admission / settlement paths use, so
// a mis-configured endpoint surfaces here too.
func VerifyOwnerUSDCOptIn(ctx context.Context, cfg *config.Config, ac algod.Client, usdcAssetID uint64) error {
	optedIn, frozen, err := OwnerUSDCHolding(ctx, cfg.Zs.OwnerAddr, ac, usdcAssetID)
	if err != nil {
		return err
	}
	if !optedIn {
		return fmt.Errorf("owner address %s is not opted into USDC asset %d, so it can't receive settlement payouts; have the cold owner opt into asset %d before starting the node",
			cfg.Zs.OwnerAddr, usdcAssetID, usdcAssetID)
	}
	if frozen {
		return fmt.Errorf("owner address %s holds USDC asset %d frozen, so it can't receive settlement payouts; register an owner address whose USDC isn't frozen",
			cfg.Zs.OwnerAddr, usdcAssetID)
	}
	return nil
}

// VerifySigningBalance fails when the hot signing address holds less than
// MinSigningMicroAlgos. Catching it at boot turns a runtime txn rejection
// into an actionable startup error.
func VerifySigningBalance(ctx context.Context, cfg *config.Config, ac algod.Client) error {
	micro, _, err := SigningBalances(ctx, cfg.Zs.SigningAddr, ac)
	if err != nil {
		return err
	}
	if micro < MinSigningMicroAlgos {
		return fmt.Errorf("signing address %s has %d microAlgos, need at least %d (1 ALGO) to pay on-chain fees; fund the signing address before starting the node",
			cfg.Zs.SigningAddr, micro, MinSigningMicroAlgos)
	}
	return nil
}

// SigningBalances returns the address's total microALGO balance and its
// spendable share (total − Algorand min-balance, floored at 0) from one algod
// read, without judging either — the reporting counterpart of
// VerifySigningBalance, so doctor and the wizard print the numbers next to the
// floors rather than turning them into errors. The two answer different
// questions: the boot floor (MinSigningMicroAlgos) is on the total, while
// proxies and clients route on the spendable figure
// (selection.MinSignerSpendableMicroAlgos).
func SigningBalances(ctx context.Context, addr string, ac algod.Client) (total, spendable uint64, err error) {
	acct, err := ac.SDKClient().AccountInformation(addr).Do(ctx)
	if err != nil {
		return 0, 0, fmt.Errorf("read signing account %s: %w", addr, err)
	}
	if acct.Amount > acct.MinBalance {
		spendable = acct.Amount - acct.MinBalance
	}
	return acct.Amount, spendable, nil
}

// OwnerUSDCHolding reports whether the address is opted into the USDC asset
// and whether that holding is frozen, without turning a "no" into an error.
// Either one stops the address receiving payouts. The reporting counterpart
// of VerifyOwnerUSDCOptIn.
func OwnerUSDCHolding(ctx context.Context, addr string, ac algod.Client, usdcAssetID uint64) (optedIn, frozen bool, err error) {
	acct, err := ac.SDKClient().AccountInformation(addr).Do(ctx)
	if err != nil {
		return false, false, fmt.Errorf("read owner account %s: %w", addr, err)
	}
	for _, h := range acct.Assets {
		if h.AssetId == usdcAssetID {
			return true, h.IsFrozen, nil
		}
	}
	return false, false, nil
}
