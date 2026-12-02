/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package preflight

import (
	"context"
	"errors"
	"fmt"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/balance"
	"github.com/TxnLab/zs-node/internal/config"
)

// SolanaIdentity is what a Solana node reads at boot: the program's Config,
// the operator that owns this node, and the node itself.
type SolanaIdentity struct {
	Config   *zsescrow.Config
	Operator *zsescrow.Operator
	Node     *zsescrow.Node
}

// LoadSolanaNode is LoadOperatorFromChain for a Solana node. Every account a
// served ticket needs is checked here, because each one missing fails every
// open or settle at runtime instead: the program, its Config, the operator,
// the node, and the node's vault, which receives the escrow and must be a
// token account of the Config's USDC mint. It gap-fills
// owner_addr and signing_addr from the accounts, as the Algorand load does
// from the boxes.
//
// It also refuses a signing_addr set in config that is not the node's: the
// program checks the node's signing key on every open the node co-signs, so
// a node holding another key could serve nothing.
func LoadSolanaNode(ctx context.Context, cfg *config.Config, c rpc.Client) (SolanaIdentity, error) {
	var id SolanaIdentity
	program := cfg.Chain.ResolvedProgram
	d := zsescrow.Deployment{Program: program}

	acct, err := readAccount(ctx, c, program, fmt.Sprintf("program %s is not deployed at %s", program, cfg.Chain.ResolvedRPCURL))
	if err != nil {
		return id, err
	}
	if !acct.Executable {
		return id, fmt.Errorf("program %s is not a program (the account at that address is not executable)", program)
	}
	if acct, err = readAccount(ctx, c, d.Config(), fmt.Sprintf("program %s has no Config; it is deployed but not initialized", program)); err != nil {
		return id, err
	}
	if id.Config, err = zsescrow.DecodeConfig(acct.Data); err != nil {
		return id, fmt.Errorf("decode Config: %w", err)
	}

	opID, nodeID := cfg.Zs.OperatorID, cfg.Zs.NodeID
	if acct, err = readAccount(ctx, c, d.Operator(opID), fmt.Sprintf("operator %d not found on chain (program %s)", opID, program)); err != nil {
		return id, err
	}
	if id.Operator, err = zsescrow.DecodeOperator(acct.Data); err != nil {
		return id, fmt.Errorf("decode operator %d: %w", opID, err)
	}
	if acct, err = readAccount(ctx, c, d.Node(opID, nodeID), fmt.Sprintf("node %d/%d not found on chain (program %s)", opID, nodeID, program)); err != nil {
		return id, err
	}
	if id.Node, err = zsescrow.DecodeNode(acct.Data); err != nil {
		return id, fmt.Errorf("decode node %d/%d: %w", opID, nodeID, err)
	}
	if acct, err = readAccount(ctx, c, id.Node.Vault, fmt.Sprintf("node %d/%d's vault %s does not exist", opID, nodeID, id.Node.Vault)); err != nil {
		return id, err
	}
	// The vault's address is the node account's word, so it is checked as
	// the token account a settle pays into rather than trusted.
	if acct.Owner != solana.TokenProgramID {
		return id, fmt.Errorf("node %d/%d's vault %s is not a token account (owner %s)", opID, nodeID, id.Node.Vault, acct.Owner)
	}
	vault, err := zsescrow.DecodeTokenAccount(acct.Data)
	if err != nil {
		return id, fmt.Errorf("decode node %d/%d's vault: %w", opID, nodeID, err)
	}
	if vault.Mint != id.Config.USDCMint {
		return id, fmt.Errorf("node %d/%d's vault %s holds mint %s, not the escrow's USDC %s", opID, nodeID, id.Node.Vault, vault.Mint, id.Config.USDCMint)
	}

	if cfg.Zs.OwnerAddr == "" {
		cfg.Zs.OwnerAddr = id.Operator.Owner.String()
	}
	signing := id.Node.Signing.String()
	switch cfg.Zs.SigningAddr {
	case "":
		cfg.Zs.SigningAddr = signing
	case signing:
	default:
		return id, fmt.Errorf("zs.signing_addr %s is not node %d/%d's signing key on chain (%s)", cfg.Zs.SigningAddr, opID, nodeID, signing)
	}
	return id, nil
}

// SolanaKeyForms is where and in what form a Solana signing key loads, for
// every message that reports one missing. The keystore reads any of the
// forms from any of the providers, and an operator new to Solana holds one
// of them without knowing which the node takes; an Algorand operator's
// 25-word mnemonic, the likely mistake, derives no Solana key.
const SolanaKeyForms = "load it through any *_MNEMONIC env var (e.g. OPERATOR_SIGNING_MNEMONIC) " +
	"or a ZS_MNEMONIC_URLS entry (a file://, AWS, GCP or Azure secret, or the key itself as literal:<key>; " +
	"e.g. ZS_MNEMONIC_URLS=signing=file:///path/to/node.json for a solana-keygen keypair file), holding one of: " +
	"a 12- to 24-word BIP-39 recovery phrase (a Phantom or Solflare wallet's, account 0 at m/44'/501'/0'/0'), " +
	"a solana-keygen keypair file's JSON array (load the file: the phrase a plain solana-keygen new printed derives another address here), " +
	"or a base58 64-byte secret key (a wallet's \"Export private key\"); " +
	"an Algorand 25-word mnemonic derives no Solana key"

// SolanaSigningKeyMissing is the refusal of a keystore that does not hold
// the node's signing key.
func SolanaSigningKeyMissing(signing string, loaded []string) error {
	return fmt.Errorf("keystore: signing address %s not loaded (loaded: %v); %s", signing, loaded, SolanaKeyForms)
}

// MinSolanaSigningLamports is the boot floor for a Solana signing key's
// spendable lamports: one ending the driver sends, a claim or a lapse, at
// one signature's 5,000 plus 60 of priority fee (1,000 micro-lamports a unit
// on the node's 60,000-unit limit). It sits under the payers' routing floor
// (selection.MinSignerSpendableLamports, one open), as Algorand's 1 ALGO
// boot floor sits under its 5 ALGO one, so a thin key still boots and
// settles what it served while payers route elsewhere.
const MinSolanaSigningLamports uint64 = 5_060

// SolanaSigningUnderfunded is whether spendable lamports, above
// balance.SolanaSignerReserveLamports, are too few for the node to boot.
// doctor reads it too.
func SolanaSigningUnderfunded(spendable uint64) bool { return spendable < MinSolanaSigningLamports }

// VerifySolanaSigningBalance fails when the signing key's spendable lamports
// are under MinSolanaSigningLamports.
func VerifySolanaSigningBalance(ctx context.Context, c rpc.Client, signing solana.PublicKey) error {
	total, spendable, err := balance.SolanaBalances(ctx, c, signing)
	if err != nil {
		return err
	}
	if SolanaSigningUnderfunded(spendable) {
		return fmt.Errorf("signing key %s has %d lamports, %d above the %d-lamport reserve, need at least %d above it to pay one transaction's fee "+
			"(and %d for payers to route to it); fund the signing key before starting the node",
			signing, total, spendable, balance.SolanaSignerReserveLamports, MinSolanaSigningLamports, selection.MinSignerSpendableLamports)
	}
	return nil
}

// SolanaPayoutReceivable is whether owner's USDC account under d can take a
// transfer, by the token program's own checks: the program pays that address
// whoever its authority is now, so unlike a payer's refund the authority is
// not checked.
func SolanaPayoutReceivable(ctx context.Context, c rpc.Client, d zsescrow.Deployment, owner solana.PublicKey) error {
	acct, err := c.GetAccountInfo(ctx, d.TokenAccount(owner), rpc.Confirmed)
	switch {
	case errors.Is(err, rpc.ErrNotFound):
		return errors.New("no USDC account")
	case err != nil:
		return fmt.Errorf("read the USDC account: %w", err)
	case acct.Owner != solana.TokenProgramID:
		return errors.New("the USDC account is not a token account")
	}
	t, err := zsescrow.DecodeTokenAccount(acct.Data)
	switch {
	case err != nil:
		return err
	case t.Mint != d.Mint:
		return errors.New("the USDC account is of another mint")
	case t.State != zsescrow.TokenInitialized:
		return errors.New("the USDC account is frozen")
	}
	return nil
}

// readAccount reads key, answering missing for an account that does not
// exist.
func readAccount(ctx context.Context, c rpc.Client, key solana.PublicKey, missing string) (*rpc.Account, error) {
	acct, err := c.GetAccountInfo(ctx, key, rpc.Confirmed)
	if errors.Is(err, rpc.ErrNotFound) {
		return nil, errors.New(missing)
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", key, err)
	}
	return acct, nil
}
