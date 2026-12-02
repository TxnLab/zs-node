/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package balance

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
)

// LamportsPerSOL is the fixed-point scale of a SOL (9 decimals).
const LamportsPerSOL = 1_000_000_000

// SolanaSignerReserveLamports is the part of a Solana signing key's balance
// payers count as unspendable: the rent-exempt minimum of an account with no
// data, at the highest per-byte rate the cluster can charge. It must equal
// proto's (zs.SolanaChainReader.ReadSignerSpendableLamports subtracts it), or
// the node's routing-floor ERROR fires at another balance than the payers'
// exclusion; TestSolanaSpendable_MatchesThePayers pins the two.
const SolanaSignerReserveLamports uint64 = 890_880

// solanaBalanceCommitment is the payers' (proto's solanaRegistryCommitment),
// so the node reads the balance they route on.
const solanaBalanceCommitment = rpc.Confirmed

// SolanaBalances reads addr's lamports and the part above
// SolanaSignerReserveLamports. An account that does not exist reads 0.
func SolanaBalances(ctx context.Context, c rpc.Client, addr solana.PublicKey) (total, spendable uint64, err error) {
	total, err = c.GetBalance(ctx, addr, solanaBalanceCommitment)
	if err != nil {
		return 0, 0, fmt.Errorf("read signing account %s: %w", addr, err)
	}
	return total, max(total, SolanaSignerReserveLamports) - SolanaSignerReserveLamports, nil
}

// NewSolanaMonitor is NewMonitor for a Solana signing key, in lamports.
func NewSolanaMonitor(c rpc.Client, addr solana.PublicKey, interval, timeout time.Duration, warnBelowLamports uint64, log *slog.Logger) *Monitor {
	read := func(ctx context.Context) (uint64, uint64, error) { return SolanaBalances(ctx, c, addr) }
	return newMonitor(read, SOL, addr.String(), interval, timeout, warnBelowLamports, log)
}
