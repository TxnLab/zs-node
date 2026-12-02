/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package eviction

import (
	"context"
	"errors"
	"fmt"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// SolanaChainClient is ChainClient on the Solana rail: it reads the
// operator's account under the zs_escrow program.
type SolanaChainClient struct {
	RPC     rpc.Client
	Program solana.PublicKey
}

// OperatorActive reports whether the operator's account exists with status
// Active. A closed account and an Evicted one are both (false, nil), since
// the program refuses either's opens. A read or decode failure is an error,
// which the watchdog counts as inconclusive: an account it cannot read is no
// evidence the operator is gone.
func (c *SolanaChainClient) OperatorActive(ctx context.Context, operatorID uint64) (bool, error) {
	key := zsescrow.Deployment{Program: c.Program}.Operator(operatorID)
	// Confirmed, as payers read the registry, so an eviction reaches this
	// node about when it reaches their routing.
	acct, err := c.RPC.GetAccountInfo(ctx, key, rpc.Confirmed)
	if errors.Is(err, rpc.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read operator %d (%s): %w", operatorID, key, err)
	}
	// Only the program writes its PDA, but anyone can fund the address once
	// the program has closed the account, leaving a System-owned one there
	// that would decode as nothing forever and hold the watchdog
	// inconclusive. The payers skip an account the program doesn't own too.
	if acct.Owner != c.Program {
		return false, nil
	}
	op, err := zsescrow.DecodeOperator(acct.Data)
	if err != nil {
		return false, fmt.Errorf("decode operator %d (%s): %w", operatorID, key, err)
	}
	return op.Status == zsescrow.OperatorStatusActive, nil
}
