/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"log/slog"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/zs"
)

// NewSolanaRelayDirectory is NewCachedRelayDirectory over the zs_escrow
// program, read through the payers' own registry reader. The base URL is the
// relay's SSRF boundary, so it must be one a payer would route to, and a
// copy of the reader's rules would drift from them: among them is the skip of
// an evicted operator's nodes, which keep their account and URL until they
// unregister.
func NewSolanaRelayDirectory(c rpc.Client, program solana.PublicKey, log *slog.Logger) *CachedRelayDirectory {
	if log == nil {
		log = slog.Default()
	}
	reader := &zs.SolanaChainReader{RPC: c, Program: program, Log: log}
	return &CachedRelayDirectory{
		fetch:       func(ctx context.Context) ([]escrow.NodeRecord, error) { return fetchSolanaNodes(ctx, reader) },
		ttl:         relayDirectoryTTL,
		failBackoff: relayDirectoryFailBackoff,
		log:         log,
	}
}

// fetchSolanaNodes fails on an empty program, as ReadChain does, which keeps
// the last snapshot; a relay on a program with no operators has nothing to
// forward to either way.
func fetchSolanaNodes(ctx context.Context, reader *zs.SolanaChainReader) ([]escrow.NodeRecord, error) {
	ops, err := reader.ReadChain(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]escrow.NodeRecord, 0, len(ops))
	for _, op := range ops {
		out = append(out, escrow.NodeRecord{OperatorID: op.ID, NodeID: op.NodeID, BaseURL: op.BaseURL})
	}
	return out, nil
}
