/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package eviction

import (
	"context"
	"errors"
	"testing"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/solanafake"
)

var solNode = solanafake.Node{
	Program: solana.PublicKey{1}, Mint: solana.PublicKey{5}, Owner: solana.PublicKey{2}, Signing: solana.PublicKey{3}, Vault: solana.PublicKey{4},
	OperatorID: 7, NodeID: 2,
}

type downChain struct{ rpc.Client }

func (downChain) GetAccountInfo(context.Context, solana.PublicKey, rpc.Commitment) (*rpc.Account, error) {
	return nil, errors.New("rpc down")
}

func TestSolanaChainClient_OperatorActive(t *testing.T) {
	opKey := zsescrow.Deployment{Program: solNode.Program}.Operator(solNode.OperatorID)
	for _, tc := range []struct {
		name    string
		chain   func() rpc.Client
		active  bool
		wantErr bool
	}{
		{"active", func() rpc.Client { return solanafake.Healthy(solNode) }, true, false},
		{"evicted", func() rpc.Client {
			c := solanafake.Healthy(solNode)
			c.SetOperatorStatus(solNode.Program, solNode.OperatorID, zsescrow.OperatorStatusEvicted)
			if op, err := zsescrow.DecodeOperator(c.Accounts[opKey].Data); err != nil || op.Status != zsescrow.OperatorStatusEvicted {
				t.Fatalf("the fixture's operator decodes as %+v, %v", op, err)
			}
			return c
		}, false, false},
		{"closed", func() rpc.Client {
			c := solanafake.Healthy(solNode)
			delete(c.Accounts, opKey)
			return c
		}, false, false},
		{"funded after it closed", func() rpc.Client {
			c := solanafake.Healthy(solNode)
			c.Accounts[opKey] = &rpc.Account{Owner: solana.SystemProgramID}
			return c
		}, false, false},
		{"undecodable", func() rpc.Client {
			c := solanafake.Healthy(solNode)
			c.Accounts[opKey] = &rpc.Account{Owner: solNode.Program, Data: []byte{1, 2, 3}}
			return c
		}, false, true},
		{"unreachable", func() rpc.Client { return downChain{} }, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &SolanaChainClient{RPC: tc.chain(), Program: solNode.Program}
			active, err := c.OperatorActive(context.Background(), solNode.OperatorID)
			if active != tc.active || (err != nil) != tc.wantErr {
				t.Errorf("OperatorActive = %v, %v; want %v, error %v", active, err, tc.active, tc.wantErr)
			}
		})
	}
	// Another operator's account is not this one's.
	c := &SolanaChainClient{RPC: solanafake.Healthy(solNode), Program: solNode.Program}
	if active, err := c.OperatorActive(context.Background(), solNode.OperatorID+1); active || err != nil {
		t.Errorf("operator %d reads %v, %v; want gone", solNode.OperatorID+1, active, err)
	}
}
