/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

// Package solanafake is a stand-in Solana cluster for the node's tests: the
// accounts a Solana node reads at boot, built byte by byte at the offsets
// proto's zsescrow decoders read them from. The node's repo has no copy of
// proto's testdata, so its tests can't load the program's own fixtures.
package solanafake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// Chain answers GetAccountInfo and GetProgramAccounts from Accounts,
// GetBalance from Balances and GetGenesisHash from Genesis. Any other call panics on the nil embedded
// Client, so a test sees a read it did not expect.
type Chain struct {
	rpc.Client
	Accounts map[solana.PublicKey]*rpc.Account
	Balances map[solana.PublicKey]uint64
	Genesis  solana.Hash
}

// GetBalance answers 0 for a key Balances lacks, as an RPC does for an
// account that does not exist.
func (c *Chain) GetBalance(_ context.Context, key solana.PublicKey, _ rpc.Commitment) (uint64, error) {
	return c.Balances[key], nil
}

func (c *Chain) GetAccountInfo(_ context.Context, key solana.PublicKey, _ rpc.Commitment) (*rpc.Account, error) {
	a, ok := c.Accounts[key]
	if !ok {
		return nil, rpc.ErrNotFound
	}
	return a, nil
}

func (c *Chain) GetGenesisHash(context.Context) (solana.Hash, error) { return c.Genesis, nil }

// GetMinimumBalanceForRentExemption is Rent.
func (c *Chain) GetMinimumBalanceForRentExemption(_ context.Context, size uint64, _ rpc.Commitment) (uint64, error) {
	return Rent(size), nil
}

// Rent is what the fake cluster asks an account of size bytes to hold.
func Rent(size uint64) uint64 { return (128 + size) * 6_960 }

// GetProgramAccounts answers with the accounts program owns that pass every
// filter, in key order, as an RPC answers with the program's accounts alone.
func (c *Chain) GetProgramAccounts(_ context.Context, program solana.PublicKey, _ rpc.Commitment, filters ...rpc.Filter) ([]rpc.KeyedAccount, error) {
	var out []rpc.KeyedAccount
	for _, key := range slices.SortedFunc(maps.Keys(c.Accounts), func(a, b solana.PublicKey) int { return bytes.Compare(a[:], b[:]) }) {
		a := c.Accounts[key]
		if a.Owner != program {
			continue
		}
		ok, err := passes(a.Data, filters)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, rpc.KeyedAccount{Key: key, Account: *a})
		}
	}
	return out, nil
}

// passes reads each filter back from the JSON the RPC is sent, since a
// Filter keeps its fields to itself.
func passes(data []byte, filters []rpc.Filter) (bool, error) {
	for _, f := range filters {
		raw, err := json.Marshal(f)
		if err != nil {
			return false, err
		}
		var w struct {
			DataSize *uint64 `json:"dataSize"`
			Memcmp   *struct {
				Offset uint64 `json:"offset"`
				Bytes  string `json:"bytes"`
			} `json:"memcmp"`
		}
		if err := json.Unmarshal(raw, &w); err != nil {
			return false, err
		}
		if w.DataSize != nil && uint64(len(data)) != *w.DataSize {
			return false, nil
		}
		if w.Memcmp != nil {
			want, err := base64.StdEncoding.DecodeString(w.Memcmp.Bytes)
			if err != nil {
				return false, err
			}
			end := w.Memcmp.Offset + uint64(len(want))
			if end > uint64(len(data)) || !bytes.Equal(data[w.Memcmp.Offset:end], want) {
				return false, nil
			}
		}
	}
	return true, nil
}

// Node is one registered node's keys, as Healthy lays them out.
type Node struct {
	Program, Mint, Owner, Signing, Vault solana.PublicKey
	OperatorID, NodeID                   uint64
}

// Offsets into the accounts, as zsescrow's decoders read them.
const (
	configPaused = 13
	// The retired max_ticket_lifetime, which a Config initialized before
	// its retirement still holds until the admin's next set_config.
	configRetiredMaxTicketLifetime = 25
	configMint                     = 121
	configTreasury                 = 153
	configGenesis                  = 185
	operatorStatus                 = 9
	operatorID                     = 11
	operatorOwner                  = 43
	nodeBaseURLLen                 = 13
	nodeSigning                    = 16
	nodeVault                      = 48
	nodeBaseURL                    = 112
	nodeOperatorID                 = 360
	nodeNodeID                     = 368
	nodeAccruedPay                 = 384
	nodeAccruedFee                 = 392
	tokenState                     = 108
)

// NodeAccount is a Node account on program with signing as its key and the
// two accruals the payout reads.
func NodeAccount(program, signing solana.PublicKey, accruedPay, accruedFee uint64) *rpc.Account {
	b := account("Node", zsescrow.NodeSize)
	copy(b[nodeSigning:], signing[:])
	binary.LittleEndian.PutUint64(b[nodeAccruedPay:], accruedPay)
	binary.LittleEndian.PutUint64(b[nodeAccruedFee:], accruedFee)
	return &rpc.Account{Owner: program, Data: b}
}

// RegisteredNode is a Node account on program for (operatorID, nodeID),
// serving at baseURL.
func RegisteredNode(program solana.PublicKey, operatorID, nodeID uint64, baseURL string) *rpc.Account {
	if len(baseURL) > zsescrow.BaseURLMax {
		panic(fmt.Sprintf("solanafake: base URL of %d bytes is past the program's %d", len(baseURL), zsescrow.BaseURLMax))
	}
	b := account("Node", zsescrow.NodeSize)
	b[nodeBaseURLLen] = byte(len(baseURL))
	copy(b[nodeBaseURL:nodeBaseURL+zsescrow.BaseURLMax], baseURL)
	binary.LittleEndian.PutUint64(b[nodeOperatorID:], operatorID)
	binary.LittleEndian.PutUint64(b[nodeNodeID:], nodeID)
	return &rpc.Account{Owner: program, Data: b}
}

// RegisteredOperator is operator id's account on program, in status s.
func RegisteredOperator(program solana.PublicKey, id uint64, s zsescrow.OperatorStatus) *rpc.Account {
	b := account("Operator", zsescrow.OperatorSize)
	b[operatorStatus] = byte(s)
	binary.LittleEndian.PutUint64(b[operatorID:], id)
	return &rpc.Account{Owner: program, Data: b}
}

// OperatorAccount is an Operator account on program owned by owner.
func OperatorAccount(program, owner solana.PublicKey) *rpc.Account {
	b := account("Operator", zsescrow.OperatorSize)
	copy(b[operatorOwner:], owner[:])
	return &rpc.Account{Owner: program, Data: b}
}

// Healthy is a cluster on which n boots: the program deployed and
// initialized for this cluster's genesis, the operator, the node and its
// USDC vault.
func Healthy(n Node) *Chain {
	genesis := solana.Hash{9}
	d := zsescrow.Deployment{Program: n.Program}
	cfg := account("Config", zsescrow.ConfigSize)
	// As devnet's and testnet's Configs hold it, so nothing may read it.
	binary.LittleEndian.PutUint64(cfg[configRetiredMaxTicketLifetime:], 86_400)
	copy(cfg[configMint:], n.Mint[:])
	copy(cfg[configGenesis:], genesis[:])
	op := account("Operator", zsescrow.OperatorSize)
	copy(op[operatorOwner:], n.Owner[:])
	node := account("Node", zsescrow.NodeSize)
	copy(node[nodeSigning:], n.Signing[:])
	copy(node[nodeVault:], n.Vault[:])
	binary.LittleEndian.PutUint64(node[nodeOperatorID:], n.OperatorID)
	binary.LittleEndian.PutUint64(node[nodeNodeID:], n.NodeID)
	return &Chain{
		Accounts: map[solana.PublicKey]*rpc.Account{
			n.Program:                      {Executable: true},
			d.Config():                     {Owner: n.Program, Data: cfg},
			d.Operator(n.OperatorID):       {Owner: n.Program, Data: op},
			d.Node(n.OperatorID, n.NodeID): {Owner: n.Program, Data: node},
			n.Vault:                        USDCAccount(n.Mint),
		},
		Genesis: genesis,
	}
}

// USDCAccount is an initialized token account of mint.
func USDCAccount(mint solana.PublicKey) *rpc.Account {
	b := make([]byte, zsescrow.TokenAccountSize)
	copy(b, mint[:])
	b[tokenState] = byte(zsescrow.TokenInitialized)
	return &rpc.Account{Owner: solana.TokenProgramID, Data: b}
}

// SetNodeBaseURL sets the base URL of node (operatorID, nodeID) on c's
// program in place.
func (c *Chain) SetNodeBaseURL(program solana.PublicKey, operatorID, nodeID uint64, baseURL string) {
	if len(baseURL) > zsescrow.BaseURLMax {
		panic(fmt.Sprintf("solanafake: base URL of %d bytes is past the program's %d", len(baseURL), zsescrow.BaseURLMax))
	}
	b := c.Accounts[zsescrow.Deployment{Program: program}.Node(operatorID, nodeID)].Data
	clear(b[nodeBaseURL : nodeBaseURL+zsescrow.BaseURLMax])
	b[nodeBaseURLLen] = byte(len(baseURL))
	copy(b[nodeBaseURL:nodeBaseURL+zsescrow.BaseURLMax], baseURL)
}

// Config is the Config account on c's program, to change in place.
func (c *Chain) Config(program solana.PublicKey) []byte {
	return c.Accounts[zsescrow.Deployment{Program: program}.Config()].Data
}

// SetPaused sets the Config's paused flag on c's program.
func (c *Chain) SetPaused(program solana.PublicKey) { c.Config(program)[configPaused] = 1 }

// SetOperatorStatus sets operator id's status on c's program.
func (c *Chain) SetOperatorStatus(program solana.PublicKey, id uint64, s zsescrow.OperatorStatus) {
	c.Accounts[zsescrow.Deployment{Program: program}.Operator(id)].Data[operatorStatus] = byte(s)
}

// SetConfigGenesis writes genesis into the Config on c's program, as a
// Config initialized on another cluster carries.
func (c *Chain) SetConfigGenesis(program solana.PublicKey, genesis solana.Hash) {
	copy(c.Config(program)[configGenesis:], genesis[:])
}

// ConfigAccount is a Config account on program naming mint and treasury.
func ConfigAccount(program, mint, treasury solana.PublicKey) *rpc.Account {
	b := account("Config", zsescrow.ConfigSize)
	copy(b[configMint:], mint[:])
	copy(b[configTreasury:], treasury[:])
	return &rpc.Account{Owner: program, Data: b}
}

// TicketAccount is t's ticket account on program. Only the fields a node
// reads are written: status, fee_bps, grace, open_seq, max_price, the pending claim,
// expires_at, payer, node, rent_payer and ticket_id.
func TicketAccount(program solana.PublicKey, t zsescrow.Ticket) *rpc.Account {
	b := account("Ticket", zsescrow.TicketSize)
	b[9] = byte(t.Status)
	binary.LittleEndian.PutUint16(b[11:], t.FeeBps)
	binary.LittleEndian.PutUint32(b[13:], t.Grace)
	binary.LittleEndian.PutUint64(b[17:], t.OpenSeq)
	binary.LittleEndian.PutUint64(b[25:], t.MaxPrice)
	p := t.Pending
	binary.LittleEndian.PutUint64(b[33:], p.Amount)
	copy(b[41:], p.ReceiptDigest[:])
	binary.LittleEndian.PutUint64(b[73:], p.TTFTMs)
	binary.LittleEndian.PutUint64(b[81:], p.DecodeMs)
	binary.LittleEndian.PutUint64(b[89:], p.InputUnits)
	binary.LittleEndian.PutUint64(b[97:], p.OutputUnits)
	b[105], b[106] = p.OutputUsageType, p.AuxUsageType
	binary.LittleEndian.PutUint64(b[107:], p.AuxCount)
	binary.LittleEndian.PutUint64(b[123:], uint64(t.ExpiresAt))
	copy(b[131:], t.Payer[:])
	copy(b[163:], t.Node[:])
	copy(b[227:], t.RentPayer[:])
	copy(b[268:], t.TicketID[:])
	return &rpc.Account{Owner: program, Data: b}
}

// GrantAccount is g's account on program, holding the rent of tickets tickets
// above its own.
func GrantAccount(program solana.PublicKey, g zsescrow.Grant, tickets uint64) *rpc.Account {
	b := account("Grant", zsescrow.GrantSize)
	b[10] = byte(g.Status)
	copy(b[11:], g.Owner[:])
	for i, v := range []uint64{g.ID, g.OpenTickets, g.KeyCount, uint64(g.ExpiresAt), g.DailyLimit, uint64(g.WindowStart), g.WindowSpent} {
		binary.LittleEndian.PutUint64(b[43+8*i:], v)
	}
	for i, op := range g.Operators {
		binary.LittleEndian.PutUint64(b[99+8*i:], op)
	}
	return &rpc.Account{Owner: program, Data: b, Lamports: Rent(zsescrow.GrantSize) + tickets*Rent(zsescrow.TicketSize)}
}

// GrantKeyAccount is k's account on program.
func GrantKeyAccount(program solana.PublicKey, k zsescrow.GrantKey) *rpc.Account {
	b := account("GrantKey", zsescrow.GrantKeySize)
	b[10] = byte(k.Status)
	copy(b[11:], k.Grant[:])
	copy(b[43:], k.Agent[:])
	for i, v := range []uint64{uint64(k.ExpiresAt), k.MaxPerTicket, k.DailyLimit, uint64(k.WindowStart), k.WindowSpent, k.TotalLimit, k.TotalSpent, k.MaxOpenTickets, k.OpenTickets} {
		binary.LittleEndian.PutUint64(b[75+8*i:], v)
	}
	return &rpc.Account{Owner: program, Data: b}
}

// account is an account of name, zero but for its discriminator and version.
func account(name string, size int) []byte {
	b := make([]byte, size)
	h := sha256.Sum256([]byte("account:" + name))
	copy(b, h[:8])
	b[8] = zsescrow.AccountVersion
	return b
}
