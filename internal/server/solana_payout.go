/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/preflight"
)

// payoutTimeout bounds one pass: its reads, and each send followed until it
// lands or its blockhash expires.
const payoutTimeout = 3 * time.Minute

// SolanaPayouts moves the node's accruals out of its vault on a cadence. A
// Solana settle pays the node's vault, where Algorand's pays the operator
// owner, and keeps the protocol's fee there too:
// withdraw_payout sends the payout to the owner's USDC account and
// sweep_fees the fee to the treasury's. Either may be sent by anyone; the
// node sends both, so its operator is paid without running anything else.
type SolanaPayouts struct {
	chain      *solanaReserve
	operatorID uint64
	nodeID     uint64
	interval   time.Duration
	min        uint64
	log        *slog.Logger

	done    chan struct{}
	started atomic.Bool
}

// NewSolanaPayouts builds the payout cadence: every interval, each accrual
// at min or more is sent.
func (s *Server) NewSolanaPayouts(interval time.Duration, min uint64, log *slog.Logger) (*SolanaPayouts, error) {
	switch {
	case s.solana == nil:
		return nil, errors.New("solana payouts: the server has no Solana rail")
	case log == nil:
		return nil, errors.New("solana payouts: log is nil")
	case interval <= 0 || min == 0:
		return nil, errors.New("solana payouts: an interval and a minimum are required")
	case s.cfg.Zs.OperatorID == 0 || s.cfg.Zs.NodeID == 0:
		return nil, errors.New("solana payouts: operator and node ids are required")
	}
	return &SolanaPayouts{
		chain: s.solana, operatorID: s.cfg.Zs.OperatorID, nodeID: s.cfg.Zs.NodeID,
		interval: interval, min: min, log: log, done: make(chan struct{}),
	}, nil
}

// Start runs a pass at once, for what accrued while the node was down, then
// one every interval until ctx ends. A second Start is a no-op. A pass
// follows its sends on the rail's watches, so ctx ends and Stop returns
// before the rail closes (solanaReserve.close).
func (p *SolanaPayouts) Start(ctx context.Context) {
	if !p.started.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer close(p.done)
		tick := time.NewTicker(p.interval)
		defer tick.Stop()
		for {
			p.runOnce(ctx)
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
}

// Stop waits for the cadence to end, at once on one never started.
func (p *SolanaPayouts) Stop() {
	if !p.started.Load() {
		return
	}
	<-p.done
}

// runOnce sends each accrual that has reached the minimum.
func (p *SolanaPayouts) runOnce(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, payoutTimeout)
	defer cancel()
	d := p.chain.d
	node, err := p.readNode(ctx)
	if err != nil {
		p.log.Warn("payout: node account unreadable", slog.Any("err", err))
		return
	}
	if node.AccruedPay >= p.min {
		if owner, err := p.payable(ctx); err != nil {
			p.log.Warn("payout: held in the node's vault", slog.Uint64("accrued_micro_usdc", node.AccruedPay), slog.Any("err", err))
		} else if nodeFee := p.send(ctx, "withdraw_payout", node.AccruedPay, d.WithdrawPayout(p.operatorID, p.nodeID, owner)); nodeFee {
			// The sweep would be refused for the same fee.
			return
		}
	}
	if ctx.Err() == nil && node.AccruedFee >= p.min {
		treasury, err := p.treasury(ctx)
		if err != nil {
			p.log.Warn("payout: fee sweep skipped", slog.Any("err", err))
			return
		}
		p.send(ctx, "sweep_fees", node.AccruedFee, d.SweepFees(p.operatorID, p.nodeID, treasury))
	}
}

func (p *SolanaPayouts) readNode(ctx context.Context) (*zsescrow.Node, error) {
	acct, err := p.chain.rail.RPC.GetAccountInfo(ctx, p.chain.d.Node(p.operatorID, p.nodeID), rpc.Confirmed)
	if err != nil {
		return nil, err
	}
	if acct.Owner != p.chain.d.Program {
		return nil, errors.New("the node account is not the program's")
	}
	return zsescrow.DecodeNode(acct.Data)
}

// payable is the operator's owner, read from the Operator account now since
// the owner can change, when its USDC account can take the payout. One that
// can't leaves the payout in the vault, where the transfer would fail
// anyway, and the owner fixes the account.
func (p *SolanaPayouts) payable(ctx context.Context) (solana.PublicKey, error) {
	acct, err := p.chain.rail.RPC.GetAccountInfo(ctx, p.chain.d.Operator(p.operatorID), rpc.Confirmed)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("read the operator: %w", err)
	}
	if acct.Owner != p.chain.d.Program {
		return solana.PublicKey{}, errors.New("the operator account is not the program's")
	}
	op, err := zsescrow.DecodeOperator(acct.Data)
	if err != nil {
		return solana.PublicKey{}, err
	}
	if err := p.receivable(ctx, op.Owner); err != nil {
		return solana.PublicKey{}, fmt.Errorf("the operator owner %s can't take the payout: %w", op.Owner, err)
	}
	return op.Owner, nil
}

// receivable is in preflight so doctor judges the owner's account by the
// same rules; unlike a payer's refund (tokenAccountChecker), the authority
// is not checked.
func (p *SolanaPayouts) receivable(ctx context.Context, owner solana.PublicKey) error {
	return preflight.SolanaPayoutReceivable(ctx, p.chain.rail.RPC, p.chain.d, owner)
}

// treasury is the Config's treasury, read now since set_config can move it.
func (p *SolanaPayouts) treasury(ctx context.Context) (solana.PublicKey, error) {
	acct, err := p.chain.rail.RPC.GetAccountInfo(ctx, p.chain.d.Config(), rpc.Confirmed)
	if err != nil {
		return solana.PublicKey{}, fmt.Errorf("read config: %w", err)
	}
	if acct.Owner != p.chain.d.Program {
		return solana.PublicKey{}, errors.New("the Config is not the program's")
	}
	c, err := zsescrow.DecodeConfig(acct.Data)
	if err != nil {
		return solana.PublicKey{}, err
	}
	return c.Treasury, nil
}

// send sends one transfer and follows it to the rail's commitment. Nothing is
// kept: a transfer that fails is sent again next pass at whatever has
// accrued by then. nodeFee is a refusal for the node's own SOL.
func (p *SolanaPayouts) send(ctx context.Context, kind string, amount uint64, ix solana.Instruction) (nodeFee bool) {
	raw, sig, lastValid, err := p.chain.composeTx(ctx, ix)
	if err != nil {
		p.log.Warn("payout: compose failed", slog.String("kind", kind), slog.Any("err", err))
		return false
	}
	if err := p.chain.send(ctx, raw); isPreflightRefusal(err) {
		var rerr *rpc.Error
		errors.As(err, &rerr)
		category, nodeFee := classifySettleTxErr(rerr.TxErr())
		if nodeFee {
			p.log.Error("the node's signing key can't pay a payout's fee and stay rent-exempt; fund it with SOL", slog.String("kind", kind))
			return true
		}
		p.log.Warn("payout: refused", slog.String("kind", kind), slog.String("reason", category))
		return false
	} else if err != nil {
		p.log.Warn("payout: send failed without a verdict; following it", slog.String("kind", kind), slog.Any("err", err))
	}
	t := p.chain.track(raw, sig, lastValid, nil)
	t.startResending()
	res, err := t.wait(ctx)
	switch {
	case err != nil:
		t.stop()
		p.log.Warn("payout: not confirmed", slog.String("kind", kind), slog.String("txid", sig.String()), slog.Any("err", err))
	case res.Err != nil:
		category, _ := classifySettleTxErr(res.Err)
		p.log.Warn("payout: landed and failed", slog.String("kind", kind), slog.String("txid", sig.String()), slog.String("reason", category))
	default:
		p.log.Info("payout: sent", slog.String("kind", kind), slog.String("txid", sig.String()), slog.Uint64("amount_micro_usdc", amount))
	}
	return false
}

// composeTx builds and signs a transaction of ixs from the node's signing
// key, at the endings' compute budget.
func (s *solanaReserve) composeTx(ctx context.Context, ixs ...solana.Instruction) (raw []byte, txSig solana.Signature, lastValid uint64, err error) {
	bh, err := s.blockhash.get(ctx)
	if err != nil {
		return nil, txSig, 0, fmt.Errorf("blockhash: %w", err)
	}
	all := append([]solana.Instruction{
		solana.SetComputeUnitLimit(settleComputeUnitLimit),
		solana.SetComputeUnitPrice(openComputeUnitPrice),
	}, ixs...)
	m, err := solana.Compile(s.rail.Signing, bh.Hash, all, solana.Legacy)
	if err != nil {
		return nil, txSig, 0, err
	}
	tx := solana.NewTransaction(m)
	if err := tx.SignWith(ctx, s.rail.Signing, s.rail.Keys); err != nil {
		return nil, txSig, 0, err
	}
	if raw, err = tx.MarshalBinary(); err != nil {
		return nil, txSig, 0, err
	}
	return raw, tx.Signatures[0], bh.LastValidBlockHeight, nil
}
