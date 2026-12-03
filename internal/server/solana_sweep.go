/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
)

// SolanaEndingFeeLamports is what one of the node's endings costs it: one
// signature at the base fee, plus the compute budget's priority fee, which
// is charged on the limit asked for rather than the units used.
const SolanaEndingFeeLamports = 5_000 + settleComputeUnitLimit*openComputeUnitPrice/1_000_000

// SolanaSweep is `zs-node settlement sweep` on the Solana rail: it walks the
// program's ticket accounts and sends the ending each allows from the node's
// signing key, through the daemon's own endings, so a sweep's refund falls
// back to the treasury as the driver's does.
type SolanaSweep struct {
	chain *solanaReserve
}

// NewSolanaSweep builds the sweep over rail, whose Config is required. A
// sweep that only walks needs no Keys; UseKeys supplies them before the
// first End.
func NewSolanaSweep(rail SolanaRail) (*SolanaSweep, error) {
	if rail.Config == nil {
		return nil, errors.New("solana sweep: the rail's Config is required")
	}
	return &SolanaSweep{chain: newSolanaReserve(rail, nil)}, nil
}

// UseKeys sets the keys the endings are signed with. Not safe beside End.
func (w *SolanaSweep) UseKeys(k SolanaKeys) { w.chain.rail.Keys = k }

// ErrSolanaEndingNotSent marks an End that sent nothing the cluster could
// land, so its signature names no transaction: a refusal in preflight, or a
// failure before the send.
var ErrSolanaEndingNotSent = errors.New("ending not sent")

// Close ends the watches of the endings sent.
func (w *SolanaSweep) Close() { w.chain.close() }

// SolanaSweepTicket is one ticket account the walk read, with the ids of the
// node it was opened on, which every ending names.
type SolanaSweepTicket struct {
	Address            solana.PublicKey
	OperatorID, NodeID uint64
	Ticket             *zsescrow.Ticket
}

// SolanaUnreadableTicket is a ticket account the walk could not attribute:
// undecodable, opened on a node the program no longer holds, or at an
// address its stored id doesn't derive. No ending of it could be built.
type SolanaUnreadableTicket struct {
	Address solana.PublicKey
	Err     error
}

// Tickets reads every ticket account of the program, at confirmed. One that
// can't be attributed is reported rather than failing the walk, as
// escrow.FetchAllTickets reports an unreadable box: it costs only itself.
func (w *SolanaSweep) Tickets(ctx context.Context) ([]SolanaSweepTicket, []SolanaUnreadableTicket, error) {
	d, c := w.chain.d, w.chain.rail.RPC
	nodeAccts, err := c.GetProgramAccounts(ctx, d.Program, rpc.Confirmed, accountFilter("Node"))
	if err != nil {
		return nil, nil, fmt.Errorf("fetch nodes: %w", err)
	}
	type ids struct{ operator, node uint64 }
	nodes := make(map[solana.PublicKey]ids, len(nodeAccts))
	for _, a := range nodeAccts {
		// An undecodable node, or one whose ids don't derive its address,
		// fails the tickets opened on it below, by name, rather than the
		// walk. The address check keeps a misread id from filing a ticket
		// under another operator, whose endings would name the wrong node.
		if n, err := zsescrow.DecodeNode(a.Account.Data); err == nil && d.Node(n.OperatorID, n.NodeID) == a.Key {
			nodes[a.Key] = ids{n.OperatorID, n.NodeID}
		}
	}
	accts, err := c.GetProgramAccounts(ctx, d.Program, rpc.Confirmed, accountFilter("Ticket"))
	if err != nil {
		return nil, nil, fmt.Errorf("fetch tickets: %w", err)
	}
	var (
		tickets    []SolanaSweepTicket
		unreadable []SolanaUnreadableTicket
	)
	for _, a := range accts {
		tk, err := zsescrow.DecodeTicket(a.Account.Data)
		if err != nil {
			unreadable = append(unreadable, SolanaUnreadableTicket{a.Key, err})
			continue
		}
		n, ok := nodes[tk.Node]
		switch {
		case !ok:
			err = fmt.Errorf("its node %s is not a readable node of the program", tk.Node)
		case d.Ticket(tk.Node, tk.TicketID) != a.Key:
			err = fmt.Errorf("its stored ticket id %s doesn't derive its address", base64.StdEncoding.EncodeToString(tk.TicketID[:]))
		}
		if err != nil {
			unreadable = append(unreadable, SolanaUnreadableTicket{a.Key, err})
			continue
		}
		tickets = append(tickets, SolanaSweepTicket{Address: a.Key, OperatorID: n.operator, NodeID: n.node, Ticket: tk})
	}
	return tickets, unreadable, nil
}

// accountFilter selects one account type of the program by its
// discriminator alone, as the relay directory's read does.
func accountFilter(name string) rpc.Filter {
	disc := zsescrow.AccountDiscriminator(name)
	return rpc.Memcmp(0, disc[:])
}

// End sends the ending verdict names for t, refund_inactive or settle_lapsed,
// and waits for it to land at confirmed. A refusal in preflight, the usual
// sign that someone else ended the ticket since the walk, costs nothing and
// wraps ErrSolanaEndingNotSent; otherwise the signature names the
// transaction, which may still land after a "not confirmed".
func (w *SolanaSweep) End(ctx context.Context, t SolanaSweepTicket, verdict settle.Verdict) (solana.Signature, error) {
	var ending func(zsescrow.Ending) solana.Instruction
	switch verdict {
	case settle.VerdictRefund:
		ending = w.chain.d.RefundInactive
	case settle.VerdictLapse:
		ending = w.chain.d.SettleLapsed
	default:
		return solana.Signature{}, fmt.Errorf("%w: no ending for verdict %s", ErrSolanaEndingNotSent, verdict)
	}
	raw, sig, lastValid, err := w.chain.composeEnding(ctx, t.Ticket, t.OperatorID, t.NodeID, t.Ticket.TicketID, nil, ending)
	if err != nil {
		return sig, fmt.Errorf("%w: %w", ErrSolanaEndingNotSent, err)
	}
	if err := w.chain.send(ctx, raw); isPreflightRefusal(err) {
		var rerr *rpc.Error
		errors.As(err, &rerr)
		// The sweep plans on this host's clock and the program judges the
		// deadline on the cluster's, which can lag it.
		if index, code, ok := instructionCustomError(rerr.TxErr()); ok && index == lapseIndex && code == programErrBeforeDeadline {
			return sig, fmt.Errorf("%w: too early by the cluster's clock, which is behind this host's; run the sweep again shortly", ErrSolanaEndingNotSent)
		}
		category, _ := classifySettleTxErr(rerr.TxErr())
		return sig, fmt.Errorf("%w: refused in preflight (%s): %w", ErrSolanaEndingNotSent, category, err)
	}
	// Any other send error may have reached the cluster, so the ending is
	// followed as if it had, as the driver does.
	tr := w.chain.track(raw, sig, lastValid, nil)
	tr.startResending()
	wctx, cancel := context.WithTimeout(ctx, solanaEndingLandTimeout)
	defer cancel()
	res, err := tr.waitLanded(wctx)
	tr.stop()
	switch {
	case err != nil:
		return sig, fmt.Errorf("not confirmed: %w", err)
	case res.Err != nil:
		category, _ := classifySettleTxErr(res.Err)
		return sig, fmt.Errorf("landed and failed (%s): %s", category, res.Err)
	}
	return sig, nil
}
