/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/server"
)

// solanaSweeper is the part of server.SolanaSweep the sweep drives, so a test
// can stand in for the cluster's endings.
type solanaSweeper interface {
	Tickets(ctx context.Context) ([]server.SolanaSweepTicket, []server.SolanaUnreadableTicket, error)
	End(ctx context.Context, t server.SolanaSweepTicket, verdict settle.Verdict) (solana.Signature, error)
}

// solanaSigningKeys is the keystore the endings sign from.
type solanaSigningKeys interface {
	server.SolanaKeys
	HasAccount(addr string) bool
	Addresses() []string
}

// runSolanaSettlementSweep is runSettlementSweep for a node on the Solana
// rail.
func runSolanaSettlementSweep(ctx context.Context, out, errOut io.Writer, cfg *config.Config, allOperators, dryRun bool) int {
	c, err := rpc.NewClient(cfg.Chain.ResolvedRPCURL)
	if err != nil {
		fmt.Fprintf(errOut, "solana rpc client: %v\n", err)
		return 1
	}
	loadKeys := func(ctx context.Context) (solanaSigningKeys, error) {
		kctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		return keystore.LoadSolanaFromEnv(kctx)
	}
	return solanaSweepWith(ctx, out, errOut, cfg, c, loadKeys, allOperators, dryRun, time.Now())
}

// solanaSweepWith loads the node's accounts first, as the Algorand sweep
// loads its boxes, which fills in the signing key the endings are sent from.
// The keystore loads only once a live sweep has something to clear, as the
// Algorand sweep's signer does.
func solanaSweepWith(ctx context.Context, out, errOut io.Writer, cfg *config.Config, c rpc.Client, loadKeys func(context.Context) (solanaSigningKeys, error), allOperators, dryRun bool, now time.Time) int {
	lctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	id, err := preflight.LoadSolanaNode(lctx, cfg, c)
	cancel()
	if err != nil {
		fmt.Fprintf(errOut, "node chain load: %v\n", err)
		return 1
	}
	signing, err := solana.ParsePublicKey(cfg.Zs.SigningAddr)
	if err != nil {
		fmt.Fprintf(errOut, "zs.signing_addr: %v\n", err)
		return 1
	}
	sweep, err := server.NewSolanaSweep(server.SolanaRail{RPC: c, Program: cfg.Chain.ResolvedProgram, Config: id.Config, Signing: signing})
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	defer sweep.Close()
	useKeys := func() error {
		keys, err := loadKeys(ctx)
		if err != nil {
			return fmt.Errorf("keystore load: %w", err)
		}
		if !keys.HasAccount(cfg.Zs.SigningAddr) {
			return preflight.SolanaSigningKeyMissing(cfg.Zs.SigningAddr, keys.Addresses())
		}
		sweep.UseKeys(keys)
		return nil
	}
	return solanaSweep(ctx, out, errOut, sweep, useKeys, cfg, allOperators, dryRun, now)
}

// solanaSweep walks, plans and clears as runSettlementSweep does on
// Algorand, printing the same plan and summary lines. ready runs once, before
// the first ending.
func solanaSweep(ctx context.Context, out, errOut io.Writer, sweep solanaSweeper, ready func() error, cfg *config.Config, allOperators, dryRun bool, now time.Time) int {
	program := cfg.Chain.ResolvedProgram
	tickets, unreadable, err := sweep.Tickets(ctx)
	if err != nil {
		fmt.Fprintf(errOut, "fetch ticket accounts (program %s): %v\n", program, err)
		return 1
	}
	if len(tickets) == 0 && len(unreadable) == 0 {
		fmt.Fprintf(out, "no ticket accounts under program %s — nothing to sweep.\n", program)
		return 0
	}

	scope := fmt.Sprintf("operator %d only", cfg.Zs.OperatorID)
	if allOperators {
		scope = "all operators"
	}
	fmt.Fprintf(out, "walking %d ticket account(s) under program %s (%s, now %s)…\n\n",
		len(tickets), program, scope, now.UTC().Format(time.RFC3339))

	type item struct {
		t       server.SolanaSweepTicket
		idB64   string
		verdict settle.Verdict
	}
	var (
		plan    []item
		skipped int
		foreign int
	)
	// Like an unreadable box, an unattributable account may not be this
	// operator's, so it costs only itself.
	for _, u := range unreadable {
		fmt.Fprintf(errOut, "  %-44s  unreadable: %v (skipping)\n", u.Address, u.Err)
		skipped++
	}
	for _, t := range tickets {
		if !allOperators && t.OperatorID != cfg.Zs.OperatorID {
			foreign++
			continue
		}
		idB64 := base64.StdEncoding.EncodeToString(t.Ticket.TicketID[:])
		verdict, reason := classifySolanaCleanup(t.Ticket, now)
		status := t.Ticket.Status.String()
		switch verdict {
		case settle.VerdictRefund:
			fmt.Fprintf(out, "  %-24s  op=%-4d %-17s → refund_inactive  (%s)\n", idB64, t.OperatorID, status, reason)
		case settle.VerdictLapse:
			fmt.Fprintf(out, "  %-24s  op=%-4d %-17s → settle_lapsed    (%s)\n", idB64, t.OperatorID, status, reason)
		default:
			fmt.Fprintf(out, "  %-24s  op=%-4d %-17s → skip             (%s)\n", idB64, t.OperatorID, status, reason)
			skipped++
			continue
		}
		plan = append(plan, item{t, idB64, verdict})
	}

	fmt.Fprintf(out, "\nplan: %d clearable, %d skipped", len(plan), skipped)
	if !allOperators && foreign > 0 {
		fmt.Fprintf(out, ", %d other-operator (pass --all-operators to include)", foreign)
	}
	fmt.Fprintln(out)
	if len(plan) == 0 {
		fmt.Fprintln(out, "nothing to clear.")
		return 0
	}
	if dryRun {
		fmt.Fprintln(out, "\n(dry run — nothing submitted)")
		return 0
	}

	if err := ready(); err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	var cleared, failed int
	fmt.Fprintln(out)
	for _, it := range plan {
		method := "refund_inactive"
		if it.verdict == settle.VerdictLapse {
			method = "settle_lapsed"
		}
		fmt.Fprintf(out, "  %-24s  %s — confirming…\n", it.idB64, method)
		sig, err := sweep.End(ctx, it.t, it.verdict)
		switch {
		case errors.Is(err, server.ErrSolanaEndingNotSent):
			// Usually someone else ended the ticket since the walk, which a
			// permissionless sweep expects. Nothing was sent, so there is
			// no signature to name.
			fmt.Fprintf(errOut, "  %-24s  %s failed: %v\n", it.idB64, method, err)
			failed++
			continue
		case err != nil:
			// Sent: it may still land, or landed and failed at the fee.
			fmt.Fprintf(errOut, "  %-24s  %s failed: %v (signature %s)\n", it.idB64, method, err, sig)
			failed++
			continue
		}
		fmt.Fprintf(out, "  %-24s  %s confirmed (signature %s, fee %d lamports)\n", it.idB64, method, sig, server.SolanaEndingFeeLamports)
		cleared++
	}
	fmt.Fprintf(out, "\nswept: %d cleared, %d failed, %d skipped.\n", cleared, failed, skipped)
	if failed > 0 {
		return 1
	}
	return 0
}

// classifySolanaCleanup is classifyCleanup for a Solana ticket account: the
// program's rules come from zsescrow.Classify, the shared settle.Classify
// over the account, and this maps the verdict to the operator-facing reason.
// The verdict is Refund or Lapse when there is an ending to send; every other
// verdict is a skip, and reason says why.
func classifySolanaCleanup(t *zsescrow.Ticket, now time.Time) (settle.Verdict, string) {
	v := zsescrow.Classify(t, now)
	switch v {
	case settle.VerdictRefund:
		if t.Status == zsescrow.TicketOpen {
			return v, "Open past deadline — operator never claimed"
		}
		return v, "PendingByPayer (payer's claim) — operator never answered"
	case settle.VerdictLapse:
		return v, "PendingByOperator (operator's claim) — payer silent past deadline"
	case settle.VerdictArbitrate:
		return v, "Frozen (protest or settle-mismatch dispute) — waits for the protocol admin's resolution"
	case settle.VerdictUnknown:
		return v, fmt.Sprintf("status %s — not clearable via settle_lapsed/refund_inactive", t.Status)
	}
	return v, fmt.Sprintf("inside settle window — deadline %s not yet passed",
		time.Unix(t.Deadline(), 0).UTC().Format(time.RFC3339))
}

// solanaUnsupported is the refusal of a settlement or NFD command a node on
// the Solana rail has no use for, naming what to run instead.
func solanaUnsupported(cmd, instead string) string {
	return fmt.Sprintf("%s is not available on the Solana rail (chain.rail: solana). %s", cmd, instead)
}
