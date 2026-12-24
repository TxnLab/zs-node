/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/transaction"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/settlement"
)

// allStatuses is the full set of settlement-ledger statuses. `settlement
// list` iterates these when no --status filter is given — the Store exposes
// ListByStatus, not a list-everything call.
var allStatuses = []settlement.Status{
	settlement.StatusServed,
	settlement.StatusSettling,
	settlement.StatusSettled,
	settlement.StatusFailed,
	settlement.StatusPendingLapse,
	settlement.StatusLapseSettling,
}

// settleDeadlineMargin is the headroom `settlement import` requires before
// the contract's settle deadline (expires_at + settlement_grace_seconds).
// The settlement driver still needs at least a block to confirm the
// operator's first-half settle() before that deadline; importing right up
// against it would race the confirmation. 60s covers localnet and the
// public networks comfortably.
const settleDeadlineMargin = 60 * time.Second

// RunSettlement dispatches the `zs-node settlement <subcommand>` CLI.
// Returns a process exit code so the caller can pass it to os.Exit().
func RunSettlement(args []string) int {
	if len(args) == 0 {
		printSettlementUsage(os.Stderr)
		return 2
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "list":
		return runSettlementList(rest)
	case "get":
		return runSettlementGet(rest)
	case "import":
		return runSettlementImport(rest)
	case "refund-inactive":
		return runSettlementRefundInactive(rest)
	case "sweep":
		return runSettlementSweep(rest)
	case "-h", "--help", "help":
		printSettlementUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", sub)
		printSettlementUsage(os.Stderr)
		return 2
	}
}

func printSettlementUsage(w io.Writer) {
	fmt.Fprintln(w, `settlement: inspect and repair the node's settlement ledger.

Usage:
  zs-node settlement list            [--config=PATH] [--status=STATUS]
  zs-node settlement get             [--config=PATH] --ticket-id=B64
  zs-node settlement import          [--config=PATH] --ticket-id=B64 [--amount-charged=MICROUSDC]
                                     [--ttft-ms=N] [--decode-ms=N] [--input-tokens=N] [--output-tokens=N]
                                     [--body-hash=HEX] [--dry-run]
  zs-node settlement refund-inactive [--config=PATH] --ticket-id=B64 [--dry-run]
  zs-node settlement sweep           [--config=PATH] [--all-operators] [--dry-run]

list   one row per ledger entry. STATUS is one of: served, settling, settled,
       failed, pending_lapse, lapse_settling. No --status lists all of them.
get    dumps every field of one entry, by ticket id.
import re-inserts a "served" ledger row for a ticket whose on-chain box is still
       OPEN — for recovering a ticket the node served but never recorded (a lost
       MarkServed write, a settlement DB restored from an old snapshot, ...). The
       running node's settlement driver then posts the operator-side settle() and,
       with no proxy co-signer, finalizes it via settleLapsed() once the grace
       window passes — i.e. it settles lapsed. Requires zs.settlement_db_path
       (a durable SQLite path) and a non-zero zs.escrow_app_id.

       --amount-charged defaults to the ticket's on-chain max_price (the maximum the
       contract allows); pass a smaller positive value if you know the actual usage.
       To fully refund the payer, don't import — use refund-inactive (after the
       deadline) or let the contract's refund_inactive backstop run on its own.
       --ttft-ms feeds the operator latency metric on settle; --decode-ms (with
       --output-tokens) feeds the throughput metric (both 0 is fine).
       --input-tokens / --output-tokens / --body-hash are recorded on the receipt
       for completeness; nothing on the lapse path verifies them. --dry-run reads
       the on-chain box and prints what would be inserted, writing nothing.
refund-inactive
       calls the contract's refundInactive(ticket_id) from the node's signing key:
       refunds the payer's escrowed USDC + the box MBR (ALGO), deletes the box, and
       ticks the operator's refunded-inactive fail counter. Use it to close out a
       missed ticket whose settle deadline (expires_at + settlement_grace_seconds)
       has passed — past that deadline the contract gates settle() shut, so the
       operator can't be paid and the escrow belongs to the payer. (Anyone can call
       refundInactive; the payer or a keeper bot will eventually do it too.) Needs a
       non-zero zs.escrow_app_id and the signing-key mnemonic in the keystore.
       --dry-run reads the on-chain box and prints what would happen, submitting
       nothing.
sweep  manual cleanup: walks every non-finalized ticket box on-chain and clears
       each one whose settle deadline (expires_at + settlement_grace_seconds) has
       passed, picking the contract method that matches its state:
         - OPEN, or PENDING_SETTLE with a payer-side claim → refundInactive
           (operator never claimed / never responded; payer gets the escrow back).
         - PENDING_SETTLE with an operator-side claim → settleLapsed
           (payer silent past the deadline; the operator's claim finalizes).
       FROZEN tickets (a protest or settle-mismatch dispute) and tickets still
       inside their settle window are left untouched. Both methods are
       permissionless, so the node's hot signing key posts them; settleLapsed pays
       the ticket's operator_owner, refundInactive refunds the payer — neither
       credits this node. By default only this node's operator_id tickets are
       swept; --all-operators widens the sweep to every operator's tickets.
       --dry-run walks and classifies every box and prints the plan without
       submitting anything. The sweep is idempotent — a ticket cleared by someone
       else (or a prior run) is simply skipped — so re-running after a partial
       sweep is safe. Needs a non-zero zs.escrow_app_id and the signing-key
       mnemonic in the keystore.

       On the Solana rail (chain.rail: solana) the sweep walks the program's
       ticket accounts instead, by the same rules: an Open ticket, or one the
       payer claimed (PendingByPayer), past expires_at + grace gets
       refund_inactive; the operator's claim (PendingByOperator) gets
       settle_lapsed; Frozen ones wait for the admin. Each ending costs the
       node's signing key one transaction fee; a refund the payer's USDC
       account can't take goes to the treasury, as the program requires.
       refund-inactive is Algorand-only, and the sweep does its work on
       Solana. import has no Solana equivalent: the sweep refunds a ticket the
       ledger lost, so the operator is not paid for it.

Exit codes:
  0  success
  1  generic failure (config, chain read, DB error, on-chain reject, not actionable)
  2  usage error (bad flag, missing required flag)`)
}

func runSettlementList(args []string) int {
	fs := flag.NewFlagSet("settlement list", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	status := fs.String("status", "", "filter by status (served|settling|settled|failed|pending_lapse|lapse_settling); empty = all")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var want []settlement.Status
	if *status == "" {
		want = allStatuses
	} else {
		s := settlement.Status(*status)
		if !isKnownStatus(s) {
			fmt.Fprintf(os.Stderr, "unknown status %q (want one of: served settling settled failed pending_lapse lapse_settling)\n", *status)
			return 2
		}
		want = []settlement.Status{s}
	}

	store, err := openSettlementStore(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	var rows []settlement.Entry
	for _, s := range want {
		es, err := store.ListByStatus(ctx, s)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list %s: %v\n", s, err)
			return 1
		}
		rows = append(rows, es...)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].ServedAt.Before(rows[j].ServedAt) })

	if len(rows) == 0 {
		fmt.Println("(no entries)")
		return 0
	}
	fmt.Printf("%-24s  %-14s  %-20s  %14s  %14s  %14s  %8s  %s\n",
		"TICKET_ID", "STATUS", "SERVED_AT", "AMT_CHARGED", "MAX_PRICE", "PAYER_REFUND", "ATTEMPTS", "LAST_ERROR")
	for _, e := range rows {
		fmt.Println(formatEntryRow(e))
	}
	return 0
}

func runSettlementGet(args []string) int {
	fs := flag.NewFlagSet("settlement get", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	ticketID := fs.String("ticket-id", "", "base64 ticket id (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, idNorm, err := parseTicketIDArg(*ticketID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "--ticket-id: %v\n", err)
		return 2
	}

	store, err := openSettlementStore(*cfgPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = store.Close() }()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	e, err := store.Get(ctx, idNorm)
	if errors.Is(err, settlement.ErrNotFound) {
		fmt.Fprintf(os.Stderr, "ticket %s: not in the settlement ledger\n", idNorm)
		return 1
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "get %s: %v\n", idNorm, err)
		return 1
	}
	printEntryDetail(os.Stdout, e)
	return 0
}

func runSettlementImport(args []string) int {
	fs := flag.NewFlagSet("settlement import", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	ticketID := fs.String("ticket-id", "", "base64 ticket id (required)")
	amountCharged := fs.Uint64("amount-charged", 0, "microUSDC to charge; 0 (default) uses the ticket's on-chain max_price")
	ttftMs := fs.Uint64("ttft-ms", 0, "operator-measured time-to-first-token in ms (feeds the on-chain latency metric)")
	decodeMs := fs.Uint64("decode-ms", 0, "operator-measured decode time in ms (with --output-tokens, feeds the throughput metric)")
	inputTokens := fs.Uint64("input-tokens", 0, "actual input tokens (recorded on the receipt; not verified on this path)")
	outputTokens := fs.Uint64("output-tokens", 0, "actual output tokens (recorded on the receipt; not verified on this path)")
	bodyHash := fs.String("body-hash", "", "hex sha256 of the response body (recorded on the receipt; not verified on this path)")
	dryRun := fs.Bool("dry-run", false, "read the on-chain box and print what would be inserted; write nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	idRaw, idNorm, err := parseTicketIDArg(*ticketID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "--ticket-id: %v\n", err)
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load: %v\n", err)
		return 1
	}
	if cfg.Chain.Solana() {
		fmt.Fprintln(os.Stderr, solanaUnsupported("settlement import",
			"A ticket the ledger lacks can't be claimed from here; `settlement sweep` refunds it once its deadline passes."))
		return 1
	}

	esc, err := loadEscrowForSettlement(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	box, err := esc.ReadTicketBox(ctx, idRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read ticket box %s: %v\n", idNorm, err)
		return 1
	}
	if box == nil {
		fmt.Fprintf(os.Stderr, "ticket %s: no on-chain box (escrow app %d) — already settled or refunded; nothing to import\n", idNorm, cfg.Zs.EscrowAppID)
		return 1
	}
	if err := checkImportable(box, cfg.Zs.OperatorID, time.Now(), settleDeadlineMargin); err != nil {
		fmt.Fprintf(os.Stderr, "ticket %s: %v\n", idNorm, err)
		return 1
	}
	if warn := settleKeyWarning(ctx, box, cfg.Zs.SigningAddr, chainNodeReader(esc.AppID, esc.Algod)); warn != "" {
		fmt.Fprintln(os.Stderr, "warning: "+warn)
	}

	amt := *amountCharged
	amtSrc := "from --amount-charged"
	switch {
	case amt == 0:
		amt = box.MaxPrice
		amtSrc = "default = on-chain max_price"
	case amt > box.MaxPrice:
		fmt.Fprintf(os.Stderr, "--amount-charged %d exceeds the ticket's max_price %d; clamping to max_price\n", amt, box.MaxPrice)
		amt = box.MaxPrice
		amtSrc = "clamped to max_price"
	}

	entry, err := importEntry(ctx, esc, box, idNorm, amt, *ttftMs, *decodeMs, *inputTokens, *outputTokens, *bodyHash, time.Now().UTC())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	printImportSummary(os.Stdout, cfg.Zs.EscrowAppID, box, entry, amtSrc)

	if *dryRun {
		fmt.Println("\n(dry run — nothing written)")
		return 0
	}

	store, err := openSettlementStoreCfg(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = store.Close() }()

	if err := store.MarkServed(ctx, entry); err != nil {
		if errors.Is(err, settlement.ErrAlreadyServed) {
			if existing, gErr := store.Get(ctx, idNorm); gErr == nil {
				fmt.Fprintf(os.Stderr, "\nticket %s is already in the ledger (status=%s) — nothing imported.\n", idNorm, existing.Status)
				if existing.Status == settlement.StatusFailed {
					fmt.Fprintf(os.Stderr, "(it's in `failed` state with last_error=%q; re-importing won't reset it — that needs a separate fix.)\n", existing.LastError)
				}
			} else {
				fmt.Fprintf(os.Stderr, "\nticket %s is already in the ledger — nothing imported.\n", idNorm)
			}
			return 1
		}
		fmt.Fprintf(os.Stderr, "\nmark served: %v\n", err)
		return 1
	}

	fmt.Printf("\ninserted settlement entry for ticket %s (status=served).\n", idNorm)
	fmt.Println("The running node picks it up on its next settlement poll (≤2s) — or on the")
	fmt.Println("next restart's recovery scan — and walks it: served → settling (operator")
	fmt.Println("settle()) → pending_lapse → settleLapsed() after expires_at + lapse grace → settled.")
	return 0
}

func runSettlementRefundInactive(args []string) int {
	fs := flag.NewFlagSet("settlement refund-inactive", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	ticketID := fs.String("ticket-id", "", "base64 ticket id (required)")
	dryRun := fs.Bool("dry-run", false, "read the on-chain box and print what would happen; submit nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	idRaw, idNorm, err := parseTicketIDArg(*ticketID)
	if err != nil {
		fmt.Fprintf(os.Stderr, "--ticket-id: %v\n", err)
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load: %v\n", err)
		return 1
	}
	if cfg.Chain.Solana() {
		fmt.Fprintln(os.Stderr, solanaUnsupported("settlement refund-inactive",
			"`settlement sweep` sends refund_inactive for every ticket of this operator the program would refund now, and settle_lapsed for its claims; --all-operators widens it to every operator's tickets, and --dry-run prints the plan."))
		return 1
	}

	esc, err := loadEscrowForSettlement(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	box, err := esc.ReadTicketBox(ctx, idRaw)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read ticket box %s: %v\n", idNorm, err)
		return 1
	}
	if box == nil {
		fmt.Fprintf(os.Stderr, "ticket %s: no on-chain box (escrow app %d) — already settled or refunded; nothing to refund\n", idNorm, cfg.Zs.EscrowAppID)
		return 1
	}
	if err := checkRefundable(box, time.Now()); err != nil {
		fmt.Fprintf(os.Stderr, "ticket %s: %v\n", idNorm, err)
		return 1
	}

	printRefundInactiveSummary(os.Stdout, cfg.Zs.EscrowAppID, idNorm, box)

	if *dryRun {
		fmt.Println("\n(dry run — nothing submitted)")
		return 0
	}

	if err := esc.RefreshAssetIDs(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "load escrow asset ids: %v\n", err)
		return 1
	}
	// The contract sends the refund to the treasury when the payer can't
	// hold USDC, so the call must reference it.
	if err := esc.RefreshTreasury(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "load escrow treasury: %v\n", err)
		return 1
	}
	signer, err := loadSigner(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	res, err := esc.ComposeRefundInactive(ctx, refundInactiveArgs(idRaw, box), signer, cfg.Zs.SigningAddr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nrefundInactive %s: %v\n", idNorm, err)
		return 1
	}
	fmt.Printf("\nrefundInactive submitted for ticket %s (txid %s, fee %d µALGO) — waiting for confirmation…\n", idNorm, res.TxID, res.FeeMicroalgos)
	if err := waitConfirmed(ctx, esc.Algod, res.TxID); err != nil {
		fmt.Fprintf(os.Stderr, "submitted but not confirmed: %v\n(check txid %s on an explorer; the ticket box was deleted iff it confirmed)\n", err, res.TxID)
		return 1
	}
	fmt.Printf("confirmed. %d microUSDC + the box MBR refunded to %s; ticket box deleted; operator %d's refunded-inactive fail counter ticked.\n",
		box.MaxPrice, refundee(box), box.OperatorID)
	return 0
}

func refundInactiveArgs(idRaw []byte, box *escrow.TicketRecord) escrow.RefundInactiveArgs {
	return escrow.RefundInactiveArgs{
		TicketIDRaw: idRaw,
		OperatorID:  box.OperatorID,
		NodeID:      box.NodeID,
		PayerAddr:   box.PayerAddr,
		GrantID:     box.GrantID,
	}
}

func settleLapsedArgs(idRaw []byte, box *escrow.TicketRecord) escrow.SettleLapsedArgs {
	return escrow.SettleLapsedArgs{
		TicketIDRaw:       idRaw,
		OperatorID:        box.OperatorID,
		NodeID:            box.NodeID,
		OperatorOwnerAddr: box.OperatorOwnerAddr,
		PayerAddr:         box.PayerAddr,
		GrantID:           box.GrantID,
	}
}

// refundee names who a ticket's refund goes to: the payer, or the spending
// grant whose agent the payer is.
func refundee(box *escrow.TicketRecord) string {
	if box.GrantID != 0 {
		return fmt.Sprintf("spending grant %d", box.GrantID)
	}
	return "the payer (" + box.PayerAddr + ")"
}

// cleanupAction is how `settlement sweep` decides to clear a single
// non-finalized ticket box: a refundInactive() call, a settleLapsed() call,
// or leave it alone.
type cleanupAction int

const (
	cleanupSkip cleanupAction = iota
	cleanupRefundInactive
	cleanupSettleLapsed
)

// cleanupItem is one classified ticket in a sweep plan.
type cleanupItem struct {
	idRaw  []byte
	idB64  string
	box    *escrow.TicketRecord
	action cleanupAction
	reason string
}

// classifyCleanup decides how a non-finalized ticket box should be cleared once
// its settle deadline (expires_at + settlement_grace_seconds) has passed. The
// contract's disjoint settleLapsed / refundInactive preconditions come from
// escrow.Classify — the shared home for those rules, so this sweep, the payer's
// refund watchdog, and `zs-proxy tickets` can't drift apart. This function only
// maps the verdict onto the sweep's own action + operator-facing reason:
//
//   - VerdictRefund (OPEN, or PENDING_SETTLE with a payer-side claim, past the
//     deadline) → refundInactive; the escrow returns to the payer.
//   - VerdictLapse (PENDING_SETTLE with an operator-side claim, past the
//     deadline) → settleLapsed; payer silence finalizes the operator's claim.
//   - VerdictArbitrate (FROZEN) → skip; only the protocol admin's resolveFrozen closes it.
//   - VerdictUnknown (a status the contract never writes) → skip.
//   - VerdictWait (inside the window) → skip.
//
// reason is always set; on the skip path it explains why nothing is done.
func classifyCleanup(box *escrow.TicketRecord, now time.Time) (cleanupAction, string) {
	switch escrow.Classify(box, now) {
	case escrow.VerdictRefund:
		if box.Status == escrow.StatusOpen {
			return cleanupRefundInactive, "OPEN past deadline — operator never claimed"
		}
		return cleanupRefundInactive, "PENDING_SETTLE (payer-side claim) — operator never responded"
	case escrow.VerdictLapse:
		return cleanupSettleLapsed, "PENDING_SETTLE (operator-side claim) — payer silent past deadline"
	case escrow.VerdictArbitrate:
		return cleanupSkip, "FROZEN (protest or settle-mismatch dispute) — waits for the protocol admin's resolution"
	case escrow.VerdictUnknown:
		return cleanupSkip, fmt.Sprintf("status %s — not clearable via settleLapsed/refundInactive", ticketStatusName(box.Status))
	}
	// VerdictWait: a state the contract does write, still inside its window.
	return cleanupSkip, fmt.Sprintf("inside settle window — deadline %s not yet passed",
		box.SettlementDeadline().UTC().Format(time.RFC3339))
}

// runSettlementSweep walks every ticket box on-chain and clears each
// non-finalized ticket whose settle deadline has passed, via settleLapsed() or
// refundInactive() as classifyCleanup dictates. It's a manual cleanup task: a
// healthy node settles its own tickets through the settlement driver, and the
// contract's refund_inactive backstop protects payer funds regardless, so this
// exists for one-off operator hygiene (clearing a backlog of lapsed boxes), not
// the steady-state path.
func runSettlementSweep(args []string) int {
	fs := flag.NewFlagSet("settlement sweep", flag.ContinueOnError)
	cfgPath := fs.String("config", defaultConfigPath(), "path to YAML config file")
	allOperators := fs.Bool("all-operators", false, "clear every operator's tickets, not just this node's operator_id (settleLapsed/refundInactive are permissionless)")
	dryRun := fs.Bool("dry-run", false, "walk and classify every ticket box and print the plan; submit nothing")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config load: %v\n", err)
		return 1
	}

	operatorOnly := !*allOperators
	if operatorOnly && cfg.Zs.OperatorID == 0 {
		fmt.Fprintln(os.Stderr, "zs.operator_id is 0 in config — set it so the sweep can scope to this operator's tickets, or pass --all-operators to clear every operator's tickets")
		return 2
	}
	if cfg.Chain.Solana() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
		defer cancel()
		return runSolanaSettlementSweep(ctx, os.Stdout, os.Stderr, cfg, *allOperators, *dryRun)
	}

	esc, err := loadEscrowForSettlement(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	// One generous deadline for the whole walk + confirmations. A sweep that
	// runs long is fine to cut off — it's idempotent, so re-running picks up
	// wherever it left off (already-cleared boxes are gone).
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()

	fetched, err := esc.FetchAllTickets(ctx)
	if err != nil {
		fmt.Fprintf(os.Stderr, "fetch ticket boxes (escrow app %d): %v\n", cfg.Zs.EscrowAppID, err)
		return 1
	}
	if len(fetched.Tickets) == 0 && len(fetched.Unreadable) == 0 {
		fmt.Printf("no ticket boxes under escrow app %d — nothing to sweep.\n", cfg.Zs.EscrowAppID)
		return 0
	}

	now := time.Now()
	scope := fmt.Sprintf("operator %d only", cfg.Zs.OperatorID)
	if *allOperators {
		scope = "all operators"
	}
	fmt.Printf("walking %d ticket box(es) under escrow app %d (%s, now %s)…\n\n",
		len(fetched.Tickets), cfg.Zs.EscrowAppID, scope, now.UTC().Format(time.RFC3339))

	var (
		plan    []cleanupItem
		skipped int
		foreign int
	)
	// A box we can't read costs only itself. It can't be attributed to an
	// operator either (the ids are inside the value that failed), so it may not
	// even be ours — failing the sweep over it would let one bad box block this
	// operator's whole backlog.
	for _, u := range fetched.Unreadable {
		fmt.Fprintf(os.Stderr, "  %-24s  unreadable: %v (skipping)\n",
			base64.StdEncoding.EncodeToString(u.IDRaw), u.Err)
		skipped++
	}
	for i := range fetched.Tickets {
		idRaw := fetched.Tickets[i].IDRaw
		idB64 := base64.StdEncoding.EncodeToString(idRaw)
		box := &fetched.Tickets[i].Record
		if operatorOnly && box.OperatorID != cfg.Zs.OperatorID {
			foreign++
			continue
		}
		action, reason := classifyCleanup(box, now)
		switch action {
		case cleanupRefundInactive:
			fmt.Printf("  %-24s  op=%-4d %-14s → refundInactive  (%s)\n", idB64, box.OperatorID, ticketStatusName(box.Status), reason)
		case cleanupSettleLapsed:
			fmt.Printf("  %-24s  op=%-4d %-14s → settleLapsed    (%s)\n", idB64, box.OperatorID, ticketStatusName(box.Status), reason)
		default:
			fmt.Printf("  %-24s  op=%-4d %-14s → skip            (%s)\n", idB64, box.OperatorID, ticketStatusName(box.Status), reason)
			skipped++
			continue
		}
		plan = append(plan, cleanupItem{idRaw: idRaw, idB64: idB64, box: box, action: action, reason: reason})
	}

	fmt.Printf("\nplan: %d clearable, %d skipped", len(plan), skipped)
	if operatorOnly && foreign > 0 {
		fmt.Printf(", %d other-operator (pass --all-operators to include)", foreign)
	}
	fmt.Println()

	if len(plan) == 0 {
		fmt.Println("nothing to clear.")
		return 0
	}
	if *dryRun {
		fmt.Println("\n(dry run — nothing submitted)")
		return 0
	}

	// Live: load the contract config (treasury for settleLapsed; asset ids for
	// both paths) and the signing key once, then clear each ticket.
	if err := esc.RefreshConfig(ctx, cfg.Zs.SigningAddr); err != nil {
		fmt.Fprintf(os.Stderr, "load escrow config (treasury / asset ids): %v\n", err)
		return 1
	}
	signer, err := loadSigner(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	var cleared, failed int
	fmt.Println()
	for _, it := range plan {
		var (
			res    escrow.CallResult
			method string
			err    error
		)
		switch it.action {
		case cleanupSettleLapsed:
			method = "settleLapsed"
			res, err = esc.ComposeSettleLapsed(ctx, settleLapsedArgs(it.idRaw, it.box), signer, cfg.Zs.SigningAddr)
		case cleanupRefundInactive:
			method = "refundInactive"
			res, err = esc.ComposeRefundInactive(ctx, refundInactiveArgs(it.idRaw, it.box), signer, cfg.Zs.SigningAddr)
		}
		if err != nil {
			// A revert here usually means someone else cleared the ticket
			// between the walk and now — expected for a permissionless sweep.
			fmt.Fprintf(os.Stderr, "  %-24s  %s submit failed: %v\n", it.idB64, method, err)
			failed++
			continue
		}
		fmt.Printf("  %-24s  %s submitted (txid %s, fee %d µALGO) — confirming…\n", it.idB64, method, res.TxID, res.FeeMicroalgos)
		if err := waitConfirmed(ctx, esc.Algod, res.TxID); err != nil {
			fmt.Fprintf(os.Stderr, "  %-24s  %s submitted but not confirmed: %v (txid %s)\n", it.idB64, method, err, res.TxID)
			failed++
			continue
		}
		cleared++
	}

	fmt.Printf("\nswept: %d cleared, %d failed, %d skipped.\n", cleared, failed, skipped)
	if failed > 0 {
		return 1
	}
	return 0
}

// checkRefundable reports why refundInactive() can't be called on a ticket box,
// or nil if it can. escrow.Classify makes the call — the same shared rules the
// sweep and the payer's watchdog use — so this can't drift from what the
// contract will actually accept. Everything below the verdict is only about
// picking the most useful prose for the refusal.
func checkRefundable(box *escrow.TicketRecord, now time.Time) error {
	operatorClaim := errors.New("the operator has a pending settle claim on-chain — that finalizes via settleLapsed() (automatically, after the grace window), not refundInactive()")
	switch escrow.Classify(box, now) {
	case escrow.VerdictRefund:
		return nil
	case escrow.VerdictLapse:
		return operatorClaim
	case escrow.VerdictArbitrate:
		return errors.New("the ticket is FROZEN (a protest or settle-mismatch dispute) — refundInactive() can't touch it; only the protocol admin's resolveFrozen can close it")
	case escrow.VerdictUnknown:
		// No call is known to be legal, and no deadline changes that — never say
		// "too early" here.
		return fmt.Errorf("on-chain ticket status is %s — not refundable via refundInactive()", ticketStatusName(box.Status))
	}
	// VerdictWait: a state the contract does write, still inside its window. An
	// operator-side claim is barred from refundInactive at every point in its
	// life, so name settleLapsed rather than "too early", which would imply
	// waiting eventually makes the refund legal. It never does.
	if box.Status == escrow.StatusPendingSettle && box.PendingBy == escrow.PendingByOperator {
		return operatorClaim
	}
	deadline := box.SettlementDeadline()
	return fmt.Errorf("too early: refundInactive() is only callable after expires_at + settlement_grace = %s (now %s). Until then this ticket can still settle — try `settlement import`",
		deadline.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
}

func printRefundInactiveSummary(w io.Writer, escrowAppID uint64, ticketIDB64 string, box *escrow.TicketRecord) {
	deadline := box.SettlementDeadline()
	fmt.Fprintf(w, "on-chain ticket box (escrow app %d):\n", escrowAppID)
	fmt.Fprintf(w, "  ticket_id        %s\n", ticketIDB64)
	fmt.Fprintf(w, "  payer            %s\n", box.PayerAddr)
	fmt.Fprintf(w, "  operator_id      %d\n", box.OperatorID)
	fmt.Fprintf(w, "  max_price        %d microUSDC\n", box.MaxPrice)
	fmt.Fprintf(w, "  expires_at       %s\n", fmtTime(time.Unix(int64(box.ExpiresAt), 0)))
	fmt.Fprintf(w, "  settle_grace     %ds\n", box.SettlementGraceSeconds)
	fmt.Fprintf(w, "  settle_deadline  %s  (expires_at + settle_grace; passed)\n", fmtTime(deadline))
	fmt.Fprintf(w, "  status           %s\n", ticketStatusName(box.Status))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "refundInactive(ticket_id) will:")
	fmt.Fprintf(w, "  - refund %d microUSDC and the box MBR (ALGO) to %s\n", box.MaxPrice, refundee(box))
	fmt.Fprintln(w, "  - delete the ticket box")
	fmt.Fprintf(w, "  - tick operator %d's refunded-inactive fail counter (the operator was not paid)\n", box.OperatorID)
}

// loadSigner loads the operator's signing key from the keystore and returns
// an ATC TransactionSigner for it. Mirrors main.go's keystore + signer
// bring-up; cfg.Hayai.SigningAddr must already be resolved (config or, via
// loadEscrowForSettlement → loadOperatorFromChain, the operator box).
func loadSigner(cfg *config.Config) (transaction.TransactionSigner, error) {
	if cfg.Zs.SigningAddr == "" {
		return nil, errors.New("zs.signing_addr is empty (and not resolvable from the operator box) — cannot sign")
	}
	ksCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	ks, err := keystore.LoadFromEnv(ksCtx)
	if err != nil {
		return nil, fmt.Errorf("keystore load: %w", err)
	}
	if !ks.HasAccount(cfg.Zs.SigningAddr) {
		return nil, fmt.Errorf("keystore: signing address %s not loaded — set its mnemonic via a *_MNEMONIC env var or ZS_MNEMONIC_URLS (see %s)", cfg.Zs.SigningAddr, keystoreDocURL)
	}
	return algo.SignWithAccountForATC(ks, cfg.Zs.SigningAddr), nil
}

// waitConfirmed polls algod for a submitted txid until it confirms, the pool
// rejects it, or ctx (or a ~30s budget) expires.
func waitConfirmed(ctx context.Context, ac algod.Client, txid string) error {
	deadline := time.Now().Add(30 * time.Second)
	for {
		info, err := ac.PendingTransactionInformation(ctx, txid)
		if err != nil {
			return err
		}
		if info.ConfirmedRound > 0 {
			return nil
		}
		if info.PoolError != "" {
			return fmt.Errorf("rejected by the transaction pool: %s", info.PoolError)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return errors.New("timed out waiting for confirmation")
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// parseTicketIDArg validates a base64 ticket-id argument and returns the raw
// 16 bytes plus the canonical re-encoded form (the key the ledger and the
// daemon use). Re-encoding normalises away surrounding whitespace.
func parseTicketIDArg(s string) (raw []byte, normB64 string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, "", errors.New("required")
	}
	raw, err = base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, "", fmt.Errorf("not valid base64: %w", err)
	}
	if len(raw) != 16 {
		return nil, "", fmt.Errorf("decodes to %d bytes, want 16", len(raw))
	}
	return raw, base64.StdEncoding.EncodeToString(raw), nil
}

// checkImportable reports why a ticket box can't be re-imported as a served
// ledger entry, or nil if it can. The settle window check leaves `margin` of
// headroom before the contract's expires_at + settlement_grace deadline so
// the driver's first-half settle() has time to confirm.
func checkImportable(box *escrow.TicketRecord, operatorID uint64, now time.Time, margin time.Duration) error {
	if box.Status != escrow.StatusOpen {
		return fmt.Errorf("on-chain ticket status is %s, not OPEN — import only handles a ticket the node never settled. %s",
			ticketStatusName(box.Status), statusHint(box.Status))
	}
	if operatorID == 0 {
		return errors.New("zs.operator_id is 0 in config — set it so the import can confirm the ticket belongs to this operator")
	}
	if box.OperatorID != operatorID {
		return fmt.Errorf("ticket belongs to operator %d, not this node's operator %d", box.OperatorID, operatorID)
	}
	deadline := box.SettlementDeadline()
	if !now.Add(margin).Before(deadline) {
		return fmt.Errorf("the settle window has closed (expires_at + settlement_grace = %s, now = %s; need %s of headroom). The contract gates the operator's settle() on now ≤ that deadline, so this ticket can't be settled — the escrow belongs to the payer now. Run `zs-node settlement refund-inactive --ticket-id=…` to close out the on-chain box (refunds the payer), or leave it for the payer / a keeper bot",
			deadline.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339), margin)
	}
	return nil
}

// nodeBoxReader reads one node box; (nil, nil) means the node is unregistered.
type nodeBoxReader func(ctx context.Context, operatorID, nodeID uint64) (*escrow.NodeRecord, error)

// chainNodeReader is the production nodeBoxReader. Both ids are uint64, so an
// argument swap here compiles and reads some other node's box — and the
// settleKeyWarning tests fake the reader, so only this adapter's own test sees it.
func chainNodeReader(appID uint64, ac algod.Client) nodeBoxReader {
	return func(ctx context.Context, operatorID, nodeID uint64) (*escrow.NodeRecord, error) {
		return escrow.ReadNodeBox(ctx, appID, operatorID, nodeID, ac)
	}
}

// settleKeyWarning reports why the driver's settle() for an imported ticket
// would be refused over its signing key, or "" when it would not. The contract
// checks the operator half against the CURRENT signing key on the ticket's own
// node box, and falls back to the key the ticket was opened under only once
// that node is unregistered — so while the node is registered the open-time
// key decides nothing, and comparing against it warns after every rotation
// while staying silent on the mismatch that actually refuses settles. Import
// never protests, so the open-time key matters here only as that fallback.
//
// A failed read is reported, not skipped: a key mismatch is otherwise silent
// until the driver's retry budget runs out and the entry goes `failed`.
func settleKeyWarning(ctx context.Context, box *escrow.TicketRecord, configured string, read nodeBoxReader) string {
	node, err := read(ctx, box.OperatorID, box.NodeID)
	if err != nil {
		return fmt.Sprintf("could not read node %d/%d's box to check its signing key (%v). Settles are refused unless the signing key this node uses, %s, is that node's current signing key.",
			box.OperatorID, box.NodeID, err, configured)
	}
	if node == nil {
		if box.NodeSigningAddr == configured {
			return ""
		}
		return fmt.Sprintf("node %d/%d is unregistered, so settle() checks the key this ticket was opened under, %s, which is not the signing key this node uses, %s. Settles will be refused until they match.",
			box.OperatorID, box.NodeID, box.NodeSigningAddr, configured)
	}
	if node.SigningAddr == configured {
		return ""
	}
	return fmt.Sprintf("node %d/%d's current signing key on chain is %s, but the signing key this node uses is %s. Settles will be refused until they match.",
		box.OperatorID, box.NodeID, node.SigningAddr, configured)
}

// buildImportEntry constructs the served ledger entry for an imported ticket
// from its on-chain box. amountCharged is clamped to the ticket's max_price.
//
// The receipt is bound to the node's deployment because its digest goes on
// chain as the operator's claim, and the payer's settle at its own receipt
// freezes the ticket on any difference: every receipt a 9.14 node issued is
// bound, so an unbound digest could never match the payer's.
// importEntry reads this escrow's deployment id from the genesis hash and
// app id, as the daemon does at boot, and builds the entry with its receipt
// bound to it. A wrong id here freezes every imported ticket, since the
// claim's digest then differs from the one the payer acks; a seam of its own
// so a test can pin it.
func importEntry(ctx context.Context, esc *escrow.Client, box *escrow.TicketRecord, ticketIDB64 string, amountCharged, ttftMs, decodeMs, inputTokens, outputTokens uint64, bodyHash string, now time.Time) (settlement.Entry, error) {
	sp, err := esc.Algod.SuggestedParams(ctx)
	if err != nil {
		return settlement.Entry{}, fmt.Errorf("read genesis hash: %w", err)
	}
	deployment, err := ticket.AlgorandDeploymentID(sp.GenesisHash, esc.AppID)
	if err != nil {
		return settlement.Entry{}, fmt.Errorf("escrow deployment id: %w", err)
	}
	return buildImportEntry(box, ticketIDB64, deployment, amountCharged, ttftMs, decodeMs, inputTokens, outputTokens, bodyHash, now), nil
}

func buildImportEntry(box *escrow.TicketRecord, ticketIDB64 string, deployment ticket.DeploymentID, amountCharged, ttftMs, decodeMs, inputTokens, outputTokens uint64, bodyHash string, now time.Time) settlement.Entry {
	if amountCharged > box.MaxPrice {
		amountCharged = box.MaxPrice
	}
	receipt := &ticket.UsageReceipt{
		TicketID:          ticketIDB64,
		ActualInputCount:  inputTokens,
		ActualOutputCount: outputTokens,
		AmountCharged:     amountCharged,
		TtftMs:            ttftMs,
		DecodeMs:          decodeMs,
		BodyHash:          bodyHash,
		Deployment:        deployment,
		// Sig left empty on purpose: the lapse path has no co-signer to
		// verify it, and the settlement driver only takes
		// ticket.ReceiptSigDigest(receipt) — a plain hash over the receipt's
		// canonical bytes, which exclude Sig.
	}
	return settlement.Entry{
		TicketID:  ticketIDB64,
		Receipt:   receipt,
		MaxPrice:  box.MaxPrice,
		PayerAddr: box.PayerAddr, // receives the inner refund on settle()
		GrantID:   box.GrantID,
		ServedAt:  now,
		ExpiresAt: time.Unix(int64(box.ExpiresAt), 0).UTC(), // drives the driver's lapse deadline
		NotBefore: now,                                      // the proxy's atomic-settle race window is moot for a missed ticket
		// SettleTxID empty: no pre-signed atomic settle group exists for a
		// missed ticket, so the driver's crash-recovery scan has nothing to
		// reconcile.
	}
}

func ticketStatusName(s uint64) string {
	switch s {
	case escrow.StatusOpen:
		return "OPEN"
	case escrow.StatusSettled:
		return "SETTLED"
	case escrow.StatusRefunded:
		return "REFUNDED"
	case escrow.StatusFrozen:
		return "FROZEN"
	case escrow.StatusPendingSettle:
		return "PENDING_SETTLE"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", s)
	}
}

func statusHint(s uint64) string {
	switch s {
	case escrow.StatusPendingSettle:
		return "(A first-half settle() is already on-chain. If it's the operator's claim, settleLapsed() finalizes it after the grace window — no import needed. If it's the payer's, co-sign via the normal settle path.)"
	case escrow.StatusFrozen:
		return "(The ticket is frozen — a protest or a settle-mismatch dispute. Only the protocol admin's resolveFrozen can close it.)"
	default:
		return ""
	}
}

func isKnownStatus(s settlement.Status) bool {
	for _, k := range allStatuses {
		if k == s {
			return true
		}
	}
	return false
}

func formatEntryRow(e settlement.Entry) string {
	amt := "-"
	if e.Receipt != nil {
		amt = strconv.FormatUint(e.Receipt.AmountCharged, 10)
	}
	return fmt.Sprintf("%-24s  %-14s  %-20s  %14s  %14s  %14s  %8d  %s",
		e.TicketID, e.Status, fmtTime(e.ServedAt), amt,
		strconv.FormatUint(e.MaxPrice, 10), strconv.FormatUint(e.PayerRefund, 10),
		e.Attempts, orDash(e.LastError))
}

func printEntryDetail(w io.Writer, e settlement.Entry) {
	fmt.Fprintf(w, "ticket_id        %s\n", e.TicketID)
	fmt.Fprintf(w, "status           %s\n", e.Status)
	fmt.Fprintf(w, "served_at        %s\n", fmtTime(e.ServedAt))
	fmt.Fprintf(w, "updated_at       %s\n", fmtTime(e.UpdatedAt))
	fmt.Fprintf(w, "expires_at       %s\n", fmtTime(e.ExpiresAt))
	fmt.Fprintf(w, "not_before       %s\n", fmtTime(e.NotBefore))
	fmt.Fprintf(w, "max_price        %d microUSDC\n", e.MaxPrice)
	if e.Receipt != nil {
		fmt.Fprintf(w, "amount_charged   %d microUSDC\n", e.Receipt.AmountCharged)
		fmt.Fprintf(w, "input_tokens     %d\n", e.Receipt.ActualInputCount)
		fmt.Fprintf(w, "output_tokens    %d\n", e.Receipt.ActualOutputCount)
		fmt.Fprintf(w, "ttft_ms          %d\n", e.Receipt.TtftMs)
		fmt.Fprintf(w, "decode_ms        %d\n", e.Receipt.DecodeMs)
		bh := e.Receipt.BodyHash
		if bh == "" {
			bh = "(empty)"
		}
		fmt.Fprintf(w, "body_hash        %s\n", bh)
		sig := e.Receipt.Sig
		if sig == "" {
			sig = "(empty — reconstructed receipt)"
		}
		fmt.Fprintf(w, "receipt_sig      %s\n", sig)
	} else {
		fmt.Fprintln(w, "receipt          (nil)")
	}
	fmt.Fprintf(w, "payer_addr       %s\n", orDash(e.PayerAddr))
	if e.GrantID != 0 {
		fmt.Fprintf(w, "grant_id         %d\n", e.GrantID)
	}
	fmt.Fprintf(w, "payer_refund     %d microUSDC\n", e.PayerRefund)
	fmt.Fprintf(w, "operator_addr    %s\n", orDash(e.OperatorAddr))
	fmt.Fprintf(w, "settle_tx_id     %s\n", orDash(e.SettleTxID))
	fmt.Fprintf(w, "attempts         %d\n", e.Attempts)
	fmt.Fprintf(w, "last_attempt     %s\n", fmtTime(e.LastAttempt))
	fmt.Fprintf(w, "last_error       %s\n", orDash(e.LastError))
	if e.Status == settlement.StatusPendingLapse || e.Status == settlement.StatusLapseSettling || !e.LapseDeadline.IsZero() {
		fmt.Fprintf(w, "lapse_deadline   %s\n", fmtTime(e.LapseDeadline))
		fmt.Fprintf(w, "lapse_tx_id      %s\n", orDash(e.LapseTxID))
		// The two benign counters are printed as qualifiers of lapse_attempts
		// because that is their relationship: both hand their attempt back to
		// it, so neither is part of the failure budget it represents.
		fmt.Fprintf(w, "lapse_attempts   %d\n", e.LapseAttempts)
		fmt.Fprintf(w, "  too_early      %d\n", e.LapseTooEarlyAttempts)
		fmt.Fprintf(w, "  unconfirmed    %d\n", e.LapseUnconfirmedAttempts)
		fmt.Fprintf(w, "lapse_not_before %s\n", fmtTime(e.LapseNotBefore))
	}
}

func printImportSummary(w io.Writer, escrowAppID uint64, box *escrow.TicketRecord, e settlement.Entry, amtSrc string) {
	fmt.Fprintf(w, "on-chain ticket box (escrow app %d):\n", escrowAppID)
	fmt.Fprintf(w, "  payer            %s\n", box.PayerAddr)
	if box.GrantID != 0 {
		fmt.Fprintf(w, "  grant_id         %d\n", box.GrantID)
	}
	fmt.Fprintf(w, "  operator_id      %d\n", box.OperatorID)
	fmt.Fprintf(w, "  operator_owner   %s\n", box.OperatorOwnerAddr)
	fmt.Fprintf(w, "  operator_signing %s\n", box.NodeSigningAddr)
	fmt.Fprintf(w, "  max_price        %d microUSDC\n", box.MaxPrice)
	fmt.Fprintf(w, "  opened_at        %s\n", fmtTime(time.Unix(int64(box.OpenedAt), 0)))
	fmt.Fprintf(w, "  expires_at       %s\n", fmtTime(time.Unix(int64(box.ExpiresAt), 0)))
	fmt.Fprintf(w, "  settle_grace     %ds\n", box.SettlementGraceSeconds)
	fmt.Fprintf(w, "  settle_deadline  %s  (expires_at + settle_grace)\n", fmtTime(box.SettlementDeadline()))
	fmt.Fprintf(w, "  status           %s\n", ticketStatusName(box.Status))
	fmt.Fprintln(w)
	fmt.Fprintln(w, "settlement entry to insert:")
	fmt.Fprintf(w, "  ticket_id        %s\n", e.TicketID)
	fmt.Fprintln(w, "  status           served")
	amt := uint64(0)
	if e.Receipt != nil {
		amt = e.Receipt.AmountCharged
	}
	fmt.Fprintf(w, "  amount_charged   %d microUSDC  (%s)\n", amt, amtSrc)
	if e.Receipt != nil {
		fmt.Fprintf(w, "  deployment       %s\n", e.Receipt.Deployment)
	}
	fmt.Fprintf(w, "  payer_addr       %s\n", e.PayerAddr)
	if e.GrantID != 0 {
		fmt.Fprintf(w, "  grant_id         %d\n", e.GrantID)
	}
	fmt.Fprintf(w, "  served_at        %s\n", fmtTime(e.ServedAt))
	fmt.Fprintf(w, "  expires_at       %s\n", fmtTime(e.ExpiresAt))
	fmt.Fprintf(w, "  not_before       %s  (claimable immediately)\n", fmtTime(e.NotBefore))
	if e.Receipt != nil && (e.Receipt.TtftMs != 0 || e.Receipt.DecodeMs != 0 || e.Receipt.ActualInputCount != 0 || e.Receipt.ActualOutputCount != 0 || e.Receipt.BodyHash != "") {
		fmt.Fprintf(w, "  ttft_ms          %d\n", e.Receipt.TtftMs)
		fmt.Fprintf(w, "  decode_ms        %d\n", e.Receipt.DecodeMs)
		fmt.Fprintf(w, "  input_tokens     %d\n", e.Receipt.ActualInputCount)
		fmt.Fprintf(w, "  output_tokens    %d\n", e.Receipt.ActualOutputCount)
		if e.Receipt.BodyHash != "" {
			fmt.Fprintf(w, "  body_hash        %s\n", e.Receipt.BodyHash)
		}
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.RFC3339)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// openSettlementStore loads the config at configPath and opens its durable
// SQLite settlement store. The `settlement` subcommands operate on the same
// database file the running daemon uses (SQLite WAL makes concurrent access
// safe), so an in-memory / :memory: store is rejected — a separate CLI
// process can't reach the daemon's in-process store.
func openSettlementStore(configPath string) (*settlement.SQLiteStore, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, fmt.Errorf("config load: %w", err)
	}
	return openSettlementStoreCfg(cfg)
}

func openSettlementStoreCfg(cfg *config.Config) (*settlement.SQLiteStore, error) {
	switch cfg.Zs.SettlementDBPath {
	case "":
		return nil, errors.New("zs.settlement_db_path is not set — this node uses the in-process in-memory settlement store, which a separate CLI cannot reach. Configure a durable SQLite path to use the `settlement` subcommands")
	case ":memory:":
		return nil, errors.New(`zs.settlement_db_path is ":memory:" — an ephemeral in-process DB the CLI cannot reach. Configure a durable file path`)
	}
	st, err := settlement.OpenSQLiteStore(cfg.Zs.SettlementDBPath)
	if err != nil {
		return nil, fmt.Errorf("open settlement db %q: %w", cfg.Zs.SettlementDBPath, err)
	}
	return st, nil
}

// loadEscrowForSettlement builds the algod + escrow clients `settlement
// import` needs to read the on-chain ticket box, mirroring main.go's
// buildEscrowWiring (minus the RefreshConfig — ReadTicketBox needs only the
// app id and an algod client). FillOperatorFromChain fills SigningAddr /
// OwnerAddr from the boxes when omitted from config. It skips the daemon's
// refusal of a signing_addr the node box doesn't name: these commands sign
// nothing (import, the dry runs) or call permissionless methods, and
// settleKeyWarning reports a key the contract would refuse per ticket.
func loadEscrowForSettlement(cfg *config.Config) (*escrow.Client, error) {
	if cfg.Zs.EscrowAppID == 0 {
		return nil, errors.New("zs.escrow_app_id is 0 — this node uses ticket-only admission with no on-chain escrow; there is nothing to settle")
	}
	ac, err := algod.NewClient(cfg.Algod.ResolvedEndpoint, cfg.Algod.ResolvedToken)
	if err != nil {
		return nil, fmt.Errorf("algod client: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	_, err = preflight.FillOperatorFromChain(ctx, cfg, ac)
	cancel()
	if err != nil {
		return nil, fmt.Errorf("operator chain load: %w", err)
	}
	esc, err := escrow.NewClient(cfg.Zs.EscrowAppID, ac)
	if err != nil {
		return nil, fmt.Errorf("escrow client: %w", err)
	}
	return esc, nil
}
