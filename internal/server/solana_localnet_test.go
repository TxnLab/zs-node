/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/settlement"
)

// The localnet tests run against a validator holding zs_escrow, as
// `make localnet` in zerosignal-contracts' solana/ starts one, on the variables proto's
// Solana end-to-end suite reads: the RPC endpoint and the keypair file of the
// test USDC mint's authority. Without both they skip.
const (
	envLocalnetRPC       = "ZS_SOLANA_E2E_RPC"
	envLocalnetAuthority = "ZS_SOLANA_E2E_MINT_AUTHORITY"
)

// localnet is a cluster running zs_escrow, as these tests reach it.
type localnet struct {
	endpoint  string
	rpc       *rpc.HTTPClient
	d         zsescrow.Deployment
	config    *zsescrow.Config
	genesis   solana.Hash
	authority ed25519.PrivateKey
}

func dialLocalnet(t *testing.T, ctx context.Context) *localnet {
	t.Helper()
	endpoint, keyFile := os.Getenv(envLocalnetRPC), os.Getenv(envLocalnetAuthority)
	if endpoint == "" || keyFile == "" {
		t.Skipf("set %s and %s to run against a local validator", envLocalnetRPC, envLocalnetAuthority)
	}
	// The localnet's mint authority is also devnet's, so a test minting
	// with it must not reach a shared cluster.
	if err := checkLoopback(endpoint); err != nil {
		t.Fatal(err)
	}
	l := &localnet{endpoint: endpoint, d: zsescrow.Deployment{Program: zsescrow.ProgramID}}
	var err error
	if l.authority, err = readKeypair(keyFile); err != nil {
		t.Fatal(err)
	}
	if l.rpc, err = rpc.NewClient(endpoint); err != nil {
		t.Fatal(err)
	}
	acct, err := l.rpc.GetAccountInfo(ctx, l.d.Config(), rpc.Confirmed)
	if err != nil {
		t.Fatalf("read the Config: %v", err)
	}
	if l.config, err = zsescrow.DecodeConfig(acct.Data); err != nil {
		t.Fatal(err)
	}
	l.d.Mint = l.config.USDCMint
	if l.genesis, err = l.rpc.GetGenesisHash(ctx); err != nil {
		t.Fatal(err)
	}
	return l
}

// pubsubURL is the test validator's websocket, one port above its RPC.
func (l *localnet) pubsubURL(t *testing.T) string {
	t.Helper()
	u, err := url.Parse(l.endpoint)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatalf("the localnet endpoint names no port: %v", err)
	}
	u.Scheme, u.Host = "ws", net.JoinHostPort(u.Hostname(), strconv.Itoa(port+1))
	return u.String()
}

// send signs ixs with feePayer first and the other signers after, and waits
// until they are confirmed and succeeded.
func (l *localnet) send(t *testing.T, ctx context.Context, ixs []solana.Instruction, feePayer solKey, signers ...solKey) {
	t.Helper()
	bh, err := l.rpc.GetLatestBlockhash(ctx, rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	m, err := solana.Compile(feePayer.pub(), bh.Hash, ixs, solana.Legacy)
	if err != nil {
		t.Fatal(err)
	}
	tx := solana.NewTransaction(m)
	keys := []ed25519.PrivateKey{feePayer.priv}
	for _, s := range signers {
		keys = append(keys, s.priv)
	}
	if err := tx.Sign(keys...); err != nil {
		t.Fatal(err)
	}
	raw, err := tx.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.sendRaw(ctx, raw, bh.LastValidBlockHeight); err != nil {
		t.Fatal(err)
	}
}

// sendRaw sends a signed transaction and waits until it is confirmed; one
// that lands and fails is an error naming the program's error.
func (l *localnet) sendRaw(ctx context.Context, raw []byte, lastValid uint64) error {
	sig, err := l.rpc.SendTransaction(ctx, raw, rpc.SendOptions{PreflightCommitment: rpc.Processed})
	if err != nil {
		return err
	}
	res, err := rpc.Confirm(ctx, l.rpc, sig, lastValid, rpc.Confirmed, rpc.ConfirmOptions{Poll: 200 * time.Millisecond})
	if err != nil {
		return err
	}
	if res.Err != nil {
		return fmt.Errorf("%s landed and failed: %s", sig, res.Err)
	}
	return nil
}

// airdrop asks the validator's faucet for lamports and waits until they
// arrive.
func (l *localnet) airdrop(t *testing.T, ctx context.Context, to solana.PublicKey, lamports uint64) {
	t.Helper()
	sig, err := rpc.RequestAirdrop(ctx, l.endpoint, to, lamports)
	if err != nil {
		t.Fatalf("airdrop: %v", err)
	}
	height, err := l.rpc.GetBlockHeight(ctx, rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	// The faucet chose the blockhash, which lasts 150 blocks.
	if _, err := rpc.Confirm(ctx, l.rpc, sig, height+151, rpc.Confirmed, rpc.ConfirmOptions{Poll: 200 * time.Millisecond}); err != nil {
		t.Fatalf("airdrop: %v", err)
	}
}

// mintUSDC creates owner's token account if it has none and mints amount
// base units to it.
func (l *localnet) mintUSDC(t *testing.T, ctx context.Context, owner solana.PublicKey, amount uint64) {
	t.Helper()
	authority := solKey{l.authority}
	l.send(t, ctx, []solana.Instruction{
		solana.CreateAssociatedTokenAccountIdempotent(authority.pub(), owner, l.d.Mint),
		solana.MintTo(l.d.Mint, l.d.TokenAccount(owner), authority.pub(), amount),
	}, authority)
}

// usdc is owner's test USDC balance; 0 when it has no account.
func (l *localnet) usdc(t *testing.T, ctx context.Context, owner solana.PublicKey) uint64 {
	t.Helper()
	acct, err := l.rpc.GetAccountInfo(ctx, l.d.TokenAccount(owner), rpc.Confirmed)
	if errors.Is(err, rpc.ErrNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	ta, err := zsescrow.DecodeTokenAccount(acct.Data)
	if err != nil {
		t.Fatal(err)
	}
	return ta.Amount
}

// register creates an operator owned by owner and its first node, signing
// with signing, and returns their ids.
func (l *localnet) register(t *testing.T, ctx context.Context, owner solKey, signing solana.PublicKey) (operatorID, nodeID uint64) {
	t.Helper()
	return l.registerAt(t, ctx, owner, signing, "http://127.0.0.1:1")
}

// registerAt is register for a node payers find at baseURL.
func (l *localnet) registerAt(t *testing.T, ctx context.Context, owner solKey, signing solana.PublicKey, baseURL string) (operatorID, nodeID uint64) {
	t.Helper()
	acct, err := l.rpc.GetAccountInfo(ctx, l.d.Config(), rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := zsescrow.DecodeConfig(acct.Data)
	if err != nil {
		t.Fatal(err)
	}
	operatorID = cfg.NextOperatorID
	ownerUSDC := l.d.TokenAccount(owner.pub())
	l.send(t, ctx, []solana.Instruction{l.d.CreateOperator(owner.pub(), ownerUSDC, operatorID)}, owner)
	if acct, err = l.rpc.GetAccountInfo(ctx, l.d.Operator(operatorID), rpc.Confirmed); err != nil {
		t.Fatal(err)
	}
	op, err := zsescrow.DecodeOperator(acct.Data)
	if err != nil {
		t.Fatal(err)
	}
	nodeID = op.NextNodeID
	l.send(t, ctx, []solana.Instruction{l.d.CreateNode(owner.pub(), ownerUSDC, operatorID, nodeID, signing, baseURL)}, owner)
	return operatorID, nodeID
}

// checkLoopback refuses an endpoint off this machine, as proto's stub does.
func checkLoopback(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil {
		return err
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s is not a local validator", endpoint)
	}
	return nil
}

// Runs in CI, unlike the test it guards.
func TestCheckLoopback(t *testing.T) {
	for endpoint, ok := range map[string]bool{
		"http://127.0.0.1:8899":         true,
		"http://localhost:8899":         true,
		"http://[::1]:8899":             true,
		"http://127.0.0.2:8899":         true,
		"https://api.devnet.solana.com": false,
		"http://10.0.0.5:8899":          false,
		"http://localhost.example.com":  false,
		"http://0.0.0.0:8899":           false,
		"":                              false,
	} {
		if err := checkLoopback(endpoint); (err == nil) != ok {
			t.Errorf("checkLoopback(%q) = %v, want ok %v", endpoint, err, ok)
		}
	}
}

// readKeypair reads a solana-keygen keypair file: a JSON array of the seed
// and the public key.
func readKeypair(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// encoding/json reads a []byte as base64, so the ints go through []int.
	var ints []int
	if err := json.Unmarshal(raw, &ints); err != nil || len(ints) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%s is not a keypair file", path)
	}
	b := make([]byte, len(ints))
	for i, v := range ints {
		if v < 0 || v > 255 {
			return nil, fmt.Errorf("%s is not a keypair file", path)
		}
		b[i] = byte(v)
	}
	key := ed25519.NewKeyFromSeed(b[:ed25519.SeedSize])
	if !bytes.Equal(key[ed25519.SeedSize:], b[ed25519.SeedSize:]) {
		return nil, fmt.Errorf("%s: the public key is not the seed's", path)
	}
	return key, nil
}

// node registers a node on the cluster and serves it, with one payer funded
// with payerUSDC of test USDC and rentLamports in its rent pool, which pays
// its tickets' rent. A payer with no rent has no pool.
func (l *localnet) node(t *testing.T, ctx context.Context, payerUSDC, rentLamports uint64) *solanaNode {
	t.Helper()
	n := &solanaNode{node: newSolKey(t), payer: newSolKey(t), d: l.d}
	owner := newSolKey(t)
	for _, k := range []solKey{owner, n.node, n.payer} {
		l.airdrop(t, ctx, k.pub(), 2_000_000_000)
	}
	l.mintUSDC(t, ctx, owner.pub(), l.config.OperatorStake+l.config.NodeStake)
	l.mintUSDC(t, ctx, n.payer.pub(), payerUSDC)
	n.operatorID, n.nodeID = l.register(t, ctx, owner, n.node.pub())
	if rentLamports > 0 {
		l.send(t, ctx, []solana.Instruction{l.d.DepositRent(n.payer.pub(), rentLamports)}, n.payer)
	}
	n.serve(t, l.rpc, l.genesis, l.config)
	return n
}

// ticketRent is a ticket account's rent.
func (l *localnet) ticketRent(t *testing.T, ctx context.Context) uint64 {
	t.Helper()
	rent, err := l.rpc.GetMinimumBalanceForRentExemption(ctx, zsescrow.TicketSize, rpc.Confirmed)
	if err != nil {
		t.Fatal(err)
	}
	return rent
}

// The program accepts the open the node offers, and admission lands it:
// the payer completes the offer as its wallet does, the node sends it, and
// the ticket the node signed is on chain at the commitment. Only the payer's
// check (VerifyOpenOffer) covers the offer's shape otherwise, and a fake
// cluster accepts what the program refuses.
//
// Don't run it beside proto's `make solana-e2e` on one validator: both
// register an operator at the Config's next id, and that suite lowers the
// Config's default grace this test compares against. Each run leaves
// operators, nodes and open tickets behind; `make localnet` resets them.
func TestSolanaLocalnet_AdmissionLandsTheOpen(t *testing.T) {
	for _, strict := range []bool{false, true} {
		t.Run(map[bool]string{false: "parity", true: "strict"}[strict], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			l := dialLocalnet(t, ctx)
			n := l.node(t, ctx, 1_000_000, 2*l.ticketRent(t, ctx))
			n.s.solana.rail.Strict = strict

			rc := n.admit(t)
			before := l.usdc(t, ctx, n.payer.pub())
			if err := n.s.verifyPaymentGroup(ctx, rc); err != nil {
				t.Fatalf("admission: %v", err)
			}
			if !strict {
				if res, err := rc.solanaOpen.wait(ctx); err != nil || res.Err != nil {
					t.Fatalf("the open's track = %+v, %v; want landed", res, err)
				}
			}
			// Strict returns only once the open is final; parity's track
			// waited for the same.
			ticketID, err := parseSolanaTicketID(rc.ticketID)
			if err != nil {
				t.Fatal(err)
			}
			acct, err := l.rpc.GetAccountInfo(ctx, l.d.Ticket(l.d.Node(n.operatorID, n.nodeID), ticketID), rpc.Finalized)
			if err != nil {
				t.Fatalf("the open is final but its ticket account is unreadable: %v", err)
			}
			got, err := zsescrow.DecodeTicket(acct.Data)
			if err != nil {
				t.Fatal(err)
			}
			want := rc.admitted
			if got.Status != zsescrow.TicketOpen || got.MaxPrice != want.MaxPrice || got.ExpiresAt != want.ExpiresAt.Unix() ||
				got.Payer != n.payer.pub() || got.NodeSigning != n.node.pub() || got.FeeBps != l.config.FeeBps || got.Grace != l.config.DefaultGrace {
				t.Errorf("ticket = %+v; want open at max_price %d, expires_at %d, payer %s, signed by %s, fee_bps %d, grace %d",
					got, want.MaxPrice, want.ExpiresAt.Unix(), n.payer.pub(), n.node.pub(), l.config.FeeBps, l.config.DefaultGrace)
			}
			if after := l.usdc(t, ctx, n.payer.pub()); before-after != want.MaxPrice {
				t.Errorf("the payer paid %d, want the ticket's max_price %d", before-after, want.MaxPrice)
			}
		})
	}
}

// The payer's ack settles the ticket through the node: the receipt's slot is
// the landed ticket's open_seq, the payer signs the ack digest at it as its
// wallet does, and the node's settle_cooperative closes the ticket, paying
// the charge and its fee and refunding the rest.
func TestSolanaLocalnet_SettleAckSettlesTheTicket(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.node(t, ctx, 1_000_000, 2*l.ticketRent(t, ctx))
	rc := n.admit(t)
	before := l.usdc(t, ctx, n.payer.pub())
	if err := n.s.verifyPaymentGroup(ctx, rc); err != nil {
		t.Fatalf("admission: %v", err)
	}
	// In the receipt path's order: the slot, then the ledger row.
	slot, ok := n.s.solanaSettleSlot(ctx, rc)
	if !ok {
		t.Fatal("no settle slot once the open landed")
	}
	r := n.serveReceipt(t, rc)
	openSeq, err := zsescrow.ParseOpenSeq(slot)
	if err != nil {
		t.Fatal(err)
	}
	if w := n.postAck(t, rc.ticketID, n.ackFor(t, rc, openSeq, r)); w.Code != http.StatusAccepted {
		t.Fatalf("settle ack: %d %s", w.Code, w.Body.String())
	}
	id := n.ticketID(t, rc)
	for {
		tk, err := n.s.solana.readTicket(ctx, n.operatorID, n.nodeID, id, 0)
		if err != nil {
			t.Fatal(err)
		}
		if tk == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("the ticket is still %s", tk.Status)
		case <-time.After(500 * time.Millisecond):
		}
	}
	fees := settle.ComputeFeeBreakdown(r.AmountCharged, rc.admitted.MaxPrice, uint64(l.config.FeeBps), 0)
	if paid := before - l.usdc(t, ctx, n.payer.pub()); paid != fees.TotalDebit {
		t.Errorf("the payer paid %d, want the charge and its fee, %d", paid, fees.TotalDebit)
	}
}

// localServed is a ticket admitted on the cluster with its open landed and
// its receipt in the ledger.
func (n *solanaNode) localServed(t *testing.T, ctx context.Context) (*requestContext, *ticket.UsageReceipt) {
	t.Helper()
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(ctx, rc); err != nil {
		t.Fatalf("admission: %v", err)
	}
	if res, err := rc.solanaOpen.wait(ctx); err != nil || res.Err != nil {
		t.Fatalf("the open's track = %+v, %v; want landed", res, err)
	}
	return rc, n.serveReceipt(t, rc)
}

// The driver's endings against the real program: the node's claim stands
// on an open ticket, the program refuses its lapse before the deadline with
// the code the driver reads as too early, a kept ack settles a ticket, and
// an ending of a closed ticket is refused with the code the lapse reads as
// already closed.
func TestSolanaLocalnet_DriverEndsTickets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.node(t, ctx, 1_000_000, 4*l.ticketRent(t, ctx))
	d := n.driver(t, time.Now)

	// The claim.
	rc, r := n.localServed(t, ctx)
	d.drainReady(ctx)
	row := n.row(t, rc)
	if row.Status != settlement.StatusPendingLapse {
		t.Fatalf("claim: row = %s (%s), want pending_lapse", row.Status, row.LastError)
	}
	t.Logf("claim %s", row.SettleTxID)
	id := n.ticketID(t, rc)
	tk, err := n.s.solana.readTicket(ctx, n.operatorID, n.nodeID, id, 0)
	if err != nil || tk == nil || tk.Status != zsescrow.TicketPendingByOperator || tk.Pending != zsescrow.ClaimFromReceipt(r) {
		t.Fatalf("after the claim the ticket is %+v, %v; want the node's claim at the receipt", tk, err)
	}

	// The lapse, on a driver whose clock is past the deadline while the
	// cluster's isn't.
	pastDeadline := time.Unix(tk.Deadline(), 0).Add(time.Hour)
	late := n.driver(t, func() time.Time { return pastDeadline })
	late.drainLapseReady(ctx)
	if row := n.row(t, rc); row.Status != settlement.StatusPendingLapse || row.LapseTooEarlyAttempts != 1 || row.LapseAttempts != 0 {
		t.Errorf("early lapse: row = %s too-early %d lapse %d (%s); want pending_lapse, 1, 0", row.Status, row.LapseTooEarlyAttempts, row.LapseAttempts, row.LastError)
	}

	// The kept ack.
	rc2, r2 := n.localServed(t, ctx)
	before := l.usdc(t, ctx, n.payer.pub())
	id2 := n.ticketID(t, rc2)
	open, err := n.s.solana.readTicket(ctx, n.operatorID, n.nodeID, id2, 0)
	if err != nil || open == nil {
		t.Fatalf("ticket after the open: %+v, %v", open, err)
	}
	if err := n.s.settlement.RecordPayerAck(ctx, rc2.ticketID, n.ackFor(t, rc2, open.OpenSeq, r2)); err != nil {
		t.Fatal(err)
	}
	d.drainReady(ctx)
	row2 := n.row(t, rc2)
	fees := settle.ComputeFeeBreakdown(r2.AmountCharged, rc2.admitted.MaxPrice, uint64(l.config.FeeBps), 0)
	if row2.Status != settlement.StatusSettled || row2.PayerRefund != fees.Refund {
		t.Errorf("ack: row = %s refund %d (%s); want settled at %d", row2.Status, row2.PayerRefund, row2.LastError, fees.Refund)
	}
	t.Logf("settle_cooperative %s", row2.SettleTxID)
	// before was read after the open, so the payer's debit nets to the refund.
	if got := l.usdc(t, ctx, n.payer.pub()) - before; got != fees.Refund {
		t.Errorf("the payer got back %d, want %d", got, fees.Refund)
	}

	// An ending of the closed ticket.
	raw, _, _, err := n.s.solana.composeEnding(ctx, open, n.operatorID, n.nodeID, id2, nil, n.d.SettleLapsed)
	if err != nil {
		t.Fatal(err)
	}
	err = n.s.solana.send(ctx, raw)
	var rerr *rpc.Error
	if !isPreflightRefusal(err) || !errors.As(err, &rerr) {
		t.Fatalf("settle_lapsed of a closed ticket: %v; want a preflight refusal", err)
	}
	if index, code, _ := instructionCustomError(rerr.TxErr()); index != 2 || code != anchorErrAccountNotInitialized {
		t.Errorf("refusal at instruction %d code %d; want 2, %d", index, code, anchorErrAccountNotInitialized)
	}
}

// The sweep against the real program: its walk finds a landed ticket under
// the node's ids by the id the account stores, and each ending it builds is
// refused only by the deadline, which the program checks after the
// accounts. A ticket's deadline is the default grace past its expiry, out
// of a test's reach.
func TestSolanaLocalnet_SweepFindsAndEndsTickets(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.node(t, ctx, 1_000_000, 2*l.ticketRent(t, ctx))
	rc, _ := n.localServed(t, ctx)
	id := n.ticketID(t, rc)
	key := l.d.Ticket(l.d.Node(n.operatorID, n.nodeID), id)

	w := n.sweep(t)
	tickets, unreadable, err := w.Tickets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range unreadable {
		t.Errorf("unreadable %s: %v", u.Address, u.Err)
	}
	var found *SolanaSweepTicket
	for i := range tickets {
		if tickets[i].Address == key {
			found = &tickets[i]
		}
	}
	if found == nil || found.OperatorID != n.operatorID || found.NodeID != n.nodeID || found.Ticket.TicketID != id {
		t.Fatalf("the walk's ticket at %s = %+v; want node %d/%d, id %x", key, found, n.operatorID, n.nodeID, id)
	}
	for _, v := range []settle.Verdict{settle.VerdictRefund, settle.VerdictLapse} {
		// The program's BeforeDeadline, which End reads as the cluster's
		// clock being behind.
		_, err := w.End(ctx, *found, v)
		if !errors.Is(err, ErrSolanaEndingNotSent) || !strings.Contains(err.Error(), "too early by the cluster's clock") {
			t.Errorf("End(%s) before the deadline = %v; want the program's BeforeDeadline", v, err)
		}
	}
}

// The payout cadence moves a settled ticket's accruals out of the node's
// vault: the payout to the operator owner, the fee to the treasury.
func TestSolanaLocalnet_PayoutsMoveTheAccruals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.node(t, ctx, 1_000_000, 2*l.ticketRent(t, ctx))
	rc, r := n.localServed(t, ctx)
	tk, err := n.s.solana.readTicket(ctx, n.operatorID, n.nodeID, n.ticketID(t, rc), 0)
	if err != nil || tk == nil {
		t.Fatalf("ticket after the open: %+v, %v", tk, err)
	}
	if err := n.s.settlement.RecordPayerAck(ctx, rc.ticketID, n.ackFor(t, rc, tk.OpenSeq, r)); err != nil {
		t.Fatal(err)
	}
	n.driver(t, time.Now).drainReady(ctx)
	if row := n.row(t, rc); row.Status != settlement.StatusSettled {
		t.Fatalf("row = %s (%s), want settled", row.Status, row.LastError)
	}

	p, err := n.s.NewSolanaPayouts(time.Hour, 1, n.s.log)
	if err != nil {
		t.Fatal(err)
	}
	node, err := p.readNode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := p.payable(ctx)
	if err != nil {
		t.Fatal(err)
	}
	treasury, err := p.treasury(ctx)
	if err != nil {
		t.Fatal(err)
	}
	fees := settle.ComputeFeeBreakdown(r.AmountCharged, rc.admitted.MaxPrice, uint64(l.config.FeeBps), 0)
	if node.AccruedPay != r.AmountCharged || node.AccruedFee != fees.NetFee {
		t.Fatalf("accrued payout %d, fee %d; want the charge %d and its fee %d", node.AccruedPay, node.AccruedFee, r.AmountCharged, fees.NetFee)
	}
	ownerBefore, treasuryBefore := l.usdc(t, ctx, owner), l.usdc(t, ctx, treasury)

	p.runOnce(ctx)

	if after, err := p.readNode(ctx); err != nil || after.AccruedPay != 0 || after.AccruedFee != 0 {
		t.Errorf("after the pass the node accrues %+v, %v; want nothing", after, err)
	}
	if got := l.usdc(t, ctx, owner) - ownerBefore; got != node.AccruedPay {
		t.Errorf("the owner got %d, want the payout %d", got, node.AccruedPay)
	}
	if got := l.usdc(t, ctx, treasury) - treasuryBefore; got != node.AccruedFee {
		t.Errorf("the treasury got %d, want the fee %d", got, node.AccruedFee)
	}
}

// The cluster's own refusals of an open the payer can't fund come back as
// the payer's shortfall, which the node reads off the failing instruction
// and the program's error code: these pin both against the real program.
func TestSolanaLocalnet_AdmissionNamesThePayersShortfall(t *testing.T) {
	const enough = ^uint64(0)
	cases := []struct {
		name           string
		usdc, rentPool uint64
		wantCategory   string
	}{
		// One base unit, under any max_price.
		{"usdc short", 1, enough, "usdc_insufficient"},
		// A pool of one lamport exists and covers no ticket.
		{"rent pool short", 1_000_000, 1, "rent_pool"},
		{"no rent pool", 1_000_000, 0, "rent_pool"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			defer cancel()
			l := dialLocalnet(t, ctx)
			rent := tc.rentPool
			if rent == enough {
				rent = 2 * l.ticketRent(t, ctx)
			}
			n := l.node(t, ctx, tc.usdc, rent)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
			rc := n.admit(t)
			err := n.s.verifyPaymentGroup(ctx, rc)
			var refusal *paymentRefusal
			if !errors.As(err, &refusal) || !strings.Contains(refusal.Class, "("+tc.wantCategory+")") || refusal.Reason != tc.wantCategory {
				t.Fatalf("admission = %v, want the cluster's refusal (%s) with that reason", err, tc.wantCategory)
			}
			if banned, _ := n.s.penaltyBox.Banned(n.payer.pub().String()); !banned {
				t.Error("the payer's shortfall struck nothing")
			}
		})
	}
}
