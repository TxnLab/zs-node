/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package settlement

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/algorand/go-algorand-sdk/v2/client/v2/common/models"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/transaction"
	"github.com/algorand/go-algorand-sdk/v2/types"

	protoalgod "github.com/TxnLab/zerosignal/go/algod"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// fakeConfirmer simulates the algod pending-tx lookup. By default it
// reports the given txid as confirmed on round 42 — the happy path
// for every existing driver test. Individual tests override nextErr /
// confirmedRound to pin timeout, eviction, and transient-failure
// branches.
type fakeConfirmer struct {
	mu              sync.Mutex
	calls           int
	nextErr         error
	confirmedRound  uint64
	errForFirstN    int                                 // when >0, return nextErr for the first N calls and then zero values afterwards
	pendingForFirst int                                 // when >0, return ConfirmedRound=0 for the first N calls then flip to confirmedRound
	inners          []models.PendingTransactionResponse // disbursement inner-txns returned on the confirmed response (settledPayerRefund reads the payer USDC refund from these)
}

func (f *fakeConfirmer) PendingTransactionInformation(_ context.Context, _ string) (models.PendingTransactionInfoResponse, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.errForFirstN > 0 {
		f.errForFirstN--
		return models.PendingTransactionInfoResponse{}, f.nextErr
	}
	if f.pendingForFirst > 0 {
		f.pendingForFirst--
		return models.PendingTransactionInfoResponse{ConfirmedRound: 0}, nil
	}
	if f.nextErr != nil {
		return models.PendingTransactionInfoResponse{}, f.nextErr
	}
	round := f.confirmedRound
	if round == 0 {
		round = 42
	}
	return models.PendingTransactionInfoResponse{ConfirmedRound: round, InnerTxns: f.inners}, nil
}

func (f *fakeConfirmer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeSubmitter records every ComposeSettle call and returns a
// caller-controlled result so driver tests can pin happy path,
// transient failure, and permanent failure. When notify is set,
// each call sends on it before returning — lets tests with a
// running driver goroutine wait for submission without polling.
type fakeSubmitter struct {
	mu       sync.Mutex
	calls    []escrow.SettleArgs
	lapses   []escrow.SettleLapsedArgs
	nextErr  error
	nextTxID string
	notify   chan struct{}
}

func (f *fakeSubmitter) ComposeSettleStandalone(_ context.Context, args escrow.SettleArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	f.mu.Lock()
	f.calls = append(f.calls, args)
	err := f.nextErr
	txID := f.nextTxID
	notify := f.notify
	f.mu.Unlock()
	if notify != nil {
		notify <- struct{}{}
	}
	if err != nil {
		return escrow.CallResult{}, err
	}
	return escrow.CallResult{TxID: txID}, nil
}

func (f *fakeSubmitter) ComposeSettleLapsed(_ context.Context, args escrow.SettleLapsedArgs, _ transaction.TransactionSigner, _ string) (escrow.CallResult, error) {
	f.mu.Lock()
	f.lapses = append(f.lapses, args)
	err := f.nextErr
	txID := f.nextTxID
	f.mu.Unlock()
	if err != nil {
		return escrow.CallResult{}, err
	}
	return escrow.CallResult{TxID: txID}, nil
}

func (f *fakeSubmitter) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// signedReceipt returns a UsageReceipt whose Sig field is a valid
// base64-encoded 64-byte ed25519 signature. The driver only needs
// the base64 decode to succeed; the downstream contract verification
// is out of scope for unit tests.
func signedReceipt(t *testing.T, ticketID string, amountCharged uint64) *ticket.UsageReceipt {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(nil)
	sig := ed25519.Sign(priv, []byte("anything"))
	r := &ticket.UsageReceipt{
		TicketID:          ticketID,
		ActualInputCount:  10,
		ActualOutputCount: 3,
		AmountCharged:     amountCharged,
		Sig:               base64.StdEncoding.EncodeToString(sig),
	}
	r.SetBodyHashBytes(wire.BodyHashOfBody([]byte("hi")))
	return r
}

// axferInner builds a confirmed-txn inner asset-transfer for fakeConfirmer.
func axferInner(receiver types.Address, amount uint64) models.PendingTransactionResponse {
	return models.PendingTransactionResponse{
		Transaction: types.SignedTxn{
			Txn: types.Transaction{
				Type: types.AssetTransferTx,
				AssetTransferTxnFields: types.AssetTransferTxnFields{
					AssetReceiver: receiver,
					AssetAmount:   amount,
				},
			},
		},
	}
}

// Under the additive fee model the headroom estimate (maxPrice − amountCharged)
// overstates the payer refund by the protocol fee, so the driver reads the
// exact refund from the finalizing txn's inner transactions. Here the atomic
// ack (AckTxID) fired a 400_000 USDC refund to the payer; settledPayerRefund
// must return that, not the 500_000 headroom estimate.
func TestSettledPayerRefund_ReadsExactRefundFromInners(t *testing.T) {
	payer := crypto.GenerateAccount()
	operator := crypto.GenerateAccount()
	conf := &fakeConfirmer{
		confirmedRound: 42,
		inners: []models.PendingTransactionResponse{
			axferInner(operator.Address, 5_000_000), // operator payout — not the payer
			axferInner(payer.Address, 400_000),      // payer USDC refund — the answer
		},
	}
	d := newTestDriverWithConfirmer(t, NewMemoryStore(), &fakeSubmitter{}, conf)

	entry := Entry{
		TicketID:  "tkt-1",
		PayerAddr: payer.Address.String(),
		MaxPrice:  5_500_000, // base 5_000_000 grossed up by the 500_000 worst-case fee
		AckTxID:   "ACK_TXID",
		Receipt:   &ticket.UsageReceipt{AmountCharged: 5_000_000},
	}
	got := d.settledPayerRefund(context.Background(), entry)
	if got != 400_000 {
		t.Fatalf("settledPayerRefund = %d, want 400_000 (exact on-chain refund, not the %d headroom estimate)",
			got, entry.MaxPrice-entry.Receipt.AmountCharged)
	}
}

// A confirmed finalizer that fired disbursement inners but no payer USDC axfer
// means the contract skipped a zero refund — settledPayerRefund must return 0,
// not the headroom estimate.
func TestSettledPayerRefund_ZeroRefundWhenNoPayerInner(t *testing.T) {
	payer := crypto.GenerateAccount()
	operator := crypto.GenerateAccount()
	conf := &fakeConfirmer{
		confirmedRound: 42,
		inners:         []models.PendingTransactionResponse{axferInner(operator.Address, 1_000_000)},
	}
	d := newTestDriverWithConfirmer(t, NewMemoryStore(), &fakeSubmitter{}, conf)
	entry := Entry{
		TicketID:  "tkt-2",
		PayerAddr: payer.Address.String(),
		MaxPrice:  1_100_000,
		AckTxID:   "ACK_TXID",
		Receipt:   &ticket.UsageReceipt{AmountCharged: 1_000_000},
	}
	if got := d.settledPayerRefund(context.Background(), entry); got != 0 {
		t.Fatalf("settledPayerRefund = %d, want 0 (refund inner skipped on chain)", got)
	}
}

// A grant's refund never leaves the contract, so a finalizer has no transfer to
// the payer to read: the refund is what the payout and the fee left. One with
// no transfer at all may be a first half, so the estimate answers.
func TestSettledPayerRefund_Grant(t *testing.T) {
	agent, operator, treasury := crypto.GenerateAccount(), crypto.GenerateAccount(), crypto.GenerateAccount()
	opUp := models.PendingTransactionResponse{Transaction: types.SignedTxn{Txn: types.Transaction{Type: types.ApplicationCallTx}}}
	entry := Entry{
		TicketID: "tkt-grant", PayerAddr: agent.Address.String(), GrantID: 42, MaxPrice: 5_500_000,
		AckTxID: "ACK_TXID", Receipt: &ticket.UsageReceipt{AmountCharged: 4_000_000},
	}
	free := entry
	free.Receipt = &ticket.UsageReceipt{}
	cases := []struct {
		name   string
		entry  Entry
		inners []models.PendingTransactionResponse
		want   uint64
	}{
		{"payout and fee", entry, []models.PendingTransactionResponse{opUp, axferInner(operator.Address, 4_000_000), axferInner(treasury.Address, 400_000)}, 1_100_000},
		{"payout alone", entry, []models.PendingTransactionResponse{opUp, axferInner(operator.Address, 4_000_000)}, 1_500_000},
		{"first half", entry, []models.PendingTransactionResponse{opUp}, 1_500_000},
		{"nothing charged", free, []models.PendingTransactionResponse{opUp}, 5_500_000},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newTestDriverWithConfirmer(t, NewMemoryStore(), &fakeSubmitter{}, &fakeConfirmer{confirmedRound: 42, inners: tc.inners})
			if got := d.settledPayerRefund(t.Context(), tc.entry); got != tc.want {
				t.Errorf("refund = %d, want %d", got, tc.want)
			}
		})
	}
	// With the ticket's fee read off its box, the estimate is what the grant got.
	d := newTestDriver(t, NewMemoryStore(), &fakeSubmitter{})
	snap := entry
	snap.FeeBps = 1000
	if got := d.settledPayerRefund(t.Context(), snap); got != 1_100_000 {
		t.Errorf("refund by the ticket's own fee = %d, want 1100000", got)
	}
}

// Both of the driver's calls name the grant that paid: its boxes are where the
// contract returns the money, and a call without them reverts.
func TestDriver_EndingsNameTheGrant(t *testing.T) {
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	for _, status := range []Status{StatusServed, StatusPendingLapse} {
		t.Run(string(status), func(t *testing.T) {
			store, sub := NewMemoryStore(), &fakeSubmitter{nextTxID: "TX"}
			store.entries[ticketID] = &Entry{
				TicketID: ticketID, Receipt: signedReceipt(t, ticketID, 41), MaxPrice: 100,
				PayerAddr: crypto.GenerateAccount().Address.String(), GrantID: 42,
				Status: status, LapseDeadline: time.Unix(1_700_000_000, 0),
			}
			d := newTestDriverWithConfirmer(t, store, sub, &fakeConfirmer{confirmedRound: 42})
			var got uint64
			if status == StatusServed {
				d.drainReady(t.Context())
				if len(sub.calls) != 1 {
					t.Fatalf("%d settles, want 1", len(sub.calls))
				}
				got = sub.calls[0].GrantID
			} else {
				d.drainLapseReady(t.Context())
				if len(sub.lapses) != 1 {
					t.Fatalf("%d lapses, want 1", len(sub.lapses))
				}
				got = sub.lapses[0].GrantID
			}
			if got != 42 {
				t.Errorf("the call names grant %d, want 42", got)
			}
		})
	}
}

// A payout the contract forfeited to the treasury settles like any other, so
// the WARN is the operator's only signal. The note is the match key: a
// treasury leg without it (the protocol fee) must not warn.
func TestSettledPayerRefund_WarnsOnForfeitedPayout(t *testing.T) {
	payer := crypto.GenerateAccount()
	treasury := crypto.GenerateAccount()
	forfeit := axferInner(treasury.Address, 950_000)
	forfeit.Transaction.Txn.Note = []byte(forfeitedPayoutNote)
	// A forfeited payer refund is the payer's loss, not the operator's: no WARN.
	payerForfeit := axferInner(treasury.Address, 1_000)
	payerForfeit.Transaction.Txn.Note = []byte("undeliverable payer refund")
	conf := &fakeConfirmer{
		confirmedRound: 42,
		inners: []models.PendingTransactionResponse{
			axferInner(payer.Address, 55_000),
			forfeit,
			axferInner(treasury.Address, 95_000), // protocol fee
			payerForfeit,
		},
	}
	d := newTestDriverWithConfirmer(t, NewMemoryStore(), &fakeSubmitter{}, conf)
	var buf bytes.Buffer
	d.cfg.Log = slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	entry := Entry{TicketID: "tkt-forfeit", PayerAddr: payer.Address.String(), AckTxID: "ACK_TXID"}
	if got := d.settledPayerRefund(context.Background(), entry); got != 55_000 {
		t.Fatalf("settledPayerRefund = %d, want 55_000", got)
	}
	out := buf.String()
	if strings.Count(out, "operator payout forfeited") != 1 {
		t.Fatalf("want exactly one forfeit WARN, got:\n%s", out)
	}
	for _, want := range []string{"ticket_id=tkt-forfeit", "txid=ACK_TXID", "amount_micro_usdc=950000"} {
		if !strings.Contains(out, want) {
			t.Errorf("WARN missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, payer.Address.String()) {
		t.Errorf("WARN must not carry the payer address:\n%s", out)
	}

	buf.Reset()
	granted := entry
	granted.GrantID, granted.MaxPrice = 42, 2_000_000
	d.settledPayerRefund(t.Context(), granted)
	if got := strings.Count(buf.String(), "operator payout forfeited"); got != 1 {
		t.Errorf("a grant's ticket: %d forfeit WARNs, want 1", got)
	}

	buf.Reset()
	conf.inners = []models.PendingTransactionResponse{axferInner(payer.Address, 55_000), axferInner(treasury.Address, 95_000)}
	d.settledPayerRefund(context.Background(), entry)
	if buf.Len() != 0 {
		t.Fatalf("no forfeit, want no WARN, got:\n%s", buf.String())
	}
}

// With no recorded finalizer txids and no fresh txid, the chain read can't run
// and settledPayerRefund falls back to the headroom estimate.
func TestSettledPayerRefund_FallsBackToEstimate(t *testing.T) {
	d := newTestDriver(t, NewMemoryStore(), &fakeSubmitter{})
	entry := Entry{
		TicketID: "tkt-3",
		MaxPrice: 500_000,
		Receipt:  &ticket.UsageReceipt{AmountCharged: 200_000},
	}
	if got := d.settledPayerRefund(context.Background(), entry); got != 300_000 {
		t.Fatalf("settledPayerRefund = %d, want 300_000 (no snapshot → upper-bound fallback)", got)
	}
}

func TestSettledPayerRefund_FallbackUsesOpenTimeSnapshot(t *testing.T) {
	d := newTestDriver(t, NewMemoryStore(), &fakeSubmitter{})
	// No finalizer txids, so settledPayerRefund hits payerRefundFor — which is
	// now authoritative from the open-time fee snapshot, not the upper bound.

	// Full charge: maxPrice grossed to base + worst-case fee (1_100_000),
	// base 1_000_000, feeBps=1000, no discount → netFee 100_000 → refund 0
	// (the old upper bound would have over-reported 100_000).
	full := Entry{
		TicketID:    "tkt-snap-full",
		MaxPrice:    1_100_000,
		Receipt:     &ticket.UsageReceipt{AmountCharged: 1_000_000},
		FeeBps:      1000,
		DiscountBps: 0,
	}
	if got := d.settledPayerRefund(context.Background(), full); got != 0 {
		t.Fatalf("settledPayerRefund = %d, want 0 (maxPrice − base − netFee)", got)
	}

	// Headroom + HAY discount: base 100_000 of a 1_000_000 ceiling, feeBps=1000,
	// discount 8000 → grossFee 10_000, netFee 2_000 → refund 898_000 (the old
	// upper bound would have over-reported 900_000 by netFee).
	discounted := Entry{
		TicketID:    "tkt-snap-disc",
		MaxPrice:    1_000_000,
		Receipt:     &ticket.UsageReceipt{AmountCharged: 100_000},
		FeeBps:      1000,
		DiscountBps: 8000,
	}
	if got := d.settledPayerRefund(context.Background(), discounted); got != 898_000 {
		t.Fatalf("settledPayerRefund = %d, want 898_000 (refund net of the discounted fee)", got)
	}
}

// TestDriver_PreflightSnapshot_DrivesAuthoritativeRefund: the open-time fee
// snapshot is captured from the driver's own pre-flight box read (not a
// serve-path read), stamped onto the in-memory entry, and drives the
// authoritative refund fallback. Here the confirmer reports the settle txn
// confirmed but with no payer axfer inner, so payerRefundFromInners can't
// answer and settledPayerRefund must fall to payerRefundFor — which, thanks to
// the captured snapshot, returns maxPrice − amountCharged − netFee, not the
// bare upper bound.
func TestDriver_PreflightSnapshot_DrivesAuthoritativeRefund(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
	// Live (open) box on the pre-flight read, carrying the snapshot.
	sr := &fakeStateReader{rec: &escrow.TicketRecord{
		Status:      escrow.StatusOpen,
		FeeBps:      1000,
		DiscountBps: 8000,
	}}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 100_000)
	_ = store.MarkServed(ctx, Entry{
		TicketID:  ticketID,
		Receipt:   rec,
		MaxPrice:  1_000_000,
		PayerAddr: "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		ExpiresAt: time.Now().Add(time.Minute),
	})

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Fatalf("submitter called %d times, want 1 (standalone settle on a live box)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Fatalf("status = %q, want settled", got.Status)
	}
	// feeBps=1000, discount=8000, base=100_000 → grossFee 10_000, netFee 2_000
	// → refund 898_000. The pre-snapshot upper bound would have been 900_000.
	if got.PayerRefund != 898_000 {
		t.Errorf("payer_refund = %d, want 898_000 (snapshot-authoritative; upper bound would be 900_000)", got.PayerRefund)
	}
}

func newTestDriver(t *testing.T, store Store, sub Submitter) *Driver {
	t.Helper()
	return newTestDriverWithConfirmer(t, store, sub, &fakeConfirmer{confirmedRound: 42})
}

func newTestDriverWithConfirmer(t *testing.T, store Store, sub Submitter, conf Confirmer) *Driver {
	t.Helper()
	drv, err := NewDriver(DriverConfig{
		Log:               slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:             store,
		Escrow:            sub,
		Confirmer:         conf,
		Signer:            transaction.EmptyTransactionSigner{},
		SignerAddr:        "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr: "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:        7,
		NodeID:            1,
		PollInterval:      10 * time.Millisecond,
		MaxAttempts:       3,
		// Tiny delay keeps MaxAttempts-style back-to-back-tick tests
		// working: each tickOnce reads a fresh time.Now(), and
		// function-call overhead alone advances past 1ns. Production
		// callers leave RetryDelay zero to pick up the 30s default.
		RetryDelay: time.Nanosecond,
		// Short confirmation timings so confirmation-path tests run
		// in milliseconds rather than the 30s production default.
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drv
}

func TestDriver_HappyPath_MarksSettled(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
	ctx := context.Background()

	// 16 raw bytes → base64.
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriver(t, store, sub)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Fatalf("submitter called %d times, want 1", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled", got.Status)
	}
	if got.SettleTxID != "SETTLETX01" {
		t.Errorf("settle txid = %q, want SETTLETX01", got.SettleTxID)
	}
}

func TestDriver_DrainReady_TerminatesOnPersistentFailure(t *testing.T) {
	// Regression: before the NotBefore gate, drainReady would re-claim
	// the same MarkFailedRetry'd entry in the same pass and burn the
	// full MaxAttempts budget in one tight loop (and with
	// MaxAttempts=0, loop forever). With the gate in place, a single
	// drain pass makes exactly one submission attempt per entry.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: errors.New("algod unreachable")}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	// Real 30s RetryDelay + frozen clock so the gate actually holds
	// across the drain pass (not just the nanosecond test trick).
	now := time.Unix(1_700_000_000, 0)
	drv, err := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   sub,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		Signer:                   transaction.EmptyTransactionSigner{},
		SignerAddr:               "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr:        "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             time.Hour,
		MaxAttempts:              5,
		RetryDelay:               30 * time.Second,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
		Now:                      func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}

	drv.drainReady(ctx)

	if sub.callCount() != 1 {
		t.Errorf("drainReady made %d submissions in one pass with a persistently-failing entry, want 1 (gate should prevent re-claim)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (retry flips back)", got.Status)
	}
	if !got.NotBefore.Equal(now.Add(30 * time.Second)) {
		t.Errorf("NotBefore = %v, want %v", got.NotBefore, now.Add(30*time.Second))
	}
}

func TestDriver_TransientFailure_Retries(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: errors.New("algod unreachable")}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriver(t, store, sub)
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (retry flips back)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded")
	}
	if got.Attempts != 1 {
		t.Errorf("attempts = %d, want 1", got.Attempts)
	}
}

func TestDriver_MaxAttempts_Terminal(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: errors.New("persistent")}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriver(t, store, sub)
	// MaxAttempts=3 → ticks 1..3 retry, tick 4 marks failed (attempt
	// counter was already bumped in the 3rd ClaimNextDue — that's the
	// >=MaxAttempts check).
	drv.tickOnce(ctx)
	drv.tickOnce(ctx)
	drv.tickOnce(ctx)
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed after max attempts", got.Status)
	}
}

// TestDriver_TicketNotFound_TerminalImmediately: when the contract
// reverts with the ticket-not-found assertion the box doesn't exist
// on-chain, which means the payer's open() never confirmed. Retrying
// can't help — the driver must mark the entry terminally `failed` on
// the first attempt and treats it as settled (not failed) — in the
// consensus-verified-operator design (see SPEC.md "Operator authentication") "ticket
// not found" post-submit dominantly means the proxy already finalized
// via atomic settle, deleting the box. Marking settled keeps the
// ledger consistent with on-chain state. The legacy "open never
// confirmed" interpretation is rare under the new flow (open() is
// operator-signed; only an operator-side balance shift between
// admission and confirmation can drop it).
//
// The escrow client wraps algod's "logic eval error pc=NNN" string
// against escrow.ErrTicketNotFound via %w; this test uses the same
// sentinel directly so it exercises isTerminalSettleError's
// errors.Is path without standing up an algod fake.
func TestDriver_TicketNotFound_TerminalImmediately(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: fmt.Errorf("escrow: submit settle pc=1907: %w", escrow.ErrTicketNotFound)}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	const eagerTxID = "ATOMICGROUPGTXN0TXIDEXAMPLE0000000000000000000000000"
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100, SettleTxID: eagerTxID})

	drv := newTestDriver(t, store, sub)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Errorf("submitter called %d times, want 1 (no retry on terminal error)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (proxy atomic-finalized; box gone)", got.Status)
	}
	// PayerRefund = MaxPrice - AmountCharged = 100 - 10 = 90.
	if got.PayerRefund != 90 {
		t.Errorf("payer refund = %d, want 90 (MaxPrice - AmountCharged)", got.PayerRefund)
	}
	// OperatorAddr is stamped from cfg.OperatorOwnerAddr even when
	// the externally-finalized path skips our own submit. Reconciliation
	// queries that JOIN on operator_addr depend on this not being blank.
	if got.OperatorAddr == "" {
		t.Errorf("operator_addr empty after externally-finalized markSettled")
	}
	// SettleTxID is preserved from MarkServed — the node composed
	// the atomic settle group's gtxn[0] (operator's settle) and
	// stamped its txid eagerly so reconciliation has an on-chain
	// reference even though the proxy submitted the actual finalize.
	if got.SettleTxID != eagerTxID {
		t.Errorf("settle_tx_id = %q, want %q (preserved from eager stamp at MarkServed)", got.SettleTxID, eagerTxID)
	}
}

// TestDriver_SettleAfterRefundDeadline_TerminalImmediately: when the
// contract reverts because the settle window has already closed (the
// refund deadline has passed), the driver must mark the entry
// terminally `failed` on the first attempt. Retrying can't reopen
// the window — the box now belongs to refundInactive (or, for an
// already-pending operator claim, settleLapsed via pending_lapse).
// Same fail-fast contract as TestDriver_TicketNotFound_TerminalImmediately,
// just with a different sentinel.
func TestDriver_SettleAfterRefundDeadline_TerminalImmediately(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: fmt.Errorf("escrow: submit settle pc=1713: %w", escrow.ErrSettleAfterRefundDeadline)}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriver(t, store, sub)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Errorf("submitter called %d times, want 1 (no retry on terminal deadline error)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed (terminal on 'settle after refund deadline')", got.Status)
	}
	if got.Attempts != 1 {
		t.Errorf("attempts = %d, want 1 (single attempt, not the full budget)", got.Attempts)
	}
}

func TestDriver_NilReceipt_MarksFailed(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{}
	ctx := context.Background()

	// Hand-insert a broken entry with a nil receipt. MarkServed
	// itself doesn't guard against nil Receipt today — the driver's
	// submitAndRecord catches it.
	store.mu.Lock()
	store.entries["broken"] = &Entry{
		TicketID: "broken",
		Receipt:  nil,
		Status:   StatusServed,
	}
	store.mu.Unlock()

	drv := newTestDriver(t, store, sub)
	drv.tickOnce(ctx)

	if sub.callCount() != 0 {
		t.Errorf("submitter called on nil-receipt entry: %d", sub.callCount())
	}
	got, _ := store.Get(ctx, "broken")
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed", got.Status)
	}
}

func TestDriver_StopTerminates(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "X"}
	drv := newTestDriver(t, store, sub)

	ctx, cancel := context.WithCancel(context.Background())
	drv.Start(ctx)

	// Small sleep so the ticker at least runs one empty tick.
	time.Sleep(25 * time.Millisecond)
	cancel()

	done := make(chan struct{})
	go func() { drv.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("driver.Stop did not return within 500ms")
	}
}

// TestDriver_StopBeforeStart_ReturnsImmediately pins the guard that lets
// main.go's deferred teardown run on every exit path. Stop waits on a
// channel only run() closes, so without the started flag a Stop on a
// constructed-but-never-Started driver blocks forever — and main.go has
// exactly such a path: a Recover failure returns between NewDriver and
// Start, then runs the teardown block on the way out.
func TestDriver_StopBeforeStart_ReturnsImmediately(t *testing.T) {
	drv := newTestDriver(t, NewMemoryStore(), &fakeSubmitter{nextTxID: "X"})

	done := make(chan struct{})
	go func() { drv.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("driver.Stop blocked on a never-Started driver — main.go's deferred teardown would hang the process")
	}
}

// blockingStore parks the driver's run loop inside ClaimNextDue until the
// test releases it, and counts how many distinct goroutines got there. That
// makes the number of live run loops directly observable, which is what the
// two tests below need: goroutine-count sampling is noisy (other tests'
// goroutines wind down concurrently) and asserting "Stop returned" proves
// nothing, since <-done unblocks as soon as ANY run loop closes it.
type blockingStore struct {
	Store
	release chan struct{}

	mu      sync.Mutex
	entered int
	first   chan struct{}
	once    sync.Once
}

func newBlockingStore() *blockingStore {
	return &blockingStore{
		Store:   NewMemoryStore(),
		release: make(chan struct{}),
		first:   make(chan struct{}),
	}
}

func (s *blockingStore) ClaimNextDue(context.Context, time.Time) (Entry, error) {
	s.mu.Lock()
	s.entered++
	s.mu.Unlock()
	s.once.Do(func() { close(s.first) })
	<-s.release
	return Entry{}, ErrNoneDue
}

func (s *blockingStore) enteredCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.entered
}

// TestDriver_Start_Idempotent proves the CAS in Start doesn't leave a
// second run goroutine behind that nothing waits on. It asserts on the
// number of run loops that reach the store, NOT merely that Stop returns:
// with two run loops Stop still returns promptly (the first close unblocks
// it), and the duplicate shows up only later — if at all — as an
// unattributed "close of closed channel" panic from the second loop's
// deferred close(done).
func TestDriver_Start_Idempotent(t *testing.T) {
	store := newBlockingStore()
	drv := newTestDriver(t, store, &fakeSubmitter{nextTxID: "X"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	drv.Start(ctx)
	drv.Start(ctx)

	// Wait for a run loop to park in the store, then give any second one
	// several 10ms ticker periods to arrive behind it.
	<-store.first
	time.Sleep(150 * time.Millisecond)
	if n := store.enteredCount(); n != 1 {
		t.Fatalf("%d run loops reached the store, want 1 — the second Start spawned another", n)
	}

	cancel()
	close(store.release)
	done := make(chan struct{})
	go func() { drv.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("driver.Stop did not return after a double Start")
	}
}

// TestDriver_StopWaitsForRunLoop pins the half of Stop's contract the
// started guard could silently break: Stop must block until the run
// goroutine has actually exited. main.go depends on this — the deferred
// teardown calls Stop specifically so the settle loop is out of the store
// before settlementStore.Close() runs. A guard bug that makes Stop return
// early still passes every "Stop returns fast" assertion.
func TestDriver_StopWaitsForRunLoop(t *testing.T) {
	store := newBlockingStore()
	drv := newTestDriver(t, store, &fakeSubmitter{nextTxID: "X"})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	drv.Start(ctx)

	<-store.first // the run loop is now parked inside a store call
	cancel()

	returned := make(chan struct{})
	go func() { drv.Stop(); close(returned) }()

	select {
	case <-returned:
		t.Fatal("Stop returned while the run loop was still inside a store call — main.go would Close() the DB out from under it")
	case <-time.After(100 * time.Millisecond):
	}

	close(store.release)
	select {
	case <-returned:
	case <-time.After(2 * time.Second):
		t.Fatal("Stop did not return after the run loop was released")
	}
}

// newNudgeTestDriver is like newTestDriver but forces PollInterval
// to an hour so the ticker effectively can't fire during a test —
// any submission proves Nudge (not the ticker) drove it.
func newNudgeTestDriver(t *testing.T, store Store, sub Submitter) *Driver {
	t.Helper()
	drv, err := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   sub,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		Signer:                   transaction.EmptyTransactionSigner{},
		SignerAddr:               "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr:        "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             time.Hour,
		MaxAttempts:              3,
		RetryDelay:               time.Nanosecond,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drv
}

func TestDriver_Nudge_FiresImmediately(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "NUDGETX01", notify: make(chan struct{}, 4)}

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 7)
	if err := store.MarkServed(context.Background(), Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100}); err != nil {
		t.Fatal(err)
	}

	drv := newNudgeTestDriver(t, store, sub)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		drv.Stop()
	}()
	drv.Start(ctx)

	drv.Nudge()

	select {
	case <-sub.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("nudge did not trigger submission within 500ms (ticker is 1h, so only Nudge should have fired it)")
	}
	if sub.callCount() != 1 {
		t.Errorf("submitter called %d times, want 1", sub.callCount())
	}
}

func TestDriver_Nudge_DrainsBurst(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "BURSTX", notify: make(chan struct{}, 8)}
	ctx := context.Background()

	// Seed three entries before starting — mimics three receipts
	// landing together.
	for i := 0; i < 3; i++ {
		ticketID := base64.StdEncoding.EncodeToString([]byte{byte(i), 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
		rec := signedReceipt(t, ticketID, uint64(10+i))
		if err := store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100}); err != nil {
			t.Fatal(err)
		}
	}

	drv := newNudgeTestDriver(t, store, sub)
	runCtx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		drv.Stop()
	}()
	drv.Start(runCtx)

	drv.Nudge()

	deadline := time.After(500 * time.Millisecond)
	for i := 0; i < 3; i++ {
		select {
		case <-sub.notify:
		case <-deadline:
			t.Fatalf("only %d of 3 entries drained within 500ms (call count: %d)", i, sub.callCount())
		}
	}
	if sub.callCount() != 3 {
		t.Errorf("submitter called %d times, want 3", sub.callCount())
	}
}

func TestDriver_Nudge_CollapsesDuplicates(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "X", notify: make(chan struct{}, 4)}

	drv := newNudgeTestDriver(t, store, sub)
	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		drv.Stop()
	}()
	drv.Start(ctx)

	// No entries in the store. Spam Nudge — drain should return on
	// ErrNoneDue without panicking or tight-looping. A second Nudge
	// while one is already queued should collapse (non-blocking send).
	for i := 0; i < 10; i++ {
		drv.Nudge()
	}

	// Give the loop time to process any queued nudge.
	time.Sleep(50 * time.Millisecond)
	if sub.callCount() != 0 {
		t.Errorf("submitter called %d times with empty store, want 0", sub.callCount())
	}

	// After the drain path emptied (nothing to do), a fresh
	// MarkServed + Nudge should still fire.
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 5)
	if err := store.MarkServed(context.Background(), Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100}); err != nil {
		t.Fatal(err)
	}
	drv.Nudge()

	select {
	case <-sub.notify:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("post-spam Nudge did not drive submission — drain loop may be wedged")
	}
}

func TestDriver_ConfirmationTimeout_Retries(t *testing.T) {
	// Submitter accepts the txn; confirmer never confirms. The entry
	// must flip back to served (MarkFailedRetry) rather than locking in
	// a lie as settled.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "PENDINGTX01"}
	// pendingForFirst=1000 effectively means "never confirms within
	// the test's ConfirmationTimeout". The 100ms timeout keeps this
	// bounded.
	conf := &fakeConfirmer{pendingForFirst: 1000}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Errorf("submitter called %d, want 1", sub.callCount())
	}
	if conf.callCount() == 0 {
		t.Error("confirmer never polled")
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (confirmation timeout should retry)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded on confirmation timeout")
	}
	// SettleTxID stays recorded so the crash-recovery path can
	// reconcile a resubmit against the on-chain state.
	if got.SettleTxID != "PENDINGTX01" {
		t.Errorf("settle txid = %q, want PENDINGTX01 (retry should retain the recorded txid)", got.SettleTxID)
	}
}

func TestDriver_ConfirmerError_Retries(t *testing.T) {
	// Confirmer returns an error (e.g. algod 5xx or network blip).
	// Same outcome as timeout: retry via MarkFailedRetry.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "ERRTX01"}
	conf := &fakeConfirmer{nextErr: errors.New("algod 502")}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (confirmer error should retry)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded on confirmer error")
	}
}

func TestDriver_ConfirmationDelayed_EventuallySettles(t *testing.T) {
	// Confirmer returns pending for the first 3 polls then confirms.
	// Simulates the common case where the txn admits and confirms one
	// or two rounds later. With 5ms poll interval, three pending polls
	// land well inside the 100ms timeout.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "DELAYED01"}
	conf := &fakeConfirmer{pendingForFirst: 3, confirmedRound: 99}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 42)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100})

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled after delayed confirmation", got.Status)
	}
	if conf.callCount() < 4 {
		t.Errorf("confirmer called %d, want >= 4 (3 pending polls + 1 confirm)", conf.callCount())
	}
}

func TestDriver_Recover_ConfirmedEntry_MarksSettled(t *testing.T) {
	// Simulates a process restart: the store has a settling entry with
	// a recorded txid. The confirmer says that txid confirmed on a
	// past round. Recover should flip the entry to settled without
	// resubmitting.
	store := NewMemoryStore()
	sub := &fakeSubmitter{} // MUST NOT be called — recovery skips ComposeSettle
	conf := &fakeConfirmer{confirmedRound: 12345}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	// Plant a settling entry with a recorded txid as if the prior
	// process crashed between MarkSettling and MarkSettled.
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:   ticketID,
		Receipt:    rec,
		MaxPrice:   100,
		Status:     StatusSettling,
		SettleTxID: "PRIORTX",
	}
	store.mu.Unlock()

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	if err := drv.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	if sub.callCount() != 0 {
		t.Errorf("recover resubmitted a confirmed txn: %d calls", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled after recovery found confirmation", got.Status)
	}
}

func TestDriver_Recover_UnconfirmedEntry_FlipsToServed(t *testing.T) {
	// Prior-process crashed, and the recorded txid never confirmed
	// (either evicted or the prior process submitted but algod lost
	// it). Recovery should flip back to served so drainReady
	// resubmits.
	store := NewMemoryStore()
	sub := &fakeSubmitter{}
	conf := &fakeConfirmer{} // confirmedRound=0 by default → not confirmed
	conf.pendingForFirst = 1 // one "pending" response then done
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:   ticketID,
		Receipt:    rec,
		MaxPrice:   100,
		Status:     StatusSettling,
		SettleTxID: "ORPHAN",
	}
	store.mu.Unlock()

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	if err := drv.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served (recovery flips unconfirmed back for retry)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded on recovery retry flip")
	}
}

func TestDriver_Recover_NoTxID_FlipsToServed(t *testing.T) {
	// Defensive: a settling entry with SettleTxID="" shouldn't exist
	// (MarkSettling is the only path in), but if a future store impl
	// lets it happen, recover mustn't wedge — flip back to served.
	store := NewMemoryStore()
	sub := &fakeSubmitter{}
	conf := &fakeConfirmer{confirmedRound: 1}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 10)
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID: ticketID,
		Receipt:  rec,
		MaxPrice: 100,
		Status:   StatusSettling,
		// SettleTxID intentionally empty
	}
	store.mu.Unlock()

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	if err := drv.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	if conf.callCount() != 0 {
		t.Errorf("recover polled confirmer for entry with no txid: %d", conf.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusServed {
		t.Errorf("status = %q, want served", got.Status)
	}
}

// fakeBoxChecker stubs the BoxChecker interface for driver tests.
type fakeBoxChecker struct {
	mu     sync.Mutex
	exists bool
	err    error
}

func (f *fakeBoxChecker) TicketBoxExists(_ context.Context, _ []byte) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exists, f.err
}

func newTestDriverWithBox(t *testing.T, store Store, sub Submitter, box BoxChecker) *Driver {
	t.Helper()
	drv, err := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   sub,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		BoxChecker:               box,
		Signer:                   transaction.EmptyTransactionSigner{},
		SignerAddr:               "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr:        "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             10 * time.Millisecond,
		MaxAttempts:              3,
		RetryDelay:               time.Nanosecond,
		LapseGraceSeconds:        time.Minute,
		MaxLapseAttempts:         3,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drv
}

func TestDriver_BoxGone_MarksSettled(t *testing.T) {
	// When BoxChecker reports the box is gone the ticket was finalized
	// (operator was the second co-signer). Entry should be settled directly.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
	box := &fakeBoxChecker{exists: false}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
		ExpiresAt: time.Now().Add(time.Minute)})

	drv := newTestDriverWithBox(t, store, sub, box)
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (box gone → operator was second caller)", got.Status)
	}
}

func TestDriver_BoxExists_TransitionsToPendingLapse(t *testing.T) {
	// When BoxChecker reports the box still exists the operator was the
	// first co-signer. Entry should move to pending_lapse, not settled.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
	box := &fakeBoxChecker{exists: true}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	expiresAt := time.Unix(1_700_000_000, 0)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
		ExpiresAt: expiresAt})

	drv := newTestDriverWithBox(t, store, sub, box)
	drv.cfg.LapseGraceSeconds = time.Minute
	drv.tickOnce(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse (box exists → operator was first caller)", got.Status)
	}
	wantDeadline := expiresAt.Add(time.Minute)
	if !got.LapseDeadline.Equal(wantDeadline) {
		t.Errorf("lapse_deadline = %v, want %v", got.LapseDeadline, wantDeadline)
	}
}

func TestDriver_LapsePath_HappyPath(t *testing.T) {
	// Full lapse path: entry in pending_lapse, deadline in the past,
	// drainLapseReady fires settleLapsed, confirms, marks settled.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "LAPSETX01"}
	ctx := context.Background()

	// A decodable payer with a real refund inner on the confirmed lapse txn.
	// This branch is the only settling site that passes the FRESH txid to
	// settledPayerRefund, so it is the only one whose refund can come from the
	// authoritative on-chain read rather than the fee-snapshot fallback — and
	// 777 is reachable by no other path, so the assertion below fails for a
	// literal, for MaxPrice, and for the fallback.
	payer := crypto.GenerateAccount()
	operator := crypto.GenerateAccount()
	conf := &fakeConfirmer{
		confirmedRound: 42,
		inners: []models.PendingTransactionResponse{
			axferInner(operator.Address, 41), // operator payout — not the payer
			axferInner(payer.Address, 777),   // payer USDC refund — the answer
		},
	}

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	pastDeadline := time.Unix(1_700_000_000, 0) // always in the past
	// Plant a pending_lapse entry directly.
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       rec,
		MaxPrice:      100,
		PayerAddr:     payer.Address.String(),
		Status:        StatusPendingLapse,
		LapseDeadline: pastDeadline,
	}
	store.mu.Unlock()

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	drv.drainLapseReady(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q after lapse drain, want settled", got.Status)
	}
	if got.LapseTxID != "LAPSETX01" {
		t.Errorf("lapse_tx_id = %q, want LAPSETX01", got.LapseTxID)
	}
	if got.PayerRefund != 777 {
		t.Errorf("PayerRefund = %d, want 777 read off the confirmed lapse txn's inners", got.PayerRefund)
	}
}

// algodRejectingSubmit serves suggested-params and app 1234 running program,
// and answers the submit with algod's real logic-eval-error shape for the
// given PC.
func algodRejectingSubmit(t *testing.T, program []byte, pc uint64) protoalgod.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v2/applications/1234"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"id":1234,"params":{"creator":"","approval-program":%q,"clear-state-program":""}}`,
				base64.StdEncoding.EncodeToString(program))
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v2/transactions/params"):
			w.Header().Set("Content-Type", "application/json")
			gh := base64.StdEncoding.EncodeToString(make([]byte, 32))
			_, _ = io.WriteString(w, `{"consensus-version":"v30","fee":1000,"genesis-id":"dev-v1","genesis-hash":"`+gh+`","last-round":100,"min-fee":1000}`)
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v2/transactions"):
			_, _ = io.Copy(io.Discard, r.Body)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = fmt.Fprintf(w, `{"message":"TransactionPool.Remember: logic eval error: assert failed pc=%d. Details: pc=%d"}`, pc, pc)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := protoalgod.NewClient(srv.URL, "test-token")
	if err != nil {
		t.Fatalf("algod.NewClient: %v", err)
	}
	return c
}

// TestDriver_LapsePath_RealClientRevertReachesTheSwitch is the one lapse test
// that does not build its own input. Every other one hands handleLapseError a
// hand-built *escrow.ApprovalError, which makes the fixture the thing under
// test: the whole `errors.Is` switch — and isTerminalSettleError with it — rests
// on enrichSubmitError attaching the sentinel, and no amount of fixture-driven
// testing here can notice if it stops. Delete that one line in proto and all
// four branches miss at once while this package stays green.
//
// So: a real *escrow.Client over an algod that reverts at a real PC, driven
// through the real claim path, asserting the entry landed in the too-early
// retry rather than the transient tail.
func TestDriver_LapsePath_RealClientRevertReachesTheSwitch(t *testing.T) {
	spec, err := escrow.GetSpec()
	if err != nil {
		t.Fatal(err)
	}
	var pc uint64
	for probe := uint64(0); probe < 200_000 && pc == 0; probe++ {
		if msg, ok := spec.ApprovalErrorMessage(spec.ApprovalProgram, probe); ok && msg == escrow.AssertTooEarlyToLapseSettle {
			pc = probe
		}
	}
	if pc == 0 {
		t.Fatalf("no PC maps to %q in the embedded ARC-56", escrow.AssertTooEarlyToLapseSettle)
	}

	// Real, decodable accounts: ComposeSettleLapsed validates the owner and
	// payer addresses before it ever reaches algod.
	owner := crypto.GenerateAccount()
	payer := crypto.GenerateAccount()
	signer := crypto.GenerateAccount()
	treasury := crypto.GenerateAccount()

	client, err := escrow.NewClient(1234, algodRejectingSubmit(t, spec.ApprovalProgram, pc))
	if err != nil {
		t.Fatalf("escrow.NewClient: %v", err)
	}
	client.UsdcAssetID = 31566704
	client.Treasury = treasury.Address.String()

	store := NewMemoryStore()
	ctx := context.Background()
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       signedReceipt(t, ticketID, 41),
		MaxPrice:      100,
		PayerAddr:     payer.Address.String(),
		Status:        StatusPendingLapse,
		LapseDeadline: time.Unix(1_700_000_000, 0),
	}
	store.mu.Unlock()

	drv, err := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   client,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		Signer:                   transaction.BasicAccountTransactionSigner{Account: signer},
		SignerAddr:               signer.Address.String(),
		OperatorOwnerAddr:        owner.Address.String(),
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             10 * time.Millisecond,
		MaxAttempts:              3,
		RetryDelay:               time.Nanosecond,
		LapseGraceSeconds:        time.Minute,
		MaxLapseAttempts:         3,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	drv.drainLapseReady(ctx)

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Fatalf("status = %q (last error: %v), want pending_lapse — the too-early sentinel must route to the timing retry", got.Status, got.LastError)
	}
	// The distinguishing observable: only handleLapseTooEarly hands the attempt
	// back and bumps this counter. The transient tail would have spent it.
	if got.LapseTooEarlyAttempts != 1 {
		t.Errorf("LapseTooEarlyAttempts = %d, want 1 — the revert fell through to the transient retry",
			got.LapseTooEarlyAttempts)
	}
}

// lapseRevertMessages pairs each lapse sentinel with the assert message the
// escrow client resolves alongside it. Spelled out rather than derived from
// the sentinel's own text: a fixture that computes its input from the value
// under test agrees with it by construction.
var lapseRevertMessages = map[error]string{
	escrow.ErrTicketNotFound:             escrow.AssertTicketNotFound,
	escrow.ErrOnlyOperatorClaimsCanLapse: escrow.AssertOnlyOperatorClaimsCanLapse,
	escrow.ErrTicketNotPendingSettle:     escrow.AssertTicketNotPendingSettle,
	escrow.ErrTooEarlyToLapseSettle:      escrow.AssertTooEarlyToLapseSettle,
}

// lapseRevert builds the error ComposeSettleLapsed actually returns: the
// *escrow.ApprovalError the client produces after resolving algod's
// "assert failed pc=NNN" in the app's own program. It must stay the real
// type, not a hand-wrapped stand-in that merely satisfies errors.Is — the
// driver also reads Message, and a stand-in leaves every Message-dependent
// branch exercised by nothing.
func lapseRevert(sentinel error) error {
	msg, ok := lapseRevertMessages[sentinel]
	if !ok {
		panic("lapseRevert: no assert message registered for " + sentinel.Error())
	}
	return &escrow.ApprovalError{Method: "settleLapsed", PC: 1234, Message: msg, Err: sentinel}
}

func TestDriver_LapsePath_AlreadyResolved(t *testing.T) {
	// When settleLapsed reverts ticket-not-found the proxy already
	// finalized the ticket. Driver should treat this as success.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: lapseRevert(escrow.ErrTicketNotFound)}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	pastDeadline := time.Unix(1_700_000_000, 0)
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       rec,
		MaxPrice:      100,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		Status:        StatusPendingLapse,
		LapseDeadline: pastDeadline,
	}
	store.mu.Unlock()

	drv := newTestDriverWithBox(t, store, sub, nil)
	drv.drainLapseReady(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (ticket not found = proxy already resolved)", got.Status)
	}
	// The refund the terminal transition records, not just the status. This is
	// the branch that exercises settledPayerRefund hardest — no fresh txid, so
	// it walks AckTxID/SettleTxID/LapseTxID for the finalizing txn's inner
	// transfer and only then falls back to the fee-snapshot computation — and
	// it is the most common benign lapse outcome. Without this the whole call
	// can be replaced by a literal 0 and the operator's ledger reports a zero
	// refund for every ticket the payer settled first, with nothing red.
	// MaxPrice 100 - AmountCharged 41 - netFee 0 (no fee snapshot) = 59.
	if got.PayerRefund != 59 {
		t.Errorf("PayerRefund = %d, want 59 (max_price 100 - charged 41)", got.PayerRefund)
	}
}

func TestDriver_LapsePath_TooEarly_Retries(t *testing.T) {
	// "too early to lapse settle" triggers a retry, not terminal failure.
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: lapseRevert(escrow.ErrTooEarlyToLapseSettle)}
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       rec,
		MaxPrice:      100,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		Status:        StatusPendingLapse,
		LapseDeadline: now,
	}
	store.mu.Unlock()

	drv, _ := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   sub,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		Signer:                   transaction.EmptyTransactionSigner{},
		SignerAddr:               "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr:        "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             time.Hour,
		MaxAttempts:              3,
		MaxLapseAttempts:         3,
		RetryDelay:               time.Nanosecond,
		LapseGraceSeconds:        time.Minute,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
		Now:                      func() time.Time { return now },
	})

	drv.drainLapseReady(ctx)

	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse (too early → retry)", got.Status)
	}
	if got.LapseNotBefore.IsZero() {
		t.Error("LapseNotBefore not set after too-early retry")
	}
	if got.LapseAttempts != 0 {
		t.Errorf("LapseAttempts = %d, want 0; too-early timing must not consume the failure budget", got.LapseAttempts)
	}
	if got.LapseTooEarlyAttempts != 1 {
		t.Errorf("LapseTooEarlyAttempts = %d, want 1", got.LapseTooEarlyAttempts)
	}
}

// A too-early revert must reschedule onto the deadline the CHAIN reports, not
// re-guess the local estimate. Without this the retry can never converge:
// LapseDeadline is already in the past at claim time, so the floor collapses to
// now+buffer and the entry re-submits every RetryDelay forever.
func TestDriver_LapsePath_TooEarly_AdoptsOnChainDeadline(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: lapseRevert(escrow.ErrTooEarlyToLapseSettle)}
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	// The box says the real deadline is an hour out — a node whose configured
	// lapse grace is far short of the contract's settlement_grace_seconds.
	onChain := now.Add(time.Hour)
	sr := &fakeStateReader{rec: &escrow.TicketRecord{
		Status:                 escrow.StatusPendingSettle,
		ExpiresAt:              uint64(onChain.Unix()) - 600,
		SettlementGraceSeconds: 600,
	}}

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       signedReceipt(t, ticketID, 41),
		MaxPrice:      100,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		Status:        StatusPendingLapse,
		LapseDeadline: now, // the stale local estimate
	}
	store.mu.Unlock()

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.cfg.Now = func() time.Time { return now }
	drv.drainLapseReady(ctx)

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.LapseDeadline.Equal(onChain) {
		t.Errorf("LapseDeadline = %v, want the on-chain deadline %v adopted", got.LapseDeadline, onChain)
	}
	if want := onChain.Add(lapseSkewBuffer); !got.LapseNotBefore.Equal(want) {
		t.Errorf("LapseNotBefore = %v, want %v (on-chain deadline + skew buffer)", got.LapseNotBefore, want)
	}
	// The convergence proof: the entry is no longer claimable on the next tick.
	if _, err := store.ClaimNextLapseDue(ctx, now.Add(time.Minute)); !errors.Is(err, ErrNoneDue) {
		t.Errorf("ClaimNextLapseDue a minute later = %v, want ErrNoneDue; the retry still spins", err)
	}
	if _, err := store.ClaimNextLapseDue(ctx, onChain.Add(2*lapseSkewBuffer)); err != nil {
		t.Errorf("ClaimNextLapseDue past the on-chain deadline = %v, want a claim", err)
	}
}

// An unreadable box must fall open onto the old fixed backoff rather than
// blocking the retry: the read is a scheduling hint, not a gate.
func TestDriver_LapsePath_TooEarly_UnreadableBoxFallsBackToFixedBackoff(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: lapseRevert(escrow.ErrTooEarlyToLapseSettle)}
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)
	sr := &fakeStateReader{err: errors.New("algod unavailable")}

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       signedReceipt(t, ticketID, 41),
		MaxPrice:      100,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		Status:        StatusPendingLapse,
		LapseDeadline: now,
	}
	store.mu.Unlock()

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.cfg.Now = func() time.Time { return now }
	drv.drainLapseReady(ctx)

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Fatalf("status = %q, want pending_lapse; an unreadable box must not block the retry", got.Status)
	}
	if !got.LapseDeadline.Equal(now) {
		t.Errorf("LapseDeadline = %v, want the local estimate %v left alone", got.LapseDeadline, now)
	}
	if want := now.Add(lapseSkewBuffer); !got.LapseNotBefore.Equal(want) {
		t.Errorf("LapseNotBefore = %v, want the fixed %v fallback", got.LapseNotBefore, want)
	}
	if got.LapseTooEarlyAttempts != 1 {
		t.Errorf("LapseTooEarlyAttempts = %d, want 1", got.LapseTooEarlyAttempts)
	}
}

// An on-chain deadline already in the past means the rejection is clock skew,
// not a stale grace. Adopting it must not schedule the retry into the past.
func TestDriver_LapsePath_TooEarly_PastOnChainDeadlineKeepsFloor(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	onChain := now.Add(-2 * time.Hour)
	// A decodable id, or the box read fails before the reader is asked and the
	// local estimate's own floor passes this test without the on-chain branch.
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Status:        StatusLapseSettling,
		LapseAttempts: 1,
		LapseDeadline: now.Add(-time.Hour),
	}

	sr := &fakeStateReader{rec: &escrow.TicketRecord{
		Status:                 escrow.StatusPendingSettle,
		ExpiresAt:              uint64(onChain.Unix()),
		SettlementGraceSeconds: 0,
	}}
	drv := &Driver{cfg: DriverConfig{
		Log:         testLogger(),
		Store:       store,
		Now:         func() time.Time { return now },
		StateReader: sr,
	}}
	drv.handleLapseError(context.Background(), *store.entries[ticketID], lapseRevert(escrow.ErrTooEarlyToLapseSettle))

	got, err := store.Get(context.Background(), ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if sr.hits != 1 {
		t.Fatalf("box reads = %d, want 1", sr.hits)
	}
	if !got.LapseDeadline.Equal(onChain) {
		t.Errorf("LapseDeadline = %v, want the on-chain deadline %v adopted", got.LapseDeadline, onChain)
	}
	if want := now.Add(lapseSkewBuffer); !got.LapseNotBefore.Equal(want) {
		t.Errorf("LapseNotBefore = %v, want the now+buffer floor %v, never the past", got.LapseNotBefore, want)
	}
}

func TestDriver_LapsePath_PersistentTooEarlySignalsError(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["ticket"] = &Entry{
		TicketID:              "ticket",
		Status:                StatusLapseSettling,
		LapseAttempts:         1,
		LapseTooEarlyAttempts: LapseBenignRetryErrorEvery - 1,
		LapseDeadline:         now,
	}

	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:   slog.New(slog.NewTextHandler(&logs, nil)),
		Store: store,
		Now:   func() time.Time { return now },
	}}
	drv.handleLapseError(context.Background(), *store.entries["ticket"], lapseRevert(escrow.ErrTooEarlyToLapseSettle))

	got, err := store.Get(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if got.LapseTooEarlyAttempts != LapseBenignRetryErrorEvery {
		t.Fatalf("LapseTooEarlyAttempts = %d, want %d", got.LapseTooEarlyAttempts, LapseBenignRetryErrorEvery)
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("persistent too-early log = %q, want ERROR operations signal", logs.String())
	}
}

// An unconfirmed settleLapsed must never go terminal: the transaction may have
// landed, and the retry is what discovers that. A cap here turned a few minutes
// of unreachable algod into permanently-wrong `failed` rows.
func TestDriver_LapsePath_ConfirmationFailureRetriesWithoutSpendingBudget(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "LAPSETX01"}
	ctx := context.Background()
	now := time.Unix(1_700_000_000, 0)

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       rec,
		MaxPrice:      100,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		Status:        StatusPendingLapse,
		LapseDeadline: now,
		// The claim below is attempt 3 of a 3-attempt budget, so a
		// budget-consuming exit here would be terminal.
		LapseAttempts: 2,
	}
	store.mu.Unlock()

	drv := newTestDriverWithBox(t, store, sub, nil)
	drv.cfg.Now = func() time.Time { return now }
	drv.cfg.Confirmer = &fakeConfirmer{nextErr: errors.New("algod unavailable")}
	drv.cfg.ConfirmationTimeout = time.Millisecond
	drv.drainLapseReady(ctx)

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Fatalf("status = %q, want pending_lapse; an unconfirmed lapse must stay retryable", got.Status)
	}
	if got.LapseAttempts != 2 {
		t.Errorf("LapseAttempts = %d, want 2; a confirmation failure must not spend the submit budget", got.LapseAttempts)
	}
	if got.LapseUnconfirmedAttempts != 1 {
		t.Errorf("LapseUnconfirmedAttempts = %d, want 1", got.LapseUnconfirmedAttempts)
	}
	if got.LapseNotBefore.IsZero() {
		t.Error("LapseNotBefore not set; the retry would re-claim immediately")
	}
	if !strings.Contains(got.LastError, "lapse confirmation") {
		t.Errorf("last_error = %q, want confirmation failure", got.LastError)
	}
}

// The escalating ERROR is the ops signal that replaces the cap, so it has to
// actually fire — otherwise dropping the cap makes the condition silent.
func TestDriver_LapsePath_PersistentUnconfirmedSignalsError(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["ticket"] = &Entry{
		TicketID:                 "ticket",
		Status:                   StatusLapseSettling,
		LapseAttempts:            1,
		LapseUnconfirmedAttempts: LapseBenignRetryErrorEvery - 1,
		LapseDeadline:            now,
	}

	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:   slog.New(slog.NewTextHandler(&logs, nil)),
		Store: store,
		Now:   func() time.Time { return now },
	}}
	drv.handleLapseUnconfirmed(context.Background(), *store.entries["ticket"], "LAPSETX01",
		errors.New("lapse confirmation: pending-tx-info: algod unavailable"))

	got, err := store.Get(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if got.LapseUnconfirmedAttempts != LapseBenignRetryErrorEvery {
		t.Fatalf("LapseUnconfirmedAttempts = %d, want %d", got.LapseUnconfirmedAttempts, LapseBenignRetryErrorEvery)
	}
	if !strings.Contains(logs.String(), "level=ERROR") {
		t.Fatalf("persistent unconfirmed log = %q, want ERROR operations signal", logs.String())
	}
}

// A submit failure still spends the budget and still ends terminally — dropping
// the confirmation cap must not disarm the exit that the budget exists for.
func TestDriver_LapsePath_SubmitFailureStillExhaustsBudget(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["ticket"] = &Entry{
		TicketID:      "ticket",
		Status:        StatusLapseSettling,
		LapseAttempts: 3,
		LapseDeadline: now,
	}

	drv := &Driver{cfg: DriverConfig{
		Log:              testLogger(),
		Store:            store,
		Now:              func() time.Time { return now },
		MaxLapseAttempts: 3,
	}}
	drv.handleLapseError(context.Background(), *store.entries["ticket"], errors.New("algod: broken pipe"))

	got, err := store.Get(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed {
		t.Fatalf("status = %q, want failed once the submit budget is exhausted", got.Status)
	}
}

// TestDriver_LapsePath_EachRevertRoutesDistinctly is the pin the substring
// decoder never had. Three of the four contract reverts end in the same
// StatusSettled, so a status assertion alone cannot tell them apart — which is
// exactly why swapping two branches used to be invisible. Each case therefore
// also asserts the log line it owns, whether it consults the box at all, and
// the refund it records: not-found and not-operator-pending conclude without a
// read, not-pending-settle reads to diagnose FROZEN, and too-early reads to
// adopt the chain's deadline and retries instead of concluding.
//
// The refund matters because every settling branch computes it the same way and
// none of them asserted it — the whole settledPayerRefund call could be replaced
// by a literal 0 on any of them and the operator's ledger would report a zero
// refund with nothing red. It is reporting only (the contract disburses), but
// it is what `zs-node settlement show` tells an operator a payer got back.
func TestDriver_LapsePath_EachRevertRoutesDistinctly(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))

	cases := []struct {
		name       string
		sentinel   error
		wantStatus Status
		wantLog    string
		wantReads  int
		wantRefund uint64
	}{
		{
			name:       "ticket already resolved",
			sentinel:   escrow.ErrTicketNotFound,
			wantStatus: StatusSettled,
			wantLog:    "lapse not needed (ticket already resolved)",
			wantReads:  0,
			wantRefund: 59,
		},
		{
			name:       "claim is not the operator's",
			sentinel:   escrow.ErrOnlyOperatorClaimsCanLapse,
			wantStatus: StatusSettled,
			wantLog:    "lapse not needed (ticket not operator-pending)",
			wantReads:  0,
			wantRefund: 59,
		},
		{
			// FROZEN pays nobody until the admin's resolveFrozen, so the row
			// is `failed` and carries no refund — a 59 here is a refund the
			// payer never received.
			name:       "box moved out of pending settle",
			sentinel:   escrow.ErrTicketNotPendingSettle,
			wantStatus: StatusFailed,
			wantLog:    "ticket FROZEN (payer disputed)",
			wantReads:  1,
			wantRefund: 0,
		},
		{
			// Not a terminal transition, so nothing is stamped: the entry is
			// going back for another attempt and the refund is not yet a fact.
			name:       "contract deadline not reached",
			sentinel:   escrow.ErrTooEarlyToLapseSettle,
			wantStatus: StatusPendingLapse,
			wantLog:    "lapse too early, will retry",
			wantReads:  1,
			wantRefund: 0,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore()
			store.entries[ticketID] = &Entry{
				TicketID: ticketID,
				Status:   StatusLapseSettling,
				// A receipt charging 41 against max_price 100 makes the expected
				// refund 59 — deliberately NOT equal to MaxPrice, so a fallback
				// that returns the ceiling can't pass by coincidence.
				Receipt:       signedReceipt(t, ticketID, 41),
				MaxPrice:      100,
				LapseAttempts: 1,
				LapseDeadline: now.Add(-time.Hour),
			}
			reader := &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusFrozen}}
			var logs bytes.Buffer
			drv := &Driver{cfg: DriverConfig{
				Log:              slog.New(slog.NewTextHandler(&logs, nil)),
				Store:            store,
				Now:              func() time.Time { return now },
				StateReader:      reader,
				MaxLapseAttempts: 5,
			}}

			drv.handleLapseError(context.Background(), *store.entries[ticketID], lapseRevert(tc.sentinel))

			got, err := store.Get(context.Background(), ticketID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", got.Status, tc.wantStatus)
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("log = %q, want it to contain %q", logs.String(), tc.wantLog)
			}
			if reader.hits != tc.wantReads {
				t.Errorf("box reads = %d, want %d", reader.hits, tc.wantReads)
			}
			if got.PayerRefund != tc.wantRefund {
				t.Errorf("PayerRefund = %d, want %d", got.PayerRefund, tc.wantRefund)
			}
		})
	}
}

// logLineContaining returns the single log record whose text contains want.
// Assertions about a specific log line must be scoped to that line: every exit
// from handleLapseError falls through to a second WARN/ERROR that also carries
// ticket_id, so a whole-buffer strings.Contains would report the alarm's
// correlation key as present after it had been deleted from the alarm.
func logLineContaining(t *testing.T, logs, want string) string {
	t.Helper()
	var found string
	for _, line := range strings.Split(logs, "\n") {
		if !strings.Contains(line, want) {
			continue
		}
		if found != "" {
			t.Fatalf("more than one log line contains %q; the scoping is ambiguous:\n%s", want, logs)
		}
		found = line
	}
	if found == "" {
		t.Fatalf("no log line contains %q:\n%s", want, logs)
	}
	return found
}

// A revert no known program names is the state the four routed cases all miss
// at once: the app runs a contract version this binary doesn't know, or it
// couldn't be read. It must stay a retry (we can't prove it's permanent) but
// say what it is, because the usual fix is an upgrade and not more waiting.
//
// The PC and ticket id here differ from the ones the final-attempt twin below
// uses, deliberately: both tests assert the alarm carries them, and with a
// shared value a hardcoded literal in the log call would satisfy both while
// production reported the same PC and the same ticket for every skew alarm —
// the exact diagnosis this branch exists to emit.
func TestDriver_LapsePath_UnclassifiableRevertRetriesAndNamesItself(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["tik-retry"] = &Entry{
		TicketID:      "tik-retry",
		Status:        StatusLapseSettling,
		LapseAttempts: 1,
		LapseDeadline: now,
	}

	// WARN-level handler: this line is an operator alarm, and a default-level
	// handler would let a downgrade to Info pass unnoticed while the alarm
	// vanished on every node running above Info.
	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:              slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Store:            store,
		Now:              func() time.Time { return now },
		MaxLapseAttempts: 5,
	}}
	unresolvable := &escrow.ApprovalError{
		Method: "settleLapsed",
		PC:     4711,
		Err:    errors.New("logic eval error: assert failed pc=4711"),
	}
	// Wrapped, not bare. Production hands the revert over unwrapped today, so a
	// plain type assertion would pass every test here while the four errors.Is
	// cases above kept working through a wrap — meaning the day someone adds
	// context to this error, routing stays correct and only the diagnosis goes
	// dark. Asserting through a wrap is what makes the two move together.
	drv.handleLapseError(context.Background(), *store.entries["tik-retry"], fmt.Errorf("lapse: %w", unresolvable))

	got, err := store.Get(context.Background(), "tik-retry")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse — an unnamed revert is not provably terminal", got.Status)
	}
	// Scoped to the alarm's own record — the retry WARN below it carries
	// ticket_id too, so a whole-buffer check would pass with the alarm's copy
	// deleted. revert_pc is unique to this line today, but scoping it costs
	// nothing and stops that from being load-bearing.
	alarm := logLineContaining(t, logs.String(), "unrecognized reason")
	// WARN exactly: the LevelWarn handler above catches a downgrade to Info,
	// this catches an upgrade to Error. An operator alarming on ERROR would
	// start paging on a condition whose only remedy is a scheduled upgrade.
	if !strings.Contains(alarm, "level=WARN") {
		t.Errorf("alarm = %q, want level=WARN", alarm)
	}
	// The remedies, not just the symptom. "Unrecognized reason" alone is an
	// unactionable warning on a retry that will spin until the budget burns.
	for _, remedy := range []string{"algod is reachable", "this release supports the deployed escrow app"} {
		if !strings.Contains(alarm, remedy) {
			t.Errorf("alarm = %q, want it to name the remedy %q", alarm, remedy)
		}
	}
	if !strings.Contains(alarm, "revert_pc=4711") {
		t.Errorf("alarm = %q, want the PC an operator needs to diagnose the version skew", alarm)
	}
	// ticket_id is the correlation key that joins this line to the on-chain
	// ticket box; without it the alarm names no ticket to go look at.
	if !strings.Contains(alarm, "ticket_id=tik-retry") {
		t.Errorf("alarm = %q, want the ticket_id correlation key", alarm)
	}
	// And the error the driver was HANDED, whole. The wrap prefix is the part
	// only `err` can produce: logging revert.Err instead drops the
	// "escrow: submit settleLapsed pc=N:" framing — the sole place the failing
	// method appears, since there is no method field — along with any context
	// the caller added, and renders as <nil> on a hand-built ApprovalError
	// whose Err was never set.
	if !strings.Contains(alarm, `err="lapse: escrow: submit settleLapsed pc=4711:`) {
		t.Errorf("alarm = %q, want the full wrapped error the driver was handed", alarm)
	}
}

// The same warning must survive the attempt that goes terminal. That is the
// row an operator actually investigates, and if the give-up branch returns
// before the diagnostic is emitted, the one `failed` entry carrying a reason
// is the one entry with no reason logged.
func TestDriver_LapsePath_UnclassifiableRevertStillNamedOnTheFinalAttempt(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["tik-final"] = &Entry{
		TicketID:      "tik-final",
		Status:        StatusLapseSettling,
		LapseAttempts: 5,
		LapseDeadline: now,
	}

	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:              slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})),
		Store:            store,
		Now:              func() time.Time { return now },
		MaxLapseAttempts: 5,
	}}
	drv.handleLapseError(context.Background(), *store.entries["tik-final"], &escrow.ApprovalError{
		Method: "settleLapsed",
		PC:     88123,
		Err:    errors.New("logic eval error: assert failed pc=88123"),
	})

	got, err := store.Get(context.Background(), "tik-final")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed once the budget is exhausted", got.Status)
	}
	alarm := logLineContaining(t, logs.String(), "unrecognized reason")
	if !strings.Contains(alarm, "revert_pc=88123") {
		t.Errorf("alarm = %q, want the PC alongside the terminal row", alarm)
	}
	if !strings.Contains(alarm, "ticket_id=tik-final") {
		t.Errorf("alarm = %q, want the ticket_id correlation key", alarm)
	}
}

// A revert with no name of its own takes the route its ticket's box gives it.
// Each entry is on its last attempt, so one the box doesn't route ends `failed`.
func TestDriver_LapsePath_AnUnnamedRevertIsRoutedByTheBox(t *testing.T) {
	const ticketID = "AAAAAAAAAAAAAAAAAAAAAA=="
	now := time.Unix(1_700_000_000, 0)
	pending := func(deadline time.Time) *escrow.TicketRecord {
		return &escrow.TicketRecord{
			Status:    escrow.StatusPendingSettle,
			PendingBy: escrow.PendingByOperator,
			ExpiresAt: uint64(deadline.Unix()),
		}
	}
	for _, tc := range []struct {
		name     string
		reader   *fakeStateReader
		want     Status
		tooEarly int
		// lastErr is what the row's last_error must name.
		lastErr string
		frozen  bool
	}{
		{name: "gone: the payer's ack settled it", reader: &fakeStateReader{}, want: StatusSettled},
		{
			name: "frozen", reader: &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusFrozen}},
			want: StatusFailed, lastErr: escrow.AssertTicketNotPendingSettle, frozen: true,
		},
		{
			name: "pending, its deadline ahead", reader: &fakeStateReader{rec: pending(now.Add(time.Hour))},
			want: StatusPendingLapse, tooEarly: 1, lastErr: escrow.AssertTooEarlyToLapseSettle,
		},
		{name: "pending, its deadline past", reader: &fakeStateReader{rec: pending(now.Add(-time.Hour))}, want: StatusFailed, lastErr: "pc=4711"},
		{name: "open", reader: &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusOpen, ExpiresAt: uint64(now.Add(time.Hour).Unix())}}, want: StatusFailed, lastErr: "pc=4711"},
		{name: "unreadable", reader: &fakeStateReader{err: errors.New("algod unavailable")}, want: StatusFailed, lastErr: "pc=4711"},
		{name: "no reader wired", want: StatusFailed, lastErr: "pc=4711"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore()
			store.entries[ticketID] = &Entry{
				TicketID: ticketID, Status: StatusLapseSettling, LapseAttempts: 5, LapseDeadline: now.Add(-time.Minute),
			}
			var logs bytes.Buffer
			drv := &Driver{cfg: DriverConfig{
				Log:              slog.New(slog.NewTextHandler(&logs, nil)),
				Store:            store,
				Now:              func() time.Time { return now },
				MaxLapseAttempts: 5,
			}}
			if tc.reader != nil {
				drv.cfg.StateReader = tc.reader
			}
			drv.handleLapseError(t.Context(), *store.entries[ticketID], &escrow.ApprovalError{
				Method: "settleLapsed", PC: 4711, Err: errors.New("logic eval error: assert failed pc=4711"),
			})

			got, err := store.Get(t.Context(), ticketID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != tc.want || got.LapseTooEarlyAttempts != tc.tooEarly {
				t.Errorf("status %q after %d too-early retries, want %q after %d", got.Status, got.LapseTooEarlyAttempts, tc.want, tc.tooEarly)
			}
			if !strings.Contains(fmt.Sprint(got.LastError), tc.lastErr) {
				t.Errorf("last error %v, want it to name %q", got.LastError, tc.lastErr)
			}
			if strings.Contains(logs.String(), "ticket FROZEN") != tc.frozen {
				t.Errorf("logs = %s, want the FROZEN alert: %v", logs.String(), tc.frozen)
			}
			if !strings.Contains(logs.String(), "unrecognized reason") {
				t.Errorf("logs = %s, want the unnamed revert reported whatever its route", logs.String())
			}
		})
	}
}

// TestDriver_LapsePath_SwitchIsAWhitelistNotAPrefix is the negative space the
// routing table above leaves open. Its four positives are pinned hard; nothing
// asserted that a FIFTH thing is rejected — so any predicate that is a
// SUPERSET of the four sentinels passed: an extra `||`, a widened case, or a
// retreat to strings.Contains (which agrees with errors.Is on every input any
// other test supplies, because ApprovalError.Error() renders the assert text
// verbatim). That makes the node half's headline claim — matched by sentinel,
// never by text — asserted by the source and by no test.
//
// What it costs when it breaks: a FROZEN box reverting 'ticket not settleable'
// would be logged "lapse not needed (ticket already resolved)" and written
// MarkLapseSettled, so the operator's ledger records a settled ticket that
// never disbursed and the driver stops trying on one that belongs in
// arbitration.
func TestDriver_LapsePath_SwitchIsAWhitelistNotAPrefix(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	cases := []struct {
		name string
		err  error
	}{
		{
			// A real escrow sentinel that is NOT one of the four lapse cases.
			name: "foreign sentinel: not settleable",
			err: &escrow.ApprovalError{
				Method: "settleLapsed", PC: 1559,
				Message: escrow.AssertTicketNotSettleable,
				Err:     escrow.ErrTicketNotSettleable,
			},
		},
		{
			name: "foreign sentinel: settle after refund deadline",
			err: &escrow.ApprovalError{
				Method: "settleLapsed", PC: 1713,
				Message: escrow.AssertSettleAfterRefundDeadline,
				Err:     escrow.ErrSettleAfterRefundDeadline,
			},
		},
		{
			// Not a contract revert at all, but its text contains a lapse
			// phrase. handleLapseError sees every error ComposeSettleLapsed
			// returns — pre-submit box reads and algod faults included — so a
			// text predicate here promotes an unrelated 404 to "already
			// resolved" and marks the ticket settled.
			name: "algod 404 whose text merely contains a lapse phrase",
			err:  errors.New("algod: box GET returned 404 not found"),
		},
		{
			// The type-vs-text axis, which a loosened-pattern case cannot
			// reach: text that is an assert string VERBATIM. errors.Is falls
			// through; ANY text predicate — including one using the exported
			// constant, which reads as maximally careful — marks the ticket
			// settled. This binary already declares its own
			// `errors.New("ticket not found")` in internal/server/tickets.go.
			name: "plain error whose text is the assert string verbatim",
			err:  errors.New("settlement: compose settleLapsed: " + escrow.AssertTicketNotFound),
		},
		{
			name: "plain error whose text is the too-early assert verbatim",
			err:  errors.New("settlement: compose settleLapsed: " + escrow.AssertTooEarlyToLapseSettle),
		},
		{
			// A near-miss revert the contract could grow tomorrow: a real
			// *ApprovalError whose message merely STARTS WITH a lapse assert.
			// Exact sentinel matching rejects it; a prefix or substring
			// predicate claims it.
			name: "revert whose message extends a lapse assert",
			err: &escrow.ApprovalError{
				Method: "settleLapsed", PC: 4242,
				Message: escrow.AssertTicketNotFound + " in operator box",
				Err:     errors.New("logic eval error: assert failed pc=4242"),
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore()
			store.entries["ticket"] = &Entry{
				TicketID:      "ticket",
				Status:        StatusLapseSettling,
				MaxPrice:      100,
				LapseAttempts: 1,
				LapseDeadline: now.Add(-time.Hour),
			}
			reader := &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusFrozen}}
			var logs bytes.Buffer
			drv := &Driver{cfg: DriverConfig{
				Log:              slog.New(slog.NewTextHandler(&logs, nil)),
				Store:            store,
				Now:              func() time.Time { return now },
				StateReader:      reader,
				MaxLapseAttempts: 5,
			}}

			drv.handleLapseError(context.Background(), *store.entries["ticket"], tc.err)

			got, err := store.Get(context.Background(), "ticket")
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != StatusPendingLapse {
				t.Errorf("status = %q, want pending_lapse — this is not one of the four lapse cases", got.Status)
			}
			// The transient branch owns this line, and only it.
			if !strings.Contains(logs.String(), "lapse submit failed, retrying") {
				t.Errorf("log = %q, want the transient retry line", logs.String())
			}
			for _, benign := range []string{"lapse not needed", "lapse too early", "ticket FROZEN"} {
				if strings.Contains(logs.String(), benign) {
					t.Errorf("log = %q, took the %q branch for an error the switch must not claim", logs.String(), benign)
				}
			}
			// The benign classes hand the attempt back; the transient exit
			// spends it. A zero here would mean a benign branch ran.
			if got.LapseTooEarlyAttempts != 0 {
				t.Errorf("LapseTooEarlyAttempts = %d, want 0 — the too-early branch must not have run", got.LapseTooEarlyAttempts)
			}
			if reader.hits != 0 {
				t.Errorf("box reads = %d, want 0 — no diagnosis branch should have run", reader.hits)
			}
		})
	}
}

// A revert that has a name but no case in the switch above must not
// be reported as version skew — that sends an operator hunting a contract/binary
// mismatch that isn't there. Reachable today: settleLapsed calls
// finalizeSettlement, whose 'amountCharged + fee exceeds maxPrice' assert is a
// fifth named revert on this path that no branch claims.
func TestDriver_LapsePath_ResolvedButUnhandledRevertIsNotVersionSkew(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["ticket"] = &Entry{
		TicketID:      "ticket",
		Status:        StatusLapseSettling,
		LapseAttempts: 1,
		LapseDeadline: now,
	}

	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:              slog.New(slog.NewTextHandler(&logs, nil)),
		Store:            store,
		Now:              func() time.Time { return now },
		MaxLapseAttempts: 5,
	}}
	drv.handleLapseError(context.Background(), *store.entries["ticket"], &escrow.ApprovalError{
		Method:  "settleLapsed",
		PC:      1234,
		Message: "amountCharged + fee exceeds maxPrice",
		Err:     errors.New("logic eval error: assert failed pc=1234"),
	})

	if strings.Contains(logs.String(), "unrecognized reason") {
		t.Errorf("log = %q, want no version-skew warning for a revert with a name", logs.String())
	}
	got, err := store.Get(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
}

// The counterpart: a transport failure never reached the TEAL program, so it
// carries no PC and must NOT be reported as a contract revert. Without this the
// warning above fires on every algod blip and stops meaning anything.
func TestDriver_LapsePath_TransportFailureIsNotReportedAsARevert(t *testing.T) {
	store := NewMemoryStore()
	now := time.Unix(1_700_000_000, 0)
	store.entries["ticket"] = &Entry{
		TicketID:      "ticket",
		Status:        StatusLapseSettling,
		LapseAttempts: 1,
		LapseDeadline: now,
	}

	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:              slog.New(slog.NewTextHandler(&logs, nil)),
		Store:            store,
		Now:              func() time.Time { return now },
		MaxLapseAttempts: 5,
	}}
	drv.handleLapseError(context.Background(), *store.entries["ticket"], errors.New("algod: broken pipe"))

	if strings.Contains(logs.String(), "unrecognized reason") {
		t.Errorf("log = %q, want no contract-revert warning for a transport failure", logs.String())
	}
	got, err := store.Get(context.Background(), "ticket")
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusPendingLapse {
		t.Errorf("status = %q, want pending_lapse", got.Status)
	}
}

// TestDriver_Recover_ConfirmedLapseEntry_MarksSettled covers a path no test
// reached: Recover's lapse_settling arm. A node that submitted settleLapsed and
// died before observing the confirmation resolves it here, and the entry's
// terminal row — including the refund an operator later reads out of
// `zs-node settlement show` — is written by this call and no other.
func TestDriver_Recover_ConfirmedLapseEntry_MarksSettled(t *testing.T) {
	payer := crypto.GenerateAccount()
	conf := &fakeConfirmer{
		confirmedRound: 42,
		inners:         []models.PendingTransactionResponse{axferInner(payer.Address, 777)},
	}
	store := NewMemoryStore()
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:  ticketID,
		Receipt:   signedReceipt(t, ticketID, 41),
		MaxPrice:  100,
		PayerAddr: payer.Address.String(),
		Status:    StatusLapseSettling,
		LapseTxID: "LAPSETX01",
	}
	store.mu.Unlock()

	drv := newTestDriverWithConfirmer(t, store, &fakeSubmitter{}, conf)
	if err := drv.Recover(ctx); err != nil {
		t.Fatalf("Recover: %v", err)
	}

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (the lapse txn confirmed)", got.Status)
	}
	// 777 comes only from the stored LapseTxID's inners, so this fails for a
	// literal, for MaxPrice, and for the fee-snapshot fallback (59).
	if got.PayerRefund != 777 {
		t.Errorf("PayerRefund = %d, want 777 read off the recovered lapse txn's inners", got.PayerRefund)
	}
}

// TestDriver_LapseNotPending_EveryExitRecordsTheRefund covers the early exits
// of handleLapseNotPending that conclude the ticket finalized without a usable
// diagnosis, so they are exactly where a "we don't know, write zero"
// simplification is most tempting — and each still ends in the same terminal
// row an operator reconciles against. A failed or empty box READ is
// deliberately not here: the box was present at the revert, so it was FROZEN,
// and TestDriver_LapseNotPending_UnconfirmedStateRetries and
// TestDriver_LapseNotPending_FrozenThenResolvedIsFailed own those.
//
// Each case is identified by the log line it owns, because all of them end in
// the same StatusSettled and a status assertion alone cannot tell them apart.
func TestDriver_LapseNotPending_EveryExitRecordsTheRefund(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	goodID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	// Decodes as base64 but is the wrong length, so decodeTicketID refuses it.
	shortID := base64.StdEncoding.EncodeToString(make([]byte, 8))

	cases := []struct {
		name     string
		ticketID string
		reader   TicketStateReader
		wantLog  string
	}{
		{
			name:     "no state reader wired",
			ticketID: goodID,
			reader:   nil,
			wantLog:  "state reader not wired",
		},
		{
			name:     "ticket id will not decode",
			ticketID: shortID,
			reader:   &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusFrozen}},
			wantLog:  "lapse diagnosis failed (bad ticket id)",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore()
			store.entries[tc.ticketID] = &Entry{
				TicketID: tc.ticketID,
				Status:   StatusLapseSettling,
				// Charged 41 of max_price 100 and no txids to read, so the
				// fee-snapshot fallback is the authoritative source here: 59.
				// Deliberately not MaxPrice, which is what the no-receipt
				// fallback would return.
				Receipt:       signedReceipt(t, tc.ticketID, 41),
				MaxPrice:      100,
				LapseAttempts: 1,
				LapseDeadline: now.Add(-time.Hour),
			}
			var logs bytes.Buffer
			drv := &Driver{cfg: DriverConfig{
				Log:              slog.New(slog.NewTextHandler(&logs, nil)),
				Store:            store,
				Now:              func() time.Time { return now },
				StateReader:      tc.reader,
				MaxLapseAttempts: 5,
			}}

			drv.handleLapseError(context.Background(), *store.entries[tc.ticketID],
				lapseRevert(escrow.ErrTicketNotPendingSettle))

			got, err := store.Get(context.Background(), tc.ticketID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Status != StatusSettled {
				t.Errorf("status = %q, want settled — the lapse path is done either way", got.Status)
			}
			if !strings.Contains(logs.String(), tc.wantLog) {
				t.Errorf("log = %q, want it to contain %q", logs.String(), tc.wantLog)
			}
			if got.PayerRefund != 59 {
				t.Errorf("PayerRefund = %d, want 59 (max_price 100 - charged 41)", got.PayerRefund)
			}
		})
	}
}

// The over-claim freeze end to end: this node's claim is on chain, the payer's
// SDK answered it with a mismatched half, and settleLapsed reverts on a FROZEN
// box. The escrow is locked until the admin's resolveFrozen, so the row must be
// `failed` with no refund. The confirmer carries a payer axfer and the entry a
// settle txid, so any refund lookup that still ran would read 777 rather than
// pass by reading zero.
func TestDriver_LapsePath_FrozenRecordsFailedWithNoRefund(t *testing.T) {
	payer := crypto.GenerateAccount()
	store := NewMemoryStore()
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store.mu.Lock()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Receipt:       signedReceipt(t, ticketID, 41),
		MaxPrice:      100,
		PayerAddr:     payer.Address.String(),
		Status:        StatusPendingLapse,
		SettleTxID:    "SETTLETX01",
		LapseDeadline: time.Unix(1_700_000_000, 0),
	}
	store.mu.Unlock()

	sub := &fakeSubmitter{nextErr: lapseRevert(escrow.ErrTicketNotPendingSettle)}
	drv := newTestDriverWithBox(t, store, sub, nil)
	drv.cfg.Confirmer = &fakeConfirmer{
		confirmedRound: 42,
		inners:         []models.PendingTransactionResponse{axferInner(payer.Address, 777)},
	}
	drv.cfg.StateReader = &fakeStateReader{rec: &escrow.TicketRecord{
		Status:        escrow.StatusFrozen,
		MaxPrice:      100,
		PendingAmount: 41,
		PendingBy:     escrow.PendingByOperator,
	}}
	var logs bytes.Buffer
	drv.cfg.Log = slog.New(slog.NewTextHandler(&logs, nil))

	drv.drainLapseReady(ctx)

	got, err := store.Get(ctx, ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed — a FROZEN ticket has settled nothing", got.Status)
	}
	if got.PayerRefund != 0 {
		t.Errorf("PayerRefund = %d, want 0 — the payer is refunded only by resolveFrozen", got.PayerRefund)
	}
	if !strings.Contains(got.LastError, escrow.ErrTicketNotPendingSettle.Error()) {
		t.Errorf("LastError = %q, want the lapse revert recorded for ops", got.LastError)
	}
	logLineContaining(t, logs.String(), "ticket FROZEN (payer disputed); awaiting the protocol admin's resolveFrozen")
}

// A "not pending settle" revert whose box can't be confirmed FROZEN — the read
// fails, or it returns a state the contract never leaves a pending claim in —
// must not become a terminal row that guesses. The box was present at the
// revert, so `settled` with a refund is almost certainly false. It goes back
// for a budgeted retry, and only exhausting the budget ends it, as `failed`.
func TestDriver_LapseNotPending_UnconfirmedStateRetries(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))

	readers := []struct {
		name    string
		reader  *fakeStateReader
		wantLog string
	}{
		{"box read fails", &fakeStateReader{err: errors.New("algod: unreachable")}, "lapse diagnosis read failed"},
		{"box reads an unexpected state", &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusOpen}}, "lapse unexpected non-pending state"},
	}
	budgets := []struct {
		name          string
		lapseAttempts int
		wantStatus    Status
	}{
		{"budget left", 1, StatusPendingLapse},
		{"budget spent", 5, StatusFailed},
	}
	for _, rc := range readers {
		for _, bc := range budgets {
			t.Run(rc.name+"/"+bc.name, func(t *testing.T) {
				store := NewMemoryStore()
				store.entries[ticketID] = &Entry{
					TicketID:      ticketID,
					Status:        StatusLapseSettling,
					Receipt:       signedReceipt(t, ticketID, 41),
					MaxPrice:      100,
					LapseAttempts: bc.lapseAttempts,
					LapseDeadline: now.Add(-time.Hour),
				}
				var logs bytes.Buffer
				drv := &Driver{cfg: DriverConfig{
					Log:              slog.New(slog.NewTextHandler(&logs, nil)),
					Store:            store,
					Now:              func() time.Time { return now },
					StateReader:      rc.reader,
					MaxLapseAttempts: 5,
					RetryDelay:       time.Minute,
				}}

				drv.handleLapseError(context.Background(), *store.entries[ticketID],
					lapseRevert(escrow.ErrTicketNotPendingSettle))

				got, err := store.Get(context.Background(), ticketID)
				if err != nil {
					t.Fatal(err)
				}
				if got.Status != bc.wantStatus {
					t.Errorf("status = %q, want %q", got.Status, bc.wantStatus)
				}
				if got.PayerRefund != 0 {
					t.Errorf("PayerRefund = %d, want 0 — nothing is known to have been refunded", got.PayerRefund)
				}
				if bc.wantStatus == StatusPendingLapse && !got.LapseNotBefore.Equal(now.Add(time.Minute)) {
					t.Errorf("LapseNotBefore = %v, want now+RetryDelay", got.LapseNotBefore)
				}
				if !strings.Contains(got.LastError, escrow.ErrTicketNotPendingSettle.Error()) {
					t.Errorf("LastError = %q, want the lapse revert", got.LastError)
				}
				logLineContaining(t, logs.String(), rc.wantLog)
			})
		}
	}
}

// The box was present and out of PENDING_SETTLE at the revert, and is gone by
// the read: only resolveFrozen deletes a frozen box, so the admin already split
// the escrow. No txid on the entry fired that split, so a refund stamped here
// could only be the headroom estimate (59), never what the payer received.
func TestDriver_LapseNotPending_FrozenThenResolvedIsFailed(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	store := NewMemoryStore()
	store.entries[ticketID] = &Entry{
		TicketID:      ticketID,
		Status:        StatusLapseSettling,
		Receipt:       signedReceipt(t, ticketID, 41),
		MaxPrice:      100,
		LapseAttempts: 1,
		LapseDeadline: now.Add(-time.Hour),
	}
	var logs bytes.Buffer
	drv := &Driver{cfg: DriverConfig{
		Log:              slog.New(slog.NewTextHandler(&logs, nil)),
		Store:            store,
		Now:              func() time.Time { return now },
		StateReader:      &fakeStateReader{rec: nil},
		MaxLapseAttempts: 5,
	}}

	drv.handleLapseError(context.Background(), *store.entries[ticketID],
		lapseRevert(escrow.ErrTicketNotPendingSettle))

	got, err := store.Get(context.Background(), ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed", got.Status)
	}
	if got.PayerRefund != 0 {
		t.Errorf("PayerRefund = %d, want 0 — the split is on chain, not in this ledger", got.PayerRefund)
	}
	if !strings.Contains(got.LastError, "resolveFrozen") {
		t.Errorf("LastError = %q, want it to name the admin resolution", got.LastError)
	}
	logLineContaining(t, logs.String(), "protocol admin has since resolved it")
}

func TestDriver_Recover_EmptyStore_NoOp(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{}
	conf := &fakeConfirmer{}
	ctx := context.Background()

	drv := newTestDriverWithConfirmer(t, store, sub, conf)
	if err := drv.Recover(ctx); err != nil {
		t.Fatalf("Recover over empty store: %v", err)
	}
	if conf.callCount() != 0 {
		t.Errorf("confirmer polled despite empty store: %d", conf.callCount())
	}
}

// fakeStateReader stubs the TicketStateReader interface so driver
// tests can drive the pre-flight + lapse-diagnose paths without an
// algod box-read.
type fakeStateReader struct {
	mu   sync.Mutex
	rec  *escrow.TicketRecord
	err  error
	hits int
}

func (f *fakeStateReader) ReadTicketBox(_ context.Context, _ []byte) (*escrow.TicketRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	return f.rec, f.err
}

func newTestDriverWithStateReader(t *testing.T, store Store, sub Submitter, sr TicketStateReader) *Driver {
	t.Helper()
	drv, err := NewDriver(DriverConfig{
		Log:                      slog.New(slog.NewTextHandler(io.Discard, nil)),
		Store:                    store,
		Escrow:                   sub,
		Confirmer:                &fakeConfirmer{confirmedRound: 42},
		StateReader:              sr,
		Signer:                   transaction.EmptyTransactionSigner{},
		SignerAddr:               "SIGNADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32MU",
		OperatorOwnerAddr:        "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		OperatorID:               7,
		NodeID:                   1,
		PollInterval:             10 * time.Millisecond,
		MaxAttempts:              3,
		RetryDelay:               time.Nanosecond,
		LapseGraceSeconds:        time.Minute,
		MaxLapseAttempts:         3,
		ConfirmationTimeout:      100 * time.Millisecond,
		ConfirmationPollInterval: 5 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	return drv
}

// TestDriver_PreflightFrozen_SkipsSubmit_MarksFailed: when StateReader
// reports a STATUS_FROZEN ticket on the pre-flight read, the driver
// must not submit a settle txn — the contract would revert with
// "ticket not settleable", and only the protocol admin's resolveFrozen
// accepts a FROZEN ticket. The entry
// should land in StatusFailed in a single tick, with zero algod fees
// burned and the LastError carrying ErrTicketNotSettleable for ops.
func TestDriver_PreflightFrozen_SkipsSubmit_MarksFailed(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "WOULD_BE_DOOMED"}
	sr := &fakeStateReader{rec: &escrow.TicketRecord{
		Status:        escrow.StatusFrozen,
		PayerAddr:     "PAYADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ADDRBASE32ABCD",
		MaxPrice:      100,
		PendingAmount: 41,
		PendingBy:     1,
	}}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
		ExpiresAt: time.Now().Add(time.Minute)})

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.tickOnce(ctx)

	if sub.callCount() != 0 {
		t.Errorf("submitter called %d times for FROZEN ticket, want 0 (pre-flight must skip submit)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed (the operator can't settle a FROZEN ticket)", got.Status)
	}
	if got.LastError == "" {
		t.Error("last_error not recorded for FROZEN terminal transition")
	}
}

// TestDriver_PostSubmitFrozen_OneAttempt_MarksFailed: a protest landing
// between pre-flight (or no pre-flight) and submit is the race window
// the contract surfaces as wrapped ErrTicketNotSettleable. The driver
// must classify this as terminal — exactly one submitter call, then
// StatusFailed, not MaxAttempts retries that burn fees.
func TestDriver_PostSubmitFrozen_OneAttempt_MarksFailed(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextErr: fmt.Errorf("escrow: submit settle pc=1559: %w", escrow.ErrTicketNotSettleable)}
	// StateReader configured but reports OPEN at pre-flight; the protest
	// "lands" in the gap before submit (modeled by the submitter error).
	sr := &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusOpen}}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
		ExpiresAt: time.Now().Add(time.Minute)})

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Errorf("submitter called %d times, want 1 (a FROZEN revert ends the operator's settle — must not retry)", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusFailed {
		t.Errorf("status = %q, want failed after FROZEN revert", got.Status)
	}
}

// TestDriver_PreflightOpen_StateReader_HappyPath: a regression — when
// StateReader is wired and reports an OPEN ticket, the pre-flight must
// fall through to submission and the happy path completes as before
// (status → settled, txid recorded). Without this, wiring a StateReader
// in production could silently break the no-protest path.
func TestDriver_PreflightOpen_StateReader_HappyPath(t *testing.T) {
	store := NewMemoryStore()
	sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
	sr := &fakeStateReader{rec: &escrow.TicketRecord{Status: escrow.StatusOpen}}
	ctx := context.Background()

	ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
	rec := signedReceipt(t, ticketID, 41)
	_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
		ExpiresAt: time.Now().Add(time.Minute)})

	drv := newTestDriverWithStateReader(t, store, sub, sr)
	drv.tickOnce(ctx)

	if sub.callCount() != 1 {
		t.Fatalf("submitter called %d times, want 1", sub.callCount())
	}
	got, _ := store.Get(ctx, ticketID)
	if got.Status != StatusSettled {
		t.Errorf("status = %q, want settled (OPEN pre-flight + happy submit)", got.Status)
	}
}

// TestDriver_ExternallyFinalized_SettleDayTracker pins the direction that keeps
// the atomic settle group's op-up fee safe. A missing ticket box means SOMETHING
// deleted it, but only a settle finalize bumps the contract's revenue-ring
// bucketsLastDay — refundInactive deletes the box and bumps nothing. Advancing
// the day tracker on a refund would push it ahead of the boxes, shrinking the
// next group's computed ring gap and under-funding its op-ups.
//
// The contract gates refundInactive on the ticket's expiry, so a box that
// vanished before expiry was provably finalized; after expiry it may not have
// been. The driver observes only in the first case.
func TestDriver_ExternallyFinalized_SettleDayTracker(t *testing.T) {
	const day = uint64(20_000)
	servedAt := midday(day)

	cases := []struct {
		name      string
		expiresAt time.Time
		wantWarm  bool
	}{
		{"box gone before expiry: provably a settle finalize", servedAt.Add(time.Hour), true},
		{"box gone after expiry: could be refundInactive", servedAt.Add(-time.Hour), false},
		{"expiry unknown: fail closed", time.Time{}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewMemoryStore()
			sub := &fakeSubmitter{nextTxID: "SETTLETX01"}
			box := &fakeBoxChecker{exists: false}
			ctx := context.Background()

			ticketID := base64.StdEncoding.EncodeToString(make([]byte, 16))
			rec := signedReceipt(t, ticketID, 41)
			_ = store.MarkServed(ctx, Entry{TicketID: ticketID, Receipt: rec, MaxPrice: 100,
				ServedAt: servedAt, ExpiresAt: tc.expiresAt})

			tracker := &SettleDayTracker{}
			drv := newTestDriverWithBox(t, store, sub, box)
			drv.cfg.SettleDay = tracker
			drv.cfg.Now = func() time.Time { return servedAt }
			drv.tickOnce(ctx)

			// Probe on the same day, where the two outcomes actually differ:
			// warm ⇒ the tracker knows the boxes carry `day`, so neither ring
			// moves and the group funds ZERO op-ups; cold ⇒ it falls back to
			// the unknown-tracker headroom slot. (The next day would not
			// discriminate — a day change also costs exactly one op-up.)
			got := tracker.GapOpUps(midday(day))
			want := uint64(unknownGapOpUps)
			if tc.wantWarm {
				want = 0
			}
			if got != want {
				t.Fatalf("GapOpUps = %d, want %d (warm=%v)", got, want, tc.wantWarm)
			}
		})
	}
}
