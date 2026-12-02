package settlement

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/ticket"
)

func TestReadableView(t *testing.T) {
	s, err := OpenSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	now := time.Date(2026, 4, 24, 15, 30, 45, 123456789, time.UTC)
	e := Entry{
		TicketID:  "t-abc",
		Receipt:   &ticket.UsageReceipt{TicketID: "t-abc", AmountCharged: 42},
		MaxPrice:  1000,
		PayerAddr: "PAYER",
		ServedAt:  now,
		ExpiresAt: now.Add(10 * time.Minute),
	}
	if err := s.MarkServed(context.Background(), e); err != nil {
		t.Fatal(err)
	}

	row := s.db.QueryRowContext(context.Background(),
		`SELECT served_at, not_before, expires_at, lapse_deadline, amount_paid FROM settlement_entries_readable WHERE ticket_id = ?`, "t-abc")
	var served, notBefore, expires, lapse *string
	var amountPaid int64
	if err := row.Scan(&served, &notBefore, &expires, &lapse, &amountPaid); err != nil {
		t.Fatal(err)
	}
	if amountPaid != 1000 {
		t.Errorf("amount_paid: got %d, want 1000 (max_price=1000, payer_refund=0)", amountPaid)
	}
	if served == nil || !strings.HasPrefix(*served, "2026-04-24T15:30:45") || !strings.HasSuffix(*served, "Z") {
		t.Errorf("served_at: got %v, want 2026-04-24T15:30:45....Z", served)
	}
	if notBefore != nil {
		t.Errorf("not_before: got %q, want NULL (zero sentinel)", *notBefore)
	}
	if expires == nil || !strings.HasPrefix(*expires, "2026-04-24T15:40:45") {
		t.Errorf("expires_at: got %v, want 2026-04-24T15:40:45...", expires)
	}
	if lapse != nil {
		t.Errorf("lapse_deadline: got %q, want NULL", *lapse)
	}
	t.Logf("served_at=%q not_before=%v expires_at=%q lapse_deadline=%v",
		*served, notBefore, *expires, lapse)
}

// Under the additive fee model the operator's revenue is the receipt's
// amount_charged, while amount_paid (max_price - payer_refund) is the payer's
// total outlay including the platform fee. The view must break those apart so
// an operator isn't misled into reading amount_paid as their earnings.
func TestReadableView_AdditiveFeeBreakdown(t *testing.T) {
	s, err := OpenSQLiteStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx := context.Background()
	now := time.Now()

	// Real settlement: escrow 66264, operator earns 3000, platform fee 60,
	// payer refunded 63204. amount_paid (payer total) = 3060 = 3000 + 60.
	if err := s.MarkServed(ctx, Entry{
		TicketID:  "t-fee",
		Receipt:   &ticket.UsageReceipt{TicketID: "t-fee", AmountCharged: 3000},
		MaxPrice:  66264,
		PayerAddr: "PAYER",
		ServedAt:  now,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ClaimNextDue(ctx, now); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSettling(ctx, "t-fee", "SETTLETX", "OPADDR", now); err != nil {
		t.Fatal(err)
	}
	if err := s.MarkSettled(ctx, "t-fee", 63204, now); err != nil {
		t.Fatal(err)
	}

	var operatorEarned, protocolFee, amountPaid int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT operator_earned, protocol_fee, amount_paid FROM settlement_entries_readable WHERE ticket_id = ?`,
		"t-fee").Scan(&operatorEarned, &protocolFee, &amountPaid); err != nil {
		t.Fatal(err)
	}
	if operatorEarned != 3000 {
		t.Errorf("operator_earned = %d, want 3000 (node revenue = receipt amount_charged)", operatorEarned)
	}
	if protocolFee != 60 {
		t.Errorf("protocol_fee = %d, want 60 (platform cut, paid by the payer on top)", protocolFee)
	}
	if amountPaid != 3060 {
		t.Errorf("amount_paid = %d, want 3060 (payer total = operator_earned + protocol_fee)", amountPaid)
	}
}
