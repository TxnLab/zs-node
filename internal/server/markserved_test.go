/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"testing"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zs-node/internal/settlement"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// fakeNudger counts calls to Nudge. Used to assert markServed
// signals the driver exactly when expected.
type fakeNudger struct {
	calls atomic.Int64
}

func (f *fakeNudger) Nudge() { f.calls.Add(1) }

func TestMarkServed_NudgesOnSuccess(t *testing.T) {
	store := settlement.NewMemoryStore()
	nudger := &fakeNudger{}
	s := &Server{settlement: store, nudger: nudger, log: discardLogger()}

	rc := &requestContext{
		ticketID:  "ticket-ok",
		admitted:  &ConsumedTicket{MaxPrice: 1000},
		payerAddr: "PAYER",
	}
	s.markServed(context.Background(), rc, &ticket.UsageReceipt{TicketID: rc.ticketID})

	if got := nudger.calls.Load(); got != 1 {
		t.Errorf("Nudge calls = %d, want 1", got)
	}
	if _, err := store.Get(context.Background(), rc.ticketID); err != nil {
		t.Errorf("entry not in store: %v", err)
	}
}

// An Algorand open's txid is not a Solana signature, and a driver that read
// one as such would look for an open that never existed on its chain.
func TestMarkServed_OpenTxIDOnlyOnSolana(t *testing.T) {
	for _, solanaOpen := range []bool{false, true} {
		store := settlement.NewMemoryStore()
		s := &Server{settlement: store, log: discardLogger()}
		rc := &requestContext{ticketID: "t", txID: "OPEN", admitted: &ConsumedTicket{MaxPrice: 1000}}
		want := ""
		if solanaOpen {
			rc.solanaOpen, want = &openTrack{}, "OPEN"
		}
		s.markServed(context.Background(), rc, &ticket.UsageReceipt{TicketID: rc.ticketID})
		got, err := store.Get(context.Background(), rc.ticketID)
		if err != nil {
			t.Fatal(err)
		}
		if got.OpenTxID != want {
			t.Errorf("solana=%v: open_tx_id = %q, want %q", solanaOpen, got.OpenTxID, want)
		}
	}
}

func TestMarkServed_SkipsNudgeOnAlreadyServed(t *testing.T) {
	store := settlement.NewMemoryStore()
	nudger := &fakeNudger{}
	s := &Server{settlement: store, nudger: nudger, log: discardLogger()}

	rc := &requestContext{
		ticketID:  "ticket-dup",
		admitted:  &ConsumedTicket{MaxPrice: 1000},
		payerAddr: "PAYER",
	}
	receipt := &ticket.UsageReceipt{TicketID: rc.ticketID}
	s.markServed(context.Background(), rc, receipt) // first succeeds → nudge=1
	s.markServed(context.Background(), rc, receipt) // second hits ErrAlreadyServed → no nudge

	if got := nudger.calls.Load(); got != 1 {
		t.Errorf("Nudge calls = %d, want 1 (second markServed must not re-nudge on ErrAlreadyServed)", got)
	}
}

func TestMarkServed_NilSettlement_NoPanicNoNudge(t *testing.T) {
	nudger := &fakeNudger{}
	s := &Server{settlement: nil, nudger: nudger, log: discardLogger()}

	rc := &requestContext{
		ticketID:  "ticket-nostore",
		admitted:  &ConsumedTicket{MaxPrice: 1000},
		payerAddr: "PAYER",
	}
	s.markServed(context.Background(), rc, &ticket.UsageReceipt{TicketID: rc.ticketID})

	if got := nudger.calls.Load(); got != 0 {
		t.Errorf("Nudge calls = %d, want 0 when settlement is nil", got)
	}
}

func TestMarkServed_NilNudger_NoPanic(t *testing.T) {
	store := settlement.NewMemoryStore()
	s := &Server{settlement: store, nudger: nil, log: discardLogger()}

	rc := &requestContext{
		ticketID:  "ticket-nonudger",
		admitted:  &ConsumedTicket{MaxPrice: 1000},
		payerAddr: "PAYER",
	}
	// Shouldn't panic even though nudger is nil (not wired in this test server).
	s.markServed(context.Background(), rc, &ticket.UsageReceipt{TicketID: rc.ticketID})

	if _, err := store.Get(context.Background(), rc.ticketID); err != nil {
		t.Errorf("entry not in store: %v", err)
	}
}
