/*
 * Copyright (c) 2026. TxnLab Inc.
 * SPDX-License-Identifier: FSL-1.1-ALv2
 */

package server

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/settlement"
)

// Both paths that hand the payer a settle group must fund the op-ups the day
// tracker asks for: without them the contract refuses a node's first settle of
// every UTC day.
func TestSettleGroup_FundsTheTrackersOpUps(t *testing.T) {
	const ticketID = "c2V0dGxlLWZlZS10aWNrZQ=="
	if raw, err := base64.StdEncoding.DecodeString(ticketID); err != nil || len(raw) != 16 {
		t.Fatalf("ticket id fixture is %d bytes (%v), want 16", len(raw), err)
	}
	today := uint64(time.Now().Unix()) / escrow.SecondsPerDay

	// Each returns the encoded group the payer opens.
	paths := map[string]func(t *testing.T, s *Server, rc *requestContext, r *ticket.UsageReceipt) string{
		"header": func(t *testing.T, s *Server, rc *requestContext, r *ticket.UsageReceipt) string {
			h := http.Header{}
			s.attachSettleGroupHeader(context.Background(), h, rc, r)
			return h.Get(wire.SettleGroupHeader)
		},
		"stream": func(t *testing.T, s *Server, rc *requestContext, r *ticket.UsageReceipt) string {
			sealer, err := s.newSealer(rc)
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			sse, err := newSSEWriter(rec, sealer, &cryptoTimer{})
			if err != nil {
				t.Fatal(err)
			}
			sse.writeHeaders()
			s.emitStreamSettleGroup(context.Background(), sse, rc, r)
			_, data, _ := strings.Cut(rec.Body.String(), "event: "+wire.StreamEventSettleGroup+"\ndata: ")
			data, _, _ = strings.Cut(data, "\n")
			return data
		},
	}
	days := []struct {
		name string
		seed uint64
		want uint64 // min fees on gtxn[0]
	}{
		// Two outer calls and the refund, payout and fee transfers. Seeded a
		// day ahead so a run at midnight reads the same.
		{"settled today", today + 1, 5},
		{"settled yesterday", today - 1, 6},
	}

	for path, compose := range paths {
		for _, d := range days {
			t.Run(path+"/"+d.name, func(t *testing.T) {
				s, _, _, _, _ := newEscrowServer(t, 4004)
				s.escrow.UsdcAssetID = 31566704
				s.escrow.Treasury = s.cfg.Zs.OwnerAddr
				s.escrow.Algod = validParamsAlgod{&fakeAlgodClient{}}
				s.settleDay = &settlement.SettleDayTracker{}
				s.settleDay.Seed(d.seed)

				id, err := age.GenerateX25519Identity()
				if err != nil {
					t.Fatal(err)
				}
				rc := newRequestContext(nil, id.Recipient(), "TX-FEE", ticketID, nil)
				rc.admitted = &ConsumedTicket{MaxPrice: 1_000}
				rc.payerAddr, _ = newPayer(t)

				sealed := compose(t, s, rc, &ticket.UsageReceipt{TicketID: ticketID, AmountCharged: 400})
				if sealed == "" {
					t.Fatal("no settle group composed")
				}
				encoded, err := wire.OpenSealedHeader(sealed, rc.admitted.Key, rc.txID, rc.ticketID, wire.SealedHeaderSettleGroup)
				if err != nil {
					t.Fatal(err)
				}
				group, err := escrow.DecodeSettleGroup(string(encoded))
				if err != nil {
					t.Fatal(err)
				}
				if got := uint64(group[0].Txn.Fee); got != d.want*1000 {
					t.Errorf("gtxn[0] fee = %d, want %d", got, d.want*1000)
				}
			})
		}
	}
}
