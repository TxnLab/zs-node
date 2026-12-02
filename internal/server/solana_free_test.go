/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/settlement"
)

const freeModel = "free-test"

// serveFree has n serve a free model under a budget of tokens a day, with at
// most inFlight free turns at once.
func (n *solanaNode) serveFree(t *testing.T, tokens uint64, inFlight int) {
	t.Helper()
	n.s.cfg.Zs.Models[freeModel] = config.ModelConfig{Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)}}
	n.s.freeBudget = newFreeBudget(tokens, tokens, nil)
	n.s.tickets.SetFreeCap(inFlight, inFlight)
}

// reserveModel reserves model under a fresh recipient, which the replay
// guard needs, and returns the answer and the recipient's identity.
func (n *solanaNode) reserveModel(t *testing.T, model string) (*httptest.ResponseRecorder, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := n.request(t)
	req.Model, req.ProxyRecipient = model, id.Recipient().String()
	return postReserve(t, n.s, n.sign(t, req)), id
}

// A free Solana reserve signs a zero-price ticket with no open offer, so it
// reads no blockhash, and the ticket it holds is marked free.
func TestSolanaReserve_FreeTurnOffersNoOpen(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	rec, id := n.reserveModel(t, freeModel)
	if rec.Code != http.StatusOK {
		t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, id)
	if resp.Ticket.MaxPrice != 0 || resp.Ticket.MinPrice != 0 || resp.PreSignedOpenTxn != "" {
		t.Errorf("ticket max %d min %d, offer %q; want a zero ticket and no offer", resp.Ticket.MaxPrice, resp.Ticket.MinPrice, resp.PreSignedOpenTxn)
	}
	if n.chain.blockhashReads != 0 {
		t.Errorf("%d blockhash reads for a turn that opens nothing", n.chain.blockhashReads)
	}
	admitted, err := n.s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if !admitted.Free {
		t.Error("the free ticket is not marked free")
	}
	// A paid reserve on the same node still offers its open.
	rec, id = n.reserveModel(t, "gpt-test")
	if rec.Code != http.StatusOK {
		t.Fatalf("paid reserve: %d %s", rec.Code, rec.Body.String())
	}
	if paid := decodeReserveWith(t, rec, id); paid.Ticket.MaxPrice == 0 || paid.PreSignedOpenTxn == "" {
		t.Errorf("paid ticket max %d, offer %q; want a price and an offer", paid.Ticket.MaxPrice, paid.PreSignedOpenTxn)
	}
}

// Once the day's free tokens are spent, a free reserve is refused 429
// free_budget_exhausted until 00:00 UTC; a paid one is not.
func TestSolanaReserve_FreeBudgetSpent(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 100, 2)
	clock := time.Date(2026, 10, 26, 23, 59, 0, 0, time.UTC)
	n.s.freeBudget.now = func() time.Time { return clock }
	n.s.freeBudget.spend(99, false)
	if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
		t.Fatalf("a token under the budget: %d %s", rec.Code, rec.Body.String())
	}
	n.s.freeBudget.spend(1, false)
	rec, _ := n.reserveModel(t, freeModel)
	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "free_budget_exhausted" {
		t.Fatalf("budget spent: %d %s; want 429 free_budget_exhausted", rec.Code, rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra != "60" {
		t.Errorf("Retry-After %q, want 60, the seconds to 00:00 UTC", ra)
	}
	if got := testutil.ToFloat64(n.s.cm.freeBudget.WithLabelValues("exhausted")); got != 1 {
		t.Errorf("exhausted refusals counted %v, want 1", got)
	}
	if rec, _ := n.reserveModel(t, "gpt-test"); rec.Code != http.StatusOK {
		t.Errorf("a paid reserve on a spent free budget: %d %s", rec.Code, rec.Body.String())
	}
	// The day turns.
	clock = clock.Add(time.Minute)
	if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
		t.Errorf("after 00:00 UTC: %d %s", rec.Code, rec.Body.String())
	}
}

// The Retry-After rounds the wait up, so a payer never comes back before
// 00:00 UTC, and is a whole day at midnight itself.
func TestSolanaReserve_FreeBudgetRetryAfterRoundsUp(t *testing.T) {
	for _, tc := range []struct {
		at   time.Time
		want string
	}{
		{time.Date(2026, 10, 26, 23, 59, 59, 500_000_000, time.UTC), "1"},
		{time.Date(2026, 10, 26, 23, 59, 58, 1, time.UTC), "2"},
		{time.Date(2026, 10, 27, 0, 0, 0, 0, time.UTC), "86400"},
	} {
		n := newSolanaNode(t)
		n.serveFree(t, 0, 2)
		n.s.freeBudget.now = func() time.Time { return tc.at }
		rec, _ := n.reserveModel(t, freeModel)
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("at %s: %d %s; want 429", tc.at, rec.Code, rec.Body.String())
		}
		if ra := rec.Header().Get("Retry-After"); ra != tc.want {
			t.Errorf("at %s: Retry-After %q, want %q", tc.at.Format(time.RFC3339Nano), ra, tc.want)
		}
	}
}

// A node running its cap of free turns refuses another as no_capacity, holds
// paid turns to their own caps, and takes a free one again once one ends.
// A reserve never submitted holds no place.
func TestSolanaReserve_FreeInFlightCap(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 1)
	for range 2 {
		if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
			t.Fatalf("an unsubmitted free reserve held the cap: %d %s", rec.Code, rec.Body.String())
		}
	}
	rec, id := n.reserveModel(t, freeModel)
	if rec.Code != http.StatusOK {
		t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
	}
	first := decodeReserveWith(t, rec, id)
	if _, err := n.s.tickets.Consume(first.Ticket.TicketID); err != nil {
		t.Fatal(err)
	}
	rec, _ = n.reserveModel(t, freeModel)
	if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "no_capacity" {
		t.Fatalf("second free reserve: %d %s; want 429 no_capacity", rec.Code, rec.Body.String())
	}
	if got := testutil.ToFloat64(n.s.cm.freeBudget.WithLabelValues("in_flight_cap")); got != 1 {
		t.Errorf("in-flight refusals counted %v, want 1", got)
	}
	if rec, _ := n.reserveModel(t, "gpt-test"); rec.Code != http.StatusOK {
		t.Errorf("a paid reserve at the free cap: %d %s", rec.Code, rec.Body.String())
	}
	n.s.tickets.Release(first.Ticket.TicketID)
	if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
		t.Errorf("a free reserve once the first ended: %d %s", rec.Code, rec.Body.String())
	}
}

// Only a model that prices nothing is free. A priced model that a request
// prices at zero (no min_charge, and only images asked of a chat model) is
// refused, not served free.
func TestSolanaReserve_PricedModelAtZeroIsRefused(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	n.s.cfg.Zs.MinCharge = config.MinChargeConfig{}
	n.s.cfg.Zs.Models["output-priced"] = config.ModelConfig{Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(5)}}
	req := n.request(t)
	req.Model, req.MaxOutputCount, req.ImageN = "output-priced", 0, 1
	rec := postReserve(t, n.s, n.sign(t, req))
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_reserve" || !strings.Contains(rec.Body.String(), "prices at zero") {
		t.Fatalf("status %d, body %s; want 400 invalid_reserve for the zero price", rec.Code, rec.Body.String())
	}
	if n.s.tickets.Active() != 0 {
		t.Errorf("%d tickets held after the refusal", n.s.tickets.Active())
	}
}

// A node with no budget for the day refuses every free reserve.
func TestSolanaReserve_NoFreeBudget(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 0, 2)
	if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != "free_budget_exhausted" {
		t.Errorf("no budget: %d %s; want 429 free_budget_exhausted", rec.Code, rec.Body.String())
	}
}

// admitFree reserves a free ticket and returns the request context its
// sealed request carries: no open handed over.
func (n *solanaNode) admitFree(t *testing.T) *requestContext {
	t.Helper()
	rec, id := n.reserveModel(t, freeModel)
	if rec.Code != http.StatusOK {
		t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, id)
	admitted, err := n.s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	return &requestContext{ticketID: resp.Ticket.TicketID, admitted: admitted}
}

// A free turn is admitted on its ticket alone: nothing is sent and nothing
// is followed. A request naming an open was built for another ticket.
func TestSolanaAdmission_FreeTurn(t *testing.T) {
	n := newSolanaNode(t)
	// Room for the three turns it holds.
	n.serveFree(t, 1000, 3)
	rc := n.admitFree(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	if rc.payerAddr != n.payer.pub().String() || rc.solanaOpen != nil {
		t.Errorf("payer %q, open track %v; want the reserved payer and no track", rc.payerAddr, rc.solanaOpen)
	}
	if sends, _ := n.chain.sendLog(); len(sends) != 0 {
		t.Errorf("%d sends for a turn that opens nothing", len(sends))
	}
	for name, edit := range map[string]func(*requestContext){
		"payment_ref":  func(rc *requestContext) { rc.txID = "REF" },
		"payment_open": func(rc *requestContext) { rc.openGroup = "OPEN" },
	} {
		rc := n.admitFree(t)
		edit(rc)
		if err := n.s.verifyPaymentGroup(context.Background(), rc); refusalClass(t, err) != "a free ticket opens nothing" {
			t.Errorf("%s on a free ticket: %v", name, err)
		}
	}
	if slot, ok := n.s.solanaSettleSlot(context.Background(), rc); ok {
		t.Errorf("settle slot %q for a turn that opened nothing", slot)
	}
}

// A free turn earns no paid credit: it opened nothing.
func TestRecordPaidOpen_FreeSolanaTurnEarnsNoCredit(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, AbandonWeight: 1, AbandonFloor: 1, AbandonRatio: 0.6,
		BanBase: time.Hour, MaxBan: time.Hour}, nil)
	rc := n.admitFree(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatal(err)
	}
	n.s.recordPaidOpen(rc)
	payer := n.payer.pub().String()
	n.s.penaltyBox.RecordAbandon(payer)
	if banned, _ := n.s.penaltyBox.Banned(payer); !banned {
		t.Error("a free turn credited the payer as paid")
	}
}

// A free turn's receipt spends the day's budget by its tokens and writes no
// settlement row, which no driver could end.
func TestMarkServed_FreeSolanaTurn(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 100, 2)
	rc := n.admitFree(t)
	rc.payerAddr = rc.admitted.PayerAddr
	n.s.markServed(context.Background(), rc, &ticket.UsageReceipt{TicketID: rc.ticketID, ActualInputCount: 60, ActualOutputCount: 40})
	if _, err := n.s.settlement.Get(context.Background(), rc.ticketID); !errors.Is(err, settlement.ErrNotFound) {
		t.Errorf("ledger row for a free turn: %v", err)
	}
	if _, spent, _ := n.s.freeBudget.exhausted(false); !spent {
		t.Error("100 tokens did not spend a budget of 100")
	}
	if n.s.freeBudget.spentUncredited != 100 {
		t.Errorf("an uncredited turn counted %d against the uncredited share, want 100", n.s.freeBudget.spentUncredited)
	}
	if got := testutil.ToFloat64(n.s.cm.freeTokens); got != 100 {
		t.Errorf("free tokens counted %v, want 100", got)
	}
}

// A free turn runs end to end through the handlers, buffered and streamed:
// the reply is sealed to the payer, nothing is sent to the cluster, no
// settlement row is written, and the receipt's tokens spend the day's budget.
func TestSolanaHandlers_FreeTurn(t *testing.T) {
	for name, tc := range map[string]struct {
		body string
		fp   *fakeProvider
	}{
		"buffered": {
			body: `{"model":"` + freeModel + `","messages":[{"role":"user","content":"hi"}]}`,
			fp:   &fakeProvider{chatResp: []byte(`{"id":"c","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)},
		},
		"streamed": {
			body: `{"model":"` + freeModel + `","stream":true,"messages":[{"role":"user","content":"hi"}]}`,
			fp: &fakeProvider{chatFrames: [][]byte{
				[]byte(`{"id":"c","choices":[{"index":0,"delta":{"content":"ok"}}]}`),
				[]byte(`{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`),
				[]byte("[DONE]"),
			}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.serveFree(t, 1000, 1)
			n.s.provider = tc.fp
			rec, id := n.reserveModel(t, freeModel)
			if rec.Code != http.StatusOK {
				t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
			}
			tk := decodeReserveWith(t, rec, id).Ticket
			registerReplyIdentity(tk.TicketID, id)
			// A free turn binds no open.
			env, eph := wrapWithTicket(t, n.s, []byte(tc.body), "", tk.TicketID, nodeSealRecipient(n.s))
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
			req.Header.Set("Content-Type", wire.EncryptedContentType)
			w := httptest.NewRecorder()
			n.s.Handler().ServeHTTP(w, req)
			if w.Code != http.StatusOK {
				t.Fatalf("free turn: %d %s", w.Code, w.Body.String())
			}
			resp := decryptResponse(t, w.Result(), eph, "", tk.TicketID)
			if body, _ := io.ReadAll(resp.Body); !strings.Contains(string(body), `"ok"`) {
				t.Errorf("reply %s; want the model's answer", body)
			}
			if sends, _ := n.chain.sendLog(); len(sends) != 0 {
				t.Errorf("%d sends for a turn that opens nothing", len(sends))
			}
			if _, err := n.s.settlement.Get(context.Background(), tk.TicketID); !errors.Is(err, settlement.ErrNotFound) {
				t.Errorf("ledger row for a free turn: %v", err)
			}
			spent := n.s.freeBudget.spent
			if spent == 0 {
				t.Error("the turn spent none of the day's budget")
			}
			if got := testutil.ToFloat64(n.s.cm.freeTokens); got != float64(spent) {
				t.Errorf("free tokens counted %v, budget spent %d", got, spent)
			}
			// The turn ended, so its place under the cap of one is free again.
			if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
				t.Fatalf("free reserve after the turn: %d %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestFreeBudget(t *testing.T) {
	now := time.Date(2026, 10, 26, 12, 0, 0, 0, time.FixedZone("EST", -5*3600))
	b := newFreeBudget(10, 10, func() time.Time { return now })
	if wait, spent, _ := b.exhausted(false); spent || wait != 7*time.Hour {
		t.Errorf("fresh: spent %v, wait %s; want unspent, 7h to 00:00 UTC (17:00 UTC now)", spent, wait)
	}
	b.spend(9, false)
	if _, spent, _ := b.exhausted(false); spent {
		t.Error("9 of 10 reads as spent")
	}
	b.spend(1, false)
	if _, spent, _ := b.exhausted(false); !spent {
		t.Error("10 of 10 reads as unspent")
	}
	b.spend(math.MaxUint64, false)
	if b.spent != math.MaxUint64 || b.spentUncredited != math.MaxUint64 {
		t.Errorf("an overflowing spend left %d and %d uncredited, want both saturated", b.spent, b.spentUncredited)
	}
	// 00:00 UTC is 19:00 here: the local day hasn't turned, the budget's has.
	now = now.Add(7 * time.Hour)
	if wait, spent, _ := b.exhausted(false); spent || wait != 24*time.Hour || b.spentUncredited != 0 {
		t.Errorf("at 00:00 UTC: spent %v, wait %s; want a fresh day", spent, wait)
	}
}

// The free cap counts running free turns: a reserve takes a place when it is
// consumed and gives it back on release, and one that expires unconsumed
// never held one.
func TestTicketStore_FreeCap(t *testing.T) {
	now := time.Now()
	s := newTicketStore(func(string) int { return 10 }, time.Second, nil, func() time.Time { return now })
	s.SetFreeCap(2, 2)
	reserve := func(id string, free bool) error {
		_, err := s.Reserve(id, ReserveParams{Model: "m", Free: free})
		return err
	}
	run := func(id string) {
		t.Helper()
		if err := reserve(id, true); err != nil {
			t.Fatalf("reserve %s: %v", id, err)
		}
		if _, err := s.Consume(id); err != nil {
			t.Fatal(err)
		}
	}
	// Pending reserves hold nothing.
	for _, id := range []string{"p1", "p2", "p3"} {
		if err := reserve(id, true); err != nil {
			t.Fatalf("pending %s: %v", id, err)
		}
	}
	run("a")
	run("b")
	if err := reserve("c", true); !errors.Is(err, ErrFreeInFlightCap) {
		t.Fatalf("third free: %v, want ErrFreeInFlightCap", err)
	}
	if err := reserve("paid", false); err != nil {
		t.Fatalf("paid at the free cap: %v", err)
	}
	if _, err := s.Consume("paid"); err != nil {
		t.Fatal(err)
	}
	if s.freeInFlight != 2 {
		t.Errorf("a paid turn counted: %d free in flight, want 2", s.freeInFlight)
	}
	s.Release("a")
	run("c")
	// The pending reserves expire unconsumed; the sweep gives back nothing
	// they never took, and its panic guard would catch it if it did.
	now = now.Add(2 * time.Second)
	s.Active()
	if s.freeInFlight != 2 {
		t.Errorf("%d free in flight after the sweep, want 2", s.freeInFlight)
	}
	s.Release("b")
	s.Release("c")
	if s.freeInFlight != 0 {
		t.Errorf("%d free in flight after every release, want 0", s.freeInFlight)
	}
}

// A cap of zero, or none set, leaves free turns uncapped.
func TestTicketStore_FreeCapUncapped(t *testing.T) {
	for _, set := range []bool{false, true} {
		s := newTicketStore(func(string) int { return 10 }, time.Minute, nil, time.Now)
		if set {
			s.SetFreeCap(0, 0)
		}
		for i := range 5 {
			id := fmt.Sprintf("f%d", i)
			if _, err := s.Reserve(id, ReserveParams{Model: "m", Free: true}); err != nil {
				t.Fatalf("set %v, free turn %d: %v", set, i, err)
			}
			if _, err := s.Consume(id); err != nil {
				t.Fatal(err)
			}
		}
	}
}
