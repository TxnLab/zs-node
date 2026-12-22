/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
)

// testIssuer is a free-credit issuer for one deployment, with a day signer
// per epoch.
type testIssuer struct {
	master  ed25519.PrivateKey
	dep     ticket.DeploymentID
	signers map[freecredit.Epoch]*freecredit.DaySigner
}

func newTestIssuer(t *testing.T, dep ticket.DeploymentID) *testIssuer {
	t.Helper()
	_, master, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &testIssuer{master: master, dep: dep, signers: map[freecredit.Epoch]*freecredit.DaySigner{}}
}

func (is *testIssuer) key() ed25519.PublicKey { return is.master.Public().(ed25519.PublicKey) }

// signer is the issuer's day signer for epoch, made once.
func (is *testIssuer) signer(t *testing.T, epoch freecredit.Epoch) *freecredit.DaySigner {
	t.Helper()
	if s := is.signers[epoch]; s != nil {
		return s
	}
	s := is.newSigner(t, epoch)
	is.signers[epoch] = s
	return s
}

// newSigner is a fresh day key for epoch, as an issuer breaking the one-key
// rule makes for each payer.
func (is *testIssuer) newSigner(t *testing.T, epoch freecredit.Epoch) *freecredit.DaySigner {
	t.Helper()
	s, err := freecredit.NewDaySigner(rand.Reader, is.master, is.dep, epoch)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// mint is a credit s signs for node, as the wire carries it.
func mint(t *testing.T, s *freecredit.DaySigner, dep ticket.DeploymentID, node freecredit.Node) json.RawMessage {
	t.Helper()
	blinded, pending, err := freecredit.Blind(rand.Reader, s.Key(), dep, node)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := s.Sign(blinded)
	if err != nil {
		t.Fatal(err)
	}
	c, err := pending.Finalize(sig)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// today is the credit node n's issuer signs for n today.
func (n *solanaNode) credit(t *testing.T, is *testIssuer) json.RawMessage {
	t.Helper()
	return mint(t, is.signer(t, freecredit.EpochAt(time.Now())), n.deployment, n.creditNode())
}

func (n *solanaNode) creditNode() freecredit.Node {
	return freecredit.Node{Operator: n.operatorID, Node: n.nodeID}
}

// trust has n's free reserves checked against issuers, at now (nil: the
// clock), the way NewWithOptions wires a rail's.
func (n *solanaNode) trust(now func() time.Time, issuers ...ed25519.PublicKey) {
	n.s.freeCredits = newFreeCredits(issuers, n.deployment, n.creditNode(), n.s.log, now)
	n.s.tickets.SetCreditSpender(n.s.freeCredits.spend)
}

// reserveCredit reserves the free model carrying credit.
func (n *solanaNode) reserveCredit(t *testing.T, model string, credit json.RawMessage) (*httptest.ResponseRecorder, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := n.request(t)
	req.Model, req.ProxyRecipient, req.FreeCredit = model, id.Recipient().String(), credit
	return postReserve(t, n.s, n.sign(t, req)), id
}

// A free reserve carrying a credit from an issuer the node trusts is served,
// and its turn spends it: the credit is refused at any later reserve.
func TestSolanaReserve_FreeCreditSpentByItsTurn(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	is := newTestIssuer(t, n.deployment)
	n.trust(nil, is.key())
	credit := n.credit(t, is)
	rec, id := n.reserveCredit(t, freeModel, credit)
	if rec.Code != http.StatusOK {
		t.Fatalf("credited reserve: %d %s", rec.Code, rec.Body.String())
	}
	tk := decodeReserveWith(t, rec, id).Ticket
	// A reserve takes nothing: until the turn is consumed, the credit is
	// still the payer's.
	if rec, _ := n.reserveCredit(t, freeModel, credit); rec.Code != http.StatusOK {
		t.Fatalf("the same credit before its turn: %d %s", rec.Code, rec.Body.String())
	}
	admitted, err := n.s.tickets.Consume(tk.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if !admitted.Free || !admitted.Credited {
		t.Errorf("free %v, credited %v; want both", admitted.Free, admitted.Credited)
	}
	rec, _ = n.reserveCredit(t, freeModel, credit)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != freecredit.CodeFreeCreditSpent {
		t.Fatalf("a spent credit: %d %s; want 409 free_credit_spent", rec.Code, rec.Body.String())
	}
	if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("accepted")); got != 2 {
		t.Errorf("accepted %v, want 2", got)
	}
	if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("spent")); got != 1 {
		t.Errorf("spent %v, want 1", got)
	}
	// Without a credit the turn is served on the budget.
	if rec, _ := n.reserveModel(t, freeModel); rec.Code != http.StatusOK {
		t.Errorf("no credit: %d %s", rec.Code, rec.Body.String())
	}
}

// A credit the node can't verify is refused 400 free_credit_invalid, before
// any slot is held.
func TestSolanaReserve_FreeCreditRefused(t *testing.T) {
	noon := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	today := freecredit.EpochAt(noon)
	for name, tc := range map[string]struct {
		credit func(n *solanaNode, is, stranger *testIssuer) json.RawMessage
		trusts func(is *testIssuer) []ed25519.PublicKey
		reason string
	}{
		"malformed": {
			credit: func(*solanaNode, *testIssuer, *testIssuer) json.RawMessage {
				return json.RawMessage(`{"nonce":"not base64"}`)
			},
			reason: "malformed",
		},
		"an untrusted issuer": {
			credit: func(n *solanaNode, _, stranger *testIssuer) json.RawMessage {
				return mint(t, stranger.signer(t, today), n.deployment, n.creditNode())
			},
			reason: "not from a trusted issuer",
		},
		"a node that trusts none": {
			credit: func(n *solanaNode, is, _ *testIssuer) json.RawMessage {
				return mint(t, is.signer(t, today), n.deployment, n.creditNode())
			},
			trusts: func(*testIssuer) []ed25519.PublicKey { return nil },
			reason: "not from a trusted issuer",
		},
		"another node of the operator": {
			credit: func(n *solanaNode, is, _ *testIssuer) json.RawMessage {
				return mint(t, is.signer(t, today), n.deployment, freecredit.Node{Operator: n.operatorID, Node: n.nodeID + 1})
			},
			reason: "signature does not verify",
		},
		"another deployment": {
			credit: func(n *solanaNode, is, _ *testIssuer) json.RawMessage {
				other := newTestIssuer(t, ticket.DeploymentID{9})
				other.master = is.master
				return mint(t, other.signer(t, today), ticket.DeploymentID{9}, n.creditNode())
			},
			reason: "the day key is not the issuer's for this day",
		},
		"yesterday's": {
			credit: func(n *solanaNode, is, _ *testIssuer) json.RawMessage {
				return mint(t, is.signer(t, today-1), n.deployment, n.creditNode())
			},
			reason: "not for an accepted epoch",
		},
	} {
		t.Run(name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.serveFree(t, 1000, 2)
			is, stranger := newTestIssuer(t, n.deployment), newTestIssuer(t, n.deployment)
			trusted := []ed25519.PublicKey{is.key()}
			if tc.trusts != nil {
				trusted = tc.trusts(is)
			}
			n.trust(func() time.Time { return noon }, trusted...)
			rec, _ := n.reserveCredit(t, freeModel, tc.credit(n, is, stranger))
			if rec.Code != http.StatusBadRequest || errorCode(t, rec) != freecredit.CodeFreeCreditInvalid {
				t.Fatalf("%d %s; want 400 free_credit_invalid", rec.Code, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.reason) {
				t.Errorf("message %s; want it to name %q", rec.Body.String(), tc.reason)
			}
			if n.s.tickets.Active() != 0 {
				t.Errorf("%d tickets held after a refused credit", n.s.tickets.Active())
			}
			if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("invalid")); got != 1 {
				t.Errorf("invalid %v, want 1", got)
			}
		})
	}
}

// A credit counts only on the free turn it was attached for: on a priced
// reserve it is ignored, unchecked and unspent.
func TestSolanaReserve_FreeCreditIgnoredOnAPricedReserve(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	is := newTestIssuer(t, n.deployment)
	n.trust(nil, is.key())
	for _, credit := range []json.RawMessage{json.RawMessage(`{"nonce":"not base64"}`), n.credit(t, is)} {
		rec, id := n.reserveCredit(t, "gpt-test", credit)
		if rec.Code != http.StatusOK {
			t.Fatalf("priced reserve with a credit: %d %s", rec.Code, rec.Body.String())
		}
		admitted, err := n.s.tickets.Consume(decodeReserveWith(t, rec, id).Ticket.TicketID)
		if err != nil {
			t.Fatal(err)
		}
		if admitted.Free || admitted.Credited {
			t.Errorf("a priced turn reads free %v, credited %v", admitted.Free, admitted.Credited)
		}
	}
	if len(n.s.freeCredits.spent) != 0 {
		t.Errorf("a priced turn spent %d credits", len(n.s.freeCredits.spent))
	}
}

// Two reserves can carry one credit, since a reserve spends nothing; the
// first turn spends it, and the second is refused 409 free_credit_spent with
// its ticket gone.
func TestSolanaHandlers_FreeCreditSpentAtConsume(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 2)
	n.s.provider = &fakeProvider{chatResp: []byte(`{"id":"c","choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":5,"total_tokens":15}}`)}
	is := newTestIssuer(t, n.deployment)
	n.trust(nil, is.key())
	credit := n.credit(t, is)
	reserve := func() string {
		t.Helper()
		rec, id := n.reserveCredit(t, freeModel, credit)
		if rec.Code != http.StatusOK {
			t.Fatalf("credited reserve: %d %s", rec.Code, rec.Body.String())
		}
		tk := decodeReserveWith(t, rec, id).Ticket
		registerReplyIdentity(tk.TicketID, id)
		return tk.TicketID
	}
	turn := func(ticketID string) *httptest.ResponseRecorder {
		t.Helper()
		body := []byte(`{"model":"` + freeModel + `","messages":[{"role":"user","content":"hi"}]}`)
		env, _ := wrapWithTicket(t, n.s, body, "", ticketID, nodeSealRecipient(n.s))
		req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewReader(env))
		req.Header.Set("Content-Type", wire.EncryptedContentType)
		w := httptest.NewRecorder()
		n.s.Handler().ServeHTTP(w, req)
		return w
	}
	id1, id2 := reserve(), reserve()
	if w := turn(id1); w.Code != http.StatusOK {
		t.Fatalf("first turn: %d %s", w.Code, w.Body.String())
	}
	if n.s.freeBudget.spent == 0 || n.s.freeBudget.spentUncredited != 0 {
		t.Errorf("a credited turn spent %d, %d of it uncredited; want some, none", n.s.freeBudget.spent, n.s.freeBudget.spentUncredited)
	}
	w2 := turn(id2)
	if w2.Code != http.StatusConflict || errorCode(t, w2) != freecredit.CodeFreeCreditSpent {
		t.Fatalf("second turn on one credit: %d %s; want 409 free_credit_spent", w2.Code, w2.Body.String())
	}
	if _, err := n.s.tickets.Peek(id2); err == nil {
		t.Error("the refused turn's ticket is still held")
	}
	if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("spent_at_consume")); got != 1 {
		t.Errorf("spent_at_consume %v, want 1", got)
	}
}

// Consume spends a ticket's credit through the spender it was given, and
// refuses one it has no spender for rather than serve it unspent; the
// refused ticket gives back its places.
func TestTicketStore_ConsumeSpendsTheCredit(t *testing.T) {
	for _, wired := range []bool{false, true} {
		s := newTicketStore(func(string) int { return 10 }, time.Minute, nil, time.Now)
		s.SetFreeCap(4, 4)
		var spent []heldCredit
		if wired {
			s.SetCreditSpender(func(h heldCredit) bool {
				ok := !slices.Contains(spent, h)
				spent = append(spent, h)
				return ok
			})
		}
		h := heldCredit{key: "k", epoch: 7}
		p := ReserveParams{Model: "m", PayerAddr: "P", Free: true, FreeCredit: h}
		for _, id := range []string{"a", "b"} {
			if _, err := s.Reserve(id, p); err != nil {
				t.Fatal(err)
			}
		}
		_, err := s.Consume("a")
		if !wired {
			if !errors.Is(err, ErrFreeCreditSpent) {
				t.Fatalf("no spender: %v, want ErrFreeCreditSpent", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(spent, []heldCredit{h}) {
			t.Errorf("spent %v, want the ticket's credit once", spent)
		}
		if _, err := s.Consume("b"); !errors.Is(err, ErrFreeCreditSpent) {
			t.Fatalf("second ticket on the credit: %v, want ErrFreeCreditSpent", err)
		}
		if _, ok := s.entries["b"]; ok {
			t.Error("the refused ticket is still held")
		}
		if _, err := s.Peek("b"); !errors.Is(err, ErrTicketAlreadyConsumed) {
			t.Errorf("the refused ticket again: %v, want ErrTicketAlreadyConsumed", err)
		}
		if s.slots.counts["m"] != 1 || s.payerCounts[payerSlotKey("m", "P")] != 1 {
			t.Errorf("model count %d, payer count %d; want 1 each, the running turn's", s.slots.counts["m"], s.payerCounts[payerSlotKey("m", "P")])
		}
		if s.freeInFlight != 1 || s.freeUncreditedInFlight != 0 {
			t.Errorf("%d free in flight, %d uncredited; want 1 and 0", s.freeInFlight, s.freeUncreditedInFlight)
		}
		s.Release("a")
		if s.freeInFlight != 0 {
			t.Errorf("%d free in flight after release", s.freeInFlight)
		}
	}
}

// An issuer that serves this node two day keys for one day has broken the
// one-key rule, which would let it link credits to payers: its credits are
// refused for the rest of that day, under either key, and taken again the
// next.
func TestSolanaReserve_TwoDayKeysBarTheIssuerForTheDay(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 1000, 4)
	var logs bytes.Buffer
	n.s.log = slog.New(slog.NewTextHandler(&logs, nil))
	clock := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	today := freecredit.EpochAt(clock)
	is, honest := newTestIssuer(t, n.deployment), newTestIssuer(t, n.deployment)
	n.trust(func() time.Time { return clock }, is.key(), honest.key())
	first, second := is.signer(t, today), is.newSigner(t, today)
	if rec, _ := n.reserveCredit(t, freeModel, mint(t, first, n.deployment, n.creditNode())); rec.Code != http.StatusOK {
		t.Fatalf("the first day key: %d %s", rec.Code, rec.Body.String())
	}
	for _, s := range []*freecredit.DaySigner{second, first} {
		rec, _ := n.reserveCredit(t, freeModel, mint(t, s, n.deployment, n.creditNode()))
		if rec.Code != http.StatusBadRequest || errorCode(t, rec) != freecredit.CodeFreeCreditInvalid {
			t.Fatalf("after a second day key: %d %s; want 400 free_credit_invalid", rec.Code, rec.Body.String())
		}
	}
	if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("issuer_barred")); got != 2 {
		t.Errorf("issuer_barred %v, want 2", got)
	}
	issuer := base64.StdEncoding.EncodeToString(is.key())
	if got := logs.String(); strings.Count(got, "two day keys") != 1 || !strings.Contains(got, issuer) || !strings.Contains(got, "level=ERROR") {
		t.Errorf("want one error naming the issuer, got:\n%s", got)
	}
	// Another issuer is unaffected.
	if rec, _ := n.reserveCredit(t, freeModel, mint(t, honest.signer(t, today), n.deployment, n.creditNode())); rec.Code != http.StatusOK {
		t.Errorf("another issuer: %d %s", rec.Code, rec.Body.String())
	}
	// The next day, past the grace, the issuer starts clean.
	clock = clock.Add(24 * time.Hour)
	if rec, _ := n.reserveCredit(t, freeModel, mint(t, is.signer(t, today+1), n.deployment, n.creditNode())); rec.Code != http.StatusOK {
		t.Errorf("the next day: %d %s", rec.Code, rec.Body.String())
	}
}

// What the checker keeps for a day goes once no credit for it can verify.
func TestFreeCredits_ForgetsPastDays(t *testing.T) {
	dep := ticket.DeploymentID{1}
	node := freecredit.Node{Operator: 1, Node: 2}
	clock := time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	today := freecredit.EpochAt(clock)
	is := newTestIssuer(t, dep)
	f := newFreeCredits([]ed25519.PublicKey{is.key()}, dep, node, slog.New(slog.DiscardHandler), func() time.Time { return clock })
	h, err := f.check(mint(t, is.signer(t, today), dep, node))
	if err != nil {
		t.Fatal(err)
	}
	if !f.spend(h) || f.spend(h) {
		t.Fatal("spend: want true once, then false")
	}
	if _, err := f.check(mint(t, is.newSigner(t, today), dep, node)); !errors.Is(err, errIssuerBarred) {
		t.Fatalf("second day key: %v", err)
	}
	// Just after midnight yesterday's are still within the grace.
	clock = time.Date(2026, 10, 28, 0, 5, 0, 0, time.UTC)
	if _, err := f.check(mint(t, is.signer(t, today+1), dep, node)); err != nil {
		t.Fatal(err)
	}
	if len(f.spent) != 1 || len(f.barred) != 1 {
		t.Errorf("within the grace: %d spent, %d barred; want yesterday's kept", len(f.spent), len(f.barred))
	}
	clock = clock.Add(time.Hour)
	if _, err := f.check(mint(t, is.signer(t, today+1), dep, node)); err != nil {
		t.Fatal(err)
	}
	if len(f.spent) != 0 || len(f.barred) != 0 || len(f.dayKeys) != 1 {
		t.Errorf("past the grace: %d spent, %d barred, %d day keys; want only today's day key", len(f.spent), len(f.barred), len(f.dayKeys))
	}
}

// When the floor moves up to a day, that day is the oldest still accepted,
// so what the checker keeps for it stays: its spent credits, its bars and
// the day keys its issuers used.
func TestFreeCredits_KeepsTheOldestAcceptedDay(t *testing.T) {
	dep := ticket.DeploymentID{1}
	node := freecredit.Node{Operator: 1, Node: 2}
	// Just after midnight yesterday is accepted too, so it is the floor.
	clock := time.Date(2026, 10, 27, 0, 5, 0, 0, time.UTC)
	today := freecredit.EpochAt(clock)
	spender, barred, recorded := newTestIssuer(t, dep), newTestIssuer(t, dep), newTestIssuer(t, dep)
	f := newFreeCredits([]ed25519.PublicKey{spender.key(), barred.key(), recorded.key()}, dep, node,
		slog.New(slog.DiscardHandler), func() time.Time { return clock })
	check := func(raw json.RawMessage) error {
		t.Helper()
		_, err := f.check(raw)
		return err
	}
	spent := mint(t, spender.signer(t, today), dep, node)
	h, err := f.check(spent)
	if err != nil || !f.spend(h) {
		t.Fatalf("spend: %v", err)
	}
	if err := check(mint(t, barred.newSigner(t, today), dep, node)); err != nil {
		t.Fatal(err)
	}
	if err := check(mint(t, barred.signer(t, today), dep, node)); !errors.Is(err, errIssuerBarred) {
		t.Fatalf("second day key: %v", err)
	}
	if err := check(mint(t, recorded.signer(t, today), dep, node)); err != nil {
		t.Fatal(err)
	}
	if f.floor != today-1 {
		t.Fatalf("floor %d, want yesterday's %d", f.floor, today-1)
	}
	clock = time.Date(2026, 10, 27, 12, 0, 0, 0, time.UTC)
	if err := check(mint(t, barred.signer(t, today), dep, node)); !errors.Is(err, errIssuerBarred) {
		t.Errorf("the bar on the floor's day: %v, want it kept", err)
	}
	if f.floor != today {
		t.Fatalf("floor %d, want today's %d", f.floor, today)
	}
	if err := check(spent); !errors.Is(err, errCreditSpent) {
		t.Errorf("a credit spent on the floor's day: %v, want it still spent", err)
	}
	if err := check(mint(t, recorded.newSigner(t, today), dep, node)); !errors.Is(err, errIssuerBarred) {
		t.Errorf("a second day key on the floor's day: %v, want the first remembered", err)
	}
}

// While the node trusts an issuer, turns without a credit spend only their
// share of the budget and hold only their share of the places; credited ones
// may use all of either.
func TestSolanaReserve_UncreditedShare(t *testing.T) {
	n := newSolanaNode(t)
	n.serveFree(t, 100, 3)
	n.s.freeBudget = newFreeBudget(100, 50, nil)
	n.s.tickets.SetFreeCap(3, 1)
	is := newTestIssuer(t, n.deployment)
	n.trust(nil, is.key())
	free := func(rec *httptest.ResponseRecorder, id *age.X25519Identity) string {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
		}
		return decodeReserveWith(t, rec, id).Ticket.TicketID
	}
	refused := func(rec *httptest.ResponseRecorder, code string) {
		t.Helper()
		if rec.Code != http.StatusTooManyRequests || errorCode(t, rec) != code {
			t.Fatalf("%d %s; want 429 %s", rec.Code, rec.Body.String(), code)
		}
	}
	// Places: one uncredited turn running fills the uncredited share.
	running := free(n.reserveModel(t, freeModel))
	if _, err := n.s.tickets.Consume(running); err != nil {
		t.Fatal(err)
	}
	rec, _ := n.reserveModel(t, freeModel)
	refused(rec, "no_capacity")
	credited := free(n.reserveCredit(t, freeModel, n.credit(t, is)))
	if _, err := n.s.tickets.Consume(credited); err != nil {
		t.Fatal(err)
	}
	free(n.reserveCredit(t, freeModel, n.credit(t, is)))
	n.s.tickets.Release(running)
	n.s.tickets.Release(credited)
	// Tokens: the uncredited share spent, a credited turn still has the rest.
	n.s.freeBudget.spend(50, false)
	rec, _ = n.reserveModel(t, freeModel)
	refused(rec, "free_budget_exhausted")
	if !strings.Contains(rec.Body.String(), "requests without a free credit") {
		t.Errorf("the share's refusal %s; want it to say credited requests are still served", rec.Body.String())
	}
	free(n.reserveCredit(t, freeModel, n.credit(t, is)))
	n.s.freeBudget.spend(50, true)
	for _, credited := range []bool{false, true} {
		if credited {
			rec, _ = n.reserveCredit(t, freeModel, n.credit(t, is))
		} else {
			rec, _ = n.reserveModel(t, freeModel)
		}
		refused(rec, "free_budget_exhausted")
		if strings.Contains(rec.Body.String(), "without a free credit") {
			t.Errorf("credited %v, the whole budget spent: %s; want the whole tier named", credited, rec.Body.String())
		}
	}
}

// Reserves all pass while nothing runs, so Consume checks the free caps
// again: a burst of uncredited reserves gets only the uncredited places, and
// one past the cap is refused with its ticket gone, before its credit is
// spent.
func TestTicketStore_ConsumeChecksTheFreeCaps(t *testing.T) {
	s := newTicketStore(func(string) int { return 10 }, time.Minute, nil, time.Now)
	s.SetFreeCap(2, 1)
	spends := 0
	s.SetCreditSpender(func(heldCredit) bool { spends++; return true })
	credit := func(k string) heldCredit { return heldCredit{key: k, epoch: 1} }
	for id, h := range map[string]heldCredit{"u1": {}, "u2": {}, "c1": credit("1"), "c2": credit("2")} {
		if _, err := s.Reserve(id, ReserveParams{Model: "m", PayerAddr: "P" + id, Free: true, FreeCredit: h}); err != nil {
			t.Fatalf("reserve %s: %v", id, err)
		}
	}
	consume := func(id string, want error) {
		t.Helper()
		if _, err := s.Consume(id); !errors.Is(err, want) {
			t.Fatalf("consume %s: %v, want %v", id, err, want)
		}
		if want != nil {
			if _, ok := s.entries[id]; ok || s.payerCounts[payerSlotKey("m", "P"+id)] != 0 {
				t.Errorf("%s refused but still held", id)
			}
			// Sent twice by a relay, it must not read as a ticket nobody issued.
			if _, err := s.Peek(id); !errors.Is(err, ErrTicketAlreadyConsumed) {
				t.Errorf("%s again: %v, want ErrTicketAlreadyConsumed", id, err)
			}
		}
	}
	consume("u1", nil)
	consume("u2", ErrFreeInFlightCap) // the uncredited share
	consume("c1", nil)
	consume("c2", ErrFreeInFlightCap) // the whole cap
	if spends != 1 {
		t.Errorf("%d credits spent, want c1's alone", spends)
	}
	if s.freeInFlight != 2 || s.freeUncreditedInFlight != 1 || s.slots.counts["m"] != 2 {
		t.Errorf("%d free, %d uncredited, %d on the model; want 2, 1, 2", s.freeInFlight, s.freeUncreditedInFlight, s.slots.counts["m"])
	}
}

// A free cap that filled after the reserve is answered no_capacity at the
// sealed request, as it is at reserve.
func TestWriteConsumeRefusal(t *testing.T) {
	n := newSolanaNode(t)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{ErrFreeInFlightCap, http.StatusTooManyRequests, "no_capacity"},
		{ErrFreeCreditSpent, http.StatusConflict, freecredit.CodeFreeCreditSpent},
		{ErrTicketExpired, http.StatusPaymentRequired, "ticket_invalid"},
		{ErrTicketNotFound, http.StatusPaymentRequired, "ticket_invalid"},
		// Two copies of one request that both passed Peek.
		{ErrTicketAlreadyConsumed, http.StatusPaymentRequired, "ticket_used"},
	} {
		w := httptest.NewRecorder()
		n.s.writeConsumeRefusal(w, &requestContext{ticketID: "t"}, tc.err)
		if w.Code != tc.status || errorCode(t, w) != tc.code {
			t.Errorf("%v: %d %s; want %d %s", tc.err, w.Code, w.Body.String(), tc.status, tc.code)
		}
		if ra := w.Header().Get("Retry-After"); (tc.status == http.StatusTooManyRequests) != (ra != "") {
			t.Errorf("%v: Retry-After %q", tc.err, ra)
		}
	}
	if got := testutil.ToFloat64(n.s.cm.freeBudget.WithLabelValues("in_flight_cap")); got != 1 {
		t.Errorf("in_flight_cap %v, want 1", got)
	}
}

func TestFreeShare(t *testing.T) {
	for name, tc := range map[string]struct {
		limit      uint64
		inFlight   int
		share      float64
		trusts     bool
		wantTokens uint64
		wantPlaces int
	}{
		"no issuer":          {limit: 1000, inFlight: 4, share: 0.5, wantTokens: 1000, wantPlaces: 4},
		"half":               {limit: 1000, inFlight: 4, share: 0.5, trusts: true, wantTokens: 500, wantPlaces: 2},
		"places round down":  {limit: 1000, inFlight: 3, share: 0.5, trusts: true, wantTokens: 500, wantPlaces: 1},
		"tokens round down":  {limit: 999, inFlight: 5, share: 0.5, trusts: true, wantTokens: 499, wantPlaces: 2},
		"a sliver keeps one": {limit: 100, inFlight: 2, share: 0.001, trusts: true, wantTokens: 1, wantPlaces: 1},
		"no budget":          {limit: 0, inFlight: 2, share: 0.5, trusts: true, wantTokens: 0, wantPlaces: 1},
		"all":                {limit: 1000, inFlight: 2, share: 1, trusts: true, wantTokens: 1000, wantPlaces: 2},
		"zero is all":        {limit: 1000, inFlight: 2, trusts: true, wantTokens: 1000, wantPlaces: 2},
		"uncapped":           {limit: 1000, share: 0.5, trusts: true, wantTokens: 500, wantPlaces: 0},
		"the largest budget": {limit: math.MaxUint64, inFlight: 2, share: 0.5, trusts: true, wantTokens: 1 << 63, wantPlaces: 1},
	} {
		tokens, places := freeShare(tc.limit, tc.inFlight, tc.share, tc.trusts)
		if tokens != tc.wantTokens || places != tc.wantPlaces {
			t.Errorf("%s: %d tokens, %d places; want %d and %d", name, tokens, places, tc.wantTokens, tc.wantPlaces)
		}
	}
}

// NewWithOptions holds the rail's uncredited share back from turns without a
// credit, checks credits against the rail's issuers, and advertises them.
func TestNewWithOptions_WiresFreeCredits(t *testing.T) {
	is := ed25519.PublicKey(bytes.Repeat([]byte{5}, ed25519.PublicKeySize))
	n := newSolanaNodeWith(t, func(r *SolanaRail) {
		r.FreeDailyTokens, r.FreeMaxInFlight = 1000, 4
		r.FreeCreditIssuers, r.FreeUncreditedShare = []ed25519.PublicKey{is}, 0.25
	})
	if b := n.s.freeBudget; b.limit != 1000 || b.uncreditedLimit != 250 {
		t.Errorf("budget %d, uncredited %d; want 1000 and 250", b.limit, b.uncreditedLimit)
	}
	if s := n.s.tickets; s.freeCap != 4 || s.uncreditedCap != 1 || s.spendCredit == nil {
		t.Errorf("cap %d, uncredited %d, spender %v; want 4, 1 and one wired", s.freeCap, s.uncreditedCap, s.spendCredit != nil)
	}
	if f := n.s.freeCredits; f.dep != n.deployment || f.node != n.creditNode() || len(f.trusted) != 1 || !f.trusted[0].Equal(is) {
		t.Errorf("checker over %v %+v %v; want the node's deployment, routing pair and issuer", f.dep, f.node, f.trusted)
	}
	if got := getDetails(t, n.s, "/v1/zs/details").FreeCreditIssuers; !slices.Equal(got, []string{base64.StdEncoding.EncodeToString(is)}) {
		t.Errorf("details advertise %v, want the issuer", got)
	}
	// A node that trusts none holds nothing back and advertises none.
	n = newSolanaNodeWith(t, func(r *SolanaRail) {
		r.FreeDailyTokens, r.FreeMaxInFlight, r.FreeUncreditedShare = 1000, 4, 0.25
	})
	if n.s.freeBudget.uncreditedLimit != 1000 || n.s.tickets.uncreditedCap != 4 {
		t.Errorf("no issuer: uncredited %d tokens, %d places; want all", n.s.freeBudget.uncreditedLimit, n.s.tickets.uncreditedCap)
	}
	if got := getDetails(t, n.s, "/v1/zs/details").FreeCreditIssuers; got != nil {
		t.Errorf("details advertise %v for a node that trusts none", got)
	}
}
