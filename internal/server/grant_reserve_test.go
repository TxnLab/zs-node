/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/algorand/go-algorand-sdk/v2/client/v2/common"
	"github.com/algorand/go-algorand-sdk/v2/crypto"
	"github.com/algorand/go-algorand-sdk/v2/types"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/algo"
	"github.com/TxnLab/zerosignal/go/escrow"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/settlement"
)

// agentNode is an Algorand node whose escrow has grants, and an agent with a
// key on grant 42.
type agentNode struct {
	s            *Server
	chain        *fakeGrants
	opID, nodeID uint64
	agent        string
	signer       edSigner
}

func newAgentNode(t *testing.T) *agentNode {
	t.Helper()
	n := &agentNode{chain: newFakeGrants()}
	n.s, n.opID, n.nodeID = newSignedReserveServer(t)
	n.s.grants = newGrantGate(n.chain.read, nil)
	n.agent, n.signer = newPayer(t)
	return n
}

// request is a reserve the agent signed naming grantID, under a recipient of
// its own, which the replay guard needs.
func (n *agentNode) request(t *testing.T, model, grantID string) (ticket.ReserveRequest, *age.X25519Identity) {
	t.Helper()
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := ticket.ReserveRequest{
		Model: model, InputCount: 100, MaxOutputCount: 50, GrantID: grantID,
		ProxyRecipient: id.Recipient().String(), PayerIssuedAt: time.Now().Unix(), Deployment: testDeployment(t, 1),
	}
	if err := req.Sign(t.Context(), n.signer, n.agent, n.opID, n.nodeID); err != nil {
		t.Fatal(err)
	}
	return req, id
}

func (n *agentNode) reserve(t *testing.T, model string) (*httptest.ResponseRecorder, *age.X25519Identity) {
	t.Helper()
	req, id := n.request(t, model, "42")
	return postReserve(t, n.s, req), id
}

// reserved is a reserve the node granted.
func (n *agentNode) reserved(t *testing.T) ticket.ReserveResponse {
	t.Helper()
	rec, id := n.reserve(t, "gpt-test")
	if rec.Code != http.StatusOK {
		t.Fatalf("reserve: %d %s", rec.Code, rec.Body.String())
	}
	return decodeReserveWith(t, rec, id)
}

func wantRefused(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if rec.Code != status || errorCode(t, rec) != code {
		t.Errorf("= %d %s, want %d %s", rec.Code, rec.Body.String(), status, code)
	}
}

// The agent has no pool and no opt-in, and the open it is offered passes the
// payer's own check of an open from the grant it named.
func TestReserveGrant_OffersAnOpenFromTheGrant(t *testing.T) {
	n := newAgentNode(t)
	n.s.cfg.Zs.RequirePayerOptIn = true
	optIn := newFakeOptInChecker()
	n.s.fundsGate = newPayerFundsGate(optIn, nil)

	resp := n.reserved(t)
	if c := optIn.calls.Load(); c != 0 {
		t.Errorf("%d opt-in reads for an agent", c)
	}
	group, err := escrow.DecodeOpenGroup(resp.PreSignedOpenTxn)
	if err != nil {
		t.Fatal(err)
	}
	ticketID, err := decodeTicketIDBase64(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	agent, _ := types.DecodeAddress(n.agent)
	signing, _ := types.DecodeAddress(n.s.cfg.Zs.SigningAddr)
	spec := escrow.OpenGroupSpec{
		AppID: n.s.escrow.AppID, AppAddress: n.s.escrow.AppAddr, TicketIDRaw: ticketID,
		OperatorID: n.opID, NodeID: n.nodeID, GrantID: 42, MaxPrice: resp.Ticket.MaxPrice,
		UsdcAssetID: n.s.escrow.UsdcAssetID, NodeSigningAddr: signing, PayerAddr: agent,
		ExpiresAt: uint64(resp.Ticket.ExpiresAt),
	}
	if err := escrow.VerifyOpenGroup(group, spec); err != nil {
		t.Errorf("the agent refuses the open: %v", err)
	}
	admitted, err := n.s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	if admitted.Grant != grant42 || admitted.PayerAddr != n.agent {
		t.Errorf("the ticket keeps grant %+v and payer %s", admitted.Grant, admitted.PayerAddr)
	}
}

// Each ticket the node hands out counts against the agent's limits before the
// chain shows it, and a refused one doesn't.
func TestReserveGrant_CountsItsTickets(t *testing.T) {
	n := newAgentNode(t)
	n.chain.key.MaxOpenTickets = 2
	n.reserved(t)
	n.reserved(t)
	for range 2 {
		rec, _ := n.reserve(t, "gpt-test")
		wantRefused(t, rec, http.StatusForbidden, string(grant.ReasonTooManyOpenTickets))
	}
	wantReads(t, n.chain, 1)
	if got := n.s.tickets.Active(); got != 2 {
		t.Errorf("%d tickets held, want 2", got)
	}

	// At its price, against the limits on money.
	price := newAgentNode(t).reserved(t).Ticket.MaxPrice
	n = newAgentNode(t)
	n.chain.key.DailyLimit = price
	n.reserved(t)
	rec, _ := n.reserve(t, "gpt-test")
	wantRefused(t, rec, http.StatusForbidden, string(grant.ReasonOverKeyDailyLimit))
	wantReads(t, n.chain, 1)
}

// Every reason a grant has not to pay is the refusal's code, and holds no slot.
// Only an agent the grant doesn't know is struck: the rest are its owner's
// limits, which a working agent meets.
func TestReserveGrant_Refusals(t *testing.T) {
	n := newAgentNode(t)
	price := n.reserved(t).Ticket.MaxPrice
	cases := []struct {
		want   grant.Reason
		strike bool
		edit   func(f *fakeGrants)
	}{
		{grant.ReasonGrantNotFound, true, func(f *fakeGrants) { f.grant, f.key = nil, nil }},
		{grant.ReasonKeyNotFound, true, func(f *fakeGrants) { f.key = nil }},
		{grant.ReasonGrantRevoked, false, func(f *fakeGrants) { f.grant.Active = false }},
		{grant.ReasonGrantExpired, false, func(f *fakeGrants) { f.grant.ExpiresAt = 1 }},
		{grant.ReasonKeyRevoked, false, func(f *fakeGrants) { f.key.Active = false }},
		{grant.ReasonKeyExpired, false, func(f *fakeGrants) { f.key.ExpiresAt = 1 }},
		{grant.ReasonOverTicketLimit, false, func(f *fakeGrants) { f.key.MaxPerTicket = price - 1 }},
		{grant.ReasonOperatorNotApproved, false, func(f *fakeGrants) { f.grant.Operators[0] = n.opID + 1 }},
		{grant.ReasonOverGrantDailyLimit, false, func(f *fakeGrants) { f.grant.DailyLimit = price - 1 }},
		{grant.ReasonOverKeyDailyLimit, false, func(f *fakeGrants) { f.key.DailyLimit = price - 1 }},
		{grant.ReasonOverKeyTotalLimit, false, func(f *fakeGrants) { f.key.TotalLimit = price - 1 }},
		{grant.ReasonTooManyOpenTickets, false, func(f *fakeGrants) { f.key.MaxOpenTickets = 0 }},
		{grant.ReasonBalanceTooLow, false, func(f *fakeGrants) { f.grant.Balance = price - 1 }},
		{grant.ReasonDepositTooLow, false, func(f *fakeGrants) { f.grant.FreeSlots = 0 }},
		// Just enough of each, and the node's own operator approved.
		{grant.Allowed, false, func(f *fakeGrants) {
			f.grant.Operators[0] = n.opID
			f.grant.DailyLimit, f.grant.Balance, f.grant.FreeSlots = price, price, 1
			f.key.MaxPerTicket, f.key.DailyLimit, f.key.TotalLimit, f.key.MaxOpenTickets = price, price, price, 1
		}},
	}
	for _, tc := range cases {
		t.Run(cmp.Or(string(tc.want), "allowed"), func(t *testing.T) {
			n := newAgentNode(t)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
			tc.edit(n.chain)
			rec, _ := n.reserve(t, "gpt-test")
			slots := 0
			if tc.want == grant.Allowed {
				slots = 1
				if rec.Code != http.StatusOK {
					t.Errorf("= %d %s, want 200", rec.Code, rec.Body.String())
				}
			} else {
				wantRefused(t, rec, http.StatusForbidden, string(tc.want))
				if !bytes.Contains(rec.Body.Bytes(), []byte(tc.want.Text())) {
					t.Errorf("the message doesn't say why: %s", rec.Body.String())
				}
				if got := testutil.ToFloat64(n.s.cm.grantRefused.WithLabelValues(string(tc.want))); got != 1 {
					t.Errorf("counted %v times, want 1", got)
				}
			}
			if got := n.s.tickets.Active(); got != slots {
				t.Errorf("%d slots held, want %d", got, slots)
			}
			if banned, _ := n.s.penaltyBox.Banned(n.agent); banned != tc.strike {
				t.Errorf("struck = %v, want %v", banned, tc.strike)
			}
		})
	}
}

// The ticket is judged by the lifetime the node will give it and the grace the
// contract adds, against the day a grant allows: 30 s of ticket_ttl here, or
// the model's expires_after when that is longer.
func TestReserveGrant_JudgesTheTicketsWholeLife(t *testing.T) {
	const day = uint64(grant.MaxTicketSeconds)
	for _, tc := range []struct {
		name         string
		grace        uint64
		expiresAfter time.Duration
		tooLong      bool
	}{
		// The tickets' 30 s and the slack for the chain's clock.
		{"fits exactly", day - 60, 0, false},
		// Five seconds over, so a clock that ticks mid-reserve can't make it fit.
		{"past the day by the chain's clock", day - 55, 0, true},
		{"the model's longer life", day - 90, time.Minute + 5*time.Second, true},
		{"the model's shorter life", day - 60, time.Second, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			n := newAgentNode(t)
			n.s.escrow.SettlementGraceDefault = tc.grace
			m := n.s.cfg.Zs.Models["gpt-test"]
			m.ExpiresAfter = tc.expiresAfter
			n.s.cfg.Zs.Models["gpt-test"] = m
			rec, _ := n.reserve(t, "gpt-test")
			if tc.tooLong {
				wantRefused(t, rec, http.StatusForbidden, string(grant.ReasonTicketTooLong))
			} else if rec.Code != http.StatusOK {
				t.Errorf("= %d %s, want 200", rec.Code, rec.Body.String())
			}
		})
	}
}

// Algorand opens a ticket for a free model too, which a grant won't pay for.
// The agent's own free tickets aren't asked about: it isn't using them.
func TestReserveGrant_FreeModel(t *testing.T) {
	n := newAgentNode(t)
	n.s.cfg.Zs.Models["free-test"] = config.ModelConfig{
		Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)},
	}
	quota := newFakeAllowanceReader()
	n.s.freeQuota = newFreeQuotaGate(quota, "NODE-SIGNING", nil)
	rec, _ := n.reserve(t, "free-test")
	wantRefused(t, rec, http.StatusForbidden, string(grant.ReasonFreeTicket))
	if c := quota.calls.Load(); c != 0 {
		t.Errorf("%d free-quota reads", c)
	}
}

// A grant that can't be read is refused for now, as another try may read it,
// and what the log says of it names no one.
func TestReserveGrant_Unavailable(t *testing.T) {
	for name, tc := range map[string]struct {
		setup   func(n *agentNode)
		outcome string
	}{
		"read failed": {func(n *agentNode) {
			n.chain.err = fmt.Errorf("escrow: read key of %s: %w", n.agent, errors.New("connection refused"))
		}, "chain_error"},
		"answer unreadable": {func(n *agentNode) {
			n.chain.err = fmt.Errorf("escrow: grant 42 key %s box too short: 3 bytes", n.agent)
		}, "chain_error"},
		"budget spent": {func(n *agentNode) { n.s.grants.budget = newColdMissBudget(0, 0, grantReadsMaxInFlight, nil) }, "cold_miss_budget"},
	} {
		t.Run(name, func(t *testing.T) {
			n := newAgentNode(t)
			var logs bytes.Buffer
			n.s.log = slog.New(slog.NewTextHandler(&logs, nil))
			tc.setup(n)
			rec, _ := n.reserve(t, "gpt-test")
			wantRefused(t, rec, http.StatusServiceUnavailable, "grant_unavailable")
			if rec.Header().Get("Retry-After") == "" {
				t.Error("no Retry-After")
			}
			if got := testutil.ToFloat64(n.s.cm.grantRefused.WithLabelValues(tc.outcome)); got != 1 {
				t.Errorf("%s counted %v times, want 1", tc.outcome, got)
			}
			if got := n.s.tickets.Active(); got != 0 {
				t.Errorf("%d slots held", got)
			}
			if bytes.Contains(logs.Bytes(), []byte(n.agent)) || bytes.Contains(rec.Body.Bytes(), []byte(n.agent)) {
				t.Errorf("the agent's address leaked: %s %s", logs.String(), rec.Body.String())
			}
			if bytes.Contains(logs.Bytes(), []byte("grant 42")) {
				t.Errorf("the grant's id was logged: %s", logs.String())
			}
		})
	}
}

// Each cause an operator would act on differently is told apart, and none
// carries the error's text.
func TestGrantReadFailure(t *testing.T) {
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	for _, tc := range []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "timeout"},
		{&url.Error{Op: "Get", URL: "http://algod/box?name=AGENT", Err: context.DeadlineExceeded}, "timeout"},
		{&url.Error{Op: "Get", URL: "http://algod/box?name=AGENT", Err: refused}, "unreachable"},
		{refused, "unreachable"},
		{common.InvalidToken{HTTPError: common.HTTPError{StatusCode: 401, Message: "AGENT"}}, "HTTP 401"},
		{common.InternalError{HTTPError: common.HTTPError{StatusCode: 500, Message: "AGENT"}}, "HTTP 500"},
		{common.HTTPError{StatusCode: 429, Message: "AGENT"}, "HTTP 429"},
		{&rpc.HTTPError{Status: 403, Body: []byte("AGENT")}, "HTTP 403"},
		{&rpc.Error{Code: -32005, Message: "AGENT"}, "RPC error -32005"},
		{errors.New("grant 42 key AGENT box too short"), "unexpected answer"},
	} {
		if got := grantReadFailure(fmt.Errorf("read key of AGENT: %w", tc.err)); got != tc.want {
			t.Errorf("%T: %q, want %q", tc.err, got, tc.want)
		}
	}
}

// A grant named wrongly, or to a node that has none, is refused before any
// read.
func TestReserveGrant_Names(t *testing.T) {
	n := newAgentNode(t)
	for _, name := range []string{"0", "042", "-1", " 42", "grant", "18446744073709551616"} {
		req, _ := n.request(t, "gpt-test", name)
		wantRefused(t, postReserve(t, n.s, req), http.StatusBadRequest, "invalid_grant_id")
	}
	wantReads(t, n.chain, 0)

	n.s.grants = nil
	req, _ := n.request(t, "gpt-test", "42")
	wantRefused(t, postReserve(t, n.s, req), http.StatusBadRequest, "grants_unsupported")
}

// The node takes reserves naming a grant only when the app it reads at boot has
// them, since an open from one reverts on an app that hasn't.
func TestReserveGrant_OnlyOnAnAppWithGrants(t *testing.T) {
	for _, has := range []bool{true, false} {
		s, _, _, _, _ := newEscrowServerWith(t, 987654, func(o *Options) { o.Escrow.HasGrants = has })
		if (s.grants != nil) != has {
			t.Errorf("HasGrants %v: gate = %v", has, s.grants)
		}
	}
}

// Grants and their agents are public, so an unsigned reserve could spend any
// agent's limits on this node, and is refused even where wallets may still go
// unsigned.
func TestReserveGrant_MustBeSigned(t *testing.T) {
	n := newAgentNode(t)
	if n.s.cfg.Zs.RequirePayerSig {
		t.Fatal("the node requires every signature, which would hide this rule")
	}
	req, _ := n.request(t, "gpt-test", "42")
	req.PayerSig = ""
	wantRefused(t, postReserve(t, n.s, req), http.StatusUnauthorized, "invalid_payer_sig")
	wantReads(t, n.chain, 0)
}

// An unknown agent's refusal strikes it, so its reserve can't be replayed to
// strike it again.
func TestReserveGrant_AStrikingRefusalConsumesTheNonce(t *testing.T) {
	n := newAgentNode(t)
	n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 2, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
	n.chain.key = nil
	req, _ := n.request(t, "gpt-test", "42")
	wantRefused(t, postReserve(t, n.s, req), http.StatusForbidden, string(grant.ReasonKeyNotFound))
	wantRefused(t, postReserve(t, n.s, req), http.StatusConflict, "reserve_replayed")
	if banned, _ := n.s.penaltyBox.Banned(n.agent); banned {
		t.Error("one reserve sent twice banned its agent")
	}
}

// admit is an agent's request with its open handed over, as the node admits it.
func (n *agentNode) admit(t *testing.T) *requestContext {
	t.Helper()
	resp := n.reserved(t)
	group, err := escrow.DecodeOpenGroup(resp.PreSignedOpenTxn)
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := n.s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	return &requestContext{ticketID: resp.Ticket.TicketID, txID: crypto.GetTxID(group[1].Txn), openGroup: resp.PreSignedOpenTxn, admitted: admitted}
}

// The node lands an open from the grant its ticket was reserved on, and knows
// the agent as its payer: openFromGrant's arguments don't say.
func TestAdmission_Grant(t *testing.T) {
	n := newAgentNode(t)
	algod := n.s.algod.(*fakeAlgodClient)
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(t.Context(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	if rc.payerAddr != n.agent {
		t.Errorf("payer = %q, want the agent %s", rc.payerAddr, n.agent)
	}
	if len(algod.sent) != 1 {
		t.Errorf("%d submits, want 1", len(algod.sent))
	}
}

// An open that takes the money from anywhere but where the ticket says is
// refused unsent.
func TestAdmission_Grant_RefusesAnotherSource(t *testing.T) {
	for name, from := range map[string]payingGrant{"another grant": {id: 43}, "the payer's own money": {}} {
		t.Run(name, func(t *testing.T) {
			n := newAgentNode(t)
			algod := n.s.algod.(*fakeAlgodClient)
			rc := n.admit(t)
			rc.admitted.Grant = from
			if err := n.s.verifyPaymentGroup(t.Context(), rc); err == nil {
				t.Error("admitted")
			}
			if len(algod.sent) != 0 {
				t.Errorf("%d submits", len(algod.sent))
			}
		})
	}
}

// The settle group the agent co-signs, and the ledger row the node settles from
// when it doesn't, name the grant, whose boxes a settle must reference.
func TestReceipt_Grant(t *testing.T) {
	n := newAgentNode(t)
	owner := crypto.GenerateAccount().Address
	n.s.cfg.Zs.OwnerAddr = owner.String()
	n.s.escrow.Treasury = crypto.GenerateAccount().Address.String()
	n.s.settlement = settlement.NewMemoryStore()
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(t.Context(), rc); err != nil {
		t.Fatal(err)
	}
	r := &ticket.UsageReceipt{TicketID: rc.ticketID, ActualInputCount: 10, ActualOutputCount: 20, AmountCharged: 10,
		InputUsageType: ticket.UsageTypeTokens, OutputUsageType: ticket.UsageTypeTokens, Deployment: n.s.deployment}

	compose := func(grantID uint64) string {
		id, err := decodeTicketIDBase64(rc.ticketID)
		if err != nil {
			t.Fatal(err)
		}
		group, err := n.s.escrow.ComposeSettleGroup(context.Background(), escrow.SettleArgs{
			TicketIDRaw: id, AmountCharged: r.AmountCharged, MaxPrice: rc.admitted.MaxPrice, ReceiptDigest: ticket.ReceiptSigDigest(r),
			InputCount: r.ActualInputCount, OutputCount: r.ActualOutputCount, OutputUsageType: uint64(r.OutputUsageType),
			PayerAddr: n.agent, GrantID: grantID, OperatorOwnerAddr: owner.String(), OperatorID: n.opID, NodeID: n.nodeID,
			GapOpUps: n.s.settleDay.GapOpUps(time.Now()),
		}, algo.SignWithAccountForATC(n.s.keystore, n.s.cfg.Zs.SigningAddr), n.s.cfg.Zs.SigningAddr)
		if err != nil {
			t.Fatal(err)
		}
		return crypto.GetTxID(group[0].Txn)
	}
	want := compose(42)
	if want == compose(0) {
		t.Fatal("the grant changes nothing in the settle group, so this test shows nothing")
	}

	rc.replyTo = testProxyIdentity().Recipient()
	header := map[string][]string{}
	n.s.attachSettleGroupHeader(t.Context(), header, rc, r)
	if rc.atomicSettleTxID != want {
		t.Errorf("the reply's settle group is %q, want the grant's %q", rc.atomicSettleTxID, want)
	}
	rc.atomicSettleTxID = ""
	sealer, err := n.s.newSealer(rc)
	if err != nil {
		t.Fatal(err)
	}
	sse, err := newSSEWriter(httptest.NewRecorder(), sealer, &cryptoTimer{})
	if err != nil {
		t.Fatal(err)
	}
	sse.writeHeaders()
	n.s.emitStreamSettleGroup(t.Context(), sse, rc, r)
	if rc.atomicSettleTxID != want {
		t.Errorf("the stream's settle group is %q, want the grant's %q", rc.atomicSettleTxID, want)
	}

	n.s.markServed(t.Context(), rc, r)
	row, err := n.s.settlement.Get(t.Context(), rc.ticketID)
	if err != nil {
		t.Fatal(err)
	}
	if row.GrantID != 42 || row.PayerAddr != n.agent {
		t.Errorf("row names grant %d and payer %s", row.GrantID, row.PayerAddr)
	}
}
