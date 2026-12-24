/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

// useGrant has a grant on the fake cluster pay for n.payer's tickets, and
// leaves the payer, now an agent, with no account of its own. The edits, when
// set, change the grant and the key before they are written.
func (n *solanaNode) useGrant(t *testing.T, edit func(g *zsescrow.Grant, k *zsescrow.GrantKey)) {
	t.Helper()
	owner, agent := newSolKey(t).pub(), n.payer.pub()
	n.grant = n.d.Grant(owner, 7)
	delete(n.chain.Accounts, n.d.TokenAccount(agent))
	later := time.Now().Add(24 * time.Hour).Unix()
	g := zsescrow.Grant{Owner: owner, ID: 7, KeyCount: 1, ExpiresAt: later, DailyLimit: math.MaxUint64,
		Operators: [grant.MaxOperators]uint64{n.operatorID}}
	k := zsescrow.GrantKey{Grant: n.grant, Agent: agent, ExpiresAt: later, MaxPerTicket: 1_000_000, DailyLimit: math.MaxUint64,
		TotalLimit: math.MaxUint64, MaxOpenTickets: 10}
	if edit != nil {
		edit(&g, &k)
	}
	n.chain.Accounts[n.grant] = solanafake.GrantAccount(n.d.Program, g, 10)
	n.chain.Accounts[n.d.GrantKey(n.grant, agent)] = solanafake.GrantKeyAccount(n.d.Program, k)
	n.chain.Accounts[n.d.TokenAccount(n.grant)] = grantUSDC(n.d.Mint, n.grant, 1_000_000)
}

// grantUSDC is a token account of owner's holding amount.
func grantUSDC(mint, owner solana.PublicKey, amount uint64) *rpc.Account {
	a := tokenAccount(mint, owner, zsescrow.TokenInitialized)
	for i := range 8 {
		a.Data[64+i] = byte(amount >> (8 * i))
	}
	return a
}

func newSolanaAgentNode(t *testing.T) *solanaNode {
	t.Helper()
	n := newSolanaNode(t)
	n.useGrant(t, nil)
	return n
}

// The agent holds no SOL and no USDC account, and the offer it gets passes its
// own check of an open from the grant it named and lands as the node sends it.
func TestSolanaGrant_OpensFromTheGrant(t *testing.T) {
	n := newSolanaAgentNode(t)
	rc := n.admit(t)
	if want := (payingGrant{account: n.grant}); rc.admitted.Grant != want {
		t.Errorf("the ticket keeps grant %+v, want %+v", rc.admitted.Grant, want)
	}
	n.chain.land("")
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	if rc.payerAddr != n.payer.pub().String() {
		t.Errorf("payer = %q, want the agent", rc.payerAddr)
	}
	if sends, _ := n.chain.sendLog(); len(sends) == 0 {
		t.Error("the open was never sent")
	}
}

// The reserve reads the grant's own accounts on the deployment's program, and
// refuses with what they say.
func TestSolanaGrant_Refusals(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, n *solanaNode)
		want  grant.Reason
	}{
		{"no grant", func(t *testing.T, n *solanaNode) { n.useGrant(t, nil); delete(n.chain.Accounts, n.grant) }, grant.ReasonGrantNotFound},
		{"another agent's key", func(t *testing.T, n *solanaNode) { n.useGrant(t, nil); n.payer = newSolKey(t) }, grant.ReasonKeyNotFound},
		{"revoked", func(t *testing.T, n *solanaNode) {
			n.useGrant(t, func(g *zsescrow.Grant, _ *zsescrow.GrantKey) { g.Status = zsescrow.GrantRevoked })
		}, grant.ReasonGrantRevoked},
		{"another operator's", func(t *testing.T, n *solanaNode) {
			n.useGrant(t, func(g *zsescrow.Grant, _ *zsescrow.GrantKey) { g.Operators[0] = n.operatorID + 1 })
		}, grant.ReasonOperatorNotApproved},
		{"over the key's limit", func(t *testing.T, n *solanaNode) {
			n.useGrant(t, func(_ *zsescrow.Grant, k *zsescrow.GrantKey) { k.MaxPerTicket = 1 })
		}, grant.ReasonOverTicketLimit},
		{"no USDC", func(t *testing.T, n *solanaNode) {
			n.useGrant(t, nil)
			delete(n.chain.Accounts, n.d.TokenAccount(n.grant))
		}, grant.ReasonBalanceTooLow},
		// The program adds the Config's default grace, which a day alone fills.
		{"too long with the grace", func(t *testing.T, n *solanaNode) {
			n.useGrant(t, nil)
			n.config.DefaultGrace = grant.MaxTicketSeconds
		}, grant.ReasonTicketTooLong},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			tc.setup(t, n)
			wantRefused(t, postReserve(t, n.s, n.request(t)), http.StatusForbidden, string(tc.want))
			if n.chain.blockhashReads != 0 || n.s.tickets.Active() != 0 {
				t.Errorf("%d blockhash reads and %d slots for a refused reserve", n.chain.blockhashReads, n.s.tickets.Active())
			}
		})
	}
	for _, name := range []string{"42", solana.PublicKey{}.String()} {
		n := newSolanaAgentNode(t)
		req := n.request(t)
		req.GrantID = name
		wantRefused(t, postReserve(t, n.s, req), http.StatusBadRequest, "invalid_grant_id")
	}
}

// A free turn opens nothing, so it needs only a grant and key in use, whatever
// their limits, and counts against none.
func TestSolanaGrant_FreeTurn(t *testing.T) {
	n := newSolanaNode(t)
	n.useGrant(t, func(g *zsescrow.Grant, k *zsescrow.GrantKey) {
		g.Operators[0], g.DailyLimit = n.operatorID+1, 0
		k.MaxPerTicket, k.MaxOpenTickets = 0, 0
	})
	n.serveFree(t, 1000, 5)
	rec, id := n.reserveModel(t, freeModel)
	if rec.Code != http.StatusOK {
		t.Fatalf("free reserve: %d %s", rec.Code, rec.Body.String())
	}
	if resp := decodeReserveWith(t, rec, id); resp.PreSignedOpenTxn != "" {
		t.Error("a free turn was offered an open")
	}
	r := n.s.grants.lookup(grantUse(payingGrant{account: n.grant}, n.payer.pub().String()))
	if r == nil || r.key.OpenTickets != 0 {
		t.Errorf("the free turn was counted: %+v", r)
	}

	revoked := newSolanaNode(t)
	revoked.useGrant(t, func(_ *zsescrow.Grant, k *zsescrow.GrantKey) { k.Status = zsescrow.GrantRevoked })
	revoked.serveFree(t, 1000, 5)
	rec, _ = revoked.reserveModel(t, freeModel)
	wantRefused(t, rec, http.StatusForbidden, string(grant.ReasonKeyRevoked))
}

// A limit another ticket reached first refuses the open with the reason the
// reserve would have had. In preflight that strikes no one, since agents share a
// grant's limits. On chain it does: the open passed preflight, so the node has
// worked for it, and an agent that sends several at once could repeat that.
func TestSolanaGrant_OpenRefusals(t *testing.T) {
	instructionError := func(index int, code uint32) string {
		return fmt.Sprintf(`{"InstructionError":[%d,{"Custom":%d}]}`, index, code)
	}
	cases := []struct {
		name, txErr, want string
		strike            bool
	}{
		{"daily limit", instructionError(2, 6065), string(grant.ReasonOverGrantDailyLimit), true},
		// From open this is the payer's rent pool; from a grant, its deposit.
		{"deposit", instructionError(2, 6054), string(grant.ReasonDepositTooLow), true},
		{"program refusal", instructionError(2, 6000), "contract", false},
		// SPL Token's InsufficientFunds, raised inside open_from_grant.
		{"token program", instructionError(2, 1), "contract", false},
		{"a reason's code from another instruction", instructionError(1, 6065), "contract", false},
		{"no custom code", `{"InstructionError":[2,"MissingAccount"]}`, "contract", false},
		{"node short of SOL", `"InsufficientFundsForFee"`, "node_fee", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			strikes := func(n *solanaNode) {
				n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
			}
			struck := func(n *solanaNode) bool {
				banned, _ := n.s.penaltyBox.Banned(n.payer.pub().String())
				return banned
			}

			n := newSolanaAgentNode(t)
			strikes(n)
			rc := n.admit(t)
			n.chain.sendErr = preflightRefusal(tc.txErr)
			if class := refusalClass(t, n.s.verifyPaymentGroup(context.Background(), rc)); !strings.HasSuffix(class, "("+tc.want+")") {
				t.Errorf("preflight refusal %q, want %s", class, tc.want)
			}
			n.tracksEnd(t)

			landed := newSolanaAgentNode(t)
			strikes(landed)
			rc = landed.admit(t)
			landed.chain.sendErr = fmt.Errorf("connection reset")
			landed.chain.land(tc.txErr)
			if class := refusalClass(t, landed.s.verifyPaymentGroup(context.Background(), rc)); !strings.HasSuffix(class, "("+tc.want+")") {
				t.Errorf("landed refusal %q, want %s", class, tc.want)
			}
			landed.tracksEnd(t)
			if struck(n) {
				t.Error("a preflight refusal struck the agent")
			}
			if got := struck(landed); got != tc.strike {
				t.Errorf("a landed failure struck the agent = %v, want %v", got, tc.strike)
			}
		})
	}
}

// The node's endings send the refund and the rent to the grant and name the
// agent's key on it, read off the ticket alone: the ledger doesn't say.
func TestSolanaGrant_Endings(t *testing.T) {
	t.Run("ack", func(t *testing.T) {
		n := newSolanaAgentNode(t)
		rc, r := n.served(t)
		before, _ := n.chain.sendLog()
		ack := n.ackFor(t, rc, testOpenSeq, r)
		if w := n.postAck(t, rc.ticketID, ack); w.Code != http.StatusAccepted {
			t.Fatalf("settle ack = %d %s", w.Code, w.Body.String())
		}
		sends := n.preflightSends(len(before))
		if len(sends) != 1 {
			t.Fatalf("%d sends, want one settle", len(sends))
		}
		tx, err := solana.ParseTransaction(sends[0])
		if err != nil {
			t.Fatal(err)
		}
		agent := n.payer.pub()
		wantAccounts(t, tx, map[string]solana.PublicKey{
			"the grant": n.grant, "its USDC account": n.d.TokenAccount(n.grant), "the agent's key": n.d.GrantKey(n.grant, agent),
		}, map[string]solana.PublicKey{
			"the agent's USDC account": n.d.TokenAccount(agent), "the agent's rent pool": n.d.RentPool(agent),
		})
	})
	t.Run("lapse", func(t *testing.T) {
		n := newSolanaAgentNode(t)
		rc, r := n.servedForDriver(t)
		n.pendingLapseRow(t, rc, r)
		n.chain.onSend = func([]byte) { delete(n.chain.Accounts, n.ticketKey(t, rc)) }
		before, _ := n.chain.sendLog()
		n.driver(t, func() time.Time { return time.Now().Add(testPastDeadline) }).drainLapseReady(context.Background())
		sends := n.preflightSends(len(before))
		if len(sends) != 1 {
			t.Fatalf("%d sends, want one settle_lapsed", len(sends))
		}
		if msg, _ := n.sentMessage(t, sends[0]); !bytes.Equal(msg, n.endingMessage(t, nil, n.d.SettleLapsed(n.end(t, rc)))) {
			t.Error("the node sent another transaction than the grant's settle_lapsed")
		}
		if row := n.row(t, rc); row.Status != settlement.StatusSettled {
			t.Errorf("row = %s, want settled", row.Status)
		}
	})
	// A grant whose account can't take the refund forfeits it, as a payer's
	// does, so the ending passes the treasury's.
	t.Run("frozen grant account", func(t *testing.T) {
		n := newSolanaAgentNode(t)
		treasury := newSolKey(t).pub()
		n.chain.Accounts[n.d.Config()] = solanafake.ConfigAccount(n.d.Program, n.d.Mint, treasury)
		n.chain.Accounts[n.d.TokenAccount(n.grant)] = tokenAccount(n.d.Mint, n.grant, zsescrow.TokenFrozen)
		end := zsescrow.Ending{Payer: n.payer.pub(), Grant: n.grant}
		if err := n.s.solana.refundFallback(context.Background(), &end); err != nil {
			t.Fatal(err)
		}
		if end.Treasury != treasury || end.Fallback != zsescrow.FallbackWritable {
			t.Errorf("ending = %+v, want the treasury's account", end)
		}
	})
}

// wantAccounts checks which accounts tx names and which it doesn't.
func wantAccounts(t *testing.T, tx *solana.Transaction, present, absent map[string]solana.PublicKey) {
	t.Helper()
	named := map[solana.PublicKey]bool{}
	for _, k := range tx.Message.AccountKeys {
		named[k] = true
	}
	for what, k := range present {
		if !named[k] {
			t.Errorf("the transaction doesn't name %s", what)
		}
	}
	for what, k := range absent {
		if named[k] {
			t.Errorf("the transaction names %s", what)
		}
	}
}
