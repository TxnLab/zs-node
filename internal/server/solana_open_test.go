/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/abuse"
)

// admit reserves a ticket and returns the request context its sealed request
// would carry: the ticket consumed and the payer's completed open handed
// over.
func (n *solanaNode) admit(t *testing.T) *requestContext {
	t.Helper()
	// A fresh recipient each time, or the replay guard refuses a second
	// reserve.
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	req := n.request(t)
	req.ProxyRecipient = id.Recipient().String()
	rec := postReserve(t, n.s, n.sign(t, req))
	if rec.Code != http.StatusOK {
		t.Fatalf("reserve: %d %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserveWith(t, rec, id)
	offer, err := zsescrow.DecodeOpenOffer(resp.PreSignedOpenTxn)
	if err != nil {
		t.Fatal(err)
	}
	open, ref, err := zsescrow.EncodeOpenPayment(n.completeOpen(t, &resp.Ticket, offer))
	if err != nil {
		t.Fatal(err)
	}
	admitted, err := n.s.tickets.Consume(resp.Ticket.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	return &requestContext{ticketID: resp.Ticket.TicketID, txID: ref, openGroup: open, admitted: admitted}
}

func refusalClass(t *testing.T, err error) string {
	t.Helper()
	var refusal *paymentRefusal
	if !errors.As(err, &refusal) {
		t.Fatalf("verifyPaymentGroup = %v, want a payment refusal", err)
	}
	return refusal.Class
}

// The node sends the payer's open with preflight at processed, leaves the
// resending to itself, and admits the request on the RPC's acceptance.
func TestSolanaAdmission_SendsTheOpen(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	n.chain.land("")
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	if rc.payerAddr != n.payer.pub().String() {
		t.Errorf("payer = %q, want the reserved payer", rc.payerAddr)
	}
	sends, sent := n.chain.sendLog()
	if len(sends) == 0 {
		t.Fatal("the open was never sent")
	}
	if o := sends[0]; o.SkipPreflight || o.PreflightCommitment != rpc.Processed || o.MaxRetries == nil || *o.MaxRetries != 0 {
		t.Errorf("send options = %+v, want preflight at processed and no RPC resends", o)
	}
	tx, err := zsescrow.DecodeOpenPayment(rc.openGroup, rc.txID)
	if err != nil {
		t.Fatal(err)
	}
	if raw, _ := tx.MarshalBinary(); !bytes.Equal(sent[0], raw) {
		t.Error("the node sent other bytes than the payer's open")
	}
	if res, err := rc.solanaOpen.wait(context.Background()); err != nil || res.Err != nil {
		t.Errorf("the open's track = %+v, %v; want landed", res, err)
	}
}

// The payer's open must be the offer the node signed for its ticket, signed
// by the payer, and nothing else; a refusal sends nothing.
func TestSolanaAdmission_RefusesAnotherOpen(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, n *solanaNode, rc *requestContext)
		want  string
	}{
		{"no open", func(_ *testing.T, _ *solanaNode, rc *requestContext) { rc.openGroup = "" }, "missing payment_open"},
		{"no admitted ticket", func(_ *testing.T, _ *solanaNode, rc *requestContext) { rc.admitted = nil }, "no admitted ticket"},
		{"payment_ref not its signature", func(t *testing.T, n *solanaNode, rc *requestContext) {
			rc.txID = n.admit(t).txID
		}, "payment_open malformed"},
		{"another ticket's open", func(t *testing.T, n *solanaNode, rc *requestContext) {
			other := n.admit(t)
			rc.openGroup, rc.txID = other.openGroup, other.txID
		}, "not this ticket's open offer"},
		{"no offer on the ticket", func(_ *testing.T, _ *solanaNode, rc *requestContext) {
			rc.admitted.OpenOffer = solanaOffer{}
		}, "not this ticket's open offer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc := n.admit(t)
			tc.setup(t, n, rc)
			if class := refusalClass(t, n.s.verifyPaymentGroup(context.Background(), rc)); !strings.Contains(class, tc.want) {
				t.Errorf("refusal %q, want %q", class, tc.want)
			}
			if sends, _ := n.chain.sendLog(); len(sends) != 0 {
				t.Errorf("%d sends after a refusal", len(sends))
			}
		})
	}
}

func preflightRefusal(txErr string) error {
	return &rpc.Error{Method: "sendTransaction", Code: rpc.CodePreflightFailure, Message: "Transaction simulation failed",
		Data: json.RawMessage(`{"err":` + txErr + `}`)}
}

// A preflight refusal names its cause, and strikes the payer only when the
// payer's own funds fell short.
func TestSolanaAdmission_PreflightRefusals(t *testing.T) {
	cases := []struct {
		name, txErr, want string
		strike            bool
	}{
		{"usdc short", `{"InstructionError":[2,{"Custom":1}]}`, "usdc_insufficient", true},
		{"rent pool short", `{"InstructionError":[3,{"Custom":6054}]}`, "rent_pool", true},
		{"no rent pool", `{"InstructionError":[3,{"Custom":3012}]}`, "rent_pool", true},
		{"usdc account frozen", `{"InstructionError":[2,{"Custom":17}]}`, "usdc_transfer", false},
		{"program refusal", `{"InstructionError":[3,{"Custom":6000}]}`, "contract", false},
		// SPL Token's InsufficientFunds code, but on the open, not the transfer.
		{"code 1 on the open", `{"InstructionError":[3,{"Custom":1}]}`, "contract", false},
		{"3012 on the transfer", `{"InstructionError":[2,{"Custom":3012}]}`, "usdc_transfer", false},
		{"node short of SOL", `"InsufficientFundsForFee"`, "node_fee", false},
		{"node left below rent", `{"InsufficientFundsForRent":{"account_index":0}}`, "node_fee", false},
		{"node account missing", `"AccountNotFound"`, "node_fee", false},
		{"blockhash gone", `"BlockhashNotFound"`, "blockhash_expired", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
			rc := n.admit(t)
			n.chain.sendErr = preflightRefusal(tc.txErr)
			err := n.s.verifyPaymentGroup(context.Background(), rc)
			if class := refusalClass(t, err); !strings.Contains(class, "("+tc.want+")") {
				t.Errorf("refusal %q, want category %s", class, tc.want)
			}
			var refusal *paymentRefusal
			if !errors.As(err, &refusal) || refusal.Reason != tc.want {
				t.Errorf("refusal %+v, want reason %s", refusal, tc.want)
			}
			if banned, _ := n.s.penaltyBox.Banned(n.payer.pub().String()); banned != tc.strike {
				t.Errorf("payer struck = %v, want %v", banned, tc.strike)
			}
			if rc.solanaOpen != nil {
				t.Error("a refused open is being followed")
			}
			n.tracksEnd(t)
		})
	}
}

// tracksEnd fails t unless every open's watch and resending has ended on
// its own: the node doesn't land an open it refused.
func (n *solanaNode) tracksEnd(t *testing.T) {
	t.Helper()
	ended := make(chan struct{})
	go func() {
		n.s.solana.tracks.Wait()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Error("the node is still following a refused open")
	}
}

// An open the cluster already has is admitted: the node's own resend of a
// landed open simulates as AlreadyProcessed.
func TestSolanaAdmission_AlreadyProcessedIsAdmitted(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	n.chain.sendErr = preflightRefusal(`"AlreadyProcessed"`)
	n.chain.land("")
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
}

// A send that failed without a verdict may still have reached the cluster:
// the request is admitted if the open lands at confirmed within the
// admission window, and refused if it doesn't. The node resends nothing
// before it admits.
func TestSolanaAdmission_SendWithoutAVerdict(t *testing.T) {
	t.Run("lands", func(t *testing.T) {
		n := newSolanaNode(t)
		rc := n.admit(t)
		n.chain.sendErr = errors.New("connection reset")
		n.chain.landAt(rpc.Confirmed, "")
		if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
			t.Fatalf("verifyPaymentGroup: %v", err)
		}
	})
	// An RPC error that isn't a failed simulation (a node behind, a rate
	// limit) is no verdict on the open either.
	t.Run("rpc error, lands", func(t *testing.T) {
		n := newSolanaNode(t)
		rc := n.admit(t)
		n.chain.sendErr = &rpc.Error{Method: "sendTransaction", Code: -32005, Message: "Node is unhealthy"}
		n.chain.landAt(rpc.Confirmed, "")
		if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
			t.Fatalf("verifyPaymentGroup: %v", err)
		}
	})
	// A failure that lands is named the way a preflight refusal is, so a pool
	// shortfall reaches the payer as rent_pool either way.
	for _, tc := range []struct{ txErr, reason string }{
		{`{"InstructionError":[2,{"Custom":1}]}`, "usdc_insufficient"},
		{`{"InstructionError":[3,{"Custom":6054}]}`, "rent_pool"},
	} {
		t.Run("lands and fails: "+tc.reason, func(t *testing.T) {
			n := newSolanaNode(t)
			rc := n.admit(t)
			n.chain.sendErr = errors.New("connection reset")
			n.chain.landAt(rpc.Confirmed, tc.txErr)
			err := n.s.verifyPaymentGroup(context.Background(), rc)
			if class := refusalClass(t, err); class != "open failed on chain ("+tc.reason+")" {
				t.Errorf("refusal %q", class)
			}
			var refusal *paymentRefusal
			if !errors.As(err, &refusal) || refusal.Reason != tc.reason {
				t.Errorf("reason = %+v, want %s", refusal, tc.reason)
			}
		})
	}
	t.Run("never lands", func(t *testing.T) {
		n := newSolanaNode(t)
		n.s.cfg.Zs.MempoolPollTimeout = 100 * time.Millisecond
		rc := n.admit(t)
		n.chain.sendErr = errors.New("connection reset")
		if class := refusalClass(t, n.s.verifyPaymentGroup(context.Background(), rc)); !strings.Contains(class, "not landed in time") {
			t.Errorf("refusal %q", class)
		}
		n.tracksEnd(t)
		if sends, _ := n.chain.sendLog(); len(sends) != 1 {
			t.Errorf("%d sends, want the one preflight send", len(sends))
		}
	})
}

// Under the strict policy the work waits for the open to land, and an open
// that fails or expires is refused before any of it.
func TestSolanaAdmission_Strict(t *testing.T) {
	cases := []struct {
		name  string
		chain func(c *reserveChain)
		want  string
	}{
		{"landed", func(c *reserveChain) { c.land("") }, ""},
		{"landed and failed", func(c *reserveChain) { c.land(`{"InstructionError":[2,{"Custom":1}]}`) }, "open failed on chain"},
		// The offer's blockhash lasts to height 900.
		{"expired", func(c *reserveChain) { c.setHeight(901) }, "open expired without landing"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.solana.rail.Strict = true
			rc := n.admit(t)
			tc.chain(n.chain)
			err := n.s.verifyPaymentGroup(context.Background(), rc)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("verifyPaymentGroup: %v", err)
				}
				return
			}
			if class := refusalClass(t, err); !strings.Contains(class, tc.want) {
				t.Errorf("refusal %q, want %q", class, tc.want)
			}
		})
	}
	// A request that gives up first is refused, and the node stops landing
	// its open.
	t.Run("request gives up", func(t *testing.T) {
		n := newSolanaNode(t)
		n.s.solana.rail.Strict = true
		rc := n.admit(t)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if class := refusalClass(t, n.s.verifyPaymentGroup(ctx, rc)); !strings.Contains(class, "not landed in time") {
			t.Errorf("refusal %q", class)
		}
		n.tracksEnd(t)
	})
}

// A failure that lands ends the watch at confirmed, without waiting for the
// commitment.
func TestSolanaOpen_LandedFailureEndsAtConfirmed(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	n.chain.landAt(rpc.Confirmed, `{"InstructionError":[3,{"Custom":6054}]}`)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if res, err := rc.solanaOpen.wait(ctx); err != nil || res.Err == nil {
		t.Errorf("track = %+v, %v; want landed and failed", res, err)
	}
}

// An open that lands at confirmed needs no more resending, while the watch
// goes on to the commitment.
func TestSolanaOpen_StopsResendingOnceLanded(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	n.chain.landAt(rpc.Confirmed, "")
	if res, err := rc.solanaOpen.waitLanded(context.Background()); err != nil || res.Err != nil {
		t.Fatalf("landed = %+v, %v", res, err)
	}
	// A resend already under way when the open landed may still finish.
	time.Sleep(100 * time.Millisecond)
	before, _ := n.chain.sendLog()
	time.Sleep(openRebroadcastInterval + 500*time.Millisecond)
	if after, _ := n.chain.sendLog(); len(after) != len(before) {
		t.Errorf("%d resends after the open landed", len(after)-len(before))
	}
	select {
	case <-rc.solanaOpen.done:
		t.Error("the watch ended at confirmed; want it to go on to finalized")
	default:
	}
}

// The penalty box credits a Solana payer as paid once its open lands, not at
// admission, and strikes one whose open landed and failed for want of its
// funds.
func TestSolanaOpen_PenaltyBoxWaitsForTheLanding(t *testing.T) {
	cases := []struct {
		name  string
		chain func(c *reserveChain)
		// A ratio-tripping abandon bans a payer with no paid open.
		abandon bool
		banned  bool
	}{
		{"not landed", func(*reserveChain) {}, true, true},
		{"landed", func(c *reserveChain) { c.land("") }, true, false},
		{"landed and failed, payer short", func(c *reserveChain) { c.landAt(rpc.Confirmed, `{"InstructionError":[2,{"Custom":1}]}`) }, false, true},
		{"landed and failed, node short", func(c *reserveChain) { c.landAt(rpc.Confirmed, `"InsufficientFundsForFee"`) }, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, AbandonWeight: 1, AbandonFloor: 1, AbandonRatio: 0.6,
				BanBase: time.Hour, MaxBan: time.Hour}, nil)
			rc := n.admit(t)
			if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
				t.Fatalf("verifyPaymentGroup: %v", err)
			}
			n.s.recordPaidOpen(rc)
			tc.chain(n.chain)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			_, _ = rc.solanaOpen.wait(ctx)
			payer := n.payer.pub().String()
			if tc.abandon {
				n.s.penaltyBox.RecordAbandon(payer)
			}
			if banned, _ := n.s.penaltyBox.Banned(payer); banned != tc.banned {
				t.Errorf("payer banned = %v, want %v", banned, tc.banned)
			}
		})
	}
}

// The paid credit needs proof on both sides: an open that landed, from a
// payer whose reserve was signed. A watch that ended without a landing
// (expired, or an RPC that stayed down) proves nothing paid.
func TestSettleSolanaOpen_CreditsOnlyAProvenLanding(t *testing.T) {
	cases := []struct {
		name     string
		watchErr error // how the watch ended; nil is landed
		proven   bool
		credit   bool
	}{
		{"landed", nil, true, true},
		{"expired", rpc.ErrExpired, true, false},
		{"watch timed out", context.DeadlineExceeded, true, false},
		{"unsigned reserve", nil, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, AbandonWeight: 1, AbandonFloor: 1, AbandonRatio: 0.6,
				BanBase: time.Hour, MaxBan: time.Hour}, nil)
			rc := n.admit(t)
			rc.admitted.SigVerified = tc.proven
			n.s.settleSolanaOpen(rc)(&openTrack{err: tc.watchErr})
			// A ratio-tripping abandon bans a payer with no paid open.
			payer := n.payer.pub().String()
			n.s.penaltyBox.RecordAbandon(payer)
			if banned, _ := n.s.penaltyBox.Banned(payer); banned == tc.credit {
				t.Errorf("payer credited = %v, want %v", !banned, tc.credit)
			}
		})
	}
}

// Under parity the watchdog cancels the work once the open is proven not to
// settle, and only then.
func TestSolanaOpenWatchdog(t *testing.T) {
	cases := []struct {
		name   string
		chain  func(c *reserveChain)
		cancel bool
	}{
		{"landed", func(c *reserveChain) { c.land("") }, false},
		{"landed and failed", func(c *reserveChain) { c.land(`{"InstructionError":[3,{"Custom":6054}]}`) }, true},
		{"expired", func(c *reserveChain) { c.setHeight(901) }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			rc := n.admit(t)
			if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
				t.Fatalf("verifyPaymentGroup: %v", err)
			}
			ctx := n.s.startOpenWatchdog(context.Background(), rc)
			tc.chain(n.chain)
			if _, err := rc.solanaOpen.wait(context.Background()); err != nil && !errors.Is(err, rpc.ErrExpired) {
				t.Fatal(err)
			}
			if got := openUnconfirmed(ctx, rc); got != tc.cancel {
				t.Errorf("work cancelled = %v, want %v", got, tc.cancel)
			}
		})
	}
}

// The watchdog's halt doesn't stop the open's track: the node resends the
// open until it lands even after the work has ended.
func TestSolanaOpen_ResendsUntilItLands(t *testing.T) {
	n := newSolanaNode(t)
	rc := n.admit(t)
	if err := n.s.verifyPaymentGroup(context.Background(), rc); err != nil {
		t.Fatalf("verifyPaymentGroup: %v", err)
	}
	n.s.startOpenWatchdog(context.Background(), rc)
	rc.haltOpenWatch()
	deadline := time.Now().Add(2 * openRebroadcastInterval)
	for {
		sends, sent := n.chain.sendLog()
		if len(sends) >= 2 {
			if !sends[1].SkipPreflight || !bytes.Equal(sent[1], sent[0]) {
				t.Errorf("resend %+v, want the same bytes without preflight", sends[1])
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d sends after %v; want a resend", len(sends), 2*openRebroadcastInterval)
		}
		time.Sleep(50 * time.Millisecond)
	}
	n.chain.land("")
	if res, err := rc.solanaOpen.wait(context.Background()); err != nil || res.Err != nil {
		t.Errorf("track = %+v, %v; want landed", res, err)
	}
}
