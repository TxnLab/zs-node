/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/freecredit"
	"github.com/TxnLab/zerosignal/go/grant"
	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"
	"github.com/TxnLab/zerosignal/go/wire"
	"github.com/TxnLab/zerosignal/go/zs"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/settlement"
)

const payerReply = "hello from the node"

// payerKey is a solKey as the SDK's Solana signer.
type payerKey struct{ solKey }

func (k payerKey) Address() string { return k.pub().String() }

// payerNode is this node registered and listening on the cluster as a
// payer finds it, with what runDaemon wires for a Solana node: a real
// ephemeral manager over the signing key, the ledger, the driver and the
// payouts.
type payerNode struct {
	*solanaNode
	owner   solKey
	driver  *SolanaDriver
	payouts *SolanaPayouts
	relayed relayedPaths
}

// relayedPaths counts the relay requests a node took by the path each
// forwarded to, so a test can tell the turn crossed it and not only a probe.
type relayedPaths struct {
	mu sync.Mutex
	n  map[string]int
}

func (r *relayedPaths) serve(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == wire.RelayPath {
			r.mu.Lock()
			if r.n == nil {
				r.n = map[string]int{}
			}
			r.n[req.Header.Get(wire.RelayPathHeader)]++
			r.mu.Unlock()
		}
		h.ServeHTTP(w, req)
	})
}

// missing is those of a paid turn's paths no relay request forwarded to.
func (r *relayedPaths) missing() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, p := range []string{"/v1/zs/reserve", "/v1/chat/completions", wire.SettleAckPath} {
		if r.n[p] == 0 {
			out = append(out, p)
		}
	}
	return out
}

func (l *localnet) payerNode(t *testing.T, ctx context.Context, payerUSDC uint64) *payerNode {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	n := &payerNode{solanaNode: &solanaNode{node: newSolKey(t), payer: newSolKey(t), d: l.d, config: l.config}, owner: newSolKey(t)}
	for _, k := range []solKey{n.owner, n.node, n.payer} {
		l.airdrop(t, ctx, k.pub(), 2_000_000_000)
	}
	l.mintUSDC(t, ctx, n.owner.pub(), l.config.OperatorStake+l.config.NodeStake)
	l.mintUSDC(t, ctx, n.payer.pub(), payerUSDC)
	n.operatorID, n.nodeID = l.registerAt(t, ctx, n.owner, n.node.pub(), "http://"+ln.Addr().String())
	if n.deployment, err = ticket.SolanaDeploymentID(l.genesis[:], l.d.Program[:]); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID:         n.operatorID,
		NodeID:             n.nodeID,
		SigningAddr:        n.node.pub().String(),
		OwnerAddr:          n.owner.pub().String(),
		MaxActiveTickets:   4,
		TicketTTL:          30 * time.Second,
		MempoolPollTimeout: 10 * time.Second,
		MinCharge:          config.MinChargeConfig{Lamports: 20_000},
		// Every node here listens on loopback, which the relay's SSRF guard
		// refuses.
		AllowPrivateRelayTargets: true,
		Models: map[string]config.ModelConfig{
			"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
			freeModel:  {Pricing: &config.ModelPricing{InputRate: config.Rate(0), OutputRate: config.Rate(0)}},
		},
	}}
	eph, err := NewEphemeralManager(n.node, cfg.Zs.SigningAddr, n.operatorID, n.nodeID, n.deployment, log)
	if err != nil {
		t.Fatal(err)
	}
	reply, _ := json.Marshal(map[string]any{
		"id": "chatcmpl-1", "object": "chat.completion", "model": "gpt-test",
		"choices": []any{map[string]any{"index": 0, "message": map[string]string{"role": "assistant", "content": payerReply}, "finish_reason": "stop"}},
		"usage":   map[string]int{"prompt_tokens": 12, "completion_tokens": 5, "total_tokens": 17},
	})
	chunk, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": map[string]string{"content": payerReply}}}})
	provider := &fakeProvider{chatResp: reply, chatFrames: [][]byte{
		chunk,
		[]byte(`{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`),
		[]byte(`{"choices":[],"usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17}}`),
		[]byte("[DONE]"),
	}}
	n.s = NewWithOptions(cfg, log, provider, nil, Options{
		Solana: &SolanaRail{
			RPC: l.rpc, PubSubURL: l.pubsubURL(t), Program: l.d.Program, Config: l.config,
			Signing: n.node.pub(), Keys: n.node, SOLUSD: newFakeOracle(testSOLUSD),
			FreeDailyTokens: 1_000_000, FreeMaxInFlight: 2,
		},
		Ephemeral:    eph,
		Deployment:   n.deployment,
		AnswerSigner: n.node,
		Settlement:   settlement.NewMemoryStore(),
	})
	// The node watches the payer's open and its own settle on the
	// validator's websocket, as a daemon does.
	waitFor(t, "the validator's websocket", func() bool { return n.s.solana.pubsub.current() != nil })

	runCtx, stop := context.WithCancel(context.Background())
	eph.Start(runCtx)
	if n.driver, err = n.s.NewSolanaDriver(SolanaDriverConfig{Log: log, PollInterval: 200 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if n.payouts, err = n.s.NewSolanaPayouts(time.Hour, 1, log); err != nil {
		t.Fatal(err)
	}
	// In startSolanaSettlement's order, so Recover runs against the real
	// program on an empty ledger.
	if err := n.driver.Recover(runCtx); err != nil {
		t.Fatalf("Recover: %v", err)
	}
	n.driver.Start(runCtx)
	srv := &http.Server{Handler: n.relayed.serve(n.s.HTTPServer().Handler)}
	go func() { _ = srv.Serve(ln) }()
	// runDaemon's order: the listeners, then the driver, then the rail.
	t.Cleanup(func() {
		_ = srv.Close()
		stop()
		n.driver.Stop()
		n.s.Close()
	})
	return n
}

func (n *payerNode) client(t *testing.T, ctx context.Context, l *localnet) *zs.Client {
	t.Helper()
	// One node can't be its own relay.
	return l.payerClient(t, ctx, n.payer, zs.PrivacyDirect, n.operatorID)
}

// payerClient is proto's Go payer signing as payer, discovering only the
// operators ids names.
func (l *localnet) payerClient(t *testing.T, ctx context.Context, payer solKey, privacy zs.Privacy, ids ...uint64) *zs.Client {
	t.Helper()
	return l.payerClientWith(t, ctx, payer, privacy, nil, ids...)
}

// payerClientWith is payerClient on a Config edit changes.
func (l *localnet) payerClientWith(t *testing.T, ctx context.Context, payer solKey, privacy zs.Privacy, edit func(*zs.Config), ids ...uint64) *zs.Client {
	t.Helper()
	cfg := zs.Config{
		SolanaSigner: payerKey{payer},
		Network: zs.Network{Rail: ticket.RailSolana, Solana: zs.SolanaNetwork{
			Cluster: zs.SolanaClusterLocalnet, RPCEndpoint: l.endpoint, Program: l.d.Program,
		}},
		Privacy:           privacy,
		AllowPrivateHosts: new(true),
		DisableTEE:        true,
		Discovery:         zs.Discovery{OperatorIDs: ids},
	}
	if edit != nil {
		edit(&cfg)
	}
	c, err := zs.New(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

// The Go SDK's Solana payer against this node on a local validator. The
// payer finds the node on chain, reserves, opens, reads the reply and checks
// the node's receipt, and acks it; the node's settle on the ack closes the
// ticket, the payer pays the receipt and its fee, the driver records the row
// settled, and the payouts move the node's accrual to its owner. Every other
// test drives one half against the other's fixture.
func TestSolanaLocalnet_PayerEndToEnd(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "buffered", true: "streamed"}[stream], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			l := dialLocalnet(t, ctx)
			const funded = 1_000_000
			n := l.payerNode(t, ctx, funded)
			c := n.client(t, ctx, l)

			body, _ := json.Marshal(map[string]any{
				"model":      "gpt-test",
				"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
				"max_tokens": 50,
				"stream":     stream,
			})
			s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
			text, err := s.Text()
			if err != nil {
				t.Fatalf("turn: %v", err)
			}
			set, err := s.Wait(ctx)
			if err != nil {
				t.Fatalf("settle: %v", err)
			}
			if text != payerReply {
				t.Errorf("text = %q, want %q", text, payerReply)
			}
			if set.Kind != zs.SettleAtomic || set.Frozen {
				t.Errorf("settlement = %+v, want the node's settle on the payer's ack", set)
			}

			var row settlement.Entry
			for {
				row, err = n.s.settlement.Get(ctx, set.TicketID)
				if err != nil {
					t.Fatal(err)
				}
				if row.Status == settlement.StatusSettled {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatalf("row is %s (%s), want settled", row.Status, row.LastError)
				case <-time.After(500 * time.Millisecond):
				}
			}
			fees := settle.ComputeFeeBreakdown(row.Receipt.AmountCharged, row.MaxPrice, uint64(l.config.FeeBps), 0)
			if paid := funded - l.usdc(t, ctx, n.payer.pub()); paid != fees.TotalDebit {
				t.Errorf("the payer paid %d, want the receipt's %d and its fee, %d", paid, row.Receipt.AmountCharged, fees.TotalDebit)
			}

			before := l.usdc(t, ctx, n.owner.pub())
			n.payouts.runOnce(ctx)
			if got := l.usdc(t, ctx, n.owner.pub()) - before; got != row.Receipt.AmountCharged {
				t.Errorf("the owner was paid %d, want the receipt's %d", got, row.Receipt.AmountCharged)
			}
			// The validator's own notifications decided the node's watches:
			// a notification the client misread would leave every watch to
			// the poll beside it, and this turn would pass a second slower.
			if n.s.solana.pubsub.notified.Load() == 0 {
				t.Error("no watch was decided by a notification from the validator")
			}
		})
	}
}

// A free turn through the real program opens nothing: the payer's reply and
// zero receipt arrive with no ticket account, no settlement and no ledger
// row, the payer's USDC is untouched, and the receipt's tokens spend the
// node's free budget.
func TestSolanaLocalnet_PayerFreeTurn(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(map[bool]string{false: "buffered", true: "streamed"}[stream], func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
			defer cancel()
			l := dialLocalnet(t, ctx)
			const funded = 1_000_000
			n := l.payerNode(t, ctx, funded)
			c := n.client(t, ctx, l)

			body, _ := json.Marshal(map[string]any{
				"model":      freeModel,
				"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
				"max_tokens": 50,
				"stream":     stream,
			})
			s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
			var text string
			var committed []zs.PaymentCommitted
			for ev, err := range s.Events() {
				if err != nil {
					t.Fatalf("turn: %v", err)
				}
				switch ev := ev.(type) {
				case zs.TextDelta:
					text += ev.Delta
				case zs.PaymentCommitted:
					committed = append(committed, ev)
				}
			}
			set, err := s.Wait(ctx)
			if err != nil {
				t.Fatalf("settle: %v", err)
			}
			if text != payerReply {
				t.Errorf("text = %q, want %q", text, payerReply)
			}
			if set.Kind != zs.SettleNone {
				t.Errorf("settlement = %+v, want none", set)
			}
			if len(committed) != 1 || committed[0].OpenTxID != "" || committed[0].NetworkFees != 0 {
				t.Fatalf("committed %+v, want one with no open", committed)
			}
			id, err := parseSolanaTicketID(committed[0].TicketID)
			if err != nil {
				t.Fatal(err)
			}
			if tk, err := n.s.solana.readTicket(ctx, n.operatorID, n.nodeID, id, 0); err != nil || tk != nil {
				t.Errorf("ticket account %+v, %v; want none", tk, err)
			}
			if _, err := n.s.settlement.Get(ctx, committed[0].TicketID); !errors.Is(err, settlement.ErrNotFound) {
				t.Errorf("ledger row for a free turn: %v", err)
			}
			if got := l.usdc(t, ctx, n.payer.pub()); got != funded {
				t.Errorf("the payer holds %d USDC, want its %d untouched", got, funded)
			}
			if got := testutil.ToFloat64(n.s.cm.freeTokens); got != 17 {
				t.Errorf("free tokens counted %v, want the receipt's 17", got)
			}
		})
	}
}

// localIssuer is an issuer the payer reaches in process, counting its calls.
type localIssuer struct {
	*testIssuer
	t       *testing.T
	mu      sync.Mutex
	dayKeys int
	issues  int
}

func (is *localIssuer) DayKey(_ context.Context, dep ticket.DeploymentID, epoch freecredit.Epoch) (freecredit.DayKeyCert, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.dayKeys++
	if dep != is.dep {
		return freecredit.DayKeyCert{}, errors.New("another deployment")
	}
	return is.signer(is.t, epoch).Key().Cert(), nil
}

func (is *localIssuer) Issue(_ context.Context, _ ticket.DeploymentID, epoch freecredit.Epoch, blinded [][]byte) ([][]byte, error) {
	is.mu.Lock()
	defer is.mu.Unlock()
	is.issues++
	out := make([][]byte, len(blinded))
	for i, b := range blinded {
		sig, err := is.signer(is.t, epoch).Sign(b)
		if err != nil {
			return nil, err
		}
		out[i] = sig
	}
	return out, nil
}

// An agent key with no account on chain buys a turn from a grant through the
// real program: the node opens the ticket from the grant, the agent's ack
// settles it, the refund goes back to the grant, and the agent still has no
// account. Once the owner lowers the key's limit, the node refuses a reserve
// with the grant's reason, read from the program's own accounts.
func TestSolanaLocalnet_AgentSpendsFromAGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.payerNode(t, ctx, 0)
	const funded = 1_000_000
	agent, grantOwner := newSolKey(t), newSolKey(t)
	account := l.d.Grant(grantOwner.pub(), 1)
	expires := time.Now().Add(time.Hour).Unix()
	limits := zsescrow.GrantKeyLimits{ExpiresAt: expires, MaxPerTicket: funded, DailyLimit: math.MaxUint64, TotalLimit: math.MaxUint64, MaxOpenTickets: 2}
	l.airdrop(t, ctx, grantOwner.pub(), 2_000_000_000)
	l.send(t, ctx, []solana.Instruction{
		l.d.CreateGrant(grantOwner.pub(), 1, zsescrow.GrantTerms{ExpiresAt: expires, DailyLimit: math.MaxUint64}),
		l.d.AddGrantKey(grantOwner.pub(), account, agent.pub(), limits),
		solana.SystemTransfer(grantOwner.pub(), account, 2*l.ticketRent(t, ctx)),
	}, grantOwner)
	l.mintUSDC(t, ctx, account, funded)

	c := l.payerClientWith(t, ctx, agent, zs.PrivacyDirect, func(cfg *zs.Config) { cfg.GrantID = account.String() }, n.operatorID)
	body, _ := json.Marshal(map[string]any{
		"model":      "gpt-test",
		"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
		"max_tokens": 50,
	})
	s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
	text, err := s.Text()
	if err != nil {
		t.Fatalf("turn: %v", err)
	}
	set, err := s.Wait(ctx)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if text != payerReply {
		t.Errorf("text = %q, want %q", text, payerReply)
	}
	if set.Kind != zs.SettleAtomic || set.Frozen {
		t.Errorf("settlement = %+v, want the node's settle on the agent's ack", set)
	}
	n.waitSettled(t, ctx, set.TicketID)
	row, err := n.s.settlement.Get(ctx, set.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	fees := settle.ComputeFeeBreakdown(row.Receipt.AmountCharged, row.MaxPrice, uint64(l.config.FeeBps), 0)
	if paid := funded - l.usdc(t, ctx, account); paid != fees.TotalDebit {
		t.Errorf("the grant paid %d, want the receipt's %d and its fee, %d", paid, row.Receipt.AmountCharged, fees.TotalDebit)
	}
	if _, err := l.rpc.GetAccountInfo(ctx, agent.pub(), rpc.Confirmed); !errors.Is(err, rpc.ErrNotFound) {
		t.Errorf("the agent's account = %v, want none", err)
	}

	limits.TotalLimit = 1
	l.send(t, ctx, []solana.Instruction{l.d.UpdateGrantKey(grantOwner.pub(), account, agent.pub(), limits)}, grantOwner)
	// Asked directly, since the payer reads the limit itself and wouldn't ask,
	// and by a gate with no reading from before the change.
	n.payer, n.grant = agent, account
	n.s.grants = newGrantGate(solanaGrants(l.rpc, l.d), nil)
	wantRefused(t, postReserve(t, n.s, n.request(t)), http.StatusForbidden, string(grant.ReasonOverKeyTotalLimit))
}

// Proto's Go payer fetches credits from an issuer the node advertises and
// spends one on each free turn: the node verifies each against the real
// deployment and its own routing pair, spends it at the turn, and counts the
// turn's tokens as credited. One fetch serves both turns.
func TestSolanaLocalnet_PayerSpendsAFreeCredit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	n := l.payerNode(t, ctx, 1_000_000)
	is := &localIssuer{testIssuer: newTestIssuer(t, n.deployment), t: t}
	n.trust(nil, is.key())
	c := l.payerClientWith(t, ctx, n.payer, zs.PrivacyDirect, func(cfg *zs.Config) {
		cfg.FreeCredits = zs.FreeCredits{Issuers: map[string]zs.CreditIssuer{base64.StdEncoding.EncodeToString(is.key()): is}}
	}, n.operatorID)
	for i := range 2 {
		body, _ := json.Marshal(map[string]any{
			"model":      freeModel,
			"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
			"max_tokens": 50,
		})
		s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
		var text string
		for ev, err := range s.Events() {
			if err != nil {
				t.Fatalf("turn %d: %v", i, err)
			}
			if d, ok := ev.(zs.TextDelta); ok {
				text += d.Delta
			}
		}
		if _, err := s.Wait(ctx); err != nil {
			t.Fatalf("turn %d: %v", i, err)
		}
		if text != payerReply {
			t.Errorf("turn %d: text = %q, want %q", i, text, payerReply)
		}
	}
	n.s.freeCredits.mu.Lock()
	spent := len(n.s.freeCredits.spent)
	n.s.freeCredits.mu.Unlock()
	if spent != 2 {
		t.Errorf("%d credits spent, want one a turn", spent)
	}
	if got := testutil.ToFloat64(n.s.cm.freeCredits.WithLabelValues("accepted")); got != 2 {
		t.Errorf("accepted %v, want 2", got)
	}
	n.s.freeBudget.mu.Lock()
	total, uncredited := n.s.freeBudget.spent, n.s.freeBudget.spentUncredited
	n.s.freeBudget.mu.Unlock()
	if total == 0 || uncredited != 0 {
		t.Errorf("budget spent %d, %d uncredited; want the turns' tokens, none uncredited", total, uncredited)
	}
	is.mu.Lock()
	defer is.mu.Unlock()
	if is.dayKeys != 1 || is.issues != 1 {
		t.Errorf("%d day-key reads, %d issues; want one each, the batch serving both turns", is.dayKeys, is.issues)
	}
}

// A payer that requires a relay reaches a Solana node through another,
// whose directory is the program's Node accounts: the turn, the receipt
// and the ack all cross it, and the target's settle closes the ticket.
func TestSolanaLocalnet_PayerThroughARelay(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	a, b := l.payerNode(t, ctx, 0), l.payerNode(t, ctx, 1_000_000)
	c := l.payerClient(t, ctx, b.payer, zs.PrivacyRelayRequired, a.operatorID, b.operatorID)

	body, _ := json.Marshal(map[string]any{
		"model":      "gpt-test",
		"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
		"max_tokens": 50,
	})
	s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
	text, err := s.Text()
	if err != nil {
		t.Fatalf("turn: %v", err)
	}
	set, err := s.Wait(ctx)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if text != payerReply || set.Kind != zs.SettleAtomic {
		t.Fatalf("text %q, settlement %+v; want the reply and the node's settle on the ack", text, set)
	}
	target, relay := a, b
	if _, err := a.s.settlement.Get(ctx, set.TicketID); err != nil {
		target, relay = b, a
	}
	if _, err := target.s.settlement.Get(ctx, set.TicketID); err != nil {
		t.Fatalf("neither node's ledger holds the ticket: %v", err)
	}
	if m := relay.relayed.missing(); len(m) > 0 {
		t.Errorf("operator %d served the ticket, and operator %d relayed none of %v", target.operatorID, relay.operatorID, m)
	}
	target.waitSettled(t, ctx, set.TicketID)
}

func (n *payerNode) waitSettled(t *testing.T, ctx context.Context, ticketID string) {
	t.Helper()
	for {
		row, err := n.s.settlement.Get(ctx, ticketID)
		if err != nil {
			t.Fatal(err)
		}
		if row.Status == settlement.StatusSettled {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("row is %s (%s), want settled", row.Status, row.LastError)
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// relayOnlyNode registers a node and serves it as runDaemon does under
// zs.relay_only: no provider, ledger, oracle or ephemeral key, only the rail.
// It returns the operator id and the relay requests it took.
func (l *localnet) relayOnlyNode(t *testing.T, ctx context.Context) (uint64, *relayedPaths) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	owner, node := newSolKey(t), newSolKey(t)
	for _, k := range []solKey{owner, node} {
		l.airdrop(t, ctx, k.pub(), 2_000_000_000)
	}
	l.mintUSDC(t, ctx, owner.pub(), l.config.OperatorStake+l.config.NodeStake)
	operatorID, nodeID := l.registerAt(t, ctx, owner, node.pub(), "http://"+ln.Addr().String())
	deployment, err := ticket.SolanaDeploymentID(l.genesis[:], l.d.Program[:])
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID: operatorID, NodeID: nodeID,
		SigningAddr: node.pub().String(), OwnerAddr: owner.pub().String(),
		RelayOnly: true, AllowPrivateRelayTargets: true,
	}}
	s := NewWithOptions(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), nil, nil, Options{
		Solana:       &SolanaRail{RPC: l.rpc, Program: l.d.Program, Config: l.config, Signing: node.pub(), Keys: node},
		Deployment:   deployment,
		AnswerSigner: node,
	})
	relayed := &relayedPaths{}
	srv := &http.Server{Handler: relayed.serve(s.HTTPServer().Handler)}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		s.Close()
	})
	return operatorID, relayed
}

// A relay-only node on Solana carries a payer's turn to the node serving it.
func TestSolanaLocalnet_PayerThroughARelayOnlyNode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	l := dialLocalnet(t, ctx)
	target := l.payerNode(t, ctx, 1_000_000)
	relayID, relayed := l.relayOnlyNode(t, ctx)
	c := l.payerClient(t, ctx, target.payer, zs.PrivacyRelayRequired, target.operatorID, relayID)

	body, _ := json.Marshal(map[string]any{
		"model":      "gpt-test",
		"messages":   []any{map[string]string{"role": "user", "content": "say hello"}},
		"max_tokens": 50,
	})
	s := c.Stream(ctx, zs.Request{Endpoint: zs.EndpointChatCompletions, Body: body})
	text, err := s.Text()
	if err != nil {
		t.Fatalf("turn: %v", err)
	}
	set, err := s.Wait(ctx)
	if err != nil {
		t.Fatalf("settle: %v", err)
	}
	if text != payerReply || set.Kind != zs.SettleAtomic {
		t.Fatalf("text %q, settlement %+v; want the reply and the node's settle on the ack", text, set)
	}
	if m := relayed.missing(); len(m) > 0 {
		t.Errorf("the relay-only node relayed none of %v", m)
	}
	target.waitSettled(t, ctx, set.TicketID)
}
