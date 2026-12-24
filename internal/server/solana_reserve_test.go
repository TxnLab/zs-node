/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package server

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/TxnLab/zerosignal/go/inject"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/abuse"
	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/settlement"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

// solKey signs as one Solana address, for the node's keys and the payer's.
type solKey struct{ priv ed25519.PrivateKey }

func newSolKey(t *testing.T) solKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return solKey{priv}
}

func (k solKey) pub() solana.PublicKey { return solana.PublicKey(k.priv.Public().(ed25519.PublicKey)) }

func (k solKey) SignBytes(_ context.Context, addr string, msg []byte) ([]byte, error) {
	if addr != k.pub().String() {
		return nil, fmt.Errorf("solKey: unknown address %s", addr)
	}
	return ed25519.Sign(k.priv, msg), nil
}

func (k solKey) SignTransactionMessage(ctx context.Context, addr string, msg []byte) ([]byte, error) {
	return k.SignBytes(ctx, addr, msg)
}

// reserveChain is the fake cluster plus the blockhash read the offer makes
// and the open's send and watch.
type reserveChain struct {
	*solanafake.Chain
	blockhashReads int
	blockhashErr   error
	accountErr     error

	// The open's track reads these from its own goroutines.
	mu       sync.Mutex
	sendErr  error                // the preflight send's answer
	sends    []rpc.SendOptions    // every send, resends included
	sent     [][]byte             // their bytes
	status   *rpc.SignatureStatus // the open's status; nil for none
	height   uint64               // the cluster's block height
	statusFn func() *rpc.SignatureStatus
	minSlots []uint64 // each slot-aware read's minContextSlot
	// bySig answers for one signature ahead of status, which answers for
	// the rest; a nil entry is no status.
	bySig map[solana.Signature]*rpc.SignatureStatus
	// statusReads counts getSignatureStatuses calls.
	statusReads int
	// onSend, when set, runs on each preflight send that succeeds, outside
	// mu, as the cluster applying the transaction. It may write Accounts,
	// which has no lock: only the sender's goroutine reads it, and resends
	// skip preflight.
	onSend func(raw []byte)
}

func (c *reserveChain) SendTransaction(_ context.Context, raw []byte, o rpc.SendOptions) (solana.Signature, error) {
	c.mu.Lock()
	c.sends = append(c.sends, o)
	c.sent = append(c.sent, raw)
	err, onSend := c.sendErr, c.onSend
	c.mu.Unlock()
	if o.SkipPreflight {
		return solana.Signature{}, nil
	}
	if err == nil && onSend != nil {
		onSend(raw)
	}
	return solana.Signature{}, err
}

// statusFor sets sig's status apart from every other signature's.
func (c *reserveChain) statusFor(sig solana.Signature, st *rpc.SignatureStatus) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.bySig == nil {
		c.bySig = map[solana.Signature]*rpc.SignatureStatus{}
	}
	c.bySig[sig] = st
}

func (c *reserveChain) GetSignatureStatuses(_ context.Context, sigs []solana.Signature, _ bool) ([]*rpc.SignatureStatus, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.statusReads++
	if len(sigs) == 1 {
		if st, ok := c.bySig[sigs[0]]; ok {
			return []*rpc.SignatureStatus{st}, nil
		}
	}
	if c.statusFn != nil {
		return []*rpc.SignatureStatus{c.statusFn()}, nil
	}
	return []*rpc.SignatureStatus{c.status}, nil
}

func (c *reserveChain) GetBlockHeight(context.Context, rpc.Commitment) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

// land sets the open's status: landed at finalized, failed when txErr is
// set.
func (c *reserveChain) land(txErr string) { c.landAt(rpc.Finalized, txErr) }

// landAt sets the open's status: landed at cm, failed when txErr is set.
func (c *reserveChain) landAt(cm rpc.Commitment, txErr string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.status = &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: cm}
	if txErr != "" {
		c.status.Err = json.RawMessage(txErr)
	}
}

func (c *reserveChain) setHeight(h uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.height = h
}

func (c *reserveChain) sendLog() ([]rpc.SendOptions, [][]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.sends), slices.Clone(c.sent)
}

func (c *reserveChain) GetLatestBlockhash(context.Context, rpc.Commitment) (rpc.Blockhash, error) {
	c.blockhashReads++
	return rpc.Blockhash{Hash: solana.Hash{7}, LastValidBlockHeight: 900}, c.blockhashErr
}

func (c *reserveChain) GetAccountInfo(ctx context.Context, key solana.PublicKey, cm rpc.Commitment) (*rpc.Account, error) {
	if c.accountErr != nil {
		return nil, c.accountErr
	}
	return c.Chain.GetAccountInfo(ctx, key, cm)
}

// GetAccountInfoAt is GetAccountInfo, recording the minContextSlot asked for.
func (c *reserveChain) GetAccountInfoAt(ctx context.Context, key solana.PublicKey, cm rpc.Commitment, minContextSlot uint64) (*rpc.Account, uint64, error) {
	c.mu.Lock()
	c.minSlots = append(c.minSlots, minContextSlot)
	c.mu.Unlock()
	a, err := c.GetAccountInfo(ctx, key, cm)
	return a, minContextSlot, err
}

// tokenAccount is an SPL token account's bytes: mint at 0, owner at 32,
// state at 108.
func tokenAccount(mint, owner solana.PublicKey, state zsescrow.TokenAccountState) *rpc.Account {
	b := make([]byte, zsescrow.TokenAccountSize)
	copy(b, mint[:])
	copy(b[32:], owner[:])
	b[108] = byte(state)
	return &rpc.Account{Owner: solana.TokenProgramID, Data: b}
}

type solanaNode struct {
	s                  *Server
	chain              *reserveChain
	d                  zsescrow.Deployment
	deployment         ticket.DeploymentID
	node               solKey
	payer              solKey
	operatorID, nodeID uint64
	config             *zsescrow.Config
	// grant, when set, pays for payer's tickets, and payer is an agent's key
	// on it (useGrant).
	grant solana.PublicKey
	// rail, when set, adjusts the rail serve builds the server on.
	rail func(*SolanaRail)
}

const (
	solOperatorID uint64 = 11
	solNodeID     uint64 = 3
	testSOLUSD           = 150.0
)

// newSolanaNode is a node on the Solana rail with one payer whose USDC
// account can take a refund.
func newSolanaNode(t *testing.T) *solanaNode {
	t.Helper()
	return newSolanaNodeWith(t, nil)
}

// newSolanaNodeWith is newSolanaNode on a rail rail adjusts.
func newSolanaNodeWith(t *testing.T, rail func(*SolanaRail)) *solanaNode {
	t.Helper()
	n := &solanaNode{node: newSolKey(t), payer: newSolKey(t), operatorID: solOperatorID, nodeID: solNodeID, rail: rail}
	n.d = zsescrow.Deployment{Program: newSolKey(t).pub(), Mint: newSolKey(t).pub()}
	n.chain = &reserveChain{Chain: &solanafake.Chain{Accounts: map[solana.PublicKey]*rpc.Account{}}}
	n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(n.d.Mint, n.payer.pub(), zsescrow.TokenInitialized)
	n.serve(t, n.chain, solana.Hash{9}, &zsescrow.Config{FeeBps: 100, USDCDecimals: 6, USDCMint: n.d.Mint})
	return n
}

// serve builds n's server over the cluster c, whose genesis and Config the
// deployment and fee terms come from.
func (n *solanaNode) serve(t *testing.T, c rpc.Client, genesis solana.Hash, zc *zsescrow.Config) {
	t.Helper()
	n.config = zc
	var err error
	if n.deployment, err = ticket.SolanaDeploymentID(genesis[:], n.d.Program[:]); err != nil {
		t.Fatal(err)
	}
	id, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Zs: config.HayaiConfig{
		OperatorID:         n.operatorID,
		NodeID:             n.nodeID,
		SigningAddr:        n.node.pub().String(),
		MaxActiveTickets:   4,
		TicketTTL:          30 * time.Second,
		MempoolPollTimeout: 3 * time.Second,
		MinCharge:          config.MinChargeConfig{Lamports: 20_000},
		Models: map[string]config.ModelConfig{
			"gpt-test": {Pricing: &config.ModelPricing{InputRate: config.Rate(testInputRateUSDPer1M), OutputRate: config.Rate(testOutputRateUSDPer1M)}},
		},
	}}
	rail := &SolanaRail{
		RPC:     c,
		Program: n.d.Program,
		Config:  zc,
		Signing: n.node.pub(),
		Keys:    n.node,
		SOLUSD:  newFakeOracle(testSOLUSD),
	}
	if n.rail != nil {
		n.rail(rail)
	}
	n.s = NewWithOptions(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), &fakeProvider{}, nil, Options{
		Solana: rail,
		// An ALGO/USD reading the Solana paths must not price lamports at.
		Oracle:     newFakeOracle(testAlgoUSD),
		Ephemeral:  newSealOnlyEphemeral(id),
		Deployment: n.deployment,
		Settlement: settlement.NewMemoryStore(),
	})
	t.Cleanup(n.s.solana.close)
}

// request is a reserve the payer signed, bound to the node's deployment,
// for a fresh ticket id.
func (n *solanaNode) request(t *testing.T) ticket.ReserveRequest {
	t.Helper()
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		t.Fatal(err)
	}
	req := ticket.ReserveRequest{
		Model:          "gpt-test",
		InputCount:     100,
		MaxOutputCount: 50,
		TicketID:       base64.StdEncoding.EncodeToString(id[:]),
		Deployment:     n.deployment,
	}
	if !n.grant.IsZero() {
		req.GrantID = n.grant.String()
	}
	return n.sign(t, req)
}

func (n *solanaNode) sign(t *testing.T, req ticket.ReserveRequest) ticket.ReserveRequest {
	t.Helper()
	if req.ProxyRecipient == "" {
		req.ProxyRecipient = testProxyIdentity().Recipient().String()
	}
	req.PayerIssuedAt = time.Now().Unix()
	if err := req.Sign(context.Background(), n.payer, n.payer.pub().String(), n.operatorID, n.nodeID); err != nil {
		t.Fatal(err)
	}
	return req
}

// completeOpen runs the node's offer through the payer's check and signs it,
// as the payer's wallet does, returning the completed open.
func (n *solanaNode) completeOpen(t *testing.T, tkt *ticket.Ticket, offer []byte) []byte {
	t.Helper()
	ticketID, err := parseSolanaTicketID(tkt.TicketID)
	if err != nil {
		t.Fatal(err)
	}
	spec := zsescrow.OpenOfferSpec{
		NodeSigning: n.node.pub(), OperatorID: n.operatorID, NodeID: n.nodeID,
		Payer: n.payer.pub(), Grant: n.grant, PayerUSDC: n.d.TokenAccount(n.payer.pub()), Decimals: n.config.USDCDecimals,
		TicketID: ticketID, MaxPrice: tkt.MaxPrice, ExpiresAt: tkt.ExpiresAt,
	}
	completed, err := zsescrow.CompleteOpenOffer(context.Background(), n.d, offer, spec, n.payer)
	if err != nil {
		t.Fatalf("the payer refuses the offer: %v", err)
	}
	return completed
}

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var env struct {
		Error struct{ Code string } `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("error body %q: %v", rec.Body.String(), err)
	}
	return env.Error.Code
}

// A stale SOL/USD reading prices nothing at reserve: the lamport floor is off
// and the payer gets no rate, though details still shows the last quote.
func TestSolanaReserve_StaleRateSendsNone(t *testing.T) {
	stale := newFakeOracle(testSOLUSD)
	stale.setErr(oracle.ErrStale)
	for _, c := range []struct {
		name string
		sol  oracle.Client
	}{{"stale", stale}, {"no oracle", nil}} {
		t.Run(c.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.solana.rail.SOLUSD = c.sol
			rec := postReserve(t, n.s, n.request(t))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
			}
			resp := decodeReserve(t, rec)
			if resp.SOLUSDPrice != 0 || resp.AlgoUSDPrice != 0 {
				t.Errorf("sol_usd_price %v, algo_usd_price %v; want 0, 0", resp.SOLUSDPrice, resp.AlgoUSDPrice)
			}
			// The fixture's token component is off, so the lamport floor alone
			// sets min_price, and with no fresh reading there is none.
			if resp.Ticket.MinPrice != 0 {
				t.Errorf("min_price = %d, want 0 with no lamport floor", resp.Ticket.MinPrice)
			}
		})
	}
}

// The offer the node signs is one the payer's own check passes and its
// completion carries to the cluster: the payer's path, start to finish.
func TestSolanaReserve_OfferCompletesThroughThePayersCheck(t *testing.T) {
	n := newSolanaNode(t)
	req := n.request(t)
	rec := postReserve(t, n.s, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	resp := decodeReserve(t, rec)
	tkt := resp.Ticket
	if tkt.TicketID != req.TicketID {
		t.Errorf("ticket_id = %s, want the payer's %s", tkt.TicketID, req.TicketID)
	}
	// 35 microUSDC of tokens, floored at 20,000 lamports × $150/SOL = 3,000,
	// then 1% of fee on top.
	if tkt.MinPrice != 3_000 || tkt.MaxPrice != 3_030 {
		t.Errorf("min_price, max_price = %d, %d; want 3000, 3030", tkt.MinPrice, tkt.MaxPrice)
	}
	if resp.AlgoUSDPrice != 0 {
		t.Errorf("algo_usd_price = %v on a Solana node", resp.AlgoUSDPrice)
	}
	// The payer prices its SOL fees at the reading the floor used: one read.
	if resp.SOLUSDPrice != testSOLUSD {
		t.Errorf("sol_usd_price = %v, want %v", resp.SOLUSDPrice, testSOLUSD)
	}
	if c := n.s.solana.rail.SOLUSD.(*fakeOracle).calls.Load(); c != 1 {
		t.Errorf("the reserve read SOL/USD %d times, want once", c)
	}
	nodeKey := n.node.pub()
	if err := tkt.VerifyFor(ed25519.PublicKey(nodeKey[:]), n.deployment); err != nil {
		t.Errorf("the ticket is not signed by the node's key for its deployment: %v", err)
	}

	offer, err := zsescrow.DecodeOpenOffer(resp.PreSignedOpenTxn)
	if err != nil {
		t.Fatal(err)
	}
	completed := n.completeOpen(t, &tkt, offer)
	// EncodeOpenPayment refuses a transaction any of whose signatures fails,
	// the node's included.
	if _, _, err := zsescrow.EncodeOpenPayment(completed); err != nil {
		t.Fatalf("completed open: %v", err)
	}

	// The compute budget is the program's own offers', which the payers'
	// signer floor is sized for; VerifyOpenOffer doesn't bound it.
	tx, err := solana.ParseTransaction(offer)
	if err != nil {
		t.Fatal(err)
	}
	ixs := tx.Message.Instructions
	if len(ixs) < 2 || !bytes.Equal(ixs[0].Data, solana.SetComputeUnitLimit(60_000).Data) || !bytes.Equal(ixs[1].Data, solana.SetComputeUnitPrice(1_000).Data) {
		t.Errorf("compute budget = %+v, want a 60,000-unit limit at 1,000 micro-lamports", ixs[:min(2, len(ixs))])
	}
	if tx.Message.RecentBlockhash != (solana.Hash{7}) {
		t.Errorf("blockhash = %s, want the cluster's latest", tx.Message.RecentBlockhash)
	}
}

func TestSolanaReserve_Refusals(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(*solanaNode, *ticket.ReserveRequest)
		resign     bool
		wantStatus int
		wantCode   string
	}{
		{"unsigned", func(_ *solanaNode, r *ticket.ReserveRequest) { r.PayerSig = "" }, false, http.StatusUnauthorized, "invalid_payer_sig"},
		{"unbound signature", func(_ *solanaNode, r *ticket.ReserveRequest) { r.Deployment = ticket.DeploymentID{} }, true, http.StatusBadRequest, "deployment_mismatch"},
		{"algorand payer address", func(_ *solanaNode, r *ticket.ReserveRequest) {
			r.PayerAddr = ticket.EncodeAlgorandAddress(make([]byte, 32))
		}, false, http.StatusBadRequest, "invalid_payer_addr"},
		{"no ticket id", func(_ *solanaNode, r *ticket.ReserveRequest) { r.TicketID = "" }, false, http.StatusBadRequest, "invalid_reserve"},
		{"short ticket id", func(_ *solanaNode, r *ticket.ReserveRequest) { r.TicketID = "AAAAAAAAAAAAAAAAAAAA" }, false, http.StatusBadRequest, "invalid_reserve"},
		{"unpadded ticket id", func(_ *solanaNode, r *ticket.ReserveRequest) { r.TicketID = strings.TrimRight(r.TicketID, "=") }, false, http.StatusBadRequest, "invalid_reserve"},
		// Decodes to sixteen zero bytes, but its trailing bits aren't zero, so
		// the payer's string is not the one the ticket would carry.
		{"non-canonical ticket id", func(_ *solanaNode, r *ticket.ReserveRequest) { r.TicketID = "AAAAAAAAAAAAAAAAAAAAAB==" }, true, http.StatusBadRequest, "invalid_reserve"},
		{"no token account", func(n *solanaNode, _ *ticket.ReserveRequest) {
			delete(n.chain.Accounts, n.d.TokenAccount(n.payer.pub()))
		}, false, http.StatusForbidden, "payer_usdc_account_unusable"},
		{"frozen token account", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(n.d.Mint, n.payer.pub(), zsescrow.TokenFrozen)
		}, false, http.StatusForbidden, "payer_usdc_account_unusable"},
		{"token account of another mint", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(newSolKey(t).pub(), n.payer.pub(), zsescrow.TokenInitialized)
		}, false, http.StatusForbidden, "payer_usdc_account_unusable"},
		{"token account of another owner", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.Accounts[n.d.TokenAccount(n.payer.pub())] = tokenAccount(n.d.Mint, newSolKey(t).pub(), zsescrow.TokenInitialized)
		}, false, http.StatusForbidden, "payer_usdc_account_unusable"},
		{"token account outside the token program", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.Accounts[n.d.TokenAccount(n.payer.pub())].Owner = solana.SystemProgramID
		}, false, http.StatusForbidden, "payer_usdc_account_unusable"},
		{"unreadable token account", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.accountErr = errors.New("rpc down")
		}, false, http.StatusServiceUnavailable, "payer_optin_unavailable"},
		{"no blockhash", func(n *solanaNode, _ *ticket.ReserveRequest) {
			n.chain.blockhashErr = errors.New("rpc down")
		}, false, http.StatusInternalServerError, "compose_open"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			req := n.request(t)
			tc.setup(n, &req)
			if tc.resign {
				req = n.sign(t, req)
			}
			rec := postReserve(t, n.s, req)
			if rec.Code != tc.wantStatus || errorCode(t, rec) != tc.wantCode {
				t.Fatalf("status %d, body %s; want %d %s", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantCode)
			}
			if got := n.s.tickets.Active(); got != 0 {
				t.Errorf("%d tickets held after a refusal", got)
			}
		})
	}
}

// Each token-account refusal is counted under its own outcome, and only an
// unusable account (the payer's own doing) strikes the payer.
func TestSolanaReserve_TokenAccountGateOutcomes(t *testing.T) {
	cases := []struct {
		name       string
		setup      func(*solanaNode)
		wantStatus int
		outcome    string
		strike     bool
	}{
		{"unusable", func(n *solanaNode) { delete(n.chain.Accounts, n.d.TokenAccount(n.payer.pub())) },
			http.StatusForbidden, "usdc_account_unusable", true},
		{"rpc error", func(n *solanaNode) { n.chain.accountErr = errors.New("rpc down") },
			http.StatusServiceUnavailable, "chain_error", false},
		{"cold-miss budget", func(n *solanaNode) { n.s.solana.accounts.budget = newColdMissBudget(0, 0, 0, time.Now) },
			http.StatusServiceUnavailable, "cold_miss_budget", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			n := newSolanaNode(t)
			n.s.penaltyBox = abuse.New(abuse.Config{StrikeBudget: 1, NotOptedInWeight: 1, BanBase: time.Hour, MaxBan: time.Hour}, nil)
			tc.setup(n)
			if rec := postReserve(t, n.s, n.request(t)); rec.Code != tc.wantStatus {
				t.Fatalf("status %d, body %s; want %d", rec.Code, rec.Body.String(), tc.wantStatus)
			}
			for _, o := range []string{"usdc_account_unusable", "not_opted_in", "chain_error", "cold_miss_budget"} {
				want := 0.0
				if o == tc.outcome {
					want = 1
				}
				if got := testutil.ToFloat64(n.s.cm.fundsGate.WithLabelValues(o)); got != want {
					t.Errorf("zs_reserve_funds_gate_total{outcome=%q} = %v, want %v", o, got, want)
				}
			}
			if banned, _ := n.s.penaltyBox.Banned(n.payer.pub().String()); banned != tc.strike {
				t.Errorf("payer banned = %v, want %v", banned, tc.strike)
			}
		})
	}
}

// A ticket id the node holds is refused, never reissued: the second
// reserve would otherwise take over the first's response key.
func TestSolanaReserve_RefusesATicketIDItHolds(t *testing.T) {
	n := newSolanaNode(t)
	first := n.request(t)
	if rec := postReserve(t, n.s, first); rec.Code != http.StatusOK {
		t.Fatalf("first reserve: %d %s", rec.Code, rec.Body.String())
	}
	again := n.request(t)
	again.TicketID = first.TicketID
	other, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	// A fresh recipient, so the replay guard doesn't answer first.
	again.ProxyRecipient = other.Recipient().String()
	if err := again.Sign(context.Background(), n.payer, n.payer.pub().String(), n.operatorID, n.nodeID); err != nil {
		t.Fatal(err)
	}
	rec := postReserve(t, n.s, again)
	if rec.Code != http.StatusConflict || errorCode(t, rec) != "ticket_id_taken" {
		t.Fatalf("status %d, body %s; want 409 ticket_id_taken", rec.Code, rec.Body.String())
	}
	if got := n.s.tickets.Active(); got != 1 {
		t.Errorf("%d tickets held, want the first alone", got)
	}
}

// A refusal past the replay claim releases the payer's nonce, so the same
// sealed reserve goes through once the payer fixes what was refused.
func TestSolanaReserve_RefusalReleasesTheReplayNonce(t *testing.T) {
	n := newSolanaNode(t)
	key := n.d.TokenAccount(n.payer.pub())
	acct := n.chain.Accounts[key]
	delete(n.chain.Accounts, key)
	req := n.request(t)
	if rec := postReserve(t, n.s, req); rec.Code != http.StatusForbidden {
		t.Fatalf("no account: %d %s", rec.Code, rec.Body.String())
	}
	n.chain.Accounts[key] = acct
	// Past the gate's negative cache, which would otherwise answer again.
	n.s.solana.accounts.now = func() time.Time { return time.Now().Add(time.Minute) }
	if rec := postReserve(t, n.s, req); rec.Code != http.StatusOK {
		t.Fatalf("the same reserve once the account exists: %d %s", rec.Code, rec.Body.String())
	}
}

// A tokenless route with nothing to price reaches max_price 0, which open
// refuses; the node refuses it before holding a slot.
func TestSolanaReserve_RefusesAZeroPrice(t *testing.T) {
	n := newSolanaNode(t)
	n.s.cfg.Zs.Models["img"] = config.ModelConfig{Image: &config.ImageConfig{Backend: "comfy", Rate: new(0.04)}}
	req := n.request(t)
	req.Model, req.InputCount, req.MaxOutputCount = "img", 0, 1
	req = n.sign(t, req)
	rec := postReserve(t, n.s, req)
	if rec.Code != http.StatusBadRequest || errorCode(t, rec) != "invalid_reserve" {
		t.Fatalf("status %d, body %s; want 400 invalid_reserve", rec.Code, rec.Body.String())
	}
	if n.s.tickets.Active() != 0 || n.chain.blockhashReads != 0 {
		t.Errorf("%d tickets, %d blockhash reads after the refusal; want none", n.s.tickets.Active(), n.chain.blockhashReads)
	}
}

// heldChain answers GetLatestBlockhash only once release is closed.
type heldChain struct {
	rpc.Client
	reads   atomic.Int32
	release chan struct{}
}

func (c *heldChain) GetLatestBlockhash(ctx context.Context, _ rpc.Commitment) (rpc.Blockhash, error) {
	c.reads.Add(1)
	select {
	case <-c.release:
		return rpc.Blockhash{Hash: solana.Hash{7}}, nil
	case <-ctx.Done():
		return rpc.Blockhash{}, ctx.Err()
	}
}

// Reserves arriving during a read share it, and one that gives up neither
// waits for it nor fails the others.
func TestBlockhashCache_ConcurrentCallersShareOneRead(t *testing.T) {
	chain := &heldChain{release: make(chan struct{})}
	c := &blockhashCache{rpc: chain, maxAge: blockhashMaxAge, timeout: time.Minute, now: time.Now}

	gaveUp, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		_, err := c.get(gaveUp)
		first <- err
	}()
	for chain.reads.Load() == 0 {
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("a caller that gave up: %v, want its own cancellation", err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			bh, err := c.get(context.Background())
			if err == nil && bh.Hash != (solana.Hash{7}) {
				err = fmt.Errorf("blockhash %s", bh.Hash)
			}
			errs <- err
		})
	}
	time.Sleep(20 * time.Millisecond)
	close(chain.release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if got := chain.reads.Load(); got != 1 {
		t.Errorf("%d reads, want the one the cancelled caller started", got)
	}
}

// One read is bounded by the cache's timeout, not by the reserve's context.
func TestBlockhashCache_BoundsARead(t *testing.T) {
	chain := &heldChain{release: make(chan struct{})}
	c := &blockhashCache{rpc: chain, maxAge: blockhashMaxAge, timeout: 10 * time.Millisecond, now: time.Now}
	// The caller's own deadline is far later, so only the cache's timeout
	// can end the read in time.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := c.get(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a read the cluster never answers: %v, want the timeout", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the read ended after %v, at the caller's deadline rather than the cache's timeout", elapsed)
	}
	if blockhashReadTimeout != 5*time.Second {
		t.Errorf("blockhashReadTimeout = %v, want 5s", blockhashReadTimeout)
	}
}

func TestBlockhashCache_ReusesOneReadForItsMaxAge(t *testing.T) {
	chain := &reserveChain{}
	now := time.Unix(1_000, 0)
	c := &blockhashCache{rpc: chain, maxAge: blockhashMaxAge, timeout: time.Second, now: func() time.Time { return now }}
	read := func() {
		t.Helper()
		if _, err := c.get(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	read()
	now = now.Add(blockhashMaxAge - time.Nanosecond)
	read()
	if chain.blockhashReads != 1 {
		t.Fatalf("%d reads within the max age, want 1", chain.blockhashReads)
	}
	now = now.Add(time.Nanosecond)
	read()
	if chain.blockhashReads != 2 {
		t.Fatalf("%d reads once the max age passed, want 2", chain.blockhashReads)
	}
	// A failed read caches nothing.
	chain.blockhashErr = errors.New("rpc down")
	now = now.Add(blockhashMaxAge)
	if _, err := c.get(context.Background()); err == nil {
		t.Fatal("a failed read returned no error")
	}
	chain.blockhashErr = nil
	read()
	if chain.blockhashReads != 4 {
		t.Fatalf("%d reads, want the failed one retried", chain.blockhashReads)
	}
	if blockhashMaxAge != 15*time.Second {
		t.Errorf("blockhashMaxAge = %v, want 15s", blockhashMaxAge)
	}
}

func TestComputeLamportFloorMicroUSDC(t *testing.T) {
	cases := []struct {
		name     string
		paid     bool
		lamports uint64
		solUSD   float64
		want     uint64
		wantErr  bool
	}{
		{"recommended at $150", true, 20_000, 150, 3_000, false},
		{"rounds up", true, 1, 150, 1, false},
		{"unpaid", false, 20_000, 150, 0, false},
		{"off", true, 0, 150, 0, false},
		{"no oracle reading", true, 20_000, 0, 0, false},
		{"negative reading", true, 20_000, -1, 0, false},
		{"NaN", true, 20_000, math.NaN(), 0, true},
		{"overflow", true, math.MaxUint64, math.MaxFloat64, 0, true},
		// 2^54 × 1,024,000 / 1000 is exactly 2^64, which float64 holds and
		// uint64 does not.
		{"exactly 2^64", true, 1 << 54, 1_024_000, 0, true},
	}
	for _, tc := range cases {
		got, err := computeLamportFloorMicroUSDC(tc.paid, tc.lamports, tc.solUSD)
		if (err != nil) != tc.wantErr || got != tc.want {
			t.Errorf("%s: got %d, %v; want %d, error %v", tc.name, got, err, tc.want, tc.wantErr)
		}
	}
}

// details advertises the lamport floor as min_charge_microusdc, which
// payers bound min_price by, and no ALGO price.
func TestSolanaDetails_AdvertisesTheLamportFloor(t *testing.T) {
	n := newSolanaNode(t)
	rec := httptest.NewRecorder()
	n.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("details: %d %s", rec.Code, rec.Body.String())
	}
	var d inject.OperatorDetails
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.MinChargeMicroUSDC != 3_000 || d.AlgoUSDPrice != 0 || !d.OracleHealthy || d.MinChargeAlgoTxns != 0 {
		t.Errorf("min_charge_microusdc %d, algo_usd_price %v, oracle_healthy %v, min_charge_algo_txns %d; want 3000, 0, true, 0",
			d.MinChargeMicroUSDC, d.AlgoUSDPrice, d.OracleHealthy, d.MinChargeAlgoTxns)
	}
	if d.SOLUSDPrice != testSOLUSD || d.SOLUSDAt.IsZero() {
		t.Errorf("sol_usd_price %v at %v, want %v at the reading's time", d.SOLUSDPrice, d.SOLUSDAt, testSOLUSD)
	}
	// The floor and the quote beside it are one reading.
	if c := n.s.solana.rail.SOLUSD.(*fakeOracle).calls.Load(); c != 1 {
		t.Errorf("details read SOL/USD %d times, want once", c)
	}

	// A zero quote prices nothing, so it is no healthy reading.
	n.s.solana.rail.SOLUSD = newFakeOracle(0)
	rec = httptest.NewRecorder()
	n.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil))
	d = inject.OperatorDetails{}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.OracleHealthy || d.MinChargeMicroUSDC != 0 {
		t.Errorf("zero SOL/USD: oracle_healthy %v, min_charge_microusdc %d; want false, 0", d.OracleHealthy, d.MinChargeMicroUSDC)
	}

	// A stale reading turns the floor off and the oracle unhealthy, and still
	// shows the last quote, as algo_usd_price does.
	sol := newFakeOracle(testSOLUSD)
	sol.setErr(oracle.ErrStale)
	n.s.solana.rail.SOLUSD = sol
	rec = httptest.NewRecorder()
	n.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil))
	d = inject.OperatorDetails{}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.OracleHealthy || d.MinChargeMicroUSDC != 0 || d.SOLUSDPrice != testSOLUSD || d.SOLUSDAt.IsZero() {
		t.Errorf("stale SOL/USD: oracle_healthy %v, min_charge_microusdc %d, sol_usd_price %v at %v; want false, 0, %v at its time",
			d.OracleHealthy, d.MinChargeMicroUSDC, d.SOLUSDPrice, d.SOLUSDAt, testSOLUSD)
	}

	// With no SOL/USD reading the floor is off and the oracle unhealthy, even
	// though the ALGO/USD one still reads.
	n.s.solana.rail.SOLUSD = nil
	rec = httptest.NewRecorder()
	n.s.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/zs/details", nil))
	d = inject.OperatorDetails{}
	if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	if d.OracleHealthy || d.MinChargeMicroUSDC != 0 {
		t.Errorf("no SOL/USD: oracle_healthy %v, min_charge_microusdc %d; want false, 0", d.OracleHealthy, d.MinChargeMicroUSDC)
	}
}
