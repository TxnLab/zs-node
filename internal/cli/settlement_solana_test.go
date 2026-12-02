/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package cli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/settle"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/server"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

// fakeSweeper stands in for the cluster: the walk answers tickets, and each
// ending either fails by id or lands.
type fakeSweeper struct {
	tickets    []server.SolanaSweepTicket
	unreadable []server.SolanaUnreadableTicket
	walkErr    error
	endErr     map[[16]byte]error
	ended      []settle.Verdict
	endedIDs   [][16]byte
}

func (f *fakeSweeper) Tickets(context.Context) ([]server.SolanaSweepTicket, []server.SolanaUnreadableTicket, error) {
	return f.tickets, f.unreadable, f.walkErr
}

func (f *fakeSweeper) End(_ context.Context, t server.SolanaSweepTicket, v settle.Verdict) (solana.Signature, error) {
	f.ended = append(f.ended, v)
	f.endedIDs = append(f.endedIDs, t.Ticket.TicketID)
	return solana.Signature{1}, f.endErr[t.Ticket.TicketID]
}

var sweepNow = time.Unix(1_800_000_000, 0)

func sweepName(name string) [16]byte {
	var id [16]byte
	copy(id[:], name)
	return id
}

// sweepTicket is a ticket of operator op whose deadline is past by ago
// (ahead of now when negative).
func sweepTicket(op uint64, name string, st zsescrow.TicketStatus, ago time.Duration) server.SolanaSweepTicket {
	return server.SolanaSweepTicket{OperatorID: op, NodeID: 1, Ticket: &zsescrow.Ticket{
		Status: st, TicketID: sweepName(name), Grace: 60, ExpiresAt: sweepNow.Add(-ago).Unix() - 60,
	}}
}

func sweepCfg() *config.Config {
	cfg := &config.Config{}
	cfg.Zs.OperatorID = 7
	return cfg
}

// readyCount is a ready hook that counts its calls and answers err.
type readyCount struct {
	n   int
	err error
}

func (r *readyCount) ready() error { r.n++; return r.err }

func TestClassifySolanaCleanup(t *testing.T) {
	cases := []struct {
		st   zsescrow.TicketStatus
		ago  time.Duration
		want settle.Verdict
		says string
	}{
		{zsescrow.TicketOpen, time.Second, settle.VerdictRefund, "operator never claimed"},
		{zsescrow.TicketOpen, 0, settle.VerdictWait, "inside settle window"},
		{zsescrow.TicketPendingByPayer, time.Second, settle.VerdictRefund, "operator never answered"},
		{zsescrow.TicketPendingByOperator, time.Second, settle.VerdictLapse, "payer silent past deadline"},
		{zsescrow.TicketPendingByOperator, -time.Minute, settle.VerdictWait, "inside settle window"},
		{zsescrow.TicketFrozen, time.Hour, settle.VerdictArbitrate, "protocol admin"},
		{zsescrow.TicketStatus(7), time.Hour, settle.VerdictUnknown, "TicketStatus(7)"},
	}
	for _, c := range cases {
		tk := sweepTicket(7, "x", c.st, c.ago).Ticket
		v, reason := classifySolanaCleanup(tk, sweepNow)
		if v != c.want || !strings.Contains(reason, c.says) {
			t.Errorf("%s %v past deadline: %s %q, want %s with %q", c.st, c.ago, v, reason, c.want, c.says)
		}
	}
}

// The sweep ends exactly what the plan clears, of this operator only, in
// order, and a failed ending doesn't stop the ones after it.
func TestSolanaSweep_EndsThePlan(t *testing.T) {
	f := &fakeSweeper{
		tickets: []server.SolanaSweepTicket{
			sweepTicket(7, "refund", zsescrow.TicketOpen, time.Minute),
			sweepTicket(7, "not-sent", zsescrow.TicketPendingByPayer, time.Minute),
			sweepTicket(7, "sent-failed", zsescrow.TicketOpen, time.Minute),
			sweepTicket(7, "lapse", zsescrow.TicketPendingByOperator, time.Minute),
			sweepTicket(7, "waiting", zsescrow.TicketOpen, -time.Minute),
			sweepTicket(7, "frozen", zsescrow.TicketFrozen, time.Minute),
			sweepTicket(8, "foreign", zsescrow.TicketOpen, time.Minute),
		},
		unreadable: []server.SolanaUnreadableTicket{{Address: solana.PublicKey{9}, Err: errors.New("bad data")}},
		endErr: map[[16]byte]error{
			sweepName("not-sent"):    fmt.Errorf("%w: refused in preflight", server.ErrSolanaEndingNotSent),
			sweepName("sent-failed"): errors.New("not confirmed: context deadline exceeded"),
		},
	}
	r := &readyCount{}
	var out, errOut bytes.Buffer
	if code := solanaSweep(context.Background(), &out, &errOut, f, r.ready, sweepCfg(), false, false, sweepNow); code != 1 {
		t.Fatalf("exit %d with a failed ending, want 1\n%s%s", code, out.String(), errOut.String())
	}
	wantIDs := [][16]byte{sweepName("refund"), sweepName("not-sent"), sweepName("sent-failed"), sweepName("lapse")}
	wantVerdicts := []settle.Verdict{settle.VerdictRefund, settle.VerdictRefund, settle.VerdictRefund, settle.VerdictLapse}
	if fmt.Sprint(f.endedIDs) != fmt.Sprint(wantIDs) || fmt.Sprint(f.ended) != fmt.Sprint(wantVerdicts) {
		t.Errorf("ended %v %v, want %v %v", f.endedIDs, f.ended, wantIDs, wantVerdicts)
	}
	if r.n != 1 {
		t.Errorf("ready ran %d times, want once", r.n)
	}
	for _, part := range []string{
		"plan: 4 clearable, 3 skipped, 1 other-operator (pass --all-operators to include)",
		"swept: 2 cleared, 2 failed, 3 skipped.",
		"fee 5060 lamports",
	} {
		if !strings.Contains(out.String(), part) {
			t.Errorf("output lacks %q:\n%s", part, out.String())
		}
	}
	// A sent ending names its signature, which may still land; one never
	// sent names none.
	stderr := errOut.String()
	sig := solana.Signature{1}.String()
	for _, line := range strings.Split(stderr, "\n") {
		switch {
		case strings.Contains(line, "not confirmed") && !strings.Contains(line, sig):
			t.Errorf("a sent failure without its signature: %q", line)
		case strings.Contains(line, "refused in preflight") && strings.Contains(line, sig):
			t.Errorf("an unsent ending names a signature: %q", line)
		}
	}
	if !strings.Contains(stderr, "unreadable: bad data") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

// The keys are asked for only by a live sweep with something to clear, and
// a sweep that can't get them ends nothing.
func TestSolanaSweep_ReadyOnlyForAPlan(t *testing.T) {
	clearable := []server.SolanaSweepTicket{sweepTicket(8, "foreign", zsescrow.TicketOpen, time.Minute)}
	for _, c := range []struct {
		name     string
		tickets  []server.SolanaSweepTicket
		all, dry bool
		ready    int
		ended    int
	}{
		{"dry run", clearable, true, true, 0, 0},
		{"nothing to clear", clearable, false, false, 0, 0},
		{"no tickets", nil, true, false, 0, 0},
		{"all operators", clearable, true, false, 1, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, r := &fakeSweeper{tickets: c.tickets}, &readyCount{}
			var out, errOut bytes.Buffer
			if code := solanaSweep(context.Background(), &out, &errOut, f, r.ready, sweepCfg(), c.all, c.dry, sweepNow); code != 0 {
				t.Fatalf("exit %d\n%s%s", code, out.String(), errOut.String())
			}
			if r.n != c.ready || len(f.ended) != c.ended {
				t.Errorf("ready %d, ended %d; want %d, %d", r.n, len(f.ended), c.ready, c.ended)
			}
		})
	}
	f, r := &fakeSweeper{tickets: clearable}, &readyCount{err: errors.New("keystore: signing address X not loaded")}
	var out, errOut bytes.Buffer
	if code := solanaSweep(context.Background(), &out, &errOut, f, r.ready, sweepCfg(), true, false, sweepNow); code != 1 || len(f.ended) != 0 ||
		!strings.Contains(errOut.String(), "not loaded") {
		t.Errorf("exit %d, ended %d without keys:\n%s", code, len(f.ended), errOut.String())
	}
}

// One failed ending is enough to fail the sweep.
func TestSolanaSweep_OneFailureExitsOne(t *testing.T) {
	f := &fakeSweeper{
		tickets: []server.SolanaSweepTicket{
			sweepTicket(7, "refund", zsescrow.TicketOpen, time.Minute),
			sweepTicket(7, "not-sent", zsescrow.TicketOpen, time.Minute),
		},
		endErr: map[[16]byte]error{sweepName("not-sent"): fmt.Errorf("%w: refused in preflight", server.ErrSolanaEndingNotSent)},
	}
	var out, errOut bytes.Buffer
	if code := solanaSweep(context.Background(), &out, &errOut, f, (&readyCount{}).ready, sweepCfg(), false, false, sweepNow); code != 1 ||
		!strings.Contains(out.String(), "swept: 1 cleared, 1 failed, 0 skipped.") {
		t.Errorf("exit %d:\n%s%s", code, out.String(), errOut.String())
	}
}

// Accounts the walk couldn't attribute are reported even when they are all
// it found.
func TestSolanaSweep_OnlyUnreadable(t *testing.T) {
	f := &fakeSweeper{unreadable: []server.SolanaUnreadableTicket{{Address: solana.PublicKey{9}, Err: errors.New("bad data")}}}
	var out, errOut bytes.Buffer
	if code := solanaSweep(context.Background(), &out, &errOut, f, (&readyCount{}).ready, sweepCfg(), false, false, sweepNow); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(errOut.String(), "unreadable: bad data") || !strings.Contains(out.String(), "plan: 0 clearable, 1 skipped") ||
		strings.Contains(out.String(), "nothing to sweep") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", out.String(), errOut.String())
	}
}

func TestSolanaSweep_NothingToSweepAndWalkFailure(t *testing.T) {
	r := &readyCount{}
	var out, errOut bytes.Buffer
	if code := solanaSweep(context.Background(), &out, &errOut, &fakeSweeper{}, r.ready, sweepCfg(), false, false, sweepNow); code != 0 ||
		!strings.Contains(out.String(), "nothing to sweep") {
		t.Errorf("exit %d:\n%s", code, out.String())
	}
	if code := solanaSweep(context.Background(), &out, &errOut, &fakeSweeper{walkErr: errors.New("rpc down")}, r.ready, sweepCfg(), false, false, sweepNow); code != 1 ||
		!strings.Contains(errOut.String(), "rpc down") {
		t.Errorf("exit %d:\n%s", code, errOut.String())
	}
}

// sweepCluster is the fake cluster plus what an ending's send and watch
// call: each send preflights clean and every signature has landed.
type sweepCluster struct {
	*solanafake.Chain
	mu   sync.Mutex
	sent [][]byte
}

func (c *sweepCluster) GetLatestBlockhash(context.Context, rpc.Commitment) (rpc.Blockhash, error) {
	return rpc.Blockhash{Hash: solana.Hash{7}, LastValidBlockHeight: 900}, nil
}

func (c *sweepCluster) SendTransaction(_ context.Context, raw []byte, o rpc.SendOptions) (solana.Signature, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !o.SkipPreflight {
		c.sent = append(c.sent, raw)
	}
	return solana.Signature{}, nil
}

func (c *sweepCluster) GetSignatureStatuses(_ context.Context, sigs []solana.Signature, _ bool) ([]*rpc.SignatureStatus, error) {
	out := make([]*rpc.SignatureStatus, len(sigs))
	for i := range out {
		out[i] = &rpc.SignatureStatus{Slot: 1, ConfirmationStatus: rpc.Finalized}
	}
	return out, nil
}

func (c *sweepCluster) GetBlockHeight(context.Context, rpc.Commitment) (uint64, error) { return 1, nil }

// sweepKey signs as one Solana address.
type sweepKey struct {
	pub  solana.PublicKey
	priv ed25519.PrivateKey
}

func (k sweepKey) SignBytes(_ context.Context, addr string, msg []byte) ([]byte, error) {
	if addr != k.pub.String() {
		return nil, fmt.Errorf("unknown address %s", addr)
	}
	return ed25519.Sign(k.priv, msg), nil
}

func (k sweepKey) SignTransactionMessage(ctx context.Context, addr string, msg []byte) ([]byte, error) {
	return k.SignBytes(ctx, addr, msg)
}
func (k sweepKey) HasAccount(addr string) bool { return addr == k.pub.String() }
func (k sweepKey) Addresses() []string         { return []string{k.pub.String()} }

func newSweepKey(t *testing.T) sweepKey {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return sweepKey{pub: solana.PublicKey(pub), priv: priv}
}

// The CLI's own wiring: the node's accounts load the signing key, the walk
// reads the cluster, and the keys load only for a live sweep, whose ending
// is signed by them and sent.
func TestSolanaSweepWith_Wiring(t *testing.T) {
	key := newSweepKey(t)
	n := solanafake.Node{
		Program: newSweepKey(t).pub, Mint: newSweepKey(t).pub, Owner: newSweepKey(t).pub,
		Signing: key.pub, Vault: newSweepKey(t).pub, OperatorID: 7, NodeID: 2,
	}
	c := &sweepCluster{Chain: solanafake.Healthy(n)}
	d := zsescrow.Deployment{Program: n.Program, Mint: n.Mint}
	node, id := d.Node(n.OperatorID, n.NodeID), sweepName("wired")
	payer := newSweepKey(t).pub
	c.Accounts[d.Ticket(node, id)] = solanafake.TicketAccount(n.Program, zsescrow.Ticket{
		Status: zsescrow.TicketOpen, Node: node, TicketID: id, Payer: payer, RentPayer: d.RentPool(payer),
		ExpiresAt: sweepNow.Add(-time.Hour).Unix(), Grace: 60,
	})
	cfg := &config.Config{}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = n.OperatorID, n.NodeID
	cfg.Chain.ResolvedProgram = n.Program
	loads := 0
	loadKeys := func(context.Context) (solanaSigningKeys, error) { loads++; return key, nil }

	var out, errOut bytes.Buffer
	if code := solanaSweepWith(context.Background(), &out, &errOut, cfg, c, loadKeys, false, true, sweepNow); code != 0 {
		t.Fatalf("dry run: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	if loads != 0 || len(c.sent) != 0 || !strings.Contains(out.String(), "plan: 1 clearable") {
		t.Fatalf("dry run: %d key loads, %d sends:\n%s", loads, len(c.sent), out.String())
	}

	out.Reset()
	if code := solanaSweepWith(context.Background(), &out, &errOut, cfg, c, loadKeys, false, false, sweepNow); code != 0 {
		t.Fatalf("live: exit %d\n%s%s", code, out.String(), errOut.String())
	}
	if loads != 1 || len(c.sent) != 1 || !strings.Contains(out.String(), "swept: 1 cleared, 0 failed") {
		t.Fatalf("live: %d key loads, %d sends:\n%s%s", loads, len(c.sent), out.String(), errOut.String())
	}
	tx, err := solana.ParseTransaction(c.sent[0])
	if err != nil {
		t.Fatal(err)
	}
	msg, _ := tx.Message.MarshalBinary()
	if !solana.VerifyStrict(key.pub, msg, tx.Signatures[0]) {
		t.Error("the ending is not signed by the node's signing key")
	}

	wrong := newSweepKey(t)
	if code := solanaSweepWith(context.Background(), &out, &errOut, cfg, c,
		func(context.Context) (solanaSigningKeys, error) { return wrong, nil }, false, false, sweepNow); code != 1 ||
		!strings.Contains(errOut.String(), "BIP-39 recovery phrase") {
		t.Errorf("a keystore without the node's key: exit %d:\n%s", code, errOut.String())
	}
}

// captureStderr runs fn with os.Stderr redirected, for the commands that
// write their refusals there.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	orig := os.Stderr
	os.Stderr = w
	defer func() { os.Stderr = orig }()
	done := make(chan string)
	go func() {
		var b bytes.Buffer
		_, _ = b.ReadFrom(r)
		done <- b.String()
	}()
	fn()
	_ = w.Close()
	return <-done
}

// import, refund-inactive and nfd-dns refuse a Solana config by name rather
// than reporting a missing escrow_app_id.
func TestSolanaConfig_RefusesAlgorandOnlyCommands(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "30s"
  models:
    gpt-test:
      pricing:
        input_rate: 0.00015
        output_rate: 0.0006
llm:
  provider: openai_passthrough
  openai:
    base_url: "https://example.com/v1/"
chain:
  rail: solana
  network: devnet
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil || !cfg.Chain.Solana() {
		t.Fatalf("config: %v", err)
	}
	id := "c2l4dGVlbi1ieXRlLWlkIQ=="
	for name, run := range map[string]func() int{
		"settlement import":          func() int { return runSettlementImport([]string{"--config=" + path, "--ticket-id=" + id}) },
		"settlement refund-inactive": func() int { return runSettlementRefundInactive([]string{"--config=" + path, "--ticket-id=" + id}) },
	} {
		stderr := captureStderr(t, func() {
			if code := run(); code != 1 {
				t.Errorf("%s: exit %d, want 1", name, code)
			}
		})
		if !strings.Contains(stderr, name+" is not available on the Solana rail") || !strings.Contains(stderr, "settlement sweep") {
			t.Errorf("%s: stderr %q", name, stderr)
		}
	}
	if _, err := loadNFDApp(path); err == nil || !strings.Contains(err.Error(), "nfd-dns is not available on the Solana rail") {
		t.Errorf("nfd-dns: %v", err)
	}
}
