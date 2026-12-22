/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zerosignal/go/keystore"
	"github.com/TxnLab/zerosignal/go/solana"
	"github.com/TxnLab/zerosignal/go/solana/rpc"
	"github.com/TxnLab/zerosignal/go/solana/zsescrow"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/oracle"
	"github.com/TxnLab/zs-node/internal/preflight"
	"github.com/TxnLab/zs-node/internal/server"
	"github.com/TxnLab/zs-node/internal/solanafake"
)

type fakeKeys map[string]bool

func (k fakeKeys) HasAccount(addr string) bool { return k[addr] }
func (k fakeKeys) Addresses() []string {
	var out []string
	for a := range k {
		out = append(out, a)
	}
	return out
}

func keysOf(k fakeKeys) func() (signingKeys, error) {
	return func() (signingKeys, error) { return k, nil }
}

var bootNode = solanafake.Node{
	Program: solana.PublicKey{1}, Mint: solana.PublicKey{5}, Owner: solana.PublicKey{2}, Signing: solana.PublicKey{3}, Vault: solana.PublicKey{4},
	OperatorID: 7, NodeID: 2,
}

var nodeKeys = keysOf(fakeKeys{bootNode.Signing.String(): true})

func bootConfig() *config.Config {
	cfg := &config.Config{}
	cfg.Chain = config.ChainConfig{ResolvedRail: ticket.RailSolana, ResolvedRPCURL: "http://rpc.test", ResolvedProgram: bootNode.Program}
	cfg.Zs.OperatorID, cfg.Zs.NodeID = bootNode.OperatorID, bootNode.NodeID
	return cfg
}

func bufferLogger() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestBootSolana_DerivesTheDeployment(t *testing.T) {
	chain := solanafake.Healthy(bootNode)
	log, _ := bufferLogger()
	b, err := bootSolana(context.Background(), bootConfig(), chain, nodeKeys, log)
	if err != nil {
		t.Fatalf("bootSolana: %v", err)
	}
	want, _ := ticket.SolanaDeploymentID(chain.Genesis[:], bootNode.Program[:])
	if b.deployment != want {
		t.Errorf("deployment = %s, want the genesis and program's %s", b.deployment, want)
	}
}

// The keystore is checked for the signing key the chain load filled in, as
// the Algorand boot checks it after the box load.
func TestBootSolana_RefusesAMissingSigningKey(t *testing.T) {
	log, _ := bufferLogger()
	_, err := bootSolana(context.Background(), bootConfig(), solanafake.Healthy(bootNode), keysOf(fakeKeys{solana.PublicKey{9}.String(): true}), log)
	if err == nil || !strings.Contains(err.Error(), "signing address "+bootNode.Signing.String()+" not loaded") {
		t.Fatalf("err = %v, want the node's signing key reported missing", err)
	}
	// A newcomer holds a wallet phrase, a solana-keygen file or an exported
	// secret key; the refusal must say each loads, and from where.
	for _, form := range []string{"*_MNEMONIC", "ZS_MNEMONIC_URLS=signing=file://", "BIP-39", "m/44'/501'/0'/0'", "solana-keygen keypair file's JSON array", "base58 64-byte secret key"} {
		if !strings.Contains(err.Error(), form) {
			t.Errorf("err does not name %q: %v", form, err)
		}
	}
}

func TestBootSolana_ChainLoadFailureStopsTheBoot(t *testing.T) {
	chain := solanafake.Healthy(bootNode)
	delete(chain.Accounts, zsescrow.Deployment{Program: bootNode.Program}.Node(7, 2))
	log, _ := bufferLogger()
	_, err := bootSolana(context.Background(), bootConfig(), chain, nodeKeys, log)
	if err == nil || !strings.Contains(err.Error(), "node 7/2 not found on chain") {
		t.Errorf("err = %v, want the chain load's failure", err)
	}
}

// A Config made on another cluster than the RPC serves would have the node
// advertise one deployment and sign acks for another.
func TestBootSolana_RefusesAConfigFromAnotherCluster(t *testing.T) {
	chain := solanafake.Healthy(bootNode)
	chain.SetConfigGenesis(bootNode.Program, solana.Hash{8})
	log, _ := bufferLogger()
	_, err := bootSolana(context.Background(), bootConfig(), chain, nodeKeys, log)
	if err == nil || !strings.Contains(err.Error(), "Config is for the cluster with genesis") {
		t.Errorf("err = %v, want the genesis mismatch refused", err)
	}
}

// The keystore is read only after the chain load, as on Algorand, so a
// node whose chain accounts are missing reports those rather than its keys.
func TestBootSolana_LoadsKeysAfterTheChainLoad(t *testing.T) {
	chain := solanafake.Healthy(bootNode)
	delete(chain.Accounts, bootNode.Vault)
	loaded := false
	log, _ := bufferLogger()
	_, err := bootSolana(context.Background(), bootConfig(), chain, func() (signingKeys, error) {
		loaded = true
		return nil, errors.New("no keys")
	}, log)
	if err == nil || loaded {
		t.Errorf("err = %v, keys loaded = %v; want the chain failure before any key load", err, loaded)
	}
}

// A paused escrow still settles, so it warns rather than refusing to boot.
func TestBootSolana_WarnsOnAPausedEscrow(t *testing.T) {
	chain := solanafake.Healthy(bootNode)
	chain.SetPaused(bootNode.Program)
	log, buf := bufferLogger()
	if _, err := bootSolana(context.Background(), bootConfig(), chain, nodeKeys, log); err != nil {
		t.Fatalf("bootSolana: %v", err)
	}
	if !strings.Contains(buf.String(), "level=WARN") || !strings.Contains(buf.String(), "the escrow is paused") {
		t.Errorf("log = %q, want a warning that the escrow is paused", buf.String())
	}
}

// As on Algorand, the program takes any future expiry, so no ticket lifetime
// keeps a Solana node down, even past the day a Config that predates the
// cap's retirement still holds in its retired slot.
func TestBootSolana_TakesAnyTicketLifetime(t *testing.T) {
	cfg := bootConfig()
	cfg.Zs.DefaultExpiresAfter, cfg.Zs.TicketTTL = 26*time.Hour, 25*time.Hour
	cfg.Zs.Models = map[string]config.ModelConfig{"video": {ExpiresAfter: 30 * 24 * time.Hour}}
	log, _ := bufferLogger()
	if _, err := bootSolana(context.Background(), cfg, solanafake.Healthy(bootNode), nodeKeys, log); err != nil {
		t.Errorf("bootSolana refused a long ticket lifetime: %v", err)
	}
}

// runDaemon runs a Solana node through the same boot as an Algorand one, so
// each Algorand-only call listed here must sit behind a check of sol, the
// Solana boot's wiring: each talks to algod, the escrow app or an NFD, which
// a Solana node has no endpoint for, and would fail its boot or
// nil-dereference the Algorand clients left unset. A call missing from the
// list is unchecked. The steps behind ACME and ip_sync aren't listed, since
// validateChain refuses those settings on Solana. The Solana
// boot's own steps are tested directly; only this sees the branches.
func TestRunDaemon_AlgorandStepsSkipSolana(t *testing.T) {
	fset, fn := parseRunDaemon(t)
	algorandOnly := []string{
		"loadOperatorFromChain", "LoadFromEnv", "buildEscrowWiring", "bindDeployment", "VerifyOperatorAccounts",
		"VerifySigningBalance", "NewMonitor", "seedSettleDay", "NewDriver", "NewService",
	}
	found := map[string]bool{}
	var stack []ast.Node
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if c, ok := n.(*ast.CallExpr); ok {
			for _, name := range algorandOnly {
				if isCall(c, name) {
					found[name] = true
					if !behindSolanaCheck(stack, c) {
						t.Errorf("%s at %s runs on a Solana node", name, fset.Position(c.Pos()))
					}
				}
			}
		}
		stack = append(stack, n)
		return true
	})
	for _, name := range algorandOnly {
		if !found[name] {
			t.Errorf("runDaemon no longer calls %s — if it moved, update this test rather than deleting the name", name)
		}
	}
}

// The Solana steps are tested as functions, so only this sees runDaemon
// call them, and with what: the Server and the driver must share one
// nudger, and the oracle steps must be handed the wiring, or a Solana node
// prices SOL at the ALGO quote. The payouts' first pass sends at once, so
// they start only once the last boot check has passed.
func TestRunDaemon_WiresTheSolanaRail(t *testing.T) {
	_, fn := parseRunDaemon(t)
	// Each step's arguments, by position; "" is not checked.
	steps := map[string][]string{
		"loadSolana":            nil,
		"options":               {"&opts", "&solNudger"},
		"oracleCoin":            {"sol"},
		"attachOracle":          {"sol", "&opts"},
		"bindEphemeral":         {"sol.keys", "", "&opts"},
		"startSolanaSettlement": {"driverCtx", "s", "", "&solNudger"},
		"startPayouts":          {"driverCtx"},
		// The signing key the payers read the balance of.
		"VerifySolanaSigningBalance": {"verifyCtx", "sol.rail.RPC", "sol.rail.Signing"},
		"NewSolanaMonitor":           {"sol.rail.RPC", "sol.rail.Signing"},
	}
	// The self-eviction watchdog's Solana checker, built on a Solana node.
	literals := map[string]map[string]string{
		"SolanaChainClient": {"RPC": "sol.rail.RPC", "Program": "sol.rail.Program"},
	}
	at := map[string]token.Pos{}
	var lastCheck token.Pos
	var cases []*ast.CaseClause
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CaseClause:
			cases = append(cases, n)
		case *ast.CompositeLit:
			sel, ok := n.Type.(*ast.SelectorExpr)
			if !ok {
				break
			}
			fields, ok := literals[sel.Sel.Name]
			if !ok {
				break
			}
			at[sel.Sel.Name] = n.Pos()
			got := map[string]string{}
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					got[types.ExprString(kv.Key)] = types.ExprString(kv.Value)
				}
			}
			for k, want := range fields {
				if got[k] != want {
					t.Errorf("%s's %s is %q, want %s", sel.Sel.Name, k, got[k], want)
				}
			}
			var guard string
			for _, cc := range cases {
				if n.Pos() >= cc.Pos() && n.End() <= cc.End() && len(cc.List) == 1 {
					guard = types.ExprString(cc.List[0])
				}
			}
			if guard != "sol != nil" {
				t.Errorf("%s is built under %q, want `case sol != nil:`", sel.Sel.Name, guard)
			}
		case *ast.CallExpr:
			for name, args := range steps {
				if !isCall(n, name) {
					continue
				}
				at[name] = n.Pos()
				for i, want := range args {
					if want == "" {
						continue
					}
					if i >= len(n.Args) {
						t.Errorf("%s has no argument %d", name, i)
					} else if got := types.ExprString(n.Args[i]); got != want {
						t.Errorf("%s's argument %d is %s, want %s", name, i, got, want)
					}
				}
			}
		case *ast.IfStmt:
			if b, ok := n.Cond.(*ast.BinaryExpr); ok {
				if id, ok := b.X.(*ast.Ident); ok && id.Name == "responsesErr" {
					lastCheck = n.End()
				}
			}
		}
		return true
	})
	for name := range steps {
		if at[name] == token.NoPos {
			t.Errorf("runDaemon no longer calls %s", name)
		}
	}
	for name := range literals {
		if at[name] == token.NoPos {
			t.Errorf("runDaemon no longer builds a %s", name)
		}
	}
	if lastCheck == token.NoPos {
		t.Fatal("runDaemon has no `if responsesErr != nil` check — if the last boot check moved, update this test")
	}
	if at["startPayouts"] < lastCheck {
		t.Error("the payouts start before the boot's last check")
	}
}

// A Solana relay serves no ticket, so it holds no ephemeral key to decrypt
// one, sends no settlement, and needs no SOL float: each of these Solana steps
// must sit behind a check of relayOnly. Without one a relay would advertise a
// sealing key on /v1/zs/details for requests it can never serve.
func TestRunDaemon_SolanaRelaySkipsServing(t *testing.T) {
	_, fn := parseRunDaemon(t)
	steps := []string{"bindEphemeral", "startSolanaSettlement", "VerifySolanaSigningBalance"}
	found := map[string]bool{}
	var stack []ast.Node
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if n == nil {
			stack = stack[:len(stack)-1]
			return true
		}
		if call, ok := n.(*ast.CallExpr); ok {
			for _, name := range steps {
				if isCall(call, name) {
					found[name] = true
					if !behindRelayCheck(stack, call) {
						t.Errorf("%s runs on a relay-only node; it must sit behind a check of relayOnly", name)
					}
				}
			}
		}
		stack = append(stack, n)
		return true
	})
	for _, name := range steps {
		if !found[name] {
			t.Errorf("runDaemon no longer calls %s — if it moved, update this test rather than deleting it", name)
		}
	}
}

// behindRelayCheck reports whether n runs only when relayOnly is false: in
// the body of `if !relayOnly`, or in a case after its `if relayOnly { break }`.
func behindRelayCheck(stack []ast.Node, n ast.Node) bool {
	isRelayOnly := func(e ast.Expr) bool {
		id, ok := e.(*ast.Ident)
		return ok && id.Name == "relayOnly"
	}
	for _, s := range stack {
		switch s := s.(type) {
		case *ast.IfStmt:
			if u, ok := s.Cond.(*ast.UnaryExpr); ok && u.Op == token.NOT && isRelayOnly(u.X) && within(n, s.Body) {
				return true
			}
		case *ast.CaseClause:
			if !within(n, s) {
				continue
			}
			for _, st := range s.Body {
				if st.Pos() >= n.Pos() {
					break
				}
				guard, ok := st.(*ast.IfStmt)
				if !ok || !isRelayOnly(guard.Cond) || len(guard.Body.List) != 1 {
					continue
				}
				if br, ok := guard.Body.List[0].(*ast.BranchStmt); ok && br.Tok == token.BREAK {
					return true
				}
			}
		}
	}
	return false
}

func parseRunDaemon(t *testing.T) (*token.FileSet, *ast.FuncDecl) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Recv == nil && d.Name.Name == "runDaemon" {
			return fset, d
		}
	}
	t.Fatal("main.go declares no runDaemon — if it was renamed, update this test rather than deleting it")
	return nil, nil
}

func TestSolanaWiring_Rail(t *testing.T) {
	for _, tc := range []struct {
		strict     bool
		commitment string
	}{{true, "finalized"}, {false, "confirmed"}} {
		cfg := bootConfig()
		cfg.Zs.SigningAddr = bootNode.Signing.String()
		cfg.Chain.ResolvedOpenStrict, cfg.Chain.ResolvedOpenCommitment = tc.strict, tc.commitment
		issuer := ed25519.PublicKey(bytes.Repeat([]byte{4}, ed25519.PublicKeySize))
		cfg.Chain.ResolvedFreeDailyTokens, cfg.Chain.ResolvedFreeMaxInFlight = 5000, 3
		cfg.Chain.ResolvedFreeCreditIssuers, cfg.Chain.ResolvedFreeUncreditedShare = []ed25519.PublicKey{issuer}, 0.25
		c := solanafake.Healthy(bootNode)
		b := solanaBoot{identity: preflight.SolanaIdentity{Config: &zsescrow.Config{}}, deployment: ticket.DeploymentID{9}}
		keys := &keystore.SolanaKeys{}
		w, err := newSolanaWiring(cfg, c, b, keys)
		if err != nil {
			t.Fatal(err)
		}
		r := w.rail
		if r.RPC != c || r.Program != bootNode.Program || r.Config != b.identity.Config || r.Signing != bootNode.Signing || r.Keys != keys {
			t.Errorf("the rail isn't the boot's: %+v", r)
		}
		if r.Strict != tc.strict || r.Commitment != rpc.Commitment(tc.commitment) {
			t.Errorf("open policy: strict %v commitment %q, want %v %q", r.Strict, r.Commitment, tc.strict, tc.commitment)
		}
		// Dropped here, a node would trust no issuer and hold no share back
		// for credited turns, with every server test still green.
		if r.FreeDailyTokens != 5000 || r.FreeMaxInFlight != 3 || r.FreeUncreditedShare != 0.25 ||
			len(r.FreeCreditIssuers) != 1 || !r.FreeCreditIssuers[0].Equal(issuer) {
			t.Errorf("free tier: %d tokens, %d in flight, share %v, issuers %v; want the config's",
				r.FreeDailyTokens, r.FreeMaxInFlight, r.FreeUncreditedShare, r.FreeCreditIssuers)
		}
		if w.deployment != b.deployment || w.keys != keys {
			t.Errorf("deployment %v keys %p, want %v %p", w.deployment, w.keys, b.deployment, keys)
		}
	}
}

// The rail watches its transactions on the config's websocket, unless the
// node is a relay, which sends none. Dropped here, every watch would poll
// with every server test still green.
func TestSolanaWiring_Websocket(t *testing.T) {
	const ws = "wss://ws.example/?api-key=k"
	for _, relay := range []bool{false, true} {
		cfg := bootConfig()
		cfg.Zs.SigningAddr = bootNode.Signing.String()
		cfg.Zs.RelayOnly = relay
		cfg.Chain.ResolvedWSURL = ws
		b := solanaBoot{identity: preflight.SolanaIdentity{Config: &zsescrow.Config{}}, deployment: ticket.DeploymentID{9}}
		w, err := newSolanaWiring(cfg, solanafake.Healthy(bootNode), b, &keystore.SolanaKeys{})
		if err != nil {
			t.Fatal(err)
		}
		want := ws
		if relay {
			want = ""
		}
		if w.rail.PubSubURL != want {
			t.Errorf("relay_only %v: websocket %q, want %q", relay, w.rail.PubSubURL, want)
		}
	}
}

func TestSolanaWiring_Options(t *testing.T) {
	w := &solanaWiring{deployment: ticket.DeploymentID{9}, keys: &keystore.SolanaKeys{}}
	var nudger solanaNudger
	var opts server.Options
	w.options(&opts, &nudger)
	price := oracle.NewCached(time.Minute, 0.01)
	attachOracle(w, &opts, price)
	if opts.Solana != &w.rail || opts.Deployment != w.deployment || opts.Nudger != &nudger {
		t.Errorf("options: rail %p deployment %v nudger %v", opts.Solana, opts.Deployment, opts.Nudger)
	}
	// Set here rather than with the sealing key, so a relay signs too.
	if opts.AnswerSigner != w.keys {
		t.Errorf("answer signer = %v, want the node's keys", opts.AnswerSigner)
	}
	if opts.Solana.SOLUSD != price || opts.Oracle != nil {
		t.Errorf("the SOL price reaches the rail only: SOLUSD %v Oracle %v", opts.Solana.SOLUSD, opts.Oracle)
	}
	if got := oracleCoin(w); got != oracle.CoinSolana {
		t.Errorf("a Solana node's oracle reads %s", got)
	}

	var algorand server.Options
	attachOracle(nil, &algorand, price)
	if algorand.Oracle != price || oracleCoin(nil) != oracle.CoinAlgorand {
		t.Errorf("an Algorand node's oracle: Oracle %v coin %s", algorand.Oracle, oracleCoin(nil))
	}
}

func TestSolanaNudger_BeforeTheDriver(t *testing.T) {
	(&solanaNudger{}).Nudge()
}

type fakeLoop struct{ started, stopped bool }

func (l *fakeLoop) Start(context.Context) { l.started = true }
func (l *fakeLoop) Stop()                 { l.stopped = true }

func TestSolanaSettlement_StartAndStop(t *testing.T) {
	var driver, payouts fakeLoop
	ss := &solanaSettlement{driver: &driver, payouts: &payouts}
	log, _ := bufferLogger()
	ss.startPayouts(context.Background(), log)
	if !payouts.started || driver.started {
		t.Errorf("startPayouts: payouts started %v, driver %v", payouts.started, driver.started)
	}
	ss.stop()
	if !driver.stopped || !payouts.stopped {
		t.Errorf("stop: driver %v payouts %v", driver.stopped, payouts.stopped)
	}
	(*solanaSettlement)(nil).stop()
}

// behindSolanaCheck reports whether some statement enclosing n runs it only
// when sol is nil: the body of an if whose condition requires it, the else
// of one whose condition rules it out, or a case after `case sol != nil:`.
func behindSolanaCheck(stack []ast.Node, n ast.Node) bool {
	for i := len(stack) - 1; i >= 0; i-- {
		switch s := stack[i].(type) {
		case *ast.IfStmt:
			algorand, known := requiresAlgorand(s.Cond)
			// A call in the if's Init or Cond runs on both rails.
			if !known {
				continue
			}
			if algorand && within(n, s.Body) || !algorand && s.Else != nil && within(n, s.Else) {
				return true
			}
		case *ast.CaseClause:
			if i < 2 {
				continue
			}
			// A case's parents are the switch's body, then the switch.
			sw, ok := stack[i-2].(*ast.SwitchStmt)
			if !ok || sw.Tag != nil {
				continue
			}
			for _, st := range sw.Body.List {
				cc := st.(*ast.CaseClause)
				if cc == s {
					break
				}
				for _, e := range cc.List {
					if algorand, known := requiresAlgorand(e); known && !algorand {
						return true
					}
				}
			}
		}
	}
	return false
}

func within(n, outer ast.Node) bool {
	return n.Pos() >= outer.Pos() && n.End() <= outer.End()
}

// requiresAlgorand reports whether cond holds only off Solana (true) or
// only on it (false), when it can tell.
func requiresAlgorand(cond ast.Expr) (algorand, known bool) {
	switch e := cond.(type) {
	case *ast.ParenExpr:
		return requiresAlgorand(e.X)
	case *ast.UnaryExpr:
		if e.Op == token.NOT {
			a, k := requiresAlgorand(e.X)
			return !a, k
		}
	case *ast.CallExpr:
		if isCall(e, "Solana") {
			return false, true
		}
	case *ast.BinaryExpr:
		if id, ok := e.X.(*ast.Ident); ok && id.Name == "sol" {
			if nilIdent, ok := e.Y.(*ast.Ident); ok && nilIdent.Name == "nil" {
				switch e.Op {
				case token.EQL:
					return true, true
				case token.NEQ:
					return false, true
				}
			}
		}
		if e.Op == token.LAND {
			// Either side requiring Algorand makes the whole condition
			// require it.
			for _, side := range []ast.Expr{e.X, e.Y} {
				if a, k := requiresAlgorand(side); k && a {
					return true, true
				}
			}
		}
	}
	return false, false
}

// isCall reports whether e calls a function or method named name.
func isCall(e ast.Expr, name string) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	switch f := call.Fun.(type) {
	case *ast.Ident:
		return f.Name == name
	case *ast.SelectorExpr:
		return f.Sel.Name == name
	}
	return false
}
