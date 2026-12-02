/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"bytes"
	"context"
	"go/ast"
	"go/token"
	"go/types"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/server"
)

// pathRecorder answers with its name and the path it was handed.
func pathRecorder(name string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, name+" "+r.URL.Path)
	})
}

// Payers and relays append the protocol's paths to the base URL each chain
// registers, so the Solana rail's Server must see its own paths with the
// prefix gone, and everything else must reach the Algorand rail's.
func TestRailHandler_RoutesEachRailsPaths(t *testing.T) {
	h := railHandler(pathRecorder("algorand"), "/sol", pathRecorder("solana"))
	for path, want := range map[string]string{
		"/v1/zs/details":           "algorand /v1/zs/details",
		"/v1/zs/relay":             "algorand /v1/zs/relay",
		"/healthz":                 "algorand /healthz",
		"/sol/v1/zs/details":       "solana /v1/zs/details",
		"/sol/v1/chat/completions": "solana /v1/chat/completions",
		"/sol/v1/zs/relay":         "solana /v1/zs/relay",
		"/sol/metrics":             "solana /metrics",
		"/solana/v1/zs/details":    "algorand /solana/v1/zs/details",
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if got := rec.Body.String(); got != want {
			t.Errorf("%s reached %q, want %q", path, got, want)
		}
	}
}

func railsFor(t *testing.T, n int) []*railRun {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var rails []*railRun
	for i := range n {
		cfg := &config.Config{Zs: config.HayaiConfig{OperatorID: 7}}
		// As bootRail wires it: the first rail's /healthz answers for the node.
		var opts server.Options
		if i == 0 && n > 1 {
			opts.Ready = func() bool { return anyRailServing(rails) }
		}
		rails = append(rails, &railRun{
			cfg: cfg, log: log, evicted: make(chan struct{}),
			s: server.NewWithOptions(cfg, log, nil, nil, opts),
		})
	}
	return rails
}

// Readiness through the node's real routing: the root /healthz is the node's,
// ready while either rail serves, and the base path's is the Solana rail's.
func TestRailHandler_RootReadinessIsTheNodes(t *testing.T) {
	health := func(h http.Handler, path string) int {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		return rec.Code
	}
	for _, tc := range []struct {
		name          string
		drain         []int
		root, solPath int
	}{
		{"both serving", nil, http.StatusOK, http.StatusOK},
		{"the Algorand rail evicted", []int{0}, http.StatusOK, http.StatusOK},
		{"the Solana rail evicted", []int{1}, http.StatusOK, http.StatusServiceUnavailable},
		{"shutting down", []int{0, 1}, http.StatusServiceUnavailable, http.StatusServiceUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rails := railsFor(t, 2)
			h := railHandler(rails[0].s.Handler(), "/sol", rails[1].s.Handler())
			for _, i := range tc.drain {
				rails[i].s.StartDrain(time.Second)
			}
			if got := health(h, "/healthz"); got != tc.root {
				t.Errorf("/healthz = %d, want %d", got, tc.root)
			}
			if got := health(h, "/sol/healthz"); got != tc.solPath {
				t.Errorf("/sol/healthz = %d, want %d", got, tc.solPath)
			}
		})
	}
}

// A rail still booting has no Server yet: it serves no one, so it can't keep
// the node ready.
func TestAnyRailServing_ABootingRailIsNotServing(t *testing.T) {
	if anyRailServing([]*railRun{{}}) {
		t.Error("a booting rail alone reads as serving")
	}
	rails := railsFor(t, 1)
	rails[0].s.StartDrain(time.Second)
	if anyRailServing(append(rails, &railRun{})) {
		t.Error("a draining rail beside a booting one reads as serving")
	}
}

// Both rails drain at once, and the node reports every request either left.
func TestDrainAll_SumsWhatEachRailLeft(t *testing.T) {
	left := func(n int) func(context.Context, time.Duration) int {
		return func(context.Context, time.Duration) int { return n }
	}
	if got := drainAll(context.Background(), []func(context.Context, time.Duration) int{left(2), left(3)}, time.Second); got != 5 {
		t.Errorf("drainAll = %d, want 5", got)
	}
}

// One rail: its own eviction is the node's, as before rails.solana.
func TestWatchEvictions_OneRailIsTheNodes(t *testing.T) {
	rails := railsFor(t, 1)
	all := watchEvictions(context.Background(), rails, time.Second)
	close(rails[0].evicted)
	select {
	case <-all:
	case <-time.After(time.Second):
		t.Fatal("the rail's eviction did not end the node")
	}
}

// Two rails: the first gone drains alone, and the node ends with the second.
func TestWatchEvictions_TwoRailsDrainEachAndEndWithTheLast(t *testing.T) {
	rails := railsFor(t, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	all := watchEvictions(ctx, rails, time.Second)
	close(rails[1].evicted)
	deadline := time.Now().Add(time.Second)
	for !rails[1].s.Draining() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !rails[1].s.Draining() {
		t.Fatal("the evicted rail is not draining")
	}
	if rails[0].s.Draining() {
		t.Error("the other rail drains with it")
	}
	select {
	case <-all:
		t.Fatal("the node ended while a rail still serves")
	case <-time.After(50 * time.Millisecond):
	}
	close(rails[0].evicted)
	select {
	case <-all:
	case <-time.After(time.Second):
		t.Fatal("the node did not end once both rails were gone")
	}
}

// bootRail runs once per rail, so what the rails share must be built outside
// it: built inside, a node serving two rails probes its backend twice, keeps
// two rate-limit budgets per IP, and caps each rail's tickets separately. What
// each rail owns must be built inside it, or the second rail reuses the
// first's chain wiring.
func TestRunDaemon_BuildsSharedPartsOnceAndRailPartsPerRail(t *testing.T) {
	_, fn := parseRunDaemon(t)
	var boot *ast.FuncLit
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if a, ok := n.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && types.ExprString(a.Lhs[0]) == "bootRail" {
			boot, _ = a.Rhs[0].(*ast.FuncLit)
		}
		return boot == nil
	})
	if boot == nil {
		t.Fatal("runDaemon has no bootRail closure — if the per-rail boot moved, update this test rather than deleting it")
	}
	shared := []string{"NewHealthMonitor", "buildToolRegistry", "NewLocal", "NewSlotPool", "verifyUsageReporting", "BuildServerTLSConfig"}
	// The TEE evidence binds the rail's sealing key, operator and node, so
	// each rail mints its own.
	perRail := []string{"loadSolana", "loadOperatorFromChain", "NewWithOptions", "startSolanaSettlement", "NewDriver", "OpenSQLiteStore", "NewSelfWatcher", "runTEEStartupCheck"}
	inside, outside := map[string]bool{}, map[string]bool{}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		for _, name := range append(slices.Clone(shared), perRail...) {
			if isCall(c, name) {
				if within(c, boot) {
					inside[name] = true
				} else {
					outside[name] = true
				}
			}
		}
		return true
	})
	for _, name := range shared {
		if inside[name] || !outside[name] {
			t.Errorf("%s: in bootRail %v, outside %v; want it once, outside", name, inside[name], outside[name])
		}
	}
	for _, name := range perRail {
		if !inside[name] || outside[name] {
			t.Errorf("%s: in bootRail %v, outside %v; want it in bootRail only", name, inside[name], outside[name])
		}
	}
	// What the rails share reaches each Server through its Options, so each
	// must be set before the Server is built from them: set after, it compiles,
	// and the rail keeps a pool, a weights pass and a readiness of its own.
	var built token.Pos
	set := map[string]token.Pos{}
	ast.Inspect(boot.Body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if isCall(n, "NewWithOptions") {
				built = n.Pos()
			}
		case *ast.AssignStmt:
			if len(n.Lhs) == 1 {
				set[types.ExprString(n.Lhs[0])] = n.Pos()
			}
		}
		return true
	})
	for _, field := range []string{"opts.Slots", "opts.WeightsFrom", "opts.Ready"} {
		if at, ok := set[field]; !ok || built == token.NoPos || at > built {
			t.Errorf("bootRail sets %s at %v, want it set before NewWithOptions at %v", field, at, built)
		}
	}
	// A rail with a ticket cap of its own (rails.solana.zs.max_active_tickets)
	// keeps the pool its store starts with; set unconditionally, the cap
	// would bound only the rail's models, not the slots it takes from the
	// other rail.
	guarded := false
	ast.Inspect(boot.Body, func(n ast.Node) bool {
		if s, ok := n.(*ast.IfStmt); ok && types.ExprString(s.Cond) == "cfg.SharesSlotPool()" {
			ast.Inspect(s.Body, func(m ast.Node) bool {
				if a, ok := m.(*ast.AssignStmt); ok && len(a.Lhs) == 1 && types.ExprString(a.Lhs[0]) == "opts.Slots" {
					guarded = true
				}
				return true
			})
		}
		return true
	})
	if !guarded {
		t.Error("bootRail hands every rail the shared slot pool; want it only where cfg.SharesSlotPool()")
	}

	// The second call is the Solana rail's.
	var args []string
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if c, ok := n.(*ast.CallExpr); ok && isCall(c, "bootRail") && len(c.Args) > 0 {
			args = append(args, types.ExprString(c.Args[0]))
		}
		return true
	})
	if !slices.Equal(args, []string{"cfg", "solCfg"}) {
		t.Errorf("bootRail is called for %v, want the node's config then its Solana rail's", args)
	}
}

func TestRailLog_NamesTheRailOnlyBesideAnother(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	if got := railLog(log, &config.Config{}, config.RailAlgorand); got != log {
		t.Error("a node serving one rail logs with a rail attribute")
	}
	node := loadDualRail(t)
	railLog(log, node, config.RailSolana).Info("x")
	if !strings.Contains(buf.String(), "rail=solana") {
		t.Errorf("a node serving two rails logs %q, want the rail named", buf.String())
	}
}

// loadDualRail loads a minimal config serving both rails.
func loadDualRail(t *testing.T) *config.Config {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	yaml := `
server:
  listen: "0.0.0.0:7777"
zs:
  operator_id: 1
  node_id: 1
  max_active_tickets: 4
  ticket_ttl: "20s"
  relay_only: true
rails:
  solana:
    chain:
      network: devnet
    zs:
      operator_id: 3
      node_id: 2
`
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SolanaRail() == nil {
		t.Fatal("no Solana rail")
	}
	return cfg
}
