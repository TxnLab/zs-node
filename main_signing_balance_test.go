/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/TxnLab/zerosignal/go/selection"
	"github.com/TxnLab/zerosignal/go/ticket"

	"github.com/TxnLab/zs-node/internal/config"
)

func TestSigningBalanceThresholds(t *testing.T) {
	floor := selection.MinSignerSpendableMicroAlgos
	for _, tc := range []struct {
		name      string
		relayOnly bool
		acme      bool
		ipSync    bool
		warnAlgos float64
		wantWarn  uint64
		wantFloor uint64
	}{
		{"target arms both", false, false, false, 10, 10_000_000, floor},
		{"target with the WARN off keeps the floor", false, false, false, 0, 0, floor},
		{"target at the floor passes the threshold through", false, false, false, 5, 5_000_000, floor},
		{"relay with no txns of its own arms neither", true, false, false, 10, 0, 0},
		{"relay running ACME needs a float but no floor", true, true, false, 10, 10_000_000, 0},
		{"relay running ip_sync needs a float but no floor", true, false, true, 10, 10_000_000, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Zs.RelayOnly = tc.relayOnly
			cfg.Zs.SigningBalance.WarnBelowAlgos = tc.warnAlgos
			if tc.acme {
				cfg.Server.TLS.Mode = config.TLSModeACME
			}
			cfg.Server.TLS.IPSync.Enabled = tc.ipSync
			warn, fl := signingBalanceThresholds(cfg)
			if warn != tc.wantWarn || fl != tc.wantFloor {
				t.Errorf("signingBalanceThresholds = (%d, %d), want (%d, %d)", warn, fl, tc.wantWarn, tc.wantFloor)
			}
		})
	}
}

// A Solana node arms the same lines in lamports, against the payers' lamports
// floor.
func TestSigningBalanceThresholds_Solana(t *testing.T) {
	cfg := &config.Config{}
	cfg.Chain.ResolvedRail = ticket.RailSolana
	cfg.Zs.SigningBalance = config.SigningBalanceConfig{WarnBelowAlgos: 10, WarnBelowSOL: 0.05}
	if warn, floor := signingBalanceThresholds(cfg); warn != 50_000_000 || floor != selection.MinSignerSpendableLamports {
		t.Errorf("signingBalanceThresholds = (%d, %d), want (50000000, %d)", warn, floor, selection.MinSignerSpendableLamports)
	}
	cfg.Zs.RelayOnly = true
	if warn, floor := signingBalanceThresholds(cfg); warn != 0 || floor != 0 {
		t.Errorf("a Solana relay arms (%d, %d), want neither", warn, floor)
	}
}

// signingBalanceThresholds is only half the wiring: runDaemon must hand its
// first result to NewMonitor's warn argument and its second to
// WithRoutingFloor. Dropping the WithRoutingFloor call, or swapping the two,
// leaves every other test green — the monitor's tests construct it directly.
func TestRunDaemon_WiresTheSigningBalanceThresholds(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var fn *ast.FuncDecl
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok && d.Recv == nil && d.Name.Name == "runDaemon" {
			fn = d
			break
		}
	}
	if fn == nil {
		t.Fatal("main.go declares no runDaemon — if it was renamed, update this test rather than deleting it")
	}

	var warnVar, floorVar, monitorWarnArg, solanaWarnArg, floorArg string
	ast.Inspect(fn, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.AssignStmt:
			if len(n.Lhs) != 2 || len(n.Rhs) != 1 {
				return true
			}
			call, ok := n.Rhs[0].(*ast.CallExpr)
			if !ok {
				return true
			}
			if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "signingBalanceThresholds" {
				warnVar = identName(n.Lhs[0])
				floorVar = identName(n.Lhs[1])
			}
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			switch sel.Sel.Name {
			case "NewMonitor":
				if len(n.Args) >= 5 {
					monitorWarnArg = identName(n.Args[4])
				}
			case "NewSolanaMonitor":
				if len(n.Args) >= 5 {
					solanaWarnArg = identName(n.Args[4])
				}
			case "WithRoutingFloor":
				if len(n.Args) == 1 {
					floorArg = identName(n.Args[0])
				}
			}
		}
		return true
	})

	if warnVar == "" || floorVar == "" {
		t.Fatal("runDaemon does not assign both results of signingBalanceThresholds")
	}
	if monitorWarnArg != warnVar {
		t.Errorf("balance.NewMonitor's warn argument is %q, want %q (the first result of signingBalanceThresholds)", monitorWarnArg, warnVar)
	}
	if solanaWarnArg != warnVar {
		t.Errorf("balance.NewSolanaMonitor's warn argument is %q, want %q (the first result of signingBalanceThresholds)", solanaWarnArg, warnVar)
	}
	if floorArg != floorVar {
		t.Errorf("WithRoutingFloor's argument is %q, want %q (the second result of signingBalanceThresholds) — "+
			"without it the node never logs the routing-floor ERROR", floorArg, floorVar)
	}
}

func identName(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}
