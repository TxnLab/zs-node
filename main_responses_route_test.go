/*
 * Copyright (c) 2026. TxnLab Inc.
 * All Rights reserved.
 */

package main

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"testing"
	"time"

	"github.com/TxnLab/zs-node/internal/config"
	"github.com/TxnLab/zs-node/internal/llm"
)

// llm.VerifyResponsesRoute's own tests prove it returns a fatal error for a
// missing route. Nothing proves runDaemon CALLS it or acts on the result:
// deleting both hunks from main.go leaves every package green, because
// runDaemon is not executable from a test. main_tee_test.go and main_zdr_test.go
// record the same limitation for the other two boot gates and solve it the same
// way — assert the call site from the source.
//
// Weaker than executing it; much stronger than nothing. What it protects is a
// node whose backend has no Responses route booting cleanly and then 404ing
// every Responses request, which callers cannot route around because nothing
// advertises the capability.
//
// DO NOT try to verify this test with `go test -overlay`. parser.ParseFile reads
// main.go from disk at run time, while an overlay only changes what the compiler
// sees — so a mutated main.go under an overlay leaves this test reading the real
// one and passing, which looks exactly like the test being vacuous. To check the
// walk against a mutant, run the same walk over the mutated file as an ordinary
// program.
func TestRunDaemon_ActsOnTheResponsesRouteCheck(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}

	var runDaemon *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.Name == "runDaemon" {
			runDaemon = fn
			break
		}
	}
	if runDaemon == nil {
		t.Fatal("runDaemon not found in main.go — this invariant is now unpinned")
	}

	// The call, the variable its error lands in, and the arguments.
	//
	// THE ARGUMENTS ARE ASSERTED, and that is not decoration. "Is it called" is
	// satisfied by a refactor that passes a constant model name, or the config
	// default instead of the live one — leaving the call present, this test
	// green, and the probe naming a model the backend does not serve, which a
	// model-routing gateway answers with the same 404 this gate reads as "no
	// such route". Pinning `responsesRouteModels` is what keeps the check about
	// the models the node actually serves, all of them.
	var errVar string
	var called, rightArgs bool
	ast.Inspect(runDaemon, func(n ast.Node) bool {
		assign, ok := n.(*ast.AssignStmt)
		if !ok || len(assign.Rhs) != 1 || len(assign.Lhs) != 1 {
			return true
		}
		call, ok := assign.Rhs[0].(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "VerifyResponsesRoutes" {
			return true
		}
		if pkg, ok := sel.X.(*ast.Ident); !ok || pkg.Name != "llm" {
			return true
		}
		called = true
		if id, ok := assign.Lhs[0].(*ast.Ident); ok {
			errVar = id.Name
		}

		var names []string
		for _, a := range call.Args {
			switch arg := a.(type) {
			case *ast.Ident:
				names = append(names, arg.Name)
			case *ast.CallExpr:
				if fn, ok := arg.Fun.(*ast.Ident); ok {
					names = append(names, fn.Name+"()")
				}
			}
		}
		rightArgs = len(names) == 4 &&
			names[0] == "driverCtx" && names[1] == "provider" &&
			names[2] == "responsesRouteModels()" && names[3] == "log"
		return false
	})

	if !called {
		t.Fatal("runDaemon never calls llm.VerifyResponsesRoutes — a node with no Responses route would boot and 404 every Responses request")
	}
	if !rightArgs {
		t.Error("llm.VerifyResponsesRoutes is not called with (driverCtx, provider, responsesRouteModels(...), log)")
	}
	if errVar == "" {
		t.Fatal("llm.VerifyResponsesRoutes's result is discarded")
	}

	// `if <errVar> != nil { … return <non-zero> }`. A branch that returns 0, or
	// no branch at all, is the degradation this exists to catch.
	var actedOn bool
	ast.Inspect(runDaemon, func(n ast.Node) bool {
		ifStmt, ok := n.(*ast.IfStmt)
		if !ok {
			return true
		}
		cmp, ok := ifStmt.Cond.(*ast.BinaryExpr)
		if !ok {
			return true
		}
		lhs, ok := cmp.X.(*ast.Ident)
		if !ok || lhs.Name != errVar {
			return true
		}
		if rhs, ok := cmp.Y.(*ast.Ident); !ok || rhs.Name != "nil" {
			return true
		}
		ast.Inspect(ifStmt.Body, func(b ast.Node) bool {
			ret, ok := b.(*ast.ReturnStmt)
			if !ok || len(ret.Results) != 1 {
				return true
			}
			if lit, ok := ret.Results[0].(*ast.BasicLit); ok && lit.Value != "0" {
				actedOn = true
			}
			return true
		})
		return true
	})

	if !actedOn {
		t.Errorf("runDaemon does not fail startup on %s — the gate reports a missing route and the node serves anyway", errVar)
	}
}

// Every declared chat model is checked, image models are not (they have no
// Responses surface), and a node with none declared still checks the model
// discovery found.
func TestResponsesRouteModels(t *testing.T) {
	cfg := &config.Config{}
	cfg.Zs.Models = map[string]config.ModelConfig{
		"llama3-3-70b": {},
		"gpt-oss-120b": {},
		"flux":         {Image: &config.ImageConfig{}},
	}
	if got := responsesRouteModels(cfg, nil); !slices.Equal(got, []string{"gpt-oss-120b", "llama3-3-70b"}) {
		t.Errorf("declared: %v, want both chat models and not the image model", got)
	}
	if got := responsesRouteModels(&config.Config{}, nil); got != nil {
		t.Errorf("nothing declared or discovered: %v, want none", got)
	}

	health := llm.NewHealthMonitor(discoveredModels{"zeta": {}, "alpha": {}}, time.Minute, time.Second, 1, nil)
	if err := health.WarmUp(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := responsesRouteModels(&config.Config{}, health); !slices.Equal(got, []string{"alpha"}) {
		t.Errorf("none declared: %v, want the first model discovery found", got)
	}
	if got := responsesRouteModels(cfg, health); slices.Contains(got, "alpha") {
		t.Errorf("declared models present: %v, want discovery ignored", got)
	}
}

// discoveredModels is a Prober whose upstream lists these models.
type discoveredModels map[string]llm.DiscoveredModel

func (d discoveredModels) DiscoveredModels(context.Context) (map[string]llm.DiscoveredModel, error) {
	return d, nil
}
